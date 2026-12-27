##! Relay admission, peer binding, opaque routing and token-bucket quotas.
##!
##! A relay admits a device only with a controller-issued, expiring grant tag;
##! binds one transport endpoint per device; forwards opaque WireGuard payloads
##! between active bindings without parsing or decrypting them; and charges
##! every forwarded byte against a bounded quota.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use crypto
use contracts.wire

## Most devices one relay binds at the same time.
export const MAX_BINDINGS = 4096

## Longest a relay binding stays valid without renewal, in milliseconds.
export const MAX_BINDING_MS = 600000

## Longest a relay grant stays valid, in milliseconds.
export const GRANT_MAX_MS = 3600000

## Bytes of a relay grant tag (HMAC-SHA256).
export const TAG_BYTES = 32

## A device admitted by a relay grant.
export type Grant = {device: Str, expires_ms: Int}

## One device's current transport endpoint at the relay.
export type Binding = {device: Str, endpoint: ctl.Endpoint, bound_ms: Int, last_rx_ms: Int, expires_ms: Int}

## The relay's active bindings, keyed by device name.
export type RelayTable = {bindings: Map[Binding]}

## Token-bucket quota state for one relay client.
export type Quota = {capacity: Int, per_second: Int, available: Int, updated_ms: Int}

## Issues a controller-signed relay grant for `device` valid in `[issued_ms, expires_ms)`.
export pure issue_grant(key: Bytes, device: Str, issued_ms: Int, expires_ms: Int) -> Result[Bytes, Error] {
  let _ = id.key_bytes(key)?
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  if expires_ms <= issued_ms { return Err(xerr.XnetError.Invalid("a relay grant must expire after it is issued")) }
  if expires_ms - issued_ms > GRANT_MAX_MS { return Err(xerr.XnetError.Bounds(limit: GRANT_MAX_MS, received: expires_ms - issued_ms)) }
  let version = bytes.from_ints([1])?
  let expiry = bytes.pack_le(expires_ms, 8)?
  let name = bytes.from_text(device)
  let length = bytes.from_ints([name.len()])?
  let body = bytes.concat([version, expiry, length, name])
  let digest = crypto.hmac_sha256(key, body)?
  let tag = digest.base64().base64_decode()?
  Ok(bytes.concat([body, tag]))
}

## Verifies a relay grant at `now_ms` and returns its device and expiry.
export pure admit_grant(key: Bytes, token: Bytes, now_ms: Int) -> Result[Grant, Error] {
  let _ = id.key_bytes(key)?
  if token.len() < 10 + TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant is shorter than its header")) }
  let version = token.byte_at(0) ?? 0
  if version != 1 { return Err(xerr.XnetError.Unsupported(f"relay grant version {version}")) }
  let expires_ms = bytes.unpack_le(token, 8, 1)?
  let length = token.byte_at(9) ?? 0
  if token.len() != 10 + length + TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant length does not match its header")) }
  let body = token.slice(0, 10 + length)
  let tag = token.slice(10 + length, TAG_BYTES)
  guard crypto.hmac_sha256_verify(key, body, tag)? else { return Err(xerr.XnetError.Denied("relay grant signature does not verify")) }
  let device = token.slice(10, length).utf8()?
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  if now_ms >= expires_ms { return Err(xerr.XnetError.Expired(deadline_ms: expires_ms, now_ms: now_ms)) }
  Ok(Grant(device: device, expires_ms: expires_ms))
}

## The empty relay table.
export pure empty_table() -> RelayTable { RelayTable(bindings: {}) }

## Checks one binding: known device, valid endpoint, bounded lifetime.
export pure validate_binding(binding: Binding, now_ms: Int) -> Result[Binding, Error] {
  guard id.name_ok(binding.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {binding.device}")) }
  if !id.endpoint_ok(binding.endpoint.address, binding.endpoint.port, binding.endpoint.family) {
    return Err(xerr.XnetError.Invalid("invalid binding endpoint"))
  }
  if binding.expires_ms <= now_ms { return Err(xerr.XnetError.Invalid("a binding must expire in the future")) }
  if binding.expires_ms - binding.bound_ms > MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_BINDING_MS, received: binding.expires_ms - binding.bound_ms))
  }
  Ok(binding)
}

## Binds (or rebinds) one device endpoint, evicting expired bindings first.
export pure bind(table: RelayTable, binding: Binding, now_ms: Int) -> Result[RelayTable, Error] {
  let checked = validate_binding(binding, now_ms)?
  var next: Map[Binding] = {}
  for {key, value} in table.bindings {
    if value.expires_ms > now_ms { next[key] = value }
  }
  if !(checked.device in next) and next.len() >= MAX_BINDINGS {
    return Err(xerr.XnetError.Bounds(limit: MAX_BINDINGS, received: next.len() + 1))
  }
  next[checked.device] = checked
  Ok(RelayTable(bindings: next))
}

## Removes one device's binding.
export pure unbind(table: RelayTable, device: Str) -> RelayTable {
  RelayTable(bindings: table.bindings.remove(device))
}

## Resolves an active destination binding for an opaque payload from `from`.
## The relay checks only size, the sender's own binding and the destination's
## binding; payload bytes are never parsed or decrypted.
export pure route(table: RelayTable, from: Str, to: Str, payload: Bytes, now_ms: Int) -> Result[Binding, Error] {
  if payload.len() > wire.RELAY_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: payload.len())) }
  guard let source = table.bindings.get(from) else { return Err(xerr.XnetError.Denied("sender has no relay binding")) }
  if source.expires_ms <= now_ms { return Err(xerr.XnetError.Denied("sender binding expired")) }
  guard let target = table.bindings.get(to) else { return Err(xerr.XnetError.Denied("destination has no relay binding")) }
  if target.expires_ms <= now_ms { return Err(xerr.XnetError.Denied("destination binding expired")) }
  Ok(target)
}

## Fresh quota state, full at `now_ms`.
export pure quota(capacity: Int, per_second: Int, now_ms: Int) -> Result[Quota, Error] {
  if capacity < 1 or per_second < 1 { return Err(xerr.XnetError.Invalid("quota capacity and rate must be positive")) }
  Ok(Quota(capacity: capacity, per_second: per_second, available: capacity, updated_ms: now_ms))
}

## Charges `count` bytes against a quota at `now_ms`, refilling first. Charging
## more than is available is refused with `Denied` and leaves nothing consumed.
export pure charge(current: Quota, count: Int, now_ms: Int) -> Result[Quota, Error] {
  if count < 0 { return Err(xerr.XnetError.Invalid("quota charge is not negative")) }
  let elapsed = if now_ms > current.updated_ms { now_ms - current.updated_ms } else { 0 }
  let gained = elapsed * current.per_second / 1000
  let filled = if current.available + gained > current.capacity { current.capacity } else { current.available + gained }
  if count > filled { return Err(xerr.XnetError.Denied("relay quota exceeded")) }
  Ok(Quota(capacity: current.capacity, per_second: current.per_second, available: filled - count, updated_ms: now_ms))
}
