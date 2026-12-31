##! Relay admission, peer binding, opaque routing and token-bucket quotas.
##!
##! A relay admits a device only with a controller-issued, single-use, expiring
##! grant bound to its own relay identity; binds one transport endpoint per
##! device with relay-assigned timestamps; forwards opaque WireGuard payloads
##! between authenticated bindings without parsing or decrypting them; and
##! charges every forwarded byte against a bounded quota that never refills
##! when time moves backwards.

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

## Most consumed grant nonces one relay remembers at once.
export const MAX_USED_NONCES = 8192

## Longest a relay grant stays valid, in milliseconds.
export const GRANT_MAX_MS = 3600000

## Bytes of a relay grant tag (HMAC-SHA256).
export const TAG_BYTES = 32

## Bytes of a grant nonce.
export const NONCE_BYTES = 16

## Most bytes a quota may hold or refill per second.
export const MAX_QUOTA = 1073741824

## A device admitted by a relay grant.
export type Grant = {device: Str, relay: Str, issued_ms: Int, expires_ms: Int, nonce: Bytes}

## One device's current transport endpoint at the relay. Timestamps are assigned
## by the relay's `bind`, never by the client.
export type Binding = {device: Str, endpoint: ctl.Endpoint, bound_ms: Int, last_rx_ms: Int, expires_ms: Int}

## The relay's active bindings and consumed grant nonces, keyed by device name
## and nonce hex respectively with the nonce's expiry time as the value.
export type RelayTable = {bindings: Map[Binding], nonces: Map[Int]}

## Token-bucket quota state for one relay client.
export type Quota = {capacity: Int, per_second: Int, available: Int, updated_ms: Int}

## Issues a controller-signed relay grant for `device` at `relay`, valid in
## `[issued_ms, expires_ms)`, carrying a fresh nonce. A grant is single-use and
## bound to one relay identity.
export pure issue_grant(key: Bytes, relay: Str, device: Str, nonce: Bytes, issued_ms: Int, expires_ms: Int) -> Result[Bytes, Error] {
  let _ = id.key_bytes(key)?
  guard id.name_ok(relay) else { return Err(xerr.XnetError.Invalid(f"invalid relay name {relay}")) }
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  if nonce.len() != NONCE_BYTES { return Err(xerr.XnetError.Invalid(f"a grant nonce is {NONCE_BYTES} bytes")) }
  let _ = grant_window(issued_ms, expires_ms)?
  let version = bytes.from_ints([1])?
  let issued = bytes.pack_be(issued_ms, 8)?
  let expires = bytes.pack_be(expires_ms, 8)?
  let relay_bytes = bytes.from_text(relay)
  let device_bytes = bytes.from_text(device)
  let body = bytes.concat([
    version, issued, expires, nonce, bytes.from_ints([relay_bytes.len()])?, relay_bytes,
    bytes.from_ints([device_bytes.len()])?, device_bytes,
  ])
  let digest = crypto.hmac_sha256(key, body)?
  let tag = digest.base64().base64_decode()?
  Ok(bytes.concat([body, tag]))
}

pure grant_window(issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  if issued_ms < 0 { return Err(xerr.XnetError.Invalid("a grant issue time is not negative")) }
  if expires_ms <= issued_ms { return Err(xerr.XnetError.Invalid("a relay grant must expire after it is issued")) }
  if expires_ms - issued_ms > GRANT_MAX_MS {
    return Err(xerr.XnetError.Bounds(limit: GRANT_MAX_MS, received: expires_ms - issued_ms))
  }
  Ok(())
}

## Verifies a relay grant for `relay` at `now_ms` and returns its device, window
## and nonce. Grants for another relay, tampered grants, grants outside their
## window and grants issued in the future are refused.
export pure admit_grant(key: Bytes, relay: Str, token: Bytes, now_ms: Int) -> Result[Grant, Error] {
  let _ = id.key_bytes(key)?
  guard id.name_ok(relay) else { return Err(xerr.XnetError.Invalid(f"invalid relay name {relay}")) }
  if token.len() < 1 + 8 + 8 + NONCE_BYTES + 2 + TAG_BYTES {
    return Err(xerr.XnetError.Invalid("relay grant is shorter than its header"))
  }
  let version = token.byte_at(0) ?? 0
  if version != 1 { return Err(xerr.XnetError.Unsupported(f"relay grant version {version}")) }
  let issued_ms = bytes.unpack_be(token, 8, 1)?
  let expires_ms = bytes.unpack_be(token, 8, 9)?
  let _ = grant_window(issued_ms, expires_ms)?
  if issued_ms > now_ms + ctl.MAX_SKEW_MS {
    return Err(xerr.XnetError.Invalid("relay grant is issued in the future"))
  }
  let nonce = token.slice(17, NONCE_BYTES)
  let relay_at = 17 + NONCE_BYTES
  let relay_len = token.byte_at(relay_at) ?? 0
  let device_len_at = relay_at + 1 + relay_len
  if token.len() < device_len_at + 1 + TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant is shorter than its header")) }
  let device_len = token.byte_at(device_len_at) ?? 0
  if relay_len == 0 or relay_len > id.NAME_BYTES or device_len == 0 or device_len > id.NAME_BYTES {
    return Err(xerr.XnetError.Invalid("relay grant names are malformed"))
  }
  let body_len = device_len_at + 1 + device_len
  if token.len() != body_len + TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant length does not match its header")) }
  let body = token.slice(0, body_len)
  let tag = token.slice(body_len, TAG_BYTES)
  guard crypto.hmac_sha256_verify(key, body, tag)? else { return Err(xerr.XnetError.Denied("relay grant signature does not verify")) }
  let offered_relay = token.slice(relay_at + 1, relay_len).utf8()?
  let device = token.slice(device_len_at + 1, device_len).utf8()?
  guard id.name_ok(offered_relay) and id.name_ok(device) else { return Err(xerr.XnetError.Invalid("relay grant names are malformed")) }
  if offered_relay != relay { return Err(xerr.XnetError.Denied("relay grant is for another relay")) }
  if now_ms >= expires_ms { return Err(xerr.XnetError.Expired(deadline_ms: expires_ms, now_ms: now_ms)) }
  Ok(Grant(device: device, relay: offered_relay, issued_ms: issued_ms, expires_ms: expires_ms, nonce: nonce))
}

## The empty relay table.
export pure empty_table() -> RelayTable { RelayTable(bindings: {}, nonces: {}) }

## Checks one stored binding: known device, valid endpoint, timestamps not in
## the future, and a lifetime within `MAX_BINDING_MS`.
export pure validate_binding(binding: Binding, now_ms: Int) -> Result[Binding, Error] {
  guard id.name_ok(binding.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {binding.device}")) }
  guard id.endpoint_ok(binding.endpoint.address, binding.endpoint.port, binding.endpoint.family) else {
    return Err(xerr.XnetError.Invalid("invalid binding endpoint"))
  }
  if binding.bound_ms < 0 or binding.bound_ms > now_ms { return Err(xerr.XnetError.Invalid("a binding cannot be created in the future")) }
  if binding.expires_ms <= binding.bound_ms { return Err(xerr.XnetError.Invalid("a binding must expire after it is bound")) }
  if binding.expires_ms - binding.bound_ms > MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_BINDING_MS, received: binding.expires_ms - binding.bound_ms))
  }
  if binding.expires_ms <= now_ms { return Err(xerr.XnetError.Expired(deadline_ms: binding.expires_ms, now_ms: now_ms)) }
  Ok(binding)
}

## Admits a grant and binds (or rebinds) one device endpoint. The grant must
## verify for this relay, be unused, and the requested lifetime must be within
## `MAX_BINDING_MS`; the relay assigns `bound_ms` and `expires_ms` itself. A
## consumed grant nonce is remembered until its grant expires, so a stolen token
## cannot bind or rebind a second time. Expired bindings are pruned on each
## bind; consumed nonces are bounded by `MAX_USED_NONCES` and pruned only when
## that cap is reached, so a new admission is refused until an entry expires.
export pure bind(table: RelayTable, key: Bytes, relay: Str, token: Bytes, endpoint: ctl.Endpoint, lifetime_ms: Int, now_ms: Int) -> Result[RelayTable, Error] {
  let grant = admit_grant(key, relay, token, now_ms)?
  let _ = ctl.validate_endpoint(endpoint)?
  if lifetime_ms < 1 or lifetime_ms > MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_BINDING_MS, received: lifetime_ms))
  }
  let grant_nonce = grant.nonce.hex()
  if grant_nonce in table.nonces { return Err(xerr.XnetError.Denied("relay grant was already used")) }
  var bindings: Map[Binding] = {}
  for {key: device_name, value} in table.bindings {
    if value.expires_ms > now_ms { bindings[device_name] = value }
  }
  if !(grant.device in bindings) and bindings.len() >= MAX_BINDINGS {
    return Err(xerr.XnetError.Bounds(limit: MAX_BINDINGS, received: bindings.len() + 1))
  }
  var nonces: Map[Int] = table.nonces
  if nonces.len() >= MAX_USED_NONCES {
    var pruned_nonces: Map[Int] = {}
    for {key: nonce_name, value} in nonces {
      if value > now_ms { pruned_nonces[nonce_name] = value }
    }
    nonces = pruned_nonces
    if nonces.len() >= MAX_USED_NONCES {
      return Err(xerr.XnetError.Bounds(limit: MAX_USED_NONCES, received: nonces.len() + 1))
    }
  }
  nonces[grant_nonce] = grant.expires_ms
  let fresh = Binding(device: grant.device, endpoint: endpoint, bound_ms: now_ms, last_rx_ms: now_ms, expires_ms: now_ms + lifetime_ms)
  bindings[grant.device] = fresh
  Ok(RelayTable(bindings: bindings, nonces: nonces))
}

## Removes one device's binding; consumed grant nonces stay remembered.
export pure unbind(table: RelayTable, device: Str) -> RelayTable {
  RelayTable(bindings: table.bindings.remove(device), nonces: table.nonces)
}

## Why a route check refused an opaque payload: the payload bound, the
## sender's own binding, or the destination's binding. Destination variants
## tell a relay that the sender's session is still valid.
export error RouteError = PayloadTooLarge(limit: Int, received: Int) | SenderUnbound | SenderExpired | DestinationUnbound | DestinationExpired

## Resolves an active destination binding for an opaque payload. `from` is the
## relay's authenticated connection identity established by `bind` (never a
## value taken from the payload); `to` is the destination device named by the
## frame. The relay checks size, both bindings and expiry, and never parses or
## decrypts the payload.
export pure route(table: RelayTable, from: Str, to: Str, payload: Bytes, now_ms: Int) -> Result[Binding, RouteError] {
  if payload.len() > wire.RELAY_BYTES {
    return Err(RouteError.PayloadTooLarge(limit: wire.RELAY_BYTES, received: payload.len()))
  }
  guard let source = table.bindings.get(from) else { return Err(RouteError.SenderUnbound()) }
  if source.bound_ms > now_ms or source.expires_ms <= now_ms { return Err(RouteError.SenderExpired()) }
  guard let target = table.bindings.get(to) else { return Err(RouteError.DestinationUnbound()) }
  if target.bound_ms > now_ms or target.expires_ms <= now_ms { return Err(RouteError.DestinationExpired()) }
  Ok(target)
}

## Whether a route failure is only the destination binding being absent or
## expired. The sender's own binding is valid in that case, so a relay can
## report the rejection without tearing the sender's session down.
export pure route_destination_unavailable(failure: Error) -> Bool {
  match failure {
    RouteError.DestinationUnbound => true
    RouteError.DestinationExpired => true
    else => false
  }
}

## Fresh quota state, full at `now_ms`.
export pure quota(capacity: Int, per_second: Int, now_ms: Int) -> Result[Quota, Error] {
  if capacity < 1 or capacity > MAX_QUOTA { return Err(xerr.XnetError.Bounds(limit: MAX_QUOTA, received: capacity)) }
  if per_second < 1 or per_second > MAX_QUOTA { return Err(xerr.XnetError.Bounds(limit: MAX_QUOTA, received: per_second)) }
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("a quota time is not negative")) }
  Ok(Quota(capacity: capacity, per_second: per_second, available: capacity, updated_ms: now_ms))
}

## Charges `count` bytes against a quota at `now_ms`, refilling first. Time
## moving backwards is refused; refill time is capped so the arithmetic cannot
## overflow; charging more than is available is refused and consumes nothing.
export pure charge(current: Quota, count: Int, now_ms: Int) -> Result[Quota, Error] {
  if count < 0 { return Err(xerr.XnetError.Invalid("quota charge is not negative")) }
  if now_ms < current.updated_ms {
    return Err(xerr.XnetError.Invalid("a quota cannot move backwards in time"))
  }
  let raw_elapsed = now_ms - current.updated_ms
  let full_ms = current.capacity * 1000 / current.per_second + 1
  let elapsed = if raw_elapsed > full_ms { full_ms } else { raw_elapsed }
  let gained = elapsed * current.per_second / 1000
  let filled = if current.available + gained > current.capacity { current.capacity } else { current.available + gained }
  if count > filled { return Err(xerr.XnetError.Denied("relay quota exceeded")) }
  Ok(Quota(capacity: current.capacity, per_second: current.per_second, available: filled - count, updated_ms: now_ms))
}
