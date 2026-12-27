##! Pure relay admission, binding, opaque routing and quota accounting.
##!
##! Every rule delegates to `contracts.relay`: grant admission, single-use nonce
##! binding with relay-assigned timestamps, opaque routing and token-bucket
##! charges for payload bytes forwarded to another bound device.

use contracts.control as ctl
use contracts.relay as relay
use relay.frames as frames

## Per-frame quota overhead charged on top of payload bytes, covering the
## delivery frame's header and framing so tiny payload floods are metered at a
## bounded multiple of their bytes.
export const CHARGE_OVERHEAD = 16

## Relay state: the active binding table, per-device quotas and quota policy.
export type Core = {
  table: relay.RelayTable,
  quotas: Map[relay.Quota],
  capacity: Int,
  per_second: Int,
  forwarded_bytes: Int,
}

## Result of admitting and binding one device.
export type Admitted = {core: Core, grant: relay.Grant, binding: relay.Binding}

## Result of routing one opaque payload.
export type Forwarded = {core: Core, target: relay.Binding, deliver: Bytes, charged: Int}

## An empty relay state with the given per-client token bucket policy.
export pure open(capacity: Int, per_second: Int) -> Result[Core, Error] {
  let _ = relay.quota(capacity, per_second, 0)?
  Ok(Core(table: relay.empty_table(), quotas: {}, capacity:, per_second:, forwarded_bytes: 0))
}

## Verifies a controller grant for `relay_name`, consumes its single-use nonce
## and binds the device endpoint, capping the binding at the grant expiry and
## `MAX_BINDING_MS`.
export pure admit(core: Core, key: Bytes, relay_name: Str, token: Bytes, endpoint: ctl.Endpoint, now_ms: Int) -> Result[Admitted, Error] {
  admit_for(core, key, relay_name, token, endpoint, relay.MAX_BINDING_MS, now_ms)
}

## Like `admit` but caps the binding lifetime at `binding_ms` as well, so a
## relay can rotate bindings sooner than `MAX_BINDING_MS` requires.
export pure admit_for(core: Core, key: Bytes, relay_name: Str, token: Bytes, endpoint: ctl.Endpoint, binding_ms: Int, now_ms: Int) -> Result[Admitted, Error] {
  let grant = relay.admit_grant(key, relay_name, token, now_ms)?
  var lifetime = grant.expires_ms - now_ms
  if lifetime > binding_ms { lifetime = binding_ms }
  if lifetime > relay.MAX_BINDING_MS { lifetime = relay.MAX_BINDING_MS }
  let table = relay.bind(core.table, key, relay_name, token, endpoint, lifetime, now_ms)?
  let binding = table.bindings.get(grant.device)?
  let next = Core(
    table:,
    quotas: core.quotas,
    capacity: core.capacity,
    per_second: core.per_second,
    forwarded_bytes: core.forwarded_bytes,
  )
  Ok(Admitted(core: next, grant:, binding:))
}

## Routes opaque payload bytes from one bound device to another and charges the
## sender's quota for the payload bytes plus `CHARGE_OVERHEAD` per frame.
export pure forward(core: Core, from: Str, to: Str, payload: Bytes, now_ms: Int) -> Result[Forwarded, Error] {
  let target = relay.route(core.table, from, to, payload, now_ms)?
  let current = match core.quotas.get(from) {
    Ok(quota) => quota
    Err(_) => relay.quota(core.capacity, core.per_second, now_ms)?
  }
  let charged = payload.len() + CHARGE_OVERHEAD
  let quota = relay.charge(current, charged, now_ms)?
  var quotas = core.quotas
  quotas[from] = quota
  let deliver = frames.deliver_frame(from, to, payload)?
  let next = Core(
    table: core.table,
    quotas:,
    capacity: core.capacity,
    per_second: core.per_second,
    forwarded_bytes: core.forwarded_bytes + charged,
  )
  Ok(Forwarded(core: next, target:, deliver:, charged:))
}

## Removes a disconnected device's binding while keeping its quota state and the
## relay's consumed grant nonces.
export pure disconnect(core: Core, device: Str) -> Core {
  Core(
    table: relay.unbind(core.table, device),
    quotas: core.quotas,
    capacity: core.capacity,
    per_second: core.per_second,
    forwarded_bytes: core.forwarded_bytes,
  )
}
