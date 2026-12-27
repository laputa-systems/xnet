##! ACL evaluation against the durable registry's devices and live leases.
##!
##! Every request is evaluated by `contracts/policy`: the authenticated `peer`
##! must own the claimed source address, the destination must resolve to one
##! active device, revoked or lease-expired devices are inactive and refused,
##! unmatched traffic is denied by default, and the stored rule order is
##! preserved so first-match evaluation is deterministic. Any error means deny.

use contracts.error as xerr
use contracts.policy as pol
use sqlite
use store.registry as reg

## Builds the policy device list from the registry. Revoked devices and devices
## whose lease has expired at `now_ms` are inactive.
export proc device_addresses(db: SqliteDb, now_ms: Int) -> Result[List[pol.DeviceAddress], Error] {
  guard now_ms >= 0 else { return Err(xerr.XnetError.Invalid("evaluation time is not negative")) }
  let entries = reg.device_leases(db)?
  var addresses: List[pol.DeviceAddress] = []
  for entry in entries {
    let active = entry.device.active and entry.device.revoked_at_ms == null and now_ms < entry.lease.expires_ms
    addresses = [@addresses, pol.DeviceAddress(
      device: entry.device.device, v4: entry.device.v4, v6: entry.device.v6, active: active,
    )]
  }
  Ok(addresses)
}

## Evaluates a supplied policy against the registry's devices at `now_ms`,
## validating the policy first.
export proc evaluate_policy(
  db: SqliteDb,
  policy: pol.Policy,
  request: pol.Request,
  now_ms: Int,
) -> Result[pol.Action, Error] {
  let devices = device_addresses(db, now_ms)?
  pol.evaluate(policy, request, devices)
}

## Evaluates the stored policy against the registry's devices at `now_ms`.
export proc evaluate(
  db: SqliteDb,
  request: pol.Request,
  now_ms: Int,
) -> Result[pol.Action, Error] {
  let policy = reg.get_policy(db)?
  let devices = device_addresses(db, now_ms)?
  pol.evaluate(policy, request, devices)
}

## Decides a request using a policy the caller validated once with
## `pol.validate_policy`, without revalidating the policy per packet.
export proc decide(
  db: SqliteDb,
  policy: pol.Policy,
  request: pol.Request,
  now_ms: Int,
) -> Result[pol.Action, Error] {
  let devices = device_addresses(db, now_ms)?
  pol.decide(policy, request, devices)
}
