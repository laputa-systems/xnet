##! Controller enrollment, revocation, key rotation and peer-map issuance.
##!
##! Map snapshots and deltas are derived from the durable registry and always
##! validated through `contracts/control` (`validate_snapshot`, `apply`) so a
##! node accepts them only with a strictly newer generation, inside the
##! `MAX_LEASE_MS` window and the `MAX_SKEW_MS` clock-skew bound. Map expiry is
##! bounded by the device's own lease, so a controller outage can never extend
##! authority beyond the lease.

use contracts.control as ctl
use contracts.error as xerr
use sqlite
use store.registry as reg

## A successful enrollment with the enrolling device's initial map snapshot.
export type Enrolled = {enrollment: ctl.Enrollment, map: ctl.Snapshot}

## Creates and stores a one-use invitation valid for `ttl_ms` from `now_ms`.
export proc issue_invitation(db: SqliteDb, id: Str, now_ms: Int, ttl_ms: Int) -> Result[ctl.Invitation, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("invitation time is not negative")) }
  if ttl_ms <= 0 { return Err(xerr.XnetError.Invalid("invitation lifetime must be positive")) }
  if ttl_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: ttl_ms))
  }
  let invitation = ctl.Invitation(id: id, issued_ms: now_ms, expires_ms: now_ms + ttl_ms, used_by: null)
  reg.create_invitation(db, invitation)?
  Ok(invitation)
}

## Enrolls a device through a live one-use invitation and returns its initial
## map snapshot. Refusals leave the stored invitation unused.
export proc enroll(
  db: SqliteDb,
  invitation_id: Str,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  now_ms: Int,
  lease_expires_ms: Int,
  requested_v4: Str? = null,
  requested_v6: Str? = null,
) -> Result[Enrolled, Error] {
  let found = reg.get_invitation(db, invitation_id)?
  guard let invitation = found else {
    return Err(xerr.XnetError.Invalid(f"unknown invitation {invitation_id}"))
  }
  if invitation.used_by != null { return Err(xerr.XnetError.Denied("invitation was already used")) }
  if now_ms >= invitation.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: invitation.expires_ms, now_ms: now_ms))
  }
  if !ctl.invitation_live(invitation, now_ms) {
    return Err(xerr.XnetError.Invalid("invitation issue time is too far in the future"))
  }
  let enrollment = reg.enroll_device(
    db, invitation_id, device, control_key, wg_key, binding,
    now_ms, lease_expires_ms, requested_v4, requested_v6,
  )?
  let map = snapshot_for(db, device, now_ms, lease_expires_ms, now_ms)?
  Ok(Enrolled(enrollment: enrollment, map: map))
}

## Revokes a device permanently and bumps the map generation.
export proc revoke(db: SqliteDb, device: Str, now_ms: Int) -> Result[ctl.Device, Error] {
  reg.revoke_device(db, device, now_ms)
}

## Rotates both keys of an active device and bumps the map generation.
export proc rotate(
  db: SqliteDb,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  now_ms: Int,
) -> Result[ctl.Rotation, Error] {
  reg.rotate_device(db, device, control_key, wg_key, binding, now_ms)
}

## Renews a device's lease before it expires and bumps the map generation.
export proc renew(db: SqliteDb, device: Str, now_ms: Int, expires_ms: Int) -> Result[reg.Lease, Error] {
  reg.renew_lease(db, device, now_ms, expires_ms)
}

proc check_window(issued_ms: Int, expires_ms: Int, now_ms: Int) -> Result[Unit, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("current time is not negative")) }
  if issued_ms < 0 { return Err(xerr.XnetError.Invalid("issue time is not negative")) }
  if expires_ms <= issued_ms {
    return Err(xerr.XnetError.Invalid("a map must expire after it is issued"))
  }
  if expires_ms - issued_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: expires_ms - issued_ms))
  }
  if issued_ms > now_ms + ctl.MAX_SKEW_MS {
    return Err(xerr.XnetError.Invalid(f"issue time {issued_ms} is more than {ctl.MAX_SKEW_MS} ms ahead of {now_ms}"))
  }
  if now_ms >= expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: expires_ms, now_ms: now_ms))
  }
  Ok(())
}

pure peer_from(device: ctl.Device, lease: reg.Lease) -> ctl.Peer {
  ctl.Peer(
    device: device.device, control_key: device.control_key, wg_key: device.wg_key,
    binding: device.binding, v4: device.v4, v6: device.v6, endpoints: [],
    expires_ms: lease.expires_ms,
  )
}

## Builds the complete map snapshot for one active, leased device at the
## registry's current generation. The map expiry may not exceed the device's
## lease expiry and the issue time must stay within the accepted skew.
export proc snapshot_for(
  db: SqliteDb,
  self_name: Str,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Snapshot, Error] {
  check_window(issued_ms, expires_ms, now_ms)?
  let found_device = reg.get_device(db, self_name)?
  guard let device = found_device else {
    return Err(xerr.XnetError.Invalid(f"unknown device {self_name}"))
  }
  if !device.active or device.revoked_at_ms != null {
    return Err(xerr.XnetError.Denied(f"device {self_name} is revoked"))
  }
  let found_lease = reg.get_lease(db, self_name)?
  guard let lease = found_lease else {
    return Err(xerr.XnetError.Invalid(f"device {self_name} has no lease"))
  }
  if now_ms >= lease.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: lease.expires_ms, now_ms: now_ms))
  }
  if expires_ms > lease.expires_ms {
    return Err(xerr.XnetError.Bounds(limit: lease.expires_ms, received: expires_ms))
  }
  let entries = reg.active_devices(db, now_ms)?
  var peers: List[ctl.Peer] = []
  for entry in entries {
    if entry.device.device != self_name {
      peers = [@peers, peer_from(entry.device, entry.lease)]
    }
  }
  let snap = ctl.Snapshot(
    generation: reg.generation(db)?, issued_ms: issued_ms, expires_ms: expires_ms,
    self: peer_from(device, lease), peers: peers,
  )
  Ok(ctl.validate_snapshot(snap)?)
}

pure same_endpoint(left: ctl.Endpoint, right: ctl.Endpoint) -> Bool {
  left.address == right.address and left.port == right.port and left.family == right.family
}

pure same_peer(left: ctl.Peer, right: ctl.Peer) -> Bool {
  if left.device != right.device or left.control_key != right.control_key or left.wg_key != right.wg_key {
    return false
  }
  if left.binding != right.binding or left.v4 != right.v4 or left.v6 != right.v6 {
    return false
  }
  if left.expires_ms != right.expires_ms or left.endpoints.len() != right.endpoints.len() {
    return false
  }
  for index in range(left.endpoints.len()) {
    if !same_endpoint(left.endpoints[index], right.endpoints[index]) { return false }
  }
  true
}

## Issues the next map update for a device relative to `current`, or `null`
## when the node already holds the registry's current generation. A delta is
## emitted only when the base is exactly the previous generation and the
## device's own record is unchanged; otherwise a full snapshot replaces state.
export proc update_for(
  db: SqliteDb,
  self_name: Str,
  current: ctl.PeerMap?,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Update?, Error] {
  guard let base = current else {
    let snap = snapshot_for(db, self_name, issued_ms, expires_ms, now_ms)?
    let _ = ctl.apply(null, .Full(snap), now_ms)?
    let update: ctl.Update? = .Full(snap)
    return Ok(update)
  }
  if base.self.device != self_name {
    return Err(xerr.XnetError.Invalid(f"map belongs to device {base.self.device}"))
  }
  let generation = reg.generation(db)?
  if base.generation > generation {
    return Err(xerr.XnetError.Denied("node map generation is ahead of the controller"))
  }
  if base.generation == generation {
    let update: ctl.Update? = null
    return Ok(update)
  }
  let snap = snapshot_for(db, self_name, issued_ms, expires_ms, now_ms)?
  let full: ctl.Update = .Full(snap)
  if !same_peer(base.self, snap.self) or snap.generation != base.generation + 1 {
    let _ = ctl.apply(base, full, now_ms)?
    let update: ctl.Update? = full
    return Ok(update)
  }
  var old_peers: Map[ctl.Peer] = {}
  for {key, value} in base.peers { old_peers[key] = value }
  var desired: Map[ctl.Peer] = {}
  for peer in snap.peers { desired[peer.device] = peer }
  var removed: List[Str] = []
  for key in old_peers.keys() {
    if !(key in desired) { removed = [@removed, key] }
  }
  var added: List[ctl.Peer] = []
  var changed: List[ctl.Peer] = []
  for peer in snap.peers {
    if !(peer.device in old_peers) {
      added = [@added, peer]
    } else {
      let existing = old_peers.get(peer.device)?
      if !same_peer(existing, peer) {
        changed = [@changed, peer]
      }
    }
  }
  let delta = ctl.Delta(
    generation: snap.generation, base: base.generation, issued_ms: issued_ms,
    expires_ms: expires_ms, added: added, removed: removed, changed: changed,
  )
  let _ = ctl.apply(base, .Incremental(delta), now_ms)?
  let update: ctl.Update? = .Incremental(delta)
  Ok(update)
}
