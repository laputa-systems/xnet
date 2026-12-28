##! Controller enrollment, revocation, key rotation and peer-map issuance.
##!
##! Map snapshots and deltas are derived from the durable registry and always
##! validated through `contracts/control` (`validate_snapshot`, `apply`) so a
##! node accepts them only with a strictly newer generation and issue time,
##! inside the `MAX_LEASE_MS` window and the `MAX_SKEW_MS` clock-skew bound.
##! Key changes in a delta carry the continuity proof recorded at rotation, and
##! map expiry is bounded by the device's own lease, so a controller outage can
##! never extend authority beyond the lease.

use contracts.control as ctl
use contracts.error as xerr
use sqlite
use store.registry as reg

## A successful enrollment with the enrolling device's initial map snapshot.
export type Enrolled = {enrollment: ctl.Enrollment, map: ctl.Snapshot}

## Creates and stores a validated one-use invitation valid for `ttl_ms` from
## `now_ms`.
export proc issue_invitation(
  db: SqliteDb,
  id: Str,
  now_ms: Int,
  ttl_ms: Int,
  nonce: Bytes,
  controller: ctl.TrustAnchor,
) -> Result[ctl.Invitation, Error] {
  guard now_ms >= 0 else { return Err(xerr.XnetError.Invalid("invitation time is not negative")) }
  if ttl_ms <= 0 { return Err(xerr.XnetError.Invalid("invitation lifetime must be positive")) }
  if ttl_ms > ctl.MAX_INVITE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_INVITE_MS, received: ttl_ms))
  }
  let invitation = ctl.Invitation(
    id:, issued_ms: now_ms, expires_ms: now_ms + ttl_ms, used_by: null,
    controller:, nonce:,
  )
  let checked = ctl.validate_invitation(invitation)?
  reg.create_invitation(db, checked)?
  Ok(checked)
}

## Enrolls a device through a live one-use invitation and its nonce-bound
## enrollment proof, returning its initial map snapshot. Refusals leave the
## stored invitation unused.
export proc enroll(
  db: SqliteDb,
  invitation_id: Str,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  proof: Bytes,
  now_ms: Int,
  lease_expires_ms: Int,
  requested_v4: Str? = null,
  requested_v6: Str? = null,
) -> Result[Enrolled, Error] {
  let enrollment = reg.enroll_device(
    db, invitation_id, device, control_key, wg_key, binding, proof,
    now_ms, lease_expires_ms, requested_v4, requested_v6,
  )?
  let map = snapshot_for(db, device, now_ms, lease_expires_ms, now_ms)?
  let applied = ctl.apply(null, .Full(map), now_ms)?
  let _ = reg.save_served_map(db, device, applied, now_ms)?
  Ok(Enrolled(enrollment:, map:))
}

## Revokes a device permanently and bumps the map generation.
export proc revoke(db: SqliteDb, device: Str, now_ms: Int) -> Result[ctl.Device, Error] {
  reg.revoke_device(db, device, now_ms)
}

## Rotates both keys of an active device with its continuity proof and bumps the
## map generation.
export proc rotate(
  db: SqliteDb,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  proof: Bytes,
  now_ms: Int,
) -> Result[ctl.Rotation, Error] {
  reg.rotate_device(db, device, control_key, wg_key, binding, proof, now_ms)
}

## Renews a device's lease before it expires and bumps the map generation.
export proc renew(db: SqliteDb, device: Str, now_ms: Int, expires_ms: Int) -> Result[reg.Lease, Error] {
  reg.renew_lease(db, device, now_ms, expires_ms)
}

proc check_window(issued_ms: Int, expires_ms: Int, now_ms: Int) -> Result[Unit, Error] {
  guard now_ms >= 0 else { return Err(xerr.XnetError.Invalid("current time is not negative")) }
  guard issued_ms >= 0 else { return Err(xerr.XnetError.Invalid("issue time is not negative")) }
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
    return Err(xerr.XnetError.Expired(deadline_ms: expires_ms, now_ms:))
  }
  Ok(())
}

pure min_int(left: Int, right: Int) -> Int {
  if left < right { left } else { right }
}

pure peer_from(device: ctl.Device, expires_ms: Int) -> ctl.Peer {
  ctl.Peer(
    device: device.device, control_key: device.control_key, wg_key: device.wg_key,
    binding: device.binding, v4: device.v4, v6: device.v6, endpoints: [],
    expires_ms:,
  )
}

## Builds the complete map snapshot for one active, leased device at the
## registry's current generation. The self lease matches the snapshot lease,
## every peer lease is capped at the snapshot lease, and the map expiry may not
## exceed the self lease.
export proc snapshot_for(
  db: SqliteDb,
  self_name: Str,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Snapshot, Error] {
  let outer = db.in_transaction() ?? true
  if !outer { db.begin(.Deferred)? }
  defer {
    if !outer {
      if db.in_transaction() ?? false { let _ = db.rollback() }
    }
  }
  let snap = snapshot_for_read(db, self_name, issued_ms, expires_ms, now_ms)?
  if !outer { db.commit()? }
  Ok(snap)
}

proc snapshot_for_read(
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
    return Err(xerr.XnetError.Expired(deadline_ms: lease.expires_ms, now_ms:))
  }
  if expires_ms > lease.expires_ms {
    return Err(xerr.XnetError.Bounds(limit: lease.expires_ms, received: expires_ms))
  }
  let entries = reg.active_devices(db, now_ms)?
  var peers: List[ctl.Peer] = []
  for entry in entries {
    if entry.device.device != self_name {
      let peer_expires = min_int(entry.lease.expires_ms, expires_ms)
      if peer_expires > issued_ms {
        peers = [@peers, peer_from(entry.device, peer_expires)]
      }
    }
  }
  let snap = ctl.Snapshot(
    generation: reg.generation(db)?, issued_ms:, expires_ms:,
    self: peer_from(device, expires_ms), peers:,
  )
  Ok(ctl.validate_snapshot(snap)?)
}

## Builds the snapshot that completes a key rotation, carrying the stored
## continuity proof for the device's new keys so an existing map accepts it.
export proc rotated_snapshot_for(
  db: SqliteDb,
  self_name: Str,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Snapshot, Error] {
  let snap = snapshot_for(db, self_name, issued_ms, expires_ms, now_ms)?
  let stored = reg.rotation_proof(db, self_name, snap.self.control_key, snap.self.wg_key)?
  guard let proof = stored else {
    return Err(xerr.XnetError.Denied(f"no rotation continuity proof is stored for {self_name}"))
  }
  let update = ctl.PeerUpdate(peer: snap.self, continuity: proof)
  let checked = ctl.validate_snapshot(ctl.Snapshot(
    generation: snap.generation, issued_ms: snap.issued_ms, expires_ms: snap.expires_ms,
    self: snap.self, peers: snap.peers, continuity: [update],
  ))?
  let applied = ctl.apply(null, .Full(without_continuity(checked)), now_ms)?
  let _ = reg.save_served_map(db, self_name, applied, now_ms)?
  Ok(checked)
}

pure without_continuity(snapshot: ctl.Snapshot) -> ctl.Snapshot {
  ctl.Snapshot(
    generation: snapshot.generation, issued_ms: snapshot.issued_ms,
    expires_ms: snapshot.expires_ms, self: snapshot.self, peers: snapshot.peers,
    continuity: [],
  )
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
    guard same_endpoint(left.endpoints[index], right.endpoints[index]) else { return false }
  }
  true
}

# Builds the continuity proof chain from the node's base record to the target
# record in a snapshot, one entry per rotation, or refuses with an explicit
# re-enrollment recovery error when the retained chain cannot bridge them.
proc continuity_chain(
  db: SqliteDb,
  base_peer: ctl.Peer,
  target: ctl.Peer,
) -> Result[List[ctl.PeerUpdate], Error] {
  let steps_opt = reg.rotation_chain(
    db, target.device, base_peer.control_key, base_peer.wg_key,
    target.control_key, target.wg_key,
  )?
  guard let steps = steps_opt else {
    return Err(xerr.XnetError.Denied(
      f"map update requires re-enrollment: no key continuity from the node's base map for {target.device}",
    ))
  }
  if steps.is_empty() { return Ok([]) }
  var updates: List[ctl.PeerUpdate] = []
  var index = 0
  while index < steps.len() {
    let step = steps[index]
    if index + 1 == steps.len() {
      if step.control_key != target.control_key or step.wg_key != target.wg_key {
        return Err(xerr.XnetError.Denied(
          f"map update requires re-enrollment: rotation chain for {target.device} does not reach its keys",
        ))
      }
      updates = [@updates, ctl.PeerUpdate(peer: target, continuity: step.proof)]
    } else {
      let next = steps[index + 1]
      let peer = ctl.Peer(
        device: target.device, control_key: step.control_key, wg_key: step.wg_key,
        binding: next.old_binding, v4: target.v4, v6: target.v6,
        endpoints: target.endpoints, expires_ms: target.expires_ms,
      )
      updates = [@updates, ctl.PeerUpdate(peer:, continuity: step.proof)]
    }
    index += 1
  }
  Ok(updates)
}

proc continuity_for(
  db: SqliteDb,
  base: ctl.PeerMap,
  snap: ctl.Snapshot,
) -> Result[List[ctl.PeerUpdate], Error] {
  var updates: List[ctl.PeerUpdate] = []
  if snap.self.control_key != base.self.control_key or snap.self.wg_key != base.self.wg_key {
    let chain = continuity_chain(db, base.self, snap.self)?
    for entry in chain { updates = [@updates, entry] }
  }
  for peer in snap.peers {
    guard let previous = base.peers.get(peer.device) else { continue }
    if peer.control_key != previous.control_key or peer.wg_key != previous.wg_key {
      let chain = continuity_chain(db, previous, peer)?
      for entry in chain { updates = [@updates, entry] }
    }
  }
  Ok(updates)
}

proc full_snapshot_for_base(
  db: SqliteDb,
  base: ctl.PeerMap,
  snap: ctl.Snapshot,
) -> Result[ctl.Snapshot, Error] {
  let updates = continuity_for(db, base, snap)?
  if updates.len() > ctl.MAX_PEERS + 1 {
    return Err(xerr.XnetError.Denied(
      "map update requires re-enrollment: continuity chain exceeds the snapshot bound",
    ))
  }
  ctl.validate_snapshot(ctl.Snapshot(
    generation: snap.generation, issued_ms: snap.issued_ms, expires_ms: snap.expires_ms,
    self: snap.self, peers: snap.peers, continuity: updates,
  ))
}

proc update_for_inner(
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
  let full_snap = full_snapshot_for_base(db, base, snap)?
  let full: ctl.Update = .Full(full_snap)
  if !same_peer(base.self, snap.self) or snap.generation != base.generation + 1 or issued_ms < base.issued_ms {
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
  var changed: List[ctl.PeerUpdate] = []
  for peer in snap.peers {
    if !(peer.device in old_peers) {
      added = [@added, peer]
    } else {
      let existing = old_peers.get(peer.device)?
      if !same_peer(existing, peer) {
        var continuity: Bytes? = null
        if existing.control_key != peer.control_key or existing.wg_key != peer.wg_key {
          let stored = reg.rotation_proof(db, peer.device, peer.control_key, peer.wg_key)?
          guard let proof = stored else {
            let _ = ctl.apply(base, full, now_ms)?
            let update: ctl.Update? = full
            return Ok(update)
          }
          continuity = proof
        }
        changed = [@changed, ctl.PeerUpdate(peer: peer, continuity: continuity)]
      }
    }
  }
  let delta = ctl.Delta(
    generation: snap.generation, base: base.generation, issued_ms:, expires_ms:,
    added:, removed:, changed:,
  )
  match ctl.apply(base, .Incremental(delta), now_ms) {
    Ok(_) => {
      let update: ctl.Update? = .Incremental(delta)
      Ok(update)
    }
    Err(_) => {
      let _ = ctl.apply(base, full, now_ms)?
      let update: ctl.Update? = full
      Ok(update)
    }
  }
}

pure applied_map(
  base: ctl.PeerMap?,
  update: ctl.Update,
  now_ms: Int,
) -> Result[ctl.PeerMap, Error] {
  match update {
    ctl.Full(snapshot) => ctl.apply(null, .Full(without_continuity(snapshot)), now_ms)
    ctl.Incremental(delta) => ctl.apply(base, .Incremental(delta), now_ms)
  }
}

## Issues the next map update for a device relative to `current`, or `null`
## when the node already holds the registry's current generation. A delta is
## emitted only when the base is exactly the previous generation, the device's
## own record is unchanged and every key change carries a stored continuity
## proof; otherwise a full snapshot replaces state and carries the continuity
## chain for every key that differs from the base map. The map the node will
## hold after applying the update is recorded in the registry's bounded
## per-device served-map history so a controller restart or a lost response
## still has the node's exact base map for continuity.
##
## Recovery contract: when no retained chain bridges the node's base keys to a
## peer's current keys (a peer revoked and re-enrolled while the node was
## offline, or more than MAX_CONTINUITY_CHAIN rotations), update_for refuses
## with Denied "map update requires re-enrollment". The operator recovers by
## revoking and re-enrolling the stale node itself: it receives fresh keys and
## applies its new initial snapshot from null.
export proc update_for(
  db: SqliteDb,
  self_name: Str,
  current: ctl.PeerMap?,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Update?, Error] {
  let outer = db.in_transaction() ?? true
  if !outer { db.begin(.Immediate)? }
  defer {
    if !outer {
      if db.in_transaction() ?? false { let _ = db.rollback() }
    }
  }
  let outcome = update_for_inner(db, self_name, current, issued_ms, expires_ms, now_ms)
  match outcome {
    Ok(value) => {
      if let actual = value {
        let next = applied_map(current, actual, now_ms)?
        let _ = reg.save_served_map(db, self_name, next, now_ms)?
      } else if let base = current {
        let _ = reg.save_served_map(db, self_name, base, now_ms)?
      }
      if !outer { db.commit()? }
      Ok(value)
    }
    Err(failure) => Err(failure),
  }
}
