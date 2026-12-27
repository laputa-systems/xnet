##! Versioned peer-map snapshots and deltas, device registry transitions and
##! bounded expiry rules for the controller contract.
##!
##! Map updates carry a monotonically increasing generation. A snapshot replaces
##! any earlier state; a delta applies only to its exact base generation. Every
##! snapshot, delta and lease has an explicit expiry so a controller outage can
##! never extend authority indefinitely.

use bytes
use contracts.error as xerr
use contracts.identity as id
use crypto

## Most peers one map snapshot may carry, excluding self.
export const MAX_PEERS = 4096

## Longest time between issue and expiry of a map, delta or lease, in milliseconds.
export const MAX_LEASE_MS = 86400000

## Most clock skew accepted for an issue time in the future, in milliseconds.
export const MAX_SKEW_MS = 300000

## Longest a relay admission token may stay valid, in milliseconds.
export const MAX_TOKEN_MS = 3600000

## Size in bytes of an Ed25519 signature binding a WireGuard key to a device's control key.
export const BINDING_BYTES = 64

## A UDP endpoint advertised for a peer.
export type Endpoint = {address: Str, port: Int, family: id.IpFamily}

## One peer as the controller publishes it. `control_key` authenticates the
## device on the control channel; `wg_key` is its WireGuard public key; `binding`
## is the device's Ed25519 signature over `binding_message(device, wg_key)`, so a
## compromised controller cannot substitute a WireGuard key without the device's
## control private key.
export type Peer = {
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  v4: Str,
  v6: Str,
  endpoints: List[Endpoint],
  expires_ms: Int,
}

## A complete map for one device, including its own record.
export type Snapshot = {
  generation: Int,
  issued_ms: Int,
  expires_ms: Int,
  self: Peer,
  peers: List[Peer],
}

## An incremental map change that applies only at `base` and yields `generation = base + 1`.
export type Delta = {
  generation: Int,
  base: Int,
  issued_ms: Int,
  expires_ms: Int,
  added: List[Peer],
  removed: List[Str],
  changed: List[Peer],
}

## One map update received from the controller.
export enum Update { Full(Snapshot), Incremental(Delta) }

## The map a node currently holds.
export type PeerMap = {
  generation: Int,
  issued_ms: Int,
  expires_ms: Int,
  self: Peer,
  peers: Map[Peer],
}

## One-use, expiring enrollment invitation held by the controller.
export type Invitation = {id: Str, issued_ms: Int, expires_ms: Int, used_by: Str?}

## A registered device. Revocation is permanent until explicit re-enrollment.
export type Device = {
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  v4: Str,
  v6: Str,
  active: Bool,
  revoked_at_ms: Int?,
}

## Result of a successful enrollment: the consumed invitation and the device.
export type Enrollment = {invitation: Invitation, device: Device}

## Result of a successful key rotation.
export type Rotation = {device: Device, retired_wg_key: Bytes}

## Canonical bytes a device signs with its control key to bind one WireGuard key:
## the ASCII label `xnet-wg-binding-v1`, a zero byte, the device name, a zero byte,
## then the 32-byte WireGuard public key.
export pure binding_message(device: Str, wg_key: Bytes) -> Result[Bytes, Error] {
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let _ = id.key_bytes(wg_key)?
  Ok(bytes.concat([
    bytes.from_text("xnet-wg-binding-v1"), bytes.from_ints([0])?, bytes.from_text(device),
    bytes.from_ints([0])?, wg_key,
  ]))
}

## Verifies a WireGuard-key binding against the device's control public key.
export pure verify_binding(control_key: Bytes, device: Str, wg_key: Bytes, binding: Bytes) -> Result[Bool, Error] {
  let _ = id.key_bytes(control_key)?
  if binding.len() != BINDING_BYTES { return Err(xerr.XnetError.Invalid(f"binding has {binding.len()} bytes, expected {BINDING_BYTES}")) }
  let message = binding_message(device, wg_key)?
  crypto.ed25519_verify(message, control_key, binding)
}

## Checks one peer record: names, keys, binding, addresses, endpoints and expiry.
export pure validate_peer(peer: Peer) -> Result[Peer, Error] {
  guard id.name_ok(peer.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {peer.device}")) }
  let control = id.key_bytes(peer.control_key)?
  let wire = id.key_bytes(peer.wg_key)?
  if control == wire { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  guard verify_binding(control, peer.device, wire, peer.binding)? else {
    return Err(xerr.XnetError.Denied(f"peer {peer.device} has no valid WireGuard-key binding"))
  }
  guard id.ipv4_ok(peer.v4) else { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {peer.v4}")) }
  guard id.ipv6_ok(peer.v6) else { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {peer.v6}")) }
  if peer.endpoints.len() > 16 { return Err(xerr.XnetError.Bounds(limit: 16, received: peer.endpoints.len())) }
  for endpoint in peer.endpoints {
    if !id.endpoint_ok(endpoint.address, endpoint.port, endpoint.family) {
      return Err(xerr.XnetError.Invalid(f"invalid endpoint {endpoint.address}:{endpoint.port}"))
    }
  }
  Ok(peer)
}

## Checks a snapshot: bounds, distinct peers and addresses, bounded expiry.
export pure validate_snapshot(snap: Snapshot) -> Result[Snapshot, Error] {
  if snap.generation < 1 { return Err(xerr.XnetError.Invalid("a map generation is at least 1")) }
  if snap.peers.len() > MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: MAX_PEERS, received: snap.peers.len())) }
  let _ = lease_window(snap.issued_ms, snap.expires_ms)?
  let _ = validate_peer(snap.self)?
  var devices: Map[Bool] = {}
  devices[snap.self.device] = true
  var v4s: Map[Bool] = {[snap.self.v4]: true}
  var v6s: Map[Bool] = {[snap.self.v6]: true}
  for peer in snap.peers {
    let _ = validate_peer(peer)?
    if peer.device in devices { return Err(xerr.XnetError.Invalid(f"duplicate peer {peer.device}")) }
    if peer.v4 in v4s { return Err(xerr.XnetError.Invalid(f"duplicate IPv4 address {peer.v4}")) }
    if peer.v6 in v6s { return Err(xerr.XnetError.Invalid(f"duplicate IPv6 address {peer.v6}")) }
    devices[peer.device] = true
    v4s[peer.v4] = true
    v6s[peer.v6] = true
  }
  Ok(snap)
}

pure lease_window(issued_ms: Int, expires_ms: Int) -> Result[Int, Error] {
  if issued_ms < 0 { return Err(xerr.XnetError.Invalid("an issue time is not negative")) }
  if expires_ms <= issued_ms { return Err(xerr.XnetError.Invalid("a lease must expire after it is issued")) }
  if expires_ms - issued_ms > MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_LEASE_MS, received: expires_ms - issued_ms))
  }
  Ok(expires_ms)
}

pure current_time(issued_ms: Int, expires_ms: Int, now_ms: Int) -> Result[Unit, Error] {
  if issued_ms > now_ms + MAX_SKEW_MS {
    return Err(xerr.XnetError.Invalid(f"issue time {issued_ms} is more than {MAX_SKEW_MS} ms ahead of {now_ms}"))
  }
  if now_ms >= expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: expires_ms, now_ms: now_ms))
  }
  Ok(())
}

## Applies a map update to the current map (or none). A snapshot replaces state
## and requires a strictly newer generation; a delta applies only to its exact
## base generation and yields the next one. Expired and future-issued updates
## are refused; nothing changes unless the whole update validates.
export pure apply(current: PeerMap?, update: Update, now_ms: Int) -> Result[PeerMap, Error] {
  match update {
    Full(snap) => {
      let _ = validate_snapshot(snap)?
      let _ = current_time(snap.issued_ms, snap.expires_ms, now_ms)?
      if current != null and snap.generation <= current.generation {
        return Err(xerr.XnetError.Stale(generation: snap.generation, current: current.generation))
      }
      var peers: Map[Peer] = {}
      for peer in snap.peers { peers[peer.device] = peer }
      Ok(PeerMap(generation: snap.generation, issued_ms: snap.issued_ms, expires_ms: snap.expires_ms, self: snap.self, peers: peers))
    }
    Incremental(delta) => {
      guard let base = current else { return Err(xerr.XnetError.Stale(generation: delta.base, current: 0)) }
      let _ = lease_window(delta.issued_ms, delta.expires_ms)?
      let _ = current_time(delta.issued_ms, delta.expires_ms, now_ms)?
      if delta.base != base.generation or delta.generation != base.generation + 1 {
        return Err(xerr.XnetError.Stale(generation: delta.base, current: base.generation))
      }
      if base.peers.len() + delta.added.len() > MAX_PEERS {
        return Err(xerr.XnetError.Bounds(limit: MAX_PEERS, received: base.peers.len() + delta.added.len()))
      }
      var peers: Map[Peer] = {}
      for {key, value} in base.peers { peers[key] = value }
      for name in delta.removed {
        if !(name in peers) { return Err(xerr.XnetError.Invalid(f"delta removes unknown peer {name}")) }
        peers = peers.remove(name)
      }
      for peer in delta.added {
        let _ = validate_peer(peer)?
        if peer.device == base.self.device or peer.device in peers {
          return Err(xerr.XnetError.Invalid(f"delta adds duplicate peer {peer.device}"))
        }
        peers[peer.device] = peer
      }
      for peer in delta.changed {
        let _ = validate_peer(peer)?
        if !(peer.device in peers) { return Err(xerr.XnetError.Invalid(f"delta changes unknown peer {peer.device}")) }
        peers[peer.device] = peer
      }
      check_addresses(base.self, peers)?
      Ok(PeerMap(generation: delta.generation, issued_ms: delta.issued_ms, expires_ms: delta.expires_ms, self: base.self, peers: peers))
    }
  }
}

pure check_addresses(self: Peer, peers: Map[Peer]) -> Result[Unit, Error] {
  var v4s: Map[Bool] = {[self.v4]: true}
  var v6s: Map[Bool] = {[self.v6]: true}
  for {key, value} in peers {
    if value.v4 in v4s { return Err(xerr.XnetError.Invalid(f"duplicate IPv4 address {value.v4}")) }
    if value.v6 in v6s { return Err(xerr.XnetError.Invalid(f"duplicate IPv6 address {value.v6}")) }
    v4s[value.v4] = true
    v6s[value.v6] = true
  }
  Ok(())
}

## Whether the map's own lease is still valid at `now_ms`.
export pure map_live(map: PeerMap, now_ms: Int) -> Bool { now_ms < map.expires_ms }

## Peers whose own lease and enclosing map lease are both valid at `now_ms`.
export pure active_peers(map: PeerMap, now_ms: Int) -> List[Peer] {
  return [] unless map_live(map, now_ms)
  [value for {key, value} in map.peers if now_ms < value.expires_ms]
}

## Checks a device record's names, keys, binding and addresses.
export pure validate_device(device: Device) -> Result[Device, Error] {
  guard id.name_ok(device.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device.device}")) }
  let control = id.key_bytes(device.control_key)?
  let wire = id.key_bytes(device.wg_key)?
  if control == wire { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  guard verify_binding(control, device.device, wire, device.binding)? else {
    return Err(xerr.XnetError.Denied(f"device {device.device} has no valid WireGuard-key binding"))
  }
  guard id.ipv4_ok(device.v4) else { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {device.v4}")) }
  guard id.ipv6_ok(device.v6) else { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {device.v6}")) }
  Ok(device)
}

## Whether an invitation can still be consumed at `now_ms`.
export pure invitation_live(invitation: Invitation, now_ms: Int) -> Bool {
  invitation.used_by == null and now_ms < invitation.expires_ms and now_ms >= invitation.issued_ms - MAX_SKEW_MS
}

## Consumes a one-use invitation and registers `device`. An expired or used
## invitation is refused; so is an already revoked device record.
export pure enroll(invitation: Invitation, device: Device, now_ms: Int) -> Result[Enrollment, Error] {
  if invitation.used_by != null { return Err(xerr.XnetError.Denied("invitation was already used")) }
  if now_ms >= invitation.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: invitation.expires_ms, now_ms: now_ms))
  }
  let checked = validate_device(device)?
  if !checked.active { return Err(xerr.XnetError.Denied("enrollment requires an active device record")) }
  let used = Invitation(id: invitation.id, issued_ms: invitation.issued_ms, expires_ms: invitation.expires_ms, used_by: checked.device)
  Ok(Enrollment(invitation: used, device: checked))
}

## Revokes a device permanently at `now_ms`. Revoking twice keeps the first time.
export pure revoke(device: Device, now_ms: Int) -> Device {
  if device.revoked_at_ms != null { return device }
  Device(device: device.device, control_key: device.control_key, wg_key: device.wg_key, binding: device.binding, v4: device.v4, v6: device.v6, active: false, revoked_at_ms: now_ms)
}

## Rotates both keys of an active device. The new WireGuard key differs from the
## retired one and from the control key, and its binding must verify under the
## new control key.
export pure rotate(device: Device, control_key: Bytes, wg_key: Bytes, binding: Bytes, _now_ms: Int) -> Result[Rotation, Error] {
  if !device.active or device.revoked_at_ms != null { return Err(xerr.XnetError.Denied("a revoked device cannot rotate keys")) }
  let _ = id.key_bytes(control_key)?
  let _ = id.key_bytes(wg_key)?
  if control_key == wg_key { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  if wg_key == device.wg_key { return Err(xerr.XnetError.Invalid("rotated WireGuard key equals the retired key")) }
  guard verify_binding(control_key, device.device, wg_key, binding)? else {
    return Err(xerr.XnetError.Denied("rotated WireGuard key binding does not verify"))
  }
  let fresh = Device(device: device.device, control_key: control_key, wg_key: wg_key, binding: binding, v4: device.v4, v6: device.v6, active: true, revoked_at_ms: null)
  Ok(Rotation(device: fresh, retired_wg_key: device.wg_key))
}
