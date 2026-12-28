##! Versioned peer-map snapshots and deltas, the device registry transitions,
##! key continuity proofs, trust anchors and bounded expiry rules.
##!
##! Map updates carry a monotonically increasing generation and issue time. A
##! snapshot replaces earlier state; a delta applies only at its exact base
##! generation. Every map, self lease and peer lease has a bounded expiry, and
##! a node keeps a high-water mark so a backwards wall clock never revives
##! expired authority. A device's control key is its identity: rotation and map
##! changes that alter control or WireGuard keys require a continuity signature
##! from the previous control key, so a compromised controller cannot swap keys.

use bytes
use contracts.error as xerr
use contracts.identity as id
use crypto

## Most peers one map snapshot may carry, excluding self.
export const MAX_PEERS = 4096

## Most endpoints one peer may advertise.
export const MAX_ENDPOINTS = 8

## Most continuity entries one device may carry in one snapshot rotation chain.
export const MAX_CONTINUITY_CHAIN = 64

## Longest time between issue and expiry of a map, delta or lease, in milliseconds.
export const MAX_LEASE_MS = 86400000

## Most clock skew accepted for an issue time in the future, in milliseconds.
export const MAX_SKEW_MS = 300000

## Longest validity of an enrollment invitation, in milliseconds.
export const MAX_INVITE_MS = 86400000

## Size in bytes of an Ed25519 signature binding a WireGuard key to a device's control key.
export const BINDING_BYTES = 64

## Smallest invitation nonce, in bytes; the largest is `NONCE_MAX_BYTES`.
export const NONCE_MIN_BYTES = 16

## Largest invitation nonce, in bytes.
export const NONCE_MAX_BYTES = 32

## Largest encoded peer record, in bytes; used by the payload codec bound.
export const MAX_PEER_BYTES = 512

## A unicast transport endpoint.
export type Endpoint = {address: Str, port: Int, family: id.IpFamily}

## What a node pins for its controller: identity name, SHA-256 of the controller
## TLS CA bundle in DER/PEM bytes (32 bytes), and the control-channel endpoint.
## Nodes refuse any controller identity other than their pinned anchor.
export type TrustAnchor = {controller: Str, ca_sha256: Bytes, endpoint: Endpoint}

## One-use, expiring enrollment invitation issued under a controller trust anchor
## with a fresh nonce the enrolling device signs.
export type Invitation = {
  id: Str,
  issued_ms: Int,
  expires_ms: Int,
  used_by: Str?,
  controller: TrustAnchor,
  nonce: Bytes,
}

## One peer as the controller publishes it. `control_key` authenticates the
## device on the control channel; `wg_key` is its WireGuard public key; `binding`
## is the device's Ed25519 signature over `binding_message(device, wg_key)`.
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

## One changed peer. `continuity` is required when the control or WireGuard key
## differs from the map's current record: an Ed25519 signature by the previous
## control key over `rotation_message`.
export type PeerUpdate = {peer: Peer, continuity: Bytes?}

## A complete map for one device, including its own record. `continuity`
## carries `PeerUpdate` proofs for every device (including self) whose keys
## differ from the map the node currently holds; a device more than one
## rotation behind carries an ordered chain of entries ending at its snapshot
## record, each proof signed by the preceding control key. It must be empty for
## an initial snapshot with no current map.
export type Snapshot = {
  generation: Int,
  issued_ms: Int,
  expires_ms: Int,
  self: Peer,
  peers: List[Peer],
  continuity: List[PeerUpdate] = [],
}

## An incremental map change that applies only at `base` and yields `generation = base + 1`.
export type Delta = {
  generation: Int,
  base: Int,
  issued_ms: Int,
  expires_ms: Int,
  added: List[Peer],
  removed: List[Str],
  changed: List[PeerUpdate],
}

## One map update received from the controller.
export enum Update { Full(Snapshot), Incremental(Delta) }

## The map a node currently holds. `high_water_ms` is the greatest time the node
## has ever observed; expiry never grants authority past it. Retired key sets
## remember every control and WireGuard key a peer has stopped using.
export type PeerMap = {
  generation: Int,
  issued_ms: Int,
  expires_ms: Int,
  high_water_ms: Int,
  self: Peer,
  peers: Map[Peer],
  retired_control: Map[Bool],
  retired_wg: Map[Bool],
}

## One registered device. `active` is true exactly while `revoked_at_ms` is null.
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

pure max_int(left: Int, right: Int) -> Int {
  if left > right { left } else { right }
}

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

## Verifies a WireGuard-key binding against the device's control public key. The
## control key must be a canonical non-small-order Ed25519 key.
export pure verify_binding(control_key: Bytes, device: Str, wg_key: Bytes, binding: Bytes) -> Result[Bool, Error] {
  let _ = id.key_bytes(control_key)?
  guard id.ed25519_public_ok(control_key) else {
    return Err(xerr.XnetError.Denied("control key is small-order or non-canonical"))
  }
  if binding.len() != BINDING_BYTES { return Err(xerr.XnetError.Invalid(f"binding has {binding.len()} bytes, expected {BINDING_BYTES}")) }
  let message = binding_message(device, wg_key)?
  crypto.ed25519_verify(message, control_key, binding)
}

## Canonical bytes a device signs with its control key to prove possession for
## one invitation: `xnet-enroll-proof-v1`, zero, invitation id, zero, nonce,
## zero, device name, zero, then its 32-byte control public key.
export pure enroll_proof_message(invitation_id: Str, nonce: Bytes, device: Str, control_key: Bytes) -> Result[Bytes, Error] {
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let _ = id.key_bytes(control_key)?
  if invitation_id.is_empty() or invitation_id.byte_len() > 64 { return Err(xerr.XnetError.Invalid("invalid invitation id")) }
  if nonce.len() < NONCE_MIN_BYTES or nonce.len() > NONCE_MAX_BYTES {
    return Err(xerr.XnetError.Bounds(limit: NONCE_MAX_BYTES, received: nonce.len()))
  }
  Ok(bytes.concat([
    bytes.from_text("xnet-enroll-proof-v1"), bytes.from_ints([0])?, bytes.from_text(invitation_id),
    bytes.from_ints([0])?, nonce, bytes.from_ints([0])?, bytes.from_text(device),
    bytes.from_ints([0])?, control_key,
  ]))
}

## Verifies an enrollment proof: a signature by the device's control key over its
## nonce-bound enrollment message.
export pure verify_enroll_proof(invitation: Invitation, device: Str, control_key: Bytes, proof: Bytes) -> Result[Bool, Error] {
  let _ = id.key_bytes(control_key)?
  guard id.ed25519_public_ok(control_key) else {
    return Err(xerr.XnetError.Denied("control key is small-order or non-canonical"))
  }
  if proof.len() != BINDING_BYTES { return Err(xerr.XnetError.Invalid("enrollment proof must be 64 bytes")) }
  let message = enroll_proof_message(invitation.id, invitation.nonce, device, control_key)?
  crypto.ed25519_verify(message, control_key, proof)
}

## Canonical bytes signed by the previous control key to authorize replacing both
## keys of one device: `xnet-rotation-v1`, zero, device, zero, old control key,
## zero, old WireGuard key, zero, new control key, zero, new WireGuard key.
export pure rotation_message(device: Str, old_control_key: Bytes, old_wg_key: Bytes, new_control_key: Bytes, new_wg_key: Bytes) -> Result[Bytes, Error] {
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let _ = id.key_bytes(old_control_key)?
  let _ = id.key_bytes(old_wg_key)?
  let _ = id.key_bytes(new_control_key)?
  let _ = id.key_bytes(new_wg_key)?
  Ok(bytes.concat([
    bytes.from_text("xnet-rotation-v1"), bytes.from_ints([0])?, bytes.from_text(device),
    bytes.from_ints([0])?, old_control_key, bytes.from_ints([0])?, old_wg_key,
    bytes.from_ints([0])?, new_control_key, bytes.from_ints([0])?, new_wg_key,
  ]))
}

## Verifies a key-rotation continuity proof under the device's previous control key.
export pure verify_rotation(old_control_key: Bytes, device: Str, old_wg_key: Bytes, new_control_key: Bytes, new_wg_key: Bytes, proof: Bytes) -> Result[Bool, Error] {
  let _ = id.key_bytes(old_control_key)?
  guard id.ed25519_public_ok(old_control_key) else {
    return Err(xerr.XnetError.Denied("previous control key is small-order or non-canonical"))
  }
  if proof.len() != BINDING_BYTES { return Err(xerr.XnetError.Invalid("rotation proof must be 64 bytes")) }
  let message = rotation_message(device, old_control_key, old_wg_key, new_control_key, new_wg_key)?
  crypto.ed25519_verify(message, old_control_key, proof)
}

## Checks one endpoint: unicast host of the stated family and a valid port.
export pure validate_endpoint(endpoint: Endpoint) -> Result[Endpoint, Error] {
  guard id.endpoint_ok(endpoint.address, endpoint.port, endpoint.family) else {
    return Err(xerr.XnetError.Invalid(f"invalid endpoint {endpoint.address}:{endpoint.port}"))
  }
  Ok(endpoint)
}

## Checks a controller trust anchor: identity name, 32-byte CA bundle digest and
## control endpoint.
export pure validate_trust_anchor(anchor: TrustAnchor) -> Result[TrustAnchor, Error] {
  guard id.name_ok(anchor.controller) else { return Err(xerr.XnetError.Invalid(f"invalid controller name {anchor.controller}")) }
  if anchor.ca_sha256.len() != 32 { return Err(xerr.XnetError.Invalid("controller CA digest must be 32 bytes")) }
  let _ = validate_endpoint(anchor.endpoint)?
  Ok(anchor)
}

## Whether two trust anchors are bit-for-bit the same pin.
export pure anchor_equal(expected: TrustAnchor, offered: TrustAnchor) -> Bool {
  expected.controller == offered.controller and expected.ca_sha256 == offered.ca_sha256
    and expected.endpoint.address == offered.endpoint.address and expected.endpoint.port == offered.endpoint.port
    and expected.endpoint.family == offered.endpoint.family
}

## Requires a controller to present the pinned anchor; re-pinning is an explicit
## owner configuration change, never an automatic update.
export pure require_anchor(expected: TrustAnchor, offered: TrustAnchor) -> Result[Unit, Error] {
  let _ = validate_trust_anchor(expected)?
  let _ = validate_trust_anchor(offered)?
  guard anchor_equal(expected, offered) else { return Err(xerr.XnetError.Denied("controller identity does not match the pinned trust anchor")) }
  Ok(())
}

pure invitation_window_ok(issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  if issued_ms < 0 { return Err(xerr.XnetError.Invalid("an invitation issue time is not negative")) }
  if expires_ms <= issued_ms { return Err(xerr.XnetError.Invalid("an invitation must expire after it is issued")) }
  if expires_ms - issued_ms > MAX_INVITE_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_INVITE_MS, received: expires_ms - issued_ms))
  }
  Ok(())
}

## Checks an invitation's identity, window, nonce and trust anchor.
export pure validate_invitation(invitation: Invitation) -> Result[Invitation, Error] {
  if invitation.id.is_empty() or invitation.id.byte_len() > 64 { return Err(xerr.XnetError.Invalid("invalid invitation id")) }
  let _ = invitation_window_ok(invitation.issued_ms, invitation.expires_ms)?
  if invitation.nonce.len() < NONCE_MIN_BYTES or invitation.nonce.len() > NONCE_MAX_BYTES {
    return Err(xerr.XnetError.Bounds(limit: NONCE_MAX_BYTES, received: invitation.nonce.len()))
  }
  let _ = validate_trust_anchor(invitation.controller)?
  Ok(invitation)
}

## Whether an invitation can still be consumed at `now_ms`: unused, valid
## window, not issued in the future, and not expired.
export pure invitation_live(invitation: Invitation, now_ms: Int) -> Bool {
  if validate_invitation(invitation) is Err(_) { return false }
  if invitation.used_by != null { return false }
  if invitation.issued_ms > now_ms + MAX_SKEW_MS { return false }
  now_ms < invitation.expires_ms
}

## Checks one peer record: names, canonical non-small-order control key, key
## binding, canonical mesh addresses, endpoints and positive expiry.
export pure validate_peer(peer: Peer) -> Result[Peer, Error] {
  guard id.name_ok(peer.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {peer.device}")) }
  let control = id.key_bytes(peer.control_key)?
  let wire = id.key_bytes(peer.wg_key)?
  guard id.ed25519_public_ok(control) else { return Err(xerr.XnetError.Denied("control key is small-order or non-canonical")) }
  if control == wire { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  guard verify_binding(control, peer.device, wire, peer.binding)? else {
    return Err(xerr.XnetError.Denied(f"peer {peer.device} has no valid WireGuard-key binding"))
  }
  guard id.mesh_address_ok(id.V4, peer.v4) else { return Err(xerr.XnetError.Invalid(f"invalid mesh IPv4 address {peer.v4}")) }
  guard id.mesh_address_ok(id.V6, peer.v6) else { return Err(xerr.XnetError.Invalid(f"invalid mesh IPv6 address {peer.v6}")) }
  if id.canonical_ipv4(peer.v4)? != peer.v4 or id.canonical_ipv6(id.ipv6_bytes(peer.v6)?)? != peer.v6 {
    return Err(xerr.XnetError.Invalid("mesh addresses must be in canonical form"))
  }
  if peer.endpoints.len() > MAX_ENDPOINTS { return Err(xerr.XnetError.Bounds(limit: MAX_ENDPOINTS, received: peer.endpoints.len())) }
  for endpoint in peer.endpoints {
    let _ = validate_endpoint(endpoint)?
  }
  if peer.expires_ms <= 0 { return Err(xerr.XnetError.Invalid("a peer lease must expire in the future")) }
  Ok(peer)
}

pure peer_expiry_ok(peer: Peer, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  if peer.expires_ms <= issued_ms { return Err(xerr.XnetError.Invalid(f"peer {peer.device} lease expires before the map is issued")) }
  if peer.expires_ms > expires_ms { return Err(xerr.XnetError.Bounds(limit: expires_ms, received: peer.expires_ms)) }
  Ok(())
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

pure check_unique(self: Peer, peers: Map[Peer]) -> Result[Unit, Error] {
  var devices: Map[Bool] = {[self.device]: true}
  var v4s: Map[Bool] = {[id.address_key(id.V4, self.v4)?]: true}
  var v6s: Map[Bool] = {[id.address_key(id.V6, self.v6)?]: true}
  var controls: Map[Bool] = {[self.control_key.hex()]: true}
  var wires: Map[Bool] = {[self.wg_key.hex()]: true}
  for {key, value} in peers {
    if value.device in devices { return Err(xerr.XnetError.Invalid(f"duplicate peer {value.device}")) }
    devices[value.device] = true
    let v4 = id.address_key(id.V4, value.v4)?
    let v6 = id.address_key(id.V6, value.v6)?
    if v4 in v4s { return Err(xerr.XnetError.Invalid(f"duplicate IPv4 address {value.v4}")) }
    if v6 in v6s { return Err(xerr.XnetError.Invalid(f"duplicate IPv6 address {value.v6}")) }
    v4s[v4] = true
    v6s[v6] = true
    let control = value.control_key.hex()
    let wire = value.wg_key.hex()
    if control in controls { return Err(xerr.XnetError.Invalid(f"duplicate control key for {value.device}")) }
    if wire in wires { return Err(xerr.XnetError.Invalid(f"duplicate WireGuard key for {value.device}")) }
    controls[control] = true
    wires[wire] = true
  }
  Ok(())
}

pure same_endpoint(left: Endpoint, right: Endpoint) -> Bool {
  left.address == right.address and left.port == right.port and left.family == right.family
}

pure peer_equal(left: Peer, right: Peer) -> Bool {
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

pure validate_continuity(
  self: Peer,
  peers: Map[Peer],
  continuity: List[PeerUpdate],
) -> Result[Unit, Error] {
  var chains: Map[List[PeerUpdate]] = {}
  var names: List[Str] = []
  for update in continuity {
    let checked = validate_peer(update.peer)?
    guard let proof = update.continuity else {
      return Err(xerr.XnetError.Invalid(f"continuity entry for {checked.device} has no proof"))
    }
    if proof.len() != BINDING_BYTES {
      return Err(xerr.XnetError.Invalid("continuity proof must be 64 bytes"))
    }
    if checked.device != self.device {
      guard let snapshot_peer = peers.get(checked.device) else {
        return Err(xerr.XnetError.Invalid(f"continuity entry names unknown device {checked.device}"))
      }
      let _ = snapshot_peer
    }
    let entry = PeerUpdate(peer: checked, continuity: proof)
    if checked.device in chains {
      let existing = chains.get(checked.device) ?? []
      chains[checked.device] = [@existing, entry]
    } else {
      let fresh: List[PeerUpdate] = [entry]
      chains[checked.device] = fresh
      names = [@names, checked.device]
    }
  }
  for device in names {
    let chain = chains.get(device) ?? []
    if chain.len() > MAX_CONTINUITY_CHAIN {
      return Err(xerr.XnetError.Bounds(limit: MAX_CONTINUITY_CHAIN, received: chain.len()))
    }
    let final = chain[chain.len() - 1].peer
    var expected = self
    if device != self.device {
      guard let snapshot_peer = peers.get(device) else {
        return Err(xerr.XnetError.Invalid(f"continuity entry names unknown device {device}"))
      }
      expected = snapshot_peer
    }
    if !peer_equal(final, expected) {
      return Err(xerr.XnetError.Invalid(f"continuity entry for {device} does not match its snapshot record"))
    }
    var index = 1
    while index < chain.len() {
      let previous = chain[index - 1].peer
      let next = chain[index].peer
      if next.control_key == previous.control_key or next.wg_key == previous.wg_key {
        return Err(xerr.XnetError.Invalid(f"continuity chain for {device} does not rotate both keys"))
      }
      index += 1
    }
  }
  Ok(())
}

## Checks a snapshot: bounds, canonical addresses, unique names, addresses and
## keys, bounded expiry, a self lease that matches the map lease, and
## structurally valid continuity entries (a bounded rotation chain per device
## ending at its snapshot record with present 64-byte proofs). Proof
## cryptography is verified by `apply` against the previous map's keys.
export pure validate_snapshot(snap: Snapshot) -> Result[Snapshot, Error] {
  if snap.generation < 1 { return Err(xerr.XnetError.Invalid("a map generation is at least 1")) }
  if snap.peers.len() > MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: MAX_PEERS, received: snap.peers.len())) }
  let _ = lease_window(snap.issued_ms, snap.expires_ms)?
  let self = validate_peer(snap.self)?
  if self.expires_ms != snap.expires_ms {
    return Err(xerr.XnetError.Invalid("the self lease must match the snapshot lease"))
  }
  var peers: Map[Peer] = {}
  for peer in snap.peers {
    let checked = validate_peer(peer)?
    let _ = peer_expiry_ok(checked, snap.issued_ms, snap.expires_ms)?
    if checked.device == self.device { return Err(xerr.XnetError.Invalid("a snapshot cannot list self among peers")) }
    if checked.device in peers { return Err(xerr.XnetError.Invalid(f"duplicate peer {checked.device}")) }
    peers[checked.device] = checked
  }
  let _ = check_unique(self, peers)?
  if snap.continuity.len() > MAX_PEERS + 1 {
    return Err(xerr.XnetError.Bounds(limit: MAX_PEERS + 1, received: snap.continuity.len()))
  }
  let _ = validate_continuity(self, peers, snap.continuity)?
  Ok(snap)
}

pure distinct(names: List[Str]) -> Bool {
  names.len() == (names |> unique-by { . } |> count())
}

pure in_list(names: List[Str], name: Str) -> Bool {
  names |> any { |entry| entry == name }
}

## Applies a map update to the current map (or none). A snapshot replaces state
## and requires a strictly newer generation and issue time; a delta applies only
## to its exact base generation and yields the next one. Expiry is judged
## against the greater of `now_ms` and the map's high-water time, so a backwards
## clock never revives an expired lease. Key changes in a snapshot or delta
## require a continuity proof chain from the previous control key (a snapshot
## may chain one entry per rotation to the final record), keys of removed peers
## and replaced keys are retired, and retired keys are refused if reintroduced.
## A key change with no stored chain is refused with an explicit re-enrollment
## recovery error. Nothing changes unless the whole update validates.
export pure apply(current: PeerMap?, update: Update, now_ms: Int) -> Result[PeerMap, Error] {
  match update {
    Full(snap) => {
      let _ = validate_snapshot(snap)?
      var high = now_ms
      var retired_control: Map[Bool] = {}
      var retired_wg: Map[Bool] = {}
      var chains: Map[List[PeerUpdate]] = {}
      for entry in snap.continuity {
        let device = entry.peer.device
        let existing = chains.get(device) ?? []
        chains[device] = [@existing, entry]
      }
      if current != null {
        let old = current
        high = max_int(old.high_water_ms, now_ms)
        if snap.generation <= old.generation {
          return Err(xerr.XnetError.Stale(generation: snap.generation, current: old.generation))
        }
        if snap.issued_ms < old.issued_ms {
          return Err(xerr.XnetError.Stale(generation: snap.generation, current: old.generation))
        }
        if snap.self.device != old.self.device {
          return Err(xerr.XnetError.Invalid("snapshot cannot change self device"))
        }
        retired_control = old.retired_control
        retired_wg = old.retired_wg
        var desired: Map[Bool] = {}
        for peer in snap.peers { desired[peer.device] = true }
        for {key: name, value} in old.peers {
          if !(name in desired) {
            retired_control[value.control_key.hex()] = true
            retired_wg[value.wg_key.hex()] = true
          }
        }
        var used_proofs: Map[Bool] = {}
        if snap.self.control_key != old.self.control_key or snap.self.wg_key != old.self.wg_key {
          guard let chain = chains.get(snap.self.device) else {
            return Err(xerr.XnetError.Denied("map update requires re-enrollment: snapshot changes self keys without a continuity proof"))
          }
          var current_self = old.self
          for entry in chain {
            guard let proof = entry.continuity else {
              return Err(xerr.XnetError.Denied("snapshot self continuity entry has no proof"))
            }
            if entry.peer.control_key.hex() in retired_control or entry.peer.wg_key.hex() in retired_wg {
              return Err(xerr.XnetError.Denied("snapshot reuses a retired key for self"))
            }
            if entry.peer.control_key == current_self.control_key and entry.peer.wg_key == current_self.wg_key {
              return Err(xerr.XnetError.Denied("snapshot self continuity chain does not change keys"))
            }
            guard verify_rotation(
              current_self.control_key, current_self.device, current_self.wg_key,
              entry.peer.control_key, entry.peer.wg_key, proof,
            )? else {
              return Err(xerr.XnetError.Denied("snapshot self continuity proof does not verify"))
            }
            if current_self.control_key != entry.peer.control_key {
              retired_control[current_self.control_key.hex()] = true
            }
            if current_self.wg_key != entry.peer.wg_key {
              retired_wg[current_self.wg_key.hex()] = true
            }
            current_self = entry.peer
          }
          if current_self.control_key != snap.self.control_key or current_self.wg_key != snap.self.wg_key {
            return Err(xerr.XnetError.Denied("snapshot self continuity chain does not reach the snapshot keys"))
          }
          used_proofs[snap.self.device] = true
        }
        for peer in snap.peers {
          guard let previous = old.peers.get(peer.device) else { continue }
          if peer.control_key != previous.control_key or peer.wg_key != previous.wg_key {
            guard let chain = chains.get(peer.device) else {
              return Err(xerr.XnetError.Denied(f"map update requires re-enrollment: snapshot changes keys for {peer.device} without a continuity proof"))
            }
            var current_peer = previous
            for entry in chain {
              guard let proof = entry.continuity else {
                return Err(xerr.XnetError.Denied(f"snapshot continuity entry for {peer.device} has no proof"))
              }
              if entry.peer.control_key.hex() in retired_control or entry.peer.wg_key.hex() in retired_wg {
                return Err(xerr.XnetError.Denied(f"snapshot reuses a retired key for {peer.device}"))
              }
              if entry.peer.control_key == current_peer.control_key and entry.peer.wg_key == current_peer.wg_key {
                return Err(xerr.XnetError.Denied(f"snapshot continuity chain for {peer.device} does not change keys"))
              }
              guard verify_rotation(
                current_peer.control_key, current_peer.device, current_peer.wg_key,
                entry.peer.control_key, entry.peer.wg_key, proof,
              )? else {
                return Err(xerr.XnetError.Denied(f"snapshot continuity proof for {peer.device} does not verify"))
              }
              if current_peer.control_key != entry.peer.control_key {
                retired_control[current_peer.control_key.hex()] = true
              }
              if current_peer.wg_key != entry.peer.wg_key {
                retired_wg[current_peer.wg_key.hex()] = true
              }
              current_peer = entry.peer
            }
            if current_peer.control_key != peer.control_key or current_peer.wg_key != peer.wg_key {
              return Err(xerr.XnetError.Denied(f"snapshot continuity chain for {peer.device} does not reach the snapshot keys"))
            }
            used_proofs[peer.device] = true
          }
        }
        for entry in snap.continuity {
          if !(entry.peer.device in used_proofs) {
            return Err(xerr.XnetError.Invalid(f"continuity entry for {entry.peer.device} does not match a key change"))
          }
        }
      } else {
        if snap.continuity.len() != 0 {
          return Err(xerr.XnetError.Invalid("initial snapshot must not carry continuity entries"))
        }
      }
      let _ = current_time(snap.issued_ms, snap.expires_ms, high)?
      if snap.self.control_key.hex() in retired_control or snap.self.wg_key.hex() in retired_wg {
        return Err(xerr.XnetError.Denied("snapshot reuses a retired key for self"))
      }
      var peers: Map[Peer] = {}
      for peer in snap.peers {
        if peer.control_key.hex() in retired_control or peer.wg_key.hex() in retired_wg {
          return Err(xerr.XnetError.Denied(f"snapshot reuses a retired key for {peer.device}"))
        }
        peers[peer.device] = peer
      }
      if retired_control.len() > MAX_PEERS * 4 or retired_wg.len() > MAX_PEERS * 4 {
        return Err(xerr.XnetError.Bounds(limit: MAX_PEERS * 4, received: max_int(retired_control.len(), retired_wg.len())))
      }
      Ok(PeerMap(
        generation: snap.generation, issued_ms: snap.issued_ms, expires_ms: snap.expires_ms,
        high_water_ms: high, self: snap.self, peers: peers,
        retired_control: retired_control, retired_wg: retired_wg,
      ))
    }
    Incremental(delta) => {
      guard let base = current else { return Err(xerr.XnetError.Stale(generation: delta.base, current: 0)) }
      let _ = lease_window(delta.issued_ms, delta.expires_ms)?
      let high = max_int(base.high_water_ms, now_ms)
      let _ = current_time(delta.issued_ms, delta.expires_ms, high)?
      if delta.base != base.generation or delta.generation != base.generation + 1 {
        return Err(xerr.XnetError.Stale(generation: delta.base, current: base.generation))
      }
      if delta.issued_ms < base.issued_ms {
        return Err(xerr.XnetError.Stale(generation: delta.base, current: base.generation))
      }
      if delta.added.len() > MAX_PEERS or delta.removed.len() > MAX_PEERS or delta.changed.len() > MAX_PEERS {
        return Err(xerr.XnetError.Bounds(limit: MAX_PEERS, received: max_int(delta.added.len(), max_int(delta.removed.len(), delta.changed.len()))))
      }
      let added_names = [p.device for p in delta.added]
      let changed_names = [u.peer.device for u in delta.changed]
      if !distinct(delta.removed) or !distinct(added_names) or !distinct(changed_names) {
        return Err(xerr.XnetError.Invalid("a delta lists a device more than once"))
      }
      for name in added_names {
        if in_list(delta.removed, name) or in_list(changed_names, name) {
          return Err(xerr.XnetError.Invalid(f"a delta both adds and removes or changes {name}"))
        }
      }
      for name in changed_names {
        if in_list(delta.removed, name) { return Err(xerr.XnetError.Invalid(f"a delta both changes and removes {name}")) }
      }
      var peers: Map[Peer] = {}
      for {key, value} in base.peers { peers[key] = value }
      var retired_control: Map[Bool] = base.retired_control
      var retired_wg: Map[Bool] = base.retired_wg
      for name in delta.removed {
        guard let old = peers.get(name) else { return Err(xerr.XnetError.Invalid(f"delta removes unknown peer {name}")) }
        retired_control[old.control_key.hex()] = true
        retired_wg[old.wg_key.hex()] = true
        peers = peers.remove(name)
      }
      for peer in delta.added {
        let checked = validate_peer(peer)?
        let _ = peer_expiry_ok(checked, delta.issued_ms, delta.expires_ms)?
        if checked.device == base.self.device or checked.device in peers {
          return Err(xerr.XnetError.Invalid(f"delta adds duplicate peer {checked.device}"))
        }
        if checked.control_key.hex() in retired_control or checked.wg_key.hex() in retired_wg {
          return Err(xerr.XnetError.Denied(f"delta reuses a retired key for {checked.device}"))
        }
        peers[checked.device] = checked
      }
      for change in delta.changed {
        let checked = validate_peer(change.peer)?
        let _ = peer_expiry_ok(checked, delta.issued_ms, delta.expires_ms)?
        guard let old = peers.get(checked.device) else { return Err(xerr.XnetError.Invalid(f"delta changes unknown peer {checked.device}")) }
        if checked.device == base.self.device { return Err(xerr.XnetError.Invalid("a delta cannot change self")) }
        let keys_changed = checked.control_key != old.control_key or checked.wg_key != old.wg_key
        if keys_changed {
          if checked.control_key.hex() in retired_control or checked.wg_key.hex() in retired_wg {
            return Err(xerr.XnetError.Denied(f"delta reuses a retired key for {checked.device}"))
          }
          guard let proof = change.continuity else {
            return Err(xerr.XnetError.Denied(f"map update requires re-enrollment: a key change for {checked.device} needs a continuity proof"))
          }
          guard verify_rotation(old.control_key, old.device, old.wg_key, checked.control_key, checked.wg_key, proof)? else {
            return Err(xerr.XnetError.Denied(f"continuity proof for {checked.device} does not verify"))
          }
          retired_control[old.control_key.hex()] = true
          retired_wg[old.wg_key.hex()] = true
        }
        peers[checked.device] = checked
      }
      if peers.len() > MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: MAX_PEERS, received: peers.len())) }
      if retired_control.len() > MAX_PEERS * 4 or retired_wg.len() > MAX_PEERS * 4 {
        return Err(xerr.XnetError.Bounds(limit: MAX_PEERS * 4, received: max_int(retired_control.len(), retired_wg.len())))
      }
      let _ = check_unique(base.self, peers)?
      Ok(PeerMap(
        generation: delta.generation, issued_ms: delta.issued_ms, expires_ms: delta.expires_ms,
        high_water_ms: high, self: base.self, peers: peers,
        retired_control: retired_control, retired_wg: retired_wg,
      ))
    }
  }
}

## Records the greatest time the node has observed alongside its map. Nodes
## persist the returned high-water mark with the map, so a wall clock that
## later moves backwards cannot revive expired authority.
export pure observe(map: PeerMap, now_ms: Int) -> PeerMap {
  if now_ms <= map.high_water_ms { return map }
  PeerMap(
    generation: map.generation, issued_ms: map.issued_ms, expires_ms: map.expires_ms,
    high_water_ms: now_ms, self: map.self, peers: map.peers,
    retired_control: map.retired_control, retired_wg: map.retired_wg,
  )
}

## Time a lease check uses: the greater of the supplied time and the map's high-water mark.
export pure effective_now(map: PeerMap, now_ms: Int) -> Int {
  max_int(map.high_water_ms, now_ms)
}

## Whether the map's own lease is still valid at `now_ms`.
export pure map_live(map: PeerMap, now_ms: Int) -> Bool {
  effective_now(map, now_ms) < map.expires_ms
}

## Whether the device's own lease is still valid at `now_ms`.
export pure self_live(map: PeerMap, now_ms: Int) -> Bool {
  let now = effective_now(map, now_ms)
  now < map.expires_ms and now < map.self.expires_ms
}

## Peers whose own lease and enclosing map lease are both valid at `now_ms`.
export pure active_peers(map: PeerMap, now_ms: Int) -> List[Peer] {
  let now = effective_now(map, now_ms)
  if now >= map.expires_ms { return [] }
  [value for {key, value} in map.peers if now < value.expires_ms]
}

## Checks a device record: names, keys, binding, canonical mesh addresses, and
## an active flag consistent with the revocation time.
export pure validate_device(device: Device) -> Result[Device, Error] {
  guard id.name_ok(device.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device.device}")) }
  let control = id.key_bytes(device.control_key)?
  let wire = id.key_bytes(device.wg_key)?
  guard id.ed25519_public_ok(control) else { return Err(xerr.XnetError.Denied("control key is small-order or non-canonical")) }
  if control == wire { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  guard verify_binding(control, device.device, wire, device.binding)? else {
    return Err(xerr.XnetError.Denied(f"device {device.device} has no valid WireGuard-key binding"))
  }
  guard id.mesh_address_ok(id.V4, device.v4) else { return Err(xerr.XnetError.Invalid(f"invalid mesh IPv4 address {device.v4}")) }
  guard id.mesh_address_ok(id.V6, device.v6) else { return Err(xerr.XnetError.Invalid(f"invalid mesh IPv6 address {device.v6}")) }
  if id.canonical_ipv4(device.v4)? != device.v4 or id.canonical_ipv6(id.ipv6_bytes(device.v6)?)? != device.v6 {
    return Err(xerr.XnetError.Invalid("mesh addresses must be in canonical form"))
  }
  if let at = device.revoked_at_ms {
    if at < 0 { return Err(xerr.XnetError.Invalid("a revocation time is not negative")) }
    if device.active { return Err(xerr.XnetError.Invalid("a revoked device cannot be active")) }
  } else {
    return Err(xerr.XnetError.Invalid("an active device carries no revocation time")) when !device.active
  }
  Ok(device)
}

## Consumes a one-use invitation and registers `device`. The invitation must be
## live (unused, bounded window, not from the future) and `proof` must be the
## device's signature over the nonce-bound enrollment message. A revoked device
## record is refused.
export pure enroll(invitation: Invitation, device: Device, proof: Bytes, now_ms: Int) -> Result[Enrollment, Error] {
  guard invitation_live(invitation, now_ms) else { return Err(xerr.XnetError.Denied("invitation is not live")) }
  let checked = validate_device(device)?
  if !checked.active or checked.revoked_at_ms != null { return Err(xerr.XnetError.Denied("enrollment requires an active device record")) }
  guard verify_enroll_proof(invitation, checked.device, checked.control_key, proof)? else {
    return Err(xerr.XnetError.Denied("enrollment proof does not verify"))
  }
  let used = Invitation(
    id: invitation.id, issued_ms: invitation.issued_ms, expires_ms: invitation.expires_ms,
    used_by: checked.device, controller: invitation.controller, nonce: invitation.nonce,
  )
  Ok(Enrollment(invitation: used, device: checked))
}

## Revokes a device permanently at `now_ms`. Revoking twice keeps the first time.
export pure revoke(device: Device, now_ms: Int) -> Device {
  if device.revoked_at_ms != null { return device }
  Device(
    device: device.device, control_key: device.control_key, wg_key: device.wg_key,
    binding: device.binding, v4: device.v4, v6: device.v6, active: false, revoked_at_ms: now_ms,
  )
}

## Rotates both keys of an active device. The new keys differ from the current
## ones and from each other, the new WireGuard key's binding verifies under the
## new control key, and `proof` must be a continuity signature made by the
## previous control key.
export pure rotate(device: Device, control_key: Bytes, wg_key: Bytes, binding: Bytes, proof: Bytes, _now_ms: Int) -> Result[Rotation, Error] {
  let _ = validate_device(device)?
  if !device.active or device.revoked_at_ms != null { return Err(xerr.XnetError.Denied("a revoked device cannot rotate keys")) }
  let _ = id.key_bytes(control_key)?
  let _ = id.key_bytes(wg_key)?
  guard id.ed25519_public_ok(control_key) else { return Err(xerr.XnetError.Denied("new control key is small-order or non-canonical")) }
  if control_key == device.control_key { return Err(xerr.XnetError.Invalid("rotated control key equals the current key")) }
  if wg_key == device.wg_key { return Err(xerr.XnetError.Invalid("rotated WireGuard key equals the retired key")) }
  if control_key == wg_key { return Err(xerr.XnetError.Invalid("control and WireGuard keys must differ")) }
  guard verify_binding(control_key, device.device, wg_key, binding)? else {
    return Err(xerr.XnetError.Denied("rotated WireGuard key binding does not verify"))
  }
  guard verify_rotation(device.control_key, device.device, device.wg_key, control_key, wg_key, proof)? else {
    return Err(xerr.XnetError.Denied("rotation continuity proof does not verify"))
  }
  let fresh = Device(
    device: device.device, control_key: control_key, wg_key: wg_key, binding: binding,
    v4: device.v4, v6: device.v6, active: true, revoked_at_ms: null,
  )
  Ok(Rotation(device: fresh, retired_wg_key: device.wg_key))
}
