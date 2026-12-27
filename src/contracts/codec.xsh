##! Binary codecs for control-channel payloads built from untrusted bytes.
##!
##! Snapshots, deltas, invitations and trust anchors encode as big-endian
##! fields with explicit length prefixes. Every decoder enforces bounds before
##! slicing, rejects trailing bytes, validates names and keys, and returns the
##! validated contract types; nothing is decoded past `wire.CONTROL_BYTES`.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.wire

# A decoded text field and the offset after it.
type TextPart = {value: Str, next: Int}

# A decoded byte string and the offset after it.
type BytesPart = {value: Bytes, next: Int}

# A decoded endpoint and the offset after it.
type EndpointPart = {value: ctl.Endpoint, next: Int}

# A decoded peer and the offset after it.
type PeerPart = {value: ctl.Peer, next: Int}

# A decoded trust anchor and the offset after it.
type AnchorPart = {value: ctl.TrustAnchor, next: Int}

# A decoded invitation and the offset after it.
type InvitationPart = {value: ctl.Invitation, next: Int}

# A decoded peer update and the offset after it.
type UpdatePart = {value: ctl.PeerUpdate, next: Int}

pure need(data: Bytes, at: Int, count: Int) -> Result[Unit, Error] {
  if at < 0 or count < 0 or at + count > data.len() { return Err(xerr.XnetError.Invalid("payload is truncated")) }
  Ok(())
}

pure u8(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 1)?
  data.byte_at(at) ?? 0
}

pure u16(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 2)?
  bytes.unpack_be(data, 2, at)
}

pure u64(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 8)?
  let value = bytes.unpack_be(data, 8, at)?
  if value < 0 { return Err(xerr.XnetError.Invalid("encoded time is out of range")) }
  Ok(value)
}

pure fixed(data: Bytes, at: Int, count: Int) -> Result[Bytes, Error] {
  let _ = need(data, at, count)?
  Ok(data.slice(at, count))
}

pure name_field(data: Bytes, at: Int) -> Result[TextPart, Error] {
  let length = u8(data, at)?
  if length < 1 or length > id.NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: length))
  }
  let raw = fixed(data, at + 1, length)?
  let text = raw.utf8()?
  guard id.name_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid device name {text}")) }
  Ok(TextPart(value: text, next: at + 1 + length))
}

pure put_name(text: Str) -> Result[Bytes, Error] {
  guard id.name_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid device name {text}")) }
  let raw = bytes.from_text(text)
  Ok(bytes.concat([bytes.from_ints([raw.len()])?, raw]))
}

pure put_u64(value: Int) -> Result[Bytes, Error] {
  if value < 0 { return Err(xerr.XnetError.Invalid("encoded time is negative")) }
  bytes.pack_be(value, 8)
}

pure put_u16(value: Int) -> Result[Bytes, Error] {
  if value < 0 or value > 65535 { return Err(xerr.XnetError.Invalid("encoded count is out of range")) }
  bytes.pack_be(value, 2)
}

pure encode_endpoint(endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  let _ = ctl.validate_endpoint(endpoint)?
  match endpoint.family {
    id.V4 => {
      let raw = id.ipv4_bytes(endpoint.address)?
      Ok(bytes.concat([bytes.from_ints([1])?, raw, bytes.pack_be(endpoint.port, 2)?]))
    }
    id.V6 => {
      let raw = id.ipv6_bytes(endpoint.address)?
      Ok(bytes.concat([bytes.from_ints([2])?, raw, bytes.pack_be(endpoint.port, 2)?]))
    }
  }
}

pure decode_endpoint(data: Bytes, at: Int) -> Result[EndpointPart, Error] {
  let code = u8(data, at)?
  if code == 1 {
    let raw = fixed(data, at + 1, 4)?
    let port = u16(data, at + 5)?
    let endpoint = ctl.Endpoint(address: id.ipv4_text(raw)?, port: port, family: .V4)
    let _ = ctl.validate_endpoint(endpoint)?
    Ok(EndpointPart(value: endpoint, next: at + 7))
  } else if code == 2 {
    let raw = fixed(data, at + 1, 16)?
    let port = u16(data, at + 17)?
    let endpoint = ctl.Endpoint(address: id.canonical_ipv6(raw)?, port: port, family: .V6)
    let _ = ctl.validate_endpoint(endpoint)?
    Ok(EndpointPart(value: endpoint, next: at + 19))
  } else {
    Err(xerr.XnetError.Invalid(f"unknown endpoint family code {code}"))
  }
}

## Encodes one validated peer record.
export pure encode_peer(peer: ctl.Peer) -> Result[Bytes, Error] {
  let checked = ctl.validate_peer(peer)?
  var chunks: List[Bytes] = [
    put_name(checked.device)?, checked.control_key, checked.wg_key, checked.binding,
    id.ipv4_bytes(checked.v4)?, id.ipv6_bytes(checked.v6)?, bytes.from_ints([checked.endpoints.len()])?,
  ]
  for endpoint in checked.endpoints {
    chunks = [@chunks, encode_endpoint(endpoint)?]
  }
  chunks = [@chunks, put_u64(checked.expires_ms)?]
  Ok(bytes.concat(chunks))
}

pure decode_peer(data: Bytes, at: Int) -> Result[PeerPart, Error] {
  let name = name_field(data, at)?
  let control = fixed(data, name.next, 32)?
  let wg = fixed(data, name.next + 32, 32)?
  let binding = fixed(data, name.next + 64, 64)?
  let v4raw = fixed(data, name.next + 128, 4)?
  let v6raw = fixed(data, name.next + 132, 16)?
  let count = u8(data, name.next + 148)?
  if count > ctl.MAX_ENDPOINTS { return Err(xerr.XnetError.Bounds(limit: ctl.MAX_ENDPOINTS, received: count)) }
  var next = name.next + 149
  var endpoints: List[ctl.Endpoint] = []
  for _ in range(count) {
    let part = decode_endpoint(data, next)?
    endpoints = [@endpoints, part.value]
    next = part.next
  }
  let expires = u64(data, next)?
  let peer = ctl.Peer(
    device: name.value, control_key: control, wg_key: wg, binding: binding,
    v4: id.ipv4_text(v4raw)?, v6: id.canonical_ipv6(v6raw)?, endpoints: endpoints, expires_ms: expires,
  )
  Ok(PeerPart(value: ctl.validate_peer(peer)?, next: next + 8))
}

## Encodes one validated trust anchor.
export pure encode_anchor(anchor: ctl.TrustAnchor) -> Result[Bytes, Error] {
  let checked = ctl.validate_trust_anchor(anchor)?
  Ok(bytes.concat([put_name(checked.controller)?, checked.ca_sha256, encode_endpoint(checked.endpoint)?]))
}

pure decode_anchor(data: Bytes, at: Int) -> Result[AnchorPart, Error] {
  let controller = name_field(data, at)?
  let ca = fixed(data, controller.next, 32)?
  let endpoint = decode_endpoint(data, controller.next + 32)?
  let anchor = ctl.TrustAnchor(controller: controller.value, ca_sha256: ca, endpoint: endpoint.value)
  Ok(AnchorPart(value: ctl.validate_trust_anchor(anchor)?, next: endpoint.next))
}

## Encodes one validated invitation.
export pure encode_invitation(invitation: ctl.Invitation) -> Result[Bytes, Error] {
  let checked = ctl.validate_invitation(invitation)?
  let id_bytes = bytes.from_text(checked.id)
  var chunks: List[Bytes] = [
    bytes.from_ints([id_bytes.len()])?, id_bytes, put_u64(checked.issued_ms)?, put_u64(checked.expires_ms)?,
  ]
  if let name = checked.used_by {
    chunks = [@chunks, bytes.from_ints([1])?, put_name(name)?]
  } else {
    chunks = [@chunks, bytes.from_ints([0])?]
  }
  chunks = [@chunks, encode_anchor(checked.controller)?, bytes.from_ints([checked.nonce.len()])?, checked.nonce]
  Ok(bytes.concat(chunks))
}

## Decodes one invitation from untrusted bytes, refusing malformed or trailing input.
export pure decode_invitation(data: Bytes) -> Result[ctl.Invitation, Error] {
  if data.len() > wire.CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: data.len())) }
  let id_len = u8(data, 0)?
  if id_len < 1 or id_len > 64 { return Err(xerr.XnetError.Invalid("invitation id length is out of range")) }
  let id_text = fixed(data, 1, id_len).utf8()?
  let issued = u64(data, 1 + id_len)?
  let expires = u64(data, 9 + id_len)?
  let used_flag = u8(data, 17 + id_len)?
  var next = 18 + id_len
  var used: Str? = null
  if used_flag == 1 {
    let name = name_field(data, next)?
    used = name.value
    next = name.next
  } else if used_flag != 0 {
    return Err(xerr.XnetError.Invalid("invitation used flag is not 0 or 1"))
  }
  let anchor = decode_anchor(data, next)?
  next = anchor.next
  let nonce_len = u8(data, next)?
  if nonce_len < ctl.NONCE_MIN_BYTES or nonce_len > ctl.NONCE_MAX_BYTES {
    return Err(xerr.XnetError.Bounds(limit: ctl.NONCE_MAX_BYTES, received: nonce_len))
  }
  let nonce = fixed(data, next + 1, nonce_len)?
  next += 1 + nonce_len
  if next != data.len() { return Err(xerr.XnetError.Invalid("invitation carries trailing bytes")) }
  let invitation = ctl.Invitation(id: id_text, issued_ms: issued, expires_ms: expires, used_by: used, controller: anchor.value, nonce: nonce)
  ctl.validate_invitation(invitation)
}

## Encodes one validated snapshot.
export pure encode_snapshot(snapshot: ctl.Snapshot) -> Result[Bytes, Error] {
  let checked = ctl.validate_snapshot(snapshot)?
  var chunks: List[Bytes] = [
    put_u64(checked.generation)?, put_u64(checked.issued_ms)?, put_u64(checked.expires_ms)?,
    encode_peer(checked.self)?, put_u16(checked.peers.len())?,
  ]
  for peer in checked.peers {
    chunks = [@chunks, encode_peer(peer)?]
  }
  Ok(bytes.concat(chunks))
}

## Decodes one snapshot from untrusted bytes and validates it as a whole.
export pure decode_snapshot(data: Bytes) -> Result[ctl.Snapshot, Error] {
  if data.len() > wire.CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: data.len())) }
  let generation = u64(data, 0)?
  let issued = u64(data, 8)?
  let expires = u64(data, 16)?
  let self = decode_peer(data, 24)?
  let count = u16(data, self.next)?
  if count > ctl.MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: ctl.MAX_PEERS, received: count)) }
  var next = self.next + 2
  var peers: List[ctl.Peer] = []
  for _ in range(count) {
    let part = decode_peer(data, next)?
    peers = [@peers, part.value]
    next = part.next
  }
  if next != data.len() { return Err(xerr.XnetError.Invalid("snapshot carries trailing bytes")) }
  ctl.validate_snapshot(ctl.Snapshot(generation: generation, issued_ms: issued, expires_ms: expires, self: self.value, peers: peers))
}

## Encodes one peer update: the peer, then a flag and its continuity proof when present.
export pure encode_update(update: ctl.PeerUpdate) -> Result[Bytes, Error] {
  let peer = encode_peer(update.peer)?
  if let proof = update.continuity {
    if proof.len() != ctl.BINDING_BYTES { return Err(xerr.XnetError.Invalid("continuity proof must be 64 bytes")) }
    Ok(bytes.concat([peer, bytes.from_ints([1])?, proof]))
  } else {
    Ok(bytes.concat([peer, bytes.from_ints([0])?]))
  }
}

pure decode_update(data: Bytes, at: Int) -> Result[UpdatePart, Error] {
  let peer = decode_peer(data, at)?
  let flag = u8(data, peer.next)?
  if flag == 1 {
    let proof = fixed(data, peer.next + 1, ctl.BINDING_BYTES)?
    Ok(UpdatePart(value: ctl.PeerUpdate(peer: peer.value, continuity: proof), next: peer.next + 1 + ctl.BINDING_BYTES))
  } else if flag == 0 {
    Ok(UpdatePart(value: ctl.PeerUpdate(peer: peer.value, continuity: null), next: peer.next + 1))
  } else {
    Err(xerr.XnetError.Invalid("peer update flag is not 0 or 1"))
  }
}

## Encodes one delta's peers, names and updates.
export pure encode_delta(delta: ctl.Delta) -> Result[Bytes, Error] {
  var chunks: List[Bytes] = [
    put_u64(delta.generation)?, put_u64(delta.base)?, put_u64(delta.issued_ms)?, put_u64(delta.expires_ms)?,
    put_u16(delta.added.len())?,
  ]
  for peer in delta.added { chunks = [@chunks, encode_peer(peer)?] }
  chunks = [@chunks, put_u16(delta.removed.len())?]
  for name in delta.removed { chunks = [@chunks, put_name(name)?] }
  chunks = [@chunks, put_u16(delta.changed.len())?]
  for update in delta.changed { chunks = [@chunks, encode_update(update)?] }
  Ok(bytes.concat(chunks))
}

## Decodes one delta from untrusted bytes; bounds, names and peer records are
## validated here, while apply checks generations, proofs and uniqueness.
export pure decode_delta(data: Bytes) -> Result[ctl.Delta, Error] {
  if data.len() > wire.CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: data.len())) }
  let generation = u64(data, 0)?
  let base = u64(data, 8)?
  let issued = u64(data, 16)?
  let expires = u64(data, 24)?
  let added_count = u16(data, 32)?
  if added_count > ctl.MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: ctl.MAX_PEERS, received: added_count)) }
  var next = 34
  var added: List[ctl.Peer] = []
  for _ in range(added_count) {
    let part = decode_peer(data, next)?
    added = [@added, part.value]
    next = part.next
  }
  let removed_count = u16(data, next)?
  if removed_count > ctl.MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: ctl.MAX_PEERS, received: removed_count)) }
  next += 2
  var removed: List[Str] = []
  for _ in range(removed_count) {
    let part = name_field(data, next)?
    removed = [@removed, part.value]
    next = part.next
  }
  let changed_count = u16(data, next)?
  if changed_count > ctl.MAX_PEERS { return Err(xerr.XnetError.Bounds(limit: ctl.MAX_PEERS, received: changed_count)) }
  next += 2
  var changed: List[ctl.PeerUpdate] = []
  for _ in range(changed_count) {
    let part = decode_update(data, next)?
    changed = [@changed, part.value]
    next = part.next
  }
  if next != data.len() { return Err(xerr.XnetError.Invalid("delta carries trailing bytes")) }
  Ok(ctl.Delta(generation: generation, base: base, issued_ms: issued, expires_ms: expires, added: added, removed: removed, changed: changed))
}
