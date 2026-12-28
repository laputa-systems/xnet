##! Canonical framing for the control channel and the encrypted relay.
##!
##! The control channel is a length-prefixed binary envelope inside the
##! authenticated TLS stream. The relay uses its own length-prefixed binary
##! envelope over TLS so relayed WireGuard packets stay opaque bytes. Every
##! reader enforces an explicit bound before allocating or copying. Payload
##! bodies for snapshots, deltas and invitations are defined in
##! `contracts.codec`.

use bytes
use contracts.error as xerr
use contracts.identity as id

## Largest control envelope body, in bytes: a full snapshot of `MAX_PEERS`
## maximum-size peer records plus header fits inside this bound.
export const CONTROL_BYTES = 4194304

## Largest relay frame payload, in bytes: one maximum-size IPv4/IPv6 datagram
## (65535 bytes) padded to the 16-byte WireGuard block boundary, plus the 16-byte
## transport header and 16-byte authentication tag = 65568.
export const RELAY_BYTES = 65568

## Control envelope protocol version.
export const VERSION = 1

## Envelope family carried by the control channel.
export enum ControlKind: Str {
  Hello = "hello", Enroll = "enroll", EnrollResult = "enroll-result", MapSnapshot = "map-snapshot",
  MapDelta = "map-delta", Acknowledge = "acknowledge", Revoke = "revoke", Rotate = "rotate", Refused = "refused"
}

## One control envelope: a checked kind and its bounded body.
export type ControlFrame = {kind: ControlKind, body: Bytes}

## Envelope family carried by the relay channel. `Bind` carries the device name
## and grant token; `Send` and `Deliver` carry the authenticated sender and the
## destination device name around an opaque payload.
export enum RelayKind: Str {
  Bind = "bind", BindAck = "bind-ack", Send = "send", Deliver = "deliver", Keepalive = "keepalive", Rejected = "rejected"
}

## One relay envelope. `device` is the binding's device; `peer` is the destination
## device for `Send` and `Deliver`; `payload` is opaque; `envelope` is the exact
## encoded frame the decoder read.
export type RelayFrame = {kind: RelayKind, device: Str?, peer: Str?, payload: Bytes, envelope: Bytes}

## Encodes a control envelope: one version byte, one kind byte, a big-endian
## 32-bit body length, then the body.
export pure encode_control(kind: ControlKind, body: Bytes) -> Result[Bytes, Error] {
  if body.len() > CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CONTROL_BYTES, received: body.len()))
  }
  let head = bytes.from_ints([VERSION, control_code(kind)])?
  let size = bytes.pack_be(body.len(), 4)?
  Ok(bytes.concat([head, size, body]))
}

## Decodes one complete control envelope; trailing bytes are refused.
export pure decode_control(data: Bytes) -> Result[ControlFrame, Error] {
  if data.len() < 6 { return Err(xerr.XnetError.Invalid("control frame is shorter than its header")) }
  let version = byte(data, 0)?
  if version != VERSION { return Err(xerr.XnetError.Unsupported(f"control frame version {version}")) }
  let code = byte(data, 1)?
  guard let kind = control_kind(code) else { return Err(xerr.XnetError.Invalid(f"control frame kind {code}")) }
  let size = bytes.unpack_be(data, 4, 2)?
  if size > CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: CONTROL_BYTES, received: size)) }
  if data.len() != 6 + size { return Err(xerr.XnetError.Invalid(f"control frame declares {size} body bytes, carries {data.len() - 6}")) }
  Ok(ControlFrame(kind: kind, body: data.slice(6, size)))
}

## Encodes one relay envelope: a big-endian 32-bit body length, one kind byte, a
## device-name length byte and bytes (0 for none), a peer-name length byte and
## bytes (0 for none), then the opaque payload. Field requirements:
## Bind: device and non-empty payload (the grant token); BindAck: device;
## Send/Deliver: device, peer and non-empty payload; Keepalive: device only;
## Rejected: device, non-empty UTF-8 reason in payload.
export pure encode_relay(kind: RelayKind, device: Str?, peer: Str?, payload: Bytes) -> Result[Bytes, Error] {
  if payload.len() > RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: RELAY_BYTES, received: payload.len()))
  }
  let device_bytes = relay_name_field(device)?
  let peer_bytes = relay_name_field(peer)?
  let _ = relay_shape_ok(kind, device, peer, payload)?
  let body_len = 3 + device_bytes.len() + peer_bytes.len() + payload.len()
  let size = bytes.pack_be(body_len, 4)?
  let prefix = bytes.from_ints([relay_code(kind), device_bytes.len(), peer_bytes.len()])?
  Ok(bytes.concat([size, prefix, device_bytes, peer_bytes, payload]))
}

## Decodes one complete relay envelope from untrusted bytes; trailing bytes,
## oversized bodies, malformed names and kind/field mismatches are refused.
export pure decode_relay(data: Bytes) -> Result[RelayFrame, Error] {
  if data.len() < 7 { return Err(xerr.XnetError.Invalid("relay frame is shorter than its header")) }
  let declared = bytes.unpack_be(data, 4, 0)?
  if declared < 3 { return Err(xerr.XnetError.Invalid("relay frame declares an empty body")) }
  if declared - 3 > 2 * id.NAME_BYTES + RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: 2 * id.NAME_BYTES + RELAY_BYTES, received: declared - 3))
  }
  if data.len() != 4 + declared { return Err(xerr.XnetError.Invalid(f"relay frame declares {declared} bytes, carries {data.len() - 4}")) }
  let code = data.byte_at(4) ?? -1
  guard let kind = relay_kind(code) else { return Err(xerr.XnetError.Invalid(f"relay frame kind {code}")) }
  let device_len = data.byte_at(5) ?? -1
  let peer_len = data.byte_at(6) ?? -1
  if device_len > id.NAME_BYTES or peer_len > id.NAME_BYTES {
    var longest = device_len
    if peer_len > longest { longest = peer_len }
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: longest))
  }
  let names_len = 7 + device_len + peer_len
  if names_len > 4 + declared { return Err(xerr.XnetError.Invalid("relay frame names exceed its body")) }
  let payload_len = declared - 3 - device_len - peer_len
  if payload_len > RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: RELAY_BYTES, received: payload_len))
  }
  let device = relay_name_value(data.slice(7, device_len))?
  let peer = relay_name_value(data.slice(7 + device_len, peer_len))?
  let payload = data.slice(names_len, payload_len)
  let _ = relay_shape_ok(kind, device, peer, payload)?
  Ok(RelayFrame(kind: kind, device: device, peer: peer, payload: payload, envelope: data))
}

## The Deliver envelope for an accepted Send frame. Both relay kinds share the
## same layout, so only the kind byte changes; `envelope` must be the bytes
## `decode_relay` accepted as a `Send` frame.
export pure relay_deliver_envelope(envelope: Bytes) -> Result[Bytes, Error] {
  if envelope.len() < 7 { return Err(xerr.XnetError.Invalid("relay frame is shorter than its header")) }
  if (envelope.byte_at(4) ?? -1) != relay_code(.Send) {
    return Err(xerr.XnetError.Invalid("relay frame is not a send"))
  }
  let kind = bytes.from_ints([relay_code(.Deliver)])?
  Ok(bytes.concat([envelope.slice(0, 4), kind, envelope.slice(5, envelope.len() - 5)]))
}

pure relay_name_field(name: Str?) -> Result[Bytes, Error] {
  if let value = name {
    guard id.name_ok(value) else { return Err(xerr.XnetError.Invalid(f"invalid device name {value}")) }
    Ok(bytes.from_text(value))
  } else {
    Ok(bytes.zero(0)?)
  }
}

pure relay_name_value(raw: Bytes) -> Result[Str?, Error] {
  if raw.len() == 0 { return Ok(null) }
  let text = raw.utf8()?
  guard id.name_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid device name {text}")) }
  Ok(text)
}

pure relay_shape_ok(kind: RelayKind, device: Str?, peer: Str?, payload: Bytes) -> Result[Unit, Error] {
  if device == null { return Err(xerr.XnetError.Invalid("a relay frame needs a device")) }
  match kind {
    Bind => {
      if peer != null or payload.len() == 0 { return Err(xerr.XnetError.Invalid("a bind carries a device and grant token only")) }
    }
    BindAck => {
      if peer != null { return Err(xerr.XnetError.Invalid("a bind acknowledgement carries a device only")) }
    }
    Send => {
      if peer == null or payload.len() == 0 { return Err(xerr.XnetError.Invalid("a send needs a destination and payload")) }
    }
    Deliver => {
      if peer == null or payload.len() == 0 { return Err(xerr.XnetError.Invalid("a delivery needs a destination and payload")) }
    }
    Keepalive => {
      if peer != null or payload.len() != 0 { return Err(xerr.XnetError.Invalid("a keepalive carries a device only")) }
    }
    Rejected => {
      if peer != null or payload.len() == 0 or payload.len() > 256 { return Err(xerr.XnetError.Invalid("a rejection carries a short reason")) }
    }
  }
  Ok(())
}

pure byte(data: Bytes, index: Int) -> Result[Int, Error] {
  let value = data.byte_at(index) ?? -1
  if value < 0 { return Err(xerr.XnetError.Invalid(f"missing byte at offset {index}")) }
  Ok(value)
}

pure control_code(kind: ControlKind) -> Int {
  match kind {
    Hello => 1
    Enroll => 2
    EnrollResult => 3
    MapSnapshot => 4
    MapDelta => 5
    Acknowledge => 6
    Revoke => 7
    Rotate => 8
    Refused => 9
  }
}

pure control_kind(code: Int) -> ControlKind? {
  match code {
    1 => .Hello
    2 => .Enroll
    3 => .EnrollResult
    4 => .MapSnapshot
    5 => .MapDelta
    6 => .Acknowledge
    7 => .Revoke
    8 => .Rotate
    9 => .Refused
    else => null
  }
}

pure relay_code(kind: RelayKind) -> Int {
  match kind {
    Bind => 1
    BindAck => 2
    Send => 3
    Deliver => 4
    Keepalive => 5
    Rejected => 6
  }
}

pure relay_kind(code: Int) -> RelayKind? {
  match code {
    1 => .Bind
    2 => .BindAck
    3 => .Send
    4 => .Deliver
    5 => .Keepalive
    6 => .Rejected
    else => null
  }
}
