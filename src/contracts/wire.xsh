##! Canonical framing for the control channel and the encrypted relay.
##!
##! The control channel is a length-prefixed binary envelope inside the
##! authenticated TLS stream. The relay uses its own length-prefixed binary
##! envelope over TLS so relayed WireGuard packets stay opaque bytes. Every
##! reader enforces an explicit bound before allocating or copying.

use bytes
use contracts.error as xerr

## Largest control envelope body, in bytes.
export const CONTROL_BYTES = 1048576

## Largest relay frame payload, in bytes: one maximum-size IPv4/IPv6 datagram plus
## room for the WireGuard transport header and authentication tag.
export const RELAY_BYTES = 65536

## Control envelope protocol version.
export const VERSION = 1

## Envelope family carried by the control channel.
export enum ControlKind: Str {
  Hello = "hello", Enroll = "enroll", EnrollResult = "enroll-result", MapSnapshot = "map-snapshot",
  MapDelta = "map-delta", Acknowledge = "acknowledge", Revoke = "revoke", Rotate = "rotate", Refused = "refused"
}

## One control envelope: a checked kind and its bounded body.
export type ControlFrame = {kind: ControlKind, body: Bytes}

## Envelope family carried by the relay channel.
export enum RelayKind: Str {
  Bind = "bind", BindAck = "bind-ack", Send = "send", Deliver = "deliver", Keepalive = "keepalive", Rejected = "rejected"
}

## One relay envelope. `payload` is opaque bytes: a relay never parses or decrypts it.
export type RelayFrame = {kind: RelayKind, payload: Bytes}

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

## Encodes one relay envelope: a big-endian 32-bit body length, one kind byte,
## then the payload. A relay enforces `RELAY_BYTES` before reading.
export pure encode_relay(kind: RelayKind, payload: Bytes) -> Result[Bytes, Error] {
  if payload.len() > RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: RELAY_BYTES, received: payload.len()))
  }
  let size = bytes.pack_be(payload.len() + 1, 4)?
  let code = bytes.from_ints([relay_code(kind)])?
  Ok(bytes.concat([size, code, payload]))
}

## Decodes one complete relay envelope; trailing bytes are refused.
export pure decode_relay(data: Bytes) -> Result[RelayFrame, Error] {
  if data.len() < 5 { return Err(xerr.XnetError.Invalid("relay frame is shorter than its header")) }
  let declared = bytes.unpack_be(data, 4, 0)?
  if declared < 1 { return Err(xerr.XnetError.Invalid("relay frame declares an empty body")) }
  if declared - 1 > RELAY_BYTES { return Err(xerr.XnetError.Bounds(limit: RELAY_BYTES, received: declared - 1)) }
  if data.len() != 4 + declared { return Err(xerr.XnetError.Invalid(f"relay frame declares {declared} bytes, carries {data.len() - 4}")) }
  let code = byte(data, 4)?
  guard let kind = relay_kind(code) else { return Err(xerr.XnetError.Invalid(f"relay frame kind {code}")) }
  Ok(RelayFrame(kind: kind, payload: data.slice(5, declared - 1)))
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
