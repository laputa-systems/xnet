##! WireGuard packet classification and index access per the standard protocol.
##!
##! xnet does not implement WireGuard cryptography here. These parsers inspect
##! only the unencrypted outer fields the transport and relay layers must route
##! on: message type, reserved bytes, sender and receiver indices, and the data
##! counter. Malformed lengths and reserved bytes are refused.

use bytes
use contracts.error as xerr

## Exact size of a WireGuard handshake initiation message.
export const HANDSHAKE_INIT_BYTES = 148

## Exact size of a WireGuard handshake response message.
export const HANDSHAKE_RESPONSE_BYTES = 92

## Exact size of a WireGuard cookie reply message.
export const COOKIE_REPLY_BYTES = 80

## Size of the unencrypted transport data header: type, reserved, receiver index, counter.
export const TRANSPORT_HEADER_BYTES = 16

## Smallest transport data message: header plus the 16-byte authentication tag.
export const TRANSPORT_MIN_BYTES = 32

## Largest datagram a relay or adapter accepts as one WireGuard packet.
export const PACKET_MAX_BYTES = 65535

## Outer WireGuard message types.
export enum PacketKind: Str {
  HandshakeInit = "handshake-init", HandshakeResponse = "handshake-response",
  CookieReply = "cookie-reply", TransportData = "transport-data"
}

## Unencrypted index fields of one message. A handshake initiation has a sender
## index only; a cookie reply has a receiver index only.
export type Indexes = {sender: Int?, receiver: Int?}

## Classifies one WireGuard packet, enforcing exact lengths and zero reserved bytes.
export pure classify(data: Bytes) -> Result[PacketKind, Error] {
  if data.len() < 4 { return Err(xerr.XnetError.Invalid("packet is shorter than its type header")) }
  if data.len() > PACKET_MAX_BYTES { return Err(xerr.XnetError.Bounds(limit: PACKET_MAX_BYTES, received: data.len())) }
  let kind = data.byte_at(0) ?? 0
  for offset in [1, 2, 3] {
    if (data.byte_at(offset) ?? 1) != 0 { return Err(xerr.XnetError.Invalid("reserved packet bytes are not zero")) }
  }
  match kind {
    1 => exact(data, HANDSHAKE_INIT_BYTES, .HandshakeInit)
    2 => exact(data, HANDSHAKE_RESPONSE_BYTES, .HandshakeResponse)
    3 => exact(data, COOKIE_REPLY_BYTES, .CookieReply)
    4 => transport(data)
    else => Err(xerr.XnetError.Invalid(f"unknown WireGuard message type {kind}"))
  }
}

pure exact(data: Bytes, wanted: Int, kind: PacketKind) -> Result[PacketKind, Error] {
  if data.len() != wanted {
    return Err(xerr.XnetError.Invalid(f"message has {data.len()} bytes, expected {wanted}"))
  }
  Ok(kind)
}

pure transport(data: Bytes) -> Result[PacketKind, Error] {
  if data.len() < TRANSPORT_MIN_BYTES {
    return Err(xerr.XnetError.Bounds(limit: TRANSPORT_MIN_BYTES, received: data.len()))
  }
  Ok(.TransportData)
}

## Reads the sender and receiver indices at their fixed offsets for the message type.
export pure indexes(data: Bytes) -> Result[Indexes, Error] {
  let kind = classify(data)?
  match kind {
    HandshakeInit => Ok(Indexes(sender: bytes.unpack_le(data, 4, 4)?, receiver: null))
    HandshakeResponse => Ok(Indexes(sender: bytes.unpack_le(data, 4, 4)?, receiver: bytes.unpack_le(data, 4, 8)?))
    CookieReply => Ok(Indexes(sender: null, receiver: bytes.unpack_le(data, 4, 4)?))
    TransportData => Ok(Indexes(sender: null, receiver: bytes.unpack_le(data, 4, 4)?))
  }
}

## Reads the 64-bit transport data counter from its header offset.
export pure counter(data: Bytes) -> Result[Int, Error] {
  let kind = classify(data)?
  if kind != TransportData { return Err(xerr.XnetError.Invalid("a counter exists only on transport data")) }
  bytes.unpack_le(data, 8, 8)
}

## Whether a packet is a handshake message rather than transport data.
export pure handshake(kind: PacketKind) -> Bool {
  match kind {
    HandshakeInit => true
    HandshakeResponse => true
    CookieReply => false
    TransportData => false
  }
}
