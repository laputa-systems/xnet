##! Relay frame payload layouts carried inside `contracts.wire.RelayFrame`.
##!
##! The relay interprets only routing metadata: the grant and endpoint in a bind,
##! the destination or source device name beside a payload, and rejection text.
##! Opaque payload bytes are copied without inspection. Every field is bounded
##! and every decoder refuses trailing bytes.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire

## Largest valid controller-issued grant token, in bytes.
export const MAX_GRANT_BYTES = 10 + id.NAME_BYTES + relay.TAG_BYTES

## Largest rejection reason, in bytes.
export const MAX_REASON_BYTES = 255

## A bind request: a controller grant and the endpoint the client binds.
export type BindRequest = {grant: Bytes, endpoint: ctl.Endpoint}

## A bind acknowledgment: the admitted device and when its binding expires.
export type BindAck = {device: Str, expires_ms: Int}

## A routed payload with the peer device named beside it.
export type Routed = {peer: Str, payload: Bytes}

## Encodes the routing metadata of a Bind frame.
export pure encode_bind(grant: Bytes, endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  if grant.len() < 10 + relay.TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant is shorter than its header")) }
  if grant.len() > MAX_GRANT_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_GRANT_BYTES, received: grant.len())) }
  let endpoint_bytes = encode_endpoint(endpoint)?
  let grant_bytes = bytes.pack_be(grant.len(), 2)?
  let payload = bytes.concat([grant_bytes, grant, endpoint_bytes])
  if payload.len() > wire.RELAY_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: payload.len())) }
  Ok(payload)
}

## Decodes a Bind frame payload exactly.
export pure decode_bind(data: Bytes) -> Result[BindRequest, Error] {
  if data.len() < 2 { return Err(xerr.XnetError.Invalid("bind payload is shorter than its header")) }
  let grant_len = bytes.unpack_be(data, 2, 0)?
  if grant_len < 10 + relay.TAG_BYTES { return Err(xerr.XnetError.Invalid("relay grant is shorter than its header")) }
  if grant_len > MAX_GRANT_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_GRANT_BYTES, received: grant_len)) }
  if data.len() < 2 + grant_len { return Err(xerr.XnetError.Invalid("bind payload is shorter than its grant")) }
  let grant = data.slice(2, grant_len)
  let decoded = decode_endpoint(data, 2 + grant_len)?
  if decoded.end != data.len() { return Err(xerr.XnetError.Invalid("bind payload has trailing bytes")) }
  Ok(BindRequest(grant:, endpoint: decoded.endpoint))
}

## Encodes a BindAck payload.
export pure encode_bind_ack(device: Str, expires_ms: Int) -> Result[Bytes, Error] {
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  if expires_ms < 0 { return Err(xerr.XnetError.Invalid("binding expiry is negative")) }
  let name = bytes.from_text(device)
  let length = bytes.from_ints([name.len()])?
  let expiry = bytes.pack_be(expires_ms, 8)?
  Ok(bytes.concat([length, name, expiry]))
}

## Decodes a BindAck payload exactly.
export pure decode_bind_ack(data: Bytes) -> Result[BindAck, Error] {
  if data.len() < 10 { return Err(xerr.XnetError.Invalid("bind-ack payload is shorter than its header")) }
  let length = data.byte_at(0) ?? 255
  if length == 0 or length > id.NAME_BYTES { return Err(xerr.XnetError.Invalid("bind-ack carries an invalid device name")) }
  if data.len() != 1 + length + 8 { return Err(xerr.XnetError.Invalid("bind-ack payload has a wrong length")) }
  let device = data.slice(1, length).utf8()?
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let expires_ms = bytes.unpack_be(data, 8, 1 + length)?
  Ok(BindAck(device:, expires_ms:))
}

## Encodes a Send frame payload carrying destination metadata and opaque payload.
export pure encode_send(to: Str, payload: Bytes) -> Result[Bytes, Error] {
  encode_routed(to, payload, "send")
}

## Decodes a Send frame payload exactly.
export pure decode_send(data: Bytes) -> Result[Routed, Error] {
  decode_routed(data)
}

## Encodes a Deliver frame payload carrying source metadata and opaque payload.
export pure encode_deliver(from: Str, payload: Bytes) -> Result[Bytes, Error] {
  encode_routed(from, payload, "deliver")
}

## Decodes a Deliver frame payload exactly.
export pure decode_deliver(data: Bytes) -> Result[Routed, Error] {
  decode_routed(data)
}

## Encodes a Rejected frame payload.
export pure encode_rejected(reason: Str) -> Result[Bytes, Error] {
  let text = bytes.from_text(reason)
  if text.len() > MAX_REASON_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_REASON_BYTES, received: text.len())) }
  let length = bytes.from_ints([text.len()])?
  Ok(bytes.concat([length, text]))
}

## Decodes a Rejected frame payload exactly.
export pure decode_rejected(data: Bytes) -> Result[Str, Error] {
  if data.len() < 1 { return Err(xerr.XnetError.Invalid("rejected payload is shorter than its header")) }
  let length = data.byte_at(0) ?? 255
  if length > MAX_REASON_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_REASON_BYTES, received: length)) }
  if data.len() != 1 + length { return Err(xerr.XnetError.Invalid("rejected payload has a wrong length")) }
  data.slice(1, length).utf8()
}

## The empty payload of a Keepalive frame.
export pure keepalive() -> Result[Bytes, Error] {
  bytes.zero(0)
}

## Encodes one typed endpoint field.
export pure encode_endpoint(endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  guard id.endpoint_ok(endpoint.address, endpoint.port, endpoint.family) else {
    return Err(xerr.XnetError.Invalid("invalid binding endpoint"))
  }
  let address = bytes.from_text(endpoint.address)
  if address.len() > 39 { return Err(xerr.XnetError.Bounds(limit: 39, received: address.len())) }
  let family = bytes.from_ints([family_code(endpoint.family)])?
  let port = bytes.pack_be(endpoint.port, 2)?
  let length = bytes.from_ints([address.len()])?
  Ok(bytes.concat([family, port, length, address]))
}

type EndpointDecode = {endpoint: ctl.Endpoint, end: Int}

pure decode_endpoint(data: Bytes, at: Int) -> Result[EndpointDecode, Error] {
  if data.len() < at + 4 { return Err(xerr.XnetError.Invalid("binding endpoint is shorter than its header")) }
  let family = decode_family(data.byte_at(at) ?? 0)?
  let port = bytes.unpack_be(data, 2, at + 1)?
  let length = data.byte_at(at + 3) ?? 0
  var cursor = at + 4
  if length == 0 or data.len() < cursor + length {
    return Err(xerr.XnetError.Invalid("binding endpoint address is truncated"))
  }
  let address = data.slice(cursor, length).utf8()?
  cursor += length
  guard id.endpoint_ok(address, port, family) else {
    return Err(xerr.XnetError.Invalid("invalid binding endpoint"))
  }
  Ok(EndpointDecode(endpoint: ctl.Endpoint(address:, port:, family:), end: cursor))
}

pure encode_routed(peer: Str, payload: Bytes, label: Str) -> Result[Bytes, Error] {
  guard id.name_ok(peer) else { return Err(xerr.XnetError.Invalid(f"invalid {label} peer {peer}")) }
  let name = bytes.from_text(peer)
  let length = bytes.from_ints([name.len()])?
  let total = 1 + name.len() + payload.len()
  if total > wire.RELAY_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: total)) }
  Ok(bytes.concat([length, name, payload]))
}

pure decode_routed(data: Bytes) -> Result[Routed, Error] {
  if data.len() < 1 { return Err(xerr.XnetError.Invalid("routed payload is shorter than its header")) }
  let length = data.byte_at(0) ?? 255
  if length == 0 or length > id.NAME_BYTES { return Err(xerr.XnetError.Invalid("routed payload has an invalid peer name")) }
  if data.len() < 1 + length { return Err(xerr.XnetError.Invalid("routed payload is shorter than its peer name")) }
  let peer = data.slice(1, length).utf8()?
  guard id.name_ok(peer) else { return Err(xerr.XnetError.Invalid(f"invalid routed peer {peer}")) }
  let payload = data.slice(1 + length, data.len() - 1 - length)
  if payload.len() > wire.RELAY_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: payload.len())) }
  Ok(Routed(peer:, payload:))
}

pure family_code(family: id.IpFamily) -> Int {
  if family == .V4 { 1 } else { 2 }
}

pure decode_family(code: Int) -> Result[id.IpFamily, Error] {
  match code {
    1 => Ok(.V4)
    2 => Ok(.V6)
    else => Err(xerr.XnetError.Invalid(f"binding endpoint family {code}"))
  }
}
