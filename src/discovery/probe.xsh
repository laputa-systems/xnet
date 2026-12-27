##! Discovery probe encoding and a loopback echo exchange for endpoint observation.
##!
##! A challenge carries a nonce and no endpoint; an answer echoes the nonce and
##! carries the endpoint the server observed for the client's datagram. Both
##! forms are bounded opaque byte strings built with `bytes` and are parsed
##! without allocating past `MAX_PROBE_BYTES`. Observed transport addresses are
##! checked for address syntax only: a loopback or private observation is a
##! legitimate probe result, unlike an underlay endpoint advertisement.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use net

## Probe wire version.
export const PROBE_VERSION = 1

## Size of a probe nonce, in bytes.
export const NONCE_BYTES = 16

## Largest opaque payload carried by a probe, in bytes.
export const MAX_PAYLOAD_BYTES = 32

## Largest encoded probe message, in bytes.
export const MAX_PROBE_BYTES = 1 + 1 + NONCE_BYTES + 1 + MAX_PAYLOAD_BYTES + 1 + 1 + 2 + 1 + 39

## Probe message family.
export enum ProbeKind: Str { Challenge = "challenge", Answer = "answer" }

## One discovery probe: challenge without an endpoint, answer with the observed endpoint.
export type ProbeMessage = {kind: ProbeKind, nonce: Bytes, endpoint: ctl.Endpoint?, payload: Bytes}

## Result of the loopback echo exchange: the observed client endpoint and echoed data.
export type Observation = {endpoint: ctl.Endpoint, nonce: Bytes, payload: Bytes}

## Encodes one probe message after validating its bounds and shape.
export pure encode(message: ProbeMessage) -> Result[Bytes, Error] {
  let _ = validate(message)?
  let version = bytes.from_ints([PROBE_VERSION])?
  let kind = bytes.from_ints([kind_code(message.kind)])?
  let nonce = message.nonce
  let payload_len = bytes.from_ints([message.payload.len()])?
  var parts = [version, kind, nonce, payload_len, message.payload]
  if let endpoint = message.endpoint {
    parts = [@parts, bytes.from_ints([1])?, encode_endpoint(endpoint)?]
  } else {
    parts = [@parts, bytes.from_ints([0])?]
  }
  let encoded = bytes.concat(parts)
  if encoded.len() > MAX_PROBE_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_PROBE_BYTES, received: encoded.len())) }
  Ok(encoded)
}

## Decodes one complete probe message; trailing bytes are refused.
export pure decode(data: Bytes) -> Result[ProbeMessage, Error] {
  if data.len() > MAX_PROBE_BYTES { return Err(xerr.XnetError.Bounds(limit: MAX_PROBE_BYTES, received: data.len())) }
  let header_bytes = 1 + 1 + NONCE_BYTES + 1 + 1
  if data.len() < header_bytes { return Err(xerr.XnetError.Invalid("probe message is shorter than its header")) }
  let version = data.byte_at(0) ?? 0
  if version != PROBE_VERSION { return Err(xerr.XnetError.Unsupported(f"probe version {version}")) }
  let code = data.byte_at(1) ?? 0
  let kind = decode_kind(code)?
  let nonce = data.slice(2, NONCE_BYTES)
  let payload_len = data.byte_at(2 + NONCE_BYTES) ?? 0
  if payload_len > MAX_PAYLOAD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: payload_len))
  }
  var at = 3 + NONCE_BYTES
  if data.len() < at + payload_len + 1 { return Err(xerr.XnetError.Invalid("probe message is shorter than its payload")) }
  let payload = data.slice(at, payload_len)
  at += payload_len
  let has_endpoint = data.byte_at(at) ?? 0
  at += 1
  var endpoint: ctl.Endpoint? = null
  if has_endpoint == 1 {
    let decoded = decode_endpoint(data, at)?
    endpoint = decoded.endpoint
    at = decoded.end
  } else if has_endpoint != 0 {
    return Err(xerr.XnetError.Invalid(f"probe endpoint flag {has_endpoint}"))
  }
  if at != data.len() { return Err(xerr.XnetError.Invalid("probe message has trailing bytes")) }
  let message = ProbeMessage(kind:, nonce:, endpoint:, payload:)
  let _ = validate(message)?
  Ok(message)
}

## Validates one probe message before encoding or after decoding.
export pure validate(message: ProbeMessage) -> Result[Unit, Error] {
  if message.nonce.len() != NONCE_BYTES {
    return Err(xerr.XnetError.Invalid(f"probe nonce has {message.nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  if message.payload.len() > MAX_PAYLOAD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: message.payload.len()))
  }
  match message.kind {
    Challenge => {
      if message.endpoint != null { return Err(xerr.XnetError.Invalid("a challenge carries no endpoint")) }
    }
    Answer => {
      if let endpoint = message.endpoint {
        guard observed_endpoint_ok(endpoint) else {
          return Err(xerr.XnetError.Invalid("invalid probe endpoint"))
        }
      } else {
        return Err(xerr.XnetError.Invalid("an answer carries an observed endpoint"))
      }
    }
  }
  Ok(())
}

## Whether an observed transport endpoint has valid address syntax and port.
export pure observed_endpoint_ok(endpoint: ctl.Endpoint) -> Bool {
  id.address_ok(endpoint.family, endpoint.address) and id.port_ok(endpoint.port)
}

## Builds the encoded challenge for `nonce` and opaque `payload`.
export pure challenge_message(nonce: Bytes, payload: Bytes) -> Result[Bytes, Error] {
  encode(ProbeMessage(kind: .Challenge, nonce: nonce, endpoint: null, payload: payload))
}

## Decodes one challenge and returns the encoded answer observing `endpoint`.
export pure answer_message(request: Bytes, endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  let decoded = decode(request)?
  if decoded.kind != .Challenge { return Err(xerr.XnetError.Invalid("probe request is not a challenge")) }
  encode(ProbeMessage(kind: .Answer, nonce: decoded.nonce, endpoint: endpoint, payload: decoded.payload))
}

## Runs a full challenge/answer exchange between two loopback UDP sockets.
export proc loopback_exchange(nonce: Bytes, payload: Bytes) -> Result[Observation, Error] {
  let server = net.udp_bind("127.0.0.1", 0)?
  let client = net.udp_bind("127.0.0.1", 0)?
  defer {
    let _ = server.close()
    let _ = client.close()
  }
  let request = challenge_message(nonce, payload)?
  let sent = client.send_to(request, "127.0.0.1", server.port)?
  if sent != request.len() { return Err(xerr.XnetError.Invalid("probe challenge was not sent whole")) }
  let received = server.recv_from(timeout: 2s)?
  let family: id.IpFamily = if id.ipv4_ok(received.host) { .V4 } else { .V6 }
  let observed = ctl.Endpoint(address: received.host, port: received.port, family: family)
  if observed.port != client.port {
    return Err(xerr.XnetError.Denied("probe answer observed a different client port"))
  }
  let reply = answer_message(received.data, observed)?
  let echoed = server.send_to(reply, received.host, received.port)?
  if echoed != reply.len() { return Err(xerr.XnetError.Invalid("probe answer was not sent whole")) }
  let answer = client.recv_from(timeout: 2s)?
  let decoded = decode(answer.data)?
  if decoded.kind != .Answer { return Err(xerr.XnetError.Invalid("probe reply is not an answer")) }
  if decoded.nonce != nonce { return Err(xerr.XnetError.Denied("probe answer nonce does not match")) }
  if decoded.payload != payload { return Err(xerr.XnetError.Denied("probe answer payload does not match")) }
  if let endpoint = decoded.endpoint {
    if endpoint != observed { return Err(xerr.XnetError.Denied("probe answer observed a different endpoint")) }
    Ok(Observation(endpoint:, nonce: decoded.nonce, payload: decoded.payload))
  } else {
    Err(xerr.XnetError.Invalid("probe answer carries no endpoint"))
  }
}

pure encode_endpoint(endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  guard observed_endpoint_ok(endpoint) else {
    return Err(xerr.XnetError.Invalid("invalid probe endpoint"))
  }
  let address_bytes = bytes.from_text(endpoint.address)
  if address_bytes.len() > 39 { return Err(xerr.XnetError.Bounds(limit: 39, received: address_bytes.len())) }
  let family = bytes.from_ints([family_code(endpoint.family)])?
  let port = bytes.pack_be(endpoint.port, 2)?
  let length = bytes.from_ints([address_bytes.len()])?
  Ok(bytes.concat([family, port, length, address_bytes]))
}

type EndpointDecode = {endpoint: ctl.Endpoint, end: Int}

pure decode_endpoint(data: Bytes, at: Int) -> Result[EndpointDecode, Error] {
  if data.len() < at + 4 { return Err(xerr.XnetError.Invalid("probe endpoint is shorter than its header")) }
  let family_code_value = data.byte_at(at) ?? 0
  let family = decode_family(family_code_value)?
  let port = bytes.unpack_be(data, 2, at + 1)?
  let length = data.byte_at(at + 3) ?? 0
  var cursor = at + 4
  if length == 0 or data.len() < cursor + length {
    return Err(xerr.XnetError.Invalid("probe endpoint address is truncated"))
  }
  let address = data.slice(cursor, length).utf8()?
  cursor += length
  guard observed_endpoint_ok(ctl.Endpoint(address:, port:, family:)) else {
    return Err(xerr.XnetError.Invalid("invalid probe endpoint"))
  }
  Ok(EndpointDecode(endpoint: ctl.Endpoint(address:, port:, family:), end: cursor))
}

pure family_code(family: id.IpFamily) -> Int {
  if family == .V4 { 1 } else { 2 }
}

pure decode_family(code: Int) -> Result[id.IpFamily, Error] {
  match code {
    1 => Ok(.V4)
    2 => Ok(.V6)
    else => Err(xerr.XnetError.Invalid(f"probe endpoint family {code}"))
  }
}

pure kind_code(kind: ProbeKind) -> Int {
  match kind {
    Challenge => 1
    Answer => 2
  }
}

pure decode_kind(code: Int) -> Result[ProbeKind, Error] {
  match code {
    1 => Ok(.Challenge)
    2 => Ok(.Answer)
    else => Err(xerr.XnetError.Invalid(f"probe kind {code}"))
  }
}
