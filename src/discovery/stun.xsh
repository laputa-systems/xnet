##! STUN-like rendezvous service and client.
##!
##! A UDP request is the 12-byte magic `XNET-STUN-1\0` plus a 16-byte nonce
##! (28 bytes total). A reply echoes the magic and nonce and carries the
##! observed IPv4 source endpoint as a family byte 4, four address bytes and a
##! big-endian port (35 bytes total). IPv6 sources and malformed datagrams are
##! ignored; the client returns an observed endpoint only for a reply from the
##! queried server with its matching nonce.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use net
use random
use time
use unix

## Transport address family code for IPv4 observations.
export const FAMILY_IPV4 = 4

## Bytes of the request/reply magic.
export const MAGIC_BYTES = 12

## Bytes of a STUN nonce.
export const NONCE_BYTES = 16

## Exact size of one STUN request.
export const REQUEST_BYTES = 28

## Exact size of one IPv4 STUN reply.
export const REPLY_BYTES = 35

## Counters reported by a serve loop.
export type ServeSummary = {received: Int, replies: Int, ignored: Int}

## The 12-byte magic `XNET-STUN-1\0`.
export pure magic() -> Bytes {
  bytes.concat([bytes.from_text("XNET-STUN-1"), bytes.from_ints([0])?])
}

## Encodes a request for a 16-byte nonce.
export pure request(nonce: Bytes) -> Result[Bytes, Error] {
  if nonce.len() != NONCE_BYTES {
    return Err(xerr.XnetError.Invalid(f"stun nonce has {nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  Ok(bytes.concat([magic(), nonce]))
}

## Decodes one complete request and returns its nonce.
export pure decode_request(data: Bytes) -> Result[Bytes, Error] {
  if data.len() != REQUEST_BYTES {
    return Err(xerr.XnetError.Bounds(limit: REQUEST_BYTES, received: data.len()))
  }
  if data.slice(0, MAGIC_BYTES) != magic() {
    return Err(xerr.XnetError.Invalid("stun request magic does not match"))
  }
  Ok(data.slice(MAGIC_BYTES, NONCE_BYTES))
}

## Whether an observed address is an acceptable IPv4 observation: syntactically
## valid, a nonzero port and not the unspecified address. Loopback and private
## observations are legitimate probe results.
export pure observed_ok(address: Str, port: Int) -> Bool {
  id.ipv4_ok(address) and id.port_ok(port) and address != "0.0.0.0"
}

## Encodes the reply carrying the observed IPv4 endpoint for a request nonce.
export pure reply(nonce: Bytes, observed: ctl.Endpoint) -> Result[Bytes, Error] {
  if nonce.len() != NONCE_BYTES {
    return Err(xerr.XnetError.Invalid(f"stun nonce has {nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  if observed.family != .V4 { return Err(xerr.XnetError.Unsupported("stun only reports IPv4 observations")) }
  if !observed_ok(observed.address, observed.port) {
    return Err(xerr.XnetError.Invalid("invalid observed endpoint"))
  }
  let raw = id.ipv4_bytes(observed.address)?
  let port = bytes.pack_be(observed.port, 2)?
  Ok(bytes.concat([
    magic(), nonce, bytes.from_ints([FAMILY_IPV4])?, raw, port,
  ]))
}

## Decodes a reply for `expected_nonce` and returns the validated observed
## endpoint. Refuses wrong magic, size, family, nonce and non-IPv4 values.
export pure decode_reply(data: Bytes, expected_nonce: Bytes) -> Result[ctl.Endpoint, Error] {
  if expected_nonce.len() != NONCE_BYTES {
    return Err(xerr.XnetError.Invalid(f"stun nonce has {expected_nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  if data.len() != REPLY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: REPLY_BYTES, received: data.len()))
  }
  if data.slice(0, MAGIC_BYTES) != magic() {
    return Err(xerr.XnetError.Invalid("stun reply magic does not match"))
  }
  let nonce = data.slice(MAGIC_BYTES, NONCE_BYTES)
  if nonce != expected_nonce {
    return Err(xerr.XnetError.Denied("stun reply nonce does not match"))
  }
  let family_at = MAGIC_BYTES + NONCE_BYTES
  let family_code = data.byte_at(family_at) ?? 0
  if family_code != FAMILY_IPV4 {
    return Err(xerr.XnetError.Unsupported(f"stun reply family {family_code}"))
  }
  let address = id.ipv4_text(data.slice(family_at + 1, 4))?
  let port = bytes.unpack_be(data, 2, family_at + 5)?
  if !observed_ok(address, port) { return Err(xerr.XnetError.Invalid("invalid observed endpoint")) }
  Ok(ctl.Endpoint(address:, port:, family: .V4))
}

## Handles one datagram: returns the encoded reply for a valid IPv4 request, or
## null for a malformed request or non-IPv4 source that the service ignores.
export pure respond(data: Bytes, source_host: Str, source_port: Int) -> Result[Bytes?, Error] {
  let nonce = decode_request(data)?
  if !id.ipv4_ok(source_host) { return Ok(null) }
  if !observed_ok(source_host, source_port) {
    return Err(xerr.XnetError.Invalid("invalid observed endpoint"))
  }
  let encoded = reply(nonce, ctl.Endpoint(address: source_host, port: source_port, family: .V4))?
  Ok(encoded)
}

## Serves requests on an already bound UDP socket until `max_requests` (when
## positive) are received, `stop_file` appears, or a captured signal arrives.
export proc serve_socket(
  sock: UdpSocket,
  max_requests: Int,
  stop_file: Path?,
  stop_on_signal: Bool,
) -> Result[ServeSummary, Error] {
  if max_requests < 0 { return Err(xerr.XnetError.Invalid("stun request limit is not negative")) }
  var received = 0
  var replies = 0
  var ignored = 0
  while true {
    if max_requests > 0 and received >= max_requests { break }
    if let stop = stop_file {
      let kind = stop.kind()?
      if kind != null { break }
    }
    if stop_on_signal {
      let signals = unix.take_signals() ?? []
      if !signals.is_empty() { break }
    }
    match sock.recv_from(timeout: 100ms) {
      Ok(packet) => {
        received += 1
        match respond(packet.data, packet.host, packet.port) {
          Ok(maybe_reply) => {
            if let encoded = maybe_reply {
              match sock.send_to(encoded, packet.host, packet.port) {
                Ok(sent) => {
                  if sent == encoded.len() { replies += 1 } else { ignored += 1 }
                }
                Err(_) => { ignored += 1 }
              }
            } else {
              ignored += 1
            }
          }
          Err(_) => { ignored += 1 }
        }
      }
      Err(NetError.Timeout {..}) => ()
      Err(problem) => { fail f"stun receive failed: {problem.message}" }
    }
  }
  Ok(ServeSummary(received:, replies:, ignored:))
}

## Binds a UDP socket on `host:port`, serves requests and closes it on exit.
export proc serve(
  host: Str,
  port: Int,
  max_requests: Int,
  stop_file: Path?,
  stop_on_signal: Bool,
) -> Result[ServeSummary, Error] {
  let sock = net.udp_bind(host, port)?
  defer { let _ = sock.close() }
  serve_socket(sock, max_requests, stop_file, stop_on_signal)
}

## Sends a STUN request to `server` and returns the observed IPv4 endpoint from
## the matching reply, ignoring unrelated datagrams until `timeout` expires.
export proc observe(server: ctl.Endpoint, timeout: Duration) -> Result[ctl.Endpoint, Error] {
  if server.family != .V4 { return Err(xerr.XnetError.Unsupported("stun server must be IPv4")) }
  if !observed_ok(server.address, server.port) {
    return Err(xerr.XnetError.Invalid("invalid stun server endpoint"))
  }
  let nonce = random.secure_bytes(NONCE_BYTES)?
  let encoded = request(nonce)?
  let sock = net.udp_bind("0.0.0.0", 0)?
  defer { let _ = sock.close() }
  let sent = sock.send_to(encoded, server.address, server.port)?
  if sent != encoded.len() { return Err(xerr.XnetError.Invalid("stun request was not sent whole")) }
  let started = time.monotonic()?
  while true {
    let elapsed_ns = time.monotonic()? - started
    if time.millis(elapsed_ns / 1000000) > timeout {
      return Err(xerr.XnetError.Denied("stun observe timed out"))
    }
    match sock.recv_from(timeout: 50ms) {
      Ok(packet) => {
        if packet.host != server.address or packet.port != server.port { continue }
        match decode_reply(packet.data, nonce) {
          Ok(endpoint) => { return Ok(endpoint) }
          Err(_) => ()
        }
      }
      Err(NetError.Timeout {..}) => ()
      Err(problem) => { fail f"stun receive failed: {problem.message}" }
    }
  }
  Err(xerr.XnetError.Denied("stun observe failed"))
}
