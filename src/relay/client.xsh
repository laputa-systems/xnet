##! TLS relay client: connect, bind a grant, send and receive relay frames.
##!
##! Reads each relay frame header before allocating its body and enforces
##! `wire.RELAY_BYTES`; opaque payloads are never inspected.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.wire as wire
use net
use relay.frames as frames

## Opens a TCP connection and completes TLS verification against `ca_certificate`.
export proc connect_tls(host: Str, port: Int, server_name: Str, ca_certificate: Path, timeout: Duration) -> Result[TcpConnection, Error] {
  let conn = net.connect(host, port, timeout: timeout)?
  match conn.tls_connect(server_name:, ca_certificate:, timeout:) {
    Ok(_) => Ok(conn)
    Err(failure) => {
      let _ = conn.close()
      Err(failure)
    }
  }
}

## Sends one already built raw byte sequence on the connection.
export proc send_raw(conn: TcpConnection, data: Bytes, timeout: Duration) -> Result[Unit, Error] {
  conn.send(data, timeout: timeout)?
  Ok(())
}

## Encodes and sends one relay frame.
export proc send_frame(conn: TcpConnection, kind: wire.RelayKind, payload: Bytes, timeout: Duration) -> Result[Unit, Error] {
  let frame = wire.encode_relay(kind, payload)?
  conn.send(frame, timeout: timeout)?
  Ok(())
}

proc recv_exact(conn: TcpConnection, count: Int, timeout: Duration) -> Result[Bytes, Error] {
  if count < 0 or count > wire.RELAY_BYTES + 5 {
    return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: count))
  }
  if count == 0 { return bytes.zero(0) }
  var parts: List[Bytes] = []
  var have = 0
  while have < count {
    let chunk = conn.recv(count - have, timeout: timeout)?
    if chunk.len() == 0 { return Err(xerr.XnetError.Denied("relay connection closed")) }
    parts += [chunk]
    have += chunk.len()
  }
  let data = bytes.concat(parts)
  if data.len() != count { return Err(xerr.XnetError.Invalid("relay frame read overran")) }
  Ok(data)
}

## Reads one complete relay frame, enforcing the bound before reading the body.
export proc recv_frame(conn: TcpConnection, timeout: Duration) -> Result[wire.RelayFrame, Error] {
  let header = recv_exact(conn, 4, timeout)?
  let declared = bytes.unpack_be(header, 4, 0)?
  if declared < 1 { return Err(xerr.XnetError.Invalid("relay frame declares an empty body")) }
  if declared - 1 > wire.RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.RELAY_BYTES, received: declared - 1))
  }
  let body = recv_exact(conn, declared, timeout)?
  let frame = bytes.concat([header, body])
  wire.decode_relay(frame)
}

## Presents a grant and endpoint, waits for the relay's bind acknowledgment.
export proc bind(conn: TcpConnection, grant: Bytes, endpoint: ctl.Endpoint, timeout: Duration) -> Result[frames.BindAck, Error] {
  let payload = frames.encode_bind(grant, endpoint)?
  send_frame(conn, .Bind, payload, timeout)?
  let reply = recv_frame(conn, timeout)?
  if reply.kind == .BindAck { return frames.decode_bind_ack(reply.payload) }
  if reply.kind == .Rejected {
    let reason = frames.decode_rejected(reply.payload)?
    return Err(xerr.XnetError.Denied(f"relay rejected bind: {reason}"))
  }
  Err(xerr.XnetError.Invalid("relay did not acknowledge the bind"))
}

## Sends opaque bytes to another bound device.
export proc send_payload(conn: TcpConnection, to: Str, payload: Bytes, timeout: Duration) -> Result[Unit, Error] {
  let body = frames.encode_send(to, payload)?
  send_frame(conn, .Send, body, timeout)
}

## Sends an empty keepalive frame.
export proc keepalive(conn: TcpConnection, timeout: Duration) -> Result[Unit, Error] {
  let body = frames.keepalive()?
  send_frame(conn, .Keepalive, body, timeout)
}

## Waits for a Deliver frame and returns its source device and opaque payload.
export proc recv_deliver(conn: TcpConnection, timeout: Duration) -> Result[frames.Routed, Error] {
  let frame = recv_frame(conn, timeout)?
  if frame.kind == .Deliver { return frames.decode_deliver(frame.payload) }
  if frame.kind == .Rejected {
    let reason = frames.decode_rejected(frame.payload)?
    return Err(xerr.XnetError.Denied(f"relay rejected: {reason}"))
  }
  Err(xerr.XnetError.Invalid("relay frame is not a deliver"))
}
