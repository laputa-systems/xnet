##! TLS relay client: connect, bind a grant, send and receive relay frames.
##!
##! Reads each relay frame header before allocating its body and enforces
##! `wire.RELAY_BYTES` plus the name-field bound; `contracts.wire` owns the
##! envelope shape and opaque payloads are never inspected.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as wire
use net
use relay.frames as frames

const MAX_BODY_BYTES = 3 + 2 * id.NAME_BYTES + wire.RELAY_BYTES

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

## Sends raw bytes on the connection.
export proc send_raw(conn: TcpConnection, data: Bytes, timeout: Duration) -> Result[Unit, Error] {
  conn.send(data, timeout: timeout)?
  Ok(())
}

## Encodes and sends one relay frame with the contract's field shapes.
export proc send_frame(conn: TcpConnection, kind: wire.RelayKind, device: Str?, peer: Str?, payload: Bytes, timeout: Duration) -> Result[Unit, Error] {
  let frame = wire.encode_relay(kind, device, peer, payload)?
  conn.send(frame, timeout: timeout)?
  Ok(())
}

proc recv_exact(conn: TcpConnection, count: Int, timeout: Duration) -> Result[Bytes, Error] {
  if count < 0 or count > MAX_BODY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BODY_BYTES, received: count))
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
  if declared < 3 { return Err(xerr.XnetError.Invalid("relay frame declares an empty body")) }
  if declared - 3 > 2 * id.NAME_BYTES + wire.RELAY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: 2 * id.NAME_BYTES + wire.RELAY_BYTES, received: declared - 3))
  }
  let body = recv_exact(conn, declared, timeout)?
  let frame = bytes.concat([header, body])
  wire.decode_relay(frame)
}

## Presents a grant token and waits for the relay's bind acknowledgment.
export proc bind(conn: TcpConnection, device: Str, token: Bytes, timeout: Duration) -> Result[Str, Error] {
  let frame = frames.bind_frame(device, token)?
  conn.send(frame, timeout: timeout)?
  let reply = recv_frame(conn, timeout)?
  if reply.kind == .BindAck {
    if let acknowledged = reply.device {
      if acknowledged != device { return Err(xerr.XnetError.Denied("relay acknowledged a different device")) }
      return Ok(acknowledged)
    }
    return Err(xerr.XnetError.Invalid("relay bind acknowledgement carries no device"))
  }
  if reply.kind == .Rejected {
    let reason = frames.rejected_text(reply)?
    return Err(xerr.XnetError.Denied(f"relay rejected bind: {reason}"))
  }
  Err(xerr.XnetError.Invalid("relay did not acknowledge the bind"))
}

## Sends opaque bytes from the bound device to another bound device.
export proc send_payload(conn: TcpConnection, device: Str, to: Str, payload: Bytes, timeout: Duration) -> Result[Unit, Error] {
  let frame = frames.send_frame(device, to, payload)?
  conn.send(frame, timeout: timeout)?
  Ok(())
}

## Sends a Keepalive frame for the bound device.
export proc keepalive(conn: TcpConnection, device: Str, timeout: Duration) -> Result[Unit, Error] {
  let frame = frames.keepalive_frame(device)?
  conn.send(frame, timeout: timeout)?
  Ok(())
}

## Waits for a Deliver frame and returns its sender, destination and opaque payload.
export proc recv_deliver(conn: TcpConnection, timeout: Duration) -> Result[frames.Delivery, Error] {
  let frame = recv_frame(conn, timeout)?
  if frame.kind == .Deliver { return frames.delivery(frame) }
  if frame.kind == .Rejected {
    let reason = frames.rejected_text(frame)?
    return Err(xerr.XnetError.Denied(f"relay rejected: {reason}"))
  }
  Err(xerr.XnetError.Invalid("relay frame is not a deliver"))
}
