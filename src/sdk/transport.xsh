##! Rootless SDK datagram transports: direct UDP and the TLS relay fallback.
##!
##! Direct transport sends one SDK handshake or record per UDP datagram between
##! the two SDK endpoints. Relay transport binds the device's single-use grant
##! on the existing TLS relay and carries each handshake or record as the
##! opaque payload of a contract `Send`/`Deliver` frame; the relay never sees
##! SDK plaintext. Relay writes and reads are nonblocking and bounded by
##! `RELAY_OUTBOX_BYTES`, so a slow relay or peer applies backpressure instead
##! of unbounded buffering.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as cwire
use net
use node.apply as apply
use node.lib as lib
use relay.client as relay_client
use relay.frames as frames
use sdk.state as state
use time

## Largest queued relay TLS output, in bytes.
export const RELAY_OUTBOX_BYTES = 262144

## Largest buffered relay TLS input before the link is closed, in bytes.
export const RELAY_RX_BYTES = 131072

## One bound relay link with its receive buffer, bounded outbox and counters.
export type RelayLink = {
  conn: TcpConnection,
  device: Str,
  rx: Bytes,
  outbox: Bytes,
  frames_rx: Int,
  frames_tx: Int,
  outbox_drops: Int,
  rejects: Int,
  closed: Bool,
}

## One opaque relay payload addressed by its authenticated sender.
export type RelayMessage = {from: Str, payload: Bytes}

## Result of draining inbound relay frames.
export type RelayInbound = {link: RelayLink, messages: List[RelayMessage], rejection_texts: List[Str]}

## Result of queueing one opaque relay payload.
export type RelayQueued = {link: RelayLink, accepted: Bool}

## Result of draining queued relay output.
export type RelayWritten = {link: RelayLink, moved: Int}

## Connects TLS to the relay, verifies the pinned CA and binds this device's
## single-use grant. The CA path must match the agent's configured
## `relay_ca_file`; the private CA file is re-read and its SHA-256 must equal
## `relay.ca_sha256` before any TLS connection is attempted.
export proc relay_connect(relay: state.RelayState, device: Str, configured_ca_file: Str?) -> Result[RelayLink, Error] {
  guard id.name_ok(device) else {
    return Err(xerr.XnetError.Invalid(f"invalid relay device name {device}"))
  }
  guard let configured = configured_ca_file else {
    return Err(xerr.XnetError.Denied("relay CA file is not configured"))
  }
  if relay.ca_file != configured {
    return Err(xerr.XnetError.Denied("relay CA path does not match agent config"))
  }
  let digest = lib.file_digest(configured, "relay ca_file", 1048576, true)?
  let offered = id.key_from_text(relay.ca_sha256)?
  apply.verify_relay_ca(offered, digest)?
  let ca = fp"{relay.ca_file}"
  let conn = relay_client.connect_tls(relay.address, relay.port, relay.name, ca, 5s)?
  match relay_client.bind(conn, device, relay.grant, 5s) {
    Ok(bound) => {
      if bound != device {
        let _ = conn.close()
        return Err(xerr.XnetError.Denied("relay acknowledged a different device"))
      }
      Ok(RelayLink(
        conn: conn, device: device, rx: bytes.zero(0)?, outbox: bytes.zero(0)?,
        frames_rx: 0, frames_tx: 0, outbox_drops: 0, rejects: 0, closed: false,
      ))
    }
    Err(problem) => {
      let _ = conn.close()
      Err(problem)
    }
  }
}

## Encodes one opaque payload as a contract Send frame and appends it to the
## bounded outbox; a full outbox refuses the frame and counts the drop.
export pure relay_queue(link: RelayLink, to: Str, payload: Bytes) -> Result[RelayQueued, Error] {
  if link.closed {
    return Ok(RelayQueued(link: link, accepted: false))
  }
  let frame = frames.send_frame(link.device, to, payload)?
  if link.outbox.len() + frame.len() > RELAY_OUTBOX_BYTES {
    var next = link
    next.outbox_drops += 1
    return Ok(RelayQueued(link: next, accepted: false))
  }
  var next = link
  next.outbox = bytes.concat([link.outbox, frame])
  next.frames_tx += 1
  Ok(RelayQueued(link: next, accepted: true))
}

## Waits up to `timeout_ms` for the relay socket to be readable or writable,
## then drains readable bytes, parses complete Deliver/Rejected/Keepalive
## frames and writes queued output without blocking.
## The caller passes the current link and gets the updated link back; inbound
## Deliver payloads are returned with their authenticated sender device.
export proc relay_pump(link: RelayLink, timeout_ms: Int) -> Result[RelayInbound, Error] {
  var next = link
  var messages: List[RelayMessage] = []
  var rejection_texts: List[Str] = []
  if next.closed {
    return Ok(RelayInbound(link: next, messages: messages, rejection_texts: rejection_texts))
  }
  if next.outbox.len() > 0 {
    let _ = net.wait_ready(readable: [], writable: [next.conn], timeout: 0ms)
    match next.conn.send_some(next.outbox, timeout: 0ms) {
      Ok(sent) => {
        if sent > 0 {
          next.outbox = next.outbox.slice(sent, next.outbox.len() - sent)
        }
      }
      Err(NetError.Timeout { .. }) => ()
      Err(_) => { next.closed = true }
    }
  }
  if !next.closed {
    let ready = match net.wait_ready(readable: [next.conn], timeout: time.millis(timeout_ms)) {
      Ok(found) => found
      Err(_) => {
        next.closed = true
        return Ok(RelayInbound(link: next, messages: messages, rejection_texts: rejection_texts))
      }
    }
    if ready.readable.len() > 0 {
      var reading = true
      var total = next.rx.len()
      while reading {
        match next.conn.recv(65536, timeout: 0ms) {
          Ok(chunk) => {
            if chunk.len() == 0 {
              next.closed = true
              reading = false
            } else {
              total += chunk.len()
              if total > RELAY_RX_BYTES {
                next.closed = true
                reading = false
              } else {
                next.rx = bytes.concat([next.rx, chunk])
                if chunk.len() < 65536 { reading = false }
              }
            }
          }
          Err(NetError.Timeout { .. }) => { reading = false }
          Err(_) => {
            next.closed = true
            reading = false
          }
        }
      }
    }
  }
  var parsing = true
  while parsing {
    if next.rx.len() < 4 { parsing = false } else {
      let declared = bytes.unpack_be(next.rx, 4, 0)?
      if declared < 3 or declared - 3 > 2 * id.NAME_BYTES + cwire.RELAY_BYTES {
        next.closed = true
        parsing = false
      } else if next.rx.len() < 4 + declared {
        parsing = false
      } else {
        let raw = next.rx.slice(0, 4 + declared)
        next.rx = next.rx.slice(4 + declared, next.rx.len() - 4 - declared)
        match cwire.decode_relay(raw) {
          Ok(frame) => {
            match frame.kind {
              cwire.Deliver => {
                if let from = frame.device {
                  if let to = frame.peer {
                    if to == next.device {
                      messages = [@messages, RelayMessage(from: from, payload: frame.payload)]
                      next.frames_rx += 1
                    }
                  }
                }
              }
              cwire.Rejected => {
                next.rejects += 1
                match frames.rejected_text(frame) {
                  Ok(text) => { rejection_texts = [@rejection_texts, text] }
                  Err(_) => ()
                }
              }
              cwire.Keepalive => ()
              else => {
                next.closed = true
              }
            }
          }
          Err(_) => {
            next.closed = true
            parsing = false
          }
        }
      }
    }
  }
  if next.outbox.len() > 0 and !next.closed {
    match next.conn.send_some(next.outbox, timeout: 0ms) {
      Ok(sent) => {
        if sent > 0 {
          next.outbox = next.outbox.slice(sent, next.outbox.len() - sent)
        }
      }
      Err(NetError.Timeout { .. }) => ()
      Err(_) => { next.closed = true }
    }
  }
  Ok(RelayInbound(link: next, messages: messages, rejection_texts: rejection_texts))
}

## Closes the relay connection.
export proc relay_close(link: RelayLink) -> Result[Unit, Error] {
  if link.closed { return Ok(()) }
  let _ = link.conn.close()
  Ok(())
}

## Sends one datagram to a direct peer; returns false when the datagram was
## not taken whole instead of failing the session.
export proc udp_send(sock: UdpSocket, host: Str, port: Int, payload: Bytes) -> Result[Bool, Error] {
  match sock.send_to(payload, host, port) {
    Ok(sent) => Ok(sent == payload.len()),
    Err(_) => Ok(false),
  }
}
