##! Dev-only minimal TLS relay prototype in XSH for the xnet N0 spike.
##! Uses net.listen + TcpConnection.tls_accept with generated dev PEMs,
##! forwards opaque WireGuard payloads using contracts.wire relay framing,
##! and writes counters to /spike/out/xsh-relay.stats.

use bytes
use contracts.wire
use env
use net
use time

const cert_path = p"/spike/out/server.pem"
const key_path = p"/spike/out/server.key"

type RelayStats = {
  frames_rx: Int,
  bytes_rx: Int,
  frames_tx: Int,
  bytes_tx: Int,
  marker_hits: Int,
  malformed: Int,
  sample_hex: Str,
}

type FrameBuffer = {rx: Bytes, st: RelayStats}
type RecvChunk = {chunk: Bytes, closed: Bool}
type FrameRecv = {frame: wire.RelayFrame, rx: Bytes}

proc write_stats(path: Path, st: RelayStats, a_name: Str, b_name: Str, up_ms: Int) {
  let text = f"frames_rx={st.frames_rx} frames_tx={st.frames_tx} bytes_rx={st.bytes_rx} bytes_tx={st.bytes_tx} marker_hits={st.marker_hits} malformed={st.malformed} sample_hex={st.sample_hex} bound_a={a_name} bound_b={b_name} up_ms={up_ms}\n"
  let _ = try { path.write_atomic(text) }
}

proc forward_payload(st: RelayStats, payload: Bytes, peer: TcpConnection, marker: Bytes, from_name: Str, to_name: Str) -> Result[RelayStats] {
  let hit = if payload.find(marker) != null { 1 } else { 0 }
  let out = wire.encode_relay(.Deliver, from_name, to_name, payload)?
  peer.send(out)
  let take = if payload.len() < 32 { payload.len() } else { 32 }
  let sample = if st.sample_hex == "" { payload.slice(0, take).hex() } else { st.sample_hex }
  Ok(RelayStats(
    frames_rx: st.frames_rx + 1,
    bytes_rx: st.bytes_rx + payload.len(),
    frames_tx: st.frames_tx + 1,
    bytes_tx: st.bytes_tx + payload.len(),
    marker_hits: st.marker_hits + hit,
    malformed: st.malformed,
    sample_hex: sample,
  ))
}

proc malformed(st: RelayStats) -> RelayStats {
  RelayStats(
    frames_rx: st.frames_rx, bytes_rx: st.bytes_rx, frames_tx: st.frames_tx,
    bytes_tx: st.bytes_tx, marker_hits: st.marker_hits, malformed: st.malformed + 1,
    sample_hex: st.sample_hex,
  )
}

proc handle_frames(rx: Bytes, peer: TcpConnection, marker: Bytes, st: RelayStats, from_name: Str, to_name: Str) -> Result[FrameBuffer] {
  var buf = rx
  var state = st
  while buf.len() >= 4 {
    let declared = bytes.unpack_be(buf, 4, 0)?
    if declared < 3 or declared - 3 > 2 * 63 + wire.RELAY_BYTES {
      state = malformed(state)
      buf = bytes.zero(0)?
      break
    }
    break when 4 + declared > buf.len()
    let frame = wire.decode_relay(buf.slice(0, 4 + declared))?
    if frame.kind == .Send or frame.kind == .Deliver {
      state = forward_payload(state, frame.payload, peer, marker, from_name, to_name)?
    } else if frame.kind != .Keepalive {
      state = malformed(state)
    }
    buf = buf.slice(4 + declared, buf.len() - 4 - declared)
  }
  Ok(FrameBuffer(rx: buf, st: state))
}

proc recv_chunk(conn: TcpConnection) -> Result[RecvChunk] {
  if let Ok(chunk) = conn.recv(max_bytes: 66000) {
    Ok(RecvChunk(chunk, closed: chunk.is_empty()))
  } else {
    Ok(RecvChunk(bytes.zero(0)?, closed: true))
  }
}

proc recv_one_frame(conn: TcpConnection, rx: Bytes) -> Result[FrameRecv] {
  var buf = rx
  while true {
    if buf.len() >= 4 {
      let declared = bytes.unpack_be(buf, 4, 0)?
      if declared >= 3 and declared - 3 <= 2 * 63 + wire.RELAY_BYTES and 4 + declared <= buf.len() {
        let frame = wire.decode_relay(buf.slice(0, 4 + declared))?
        return Ok(FrameRecv(frame, rx: buf.slice(4 + declared, buf.len() - 4 - declared)))
      }
    }
    let got = recv_chunk(conn)?
    if got.closed {
      fail "relay: connection closed before frame"
    }
    buf = bytes.concat([buf, got.chunk])
  }
  fail "relay: unreachable"
}

let marker_text = e"SPIKE_MARKER" ?? "XNET-PLAINTEXT-MARKER-2f6a9c1d"
let marker = bytes.from_text(marker_text)
let out_dir = e"OUT" ?? "/spike/out"
let stats_path = fp"{out_dir}/xsh-relay.stats"
let started = time.monotonic()?

let listener = net.listen("0.0.0.0", 443)?
fp"{out_dir}/xsh-relay.ready".write("listening 443\n")
print "READY xsh-relay port=443"
let conn_a = listener.accept(timeout: 90s)?
conn_a.tls_accept(cert_chain: cert_path, key: key_path, timeout: 20s)
let conn_b = listener.accept(timeout: 90s)?
conn_b.tls_accept(cert_chain: cert_path, key: key_path, timeout: 20s)

let frame_a = recv_one_frame(conn_a, bytes.zero(0)?)?
let bind_a = frame_a.frame
if bind_a.kind != .Bind {
  eprint "relay: expected Bind from client a"
  exit 1
}
let name_a = bind_a.device ?? ""
print f"relay bind slot=0 device={name_a}"
conn_a.send(wire.encode_relay(.BindAck, name_a, null, bytes.zero(0)?)?)

let frame_b = recv_one_frame(conn_b, bytes.zero(0)?)?
let bind_b = frame_b.frame
if bind_b.kind != .Bind {
  eprint "relay: expected Bind from client b"
  exit 1
}
let name_b = bind_b.device ?? ""
print f"relay bind slot=1 device={name_b}"
conn_b.send(wire.encode_relay(.BindAck, name_b, null, bytes.zero(0)?)?)
fp"{out_dir}/xsh-relay.ready".write("bound a b\n")
print "relay ready clients=2"

var rx_a = frame_a.rx
var rx_b = frame_b.rx
var st = RelayStats(frames_rx: 0, bytes_rx: 0, frames_tx: 0, bytes_tx: 0, marker_hits: 0, malformed: 0, sample_hex: "")
var last_write = time.monotonic()?
write_stats(stats_path, st, name_a, name_b, 0)

while true {
  let ready = net.wait_ready(readable: [conn_a, conn_b], timeout: 20ms)?
  if 0 in ready.readable {
    let got = recv_chunk(conn_a)?
    if got.closed {
      write_stats(stats_path, st, name_a, name_b, (time.monotonic()? - started) / 1000000)
      eprint "relay: client a closed"
      exit 0
    }
    rx_a = bytes.concat([rx_a, got.chunk])
  }
  if 1 in ready.readable {
    let got = recv_chunk(conn_b)?
    if got.closed {
      write_stats(stats_path, st, name_a, name_b, (time.monotonic()? - started) / 1000000)
      eprint "relay: client b closed"
      exit 0
    }
    rx_b = bytes.concat([rx_b, got.chunk])
  }

  let out_a = handle_frames(rx_a, conn_b, marker, st, name_a, name_b)?
  rx_a = out_a.rx
  st = out_a.st
  let out_b = handle_frames(rx_b, conn_a, marker, st, name_b, name_a)?
  rx_b = out_b.rx
  st = out_b.st

  let now = time.monotonic()?
  if now - last_write >= 50000000 {
    write_stats(stats_path, st, name_a, name_b, (now - started) / 1000000)
    last_write = now
  }
}
