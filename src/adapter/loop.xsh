##! XSH transport loop for one mesh peer: the native `xnet-adapter` contract in
##! XSH, driven by the daemon or the agent CLI as
##!
##!   xsh src/adapter/loop.xsh xnet-adapter --wg-bind HOST:PORT
##!     --wg-upstream HOST:PORT --underlay-bind HOST:PORT
##!     [--underlay-peer HOST:PORT] --state PATH
##!     [--peer-device NAME --relay HOST:PORT --relay-ca PEM --relay-name NAME
##!      --relay-device NAME --grant-file PATH] [--mode direct|relay]
##!     [--path-file PATH]
##!
##! One single-threaded event loop forwards opaque WireGuard datagrams between
##! the kernel WireGuard loopback socket and the peer underlay in direct mode,
##! carries them as relay `Send`/`Deliver` frames over a pinned-CA TLS session
##! in relay mode, and writes the same state counters, path-file directives
##! (mode=direct|relay|none, peer=host:port) and owner-only file checks as
##! `native/adapter/adapter.c`.
##!
##! Readiness is fused in `wait_event` through `net.wait_any` (XSH-728): both
##! UDP sockets and the relay TLS connection are waited on together, so a
##! datagram or TLS record on any channel wakes the loop without a slice or a
##! channel preference. The idle slice remains only as the wait timeout, so
##! path-file, state-write and relay-deadline checks keep running when idle.
##! A short bounded nonblocking drain spin stays after activity: paced bursts
##! otherwise pay a poll wake per datagram and leave a 10-30 ms delivery tail.
##!
##! Limits of the transport loop: blocking `net.connect`/`tls_connect` stall
##! other sockets during relay (re)connect for up to the connect/handshake
##! timeout; `net.udp_bind` sets no socket buffers.

use adapter.looplib as model
use bytes
use contracts.error as xerr
use contracts.identity as id
use fs
use io
use net
use time
use unix

const CONNECT_TIMEOUT_MS = 1500
const HANDSHAKE_TIMEOUT_MS = 1500
const READ_CHUNK_BYTES = 65536
const IDLE_SLICE_MAX_MS = 8
const RELAY_RX_ROUNDS = 16

# After activity the loop polls without blocking for this many microseconds so
# a paced burst's next datagram is taken without a wait_any wake; idle still
# blocks in wait_event.
const SPIN_BUDGET_US = 1200

type RelayConfig = {
  host: Str,
  port: Int,
  ca_path: Str,
  server_name: Str,
  device: Str,
  peer_device: Str,
  grant_file: Str,
}

type RelaySession = {
  conn: TcpConnection?,
  phase: model.RelayPhase,
  rx: Bytes,
  tx: Bytes,
  tx_off: Int,
  tx_kind: Str,
  tx_payload_bytes: Int,
  deadline_ms: Int,
}

type ReadyEvent = {
  wg_ready: Bool,
  underlay_ready: Bool,
  tls_readable: Bool,
  tls_writable: Bool,
}

proc usage() {
  eprint "usage: xnet-adapter --wg-bind HOST:PORT --wg-upstream HOST:PORT --underlay-bind HOST:PORT --underlay-peer HOST:PORT --state PATH"
  eprint "       [--peer-device NAME --relay HOST:PORT --relay-ca PEM --relay-name NAME --relay-device NAME --grant-file PATH] [--mode direct|relay] [--path-file PATH]"
}

# --- command line -----------------------------------------------------------

var wg_bind_spec = ""
var wg_upstream_spec = ""
var underlay_bind_spec = ""
var state_path = ""
var underlay_peer_arg: Str? = null
var peer_device_arg: Str? = null
var relay_arg: Str? = null
var relay_ca_arg: Str? = null
var relay_name_arg: Str? = null
var relay_device_arg: Str? = null
var grant_file_arg: Str? = null
var mode_arg: Str? = null
var path_file_arg: Str? = null

var arg_index = 0
if args.len() > 0 and args[0] == "xnet-adapter" { arg_index = 1 }
while arg_index < args.len() {
  let option = args[arg_index]
  let has_value = arg_index + 1 < args.len()
  if option == "--help" or option == "-h" {
    usage()
    exit 0
  } else if option == "--wg-bind" and has_value {
    wg_bind_spec = args[arg_index + 1]
    arg_index += 2
  } else if option == "--wg-upstream" and has_value {
    wg_upstream_spec = args[arg_index + 1]
    arg_index += 2
  } else if option == "--underlay-bind" and has_value {
    underlay_bind_spec = args[arg_index + 1]
    arg_index += 2
  } else if option == "--underlay-peer" and has_value {
    underlay_peer_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--state" and has_value {
    state_path = args[arg_index + 1]
    arg_index += 2
  } else if option == "--peer-device" and has_value {
    peer_device_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--relay" and has_value {
    relay_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--relay-ca" and has_value {
    relay_ca_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--relay-name" and has_value {
    relay_name_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--relay-device" and has_value {
    relay_device_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--grant-file" and has_value {
    grant_file_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--mode" and has_value {
    mode_arg = args[arg_index + 1]
    arg_index += 2
  } else if option == "--path-file" and has_value {
    path_file_arg = args[arg_index + 1]
    arg_index += 2
  } else {
    usage()
    exit 2
  }
}

proc parse_endpoint_or_exit(text: Str, label: Str) -> model.Endpoint {
  match model.parse_endpoint(text) {
    Ok(found) => found
    Err(_) => {
      eprint f"xnet-adapter: {label} must be IPv4 host:port"
      exit 2
    }
  }
}

let any_relay = peer_device_arg != null or relay_arg != null or relay_ca_arg != null
  or relay_name_arg != null or relay_device_arg != null or grant_file_arg != null
let relay_configured = peer_device_arg != null and relay_arg != null and relay_ca_arg != null
  and relay_name_arg != null and relay_device_arg != null and grant_file_arg != null
if any_relay and !relay_configured {
  eprint "xnet-adapter: relay options must be provided together"
  exit 2
}
var active_mode: model.Mode = .Direct
if let spec = mode_arg {
  if spec == "direct" {
    active_mode = .Direct
  } else if spec == "relay" {
    active_mode = .Relay
  } else {
    eprint "xnet-adapter: mode must be direct or relay"
    exit 2
  }
}
if active_mode == .Relay and !relay_configured {
  eprint "xnet-adapter: relay mode requires relay options"
  exit 2
}
if wg_bind_spec.is_empty() or wg_upstream_spec.is_empty() or underlay_bind_spec.is_empty()
  or state_path.is_empty() or (underlay_peer_arg == null and !relay_configured) {
  usage()
  exit 2
}
if state_path.byte_len() >= 512 {
  eprint "xnet-adapter: state path is too long"
  exit 2
}
if let pf = path_file_arg {
  if pf.byte_len() >= 512 {
    eprint "xnet-adapter: path file path is too long"
    exit 2
  }
}
let wg_bind = parse_endpoint_or_exit(wg_bind_spec, "wg-bind")
let wg_upstream = parse_endpoint_or_exit(wg_upstream_spec, "wg-upstream")
let underlay_bind = parse_endpoint_or_exit(underlay_bind_spec, "underlay-bind")
var underlay_peer: model.Endpoint? = null
if let spec = underlay_peer_arg {
  underlay_peer = parse_endpoint_or_exit(spec, "underlay-peer")
}
let empty_bytes = bytes.zero(0)?

let euid = match unix.id() {
  Ok(ids) => ids.euid
  Err(_) => -1
}

proc read_private_file(path_text: Str, max_bytes: Int) -> Result[Bytes, Error] {
  let fd = match unix.open_fd(fp"{path_text}", flags: ["nofollow", "nonblock"]) {
    Ok(value) => value
    Err(problem) => { return Err(xerr.XnetError.Invalid(f"cannot open {path_text}: {problem.message}")) }
  }
  defer unix.close_fd(fd)
  let info = match unix.fd_stat(fd) {
    Ok(value) => value
    Err(problem) => { return Err(xerr.XnetError.Invalid(f"cannot stat {path_text}: {problem.message}")) }
  }
  if info.kind != "file" { return Err(xerr.XnetError.Invalid(f"{path_text} is a {info.kind}, not a regular file")) }
  if info.uid != euid { return Err(xerr.XnetError.Invalid(f"{path_text} is owned by uid {info.uid}")) }
  if info.mode % 4096 % 64 != 0 {
    return Err(xerr.XnetError.Invalid(f"{path_text} is group or world accessible"))
  }
  if info.size <= 0 or info.size > max_bytes {
    return Err(xerr.XnetError.Bounds(limit: max_bytes, received: info.size))
  }
  var chunks: List[Bytes] = []
  var total = 0
  var running = true
  while running {
    let chunk = unix.read_fd(fd, READ_CHUNK_BYTES)?
    if chunk.len() == 0 {
      running = false
    } else {
      total += chunk.len()
      if total > max_bytes {
        return Err(xerr.XnetError.Bounds(limit: max_bytes, received: total))
      }
      chunks = [@chunks, chunk]
    }
  }
  let raw = if chunks.is_empty() { bytes.zero(0)? } else { bytes.concat(chunks) }
  if raw.len() != info.size { return Err(xerr.XnetError.Invalid(f"{path_text} changed while reading")) }
  Ok(raw)
}

proc read_grant_file(path_text: Str, noisy: Bool) -> Result[Bytes, Error] {
  match read_private_file(path_text, model.GRANT_MAX_BYTES) {
    Ok(raw) => Ok(raw)
    Err(problem) => {
      if noisy {
        eprint f"xnet-adapter: cannot open grant file or grant file must be an owner-only regular file of 1..{model.GRANT_MAX_BYTES} bytes: {problem.message}"
      }
      Err(problem)
    }
  }
}

# --- relay configuration ----------------------------------------------------

var relay_config: RelayConfig? = null
if relay_configured {
  let peer_device = peer_device_arg ?? ""
  let relay_spec = relay_arg ?? ""
  let relay_ca = relay_ca_arg ?? ""
  let relay_name = relay_name_arg ?? ""
  let relay_device = relay_device_arg ?? ""
  let grant_file = grant_file_arg ?? ""
  if !id.name_ok(relay_device) or !id.name_ok(peer_device) {
    eprint "xnet-adapter: invalid relay device name"
    exit 2
  }
  if relay_name.is_empty() or relay_name.byte_len() > 255 {
    eprint "xnet-adapter: invalid relay server name"
    exit 2
  }
  let endpoint = parse_endpoint_or_exit(relay_spec, "relay")
  match read_grant_file(grant_file, true) {
    Ok(_) => ()
    Err(_) => exit 2
  }
  let ca_bytes = match fp"{relay_ca}".read_bytes() {
    Ok(raw) => raw
    Err(problem) => {
      eprint f"xnet-adapter: relay TLS context setup failed: {problem.message}"
      exit 1
    }
  }
  match net.validate_root_bundle(ca_bytes) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"xnet-adapter: relay TLS context setup failed: {problem.message}"
      exit 1
    }
  }
  relay_config = RelayConfig(
    host: endpoint.host, port: endpoint.port, ca_path: relay_ca, server_name: relay_name,
    device: relay_device, peer_device:, grant_file:,
  )
}

# --- sockets, signals and loop state ----------------------------------------

let wg_sock = match net.udp_bind(wg_bind.host, wg_bind.port) {
  Ok(found) => found
  Err(problem) => {
    eprint f"xnet-adapter: bind wg: {problem.message}"
    exit 1
  }
}
let underlay_sock = match net.udp_bind(underlay_bind.host, underlay_bind.port) {
  Ok(found) => found
  Err(problem) => {
    let _ = wg_sock.close()
    eprint f"xnet-adapter: bind underlay: {problem.message}"
    exit 1
  }
}
match unix.signal_setup(["INT", "TERM", "HUP"]) {
  Ok(_) => ()
  Err(problem) => {
    let _ = wg_sock.close()
    let _ = underlay_sock.close()
    eprint f"xnet-adapter: sigaction: {problem.message}"
    exit 1
  }
}

var counters = model.zero_counters()
var live_path = model.PathState(mode: active_mode, peer: underlay_peer)
var dirty = false
var force_dump = false
var relay_backoff = model.backoff_start()
var stopping = false
var dump_requested = false
var idle_rounds = 0
var session = RelaySession(
  conn: null, phase: .Idle, rx: empty_bytes, tx: empty_bytes, tx_off: 0, tx_kind: "",
  tx_payload_bytes: 0, deadline_ms: 0,
)
let started_ns = time.monotonic() ?? 0

proc mono_ms() -> Int { ((time.monotonic() ?? started_ns) - started_ns) / 1000000 }

proc atomic_write_private(path_text: Str, data: Bytes) -> Result[Unit, Error] {
  var marker = -1
  var index = 0
  while index < path_text.byte_len() {
    if path_text[index..index + 1] == "/" { marker = index }
    index += 1
  }
  if marker < 0 { return Err(xerr.XnetError.Invalid(f"invalid file path {path_text}")) }
  let parent = if marker == 0 { "/" } else { path_text[0..marker] }
  let leaf = path_text[marker + 1..path_text.byte_len()]
  if leaf.is_empty() or leaf == "." or leaf == ".." {
    return Err(xerr.XnetError.Invalid(f"invalid file path {path_text}"))
  }
  let rel: RelPath = fp"{leaf}".require()?
  let root = fs.open_root(fp"{parent}")?
  let outcome = root.write_atomic(rel, data, mode: 0o600, replace: "regular_or_absent")
  let _ = root.close()
  outcome
}

proc dump_state() -> Bool {
  let text = model.state_text(counters, live_path.mode, live_path.peer)
  match atomic_write_private(state_path, bytes.from_text(text)) {
    Ok(_) => true
    Err(_) => false
  }
}

proc mark_dirty() {
  dirty = true
}

proc count_drop() {
  counters = {...counters, drops: counters.drops + 1}
  dirty = true
}

proc count_oversized() {
  counters = {...counters, oversized: counters.oversized + 1}
}

proc is_timeout(problem: Error) -> Bool {
  match problem {
    NetError.Timeout { .. } => true
    else => false
  }
}

proc read_path_file() {
  if let path_text = path_file_arg {
    match read_private_file(path_text, model.PATH_FILE_MAX_BYTES) {
      Ok(raw) => {
        match raw.utf8() {
          Ok(text) => {
            let next = model.parse_path_text(text, relay_config != null, live_path)
            let changed = model.mode_text(next.mode) != model.mode_text(live_path.mode)
              or !same_peer(next.peer, live_path.peer)
            live_path = next
            if changed { dirty = true }
          }
          Err(_) => ()
        }
      }
      Err(_) => ()
    }
  }
}

proc same_peer(left: model.Endpoint?, right: model.Endpoint?) -> Bool {
  if left == null and right == null { return true }
  if left == null or right == null { return false }
  let a = left
  let b = right
  a.host == b.host and a.port == b.port
}

# --- relay session ----------------------------------------------------------

proc relay_fail() {
  if session.tx_off < session.tx.len() and session.tx_kind == "send" {
    counters = {...counters, drops: counters.drops + 1}
  }
  counters = {...counters, relay_errors: counters.relay_errors + 1}
  dirty = true
  force_dump = true
  if let conn = session.conn { let _ = conn.close() }
  session = RelaySession(
    conn: null, phase: .Idle, rx: empty_bytes, tx: empty_bytes, tx_off: 0, tx_kind: "",
    tx_payload_bytes: 0, deadline_ms: 0,
  )
  relay_backoff = model.backoff_failed(relay_backoff, mono_ms())
}

proc relay_flush_tx() {
  var flushing = true
  while flushing and session.phase != .Idle and session.tx_off < session.tx.len() {
    guard let conn = session.conn else { return }
    let remaining = session.tx.len() - session.tx_off
    let pending = if session.tx_off == 0 { session.tx } else { session.tx.slice(session.tx_off, remaining) }
    match conn.send_some(pending, timeout: time.millis(0)) {
      Ok(taken) => {
        if taken <= 0 {
          flushing = false
        } else {
          session = {...session, tx_off: session.tx_off + taken}
        }
      }
      Err(problem) => {
        if is_timeout(problem) {
          flushing = false
        } else {
          relay_fail()
          return
        }
      }
    }
  }
  if session.phase != .Idle and session.tx_kind != "" and session.tx_off >= session.tx.len() {
    if session.tx_kind == "send" {
      counters = {
        ...counters,
        relay_frames_tx: counters.relay_frames_tx + 1,
        from_wg_pkts: counters.from_wg_pkts + 1,
        from_wg_bytes: counters.from_wg_bytes + session.tx_payload_bytes,
      }
    } else {
      counters = {...counters, relay_frames_tx: counters.relay_frames_tx + 1}
    }
    dirty = true
    session = {...session, tx: empty_bytes, tx_off: 0, tx_kind: "", tx_payload_bytes: 0}
  }
}

proc relay_begin() {
  guard let config = relay_config else { return }
  let conn = match net.connect(config.host, config.port, timeout: time.millis(CONNECT_TIMEOUT_MS)) {
    Ok(found) => found
    Err(_) => {
      relay_fail()
      return
    }
  }
  match conn.tls_connect(
    server_name: config.server_name, ca_certificate: fp"{config.ca_path}",
    timeout: time.millis(HANDSHAKE_TIMEOUT_MS),
  ) {
    Ok(_) => ()
    Err(_) => {
      let _ = conn.close()
      relay_fail()
      return
    }
  }
  let grant = match read_grant_file(config.grant_file, false) {
    Ok(raw) => raw
    Err(_) => {
      eprint "xnet-adapter: relay grant refresh failed"
      let _ = conn.close()
      relay_fail()
      return
    }
  }
  let frame = match model.encode_bind(config.device, grant) {
    Ok(encoded) => encoded
    Err(_) => {
      let _ = conn.close()
      relay_fail()
      return
    }
  }
  match conn.send(frame, timeout: time.millis(model.RELAY_TIMEOUT_MS)) {
    Ok(_) => ()
    Err(_) => {
      let _ = conn.close()
      relay_fail()
      return
    }
  }
  session = RelaySession(
    conn: conn, phase: .Binding, rx: empty_bytes, tx: empty_bytes, tx_off: 0, tx_kind: "",
    tx_payload_bytes: 0, deadline_ms: mono_ms() + model.RELAY_TIMEOUT_MS,
  )
  counters = {...counters, relay_frames_tx: counters.relay_frames_tx + 1}
  dirty = true
}

proc relay_process_rx() -> Int {
  var processed = 0
  while session.phase != .Idle and session.rx.len() > 0 {
    let decoded = model.decode_stream(session.rx)
    if decoded.outcome == .Incomplete { return processed }
    if decoded.outcome == .BadLength {
      count_drop()
      relay_fail()
      return processed
    }
    if decoded.outcome == .BadFrame {
      count_drop()
      let rest = session.rx.len() - decoded.consume
      session = {...session, rx: session.rx.slice(decoded.consume, rest)}
      continue
    }
    processed += 1
    if let frame = decoded.frame {
      guard let config = relay_config else { return processed }
      let decision = model.frame_decision(
        session.phase, live_path.mode, frame, config.device, config.peer_device,
      )
      if decision.drops > 0 or decision.relay_frames_rx > 0 {
        counters = {
          ...counters,
          drops: counters.drops + decision.drops,
          relay_frames_rx: counters.relay_frames_rx + decision.relay_frames_rx,
        }
        dirty = true
      }
      if decision.action == .Fail {
        relay_fail()
        return processed
      } else if decision.action == .AckBind {
        session = {...session, phase: .Bound, deadline_ms: 0}
        relay_backoff = model.backoff_bound()
        counters = {...counters, relay_connects: counters.relay_connects + 1}
        dirty = true
        force_dump = true
      } else if decision.action == .Deliver {
        match wg_sock.send_to(frame.payload, wg_upstream.host, wg_upstream.port) {
          Ok(sent) => {
            if sent == frame.payload.len() {
              counters = {
                ...counters,
                from_underlay_pkts: counters.from_underlay_pkts + 1,
                from_underlay_bytes: counters.from_underlay_bytes + frame.payload.len(),
                relay_frames_rx: counters.relay_frames_rx + 1,
              }
              dirty = true
            } else {
              count_drop()
            }
          }
          Err(_) => count_drop()
        }
      }
    }
    let rest = session.rx.len() - decoded.consume
    session = {...session, rx: session.rx.slice(decoded.consume, rest)}
  }
  processed
}

# Drains ready relay TLS input and pending output without blocking. Returns
# the number of frames handled when at least one frame was decoded, or 1 when
# only output was flushed; 0 when nothing happened. Frame count (not byte
# count) separates a burst of frames from a single delivery.
proc relay_io_nonblocking() -> Int {
  if session.phase == .Idle { return 0 }
  var frames = 0
  var flushed_only = 0
  var rounds = 0
  var reading = true
  while reading and rounds < RELAY_RX_ROUNDS and session.phase != .Idle {
    rounds += 1
    guard let conn = session.conn else { return if frames > 0 { frames } else { flushed_only } }
    let room = model.RX_CAPACITY - session.rx.len()
    if room <= 0 {
      relay_fail()
      return if frames > 0 { frames } else { flushed_only }
    }
    let want = if room > READ_CHUNK_BYTES { READ_CHUNK_BYTES } else { room }
    match conn.recv(want, timeout: time.millis(0)) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          relay_fail()
          return if frames > 0 { frames } else { flushed_only }
        }
        session = {...session, rx: bytes.concat([session.rx, chunk])}
        frames += relay_process_rx()
      }
      Err(problem) => {
        if is_timeout(problem) {
          reading = false
        } else {
          relay_fail()
          return if frames > 0 { frames } else { flushed_only }
        }
      }
    }
  }
  if session.phase != .Idle and session.tx_kind != "" {
    relay_flush_tx()
    flushed_only = 1
  }
  if frames > 0 { frames } else { flushed_only }
}

proc relay_queue_send(data: Bytes) {
  guard let config = relay_config else { return }
  match model.encode_send(config.device, config.peer_device, data) {
    Ok(frame) => {
      session = {...session, tx: frame, tx_off: 0, tx_kind: "send", tx_payload_bytes: data.len()}
      relay_flush_tx()
    }
    Err(_) => count_drop()
  }
}

# --- datagram handling ------------------------------------------------------

proc handle_wg_datagram(data: Bytes, host: Str, port: Int) {
  if data.len() > model.RELAY_BYTES {
    count_oversized()
    count_drop()
    return
  }
  if live_path.mode == .None {
    count_drop()
    return
  }
  if host != wg_upstream.host or port != wg_upstream.port {
    count_drop()
    return
  }
  if live_path.mode == .Direct {
    if let peer = live_path.peer {
      match underlay_sock.send_to(data, peer.host, peer.port) {
        Ok(sent) => {
          if sent == data.len() {
            counters = {
              ...counters,
              from_wg_pkts: counters.from_wg_pkts + 1,
              from_wg_bytes: counters.from_wg_bytes + data.len(),
            }
            dirty = true
          } else {
            count_drop()
          }
        }
        Err(_) => count_drop()
      }
    } else {
      count_drop()
    }
    return
  }
  if session.phase != .Bound or data.len() == 0 {
    count_drop()
    return
  }
  if session.tx_kind == "" {
    relay_queue_send(data)
  } else {
    count_drop()
  }
}

proc handle_underlay_datagram(data: Bytes, host: Str, port: Int) {
  if live_path.mode == .None {
    if data.len() > model.RELAY_BYTES { count_oversized() }
    count_drop()
    return
  }
  if data.len() > model.RELAY_BYTES {
    count_oversized()
    count_drop()
    return
  }
  if let peer = live_path.peer {
    if host != peer.host or port != peer.port {
      count_drop()
      return
    }
    match wg_sock.send_to(data, wg_upstream.host, wg_upstream.port) {
      Ok(sent) => {
        if sent == data.len() {
          counters = {
            ...counters,
            from_underlay_pkts: counters.from_underlay_pkts + 1,
            from_underlay_bytes: counters.from_underlay_bytes + data.len(),
          }
          dirty = true
        } else {
          count_drop()
        }
      }
      Err(_) => count_drop()
    }
  } else {
    count_drop()
  }
}

proc drain_wg_nonblocking() -> Int {
  var handled = 0
  var running = true
  while running and handled < model.DRAIN_BUDGET {
    if live_path.mode == .Relay and session.phase == .Bound and session.tx_kind != "" {
      return handled
    }
    match wg_sock.recv_from(timeout: time.millis(0)) {
      Ok(got) => {
        handled += 1
        handle_wg_datagram(got.data, got.host, got.port)
      }
      Err(problem) => {
        if is_timeout(problem) {
          running = false
        } else {
          count_drop()
          return handled
        }
      }
    }
  }
  handled
}

proc drain_underlay_nonblocking() -> Int {
  var handled = 0
  var running = true
  while running and handled < model.DRAIN_BUDGET {
    match underlay_sock.recv_from(timeout: time.millis(0)) {
      Ok(got) => {
        handled += 1
        handle_underlay_datagram(got.data, got.host, got.port)
      }
      Err(problem) => {
        if is_timeout(problem) {
          running = false
        } else {
          count_drop()
          return handled
        }
      }
    }
  }
  handled
}

# --- readiness --------------------------------------------------------------

proc relay_active() -> Bool { session.phase != .Idle }

proc idle_slice_ms() -> Int {
  if idle_rounds <= 1 { return 1 }
  if idle_rounds <= 4 { return 2 }
  if idle_rounds <= 10 { return 4 }
  IDLE_SLICE_MAX_MS
}

proc positions_has(positions: List[Int], wanted: Int) -> Bool {
  for position in positions {
    return true when position == wanted
  }
  false
}

# Waits up to `slice_ms` for readiness on both UDP sockets and, while a relay
# session exists, its TLS connection. `net.wait_any` (XSH-728) reports every
# ready channel at once; all false means the slice expired. A closed or
# foreign handle is terminal: the loop stops and exits like a signal stop.
proc wait_event(slice_ms: Int) -> ReadyEvent {
  let nothing = ReadyEvent(
    wg_ready: false, underlay_ready: false, tls_readable: false, tls_writable: false,
  )
  var tls_read = []
  var tls_write = []
  if relay_active() {
    if let conn = session.conn {
      tls_read = [conn]
      if !session.tx_kind.is_empty() { tls_write = [conn] }
    }
  }
  match net.wait_any(
    udp: [wg_sock, underlay_sock],
    tls_readable: tls_read,
    tls_writable: tls_write,
    timeout: time.millis(slice_ms),
  ) {
    Ok(ready) => ReadyEvent(
      wg_ready: positions_has(ready.udp_readable, 0),
      underlay_ready: positions_has(ready.udp_readable, 1),
      tls_readable: positions_has(ready.readable, 0),
      tls_writable: positions_has(ready.writable, 0),
    )
    Err(problem) => {
      if !is_timeout(problem) { stopping = true }
      nothing
    }
  }
}

proc wait_dispatch(slice_ms: Int) -> Bool {
  let ready = wait_event(slice_ms)
  return false when stopping
  var handled = 0
  if ready.wg_ready { handled += drain_wg_nonblocking() }
  if ready.underlay_ready { handled += drain_underlay_nonblocking() }
  if ready.tls_readable {
    handled += relay_io_nonblocking()
  } else if ready.tls_writable {
    relay_flush_tx()
    handled += 1
  }
  handled > 0
}

# --- loop -------------------------------------------------------------------

var last_path_ms = mono_ms()
if path_file_arg != null {
  read_path_file()
  last_path_ms = mono_ms()
}
var last_write_ms = mono_ms()
if dump_state() { dirty = false; last_write_ms = mono_ms() }

while !stopping {
  let signals = unix.take_signals() ?? []
  for signal_name in signals {
    if signal_name == "HUP" or signal_name == "SIGHUP" {
      dump_requested = true
    } else {
      stopping = true
    }
  }
  if stopping { break }
  let now_ms = mono_ms()
  if path_file_arg != null and now_ms - last_path_ms >= model.PATH_POLL_MS {
    read_path_file()
    last_path_ms = mono_ms()
  }
  if relay_config != null {
    if live_path.mode == .Relay and session.phase == .Idle and now_ms >= relay_backoff.next_attempt_ms {
      relay_begin()
      if stopping { break }
    }
    if session.phase == .Binding and session.deadline_ms > 0 and mono_ms() >= session.deadline_ms {
      relay_fail()
    }
  }
  let write_now = mono_ms()
  if dump_requested or force_dump or (dirty and write_now - last_write_ms >= model.STATE_WRITE_MS) {
    if dump_state() {
      dirty = false
      last_write_ms = mono_ms()
    }
    dump_requested = false
    force_dump = false
  }
  let wg_n = drain_wg_nonblocking()
  let under_n = drain_underlay_nonblocking()
  let tls_n = relay_io_nonblocking()
  let activity = wg_n + under_n + tls_n
  if activity > 0 {
    idle_rounds = 0
    continue
  }
  idle_rounds += 1
  if idle_rounds == 1 {
    let spin_start = (time.monotonic() ?? started_ns)
    var spun = false
    while !spun and (time.monotonic() ?? started_ns) - spin_start < SPIN_BUDGET_US * 1000 {
      let _ = time.sleep(time.millis(0))?
      if drain_wg_nonblocking() + drain_underlay_nonblocking() + relay_io_nonblocking() > 0 {
        spun = true
      }
    }
    if spun {
      idle_rounds = 0
      continue
    }
  }
  if wait_dispatch(idle_slice_ms()) {
    idle_rounds = 0
  }
}

let _ = dump_state()
if let conn = session.conn { let _ = conn.close() }
let _ = wg_sock.close()
let _ = underlay_sock.close()
exit 0
