##! Rootless xnet SDK CLI: refresh state, listen for a named service, or
##! connect a local application to a peer's named service without TUN, routes
##! or root.
##!
##! Usage:
##!   xsh src/sdk/sdk.xsh refresh --agent PATH [--now-ms N]
##!   xsh src/sdk/sdk.xsh listen --agent PATH --name NAME --port PORT --target HOST:PORT
##!       [--listen HOST:PORT] [--relay] [--stop-file PATH] [--ready-file PATH]
##!       [--max-ticks N] [--max-ms N] [--max-sessions N] [--idle-timeout-ms N] [--now-ms N]
##!   xsh src/sdk/sdk.xsh connect --agent PATH --peer DEVICE --name NAME --socket PATH
##!       [--peer-addr HOST:PORT] [--transport auto|direct|relay] [--once]
##!       [--ready-file PATH] [--stop-file PATH] [--max-ticks N] [--max-ms N]
##!       [--handshake-timeout-ms N] [--now-ms N]
##!
##! `refresh` syncs map, policy and relay grant over the pinned control TLS
##! channel only. `listen` and `connect` use local state under the agent's
##! state_dir and never touch netlink, TUN, routes or firewall.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use sdk.client as client
use sdk.service as service
use sdk.state as state
use time

proc usage() {
  eprint "usage: xsh src/sdk/sdk.xsh refresh --agent PATH [--now-ms N]"
  eprint "       xsh src/sdk/sdk.xsh listen --agent PATH --name NAME --port PORT --target HOST:PORT [--listen HOST:PORT] [--relay] [--stop-file PATH] [--ready-file PATH] [--max-ticks N] [--max-ms N] [--max-sessions N] [--idle-timeout-ms N] [--now-ms N]"
  eprint "       xsh src/sdk/sdk.xsh connect --agent PATH --peer DEVICE --name NAME --socket PATH [--peer-addr HOST:PORT] [--transport auto|direct|relay] [--once] [--ready-file PATH] [--stop-file PATH] [--max-ticks N] [--max-ms N] [--handshake-timeout-ms N] [--now-ms N]"
  exit 2
}

proc parse_host_port_allow_zero(text: Str, label: Str) -> Result[node.HostPort, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or !id.ipv4_ok(parts[0]) {
    return Err(xerr.XnetError.Invalid(f"invalid {label} {text}"))
  }
  let port_text = parts[1]
  if port_text.is_empty() or port_text.byte_len() > 5 {
    return Err(xerr.XnetError.Invalid(f"invalid {label} port in {text}"))
  }
  for index in range(port_text.count_chars()) {
    let ch = port_text[index..index + 1]
    if "0123456789".find(ch) == null {
      return Err(xerr.XnetError.Invalid(f"invalid {label} port in {text}"))
    }
  }
  let port = port_text.parse_int() ?? -1
  if port < 0 or port > 65535 {
    return Err(xerr.XnetError.Invalid(f"invalid {label} port in {text}"))
  }
  Ok(node.HostPort(host: parts[0], port: port))
}

proc parse_nonneg(text: Str, label: Str) -> Result[Int, Error] {
  let value = text.parse_int() ?? -1
  if value < 0 { return Err(xerr.XnetError.Invalid(f"invalid {label} {text}")) }
  Ok(value)
}

proc summary_line(summary: service.ServiceSummary, device: Str, name: Str) -> Str {
  f"sdk-listen summary device={device} service={name} ticks={summary.ticks} direct_bound={summary.direct_bound} direct_port={summary.direct_port} relay_bound={summary.relay_bound} hello_received={summary.hello_received} accepted={summary.accepted} denied_policy={summary.denied_policy} denied_unknown_peer={summary.denied_unknown_peer} denied_unauthenticated={summary.denied_unauthenticated} denied_unknown_service={summary.denied_unknown_service} denied_map_expired={summary.denied_map_expired} denied_backpressure={summary.denied_backpressure} denied_bad_request={summary.denied_bad_request} bad_hello={summary.bad_hello} duplicate_hello={summary.duplicate_hello} target_failures={summary.target_failures} records_opened={summary.records_opened} bad_records={summary.bad_records} frames_received={summary.frames_received} frames_sealed={summary.frames_sealed} application_bytes_in={summary.application_bytes_in} resets_sent={summary.resets_sent} sessions_completed={summary.sessions_completed} sessions_reset={summary.sessions_reset} chunks_sent={summary.chunks_sent} retransmits={summary.retransmits} received_chunks={summary.received_chunks} duplicates={summary.duplicates} drops={summary.drops} acks_sent={summary.acks_sent} acks_received={summary.acks_received} bytes_to_peers={summary.bytes_to_peers} bytes_to_target={summary.bytes_to_target} max_sessions_open={summary.max_sessions_open} max_inbound={summary.max_inbound} max_outbound={summary.max_outbound} max_target_pending={summary.max_target_pending} relay_frames_rx={summary.relay_frames_rx} relay_rejections={summary.relay_rejections} relay_outbox_drops={summary.relay_outbox_drops} udp_send_failures={summary.udp_send_failures} relay_errors={summary.relay_errors} hello_rate_limited={summary.hello_rate_limited} state_reloads={summary.state_reloads} state_reload_errors={summary.state_reload_errors} state_persist_errors={summary.state_persist_errors}"
}

proc connect_line(summary: client.ClientSummary) -> Str {
  f"sdk-connect summary outcome={summary.outcome} reason={summary.reason} transport={summary.transport} connects={summary.connects} ticks={summary.ticks} bytes_tx={summary.bytes_tx} bytes_rx={summary.bytes_rx} frames_sealed={summary.frames_sealed} frames_received={summary.frames_received} chunks_sent={summary.chunks_sent} received_chunks={summary.received_chunks} retransmits={summary.retransmits} duplicates={summary.duplicates} drops={summary.drops} acks_sent={summary.acks_sent} acks_received={summary.acks_received} bad_records={summary.bad_records} max_inbound={summary.max_inbound} max_outbound={summary.max_outbound} max_local_pending={summary.max_local_pending} relay_outbox_drops={summary.relay_outbox_drops} udp_send_failures={summary.udp_send_failures}"
}

proc run_refresh(agent_path: Str, now_text: Str) {
  let now_ms = if now_text.is_empty() { time.now() } else { match parse_nonneg(now_text, "--now-ms") { Ok(value) => value, Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 2 } } }
  match state.refresh(agent_path, now_ms) {
    Ok(summary) => {
      print f"sdk-refresh generation={summary.generation} peers={summary.peers} policy={summary.policy} relay={summary.relay} updated={summary.updated}"
    }
    Err(problem) => {
      eprint f"sdk-error: {problem.message}"
      exit 1
    }
  }
}

proc run_listen(agent_path: Str, name: Str, port_text: Str, target_text: Str, listen_text: Str, relay_flag: Bool, stop_file: Str, ready_file: Str, max_ticks_text: Str, max_ms_text: Str, max_sessions_text: Str, idle_text: Str, now_text: Str) {
  if agent_path.is_empty() or name.is_empty() or port_text.is_empty() or target_text.is_empty() { usage() }
  let declared_port = match parse_nonneg(port_text, "--port") {
    Ok(value) => value
    Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 2 }
  }
  if !id.port_ok(declared_port) { eprint f"sdk-error: invalid service port {declared_port}"; exit 2 }
  if !id.name_ok(name) { eprint f"sdk-error: invalid service name {name}"; exit 2 }
  let target = match node.parse_host_port(target_text) {
    Ok(value) => value
    Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 2 }
  }
  var listen_host: Str? = null
  var listen_port = 0
  if !listen_text.is_empty() {
    let parsed = match parse_host_port_allow_zero(listen_text, "--listen") {
      Ok(value) => value
      Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 2 }
    }
    listen_host = parsed.host
    listen_port = parsed.port
  }
  let relay_enabled = relay_flag or listen_host == null
  if listen_host == null and !relay_enabled { usage() }
  let max_ticks = if max_ticks_text.is_empty() { 0 } else { match parse_nonneg(max_ticks_text, "--max-ticks") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  let max_ms = if max_ms_text.is_empty() { 0 } else { match parse_nonneg(max_ms_text, "--max-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  let max_sessions = if max_sessions_text.is_empty() { 32 } else { match parse_nonneg(max_sessions_text, "--max-sessions") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  if max_sessions < 1 { eprint "sdk-error: --max-sessions must be at least 1"; exit 2 }
  let idle_ms = if idle_text.is_empty() { 300000 } else { match parse_nonneg(idle_text, "--idle-timeout-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  var fixed_now: Int? = null
  if !now_text.is_empty() {
    fixed_now = match parse_nonneg(now_text, "--now-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } }
  }
  let load_now = fixed_now ?? time.now()
  let state_value = match state.load_state(agent_path, load_now) {
    Ok(loaded) => loaded
    Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 1 }
  }
  let spec = service.RegisteredService(name: name, port: declared_port, target_host: target.host, target_port: target.port)
  var config = service.default_config(state_value.device, spec)
  config.listen_host = listen_host
  config.listen_port = listen_port
  config.relay_enabled = relay_enabled
  config.stop_file = if stop_file.is_empty() { null } else { stop_file }
  config.ready_file = if ready_file.is_empty() { null } else { ready_file }
  config.max_ticks = max_ticks
  config.max_ms = max_ms
  config.max_sessions = max_sessions
  config.idle_timeout_ms = idle_ms
  config.now_ms = fixed_now
  match service.run_service(config, state_value) {
    Ok(summary) => {
      print summary_line(summary, state_value.device, name)
    }
    Err(problem) => {
      eprint f"sdk-error: {problem.message}"
      exit 1
    }
  }
}

proc run_connect(agent_path: Str, peer: Str, name: Str, socket_path: Str, peer_addr_text: Str, transport_text: Str, once: Bool, ready_file: Str, stop_file: Str, max_ticks_text: Str, max_ms_text: Str, handshake_text: Str, now_text: Str) {
  if agent_path.is_empty() or peer.is_empty() or name.is_empty() or socket_path.is_empty() { usage() }
  if !id.name_ok(peer) { eprint f"sdk-error: invalid peer name {peer}"; exit 2 }
  if !id.name_ok(name) { eprint f"sdk-error: invalid service name {name}"; exit 2 }
  var peer_host: Str? = null
  var peer_port = 0
  if !peer_addr_text.is_empty() {
    let parsed = match node.parse_host_port(peer_addr_text) {
      Ok(value) => value
      Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 2 }
    }
    peer_host = parsed.host
    peer_port = parsed.port
  }
  let transport_mode = if transport_text.is_empty() { "auto" } else { transport_text }
  if transport_mode != "auto" and transport_mode != "direct" and transport_mode != "relay" {
    eprint f"sdk-error: invalid --transport {transport_mode}"
    exit 2
  }
  let max_ticks = if max_ticks_text.is_empty() { 0 } else { match parse_nonneg(max_ticks_text, "--max-ticks") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  let max_ms = if max_ms_text.is_empty() { 0 } else { match parse_nonneg(max_ms_text, "--max-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  let handshake_ms = if handshake_text.is_empty() { 1500 } else { match parse_nonneg(handshake_text, "--handshake-timeout-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } } }
  var fixed_now: Int? = null
  if !now_text.is_empty() {
    fixed_now = match parse_nonneg(now_text, "--now-ms") { Ok(v) => v, Err(p) => { eprint f"sdk-error: {p.message}"; exit 2 } }
  }
  let load_now = fixed_now ?? time.now()
  let state_value = match state.load_state(agent_path, load_now) {
    Ok(loaded) => loaded
    Err(problem) => { eprint f"sdk-error: {problem.message}"; exit 1 }
  }
  var config = client.default_config(state_value.device, peer, name)
  config.peer_host = peer_host
  config.peer_port = peer_port
  config.transport = transport_mode
  config.socket_path = socket_path
  config.ready_file = if ready_file.is_empty() { null } else { ready_file }
  config.stop_file = if stop_file.is_empty() { null } else { stop_file }
  config.max_ticks = max_ticks
  config.max_ms = max_ms
  config.once = once
  config.handshake_timeout_ms = handshake_ms
  config.now_ms = fixed_now
  match client.run_client(config, state_value) {
    Ok(summary) => {
      print connect_line(summary)
      if summary.outcome == "denied" {
        print f"sdk-denied reason={summary.reason} detail={summary.detail}"
        exit 3
      }
      if summary.outcome == "unreachable" {
        eprint f"sdk-error: unreachable: {summary.detail}"
        exit 4
      }
      if summary.outcome == "reset" or summary.outcome == "error" {
        eprint f"sdk-error: {summary.outcome}: {summary.reason}: {summary.detail}"
        exit 4
      }
    }
    Err(problem) => {
      eprint f"sdk-error: {problem.message}"
      exit 1
    }
  }
}

var command = ""
var agent_path = ""
var name = ""
var port_text = ""
var target_text = ""
var listen_text = ""
var relay_flag = false
var stop_file = ""
var ready_file = ""
var max_ticks_text = ""
var max_ms_text = ""
var max_sessions_text = ""
var idle_text = ""
var now_text = ""
var peer = ""
var peer_addr_text = ""
var transport_text = ""
var socket_path = ""
var once = false
var handshake_text = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "refresh" or argument == "listen" or argument == "connect" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--agent" {
    if arg_index + 1 >= args.len() { usage() }
    agent_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--name" {
    if arg_index + 1 >= args.len() { usage() }
    name = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--port" {
    if arg_index + 1 >= args.len() { usage() }
    port_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--target" {
    if arg_index + 1 >= args.len() { usage() }
    target_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--listen" {
    if arg_index + 1 >= args.len() { usage() }
    listen_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--relay" {
    relay_flag = true
    arg_index += 1
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--ready-file" {
    if arg_index + 1 >= args.len() { usage() }
    ready_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-ticks" {
    if arg_index + 1 >= args.len() { usage() }
    max_ticks_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-ms" {
    if arg_index + 1 >= args.len() { usage() }
    max_ms_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-sessions" {
    if arg_index + 1 >= args.len() { usage() }
    max_sessions_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--idle-timeout-ms" {
    if arg_index + 1 >= args.len() { usage() }
    idle_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--now-ms" {
    if arg_index + 1 >= args.len() { usage() }
    now_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--peer" {
    if arg_index + 1 >= args.len() { usage() }
    peer = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--peer-addr" {
    if arg_index + 1 >= args.len() { usage() }
    peer_addr_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--transport" {
    if arg_index + 1 >= args.len() { usage() }
    transport_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--socket" {
    if arg_index + 1 >= args.len() { usage() }
    socket_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--once" {
    once = true
    arg_index += 1
  } else if argument == "--handshake-timeout-ms" {
    if arg_index + 1 >= args.len() { usage() }
    handshake_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command == "refresh" {
  if agent_path.is_empty() or !name.is_empty() or !peer.is_empty() { usage() }
  run_refresh(agent_path, now_text)
} else if command == "listen" {
  if !peer.is_empty() or !socket_path.is_empty() { usage() }
  run_listen(agent_path, name, port_text, target_text, listen_text, relay_flag, stop_file, ready_file, max_ticks_text, max_ms_text, max_sessions_text, idle_text, now_text)
} else if command == "connect" {
  if !target_text.is_empty() or !port_text.is_empty() or !listen_text.is_empty() or relay_flag { usage() }
  run_connect(agent_path, peer, name, socket_path, peer_addr_text, transport_text, once, ready_file, stop_file, max_ticks_text, max_ms_text, handshake_text, now_text)
} else {
  usage()
}
