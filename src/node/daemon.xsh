##! Continuous self-maintaining node daemon CLI: one long-running process per
##! device supervising controller sync, key rotation, relay sessions, in-process
##! path discovery and adapter processes with durable state under state_dir.
##!
##! Usage: xsh src/node/daemon.xsh --agent PATH [--config PATH]
##!   [--stop-file PATH] [--reload-file PATH] [--once] [--max-ticks N]
##!   [--tick-ms N] [--keep-adapters]
##!
##! `--config` is accepted as an alias for `--agent`; the config is an
##! `AgentConfig` whose optional daemon fields configure sync cadence, probe
##! bind/interval/candidates, direct peers, fallback mode, rotation horizon and
##! STUN observation. Events are printed to stdout as `daemon-event kind=...`
##! lines without secrets; one summary `daemon device=...` line is printed per
##! tick and the same counters are persisted to `state_dir/daemon.status.json`.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.path as paths
use contracts.routes as routes
use discovery.probe as probe
use discovery.stun as stun
use io
use json
use net
use node.agentlib as agentlib
use node.apply as apply
use node.daemonlib as daemonlib
use node.lib as lib
use path.agentlib as pathex
use path.machine as machine
use process
use random
use time
use unix

const STATUS_FILE_NAME = "daemon.status.json"
const MAX_RELOAD_BYTES = 65536
const MAX_RX_PER_TICK = 64
const PROBE_SOCKET_RETRY_MS = 5000
const STUN_TIMEOUT_MS = 400
const STUN_REFRESH_MS = 60000
const STUN_RETRY_BASE_MS = 1000
const STUN_RETRY_MAX_MS = 30000

type AdapterRuntime = {
  pid: Int?,
  failures: Int,
  relay_failures: Int,
  retry_after_ms: Int,
  restarts: Int,
  last_error: Str?,
  started: Bool,
}

type PathSyncResult = {runtime: daemonlib.PathRuntime, changed: Bool, text: Str}

type PeerStatusBundle = {peers: List[daemonlib.DaemonPeerStatus], path_mode: daemonlib.PathMode}

pure default_adapter_runtime() -> AdapterRuntime {
  AdapterRuntime(
    pid: null, failures: 0, relay_failures: 0, retry_after_ms: 0, restarts: 0, last_error: null,
    started: false,
  )
}

proc usage() {
  eprint "usage: xsh src/node/daemon.xsh --agent PATH [--stop-file PATH] [--reload-file PATH] [--once] [--max-ticks N] [--tick-ms N] [--keep-adapters]"
  eprint "       --config PATH is accepted as an alias for --agent"
  eprint "       INT/TERM stop after the current tick, stop supervised adapters and exit 0."
  exit 2
}

var agent_path = ""
var stop_file = ""
var reload_file = ""
var once = false
var max_ticks = 0
var tick_ms = daemonlib.DEFAULT_TICK_MS
var keep_adapters = false
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--agent" or argument == "--config" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if !agent_path.is_empty() and agent_path != value {
      eprint "--agent and --config disagree"
      usage()
    }
    agent_path = value
    arg_index += 2
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--reload-file" {
    if arg_index + 1 >= args.len() { usage() }
    reload_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--once" {
    once = true
    arg_index += 1
  } else if argument == "--max-ticks" {
    if arg_index + 1 >= args.len() { usage() }
    max_ticks = args[arg_index + 1].parse_int() ?? -1
    if max_ticks < 0 { usage() }
    arg_index += 2
  } else if argument == "--tick-ms" {
    if arg_index + 1 >= args.len() { usage() }
    tick_ms = args[arg_index + 1].parse_int() ?? -1
    if tick_ms < 1 { usage() }
    arg_index += 2
  } else if argument == "--keep-adapters" {
    keep_adapters = true
    arg_index += 1
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/node/daemon.xsh --agent PATH [--stop-file PATH] [--reload-file PATH] [--once] [--max-ticks N] [--tick-ms N] [--keep-adapters]"
    eprint "       --config PATH is accepted as an alias for --agent"
    eprint "       INT/TERM stop after the current tick, stop supervised adapters and exit 0."
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if agent_path.is_empty() { usage() }
if once { max_ticks = 1 }

var config = match agentlib.load_agent_config(agent_path, true) {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"daemon config error: {problem.message}"
    exit 2
  }
}
match lib.ensure_state_dir(config.state_dir) {
  Ok(_) => ()
  Err(problem) => {
    eprint f"daemon state_dir error: {problem.message}"
    exit 1
  }
}

let started_ms = time.now()
let started_ns = time.monotonic()?
let daemon_pid = process.current_pid()?
let _ = unix.signal_setup(["INT", "TERM"])?

var tick_count = 0
var stopping = false
var sync_plan = daemonlib.timer_start(0)
var rotate_plan = daemonlib.timer_start(0)
var stun_plan = daemonlib.timer_start(0)
var sync_outcome: daemonlib.SyncOutcome = .SyncPending
var sync_last_attempt_ms: Int? = null
var sync_last_ok_ms: Int? = null
var sync_error_text: Str? = null
var sync_live = false
var sync_peers = 0
var sync_active = 0
var status_generation = 0
var status_peers = 0
var status_active = 0
var status_live = false
var adapter_runtime: Map[AdapterRuntime] = {}
var path_runtimes: Map[daemonlib.PathRuntime] = {}
var relay_tracks: Map[daemonlib.RelayTrack] = {}
var relay_degraded = false
var relay_connects_total = 0
var relay_errors_total = 0
var current_adapters: List[daemonlib.DaemonAdapterStatus] = []
var last_peers_status: List[daemonlib.DaemonPeerStatus] = []
var last_path_mode: daemonlib.PathMode = .PathNone
var last_relay_doc = daemonlib.DaemonRelayStatus(
  state: .RelayUnavailable, name: null, address: null, port: null, connects: 0, errors: 0,
)
var probe_sock: UdpSocket? = null
var probe_sock_bind: Str? = null
var probe_bind_failed_ms = -1000000
var probe_bind_error: Str? = null
var stun_observed: Str? = null

proc emit(line: Str) {
  print $line
  let _ = io.flush_stdout()
}

proc reload_config_now() -> Result[Unit, Error] {
  let checked = agentlib.load_agent_config(agent_path, true)?
  lib.ensure_state_dir(checked.state_dir)?
  config = checked
  Ok(())
}

proc bind_probe_socket(text: Str, now_ms: Int) {
  let parts = text.split(":")
  let host = parts[0]
  let port = parts[1].parse_int() ?? 0
  match net.udp_bind(host, port) {
    Ok(bound) => {
      probe_sock = bound
      probe_sock_bind = text
      probe_bind_error = null
      emit(f"daemon-event kind=socket tick={tick_count} outcome=ok bind={host} port={bound.port}")
    }
    Err(problem) => {
      probe_sock = null
      probe_sock_bind = text
      probe_bind_failed_ms = now_ms
      probe_bind_error = problem.message
      emit(f"daemon-event kind=socket tick={tick_count} outcome=error bind={host} port={port} error={problem.message}")
    }
  }
}

proc ensure_probe_socket(now_ms: Int) {
  let desired = config.path_probe_bind ?? ""
  let current = probe_sock_bind ?? ""
  if desired == current {
    if probe_sock == null and desired != "" and now_ms - probe_bind_failed_ms >= PROBE_SOCKET_RETRY_MS {
      bind_probe_socket(desired, now_ms)
    }
  } else {
    if let sock = probe_sock { let _ = sock.close() }
    probe_sock = null
    probe_sock_bind = null
    probe_bind_error = null
    if desired == "" {
      emit(f"daemon-event kind=socket tick={tick_count} outcome=closed")
    } else {
      bind_probe_socket(desired, now_ms)
    }
  }
}

proc refresh_map_status(current_opt: ctl.PeerMap?, now_ms: Int) {
  status_generation = 0
  status_peers = 0
  status_active = 0
  status_live = false
  if let current = current_opt {
    status_generation = current.generation
    status_peers = current.peers.len()
    status_active = ctl.active_peers(current, now_ms).len()
    status_live = apply.lease_state(current, now_ms) == .Live
  }
}

proc sync_path_runtime(runtime: daemonlib.PathRuntime, path_file: Str) -> Result[PathSyncResult, Error] {
  let text = pathex.path_file_text_for(
    runtime.probe_machine.path, runtime.direct_peer,
    daemonlib.fallback_mode_text(runtime.fallback_mode),
  )?
  var same = false
  if let last = runtime.last_text {
    if last == text { same = true }
  }
  if same {
    return Ok(PathSyncResult(runtime:, changed: false, text:))
  }
  pathex.write_path_file(fp"{path_file}", text)?
  let updated = {...runtime, last_text: text, path_writes: runtime.path_writes + 1}
  Ok(PathSyncResult(runtime: updated, changed: true, text:))
}

proc read_adapter_state(state_dir: Str, device: Str) -> Result[Str?, Error] {
  let path_text = apply.adapter_state_path(state_dir, device)
  let raw_opt = lib.read_optional_regular_bytes(path_text, "adapter state", 65536, true)?
  guard let raw = raw_opt else {
    let missing: Str? = null
    return Ok(missing)
  }
  let text: Str? = raw.utf8()?
  Ok(text)
}

proc prepare_path_runtimes(
  mono_ms: Int,
  map_opt: ctl.PeerMap?,
  now_ms: Int,
  relay_available: Bool,
) -> Result[Map[Str], Error] {
  var active_peers: List[ctl.Peer] = []
  if let current = map_opt {
    if apply.lease_state(current, now_ms) == .Live {
      active_peers = ctl.active_peers(current, now_ms)
    }
  }
  var peer_names: List[Str] = []
  var seen: Map[Bool] = {}
  if let mapping = config.path_candidates {
    for {key: name, value: endpoints} in mapping {
      let _ = endpoints
      if !(name in seen) { seen[name] = true; peer_names = [@peer_names, name] }
    }
  }
  if let mapping = config.path_direct_peers {
    for {key: name, value: endpoint} in mapping {
      let _ = endpoint
      if !(name in seen) { seen[name] = true; peer_names = [@peer_names, name] }
    }
  }
  for peer in active_peers {
    if !(peer.device in seen) { seen[peer.device] = true; peer_names = [@peer_names, peer.device] }
  }
  var path_files: Map[Str] = {}
  var managed: Map[Bool] = {}
  for name in peer_names {
    let configured = daemonlib.configured_candidates(config, name)
    var advertised: List[ctl.Endpoint] = []
    for peer in active_peers {
      if peer.device == name { advertised = daemonlib.peer_candidates(peer) }
    }
    if !daemonlib.path_managed_for(config, name, advertised.len(), configured.len()) { continue }
    let direct_peer = daemonlib.direct_peer_for(config, name)
    let fallback = daemonlib.fallback_mode_for(config, relay_available)
    let path_file = apply.path_file_path(config.state_dir, name)
    let horizon = daemonlib.candidate_stale_horizon_ms(config.path_probe_interval_ms ?? 1000)
    var existing_opt: daemonlib.PathRuntime? = null
    match path_runtimes.get(name) {
      Ok(found) => { existing_opt = found }
      Err(_) => ()
    }
    var runtime = if let prior = existing_opt {
      let reconciled = daemonlib.reconcile_candidates(
        configured, advertised, prior.targets, mono_ms, horizon,
      )
      let kept: daemonlib.PathRuntime = {...prior, targets: reconciled}
      kept
    } else {
      let initial = daemonlib.reconcile_candidates(configured, advertised, [], mono_ms, horizon)
      daemonlib.path_runtime_init(name, path_file, direct_peer, fallback, initial, mono_ms)
    }
    runtime = {...runtime, direct_peer: direct_peer, fallback_mode: fallback}
    if relay_available and !runtime.relay_known {
      runtime = {...runtime, probe_machine: machine.relay_ready(runtime.probe_machine, mono_ms), relay_known: true}
    }
    if !relay_available and runtime.relay_known {
      runtime = {...runtime, probe_machine: machine.relay_lost(runtime.probe_machine, mono_ms), relay_known: false}
    }
    let synced = sync_path_runtime(runtime, path_file)?
    runtime = synced.runtime
    path_runtimes[name] = runtime
    path_files[name] = path_file
    managed[name] = true
    if synced.changed {
      emit(f"daemon-event kind=path tick={tick_count} peer={name} mode={daemonlib.path_kind_text(runtime.probe_machine.path.kind)} file={synced.text.trim()}")
    }
  }
  var stale: List[Str] = []
  for {key: name, value: rt} in path_runtimes {
    let _ = rt
    if !(name in managed) { stale = [@stale, name] }
  }
  for name in stale { path_runtimes = path_runtimes.remove(name) }
  Ok(path_files)
}

proc stun_query_once(sock: UdpSocket, server: ctl.Endpoint, deadline_mono: Int) -> Result[ctl.Endpoint, Error] {
  let nonce = random.secure_bytes(stun.NONCE_BYTES)?
  let request = stun.request(nonce)?
  let sent = sock.send_to(request, server.address, server.port)?
  if sent != request.len() {
    return Err(xerr.XnetError.Invalid("stun request was not sent whole"))
  }
  while true {
    let now_mono = (time.monotonic()? - started_ns) / 1000000
    if now_mono >= deadline_mono {
      return Err(xerr.XnetError.Denied("stun observe timed out"))
    }
    match sock.recv_from(timeout: time.millis(50)) {
      Ok(packet) => {
        if packet.host == server.address and packet.port == server.port {
          match stun.decode_reply(packet.data, nonce) {
            Ok(endpoint) => { return Ok(endpoint) }
            Err(_) => ()
          }
        }
      }
      Err(_) => ()
    }
  }
  Err(xerr.XnetError.Denied("stun observe failed"))
}

proc stun_tick(mono_ms: Int) {
  if let server_text = config.stun_server {
    if let sock = probe_sock {
      if daemonlib.timer_due(stun_plan, mono_ms) {
        match pathex.parse_endpoint_text(server_text) {
          Ok(server) => {
            match stun_query_once(sock, server, mono_ms + STUN_TIMEOUT_MS) {
              Ok(endpoint) => {
                let observed_text = f"{endpoint.address}:{endpoint.port}"
                stun_observed = observed_text
                stun_plan = daemonlib.timer_success(stun_plan, mono_ms, STUN_REFRESH_MS)
                emit(f"daemon-event kind=stun tick={tick_count} outcome=ok observed={observed_text}")
              }
              Err(problem) => {
                stun_plan = daemonlib.timer_failure(
                  stun_plan, mono_ms, STUN_RETRY_BASE_MS, STUN_RETRY_MAX_MS,
                )
                emit(f"daemon-event kind=stun tick={tick_count} outcome=error failures={stun_plan.failures} backoff_ms={stun_plan.backoff_ms} error={agentlib.describe_error(problem)}")
              }
            }
          }
          Err(problem) => {
            stun_plan = daemonlib.timer_failure(
              stun_plan, mono_ms, STUN_RETRY_BASE_MS, STUN_RETRY_MAX_MS,
            )
            emit(f"daemon-event kind=stun tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
          }
        }
      }
    }
  }
}

proc perform_rotation(now_ms: Int, reason: Str) {
  match agentlib.rotate_config(agent_path, config) {
    Ok(updated) => {
      config = updated
      rotate_plan = daemonlib.timer_start(now_ms)
      sync_plan = daemonlib.timer_force(sync_plan, now_ms)
      emit(f"daemon-event kind=rotate tick={tick_count} outcome=ok reason={reason} device={config.device}")
    }
    Err(problem) => {
      rotate_plan = daemonlib.timer_failure(
        rotate_plan, now_ms, daemonlib.ROTATE_BACKOFF_BASE_MS, daemonlib.ROTATE_BACKOFF_MAX_MS,
      )
      emit(f"daemon-event kind=rotate tick={tick_count} outcome=error reason={reason} failures={rotate_plan.failures} backoff_ms={rotate_plan.backoff_ms} error={agentlib.describe_error(problem)}")
    }
  }
}

proc run_sync(now_ms: Int) {
  sync_last_attempt_ms = now_ms
  let no_paths: Map[Str] = {}
  match agentlib.sync_dataplane(config, now_ms, false, no_paths, false) {
    Ok(result) => {
      sync_plan = daemonlib.timer_success(
        sync_plan, now_ms, daemonlib.effective_sync_interval_ms(config),
      )
      let outcome_word = if result.live { "ok" } else { "expired" }
      sync_outcome = if result.live { .SyncOk } else { .SyncExpired }
      sync_live = result.live
      sync_peers = result.peers
      sync_active = result.active
      sync_last_ok_ms = now_ms
      sync_error_text = null
      let relay_word = if result.relay_available { "available" } else { "none" }
      emit(f"daemon-event kind=sync tick={tick_count} outcome={outcome_word} generation={result.generation} peers={result.peers} active={result.active} live={result.live} relay={relay_word}")
    }
    Err(problem) => {
      sync_plan = daemonlib.timer_failure(
        sync_plan, now_ms, daemonlib.SYNC_BACKOFF_BASE_MS, daemonlib.SYNC_BACKOFF_MAX_MS,
      )
      let message = agentlib.describe_error(problem)
      sync_outcome = .SyncFailed
      sync_error_text = message
      emit(f"daemon-event kind=sync tick={tick_count} outcome=error failures={sync_plan.failures} backoff_ms={sync_plan.backoff_ms} error={message}")
    }
  }
}

proc handle_probe_packet(
  sock: UdpSocket,
  data: Bytes,
  host: Str,
  port: Int,
  received_ms: Int,
  active_peers: List[ctl.Peer],
) -> Result[Unit, Error] {
  match probe.decode(data) {
    Ok(message) => {
      var owner = ""
      var verified = false
      for peer in active_peers {
        if !verified {
          match probe.verify_auth(message, peer.control_key) {
            Ok(ok) => { if ok { owner = peer.device; verified = true } }
            Err(_) => ()
          }
        }
      }
      if verified {
        var owner_opt: daemonlib.PathRuntime? = null
        match path_runtimes.get(owner) {
          Ok(found) => { owner_opt = found }
          Err(_) => ()
        }
        if let current_rt = owner_opt {
          var rt = current_rt
          let path_file = apply.path_file_path(config.state_dir, owner)
          if id.ipv4_ok(host) and port > 0 and port <= 65535 {
            let source = ctl.Endpoint(address: host, port: port, family: .V4)
            if probe.observed_endpoint_ok(source) {
              if message.kind == .Challenge {
                match pathex.signed_answer(config.control_seed, data, source) {
                  Ok(answer) => {
                    match sock.send_to(answer, host, port) {
                      Ok(sent) => {
                        if sent == answer.len() {
                          rt = {...rt, answers_sent: rt.answers_sent + 1}
                          path_runtimes[owner] = rt
                        }
                      }
                      Err(_) => ()
                    }
                  }
                  Err(_) => ()
                }
              } else if message.kind == .Answer {
                let nonce_key = message.nonce.hex()
                if nonce_key in rt.pending {
                  match rt.pending.get(nonce_key) {
                    Ok(entry) => {
                      if message.payload == entry.payload {
                        var answered_now = false
                        if !rt.round_answered {
                          rt = {...rt, round_answered: true}
                          let rtt = daemonlib.probe_rtt_ms(entry.sent_ms, received_ms)
                          rt = {
                            ...rt,
                            probe_machine: machine.probe_answered(
                              rt.probe_machine, source, received_ms, rtt,
                            ),
                            last_answered_ms: received_ms,
                            answers_received: rt.answers_received + 1,
                          }
                          answered_now = true
                          emit(f"daemon-event kind=probe tick={tick_count} peer={owner} outcome=answered rtt_ms={rtt} source={source.address}:{source.port}")
                        } else {
                          rt = {
                            ...rt,
                            answers_received: rt.answers_received + 1,
                            last_answered_ms: received_ms,
                          }
                        }
                        rt = daemonlib.learn_target(rt, source, received_ms)
                        rt = {...rt, pending: rt.pending.remove(nonce_key)}
                        if answered_now {
                          let synced = sync_path_runtime(rt, path_file)?
                          rt = synced.runtime
                          if synced.changed {
                            emit(f"daemon-event kind=path tick={tick_count} peer={owner} mode={daemonlib.path_kind_text(rt.probe_machine.path.kind)} file={synced.text.trim()}")
                          }
                        }
                        path_runtimes[owner] = rt
                      }
                    }
                    Err(_) => ()
                  }
                }
              }
            }
          }
        }
      }
    }
    Err(_) => ()
  }
  Ok(())
}

proc path_probe_tick(
  mono_ms: Int,
  active_peers: List[ctl.Peer],
  relay_available: Bool,
) -> Result[Unit, Error] {
  let interval = config.path_probe_interval_ms ?? 1000
  var names: List[Str] = []
  for {key: name, value: rt} in path_runtimes {
    let _ = rt
    names = [@names, name]
  }
  for name in names {
    var rt = path_runtimes.get(name)?
    let path_file = apply.path_file_path(config.state_dir, name)
    rt = daemonlib.prune_candidates(
      rt, mono_ms, daemonlib.candidate_stale_horizon_ms(interval),
    )
    if relay_available and !rt.relay_known {
      rt = {...rt, probe_machine: machine.relay_ready(rt.probe_machine, mono_ms), relay_known: true}
    }
    if !relay_available and rt.relay_known {
      rt = {...rt, probe_machine: machine.relay_lost(rt.probe_machine, mono_ms), relay_known: false}
    }
    let ticked = machine.tick(rt.probe_machine, mono_ms)
    rt = {
      ...rt,
      probe_machine: ticked.machine,
      pending: daemonlib.prune_pending(
        rt.pending, mono_ms, interval * daemonlib.PENDING_AGE_INTERVALS,
      ),
    }
    if rt.round_active {
      if mono_ms >= rt.round_deadline_ms {
        var next_machine = rt.probe_machine
        if !rt.round_answered and rt.round_attempted > 0 {
          next_machine = machine.probe_failed(rt.probe_machine, mono_ms)
          rt = {...rt, probe_failures: rt.probe_failures + 1}
        }
        rt = {
          ...rt,
          probe_machine: next_machine,
          round_active: false,
          next_round_ms: mono_ms,
        }
      }
    } else if mono_ms >= rt.next_round_ms {
      if let sock = probe_sock {
        if rt.targets.len() > 0 {
          let payload = random.secure_bytes(pathex.PROBE_PAYLOAD_BYTES)?
          var attempted = 0
          var pending = rt.pending
          var probes_sent = rt.probes_sent
          for target in rt.targets {
            let nonce = random.secure_bytes(probe.NONCE_BYTES)?
            let message = pathex.signed_challenge(config.control_seed, nonce, payload)?
            match sock.send_to(message, target.endpoint.address, target.endpoint.port) {
              Ok(sent) => {
                if sent == message.len() {
                  let sent_ms = (time.monotonic()? - started_ns) / 1000000
                  pending[nonce.hex()] = daemonlib.PendingProbe(
                    endpoint: target.endpoint, nonce_hex: nonce.hex(), sent_ms:, payload:,
                  )
                  probes_sent += 1
                  attempted += 1
                }
              }
              Err(_) => ()
            }
          }
          rt = {
            ...rt,
            pending: pending, probes_sent: probes_sent, round_active: true, round_started_ms: mono_ms,
            round_deadline_ms: mono_ms + interval, round_answered: false,
            round_attempted: attempted, next_round_ms: mono_ms + interval,
          }
        } else {
          rt = {...rt, next_round_ms: mono_ms + interval}
        }
      } else {
        rt = {...rt, next_round_ms: mono_ms + interval}
      }
    }
    let synced = sync_path_runtime(rt, path_file)?
    rt = synced.runtime
    path_runtimes[name] = rt
    if synced.changed {
      emit(f"daemon-event kind=path tick={tick_count} peer={name} mode={daemonlib.path_kind_text(rt.probe_machine.path.kind)} file={synced.text.trim()}")
    }
  }
  if let sock = probe_sock {
    var processed = 0
    while processed < MAX_RX_PER_TICK {
      match sock.recv_from(timeout: time.millis(1)) {
        Ok(packet) => {
          processed += 1
          let received_ms = (time.monotonic()? - started_ns) / 1000000
          handle_probe_packet(sock, packet.data, packet.host, packet.port, received_ms, active_peers)?
        }
        Err(_) => { break }
      }
    }
  }
  Ok(())
}

proc wait_probe_socket(
  sock: UdpSocket,
  sleep_ms: Int,
  active_peers: List[ctl.Peer],
) -> Result[Unit, Error] {
  let started = time.monotonic()?
  var processed = 0
  var waiting = true
  while waiting {
    let elapsed = (time.monotonic()? - started) / 1000000
    let remaining = sleep_ms - elapsed
    if remaining <= 0 {
      waiting = false
      break
    }
    if processed >= MAX_RX_PER_TICK {
      let _ = time.sleep(time.millis(remaining))?
      waiting = false
      break
    }
    match sock.recv_from(timeout: time.millis(remaining)) {
      Ok(packet) => {
        processed += 1
        let received_ms = (time.monotonic()? - started_ns) / 1000000
        handle_probe_packet(sock, packet.data, packet.host, packet.port, received_ms, active_peers)?
      }
      Err(_) => {
        let left = sleep_ms - (time.monotonic()? - started) / 1000000
        if left > 0 { let _ = time.sleep(time.millis(left))? }
        waiting = false
      }
    }
  }
  Ok(())
}

proc sleep_tick(sleep_ms: Int, active_peers: List[ctl.Peer]) -> Result[Unit, Error] {
  if let sock = probe_sock {
    return wait_probe_socket(sock, sleep_ms, active_peers)
  }
  let _ = time.sleep(time.millis(sleep_ms))?
  Ok(())
}

proc adapter_tick(
  now_ms: Int,
  desired: List[apply.DesiredPeer],
  relay: apply.RelayRecord?,
  path_files: Map[Str],
) {
  match agentlib.adapter_plans(config, desired, relay, path_files) {
    Ok(plans) => {
      var running: List[lib.AdapterProcess] = []
      match lib.adapter_processes(config.state_dir) {
        Ok(found) => { running = found }
        Err(problem) => {
          emit(f"daemon-event kind=adapter-scan tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
        }
      }
      var restart_devices: List[Str] = []
      for active in running {
        if daemonlib.tokens_use_relay(active.tokens) {
          var text = ""
          match read_adapter_state(config.state_dir, active.device) {
            Ok(found) => { if let raw = found { text = raw } }
            Err(_) => ()
          }
          let connects = daemonlib.state_counter(text, "relay_connects")
          let errors = daemonlib.state_counter(text, "relay_errors")
          let adapter_mode = daemonlib.state_field(text, "mode") ?? ""
          var track = daemonlib.relay_track_start()
          match relay_tracks.get(active.device) {
            Ok(found) => { track = found }
            Err(_) => ()
          }
          let step = daemonlib.relay_health_step_mode(track, connects, errors, adapter_mode)
          if step.recovered and track.seen {
            emit(f"daemon-event kind=relay tick={tick_count} outcome=recovered peer={active.device} connects={connects} errors={errors}")
            match adapter_runtime.get(active.device) {
              Ok(found) => {
                if found.relay_failures != 0 {
                  adapter_runtime[active.device] = {...found, relay_failures: 0}
                }
              }
              Err(_) => ()
            }
          }
          if step.degraded and !track.degraded {
            emit(f"daemon-event kind=relay tick={tick_count} outcome=degraded peer={active.device} connects={connects} errors={errors}")
            sync_plan = daemonlib.timer_force(sync_plan, now_ms)
          }
          relay_tracks[active.device] = step
          if daemonlib.should_restart_relay_adapter(step) {
            restart_devices = [@restart_devices, active.device]
          }
        }
      }
      if restart_devices.len() > 0 {
        for device in restart_devices {
          for active in running {
            if active.device == device {
              match lib.stop_pid(active.pid) {
                Ok(_) => ()
                Err(problem) => {
                  emit(f"daemon-event kind=adapter-stop tick={tick_count} peer={device} outcome=error error={agentlib.describe_error(problem)}")
                }
              }
              if id.name_ok(device) {
                let _ = lib.remove_state_file(config.state_dir, apply.adapter_state_name(device))
              }
              var ar = default_adapter_runtime()
              match adapter_runtime.get(device) {
                Ok(found) => { ar = found }
                Err(_) => ()
              }
              let relay_failures = ar.relay_failures + 1
              let delay = daemonlib.relay_restart_delay(relay_failures)
              adapter_runtime[device] = {
                ...ar,
                pid: null,
                relay_failures: relay_failures,
                retry_after_ms: now_ms + delay,
                last_error: "relay unhealthy",
              }
              relay_tracks[device] = daemonlib.relay_track_start()
              emit(f"daemon-event kind=adapter-restart tick={tick_count} peer={device} reason=relay backoff_ms={delay}")
            }
          }
        }
        match lib.adapter_processes(config.state_dir) {
          Ok(found) => { running = found }
          Err(_) => { running = [] }
        }
      }
      var plan_names: Map[Bool] = {}
      for plan in plans { plan_names[plan.device] = true }
      var runtime_names: List[Str] = []
      for {key: device, value: ar} in adapter_runtime {
        let _ = ar
        runtime_names = [@runtime_names, device]
      }
      for device in runtime_names {
        if device in plan_names {
          let ar = adapter_runtime.get(device)?
          if let previous = ar.pid {
            var alive = false
            for active in running {
              if active.pid == previous { alive = true }
            }
            if !alive {
              let failures = ar.failures + 1
              let delay = daemonlib.backoff_delay(
                failures, daemonlib.ADAPTER_BACKOFF_BASE_MS, daemonlib.ADAPTER_BACKOFF_MAX_MS,
              )
              adapter_runtime[device] = {
                ...ar,
                pid: null,
                failures: failures,
                retry_after_ms: now_ms + delay,
                last_error: "adapter exited",
              }
              emit(f"daemon-event kind=adapter-exit tick={tick_count} peer={device} pid={previous} failures={failures} backoff_ms={delay}")
            }
          }
        }
      }
      let action = agentlib.plan_adapter_action(plans, running)
      for active in action.stop {
        match lib.stop_pid(active.pid) {
          Ok(_) => {
            if id.name_ok(active.device) {
              let _ = lib.remove_state_file(config.state_dir, apply.adapter_state_name(active.device))
            }
            var ar = default_adapter_runtime()
            match adapter_runtime.get(active.device) {
              Ok(found) => { ar = found }
              Err(_) => ()
            }
            adapter_runtime[active.device] = {...ar, pid: null}
            emit(f"daemon-event kind=adapter-stop tick={tick_count} peer={active.device} pid={active.pid}")
          }
          Err(problem) => {
            emit(f"daemon-event kind=adapter-stop tick={tick_count} peer={active.device} pid={active.pid} outcome=error error={agentlib.describe_error(problem)}")
          }
        }
      }
      var record_pids: Map[Int] = {}
      for active in action.keep {
        var ar = default_adapter_runtime()
        match adapter_runtime.get(active.device) {
          Ok(found) => { ar = found }
          Err(_) => ()
        }
        if (ar.pid ?? -1) != active.pid {
          adapter_runtime[active.device] = {
            ...ar,
            pid: active.pid,
            failures: 0,
            retry_after_ms: 0,
            last_error: null,
            started: true,
          }
        }
        record_pids[active.device] = active.pid
      }
      for plan in action.start {
        var ar = default_adapter_runtime()
        match adapter_runtime.get(plan.device) {
          Ok(found) => { ar = found }
          Err(_) => ()
        }
        if now_ms >= ar.retry_after_ms {
          let state_text = apply.adapter_state_path(config.state_dir, plan.device)
          match lib.remove_state_file(config.state_dir, apply.adapter_state_name(plan.device)) {
            Ok(_) => ()
            Err(problem) => {
              emit(f"daemon-event kind=adapter-state tick={tick_count} peer={plan.device} outcome=error error={agentlib.describe_error(problem)}")
            }
          }
          let log_text = apply.adapter_log_path(config.state_dir, plan.device)
          match agentlib.adapter_command(config, plan, log_text) {
            Ok(command) => {
              match process.spawn(command) {
                Ok(child) => {
                  match lib.wait_adapter_ready(config.state_dir, plan.device, child.pid, state_text) {
                    Ok(_) => {
                      let restarts = if ar.started { ar.restarts + 1 } else { ar.restarts }
                      adapter_runtime[plan.device] = {
                        ...ar,
                        pid: child.pid,
                        failures: 0,
                        retry_after_ms: 0,
                        restarts: restarts,
                        last_error: null,
                        started: true,
                      }
                      record_pids[plan.device] = child.pid
                      let transport = if daemonlib.tokens_use_relay(plan.tokens) { "relay" } else { "direct" }
                      emit(f"daemon-event kind=adapter-start tick={tick_count} peer={plan.device} pid={child.pid} transport={transport} restarts={restarts}")
                    }
                    Err(problem) => {
                      let failures = ar.failures + 1
                      let delay = daemonlib.backoff_delay(
                        failures, daemonlib.ADAPTER_BACKOFF_BASE_MS, daemonlib.ADAPTER_BACKOFF_MAX_MS,
                      )
                      let message = agentlib.describe_error(problem)
                      adapter_runtime[plan.device] = {
                        ...ar,
                        pid: null,
                        failures: failures,
                        retry_after_ms: now_ms + delay,
                        last_error: message,
                      }
                      emit(f"daemon-event kind=adapter-error tick={tick_count} peer={plan.device} outcome=not-ready failures={failures} backoff_ms={delay} error={message}")
                      let _ = try { lib.stop_pid(child.pid)? }
                      let _ = try { lib.remove_state_file(config.state_dir, apply.adapter_state_name(plan.device))? }
                    }
                  }
                }
                Err(problem) => {
                  let failures = ar.failures + 1
                  let delay = daemonlib.backoff_delay(
                    failures, daemonlib.ADAPTER_BACKOFF_BASE_MS, daemonlib.ADAPTER_BACKOFF_MAX_MS,
                  )
                  let message = agentlib.describe_error(problem)
                  adapter_runtime[plan.device] = {
                    ...ar,
                    pid: null,
                    failures: failures,
                    retry_after_ms: now_ms + delay,
                    last_error: message,
                  }
                  emit(f"daemon-event kind=adapter-error tick={tick_count} peer={plan.device} outcome=spawn-failed failures={failures} backoff_ms={delay} error={message}")
                }
              }
            }
            Err(problem) => {
              let failures = ar.failures + 1
              let delay = daemonlib.backoff_delay(
                failures, daemonlib.ADAPTER_BACKOFF_BASE_MS, daemonlib.ADAPTER_BACKOFF_MAX_MS,
              )
              let message = agentlib.describe_error(problem)
              adapter_runtime[plan.device] = {
                ...ar,
                pid: null,
                failures: failures,
                retry_after_ms: now_ms + delay,
                last_error: message,
              }
              emit(f"daemon-event kind=adapter-error tick={tick_count} peer={plan.device} outcome=command-failed failures={failures} backoff_ms={delay} error={message}")
            }
          }
        }
      }
      var relay_devices: Map[Bool] = {}
      for plan in plans {
        if daemonlib.tokens_use_relay(plan.tokens) { relay_devices[plan.device] = true }
      }
      var stale_tracks: List[Str] = []
      for {key: device, value: track} in relay_tracks {
        let _ = track
        if !(device in relay_devices) { stale_tracks = [@stale_tracks, device] }
      }
      for device in stale_tracks {
        relay_tracks = relay_tracks.remove(device)
        match adapter_runtime.get(device) {
          Ok(found) => {
            if found.relay_failures != 0 {
              adapter_runtime[device] = {...found, relay_failures: 0}
            }
          }
          Err(_) => ()
        }
      }
      var records: List[agentlib.AdapterRecord] = []
      var adapter_list: List[daemonlib.DaemonAdapterStatus] = []
      for plan in plans {
        if plan.device in record_pids {
          let pid = record_pids.get(plan.device)?
          let state_text = apply.adapter_state_path(config.state_dir, plan.device)
          records = [
            @records,
            agentlib.AdapterRecord(device: plan.device, pid:, state_file: state_text, tokens: plan.tokens),
          ]
          if daemonlib.tokens_use_relay(plan.tokens) {
            let _ = process.kill(pid, signal: "HUP")
          }
          var text = ""
          match read_adapter_state(config.state_dir, plan.device) {
            Ok(found) => { if let raw = found { text = raw } }
            Err(_) => ()
          }
          let mode_field = daemonlib.state_field(text, "mode") ?? ""
          let planned_mode: daemonlib.PathMode = if daemonlib.tokens_use_relay(plan.tokens) { .PathRelay } else { .PathDirect }
          let mode = daemonlib.parse_path_mode_state(mode_field, planned_mode)
          var ar_restarts = 0
          match adapter_runtime.get(plan.device) {
            Ok(found) => { ar_restarts = found.restarts }
            Err(_) => ()
          }
          adapter_list = [
            @adapter_list,
            daemonlib.DaemonAdapterStatus(
              device: plan.device, pid:, running: true, mode:,
              relay_connects: daemonlib.state_counter(text, "relay_connects"),
              relay_errors: daemonlib.state_counter(text, "relay_errors"),
              restarts: ar_restarts,
            ),
          ]
        }
      }
      match agentlib.write_adapters_state(config, records) {
        Ok(_) => ()
        Err(problem) => {
          emit(f"daemon-event kind=adapters-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
        }
      }
      current_adapters = adapter_list
      var any_degraded = false
      for {key: device, value: track} in relay_tracks {
        let _ = device
        if track.degraded { any_degraded = true }
      }
      relay_degraded = any_degraded
      var connects_total = 0
      var errors_total = 0
      for adapter in adapter_list {
        connects_total += adapter.relay_connects
        errors_total += adapter.relay_errors
      }
      relay_connects_total = connects_total
      relay_errors_total = errors_total
      var stale_runtime: List[Str] = []
      for {key: device, value: ar} in adapter_runtime {
        let _ = ar
        if !(device in plan_names) { stale_runtime = [@stale_runtime, device] }
      }
      for device in stale_runtime { adapter_runtime = adapter_runtime.remove(device) }
    }
    Err(problem) => {
      emit(f"daemon-event kind=adapter-plan tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
}

proc build_peer_status(desired: List[apply.DesiredPeer]) -> PeerStatusBundle {
  var peers_list: List[daemonlib.DaemonPeerStatus] = []
  var modes: List[daemonlib.PathMode] = []
  for peer in desired {
    let mode_text: daemonlib.PathMode = if peer.mode == .Direct { .PathDirect } else { .PathRelay }
    var path_mode = mode_text
    var path_endpoint: Str? = null
    if peer.mode == .Direct {
      path_endpoint = peer.underlay_peer
    }
    var rt_opt: daemonlib.PathRuntime? = null
    match path_runtimes.get(peer.device) {
      Ok(found) => { rt_opt = found }
      Err(_) => ()
    }
    var probe_answers = 0
    var probe_failures = 0
    var candidates: List[Str] = []
    if let rt = rt_opt {
      path_mode = daemonlib.path_mode_for_kind(rt.probe_machine.path.kind)
      var endpoint_opt: ctl.Endpoint? = null
      if let override = rt.direct_peer { endpoint_opt = override } else { endpoint_opt = rt.probe_machine.path.endpoint }
      if let ep = endpoint_opt {
        if path_mode == .PathDirect {
          path_endpoint = f"{ep.address}:{ep.port}"
        } else {
          path_endpoint = null
        }
      } else {
        path_endpoint = null
      }
      probe_answers = rt.answers_received
      probe_failures = rt.probe_failures
      for target in rt.targets {
        candidates = [@candidates, f"{target.endpoint.address}:{target.endpoint.port}"]
      }
    }
    var adapter_pid: Int? = null
    var adapter_running = false
    for adapter in current_adapters {
      if adapter.device == peer.device {
        adapter_pid = adapter.pid
        adapter_running = adapter.running
      }
    }
    peers_list = [
      @peers_list,
      daemonlib.DaemonPeerStatus(
        device: peer.device, active: true, mode: mode_text, path: path_mode, path_endpoint:,
        adapter_pid:, adapter_running:, probe_answers:, probe_failures:, candidates:,
      ),
    ]
    modes = [@modes, path_mode]
  }
  PeerStatusBundle(peers: peers_list, path_mode: daemonlib.path_summary(modes))
}

proc write_status_document(
  doc_state: daemonlib.DaemonRunState,
  now_ms: Int,
  path_mode: daemonlib.PathMode,
  peers_list: List[daemonlib.DaemonPeerStatus],
  adapters_list: List[daemonlib.DaemonAdapterStatus],
  relay_doc: daemonlib.DaemonRelayStatus,
) {
  let sync_doc = daemonlib.DaemonSyncStatus(
    outcome: sync_outcome, generation: status_generation, peers: status_peers,
    active: status_active, last_attempt_ms: sync_last_attempt_ms,
    last_ok_ms: sync_last_ok_ms, failures: sync_plan.failures,
    backoff_ms: sync_plan.backoff_ms, next_due_ms: sync_plan.next_due_ms,
    error: sync_error_text,
  )
  let doc = daemonlib.status_document(
    state: doc_state, pid: daemon_pid, ticks: tick_count, started_ms:, updated_ms: now_ms,
    device: config.device, interface: config.interface, generation: status_generation,
    peers: status_peers, active: status_active, live: status_live, sync_status: sync_doc,
    relay: relay_doc, path_mode:, stun_observed:, peers_list:, adapters: adapters_list,
  )
  match json.encode(doc, pretty: true) {
    Ok(text) => {
      match lib.write_atomic_private(
        f"{config.state_dir}/{STATUS_FILE_NAME}", bytes.from_text(text + "\n"),
      ) {
        Ok(_) => ()
        Err(problem) => {
          emit(f"daemon-event kind=status tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
        }
      }
    }
    Err(problem) => {
      emit(f"daemon-event kind=status tick={tick_count} outcome=error error={problem.message}")
    }
  }
}

proc stop_all_adapters() -> Int {
  var stopped = 0
  match lib.adapter_processes(config.state_dir) {
    Ok(found) => {
      for active in found {
        match lib.stop_pid(active.pid) {
          Ok(_) => {
            stopped += 1
            if id.name_ok(active.device) {
              let _ = lib.remove_state_file(config.state_dir, apply.adapter_state_name(active.device))
            }
          }
          Err(problem) => {
            emit(f"daemon-event kind=adapter-stop tick={tick_count} peer={active.device} outcome=error error={agentlib.describe_error(problem)}")
          }
        }
      }
    }
    Err(problem) => {
      emit(f"daemon-event kind=adapter-scan tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  let empty: List[agentlib.AdapterRecord] = []
  match agentlib.write_adapters_state(config, empty) {
    Ok(_) => ()
    Err(problem) => {
      emit(f"daemon-event kind=adapters-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  stopped
}

emit(f"daemon-event kind=start device={config.device} pid={daemon_pid} state_dir={config.state_dir} tick_ms={tick_ms}")

while !stopping {
  let now_ms = time.now()
  let mono_ns = time.monotonic()?
  let mono_ms = (mono_ns - started_ns) / 1000000
  tick_count += 1
  let signals = unix.take_signals() ?? []
  if !signals.is_empty() {
    stopping = true
    emit(f"daemon-event kind=signal tick={tick_count} signal={signals[0]}")
  }
  if !stopping and !stop_file.is_empty() {
    let stop_kind = fp"{stop_file}".kind()?
    if stop_kind != null {
      stopping = true
      emit(f"daemon-event kind=stop tick={tick_count} reason=stop-file")
    }
  }
  if stopping { break }
  var reload_seen = false
  var rotate_requested = false
  if !reload_file.is_empty() {
    let reload_kind = fp"{reload_file}".kind()?
    if reload_kind != null {
      reload_seen = true
      match lib.read_regular_bytes(reload_file, "reload file", MAX_RELOAD_BYTES, false) {
        Ok(raw) => {
          match raw.utf8() {
            Ok(text) => {
              let action = text.trim()
              if action == "rotate" { rotate_requested = true }
            }
            Err(problem) => {
              emit(f"daemon-event kind=reload tick={tick_count} outcome=error error={problem.message}")
            }
          }
        }
        Err(problem) => {
          emit(f"daemon-event kind=reload tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
        }
      }
      let _ = fp"{reload_file}".remove()
    }
  }
  if reload_seen {
    match reload_config_now() {
      Ok(_) => {
        let action = if rotate_requested { "rotate" } else { "reload" }
        emit(f"daemon-event kind=reload tick={tick_count} action={action}")
      }
      Err(problem) => {
        emit(f"daemon-event kind=reload tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
  }
  ensure_probe_socket(now_ms)
  var map_opt: ctl.PeerMap? = null
  match agentlib.load_map_for(config) {
    Ok(found) => { map_opt = found }
    Err(problem) => {
      emit(f"daemon-event kind=map tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  var relay_record: apply.RelayRecord? = null
  match agentlib.read_relay_record(config.state_dir) {
    Ok(found) => { relay_record = found }
    Err(problem) => {
      emit(f"daemon-event kind=relay-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  var routes_plan: List[routes.Route] = []
  match agentlib.read_routes_payload(config.state_dir) {
    Ok(found) => { routes_plan = found }
    Err(problem) => {
      emit(f"daemon-event kind=routes-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  refresh_map_status(map_opt, now_ms)
  var rotate_reason = ""
  if rotate_requested {
    rotate_reason = "reload"
  } else if daemonlib.timer_due(rotate_plan, now_ms)
    and daemonlib.rotation_due(config, map_opt, now_ms) {
    rotate_reason = "lease"
  }
  if rotate_reason != "" {
    perform_rotation(now_ms, rotate_reason)
    match agentlib.load_map_for(config) {
      Ok(found) => { map_opt = found }
      Err(problem) => {
        emit(f"daemon-event kind=map tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
    refresh_map_status(map_opt, now_ms)
  }
  if daemonlib.timer_due(sync_plan, now_ms) {
    run_sync(now_ms)
    match agentlib.load_map_for(config) {
      Ok(found) => { map_opt = found }
      Err(problem) => {
        emit(f"daemon-event kind=map tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
    match agentlib.read_relay_record(config.state_dir) {
      Ok(found) => { relay_record = found }
      Err(problem) => {
        emit(f"daemon-event kind=relay-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
    match agentlib.read_routes_payload(config.state_dir) {
      Ok(found) => { routes_plan = found }
      Err(problem) => {
        emit(f"daemon-event kind=routes-state tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
    refresh_map_status(map_opt, now_ms)
  }
  let relay_available = relay_record != null
  var path_files: Map[Str] = {}
  match prepare_path_runtimes(mono_ms, map_opt, now_ms, relay_available) {
    Ok(found) => { path_files = found }
    Err(problem) => {
      emit(f"daemon-event kind=path tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  var desired: List[apply.DesiredPeer] = []
  if let current = map_opt {
    if apply.lease_state(current, now_ms) == .Live {
      match apply.desired_peers(
        current, now_ms, routes_plan, config.underlay_peers, config.wg_bind_base,
        config.underlay_bind_base, relay_available, false,
      ) {
        Ok(planned) => { desired = planned }
        Err(problem) => {
          emit(f"daemon-event kind=plan tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
        }
      }
    }
  }
  adapter_tick(now_ms, desired, relay_record, path_files)
  var active_peers: List[ctl.Peer] = []
  if let current = map_opt {
    if apply.lease_state(current, now_ms) == .Live {
      active_peers = ctl.active_peers(current, now_ms)
    }
  }
  let probe_mono_ms = (time.monotonic()? - started_ns) / 1000000
  match path_probe_tick(probe_mono_ms, active_peers, relay_record != null) {
    Ok(_) => ()
    Err(problem) => {
      emit(f"daemon-event kind=probe tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
    }
  }
  stun_tick(mono_ms)
  let relay_state = daemonlib.relay_state_for(relay_record != null, relay_degraded)
  var relay_name: Str? = null
  var relay_address: Str? = null
  var relay_port: Int? = null
  if let record = relay_record {
    relay_name = record.name
    relay_address = record.address
    relay_port = record.port
  }
  let relay_doc = daemonlib.DaemonRelayStatus(
    state: relay_state, name: relay_name, address: relay_address, port: relay_port,
    connects: relay_connects_total, errors: relay_errors_total,
  )
  let bundle = build_peer_status(desired)
  last_peers_status = bundle.peers
  last_path_mode = bundle.path_mode
  last_relay_doc = relay_doc
  let status_text = daemonlib.status_line(
    config.device, status_generation, status_peers, status_active, relay_state, bundle.path_mode,
  )
  emit(status_text)
  write_status_document(.DaemonRunning, now_ms, bundle.path_mode, bundle.peers, current_adapters, relay_doc)
  if max_ticks > 0 and tick_count >= max_ticks {
    stopping = true
  }
  if !stopping {
    match sleep_tick(tick_ms, active_peers) {
      Ok(_) => ()
      Err(problem) => {
        emit(f"daemon-event kind=probe tick={tick_count} outcome=error error={agentlib.describe_error(problem)}")
      }
    }
  }
}
var stopped_adapters = 0
var final_peers = last_peers_status
if !keep_adapters {
  stopped_adapters = stop_all_adapters()
  current_adapters = []
  var cleared_peers: List[daemonlib.DaemonPeerStatus] = []
  for peer in last_peers_status {
    cleared_peers = [@cleared_peers, {...peer, adapter_pid: null, adapter_running: false}]
  }
  final_peers = cleared_peers
} else {
  emit(f"daemon-event kind=stop tick={tick_count} outcome=keep-adapters adapters={current_adapters.len()}")
}
if let sock = probe_sock { let _ = sock.close() }
let final_now = time.now()
write_status_document(.DaemonStopped, final_now, last_path_mode, final_peers, current_adapters, last_relay_doc)
emit(f"daemon-event kind=exit tick={tick_count} adapters_stopped={stopped_adapters} keep_adapters={keep_adapters}")
exit 0
