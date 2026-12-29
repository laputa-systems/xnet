##! Tests for the continuous node daemon helpers, status document, path-file
##! atomicity, adapter supervision decisions and a not-networked `--once`/
##! stop-file/reload smoke run.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.node as node
use contracts.path as paths
use fs
use hash
use json
use node.agentlib as agentlib
use node.apply as apply
use node.daemonlib as daemonlib
use node.lib as lib
use path
use path.agentlib as pathex
use path.machine as machine
use process

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const ALPHA_WG = "qvJhAuLueoSZQof0zD5gfzovDfnrjZ5tT9Xsb16rGFY="
const CA_SHA = "XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk="

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}

pure base_config() -> node.AgentConfig {
  node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: ALPHA_WG,
    control_seed: ALPHA_SEED,
    controller: node.ControllerConfig(
      address: "192.0.2.1", port: 1, server_name: "ctrl",
      ca_file: "/run/xnet/ca.pem", ca_sha256: CA_SHA,
    ),
    adapter_binary: "/run/xnet/xnet-adapter", state_dir: "/run/xnet",
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
}

pure sync_doc(outcome: daemonlib.SyncOutcome, generation: Int) -> daemonlib.DaemonSyncStatus {
  daemonlib.DaemonSyncStatus(
    outcome:, generation:, peers: 1, active: 1, last_attempt_ms: 1000, last_ok_ms: 1000,
    failures: 0, backoff_ms: 0, next_due_ms: 6000, error: null,
  )
}

pure relay_doc() -> daemonlib.DaemonRelayStatus {
  daemonlib.DaemonRelayStatus(
    state: .RelayReady, name: "relay-a", address: "10.99.1.3", port: 443, connects: 2, errors: 1,
  )
}

pure peer_record(expires_ms: Int) -> ctl.Peer {
  ctl.Peer(
    device: "alpha", control_key: bytes.zero(32)?, wg_key: bytes.zero(32)?,
    binding: bytes.zero(64)?, v4: "100.64.0.1", v6: "fd00::1",
    endpoints: [], expires_ms:,
  )
}

test backoff_timers_and_sync_interval {
  assert daemonlib.backoff_delay(0, 100, 1000) == 100
  assert daemonlib.backoff_delay(1, 100, 1000) == 100
  assert daemonlib.backoff_delay(2, 100, 1000) == 200
  assert daemonlib.backoff_delay(3, 100, 1000) == 400
  assert daemonlib.backoff_delay(4, 100, 1000) == 800
  assert daemonlib.backoff_delay(5, 100, 1000) == 1000
  assert daemonlib.backoff_delay(50, 100, 1000) == 1000
  assert daemonlib.backoff_delay(2, 5000, 1000) == 5000

  let plan0 = daemonlib.timer_start(5000)
  assert daemonlib.timer_due(plan0, 5000) and !daemonlib.timer_due(plan0, 4999)
  let plan1 = daemonlib.timer_failure(plan0, 5000, 1000, 5000)
  assert plan1.failures == 1 and plan1.backoff_ms == 1000 and plan1.next_due_ms == 6000
  assert !daemonlib.timer_due(plan1, 5999) and daemonlib.timer_due(plan1, 6000)
  let plan2 = daemonlib.timer_failure(plan1, 6000, 1000, 5000)
  assert plan2.failures == 2 and plan2.backoff_ms == 2000 and plan2.next_due_ms == 8000
  let plan3 = daemonlib.timer_failure(plan2, 8000, 1000, 5000)
  assert plan3.failures == 3 and plan3.backoff_ms == 4000 and plan3.next_due_ms == 12000
  let plan4 = daemonlib.timer_failure(plan3, 12000, 1000, 5000)
  assert plan4.failures == 4 and plan4.backoff_ms == 5000 and plan4.next_due_ms == 17000
  let ok = daemonlib.timer_success(plan4, 17000, 3000)
  assert ok.failures == 0 and ok.backoff_ms == 0 and ok.next_due_ms == 20000
  let forced = daemonlib.timer_force(ok, 19000)
  assert forced.next_due_ms == 19000 and daemonlib.timer_due(forced, 19000)
  assert daemonlib.timer_force(ok, 21000).next_due_ms == 20000

  assert daemonlib.effective_sync_interval_ms(base_config()) == 5000
  assert daemonlib.effective_sync_interval_ms({...base_config(), lease_ms: 12000}) == 3000
  assert daemonlib.effective_sync_interval_ms({...base_config(), lease_ms: 1000}) == 1000
  assert daemonlib.effective_sync_interval_ms({...base_config(), lease_ms: 60000}) == 5000
  assert daemonlib.effective_sync_interval_ms({...base_config(), sync_interval_ms: 700}) == 700
}

test rotation_due_by_lease_horizon { |ctx| {
  let _ = ctx
  let self_peer = peer_record(90000)
  let map = ctl.PeerMap(
    generation: 1, issued_ms: 1000, expires_ms: 100000, high_water_ms: 1000,
    self: self_peer, peers: {}, retired_control: {}, retired_wg: {},
  )
  assert !daemonlib.rotation_due(base_config(), map, 50000)
  let configured = {...base_config(), rotate_before_ms: 10000}
  assert !daemonlib.rotation_due(configured, map, 79999)
  assert daemonlib.rotation_due(configured, map, 80000)
  assert daemonlib.rotation_due(configured, map, 99000)
  assert daemonlib.rotation_due(configured, map, 200000)
  assert !daemonlib.rotation_due(configured, null, 99000)
  assert !daemonlib.rotation_due({...configured, rotate_before_ms: 0}, map, 99999)
}}

test adapter_state_parsing_and_relay_health {
  let text = "from_wg_pkts=6\nmode=direct\nrelay_connects=2\nrelay_errors=3\npeer=10.99.1.12:31541\n"
  assert daemonlib.state_field(text, "mode") == "direct"
  assert daemonlib.state_field(text, "peer") == "10.99.1.12:31541"
  assert daemonlib.state_field(text, "missing") == null
  assert daemonlib.state_counter(text, "relay_connects") == 2
  assert daemonlib.state_counter(text, "relay_errors") == 3
  assert daemonlib.state_counter(text, "missing") == 0
  assert daemonlib.tokens_use_relay(["xnet-adapter", "--relay", "10.99.1.3:443"])
  assert !daemonlib.tokens_use_relay(["xnet-adapter", "--underlay-peer", "10.99.1.2:52840"])

  assert daemonlib.path_kind_text(.Direct) == "direct"
  assert daemonlib.path_kind_text(.Relay) == "relay"
  assert daemonlib.path_kind_text(.None) == "none"
  assert daemonlib.path_mode_for_kind(.Direct) == .PathDirect
  assert daemonlib.path_mode_for_kind(.Relay) == .PathRelay
  assert daemonlib.path_mode_for_kind(.None) == .PathNone
  assert daemonlib.path_mode_text(.PathDirect) == "direct"
  assert daemonlib.fallback_mode_text(.FallbackRelay) == "relay"
  assert daemonlib.fallback_mode_text(.FallbackNone) == "none"
  assert daemonlib.parse_fallback_mode("relay") == .FallbackRelay
  assert daemonlib.parse_fallback_mode("none") == .FallbackNone
  assert daemonlib.parse_path_mode_state("direct", .PathNone) == .PathDirect
  assert daemonlib.parse_path_mode_state("relay", .PathNone) == .PathRelay
  assert daemonlib.parse_path_mode_state("", .PathNone) == .PathNone
  assert daemonlib.parse_path_mode_state("bogus", .PathRelay) == .PathRelay
  assert daemonlib.path_summary([]) == .PathNone
  assert daemonlib.path_summary([.PathRelay, .PathNone]) == .PathRelay
  assert daemonlib.path_summary([.PathRelay, .PathDirect]) == .PathDirect
  assert daemonlib.relay_state_for(false, true) == .RelayUnavailable
  assert daemonlib.relay_state_for(true, false) == .RelayReady
  assert daemonlib.relay_state_for(true, true) == .RelayDegraded
  assert daemonlib.status_line("alpha", 3, 1, 1, .RelayReady, .PathDirect) == "daemon device=alpha generation=3 peers=1 active=1 relay=ready path=direct"

  let t0 = daemonlib.relay_track_start()
  assert !t0.seen and !t0.degraded and !daemonlib.should_restart_relay_adapter(t0)
  let t1 = daemonlib.relay_health_step(t0, 0, 0)
  assert t1.seen and !t1.degraded and t1.unhealthy_ticks == 0 and !t1.recovered
  let t2 = daemonlib.relay_health_step(t1, 1, 0)
  assert t2.recovered and !t2.degraded and t2.unhealthy_ticks == 0
  let t3 = daemonlib.relay_health_step(t2, 1, 1)
  assert t3.degraded and t3.unhealthy_ticks == 1 and !t3.recovered
  let t4 = daemonlib.relay_health_step(t3, 1, 1)
  assert t4.degraded and t4.unhealthy_ticks == 2
  let t5 = daemonlib.relay_health_step(t4, 1, 1)
  assert t5.degraded and t5.unhealthy_ticks == 3
  assert daemonlib.should_restart_relay_adapter(t5)
  let t6 = daemonlib.relay_health_step(t5, 2, 1)
  assert t6.recovered and !t6.degraded and t6.unhealthy_ticks == 0
  let reset = daemonlib.relay_health_step(t6, 0, 0)
  assert reset.seen and !reset.degraded and !reset.recovered and reset.unhealthy_ticks == 0
  let reset_bad = daemonlib.relay_health_step(t6, 0, 2)
  assert reset_bad.degraded and reset_bad.unhealthy_ticks == 1

  assert daemonlib.relay_restart_delay(1) == 200
  assert daemonlib.relay_restart_delay(2) == 400
  assert daemonlib.relay_restart_delay(3) == 800
  assert daemonlib.relay_restart_delay(4) == 1600
  assert daemonlib.relay_restart_delay(5) == 3200
  assert daemonlib.relay_restart_delay(6) == 6400
  assert daemonlib.relay_restart_delay(7) == 10000
  assert daemonlib.relay_restart_delay(50) == 10000

  let d0 = daemonlib.relay_health_step_mode(t0, 1, 0, "direct")
  assert d0.seen and !d0.degraded and d0.unhealthy_ticks == 0 and !d0.recovered
  let d1 = daemonlib.relay_health_step_mode(d0, 1, 1, "direct")
  assert d1.seen and !d1.degraded and d1.unhealthy_ticks == 0 and d1.errors == 1
  let d2 = daemonlib.relay_health_step_mode(d1, 1, 1, "direct")
  let d3 = daemonlib.relay_health_step_mode(d2, 1, 1, "direct")
  assert !daemonlib.should_restart_relay_adapter(d3)
  let r0 = daemonlib.relay_health_step_mode(d3, 1, 2, "relay")
  assert r0.degraded and r0.unhealthy_ticks == 1
  let r1 = daemonlib.relay_health_step_mode(r0, 1, 2, "relay")
  let r2 = daemonlib.relay_health_step_mode(r1, 1, 2, "relay")
  assert daemonlib.should_restart_relay_adapter(r2)
}

test status_document_json_shape {
  let peer_row = daemonlib.DaemonPeerStatus(
    device: "beta", active: true, mode: .PathRelay, path: .PathDirect,
    path_endpoint: "10.99.1.12:31541", adapter_pid: 4321, adapter_running: true,
    probe_answers: 2, probe_failures: 1, candidates: ["10.99.1.12:32541"],
  )
  let adapter_row = daemonlib.DaemonAdapterStatus(
    device: "beta", pid: 4321, running: true, mode: .PathDirect,
    relay_connects: 2, relay_errors: 1, restarts: 1,
  )
  let doc = daemonlib.status_document(
    .DaemonRunning, 999, 7, 1000, 2000, "alpha", "wg0", 5, 1, 1, true,
    sync_doc(.SyncOk, 5), relay_doc(), .PathDirect, "10.99.1.11:32540",
    [peer_row], [adapter_row],
  )
  assert doc.schema == daemonlib.DAEMON_STATUS_SCHEMA
  let encoded = json.encode(doc, pretty: true)?
  let decoded = json.decode(encoded)?.require(daemonlib.DaemonStatusDocument)?
  assert decoded.schema == "xnet-daemon-status-v1"
  assert decoded.state == .DaemonRunning and decoded.pid == 999 and decoded.ticks == 7
  assert decoded.device == "alpha" and decoded.interface == "wg0"
  assert decoded.generation == 5 and decoded.peers == 1 and decoded.active == 1 and decoded.live
  assert decoded.sync.outcome == .SyncOk and decoded.sync.generation == 5
  assert decoded.sync.failures == 0 and decoded.sync.error == null
  assert decoded.relay.state == .RelayReady and decoded.relay.name == "relay-a"
  assert decoded.relay.address == "10.99.1.3" and decoded.relay.port == 443
  assert decoded.path == .PathDirect and decoded.stun_observed == "10.99.1.11:32540"
  assert decoded.peers_list.len() == 1 and decoded.peers_list[0].device == "beta"
  assert decoded.peers_list[0].path_endpoint == "10.99.1.12:31541"
  assert decoded.peers_list[0].adapter_pid == 4321 and decoded.peers_list[0].candidates.len() == 1
  assert decoded.adapters.len() == 1 and decoded.adapters[0].pid == 4321
  assert decoded.adapters[0].relay_errors == 1 and decoded.adapters[0].restarts == 1

  let empty = daemonlib.status_document(
    .DaemonStopped, 1, 0, 1, 2, "alpha", "wg0", 0, 0, 0, false,
    sync_doc(.SyncPending, 0), daemonlib.DaemonRelayStatus(
      state: .RelayUnavailable, name: null, address: null, port: null, connects: 0, errors: 0,
    ),
    .PathNone, null, [], [],
  )
  let empty_decoded = json.decode(json.encode(empty)?)?.require(daemonlib.DaemonStatusDocument)?
  assert empty_decoded.state == .DaemonStopped and empty_decoded.relay.state == .RelayUnavailable
  assert empty_decoded.peers_list.is_empty() and empty_decoded.adapters.is_empty()
}

test path_candidates_runtime_and_path_files {
  let cfg = {
    ...base_config(),
    path_probe_bind: "10.80.0.2:52900",
    path_probe_interval_ms: 200,
    path_candidates: {["beta"]: ["10.99.1.12:32541", "10.99.1.12:32542"]},
    path_direct_peers: {["beta"]: "10.99.1.12:31541"},
    path_fallback_mode: "relay",
    rotate_before_ms: 60000,
    sync_interval_ms: 1000,
    stun_server: "10.99.1.3:3478",
  }
  assert node.validate_agent(cfg) is Ok(_)
  assert node.validate_agent({...cfg, path_probe_bind: "10.80.0.2"}) is Err(_)
  assert node.validate_agent({...cfg, path_probe_bind: "10.80.0.2:51820"}) is Err(_)
  assert node.validate_agent({...cfg, path_probe_bind: "0.0.0.0:0"}) is Ok(_)
  assert node.validate_agent({...cfg, path_candidates: {["beta"]: ["10.99.1.12:0"]}}) is Err(_)
  assert node.validate_agent({...cfg, path_candidates: {["beta"]: ["0.0.0.0:51820"]}}) is Err(_)
  assert node.validate_agent({...cfg, path_candidates: {["alpha"]: ["10.99.1.12:51820"]}}) is Err(_)
  assert node.validate_agent({...cfg, path_candidates: {["beta"]: ["10.99.1.12:51820", "10.99.1.12:51820"]}}) is Ok(_)
  assert node.validate_agent({...cfg, path_candidates: {["beta"]: [f"192.0.2.{i + 1}:51820" for i in range(17)]}}) is Err(_)
  assert node.validate_agent({...cfg, path_direct_peers: {["beta"]: "10.99.1.12:52840"}}) is Ok(_)
  assert node.validate_agent({...cfg, path_direct_peers: {["beta"]: "nope"}}) is Err(_)
  assert node.validate_agent({...cfg, path_direct_peers: {["alpha"]: "10.99.1.12:52840"}}) is Err(_)
  assert node.validate_agent({...cfg, path_fallback_mode: "direct"}) is Err(_)
  assert node.validate_agent({...cfg, path_fallback_mode: "none"}) is Ok(_)
  assert node.validate_agent({...cfg, rotate_before_ms: -1}) is Err(_)
  assert node.validate_agent({...cfg, rotate_before_ms: 0}) is Ok(_)
  assert node.validate_agent({...cfg, sync_interval_ms: 99}) is Err(_)
  assert node.validate_agent({...cfg, sync_interval_ms: 100}) is Ok(_)
  assert node.validate_agent({...cfg, path_probe_interval_ms: 0}) is Err(_)
  assert node.validate_agent({...cfg, path_probe_interval_ms: 600001}) is Err(_)
  assert node.validate_agent({...cfg, stun_server: "10.99.1.3:3478"}) is Ok(_)
  assert node.validate_agent({...cfg, stun_server: "not-an-endpoint"}) is Err(_)
  let configured = daemonlib.configured_candidates(cfg, "beta")
  assert configured.len() == 2
  assert configured[0].address == "10.99.1.12" and configured[0].port == 32541
  assert daemonlib.configured_candidates(cfg, "gamma").is_empty()
  assert daemonlib.path_managed_for(cfg, "beta", 0, configured.len())
  assert !daemonlib.path_managed_for({...cfg, path_probe_bind: null}, "beta", 0, configured.len())
  assert !daemonlib.path_managed_for(cfg, "gamma", 0, 0)
  let direct = daemonlib.direct_peer_for(cfg, "beta")
  if let ep = direct {
    assert ep.address == "10.99.1.12" and ep.port == 31541
  } else {
    fail "direct_peer_for did not parse path_direct_peers"
  }
  let underlay_cfg = {...base_config(), underlay_peers: {["beta"]: "10.99.1.2:52840"}}
  if let ep = daemonlib.direct_peer_for(underlay_cfg, "beta") {
    assert ep.address == "10.99.1.2" and ep.port == 52840
  } else {
    fail "direct_peer_for did not fall back to underlay_peers"
  }
  if daemonlib.direct_peer_for(cfg, "gamma") != null { fail "unexpected direct peer" }
  assert daemonlib.fallback_mode_for(base_config(), true) == .FallbackRelay
  assert daemonlib.fallback_mode_for(base_config(), false) == .FallbackNone
  assert daemonlib.fallback_mode_for({...base_config(), path_fallback_mode: "none"}, true) == .FallbackNone
  assert daemonlib.fallback_mode_for({...base_config(), path_fallback_mode: "relay"}, false) == .FallbackRelay

  let e1 = pathex.parse_endpoint_text("10.99.1.12:32541")?
  let e2 = pathex.parse_endpoint_text("10.99.1.12:32542")?
  let merged = daemonlib.merge_endpoints([[e1, e2], [e1], [e2]])
  assert merged.len() == 2
  let many: List[ctl.Endpoint] = [
    pathex.parse_endpoint_text(f"192.0.2.{i + 1}:51820")? for i in range(18)
  ]
  assert daemonlib.merge_endpoints([many]).len() == pathex.MAX_CANDIDATES
  let runtime = daemonlib.path_runtime_init(
    "beta", "/run/xnet/path-beta.conf", direct, .FallbackRelay, merged, 100,
  )
  assert runtime.peer == "beta" and runtime.targets.len() == 2
  assert runtime.probe_machine.path.kind == .None
  let learned_same = daemonlib.learn_target(runtime, e1)
  assert learned_same.targets.len() == 2
  let e3 = pathex.parse_endpoint_text("10.99.1.12:32543")?
  let learned = daemonlib.learn_target(runtime, e3)
  assert learned.targets.len() == 3
  var capped = runtime
  var i = 0
  while i < 20 {
    let extra = pathex.parse_endpoint_text(f"198.51.100.{i + 1}:51820")?
    capped = daemonlib.learn_target(capped, extra)
    i += 1
  }
  assert capped.targets.len() == pathex.MAX_CANDIDATES
  var pending: Map[daemonlib.PendingProbe] = {}
  pending["a"] = daemonlib.PendingProbe(endpoint: e1, nonce_hex: "a", sent_ms: 10, payload: bytes.from_text("p1"))
  pending["b"] = daemonlib.PendingProbe(endpoint: e2, nonce_hex: "b", sent_ms: 100, payload: bytes.from_text("p2"))
  let pruned = daemonlib.prune_pending(pending, 30, 25)
  assert pruned.len() == 1 and "a" in pruned

  let relayed = machine.relay_ready(runtime.probe_machine, 200)
  assert pathex.path_file_text_for(relayed.path, direct, "relay")? == "mode=relay\n"
  var answered = machine.probe_answered(relayed, e1, 300, 5)
  answered = machine.probe_answered(answered, e1, 400, 5)
  assert answered.path.kind == .Direct
  assert pathex.path_file_text_for(answered.path, direct, "relay")? == "mode=direct peer=10.99.1.12:31541\n"
}

test probe_rtt_uses_receive_timestamp_across_ticks {
  assert daemonlib.DEFAULT_TICK_MS == 500
  assert daemonlib.probe_rtt_ms(1000, 1004) == 4
  assert daemonlib.probe_rtt_ms(1000, 1000) == 0
  assert daemonlib.probe_rtt_ms(1000, 999) == 0
  let sent_ms = 1000
  let stale_tick_ms = sent_ms + daemonlib.DEFAULT_TICK_MS
  let stale_rtt = daemonlib.probe_rtt_ms(sent_ms, stale_tick_ms)
  assert stale_rtt == 500 and stale_rtt > paths.DIRECT_RTT_MS
  let endpoint = pathex.parse_endpoint_text("10.99.1.12:52900")?
  let relayed = machine.relay_ready(machine.start(100), 200)
  let stale = machine.probe_answered(relayed, endpoint, stale_tick_ms, stale_rtt)
  assert stale.path.kind == .Relay and stale.path.answers == 0
  let first_received = sent_ms + 3
  let first = machine.probe_answered(
    relayed, endpoint, first_received, daemonlib.probe_rtt_ms(sent_ms, first_received),
  )
  assert first.path.kind == .Relay and first.path.answers == 1
  let second_sent = 2000
  let second_received = second_sent + 4
  let second = machine.probe_answered(
    first, endpoint, second_received, daemonlib.probe_rtt_ms(second_sent, second_received),
  )
  assert second.path.kind == .Direct and second.path.endpoint != null
}

test path_file_write_atomic_in_state_dir { |ctx| {
  let dir = fp"{ctx.temp_root}/daemon-state"
  dir.mkdir()?
  dir.chmod(0o700)?
  let file = fp"{dir}/path-beta.conf"
  pathex.write_path_file(file, "mode=relay\n")?
  pathex.write_path_file(file, "mode=direct peer=10.99.1.12:31541\n")?
  assert file.read_text()? == "mode=direct peer=10.99.1.12:31541\n"
  let meta = file.metadata()?
  assert meta.kind == "file" and lib.permission_bits(meta.mode) == 384
  var children = 0
  for entry in fs.children(dir)? {
    children += 1
    assert entry.name == "path-beta.conf"
  }
  assert children == 1
  let wide = fp"{dir}/wide"
  wide.mkdir()?
  wide.chmod(0o777)?
  assert pathex.write_path_file(fp"{wide}/path-beta.conf", "mode=relay\n") is Err(_)
}}

test adapter_plan_action_keeps_starts_and_stops {
  let relay_record = apply.RelayRecord(
    name: "relay-a", address: "10.99.1.3", port: 443,
    ca_sha256: bytes.zero(32)?.base64(), grant: bytes.from_text("grant").base64(),
    relay_ca_file: "/run/xnet/relay-ca.pem",
  )
  let applied = apply.DesiredPeer(
    device: "beta", index: 0, public_key: "KVPe+iC2WFO8qllRZXEtqK/NhWejBFoJzm7/AMDQUts=",
    v4: "100.64.0.2", v6: "fd00::2", allowed_ips: ["100.64.0.2/32", "fd00::2/128"],
    wg_bind: "127.0.0.1:51830", wg_bind_port: 51830,
    underlay_bind: "0.0.0.0:52840", underlay_bind_port: 52840,
    underlay_peer: null, mode: .Relay, expires_ms: 50000,
  )
  let plans = agentlib.adapter_plans(base_config(), [applied], relay_record, {})?
  assert plans.len() == 1 and !("--path-file" in plans[0].tokens)
  var path_files: Map[Str] = {}
  path_files["beta"] = "/run/xnet/path-beta.conf"
  let with_path = agentlib.adapter_plans(base_config(), [applied], relay_record, path_files)?
  assert "--path-file" in with_path[0].tokens
  assert "/run/xnet/path-beta.conf" in with_path[0].tokens

  let matching_tokens = with_path[0].tokens
  let running = [
    lib.AdapterProcess(device: "beta", pid: 100, state_file: "/run/xnet/adapter-beta.state", tokens: matching_tokens),
    lib.AdapterProcess(device: "beta", pid: 101, state_file: "/run/xnet/adapter-beta.state", tokens: matching_tokens),
    lib.AdapterProcess(device: "gamma", pid: 102, state_file: "/run/xnet/adapter-gamma.state", tokens: ["xnet-adapter", "--state", "/run/xnet/adapter-gamma.state"]),
  ]
  let action = agentlib.plan_adapter_action(with_path, running)
  assert action.keep.len() == 1 and action.keep[0].pid == 100
  assert action.stop.len() == 2
  assert action.stop[0].pid == 101 or action.stop[1].pid == 101
  assert action.start.is_empty()

  let none_running: List[lib.AdapterProcess] = []
  let start_action = agentlib.plan_adapter_action(with_path, none_running)
  assert start_action.keep.is_empty() and start_action.stop.is_empty()
  assert start_action.start.len() == 1 and start_action.start[0].device == "beta"

  let other_tokens = ["xnet-adapter", "--state", "/run/xnet/adapter-beta.state", "--mode", "relay"]
  let wrong = [
    lib.AdapterProcess(device: "beta", pid: 200, state_file: "/run/xnet/adapter-beta.state", tokens: other_tokens),
  ]
  let replace_action = agentlib.plan_adapter_action(with_path, wrong)
  assert replace_action.keep.is_empty() and replace_action.start.len() == 1
  assert replace_action.stop.len() == 1 and replace_action.stop[0].pid == 200
}

test daemon_smoke_once_missing_controller { |ctx| {
  let dir = fp"{ctx.temp_root}/smoke-missing"
  dir.mkdir()?
  dir.chmod(0o700)?
  let ca_path = fp"{dir}/ca.pem"
  let ca_text = "daemon test ca\n"
  ca_path.write(ca_text, mode: 0o600)?
  let ca_sha = hash.sha256(bytes.from_text(ca_text)).base64()
  let adapter = fp"{dir}/xnet-adapter"
  adapter.write("#!/bin/sh\nexit 0\n", mode: 0o700)?
  let state_parent = fp"{dir}/state"
  state_parent.mkdir()?
  state_parent.chmod(0o700)?
  let state_dir = fp"{state_parent}/alpha"
  let config = node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: ALPHA_WG,
    control_seed: ALPHA_SEED,
    controller: node.ControllerConfig(
      address: "192.0.2.1", port: 1, server_name: "ctrl",
      ca_file: ca_path.display(), ca_sha256: ca_sha,
    ),
    adapter_binary: adapter.display(), state_dir: state_dir.display(),
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let checked = node.validate_agent_keys(config)?
  let config_path = fp"{dir}/alpha.json"
  config_path.write(json.encode(checked, pretty: true)? + "\n", mode: 0o600)?
  config_path.chmod(0o600)
  let log_path = fp"{dir}/daemon.log"
  let daemon_path = path.absolute(p"src/node/daemon.xsh")?
  let argv = [
    "xsh", daemon_path.display(), "--agent", config_path.display(), "--once", "--tick-ms", "10",
  ]
  let command = process.command_argv(
    ctx.xsh_bin.display(), argv,
    env: {XSH_MODULE_PATH: path.absolute(p"src")?.display()},
    stdout: log_path, stderr: log_path, timeout: 40s,
  )
  let status = process.run(command)?
  assert status.ok
  let log_text = log_path.read_text()?
  assert log_text.find("daemon-event kind=sync tick=1 outcome=error") != null
  assert log_text.find("daemon-event kind=exit tick=1 adapters_stopped=0 keep_adapters=false") != null
  assert log_text.find("daemon device=alpha generation=0 peers=0 active=0 relay=none path=none") != null
  assert log_text.find(ALPHA_SEED) == null
  assert log_text.find(ALPHA_WG) == null
  let status_path = fp"{state_dir}/daemon.status.json"
  let status_text = status_path.read_text()?
  assert status_text.find(ALPHA_SEED) == null
  let doc = json.decode(status_text)?.require(daemonlib.DaemonStatusDocument)?
  assert doc.schema == "xnet-daemon-status-v1" and doc.state == .DaemonStopped
  assert doc.ticks == 1 and doc.pid > 0 and doc.device == "alpha"
  assert doc.generation == 0 and doc.peers == 0 and doc.active == 0 and !doc.live
  assert doc.sync.outcome == .SyncFailed and doc.sync.failures == 1 and doc.sync.backoff_ms == 1000
  assert doc.sync.error != null
  assert doc.relay.state == .RelayUnavailable and doc.path == .PathNone
  assert doc.peers_list.is_empty() and doc.adapters.is_empty()
}}

test daemon_stop_file_and_reload_file { |ctx| {
  let dir = fp"{ctx.temp_root}/smoke-control"
  dir.mkdir()?
  dir.chmod(0o700)?
  let ca_path = fp"{dir}/ca.pem"
  ca_path.write("different ca\n", mode: 0o600)?
  let adapter = fp"{dir}/xnet-adapter"
  adapter.write("#!/bin/sh\nexit 0\n", mode: 0o700)?
  let state_parent = fp"{dir}/state"
  state_parent.mkdir()?
  state_parent.chmod(0o700)?
  let state_dir = fp"{state_parent}/alpha"
  let config = node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: ALPHA_WG,
    control_seed: ALPHA_SEED,
    controller: node.ControllerConfig(
      address: "192.0.2.1", port: 1, server_name: "ctrl",
      ca_file: ca_path.display(), ca_sha256: CA_SHA,
    ),
    adapter_binary: adapter.display(), state_dir: state_dir.display(),
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let checked = node.validate_agent_keys(config)?
  let config_path = fp"{dir}/alpha.json"
  config_path.write(json.encode(checked, pretty: true)? + "\n", mode: 0o600)?
  config_path.chmod(0o600)
  let module_path = fp"{ctx.core_dir}/src".display()
  let daemon_path = path.absolute(p"src/node/daemon.xsh")?

  let stop_log = fp"{dir}/stop.log"
  let stop_arg = fp"{dir}/stop.file"
  stop_arg.write("stop\n", mode: 0o600)?
  stop_arg.chmod(0o600)
  let stop_command = process.command_argv(
    ctx.xsh_bin.display(),
    ["xsh", daemon_path.display(), "--config", config_path.display(), "--stop-file", stop_arg.display(), "--tick-ms", "10"],
    env: {XSH_MODULE_PATH: module_path},
    stdout: stop_log, stderr: stop_log, timeout: 20s,
  )
  let stop_status = process.run(stop_command)?
  assert stop_status.ok
  let stop_text = stop_log.read_text()?
  assert stop_text.find("daemon-event kind=start device=alpha") != null
  assert stop_text.find("daemon-event kind=exit tick=1 adapters_stopped=0 keep_adapters=false") != null
  assert stop_text.find("daemon-event kind=sync") == null
  let stop_doc = json.decode(fp"{state_dir}/daemon.status.json".read_text()?)?.require(daemonlib.DaemonStatusDocument)?
  assert stop_doc.state == .DaemonStopped and stop_doc.ticks == 1 and stop_doc.sync.outcome == .SyncPending

  let reload_log = fp"{dir}/reload.log"
  let reload_arg = fp"{dir}/reload.file"
  reload_arg.write("rotate\n", mode: 0o600)?
  reload_arg.chmod(0o600)
  let reload_command = process.command_argv(
    ctx.xsh_bin.display(),
    ["xsh", daemon_path.display(), "--agent", config_path.display(), "--reload-file", reload_arg.display(), "--max-ticks", "2", "--tick-ms", "10"],
    env: {XSH_MODULE_PATH: module_path},
    stdout: reload_log, stderr: reload_log, timeout: 20s,
  )
  let reload_status = process.run(reload_command)?
  assert reload_status.ok
  let reload_text = reload_log.read_text()?
  assert reload_text.find("daemon-event kind=reload tick=1 action=rotate") != null
  assert reload_text.find("daemon-event kind=rotate tick=1 outcome=error reason=reload") != null
  assert reload_text.find("daemon-event kind=sync tick=1 outcome=error") != null
  assert reload_text.find("daemon-event kind=sync tick=2 outcome=error") == null
  assert reload_text.find("daemon-event kind=exit tick=2 adapters_stopped=0 keep_adapters=false") != null
  assert fp"{reload_arg}".kind()? == null
}}

test adapter_argv_tokens_and_launch_paths {
  let tokens: List[Str] = ["xnet-adapter", "--wg-bind", "127.0.0.1:51830", "--state", "/run/xnet/adapter-beta.state"]
  if let native = lib.adapter_argv_tokens(tokens) {
    assert lib.same_tokens(native, tokens)
  } else {
    assert false
  }
  let xsh_parts: List[Str] = ["/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", "xnet-adapter", "--wg-bind", "127.0.0.1:51830", "--state", "/run/xnet/adapter-beta.state"]
  if let parsed = lib.adapter_argv_tokens(xsh_parts) {
    assert lib.same_tokens(parsed, tokens)
  } else {
    assert false
  }
  let mac_parts: List[Str] = ["", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", "xnet-adapter", "--wg-bind", "127.0.0.1:51830", "--state", "/run/xnet/adapter-beta.state"]
  if let parsed = lib.adapter_argv_tokens(mac_parts) {
    assert lib.same_tokens(parsed, tokens)
  } else {
    assert false
  }
  assert lib.adapter_argv_tokens(["xsh", "src/node/daemon.xsh"]) == null
  assert lib.adapter_argv_tokens(["/usr/bin/xsh", "/xnet/src/other.xsh", "xnet-adapter", "--state", "/x"]) == null
  assert lib.adapter_argv_tokens(["xnet-adapter"]) != null
  assert lib.adapter_argv_tokens([]) == null
  let runtime = lib.current_runtime_path()?
  assert !runtime.is_empty()
  let cfg = base_config()
  let relay_record = apply.RelayRecord(name: "relay-a", address: "10.99.1.3", port: 443, ca_sha256: "XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=", grant: "AA==", relay_ca_file: "/run/xnet/relay-ca.pem")
  let desired = apply.desired_peers(
    ctl.PeerMap(generation: 1, issued_ms: 1000, expires_ms: 100000, high_water_ms: 1000,
      self: ctl.Peer(device: "alpha", control_key: bytes.zero(32)?, wg_key: bytes.zero(32)?, binding: bytes.zero(64)?, v4: "100.64.0.1", v6: "fd00::1", endpoints: [], expires_ms: 100000),
      peers: {["beta"]: ctl.Peer(device: "beta", control_key: bytes.zero(32)?, wg_key: bytes.zero(32)?, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 100000)},
      retired_control: {}, retired_wg: {}),
    5000, [], {["beta"]: "10.99.1.2:52840"}, 51830, 52840, true, false,
  )?
  let plans = agentlib.adapter_plans({...cfg, adapter_mode: "xsh"}, desired, null, {})?
  assert plans.len() == 1 and plans[0].device == "beta"
  assert plans[0].tokens[0] == "xnet-adapter"
  let argv = apply.adapter_launch_argv("xsh", runtime, "/xnet/src/adapter/loop.xsh", plans[0].tokens)
  assert argv[0] == runtime and argv[1] == "/xnet/src/adapter/loop.xsh" and argv[2] == "xnet-adapter"
}
