##! Rootless SDK end-to-end: authenticated named-service streams over direct
##! UDP and relay fallback, policy denial, stable reasons, bounded backpressure
##! and no TUN or privileged configuration in the process.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.relay as relay
use control.keys as keys
use fs
use net
use node.lib as lib
use relay.server as relay_server
use sdk.client as client
use sdk.service as service
use sdk.state as state
use sdk.transport as transport
use sdk.wire as wire
use time
use unix

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="
const GAMMA_SEED = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
const CA_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

type PairStates = {alpha: state.DeviceState, beta: state.DeviceState}

type SlotOut = {
  service: service.ServiceSummary?,
  client: client.ClientSummary?,
  text: Str,
}

type AppResult = {received: Bytes, blocked: Int, eof: Bool}

type AppSlot = {result: AppResult?, service: service.ServiceSummary?, client: client.ClientSummary?, error: Str}

proc make_peer(control_seed: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(control_seed)?)?
  let wg = keys.wg_keygen()?
  let wg_public = id.key_from_text(wg.public)?
  let binding = keys.sign(control_seed, ctl.binding_message(device, wg_public)?)?
  ctl.validate_peer(ctl.Peer(
    device: device, control_key: control, wg_key: wg_public, binding: binding,
    v4: v4, v6: v6, endpoints: [], expires_ms: expires_ms,
  ))
}

proc build_map(now_ms: Int, self_peer: ctl.Peer, peers: List[ctl.Peer], expires_ms: Int) -> Result[ctl.PeerMap] {
  let snapshot = ctl.Snapshot(
    generation: 1, issued_ms: now_ms - 1000, expires_ms: expires_ms,
    self: self_peer, peers: peers, continuity: [],
  )
  ctl.apply(null, .Full(snapshot), now_ms)
}

proc device_state(device: Str, control_seed: Str, map: ctl.PeerMap, policy: pol.Policy, relay: state.RelayState?) -> Result[state.DeviceState] {
  let config = node.AgentConfig(
    device: device, interface: "wg0", listen_port: 51820, wg_private_key: "",
    control_seed: control_seed,
    controller: node.ControllerConfig(
      address: "127.0.0.1", port: 1, server_name: "ctrl", ca_file: "/tmp/ca.pem", ca_sha256: CA_B64,
    ),
    adapter_binary: "/bin/true", state_dir: "/tmp/xnet-sdk-test",
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let control_public = id.key_from_text(keys.ed_public(control_seed)?)?
  let wg_public = bytes.zero(32)?
  Ok(state.DeviceState(
    device: device, config: config, map: map, policy: policy, relay: relay,
    self_public: control_public, wg_public: wg_public,
  ))
}

proc allow_policy(port: Int) -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(
      id: "alpha-to-beta", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: port, last: port)], action: .Accept,
    ),
  ])
}

proc deny_policy(port: Int) -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(
      id: "gamma-to-beta", sources: ["gamma"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: port, last: port)], action: .Accept,
    ),
  ])
}

proc standard_states(now_ms: Int, policy: pol.Policy, alpha_seed: Str, beta_peer_seed: Str) -> Result[PairStates] {
  let map_expires = now_ms + 600000
  let alpha = make_peer(alpha_seed, "alpha", "100.64.0.1", "fd00::1", map_expires)?
  let beta = make_peer(beta_peer_seed, "beta", "100.64.0.2", "fd00::2", map_expires)?
  let gamma = make_peer(GAMMA_SEED, "gamma", "100.64.0.3", "fd00::3", map_expires)?
  let alpha_map = build_map(now_ms, alpha, [beta, gamma], map_expires)?
  let beta_map = build_map(now_ms, beta, [alpha, gamma], map_expires)?
  Ok(PairStates(
    alpha: device_state("alpha", alpha_seed, alpha_map, policy, null)?,
    beta: device_state("beta", BETA_SEED, beta_map, policy, null)?,
  ))
}

proc reserve_udp_port() -> Result[Int, Error] {
  let probe = net.udp_bind("127.0.0.1", 0)?
  let port = probe.port
  let _ = probe.close()
  Ok(port)
}

proc wait_file(path_text: Str, timeout_ms: Int) -> Result[Bool] {
  let start = time.monotonic()?
  var found = false
  var waiting = true
  while waiting {
    let kind = match fp"{path_text}".kind() {
      Ok(value) => value
      Err(_) => null
    }
    if kind != null { found = true; waiting = false } else {
      if (time.monotonic()? - start) / 1000000 >= timeout_ms { waiting = false } else { let _ = time.sleep(5ms) }
    }
  }
  Ok(found)
}

proc touch_file(path_text: Str) -> Result[Unit, Error] {
  lib.write_atomic_private(path_text, bytes.from_text("stop\n"))
}

proc echo_target(listener: TcpListener, delay_ms: Int, expected: Int) -> Result[Str] {
  let conn = listener.accept(timeout: 8s)?
  defer { let _ = conn.close() }
  if delay_ms > 0 { let _ = time.sleep(time.millis(delay_ms))? }
  var received = 0
  var echoed = 0
  var reading = true
  while reading and received < expected {
    match conn.recv(4096, timeout: 3000ms) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          reading = false
        } else {
          received += chunk.len()
          conn.send(chunk, timeout: 3s)?
          echoed += chunk.len()
        }
      }
      Err(NetError.Timeout { .. }) => { reading = false }
      Err(_) => { reading = false }
    }
  }
  Ok(f"target received={received} echoed={echoed}")
}

proc app_exchange(socket_path: Str, payload: Bytes, deadline_ms: Int) -> Result[AppResult] {
  let present = wait_file(socket_path, 5000)?
  if !present { return Err(xerr.XnetError.Invalid("sdk socket did not appear")) }
  let fd = unix.connect_stream(fp"{socket_path}", 2s)?
  var wrote = 0
  var blocked = 0
  let start = time.monotonic()?
  while wrote < payload.len() {
    let remaining = payload.len() - wrote
    var size = remaining
    if size > 60000 { size = 60000 }
    let piece = payload.slice(wrote, size)
    match unix.write_fd(fd, piece) {
      Ok(moved) => { wrote += moved }
      Err(_) => {
        blocked += 1
        let _ = unix.poll_fds(entries: [{events: ["writable"], fd: fd}], timeout: 50ms)?
        if (time.monotonic()? - start) / 1000000 > deadline_ms { break }
      }
    }
  }
  var chunks: List[Bytes] = []
  var received = 0
  var eof = false
  let read_start = time.monotonic()?
  while !eof {
    if (time.monotonic()? - read_start) / 1000000 > deadline_ms { break }
    let ready = unix.poll_fds(entries: [{events: ["readable"], fd: fd}], timeout: 100ms)?
    if ready.is_empty() { continue }
    match unix.read_fd(fd, 8192) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          eof = true
        } else {
          chunks = [@chunks, chunk]
          received += chunk.len()
        }
      }
      Err(_) => { eof = true }
    }
  }
  unix.close_fd(fd)
  Ok(AppResult(received: bytes.concat(chunks), blocked: blocked, eof: eof))
}

test direct_named_service_stream_without_tun {
  let root = fs.tempdir()?
  let dir = root.host_path()?
  defer { let _ = root.close() }
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let payload = bytes.from_ints([(index * 37 + 11) % 256 for index in range(6000)])?
  let service_port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  defer { let _ = target_listener.close() }
  let socket_path = f"{dir}/client-app.sock"
  let service_ready = f"{dir}/service.ready"
  let stop_file = f"{dir}/service.stop"
  let target_port = target_listener.port
  var svc_cfg = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_port,
  ))
  svc_cfg.listen_host = "127.0.0.1"
  svc_cfg.listen_port = service_port
  svc_cfg.stop_file = stop_file
  svc_cfg.ready_file = service_ready
  svc_cfg.max_ms = 15000
  var cli_cfg = client.default_config("alpha", "beta", "echo")
  cli_cfg.peer_host = "127.0.0.1"
  cli_cfg.peer_port = service_port
  cli_cfg.transport = "direct"
  cli_cfg.socket_path = socket_path
  cli_cfg.once = true
  cli_cfg.max_ms = 12000
  cli_cfg.handshake_timeout_ms = 2000
  let alpha_state = states.alpha
  let beta_state = states.beta
  let outcomes = [0, 1, 2, 3] |> par-map(jobs: 4) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc_cfg, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else if slot == 1 {
      let text = echo_target(target_listener, 0, payload.len())?
      SlotOut(service: null, client: null, text: text)
    } else if slot == 2 {
      let summary = client.run_client(cli_cfg, alpha_state)?
      SlotOut(service: null, client: summary, text: "client")
    } else {
      let ready = wait_file(service_ready, 5000)?
      if !ready { fail "service ready file did not appear" }
      let app = app_exchange(socket_path, payload, 8000)?
      let _ = time.sleep(150ms)?
      touch_file(stop_file)?
      SlotOut(service: null, client: null, text: f"app received={app.received.len()} blocked={app.blocked} eof={app.eof} match={app.received == payload}")
    }
  } |> collect()
  let target_text = outcomes[1].text
  assert target_text == f"target received={payload.len()} echoed={payload.len()}"
  assert outcomes[3].text == f"app received={payload.len()} blocked=0 eof=true match=true"
  let client_summary = outcomes[2].client ?? client.empty_summary()
  assert client_summary.outcome == "done"
  assert client_summary.reason == "ok"
  assert client_summary.transport == "direct"
  assert client_summary.bytes_tx == payload.len()
  assert client_summary.bytes_rx == payload.len()
  assert client_summary.received_chunks >= 5
  assert client_summary.max_outbound <= 131072
  assert client_summary.max_inbound <= 65536
  let service_summary = outcomes[0].service ?? service.empty_summary()
  assert service_summary.accepted == 1
  assert service_summary.sessions_completed == 1
  assert service_summary.hello_received >= 1
  assert service_summary.bytes_to_peers == payload.len()
  assert service_summary.bytes_to_target == payload.len()
  assert service_summary.denied_policy == 0
  assert service_summary.max_inbound <= 65536
  assert service_summary.max_target_pending <= 65536
}

type ProbeResult = {service: service.ServiceSummary?, text: Str}

proc probe_once(
  svc_cfg: service.ServiceConfig,
  server_state: state.DeviceState,
  cli_cfg: client.ClientConfig,
  client_state: state.DeviceState,
  probe_now: Int,
  before_probe: Str,
) -> Result[ProbeResult] {
  let ready_file = svc_cfg.ready_file ?? ""
  let stop_file = svc_cfg.stop_file ?? ""
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc_cfg, server_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let ready = wait_file(ready_file, 5000)?
      if !ready { fail "service ready file did not appear" }
      if before_probe == "garbage" {
        let port = cli_cfg.peer_port
        if port > 0 {
          let sock = net.udp_bind("127.0.0.1", 0)?
          let _ = transport.udp_send(sock, "127.0.0.1", port, bytes.from_ints([1, 2, 3, 4, 5])?)?
          let _ = sock.close()
          let _ = time.sleep(20ms)?
        }
      }
      let outcome = client.open_once(cli_cfg, client_state, probe_now)?
      var had_link = false
      if let link = outcome.link {
        had_link = true
        client.close_link(link)
      }
      let _ = time.sleep(80ms)?
      touch_file(stop_file)?
      SlotOut(service: null, client: null, text: f"denied={outcome.denied} reason={outcome.reason} link={had_link}")
    }
  } |> collect()
  Ok(ProbeResult(service: results[0].service, text: results[1].text))
}

type ProbeCtx = {
  svc: service.ServiceConfig,
  cli: client.ClientConfig,
  port: Int,
  root: FsRoot,
  listener: TcpListener,
}

proc probe_configs(now_ms: Int, states: PairStates, name: Str, policy_port: Int) -> Result[ProbeCtx] {
  let _ = states
  let root = fs.tempdir()?
  let dir = root.host_path()?
  let port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  var svc = service.default_config("beta", service.RegisteredService(
    name: name, port: policy_port, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  svc.listen_host = "127.0.0.1"
  svc.listen_port = port
  svc.ready_file = f"{dir}/service.ready"
  svc.stop_file = f"{dir}/service.stop"
  svc.max_ms = 12000
  var cli = client.default_config("alpha", "beta", name)
  cli.peer_host = "127.0.0.1"
  cli.peer_port = port
  cli.transport = "direct"
  cli.handshake_timeout_ms = 1200
  Ok(ProbeCtx(svc: svc, cli: cli, port: port, root: root, listener: target_listener))
}

test direct_policy_denial_is_stable_and_never_reaches_target {
  let now_ms = time.now()
  let states = standard_states(now_ms, deny_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  let _ = ctx.svc.listen_port
  let result = probe_once(ctx.svc, states.beta, ctx.cli, states.alpha, now_ms, "")?
  assert result.text == "denied=true reason=policy link=false"
  let summary = result.service ?? service.empty_summary()
  assert summary.hello_received >= 1
  assert summary.denied_policy == 1
  assert summary.accepted == 0
  assert summary.target_failures == 0
  assert summary.sessions_completed == 0
  match ctx.listener.accept(timeout: 100ms) {
    Err(NetError.Timeout { .. }) => ()
    Ok(conn) => {
      let _ = conn.close()
      assert false
    }
    Err(_) => assert false
  }
  let _ = ctx.listener.close()
  let _ = ctx.root.close()
}

test direct_unknown_service_unknown_peer_and_garbage_denials {
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  let _ = ctx.svc.listen_port
  var cli = ctx.cli
  cli.service = "other"
  let result = probe_once(ctx.svc, states.beta, cli, states.alpha, now_ms, "garbage")?
  assert result.text == "denied=true reason=unknown-service link=false"
  let summary = result.service ?? service.empty_summary()
  assert summary.denied_unknown_service == 1
  assert summary.bad_hello >= 1
  assert summary.accepted == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()

  # Server map without alpha: the server rejects the claimed peer by name.
  let map_expires = now_ms + 600000
  let alpha = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", map_expires)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", map_expires)?
  let gamma = make_peer(GAMMA_SEED, "gamma", "100.64.0.3", "fd00::3", map_expires)?
  let alpha_map = build_map(now_ms, alpha, [beta, gamma], map_expires)?
  let beta_map = build_map(now_ms, beta, [gamma], map_expires)?
  let alpha_state = device_state("alpha", ALPHA_SEED, alpha_map, allow_policy(7000), null)?
  let beta_state = device_state("beta", BETA_SEED, beta_map, allow_policy(7000), null)?
  let ctx2 = probe_configs(now_ms, states, "echo", 7000)?
  let result2 = probe_once(ctx2.svc, beta_state, ctx2.cli, alpha_state, now_ms, "")?
  assert result2.text == "denied=true reason=unknown-peer link=false"
  let summary2 = result2.service ?? service.empty_summary()
  assert summary2.denied_unknown_peer == 1
  assert summary2.accepted == 0
  let _ = ctx2.listener.close()
  let _ = ctx2.root.close()
}

test direct_unauthenticated_wrong_key_is_denied {
  let now_ms = time.now()
  let map_expires = now_ms + 600000
  let alpha_real = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", map_expires)?
  let alpha_wrong = make_peer(GAMMA_SEED, "alpha", "100.64.0.1", "fd00::1", map_expires)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", map_expires)?
  let alpha_map = build_map(now_ms, alpha_real, [beta], map_expires)?
  let beta_map = build_map(now_ms, beta, [alpha_wrong], map_expires)?
  let alpha_state = device_state("alpha", ALPHA_SEED, alpha_map, allow_policy(7000), null)?
  let beta_state = device_state("beta", BETA_SEED, beta_map, allow_policy(7000), null)?
  let ctx = probe_configs(now_ms, PairStates(alpha: alpha_state, beta: beta_state), "echo", 7000)?
  let result = probe_once(ctx.svc, beta_state, ctx.cli, alpha_state, now_ms, "")?
  assert result.text == "denied=true reason=unauthenticated link=false"
  let summary = result.service ?? service.empty_summary()
  assert summary.denied_unauthenticated == 1
  assert summary.accepted == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()
}

test direct_map_expiry_denial_and_capacity_backpressure {
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  var svc = ctx.svc
  svc.now_ms = now_ms + 700000
  let result = probe_once(svc, states.beta, ctx.cli, states.alpha, now_ms, "")?
  assert result.text == "denied=true reason=map-expired link=false"
  let summary = result.service ?? service.empty_summary()
  assert summary.denied_map_expired == 1
  assert summary.accepted == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()

  # Session capacity: one accepted session fills max_sessions; the next peer
  # request is refused with the stable backpressure reason.
  let root = fs.tempdir()?
  let dir = root.host_path()?
  let port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  var cap_svc = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  cap_svc.listen_host = "127.0.0.1"
  cap_svc.listen_port = port
  cap_svc.ready_file = f"{dir}/service.ready"
  cap_svc.stop_file = f"{dir}/service.stop"
  cap_svc.max_sessions = 1
  cap_svc.max_ms = 12000
  var cap_cli = client.default_config("alpha", "beta", "echo")
  cap_cli.peer_host = "127.0.0.1"
  cap_cli.peer_port = port
  cap_cli.transport = "direct"
  cap_cli.handshake_timeout_ms = 1200
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let cap_service_summary = service.run_service(cap_svc, states.beta)?
      SlotOut(service: cap_service_summary, client: null, text: "service")
    } else {
      let ready = wait_file(cap_svc.ready_file ?? "", 5000)?
      if !ready { fail "service ready file did not appear" }
      let first = client.open_once(cap_cli, states.alpha, now_ms)?
      var first_link = false
      if let link = first.link {
        first_link = true
        let second = client.open_once(cap_cli, states.alpha, now_ms)?
        let _ = time.sleep(80ms)?
        touch_file(cap_svc.stop_file ?? "")?
        client.close_link(link)
        SlotOut(service: null, client: null, text: f"first={first_link} second_denied={second.denied} second_reason={second.reason} second_link={second.link != null}")
      } else {
        touch_file(cap_svc.stop_file ?? "")?
        SlotOut(service: null, client: null, text: f"first=false reason={first.reason}")
      }
    }
  } |> collect()
  assert results[1].text == "first=true second_denied=true second_reason=backpressure second_link=false"
  let cap_summary = results[0].service ?? service.empty_summary()
  assert cap_summary.accepted == 1
  assert cap_summary.denied_backpressure == 1
  assert cap_summary.max_sessions_open == 1
  let _ = target_listener.close()
  let _ = root.close()
}


proc pattern_payload(count: Int) -> Result[Bytes] {
  var parts: List[Bytes] = []
  let block = bytes.from_ints([(index * 29 + 3) % 256 for index in range(4096)])?
  var remaining = count
  while remaining > 0 {
    var size = remaining
    if size > 4096 { size = 4096 }
    if size == 4096 { parts = [@parts, block] } else { parts = [@parts, block.slice(0, size)] }
    remaining -= size
  }
  Ok(bytes.concat(parts))
}


proc buffer_echo_target(listener: TcpListener, delay_ms: Int, expected: Int) -> Result[Str] {
  let conn = listener.accept(timeout: 8s)?
  defer { let _ = conn.close() }
  if delay_ms > 0 { let _ = time.sleep(time.millis(delay_ms))? }
  var chunks: List[Bytes] = []
  var received = 0
  var reading = true
  while reading and received < expected {
    match conn.recv(4096, timeout: 5000ms) {
      Ok(chunk) => {
        if chunk.len() == 0 { reading = false } else {
          chunks = [@chunks, chunk]
          received += chunk.len()
        }
      }
      Err(NetError.Timeout { .. }) => { reading = false }
      Err(_) => { reading = false }
    }
  }
  let all = bytes.concat(chunks)
  conn.send(all, timeout: 8s)?
  Ok(f"target received={received} echoed={all.len()}")
}

test relay_fallback_named_service_stream {
  let root = fs.tempdir()?
  let dir = root.host_path()?
  defer { let _ = root.close() }
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let grant_key = bytes.from_ints([(index * 13 + 5) % 256 for index in range(32)])?
  let nonce_alpha = bytes.from_ints([(index + 1) % 256 for index in range(relay.NONCE_BYTES)])?
  let nonce_beta = bytes.from_ints([(index + 2) % 256 for index in range(relay.NONCE_BYTES)])?
  let grant_alpha = relay.issue_grant(grant_key, "localhost", "alpha", nonce_alpha, 1000, 3600000)?
  let grant_beta = relay.issue_grant(grant_key, "localhost", "beta", nonce_beta, 1000, 3600000)?
  let relay_listener = net.listen("127.0.0.1", 0)?
  defer { let _ = relay_listener.close() }
  let relay_port = relay_listener.port
  let endpoints: Map[ctl.Endpoint] = {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
  }
  let relay_cfg = relay_server.ServerConfig(
    key: grant_key, relay: "localhost", now_ms: 2000, capacity: 10000000, per_second: 10000000,
    queue_limit_bytes: 262144, endpoints: endpoints,
    cert_chain: p"tests/relay/fixtures/server.pem", key_file: p"tests/relay/fixtures/server.key",
    connections: 2, max_connections: 8, handshake_timeout_ms: 3000, idle_timeout_ms: 120000,
    deadline_ms: 20000, binding_ms: relay.MAX_BINDING_MS,
  )
  let relay_alpha = state.RelayState(
    name: "localhost", address: "127.0.0.1", port: relay_port,
    ca_file: "tests/relay/fixtures/ca.pem", grant: grant_alpha,
  )
  let relay_beta = state.RelayState(
    name: "localhost", address: "127.0.0.1", port: relay_port,
    ca_file: "tests/relay/fixtures/ca.pem", grant: grant_beta,
  )
  let alpha_state = state.DeviceState(
    device: states.alpha.device, config: states.alpha.config, map: states.alpha.map,
    policy: states.alpha.policy, relay: relay_alpha,
    self_public: states.alpha.self_public, wg_public: states.alpha.wg_public,
  )
  let beta_state = state.DeviceState(
    device: states.beta.device, config: states.beta.config, map: states.beta.map,
    policy: states.beta.policy, relay: relay_beta,
    self_public: states.beta.self_public, wg_public: states.beta.wg_public,
  )
  let payload = pattern_payload(4096)?
  let target_listener = net.listen("127.0.0.1", 0)?
  defer { let _ = target_listener.close() }
  let socket_path = f"{dir}/relay-app.sock"
  let service_ready = f"{dir}/relay-service.ready"
  let stop_file = f"{dir}/relay-service.stop"
  var svc_cfg = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  svc_cfg.relay_enabled = true
  svc_cfg.stop_file = stop_file
  svc_cfg.ready_file = service_ready
  svc_cfg.max_ms = 15000
  var cli_cfg = client.default_config("alpha", "beta", "echo")
  cli_cfg.transport = "relay"
  cli_cfg.socket_path = socket_path
  cli_cfg.once = true
  cli_cfg.max_ms = 12000
  cli_cfg.handshake_timeout_ms = 3000
  let outcomes = [0, 1, 2, 3, 4] |> par-map(jobs: 5) { |slot|
    if slot == 0 {
      let summary = relay_server.serve(relay_listener, relay_cfg)?
      SlotOut(
        service: null, client: null,
        text: f"relay accepted={summary.accepted} binds={summary.binds} forwarded={summary.forwarded_frames} bytes={summary.forwarded_bytes} backpressure={summary.backpressure}",
      )
    } else if slot == 1 {
      let text = echo_target(target_listener, 0, payload.len())?
      SlotOut(service: null, client: null, text: text)
    } else if slot == 2 {
      let summary = service.run_service(svc_cfg, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else if slot == 3 {
      let summary = client.run_client(cli_cfg, alpha_state)?
      SlotOut(service: null, client: summary, text: "client")
    } else {
      let ready = wait_file(service_ready, 5000)?
      if !ready { fail "relay service ready file did not appear" }
      let app = app_exchange(socket_path, payload, 8000)?
      let _ = time.sleep(250ms)?
      touch_file(stop_file)?
      SlotOut(
        service: null, client: null,
        text: f"app received={app.received.len()} eof={app.eof} match={app.received == payload}",
      )
    }
  } |> collect()
  assert outcomes[1].text == f"target received={payload.len()} echoed={payload.len()}"
  assert outcomes[4].text == f"app received={payload.len()} eof=true match=true"
  assert outcomes[0].text.starts_with("relay accepted=2 binds=2 forwarded=")
  assert !outcomes[0].text.starts_with("relay accepted=2 binds=2 forwarded=0 ")
  let client_summary = outcomes[3].client ?? client.empty_summary()
  assert client_summary.outcome == "done"
  assert client_summary.transport == "relay"
  assert client_summary.bytes_tx == payload.len()
  assert client_summary.bytes_rx == payload.len()
  let service_summary = outcomes[2].service ?? service.empty_summary()
  assert service_summary.relay_bound
  assert !service_summary.direct_bound
  assert service_summary.accepted == 1
  assert service_summary.sessions_completed == 1
  assert service_summary.bytes_to_peers == payload.len()
  assert service_summary.bytes_to_target == payload.len()
  assert service_summary.bytes_to_peers == payload.len()
}

test stalled_target_applies_bounded_end_to_end_backpressure {
  let root = fs.tempdir()?
  let dir = root.host_path()?
  defer { let _ = root.close() }
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let payload = pattern_payload(1048576)?
  let service_port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  defer { let _ = target_listener.close() }
  let socket_path = f"{dir}/bp-app.sock"
  let service_ready = f"{dir}/bp-service.ready"
  let stop_file = f"{dir}/bp-service.stop"
  var svc_cfg = service.default_config("beta", service.RegisteredService(
    name: "bulk", port: 7000, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  svc_cfg.listen_host = "127.0.0.1"
  svc_cfg.listen_port = service_port
  svc_cfg.stop_file = stop_file
  svc_cfg.ready_file = service_ready
  svc_cfg.max_ms = 20000
  var cli_cfg = client.default_config("alpha", "beta", "bulk")
  cli_cfg.peer_host = "127.0.0.1"
  cli_cfg.peer_port = service_port
  cli_cfg.transport = "direct"
  cli_cfg.socket_path = socket_path
  cli_cfg.once = true
  cli_cfg.max_ms = 18000
  cli_cfg.handshake_timeout_ms = 2000
  let outcomes = [0, 1, 2, 3] |> par-map(jobs: 4) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc_cfg, states.beta)?
      SlotOut(service: summary, client: null, text: "service")
    } else if slot == 1 {
      let text = buffer_echo_target(target_listener, 400, payload.len())?
      SlotOut(service: null, client: null, text: text)
    } else if slot == 2 {
      let summary = client.run_client(cli_cfg, states.alpha)?
      SlotOut(service: null, client: summary, text: "client")
    } else {
      let ready = wait_file(service_ready, 5000)?
      if !ready { fail "backpressure service ready file did not appear" }
      let app = app_exchange(socket_path, payload, 12000)?
      let _ = time.sleep(150ms)?
      touch_file(stop_file)?
      SlotOut(
        service: null, client: null,
        text: f"app received={app.received.len()} blocked={app.blocked} eof={app.eof} match={app.received == payload}",
      )
    }
  } |> collect()
  assert outcomes[1].text == f"target received={payload.len()} echoed={payload.len()}"
  let app_text = outcomes[3].text
  assert app_text.ends_with("eof=true match=true")
  assert app_text.find("blocked=0 ") == null
  let client_summary = outcomes[2].client ?? client.empty_summary()
  assert client_summary.outcome == "done"
  assert client_summary.bytes_tx == payload.len()
  assert client_summary.bytes_rx == payload.len()
  assert client_summary.max_outbound <= 131072
  assert client_summary.max_local_pending <= 65536
  assert client_summary.max_inbound <= 65536
  let service_summary = outcomes[0].service ?? service.empty_summary()
  assert service_summary.accepted == 1
  assert service_summary.sessions_completed == 1
  assert service_summary.bytes_to_peers == payload.len()
  assert service_summary.bytes_to_target == payload.len()
  assert service_summary.max_inbound <= 65536
  assert service_summary.max_outbound <= 131072
  assert service_summary.max_target_pending <= 65536
  assert service_summary.max_target_pending > 0
}
