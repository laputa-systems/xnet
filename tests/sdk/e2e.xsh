##! Rootless SDK end-to-end: authenticated named-service streams over direct
##! UDP and relay fallback, policy denial, stable reasons, bounded backpressure
##! and no TUN or privileged configuration in the process.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.relay as relay
use control.keys as keys
use fs
use hash
use json
use net
use node.apply as apply
use node.lib as lib
use relay.server as relay_server
use sdk.client as client
use sdk.handshake as handshake
use sdk.service as service
use sdk.session as sess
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
    map_signature: state.map_signature(config), persisted_high_water_ms: map.high_water_ms,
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
  # A refused connect can race the listener coming up after the socket path appears.
  let connect_started = time.monotonic()?
  var fd = -1
  while fd < 0 {
    match unix.connect_stream(fp"{socket_path}", 2s) {
      Ok(handle) => { fd = handle }
      Err(problem) => {
        if (time.monotonic()? - connect_started) / 1000000 >= deadline_ms { return Err(problem) }
        let _ = time.sleep(5ms)
      }
    }
  }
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


type BodyHello = {body: Bytes, hello: Bytes}

proc wg_private_for(label: Str) -> Str {
  hash.sha256(bytes.from_text(label)).base64()
}

proc make_peer_with_wg(control_seed: Str, wg_private: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(control_seed)?)?
  let wg_public = id.key_from_text(keys.wg_public(wg_private)?)?
  let binding = keys.sign(control_seed, ctl.binding_message(device, wg_public)?)?
  ctl.validate_peer(ctl.Peer(
    device: device, control_key: control, wg_key: wg_public, binding: binding,
    v4: v4, v6: v6, endpoints: [], expires_ms: expires_ms,
  ))
}

proc synced_device_state(
  device: Str,
  control_seed: Str,
  wg_private: Str,
  map: ctl.PeerMap,
  policy: pol.Policy,
  state_dir: Str,
) -> Result[state.DeviceState] {
  let config = node.AgentConfig(
    device: device, interface: "wg0", listen_port: 51820, wg_private_key: wg_private,
    control_seed: control_seed,
    controller: node.ControllerConfig(
      address: "127.0.0.1", port: 1, server_name: "ctrl", ca_file: "/tmp/ca.pem", ca_sha256: CA_B64,
    ),
    adapter_binary: "/bin/true", state_dir: state_dir,
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let control_public = id.key_from_text(keys.ed_public(control_seed)?)?
  let wg_public = id.key_from_text(keys.wg_public(wg_private)?)?
  Ok(state.DeviceState(
    device: device, config: config, map: map, policy: policy, relay: null,
    self_public: control_public, wg_public: wg_public,
    map_signature: state.map_signature(config), persisted_high_water_ms: map.high_water_ms,
  ))
}

proc write_state_files(state_dir: Str, map: ctl.PeerMap, policy: pol.Policy) -> Result[Unit, Error] {
  lib.write_atomic_private(apply.map_path(state_dir), codecx.encode_map(map)?)?
  lib.write_atomic_private(apply.policy_path(state_dir), bytes.from_text(json.encode(policy, pretty: true)? + "\n"))?
  Ok(())
}

proc make_state_dir(parent: Str, name: Str) -> Result[Str, Error] {
  let path_text = f"{parent}/{name}"
  let path = fp"{path_text}"
  path.mkdir()?
  path.chmod(0o700)?
  Ok(path_text)
}

proc hold_echo_target(listener: TcpListener, expected: Int, hold_ms: Int) -> Result[Str] {
  let conn = listener.accept(timeout: 8s)?
  defer { let _ = conn.close() }
  var received = 0
  var chunks: List[Bytes] = []
  while received < expected {
    match conn.recv(4096, timeout: 5000ms) {
      Ok(chunk) => {
        if chunk.len() == 0 {
          received = expected
        } else {
          chunks = [@chunks, chunk]
          received += chunk.len()
        }
      }
      Err(NetError.Timeout { .. }) => { received = expected }
      Err(_) => { received = expected }
    }
  }
  let all = bytes.concat(chunks)
  if all.len() > 0 { conn.send(all, timeout: 3s)? }
  let started = time.monotonic()?
  var holding = true
  while holding {
    match conn.recv(4096, timeout: 100ms) {
      Ok(chunk) => {
        if chunk.len() == 0 { holding = false }
      }
      Err(NetError.Timeout { .. }) => {
        if (time.monotonic()? - started) / 1000000 >= hold_ms { holding = false }
      }
      Err(_) => { holding = false }
    }
  }
  Ok(f"target received={received} echoed={all.len()}")
}

proc signed_low_order_hello(seed: Str, device: Str, service_name: Str, sid: Bytes) -> Result[BodyHello] {
  let body = wire.encode_hello_fields(wire.HelloFields(
    sid: sid, ephemeral: bytes.zero(32)?, device: device, service: service_name,
  ))?
  let auth = keys.sign(seed, handshake.hello_sign_input(body)?)?
  Ok(BodyHello(body: body, hello: bytes.concat([body, auth])))
}

proc recv_reply_from(sock: UdpSocket, host: Str, port: Int, timeout_ms: Int) -> Result[Bytes?, Error] {
  let started = time.monotonic()?
  var found: Bytes? = null
  var waiting = true
  while waiting {
    let elapsed = (time.monotonic()? - started) / 1000000
    if elapsed >= timeout_ms { waiting = false } else {
      let remaining = timeout_ms - elapsed
      match sock.recv_from(timeout: time.millis(remaining)) {
        Ok(packet) => {
          if packet.host == host and packet.port == port {
            found = packet.data
            waiting = false
          }
        }
        Err(NetError.Timeout { .. }) => { waiting = false }
        Err(_) => { waiting = false }
      }
    }
  }
  Ok(found)
}

proc flip_last(data: Bytes) -> Result[Bytes, Error] {
  let last = data.len() - 1
  let value = data.byte_at(last) ?? 0
  let flipped = if value == 255 { 254 } else { value + 1 }
  Ok(bytes.concat([data.slice(0, last), bytes.from_ints([flipped])?]))
}

test authorized_low_order_ephemeral_and_silent_hellos_do_not_stop_service {
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  var svc = ctx.svc
  svc.max_ms = 12000
  let ready_file = f"{ctx.root.host_path()?}/service.ready"
  let stop_file = f"{ctx.root.host_path()?}/service.stop"
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc, states.beta)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let present = wait_file(ready_file, 5000)?
      if !present { fail "service ready file did not appear" }
      let sock = net.udp_bind("127.0.0.1", 0)?
      let port = ctx.port
      let unknown = handshake.build_hello(GAMMA_SEED, "ghost", "echo")?
      let _ = transport.udp_send(sock, "127.0.0.1", port, unknown.hello)?
      let unknown_reply = recv_reply_from(sock, "127.0.0.1", port, 150)?
      let forged = handshake.build_hello(GAMMA_SEED, "alpha", "echo")?
      let _ = transport.udp_send(sock, "127.0.0.1", port, forged.hello)?
      let forged_reply = recv_reply_from(sock, "127.0.0.1", port, 150)?
      let sid = bytes.from_ints([5 for _ in range(wire.SID_BYTES)])?
      let low = signed_low_order_hello(ALPHA_SEED, "alpha", "echo", sid)?
      let _ = transport.udp_send(sock, "127.0.0.1", port, low.hello)?
      let low_reply = recv_reply_from(sock, "127.0.0.1", port, 1000)?
      var low_reason = "none"
      if let reply_bytes = low_reply {
        match handshake.verify_reply(reply_bytes, low.body, states.beta.map.self.control_key) {
          Ok(verified) => { low_reason = wire.reason_token(verified.reply.reason) }
          Err(_) => { low_reason = "bad-signature" }
        }
      }
      # Flood unverified Hellos: silent drops, rate limited, no replies.
      var flood = 0
      while flood < 150 {
        let _ = transport.udp_send(sock, "127.0.0.1", port, forged.hello)?
        flood += 1
      }
      let flood_reply = recv_reply_from(sock, "127.0.0.1", port, 100)?
      # Wait for the Hello bucket to refill, then a legitimate client succeeds.
      let _ = time.sleep(1100ms)?
      let outcome = client.open_once(ctx.cli, states.alpha, now_ms)?
      var link_ok = false
      if let link = outcome.link {
        link_ok = true
        client.close_link(link)
      }
      let _ = time.sleep(100ms)?
      touch_file(stop_file)?
      let _ = sock.close()
      SlotOut(
        service: null, client: null,
        text: f"unknown={unknown_reply == null} forged={forged_reply == null} low={low_reason} flood={flood_reply == null} link={link_ok}",
      )
    }
  } |> collect()
  assert results[1].text == "unknown=true forged=true low=bad-request flood=true link=true"
  let summary = results[0].service ?? service.empty_summary()
  assert summary.accepted == 1
  assert summary.denied_unknown_peer >= 1
  assert summary.denied_unauthenticated >= 1
  assert summary.denied_bad_request >= 1
  assert summary.hello_rate_limited > 0
  assert summary.denied_backpressure == 0
  assert summary.target_failures == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()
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
  var cli2 = ctx2.cli
  cli2.handshake_timeout_ms = 300
  let result2 = probe_once(ctx2.svc, beta_state, cli2, alpha_state, now_ms, "")?
  # An unknown peer is dropped silently: no signed reply, no oracle.
  assert result2.text == "denied=false reason=unreachable link=false"
  let summary2 = result2.service ?? service.empty_summary()
  assert summary2.denied_unknown_peer >= 1
  assert summary2.accepted == 0
  assert summary2.target_failures == 0
  match ctx2.listener.accept(timeout: 100ms) {
    Err(NetError.Timeout { .. }) => ()
    Ok(conn) => { let _ = conn.close(); assert false }
    Err(_) => assert false
  }
  let _ = ctx2.listener.close()
  let _ = ctx2.root.close()
}

test direct_unauthenticated_wrong_key_is_dropped_silently {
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
  var cli = ctx.cli
  cli.handshake_timeout_ms = 300
  let result = probe_once(ctx.svc, beta_state, cli, alpha_state, now_ms, "")?
  assert result.text == "denied=false reason=unreachable link=false"
  let summary = result.service ?? service.empty_summary()
  assert summary.denied_unauthenticated >= 1
  assert summary.accepted == 0
  assert summary.target_failures == 0
  match ctx.listener.accept(timeout: 100ms) {
    Err(NetError.Timeout { .. }) => ()
    Ok(conn) => { let _ = conn.close(); assert false }
    Err(_) => assert false
  }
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
  let relay_ca_raw = fp"tests/relay/fixtures/ca.pem".read_bytes()?
  let relay_ca_file = f"{dir}/relay-ca.pem"
  let relay_ca_path = fp"{relay_ca_file}"
  relay_ca_path.write(relay_ca_raw, mode: 0o600)?
  relay_ca_path.chmod(0o600)?
  let relay_ca_sha = hash.sha256(relay_ca_raw).base64()
  let relay_alpha = state.RelayState(
    name: "localhost", address: "127.0.0.1", port: relay_port,
    ca_file: relay_ca_file, ca_sha256: relay_ca_sha, grant: grant_alpha,
  )
  let relay_beta = state.RelayState(
    name: "localhost", address: "127.0.0.1", port: relay_port,
    ca_file: relay_ca_file, ca_sha256: relay_ca_sha, grant: grant_beta,
  )
  let alpha_config = {...states.alpha.config, relay_ca_file: relay_ca_file}
  let beta_config = {...states.beta.config, relay_ca_file: relay_ca_file}
  let alpha_state = state.DeviceState(
    device: states.alpha.device, config: alpha_config, map: states.alpha.map,
    policy: states.alpha.policy, relay: relay_alpha,
    self_public: states.alpha.self_public, wg_public: states.alpha.wg_public,
    map_signature: state.map_signature(alpha_config),
    persisted_high_water_ms: states.alpha.map.high_water_ms,
  )
  let beta_state = state.DeviceState(
    device: states.beta.device, config: beta_config, map: states.beta.map,
    policy: states.beta.policy, relay: relay_beta,
    self_public: states.beta.self_public, wg_public: states.beta.wg_public,
    map_signature: state.map_signature(beta_config),
    persisted_high_water_ms: states.beta.map.high_water_ms,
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

proc retransmit_peer(sock: UdpSocket, payload: Bytes) -> Result[Unit, Error] {
  let hello_packet = match sock.recv_from(timeout: 5000ms) {
    Ok(packet) => packet
    Err(_) => {
      return Err(xerr.XnetError.Invalid("retransmit peer saw no hello"))
    }
  }
  let decoded = wire.decode_hello(hello_packet.data)?
  let reply = handshake.build_reply(BETA_SEED, "beta", decoded.body, decoded.hello.sid, .Accept, "")?
  let keys = handshake.server_keys(
    reply.secret, decoded.hello.ephemeral, decoded.hello.sid, decoded.body, reply.body,
  )?
  let _ = transport.udp_send(sock, hello_packet.host, hello_packet.port, reply.reply)?
  var crypto = sess.new_session(decoded.hello.sid, false, keys)
  let data_frame = wire.Frame(
    kind: .Data, seq: 0, ack: 0, window: wire.RECV_WINDOW_BYTES, data: payload,
  )
  let first = sess.seal_frame(crypto, data_frame)?
  crypto = first.session
  let _ = transport.udp_send(sock, hello_packet.host, hello_packet.port, first.record)?
  # The same chunk sequence under a fresh record counter, as a sender emits when
  # its retransmit timer expires before the Ack arrives.
  let retransmitted = sess.seal_frame(crypto, data_frame)?
  crypto = retransmitted.session
  let _ = transport.udp_send(sock, hello_packet.host, hello_packet.port, retransmitted.record)?
  let fin_frame = wire.Frame(
    kind: .Fin, seq: 1, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.zero(0)?,
  )
  let fin = sess.seal_frame(crypto, fin_frame)?
  crypto = fin.session
  let _ = transport.udp_send(sock, hello_packet.host, hello_packet.port, fin.record)?
  var acked = false
  let started = time.monotonic()?
  while !acked and (time.monotonic()? - started) / 1000000 < 5000 {
    match sock.recv_from(timeout: 100ms) {
      Ok(packet) => {
        match sess.open_record(crypto, packet.data) {
          Ok(opened) => {
            crypto = opened.session
            if opened.frame.kind == .Fin {
              let ack_frame = wire.Frame(
                kind: .Ack, seq: 0, ack: opened.frame.seq + 1,
                window: wire.RECV_WINDOW_BYTES, data: bytes.zero(0)?,
              )
              let sealed = sess.seal_frame(crypto, ack_frame)?
              crypto = sealed.session
              let _ = transport.udp_send(sock, hello_packet.host, hello_packet.port, sealed.record)?
              acked = true
            }
          }
          Err(_) => ()
        }
      }
      Err(_) => ()
    }
  }
  if !acked { return Err(xerr.XnetError.Invalid("client FIN was not acked")) }
  Ok(())
}

test client_counts_retransmitted_data_chunk_once {
  let root = fs.tempdir()?
  let dir = root.host_path()?
  defer { let _ = root.close() }
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let payload = pattern_payload(1000)?
  let peer_port = reserve_udp_port()?
  let socket_path = f"{dir}/retransmit-app.sock"
  var cli_cfg = client.default_config("alpha", "beta", "echo")
  cli_cfg.peer_host = "127.0.0.1"
  cli_cfg.peer_port = peer_port
  cli_cfg.transport = "direct"
  cli_cfg.socket_path = socket_path
  cli_cfg.once = true
  cli_cfg.max_ms = 10000
  cli_cfg.handshake_timeout_ms = 2000
  let outcomes = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      let peer_sock = net.udp_bind("127.0.0.1", peer_port)?
      retransmit_peer(peer_sock, payload)?
      let _ = peer_sock.close()
      SlotOut(service: null, client: null, text: "peer")
    } else if slot == 1 {
      let summary = client.run_client(cli_cfg, states.alpha)?
      SlotOut(service: null, client: summary, text: "client")
    } else {
      let app = app_exchange(socket_path, bytes.zero(0)?, 5000)?
      SlotOut(
        service: null, client: null,
        text: f"app received={app.received.len()} eof={app.eof} match={app.received == payload}",
      )
    }
  } |> collect()
  assert outcomes[2].text == f"app received={payload.len()} eof=true match=true"
  let client_summary = outcomes[1].client ?? client.empty_summary()
  assert client_summary.outcome == "done"
  assert client_summary.bytes_rx == payload.len()
  assert client_summary.duplicates == 1
  assert client_summary.received_chunks == 1
}

proc reset_reason_from_link(link: client.ClientLink) -> Result[Str] {
  var reason = "none"
  if let sock = link.sock {
    match sock.recv_from(timeout: 500ms) {
      Ok(packet) => {
        match sess.open_record(link.crypto, packet.data) {
          Ok(opened_record) => {
            if opened_record.frame.kind == .Reset {
              let info = wire.decode_reset_data(opened_record.frame.data)?
              reason = wire.reset_token(info.reason)
            }
          }
          Err(_) => ()
        }
      }
      Err(_) => ()
    }
  }
  Ok(reason)
}

proc tamper_exchange(
  ctx: ProbeCtx,
  states: PairStates,
  now_ms: Int,
  ready_file: Str,
  stop_file: Str,
) -> Result[Str] {
  let present = wait_file(ready_file, 5000)?
  if !present { fail "tamper service ready file did not appear" }
  let sock = net.udp_bind("127.0.0.1", 0)?
  let port = ctx.port
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let _ = transport.udp_send(sock, "127.0.0.1", port, built.hello)?
  let reply = recv_reply_from(sock, "127.0.0.1", port, 1000)?
  let reply_bytes = reply ?? bytes.zero(0)?
  let decoded = handshake.verify_reply(reply_bytes, built.body, states.beta.map.self.control_key)?
  assert decoded.reply.reason == .Accept
  let keys_client = handshake.client_keys(
    built.secret, decoded.reply.ephemeral, built.sid, built.body, decoded.body,
  )?
  var client_session = sess.new_session(built.sid, true, keys_client)
  var flow = sess.new_stream()
  let accepted = sess.accept_data(flow, bytes.from_text("hello"))
  flow = accepted.flow
  let pumped = sess.pump(flow, now_ms)
  assert pumped.frames.len() == 1
  let sealed = sess.seal_frame(client_session, pumped.frames[0])?
  client_session = sealed.session
  let _ = transport.udp_send(sock, "127.0.0.1", port, sealed.record)?
  let _ = time.sleep(80ms)?
  let _ = transport.udp_send(sock, "127.0.0.1", port, sealed.record)?
  let tampered = flip_last(sealed.record)?
  let _ = transport.udp_send(sock, "127.0.0.1", port, tampered)?
  var duplicates = 0
  while duplicates < 62 {
    let _ = transport.udp_send(sock, "127.0.0.1", port, tampered)?
    duplicates += 1
  }
  var reset_reason = "none"
  var attempts = 0
  while reset_reason == "none" and attempts < 6 {
    let packet_opt = recv_reply_from(sock, "127.0.0.1", port, 400)?
    if let packet = packet_opt {
      match sess.open_record(client_session, packet) {
        Ok(opened_record) => {
          client_session = opened_record.session
          if opened_record.frame.kind == .Reset {
            let info = wire.decode_reset_data(opened_record.frame.data)?
            reset_reason = wire.reset_token(info.reason)
          }
        }
        Err(_) => ()
      }
    }
    attempts += 1
  }
  let target_conn = ctx.listener.accept(timeout: 1500ms)?
  let first_data = match target_conn.recv(1024, timeout: 1000ms) {
    Ok(chunk) => chunk
    Err(_) => bytes.zero(0)?
  }
  let extra_data = match target_conn.recv(1024, timeout: 300ms) {
    Ok(chunk) => chunk
    Err(_) => bytes.zero(0)?
  }
  let _ = target_conn.close()
  let _ = time.sleep(80ms)?
  touch_file(stop_file)?
  let _ = sock.close()
  Ok(f"reset={reset_reason} data={first_data.len()} extra={extra_data.len()}")
}

test relay_only_listener_idle_tick_rate_is_bounded {
  let root = fs.tempdir()?
  let dir = f"{root.host_path()?}"
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let grant_key = bytes.from_ints([(index * 19 + 7) % 256 for index in range(32)])?
  let nonce_beta = bytes.from_ints([(index + 9) % 256 for index in range(relay.NONCE_BYTES)])?
  let grant_beta = relay.issue_grant(grant_key, "localhost", "beta", nonce_beta, 1000, 3600000)?
  let relay_listener = net.listen("127.0.0.1", 0)?
  let relay_port = relay_listener.port
  let endpoints: Map[ctl.Endpoint] = {
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
  }
  let relay_cfg = relay_server.ServerConfig(
    key: grant_key, relay: "localhost", now_ms: 2000, capacity: 10000000, per_second: 10000000,
    queue_limit_bytes: 262144, endpoints: endpoints,
    cert_chain: p"tests/relay/fixtures/server.pem", key_file: p"tests/relay/fixtures/server.key",
    connections: 1, max_connections: 8, handshake_timeout_ms: 3000, idle_timeout_ms: 120000,
    deadline_ms: 20000, binding_ms: relay.MAX_BINDING_MS,
  )
  let relay_ca_raw = fp"tests/relay/fixtures/ca.pem".read_bytes()?
  let relay_ca_file = f"{dir}/relay-ca.pem"
  let ca_path = fp"{relay_ca_file}"
  ca_path.write(relay_ca_raw, mode: 0o600)?
  ca_path.chmod(0o600)?
  let relay_state = state.RelayState(
    name: "localhost", address: "127.0.0.1", port: relay_port,
    ca_file: relay_ca_file, ca_sha256: hash.sha256(relay_ca_raw).base64(), grant: grant_beta,
  )
  let beta_config = {...states.beta.config, relay_ca_file: relay_ca_file}
  let beta_state = state.DeviceState(
    device: "beta", config: beta_config, map: states.beta.map, policy: states.beta.policy,
    relay: relay_state, self_public: states.beta.self_public, wg_public: states.beta.wg_public,
    map_signature: state.map_signature(beta_config),
    persisted_high_water_ms: states.beta.map.high_water_ms,
  )
  var svc = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: 1,
  ))
  svc.relay_enabled = true
  svc.max_ms = 500
  svc.ready_file = f"{dir}/relay-idle.ready"
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = relay_server.serve(relay_listener, relay_cfg)?
      SlotOut(service: null, client: null, text: f"relay accepted={summary.accepted}")
    } else {
      let summary = service.run_service(svc, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    }
  } |> collect()
  assert results[0].text.starts_with("relay accepted=1")
  let summary = results[1].service ?? service.empty_summary()
  assert summary.relay_bound
  assert !summary.direct_bound
  assert summary.relay_errors == 0
  assert summary.ticks >= 10
  assert summary.ticks <= 200
  let _ = relay_listener.close()
  let _ = root.close()
}

test listener_reloads_refreshed_map_and_resets_revoked_session {
  let root = fs.tempdir()?
  let dir = f"{root.host_path()?}"
  let now_ms = time.now()
  let expires = now_ms + 600000
  let alpha_wg = wg_private_for("xnet-sdk-e2e-alpha-wg")
  let beta_wg = wg_private_for("xnet-sdk-e2e-beta-wg")
  let alpha_peer = make_peer_with_wg(ALPHA_SEED, alpha_wg, "alpha", "100.64.0.1", "fd00::1", expires)?
  let beta_peer = make_peer_with_wg(BETA_SEED, beta_wg, "beta", "100.64.0.2", "fd00::2", expires)?
  let alpha_map = build_map(now_ms, alpha_peer, [beta_peer], expires)?
  let beta_map = build_map(now_ms, beta_peer, [alpha_peer], expires)?
  let alpha_dir = make_state_dir(dir, "alpha-state")?
  let beta_dir = make_state_dir(dir, "beta-state")?
  let policy = allow_policy(7000)
  write_state_files(alpha_dir, alpha_map, policy)?
  write_state_files(beta_dir, beta_map, policy)?
  let alpha_state = synced_device_state("alpha", ALPHA_SEED, alpha_wg, alpha_map, policy, alpha_dir)?
  let beta_state = synced_device_state("beta", BETA_SEED, beta_wg, beta_map, policy, beta_dir)?
  let port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  let ready = f"{dir}/reload.ready"
  let stop = f"{dir}/reload.stop"
  var svc = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  svc.listen_host = "127.0.0.1"
  svc.listen_port = port
  svc.ready_file = ready
  svc.stop_file = stop
  svc.max_ms = 6000
  var cli = client.default_config("alpha", "beta", "echo")
  cli.peer_host = "127.0.0.1"
  cli.peer_port = port
  cli.transport = "direct"
  cli.handshake_timeout_ms = 1200
  let self_beta = make_peer_with_wg(BETA_SEED, beta_wg, "beta", "100.64.0.2", "fd00::2", expires)?
  let snapshot = ctl.Snapshot(
    generation: 2, issued_ms: now_ms - 500, expires_ms: expires,
    self: self_beta, peers: [], continuity: [],
  )
  let reduced = ctl.apply(beta_map, .Full(snapshot), now_ms)?
  let reduced_bytes = codecx.encode_map(reduced)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let present = wait_file(ready, 5000)?
      if !present { fail "reload service ready file did not appear" }
      let opened = client.open_once(cli, alpha_state, now_ms)?
      var first = false
      if let link = opened.link {
        first = true
        lib.write_atomic_private(apply.map_path(beta_dir), reduced_bytes)?
        let _ = time.sleep(500ms)?
        client.close_link(link)
      }
      let _ = time.sleep(80ms)?
      touch_file(stop)?
      SlotOut(service: null, client: null, text: f"first={first}")
    }
  } |> collect()
  assert results[1].text == "first=true"
  let summary = results[0].service ?? service.empty_summary()
  assert summary.accepted == 1
  assert summary.state_reloads >= 1
  assert summary.state_reload_errors == 0
  assert summary.sessions_reset >= 1
  assert summary.target_failures == 0
  let _ = target_listener.close()
  let _ = root.close()
}

test service_stream_resets_when_map_lease_expires_without_packets {
  let root = fs.tempdir()?
  let dir = f"{root.host_path()?}"
  let now_ms = time.now()
  let expires_soon = now_ms + 600
  let expires_long = now_ms + 600000
  let alpha_soon = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", expires_soon)?
  let beta_soon = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_soon)?
  let alpha_long = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", expires_long)?
  let beta_long = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_long)?
  let beta_map = build_map(now_ms, beta_soon, [alpha_soon], expires_soon)?
  let alpha_map = build_map(now_ms, alpha_long, [beta_long], expires_long)?
  let alpha_state = device_state("alpha", ALPHA_SEED, alpha_map, allow_policy(7000), null)?
  let beta_state = device_state("beta", BETA_SEED, beta_map, allow_policy(7000), null)?
  let port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  let ready = f"{dir}/lease.ready"
  let stop = f"{dir}/lease.stop"
  var svc = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_listener.port,
  ))
  svc.listen_host = "127.0.0.1"
  svc.listen_port = port
  svc.ready_file = ready
  svc.stop_file = stop
  svc.max_ms = 6000
  var cli = client.default_config("alpha", "beta", "echo")
  cli.peer_host = "127.0.0.1"
  cli.peer_port = port
  cli.transport = "direct"
  cli.handshake_timeout_ms = 1200
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let present = wait_file(ready, 5000)?
      if !present { fail "lease service ready file did not appear" }
      let opened = client.open_once(cli, alpha_state, now_ms)?
      var detail = "no-link"
      var first = false
      if let link = opened.link {
        first = true
        let _ = time.sleep(1200ms)?
        let reset_reason = reset_reason_from_link(link)?
        detail = f"reset={reset_reason}"
        client.close_link(link)
      }
      let _ = time.sleep(80ms)?
      touch_file(stop)?
      SlotOut(service: null, client: null, text: f"first={first} {detail}")
    }
  } |> collect()
  assert results[1].text == "first=true reset=map-expired"
  let summary = results[0].service ?? service.empty_summary()
  assert summary.accepted == 1
  assert summary.sessions_reset == 1
  assert summary.resets_sent >= 1
  assert summary.sessions_open == 0
  let _ = target_listener.close()
  let _ = root.close()
}

test client_stream_resets_when_local_lease_expires {
  let root = fs.tempdir()?
  let dir = f"{root.host_path()?}"
  let now_ms = time.now()
  let expires_soon = now_ms + 700
  let expires_long = now_ms + 600000
  let alpha_soon = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", expires_soon)?
  let beta_soon = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_soon)?
  let alpha_long = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", expires_long)?
  let beta_long = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_long)?
  let alpha_map = build_map(now_ms, alpha_soon, [beta_soon], expires_soon)?
  let beta_map = build_map(now_ms, beta_long, [alpha_long], expires_long)?
  let alpha_state = device_state("alpha", ALPHA_SEED, alpha_map, allow_policy(7000), null)?
  let beta_state = device_state("beta", BETA_SEED, beta_map, allow_policy(7000), null)?
  let service_port = reserve_udp_port()?
  let target_listener = net.listen("127.0.0.1", 0)?
  let target_port = target_listener.port
  let socket_path = f"{dir}/lease-app.sock"
  let service_ready = f"{dir}/lease-service.ready"
  let stop_file = f"{dir}/lease-service.stop"
  let payload = pattern_payload(256)?
  var svc_cfg = service.default_config("beta", service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target_port,
  ))
  svc_cfg.listen_host = "127.0.0.1"
  svc_cfg.listen_port = service_port
  svc_cfg.stop_file = stop_file
  svc_cfg.ready_file = service_ready
  svc_cfg.max_ms = 8000
  var cli_cfg = client.default_config("alpha", "beta", "echo")
  cli_cfg.peer_host = "127.0.0.1"
  cli_cfg.peer_port = service_port
  cli_cfg.transport = "direct"
  cli_cfg.socket_path = socket_path
  cli_cfg.once = true
  cli_cfg.max_ms = 7000
  cli_cfg.handshake_timeout_ms = 2000
  let outcomes = [0, 1, 2, 3] |> par-map(jobs: 4) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc_cfg, beta_state)?
      SlotOut(service: summary, client: null, text: "service")
    } else if slot == 1 {
      let text = hold_echo_target(target_listener, payload.len(), 5000)?
      SlotOut(service: null, client: null, text: text)
    } else if slot == 2 {
      let summary = client.run_client(cli_cfg, alpha_state)?
      SlotOut(service: null, client: summary, text: "client")
    } else {
      let ready = wait_file(service_ready, 5000)?
      if !ready { fail "lease client service ready file did not appear" }
      let app = app_exchange(socket_path, payload, 5000)?
      let _ = time.sleep(150ms)?
      touch_file(stop_file)?
      SlotOut(
        service: null, client: null,
        text: f"app received={app.received.len()} eof={app.eof} match={app.received == payload}",
      )
    }
  } |> collect()
  assert outcomes[1].text == f"target received={payload.len()} echoed={payload.len()}"
  assert outcomes[3].text == f"app received={payload.len()} eof=true match=true"
  let client_summary = outcomes[2].client ?? client.empty_summary()
  assert client_summary.outcome == "reset"
  assert client_summary.reason == "map-expired"
  assert client_summary.bytes_tx == payload.len()
  assert client_summary.bytes_rx == payload.len()
  let service_summary = outcomes[0].service ?? service.empty_summary()
  assert service_summary.accepted == 1
  assert service_summary.sessions_reset >= 1
  assert service_summary.bytes_to_peers == payload.len()
  assert service_summary.bytes_to_target == payload.len()
  let _ = target_listener.close()
  let _ = root.close()
}

test real_transport_tamper_replay_injection_is_rejected {
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  var svc = ctx.svc
  svc.max_ms = 10000
  let ready_file = f"{ctx.root.host_path()?}/service.ready"
  let stop_file = f"{ctx.root.host_path()?}/service.stop"
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc, states.beta)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let text = tamper_exchange(ctx, states, now_ms, ready_file, stop_file)?
      SlotOut(service: null, client: null, text: text)
    }
  } |> collect()
  assert results[1].text == "reset=protocol data=5 extra=0"
  let summary = results[0].service ?? service.empty_summary()
  assert summary.accepted == 1
  assert summary.bad_records >= 64
  assert summary.sessions_reset >= 1
  assert summary.target_failures == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()
}

test listener_replay_after_session_removal_does_not_reopen_target {
  let now_ms = time.now()
  let states = standard_states(now_ms, allow_policy(7000), ALPHA_SEED, BETA_SEED)?
  let ctx = probe_configs(now_ms, states, "echo", 7000)?
  var svc = ctx.svc
  svc.max_ms = 8000
  svc.idle_timeout_ms = 100
  let ready_file = f"{ctx.root.host_path()?}/service.ready"
  let stop_file = f"{ctx.root.host_path()?}/service.stop"
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = service.run_service(svc, states.beta)?
      SlotOut(service: summary, client: null, text: "service")
    } else {
      let present = wait_file(ready_file, 5000)?
      if !present { fail "replay service ready file did not appear" }
      let sock = net.udp_bind("127.0.0.1", 0)?
      let port = ctx.port
      let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
      let _ = transport.udp_send(sock, "127.0.0.1", port, built.hello)?
      let first_reply = recv_reply_from(sock, "127.0.0.1", port, 1000)?
      let reply_bytes = first_reply ?? bytes.zero(0)?
      assert reply_bytes.len() > 0
      let first_target = ctx.listener.accept(timeout: 1500ms)?
      let _ = time.sleep(800ms)?
      # Drain the idle Reset retries still queued on the socket.
      var draining = true
      while draining {
        match sock.recv_from(timeout: 50ms) {
          Ok(_) => ()
          Err(_) => { draining = false }
        }
      }
      # Session is removed after its idle reset; replaying the exact Hello
      # returns the cached Reply and never opens a second target connection.
      let _ = transport.udp_send(sock, "127.0.0.1", port, built.hello)?
      let replay_reply = recv_reply_from(sock, "127.0.0.1", port, 800)?
      let replayed = replay_reply ?? bytes.zero(0)?
      let replay_matches = replayed == reply_bytes and replayed.len() > 0
      var second_target = false
      match ctx.listener.accept(timeout: 200ms) {
        Err(NetError.Timeout { .. }) => ()
        Ok(conn) => { second_target = true; let _ = conn.close() }
        Err(_) => ()
      }
      let fresh = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
      let sock2 = net.udp_bind("127.0.0.1", 0)?
      let _ = transport.udp_send(sock2, "127.0.0.1", port, fresh.hello)?
      let fresh_reply = recv_reply_from(sock2, "127.0.0.1", port, 1000)?
      let fresh_bytes = fresh_reply ?? bytes.zero(0)?
      assert fresh_bytes.len() > 0
      let fresh_target = ctx.listener.accept(timeout: 1500ms)?
      let _ = fresh_target.close()
      let _ = first_target.close()
      let _ = sock.close()
      let _ = sock2.close()
      let _ = time.sleep(80ms)?
      touch_file(stop_file)?
      SlotOut(
        service: null, client: null,
        text: f"replay={replay_matches} second_target={second_target} fresh=true",
      )
    }
  } |> collect()
  assert results[1].text == "replay=true second_target=false fresh=true"
  let summary = results[0].service ?? service.empty_summary()
  assert summary.accepted == 2
  assert summary.duplicate_hello >= 1
  assert summary.sessions_reset >= 1
  assert summary.target_failures == 0
  let _ = ctx.listener.close()
  let _ = ctx.root.close()
}
