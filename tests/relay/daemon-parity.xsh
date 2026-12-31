use bytes
use contracts.codec as codecx
use contracts.control
use contracts.identity
use contracts.node
use contracts.relay
use contracts.wire
use control.keys
use hash
use json
use net
use path
use process
use relay.client
use time

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}
type Identity = {control: keys.EdKeypair, wg: keys.WgKeypair}
const RELAY_PORT = 28754

proc make_identity() -> Result[Identity, Error] {
  Ok(Identity(control: keys.ed_keygen()?, wg: keys.wg_keygen()?))
}

proc make_peer(device: Str, ident: Identity, v4: Str, v6: Str, expires: Int) -> Result[control.Peer, Error] {
  let wg_key = identity.key_from_text(ident.wg.public)?
  let binding = keys.sign(ident.control.seed, control.binding_message(device, wg_key)?)?
  control.validate_peer(control.Peer(device:, control_key: identity.key_from_text(ident.control.public)?,
    wg_key:, binding:, v4:, v6:, endpoints: [], expires_ms: expires))
}

proc contains_log(log: Path, needle: Str, timeout_ms: Int) -> Result[Bool, Error] {
  var elapsed = 0
  while elapsed < timeout_ms {
    return Ok(true) when needle in (log.read_text() ?? "")
    time.sleep(20ms)
    elapsed += 20
  }
  Ok(false)
}

proc run_case(ctx: TestCtx, adapter: Str, daemon_bin: Str?, relay_bin: Str?, name: Str) {
  let root = path.absolute(p".")?.display()
  let dir = fp"{ctx.temp_root}/{name}"
  dir.mkdir()
  dir.chmod(0o700)
  let state = fp"{dir}/state"
  state.mkdir()
  state.chmod(0o700)
  let ca = fp"{dir}/ca.pem"
  let cert = fp"{dir}/server.pem"
  let key = fp"{dir}/server.key"
  ca.write(fp"{root}/tests/relay/fixtures/ca.pem".read_bytes()?, mode: 0o600)
  cert.write(fp"{root}/tests/relay/fixtures/server.pem".read_bytes()?, mode: 0o600)
  key.write(fp"{root}/tests/relay/fixtures/server.key".read_bytes()?, mode: 0o600)
  let now = time.now()
  let alpha = make_identity()?
  let beta = make_identity()?
  let expires = now + 120000
  let self_peer = make_peer("alpha", alpha, "100.64.0.1", "fd00::1", expires)?
  let beta_peer = make_peer("beta", beta, "100.64.0.2", "fd00::2", expires)?
  let snapshot = control.Snapshot(generation: 1, issued_ms: now - 1000, expires_ms: expires,
    self: self_peer, peers: [beta_peer], continuity: [])
  let map = control.apply(null, .Full(snapshot), now)?
  fp"{state}/map.bin".write(codecx.encode_map(map)?, mode: 0o600)
  let grant_key = bytes.from_ints([31 for _ in range(32)])?
  let alpha_grant = relay.issue_grant(grant_key, "localhost", "alpha", bytes.from_ints([1 for _ in range(16)])?, now - 1000, expires)?
  let beta_grant = relay.issue_grant(grant_key, "localhost", "beta", bytes.from_ints([2 for _ in range(16)])?, now - 1000, expires)?
  fp"{state}/relay.grant".write(alpha_grant, mode: 0o600)
  let ca_sha = hash.sha256(ca.read_bytes()?).base64()
  let relay_record = {name: "localhost", address: "127.0.0.1", port: RELAY_PORT,
    ca_sha256: ca_sha, grant: alpha_grant.base64(), relay_ca_file: ca.display()}
  fp"{state}/relay.json".write(json.encode(relay_record)?, mode: 0o600)
  let relay_conf = {relay: "localhost", listen_host: "127.0.0.1", listen_port: RELAY_PORT,
    cert_chain: cert.display(), key: key.display(), grant_key: grant_key.base64(),
    quota_capacity: 100000, quota_per_second: 100000, binding_ms: 30000,
    endpoints: {alpha: "192.0.2.10:51820", beta: "192.0.2.11:51821"},
    max_connections: 8, handshake_timeout_ms: 2000, idle_timeout_ms: 30000}
  let relay_path = fp"{dir}/relay-server.json"
  relay_path.write(json.encode(relay_conf)?, mode: 0o600)
  let config = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820,
    wg_private_key: alpha.wg.private, control_seed: alpha.control.seed,
    controller: node.ControllerConfig(address: "192.0.2.1", port: 1, server_name: "localhost",
      ca_file: ca.display(), ca_sha256: ca_sha),
    adapter_binary: adapter, state_dir: state.display(), wg_bind_base: 51830,
    underlay_bind_base: 52840, lease_ms: 120000, underlay_peers: {}, relay_ca_file: ca.display())
  let checked = node.validate_agent_keys(config)?
  let config_path = fp"{dir}/agent.json"
  config_path.write(json.encode(checked)?, mode: 0o600)
  let relay_log = fp"{dir}/relay.log"
  let daemon_log = fp"{dir}/daemon.log"
  let relay_stop = fp"{dir}/relay.stop"
  let daemon_stop = fp"{dir}/daemon.stop"
  let xsh = ctx.xsh_bin.display()
  let relay_exe = relay_bin ?? xsh
  let relay_args = if relay_bin == null { [f"{root}/src/relay/relay.xsh", "--config", relay_path.display(), "--stop-file", relay_stop.display()] } else { ["--config", relay_path.display(), "--stop-file", relay_stop.display()] }
  let daemon_exe = daemon_bin ?? xsh
  let daemon_args = if daemon_bin == null { [f"{root}/src/node/daemon.xsh", "--agent", config_path.display(), "--stop-file", daemon_stop.display(), "--tick-ms", "50", "--max-ticks", "400"] } else { ["--agent", config_path.display(), "--stop-file", daemon_stop.display(), "--tick-ms", "50", "--max-ticks", "400"] }
  let upstream = net.udp_bind("127.0.0.1", 51820)?
  defer { let _ = upstream.close() }
  env ({XSH_MODULE_PATH: f"{root}/src"}) {
    let relay_child = spawn run $relay_exe @relay_args > $relay_log 2>> $relay_log ?
    var relay_running = true
    defer {
      if relay_running {
        let _ = process.kill(relay_child.pid, signal: "SIGTERM")
        let waited = process.wait_timeout([relay_child], 5s) ?? null
        if waited == null {
          let _ = process.kill(relay_child.pid, signal: "SIGKILL")
          let _ = process.wait_timeout([relay_child], 5s)
        }
      }
    }
    assert contains_log(relay_log, f"relay listening=127.0.0.1:{RELAY_PORT}", 10000)?, relay_log.read_text() ?? ""
    let daemon_child = spawn run $daemon_exe @daemon_args > $daemon_log 2>> $daemon_log ?
    var daemon_running = true
    defer {
      if daemon_running {
        let _ = process.kill(daemon_child.pid, signal: "SIGTERM")
        let waited = process.wait_timeout([daemon_child], 5s) ?? null
        if waited == null {
          let _ = process.kill(daemon_child.pid, signal: "SIGKILL")
          let _ = process.wait_timeout([daemon_child], 5s)
        }
      }
    }
    assert contains_log(daemon_log, "transport=relay", 10000)?, daemon_log.read_text() ?? ""
    let bound = contains_log(fp"{state}/adapter-beta.state", "relay_connects=1\n", 10000)?
    let adapter_log = fp"{state}/adapter-beta.log".read_text() ?? ""
    let adapter_state = fp"{state}/adapter-beta.state".read_text() ?? ""
    let relay_text = relay_log.read_text() ?? ""
    let daemon_text = daemon_log.read_text() ?? ""
    assert bound, f"adapter={adapter_log} state={adapter_state} relay={relay_text} daemon={daemon_text}"
    let beta_conn = client.connect_tls("127.0.0.1", RELAY_PORT, "localhost", ca, 3s)?
    defer { let _ = beta_conn.close() }
    assert client.bind(beta_conn, "beta", beta_grant, 3s)? == "beta"
    client.send_payload(beta_conn, "beta", "alpha", bytes.from_text("to-daemon"), 3s)
    let delivered = upstream.recv_from(3s)?
    assert delivered.data == bytes.from_text("to-daemon") and delivered.port == 51830
    let _ = upstream.send_to(bytes.from_text("from-daemon"), "127.0.0.1", 51830)?
    let returned = client.recv_deliver(beta_conn, 3s)?
    assert returned.from == "alpha" and returned.to == "beta" and returned.payload == bytes.from_text("from-daemon")
    client.send_payload(beta_conn, "beta", "missing", bytes.from_text("not-delivered"), 3s)
    let rejected = client.recv_frame(beta_conn, 3s)?
    assert rejected.kind == .Rejected
    let sync_log = daemon_log.read_text()?
    assert "daemon-event kind=sync tick=1 outcome=error" in sync_log
    assert "controller connect failed: net.connect: 192.0.2.1:1" in sync_log
    daemon_stop.write("stop", mode: 0o600)
    if let finished = process.wait_timeout([daemon_child], 10s)? {
      daemon_running = false
      assert (finished.status.exit_code() ?? -1) == 0
    } else { assert false, daemon_log.read_text() ?? "" }
    relay_stop.write("stop", mode: 0o600)
    if let finished = process.wait_timeout([relay_child], 10s)? {
      relay_running = false
      assert (finished.status.exit_code() ?? -1) == 0
    } else { assert false, relay_log.read_text() ?? "" }
    let summary = relay_log.read_text()?
    assert "relay frame kind=Bind device=alpha" in summary, summary
    assert " binds=2 " in summary and " rejections=1 " in summary and " forwarded_frames=2 " in summary and " backpressure=0\n" in summary, summary
  }
  Ok(())
}

test daemon_relay_loopback_parity { |ctx| {
  let adapter_opt = e"XNET_TEST_ADAPTER_BIN" ?? null
  let daemon = e"XNET_TEST_DAEMON_BIN" ?? null
  let server = e"XNET_TEST_RELAY_BIN" ?? null
  if adapter_opt == null and (daemon != null or server != null) {
    fail "XNET_TEST_ADAPTER_BIN is required with daemon or relay override"
  }
  guard let adapter = adapter_opt else { test.skip("real adapter binary not supplied"); return }
  run_case(ctx, adapter, null, null, "interpreted")
  if daemon != null or server != null {
    guard let d = daemon else { fail "XNET_TEST_DAEMON_BIN is required with relay override" }
    guard let r = server else { fail "XNET_TEST_RELAY_BIN is required with daemon override" }
    run_case(ctx, adapter, d, r, "hybrid")
  }
} }
