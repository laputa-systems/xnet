##! Process-level tests for the XSH adapter loop over real loopback sockets:
##! direct UDP forwarding with source checks and path-file mode changes, state
##! counters and HUP dumps, SIGTERM exit, and relay mode over the real TLS
##! relay service including relay restart recovery with the same grant.

use bytes
use contracts.relay as relay
use contracts.wire as wire
use io
use json
use net
use path
use process
use relay.client as client
use relay.frames as frames
use time

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}

type LoopChild = {pid: Int, log: Path}

proc free_ports(count: Int) -> Result[List[Int], Error] {
  var sockets: List[UdpSocket] = []
  var ports: List[Int] = []
  for _ in range(count) {
    let bound = net.udp_bind("127.0.0.1", 0)?
    sockets = [@sockets, bound]
    ports = [@ports, bound.port]
  }
  for bound in sockets { let _ = bound.close() }
  Ok(ports)
}

proc alive(pid: Int) -> Bool {
  match process.list() {
    Ok(listed) => {
      for entry in listed {
        if entry.pid == pid {
          if entry.status == "Z" or entry.status == "X" { return false }
          return true
        }
      }
    }
    Err(_) => ()
  }
  false
}

proc stop_child(pid: Int) {
  let _ = process.kill(pid, signal: "SIGTERM")
  var attempts = 0
  var running = alive(pid)
  while running and attempts < 150 {
    let _ = time.sleep(time.millis(20))? 
    attempts += 1
    running = alive(pid)
  }
  if running { let _ = process.kill(pid, signal: "SIGKILL") }
}

proc module_path() -> Result[Str, Error] {
  let src = path.absolute(p"src")?
  Ok(src.display())
}

proc spawn_loop(ctx: TestCtx, dir: Path, tokens: List[Str], log_name: Str) -> Result[LoopChild, Error] {
  let log = fp"{dir}/{log_name}"
  let script = path.absolute(p"src/adapter/loop.xsh")?
  var argv: List[Str] = ["xsh", script.display()]
  for token in tokens { argv = [@argv, token] }
  let command = process.command_argv(
    ctx.xsh_bin.display(), argv,
    env: {XSH_MODULE_PATH: module_path()?},
    detach: true, stdout: log, stderr: log,
  )
  let child = process.spawn(command)?
  Ok(LoopChild(pid: child.pid, log:))
}

proc spawn_relay(ctx: TestCtx, dir: Path, config_path: Path, stop_path: Path, log_name: Str) -> Result[LoopChild, Error] {
  let log = fp"{dir}/{log_name}"
  let script = path.absolute(p"src/relay/relay.xsh")?
  let command = process.command_argv(
    ctx.xsh_bin.display(),
    ["xsh", script.display(), "--config", config_path.display(), "--stop-file", stop_path.display()],
    env: {XSH_MODULE_PATH: module_path()?},
    detach: true, stdout: log, stderr: log,
  )
  let child = process.spawn(command)?
  Ok(LoopChild(pid: child.pid, log:))
}

proc wait_file(target: Path, timeout_ms: Int) -> Bool {
  var waited = 0
  while waited < timeout_ms {
    match target.kind() {
      Ok(found) => {
        if found == "file" { return true }
      }
      Err(_) => ()
    }
    let _ = time.sleep(time.millis(10))? 
    waited += 10
  }
  false
}

proc wait_log(target: Path, needle: Str, timeout_ms: Int) -> Bool {
  var waited = 0
  while waited < timeout_ms {
    let text = (target.read_text()) ?? ""
    if text.find(needle) != null { return true }
    let _ = time.sleep(time.millis(20))? 
    waited += 20
  }
  false
}

proc state_text(target: Path) -> Str {
  (target.read_text()) ?? ""
}

proc state_field(text: Str, key: Str) -> Str {
  for line in text.split("\n") {
    if line.starts_with(f"{key}=") { return line[key.byte_len() + 1..line.byte_len()] }
  }
  ""
}

proc state_int(text: Str, key: Str) -> Int { state_field(text, key).parse_int() ?? -1 }

proc poll_state(pid: Int, state_path: Path, check: Str, timeout_ms: Int) -> Str {
  var waited = 0
  var text = ""
  while waited < timeout_ms {
    let _ = process.kill(pid, signal: "SIGHUP")
    let _ = time.sleep(time.millis(40))? 
    waited += 40
    text = state_text(state_path)
    if check == "bound" {
      if state_int(text, "relay_connects") >= 1 and state_int(text, "relay_frames_rx") >= 1 { return text }
    } else if check == "reconnected" {
      if state_int(text, "relay_connects") >= 2 and state_int(text, "relay_frames_rx") >= 2 { return text }
    } else if check == "direct" {
      if state_field(text, "mode") == "direct" and state_int(text, "from_wg_pkts") >= 2 { return text }
    }
  }
  text
}

proc write_owner_file(target: Path, data: Bytes) -> Result[Unit, Error] {
  target.write(data, mode: 0o600)?
  target.chmod(0o600)
}

proc grant_token(key: Bytes, device: Str, nonce_seed: Int, issued_ms: Int, expires_ms: Int) -> Result[Bytes, Error] {
  relay.issue_grant(key, "relay-a", device, bytes.from_ints([nonce_seed for _ in range(relay.NONCE_BYTES)])?, issued_ms, expires_ms)
}

test direct_loop_forwards_checks_sources_and_dumps_state { |ctx| {
  let dir = fp"{ctx.temp_root}/adapter-direct"
  dir.mkdir()?
  dir.chmod(0o700)
  let ports = free_ports(4)?
  let wg_bind = ports[0]
  let wg_upstream = ports[1]
  let underlay_bind = ports[2]
  let peer = ports[3]
  let state_path = fp"{dir}/adapter-beta.state"
  let path_file = fp"{dir}/path-beta.conf"
  let peer_text = f"127.0.0.1:{peer}"
  write_owner_file(path_file, bytes.from_text(f"mode=direct peer={peer_text}\n"))?
  let tokens: List[Str] = [
    "xnet-adapter",
    "--wg-bind", f"127.0.0.1:{wg_bind}",
    "--wg-upstream", f"127.0.0.1:{wg_upstream}",
    "--underlay-bind", f"127.0.0.1:{underlay_bind}",
    "--underlay-peer", peer_text,
    "--state", state_path.display(),
    "--path-file", path_file.display(),
  ]
  let child = spawn_loop(ctx, dir, tokens, "adapter.log")?
  defer { stop_child(child.pid) }
  assert wait_file(state_path, 3000)
  let initial = state_text(state_path)
  assert state_field(initial, "mode") == "direct"
  assert state_field(initial, "peer") == peer_text
  assert state_int(initial, "from_wg_pkts") == 0

  let up = net.udp_bind("127.0.0.1", wg_upstream)?
  let peer_sock = net.udp_bind("127.0.0.1", peer)?
  defer {
    let _ = up.close()
    let _ = peer_sock.close()
  }
  let _ = peer_sock.send_to(bytes.from_text("underlay-to-wg"), "127.0.0.1", underlay_bind)?
  let got_wg = up.recv_from(time.millis(2000))?
  assert (got_wg.data.utf8() ?? "") == "underlay-to-wg"
  assert got_wg.host == "127.0.0.1" and got_wg.port == wg_bind
  let _ = up.send_to(bytes.from_text("wg-to-underlay"), "127.0.0.1", wg_bind)?
  let got_peer = peer_sock.recv_from(time.millis(2000))?
  assert (got_peer.data.utf8() ?? "") == "wg-to-underlay"
  assert got_peer.host == "127.0.0.1" and got_peer.port == underlay_bind

  let stray = net.udp_bind("127.0.0.1", 0)?
  defer { let _ = stray.close() }
  let _ = stray.send_to(bytes.from_text("stray"), "127.0.0.1", underlay_bind)?
  assert up.recv_from(time.millis(250)) is Err(NetError.Timeout {..})

  write_owner_file(path_file, bytes.from_text("mode=none\n"))?
  let _ = time.sleep(time.millis(300))? 
  let _ = peer_sock.send_to(bytes.from_text("blocked"), "127.0.0.1", underlay_bind)?
  assert up.recv_from(time.millis(250)) is Err(NetError.Timeout {..})

  write_owner_file(path_file, bytes.from_text(f"mode=direct peer={peer_text}\n"))?
  let _ = time.sleep(time.millis(300))? 
  let _ = up.send_to(bytes.from_text("wg-again"), "127.0.0.1", wg_bind)?
  let got_again = peer_sock.recv_from(time.millis(2000))?
  assert (got_again.data.utf8() ?? "") == "wg-again"

  let snap = poll_state(child.pid, state_path, "direct", 3000)
  assert state_field(snap, "mode") == "direct"
  assert state_field(snap, "peer") == peer_text
  assert state_int(snap, "from_wg_pkts") == 2
  assert state_int(snap, "from_wg_bytes") == 22
  assert state_int(snap, "from_underlay_pkts") == 1
  assert state_int(snap, "from_underlay_bytes") == 14
  assert state_int(snap, "drops") == 2
  assert state_int(snap, "relay_frames_tx") == 0 and state_int(snap, "relay_frames_rx") == 0

  stop_child(child.pid)
  assert !alive(child.pid)
  assert state_text(state_path).find("mode=direct") != null
}}

test relay_loop_round_trip_and_relay_restart { |ctx| {
  let dir = fp"{ctx.temp_root}/adapter-relay"
  dir.mkdir()?
  dir.chmod(0o700)
  let ports = free_ports(4)?
  let relay_port = ports[0]
  let wg_bind = ports[1]
  let underlay_bind = ports[2]
  let wg_upstream = ports[3]
  let fixture = path.absolute(p"tests/relay/fixtures")?
  let ca_path = fp"{fixture}/ca.pem"
  let server_pem = fp"{dir}/server.pem"
  let server_key = fp"{dir}/server.key"
  server_pem.write(fp"{fixture}/server.pem".read_bytes()?, mode: 0o600)?
  server_pem.chmod(0o600)
  server_key.write(fp"{fixture}/server.key".read_bytes()?, mode: 0o600)?
  server_key.chmod(0o600)
  let grant_key = bytes.from_ints([9 for _ in range(32)])?
  let now_ms = time.now()
  let issued_ms = now_ms - 30000
  let expires_ms = now_ms + 3500000
  let beta_grant = grant_token(grant_key, "beta", 2, issued_ms, expires_ms)?
  let alpha_grant = grant_token(grant_key, "alpha", 1, issued_ms, expires_ms)?
  let grant_path = fp"{dir}/relay.grant"
  write_owner_file(grant_path, beta_grant)?
  let relay_config = fp"{dir}/relay.json"
  let relay_stop = fp"{dir}/relay.stop"
  let config_text = "{\n"
    + "  \"relay\": \"relay-a\",\n"
    + "  \"listen_host\": \"127.0.0.1\",\n"
    + f"  \"listen_port\": {relay_port},\n"
    + f"  \"cert_chain\": \"{server_pem.display()}\",\n"
    + f"  \"key\": \"{server_key.display()}\",\n"
    + f"  \"grant_key\": \"{grant_key.base64()}\",\n"
    + "  \"quota_capacity\": 100000000,\n"
    + "  \"quota_per_second\": 100000000,\n"
    + "  \"binding_ms\": 600000,\n"
    + "  \"endpoints\": {\"alpha\": \"192.0.2.10:51820\", \"beta\": \"192.0.2.11:51821\"}\n"
    + "}\n"
  write_owner_file(relay_config, bytes.from_text(config_text))?
  let relay = spawn_relay(ctx, dir, relay_config, relay_stop, "relay-1.log")?
  defer { stop_child(relay.pid) }
  assert wait_log(relay.log, f"relay listening=127.0.0.1:{relay_port}", 4000)

  let state_path = fp"{dir}/adapter-beta.state"
  let tokens: List[Str] = [
    "xnet-adapter",
    "--wg-bind", f"127.0.0.1:{wg_bind}",
    "--wg-upstream", f"127.0.0.1:{wg_upstream}",
    "--underlay-bind", f"127.0.0.1:{underlay_bind}",
    "--peer-device", "alpha",
    "--relay", f"127.0.0.1:{relay_port}",
    "--relay-ca", ca_path.display(),
    "--relay-name", "localhost",
    "--relay-device", "beta",
    "--grant-file", grant_path.display(),
    "--mode", "relay",
    "--state", state_path.display(),
  ]
  let adapter = spawn_loop(ctx, dir, tokens, "adapter.log")?
  defer { stop_child(adapter.pid) }
  assert wait_file(state_path, 3000)
  let bound = poll_state(adapter.pid, state_path, "bound", 5000)
  assert state_int(bound, "relay_connects") == 1
  assert state_field(bound, "mode") == "relay"
  assert state_int(bound, "relay_errors") == 0
  assert state_int(bound, "relay_frames_tx") == 1

  let up = net.udp_bind("127.0.0.1", wg_upstream)?
  defer { let _ = up.close() }
  let alpha_conn = client.connect_tls("127.0.0.1", relay_port, "localhost", ca_path, 4000ms)?
  defer { let _ = alpha_conn.close() }
  assert client.bind(alpha_conn, "alpha", alpha_grant, 4000ms)? == "alpha"

  client.send_payload(alpha_conn, "alpha", "beta", bytes.from_text("deliver-one"), 4000ms)?
  let delivered = up.recv_from(time.millis(3000))?
  assert (delivered.data.utf8() ?? "") == "deliver-one"
  assert delivered.host == "127.0.0.1" and delivered.port == wg_bind

  let _ = up.send_to(bytes.from_text("send-one"), "127.0.0.1", wg_bind)?
  let got = client.recv_deliver(alpha_conn, 4000ms)?
  assert got.from == "beta" and got.to == "alpha"
  assert (got.payload.utf8() ?? "") == "send-one"

  let after_one = poll_state(adapter.pid, state_path, "bound", 3000)
  assert state_int(after_one, "from_wg_pkts") == 1
  assert state_int(after_one, "from_wg_bytes") == 8
  assert state_int(after_one, "from_underlay_pkts") == 1
  assert state_int(after_one, "from_underlay_bytes") == 11
  assert state_int(after_one, "relay_frames_tx") == 2
  assert state_int(after_one, "relay_frames_rx") == 2
  assert state_int(after_one, "drops") == 0
  assert state_int(after_one, "relay_errors") == 0

  # Relay restart: the relay forgets its in-memory binding and nonce tables, so
  # the same unexpired grant is accepted again and the adapter reconnects and
  # rebinds without a new controller sync.
  write_owner_file(relay_stop, bytes.from_text("stop\n"))?
  var relay_wait = 0
  while alive(relay.pid) and relay_wait < 3000 {
    let _ = time.sleep(time.millis(20))? 
    relay_wait += 20
  }
  assert !alive(relay.pid)
  let _ = alpha_conn.close()
  let _ = relay_stop.remove(missing_ok: true)
  let relay2 = spawn_relay(ctx, dir, relay_config, relay_stop, "relay-2.log")?
  defer { stop_child(relay2.pid) }
  assert wait_log(relay2.log, f"relay listening=127.0.0.1:{relay_port}", 4000)

  let reconnected = poll_state(adapter.pid, state_path, "reconnected", 8000)
  assert state_int(reconnected, "relay_connects") == 2
  assert state_int(reconnected, "relay_errors") >= 1
  assert state_field(reconnected, "mode") == "relay"

  let alpha_again = client.connect_tls("127.0.0.1", relay_port, "localhost", ca_path, 4000ms)?
  defer { let _ = alpha_again.close() }
  assert client.bind(alpha_again, "alpha", alpha_grant, 4000ms)? == "alpha"
  client.send_payload(alpha_again, "alpha", "beta", bytes.from_text("deliver-two"), 4000ms)?
  let delivered_two = up.recv_from(time.millis(3000))?
  assert (delivered_two.data.utf8() ?? "") == "deliver-two"
  let _ = up.send_to(bytes.from_text("send-two"), "127.0.0.1", wg_bind)?
  let got_two = client.recv_deliver(alpha_again, 4000ms)?
  assert (got_two.payload.utf8() ?? "") == "send-two"

  let final_state = poll_state(adapter.pid, state_path, "reconnected", 3000)
  assert state_int(final_state, "from_wg_pkts") == 2
  assert state_int(final_state, "from_underlay_pkts") == 2
  assert state_int(final_state, "relay_connects") == 2
  assert state_int(final_state, "drops") == 0
  stop_child(adapter.pid)
  assert !alive(adapter.pid)
}}
