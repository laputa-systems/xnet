##! N6-F-UNIT-002 consumer fixture harness: stats telemetry and Laputa
##! generation rollback (lab-only).
##!
##! Runs in the pinned Alpine container with --network none as root and builds
##! four network namespaces (hub, alpha, beta, svc) behind a bridge. A real
##! controller and TLS relay run in svc; alpha and beta enroll and refresh SDK
##! state. Then:
##!
##!  * stats fixture: a stats-style producer on alpha uploads STB2-style
##!    binary batches over an xnet SDK named stream to a collector on beta;
##!    checks delivery counts/bytes, the configured upload cap refusal, a
##!    rollback of the collector config generation (gen 2 -> gen 1) with a
##!    fresh session and matching ack, a nonconforming oversized backlog
##!    measured against the SDK bounded backpressure windows, and zero
##!    plaintext on the direct underlay capture (with a plaintext control
##!    marker visible in a second capture);
##!  * laputa generation fixture: the installed activation record model
##!    (integrations/n6/generation_record.xsh, laputa docs/INSTALLER.md) is
##!    driven through activate -> confirm -> rollback -> boot -> confirm while
##!    the xnet SDK service runs from the selected generation directory, and
##!    the service is verified restored after the rollback.
##!
##! This is NOT an installed Laputa VM run: the stage-2a/2b receipts are the
##! installed-VM evidence and the exact VM rollback ask is recorded in
##! docs/n6-consumer-fixtures.md. Receipt: $XNET_RECEIPT_DIR/n6-consumers.txt.

use bytes
use contracts.error as xerr
use env
use fs
use hash
use io
use process
use time

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type PcapSummary = {valid: Bool, packets: Int, bytes: Int, detail: Str}

var receipt_lines: List[Str] = []
var pass_count = 0
var fail_count = 0
var setup_count = 0
var child_pids: List[Int] = []
var root_text = "/xnet"
var xsh_bin = "/xsh"
var receipt_dir = "/out"
var image_id = "unknown"
var commit = "unknown"
var source_commit = "unknown"

proc log_line(text: Str) {
  print $text
  let _ = io.flush_stdout()
  receipt_lines += [text]
}

proc check(id: Str, ok: Bool, detail: Str) {
  if ok {
    pass_count += 1
    log_line(f"PASS: {id} {detail}")
  } else {
    fail_count += 1
    log_line(f"FAIL: {id} {detail}")
  }
}

proc setup_check(id: Str, ok: Bool, detail: Str) {
  if ok {
    setup_count += 1
    log_line(f"SETUP: {id} {detail}")
  } else {
    fail_count += 1
    log_line(f"FAIL: {id} {detail}")
  }
}

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => ()
    Err(_) => ()
  }
}

proc pid_alive(pid: Int) -> Bool {
  if pid <= 0 { return false }
  match fp"/proc/{pid}".kind() {
    Ok(kind) => kind != null
    Err(_) => false
  }
}

proc read_text_opt(path_text: Str) -> Str {
  var text = ""
  match fp"{path_text}".kind() {
    Ok(kind) => {
      if kind == "file" {
        match fp"{path_text}".read_text() {
          Ok(value) => { text = value }
          Err(_) => ()
        }
      }
    }
    Err(_) => ()
  }
  text
}

proc write_text(path_text: Str, content: Str, mode: Int) -> Bool {
  match fp"{path_text}".write(content, mode: mode) {
    Ok(_) => true
    Err(problem) => {
      log_line(f"write {path_text} failed: {problem.message}")
      false
    }
  }
}

proc wait_path(path_text: Str, timeout_ms: Int) -> Bool {
  let start = time.monotonic()?
  var found = false
  var waiting = true
  while waiting {
    let kind = match fp"{path_text}".kind() {
      Ok(value) => value
      Err(_) => null
    }
    if kind != null {
      found = true
      waiting = false
    } else if (time.monotonic()? - start) / 1000000 >= timeout_ms {
      waiting = false
    } else {
      sleep_ms(10)
    }
  }
  found
}

proc wait_text(path_text: Str, needle: Str, timeout_ms: Int) -> Bool {
  let start = time.monotonic()?
  var found = false
  var waiting = true
  while waiting {
    if read_text_opt(path_text).find(needle) != null {
      found = true
      waiting = false
    } else if (time.monotonic()? - start) / 1000000 >= timeout_ms {
      waiting = false
    } else {
      sleep_ms(20)
    }
  }
  found
}

proc run_capture_argv(argv: List[Str], timeout_ms: Int) -> ProcOut {
  let command = process.command_argv(
    argv[0], argv, cwd: fp"{root_text}", timeout: time.millis(timeout_ms),
  )
  match process.capture(command) {
    Ok(result) => {
      let out = match result.stdout.utf8() {
        Ok(value) => value
        Err(_) => ""
      }
      let err = match result.stderr.utf8() {
        Ok(value) => value
        Err(_) => ""
      }
      let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
      ProcOut(exit: code, stdout: out, stderr: err)
    }
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message)
  }
}

proc sh_capture(script: Str, timeout_ms: Int) -> ProcOut {
  run_capture_argv(["/bin/sh", "-c", script], timeout_ms)
}

proc spawn_shell(script: Str, log_path: Str) -> Int {
  let _ = fp"{log_path}".write("", mode: 0o600)
  let command = process.command_argv(
    "/bin/sh", ["sh", "-c", script], cwd: fp"{root_text}",
    env: {XSH_MODULE_PATH: f"{root_text}/src:{root_text}"},
    detach: true, new_session: true, ignore_hup: true,
    stdout: fp"{log_path}", stderr: fp"{log_path}", stdout_append: true, stderr_append: true,
  )
  match process.spawn(command) {
    Ok(child) => {
      child_pids += [child.pid]
      child.pid
    }
    Err(problem) => {
      log_line(f"spawn failed: {problem.message}")
      -1
    }
  }
}

proc stop_pid(pid: Int) {
  if pid <= 0 or !pid_alive(pid) { return }
  let _ = process.kill_group(pid, signal: "SIGTERM")
  let _ = process.kill(pid, signal: "SIGTERM")
  var attempts = 0
  while pid_alive(pid) and attempts < 30 {
    sleep_ms(100)
    attempts += 1
  }
  if pid_alive(pid) {
    let _ = process.kill_group(pid, signal: "SIGKILL")
    let _ = process.kill(pid, signal: "SIGKILL")
    sleep_ms(100)
  }
}

pure field(text: Str, key: Str) -> Str {
  var found = ""
  for line in text.split("\n") {
    for token in line.split(" ") {
      if let at = token.find("=") {
        if token[0..at] == key {
          found = token[at + 1..token.byte_len()]
        }
      }
    }
  }
  found
}

pure field_int(text: Str, key: Str, fallback: Int) -> Int {
  let value = field(text, key)
  value.parse_int() ?? fallback
}

pure field_present(text: Str, key: Str) -> Bool {
  !field(text, key).is_empty()
}

pure field_bounded(text: Str, key: Str, limit: Int) -> Bool {
  let raw = field(text, key)
  if raw.is_empty() { return false }
  let value = raw.parse_int() ?? -1
  value >= 0 and value <= limit
}

pure field_positive_bounded(text: Str, key: Str, limit: Int) -> Bool {
  let raw = field(text, key)
  if raw.is_empty() { return false }
  let value = raw.parse_int() ?? -1
  value > 0 and value <= limit
}

pure fields_line(text: Str, keys: List[Str]) -> Str {
  var parts: List[Str] = []
  for key in keys {
    parts += [key + "=" + field(text, key)]
  }
  parts.join(" ")
}

proc pcap_summary(path_text: Str) -> Result[PcapSummary, Error] {
  let raw = match fp"{path_text}".read_bytes() {
    Ok(value) => value
    Err(problem) => {
      return Ok(PcapSummary(valid: false, packets: 0, bytes: 0, detail: f"read-error:{problem.message}"))
    }
  }
  if raw.len() < 24 {
    return Ok(PcapSummary(valid: false, packets: 0, bytes: 0, detail: f"short-header:{raw.len()}"))
  }
  let magic_le = bytes.unpack_le(raw, 4, 0)?
  let magic_be = bytes.unpack_be(raw, 4, 0)?
  var little = true
  var magic_ok = false
  if magic_le == 2712847316 or magic_le == 2712812621 {
    little = true
    magic_ok = true
  } else if magic_be == 2712847316 or magic_be == 2712812621 {
    little = false
    magic_ok = true
  }
  if !magic_ok {
    return Ok(PcapSummary(valid: false, packets: 0, bytes: 0, detail: "bad-magic"))
  }
  var offset = 24
  var packets = 0
  var captured = 0
  while offset + 16 <= raw.len() {
    let incl_len = if little {
      bytes.unpack_le(raw, 4, offset + 8)?
    } else {
      bytes.unpack_be(raw, 4, offset + 8)?
    }
    if incl_len < 0 or incl_len > 16777216 {
      return Ok(PcapSummary(valid: false, packets: packets, bytes: captured, detail: f"bad-incl-len:{incl_len}"))
    }
    if offset + 16 + incl_len > raw.len() {
      return Ok(PcapSummary(valid: false, packets: packets, bytes: captured, detail: f"truncated-at:{offset}"))
    }
    packets += 1
    captured += incl_len
    offset += 16 + incl_len
  }
  if offset != raw.len() {
    return Ok(PcapSummary(valid: false, packets: packets, bytes: captured, detail: f"trailing-bytes:{raw.len() - offset}"))
  }
  Ok(PcapSummary(valid: true, packets: packets, bytes: captured, detail: f"packets={packets} captured_bytes={captured} file_bytes={raw.len()}"))
}

proc bytes_contains(path_text: Str, needle: Str) -> Bool {
  match fp"{path_text}".read_bytes() {
    Ok(raw) => raw.find(bytes.from_text(needle)) != null
    Err(_) => false
  }
}

proc sdk_inner(tail: Str) -> Str {
  f"echo uid=$(id -u) >&2; cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src:{root_text} {xsh_bin} {tail}"
}

proc spawn_sdk_bg(ns: Str, tail: Str, log_path: Str) -> Int {
  let inner = sdk_inner(tail)
  let script = f"exec ip netns exec {ns} su -s /bin/sh nobody -c '{inner}'"
  spawn_shell(script, log_path)
}

proc run_sdk_capture(ns: Str, tail: Str, timeout_ms: Int) -> ProcOut {
  let inner = sdk_inner(tail)
  return sh_capture(f"exec ip netns exec {ns} su -s /bin/sh nobody -c '{inner}'", timeout_ms)
}

proc start_capture(ns: Str, iface: Str, pcap: Str, filter: Str, log_path: Str) -> Result[Int] {
  let script = f"exec ip netns exec {ns} tcpdump -i {iface} -nn -U -w {pcap} {filter}"
  let pid = spawn_shell(script, log_path)
  let _ = wait_text(log_path, "listening on", 3000)
  if !pid_alive(pid) { fail f"tcpdump capture did not stay running: {log_path}" }
  Ok(pid)
}

proc wait_summary(path_text: Str, needle: Str, timeout_ms: Int) -> Bool {
  wait_text(path_text, needle, timeout_ms)
}

proc upload_once(ns: Str, agent_path: Str, peer_addr: Str, name: Str, port: Int, socket_path: Str, ready: Str, log_path: Str, connect_log: Str) -> Int {
  return spawn_sdk_bg(ns, f"{root_text}/src/sdk/sdk.xsh connect --agent {agent_path} --peer beta --name {name} --peer-addr {peer_addr} --transport direct --socket {socket_path} --once --ready-file {ready} --max-ms 12000 --handshake-timeout-ms 3000", connect_log)
}

proc count_lines(path_text: Str) -> Int {
  let text = read_text_opt(path_text).trim()
  if text.is_empty() { return 0 }
  text.split("\n").len()
}

proc run_all() -> Result[Unit, Error] {
  root_text = env.get("XNET_ROOT") ?? "/xnet"
  xsh_bin = env.get("XNET_XSH") ?? "/xsh"
  receipt_dir = env.get("XNET_RECEIPT_DIR") ?? "/out"
  image_id = env.get("XNET_IMAGE_ID") ?? "unknown"
  commit = env.get("XNET_COMMIT") ?? "unknown"
  source_commit = env.get("XNET_SOURCE_COMMIT") ?? "unknown"

  let mk = sh_capture("mktemp -d /tmp/xnet-consumers.XXXXXX", 5000)
  if mk.exit != 0 { fail f"mktemp failed: {mk.stderr}" }
  let work = mk.stdout.trim()
  if work.is_empty() { fail "mktemp returned no path" }

  let work_env = sh_capture(f"uname -srm; cat /etc/alpine-release 2>/dev/null || printf unknown; sha256sum {xsh_bin} | cut -d' ' -f1; id -u", 5000)
  log_line("== environment ==")
  log_line(f"fixture=stats+lupata-generation fixture-kind=container-netns lab-only=yes")
  log_line(f"xnet-commit={commit} source-commit={source_commit} image-id={image_id}")
  for line in work_env.stdout.split("\n") {
    if !line.trim().is_empty() { log_line(f"env: {line.trim()}") }
  }
  log_line("mode: lab-only, container --network none, SDK/app processes run as uid 65534 with no capabilities; boxes fixture is separate (integrations/n6/boxes-run.xsh)")

  let dirs_script = f"set -eu; mkdir -p {work}/certs {work}/svc {work}/logs {work}/cap {work}/invites {work}/alpha {work}/beta {work}/configs {work}/laputa; "
  let dirs2 = "set -eu; for d in run-stats1 run-stats2 run-stats-raw run-laputa1 run-laputa2; do mkdir -p " + f"{work}/$d; chown 65534:65534 {work}/$d; chmod 700 {work}/$d; done; " +
    f"chmod 755 {work} {work}/certs {work}/invites {work}/configs; chmod 700 {work}/svc {work}/logs {work}/cap {work}/laputa; " +
    f"chown 65534:65534 {work}/alpha {work}/beta {work}/configs; chmod 700 {work}/alpha {work}/beta"
  let dirs = sh_capture(dirs_script + dirs2, 10000)
  if dirs.exit != 0 { fail f"work dir setup failed: {dirs.stderr}" }

  let topology_script = "set -eu; " +
    "ip netns add hub; ip netns add alpha; ip netns add beta; ip netns add svc; " +
    "for ns in hub alpha beta svc; do ip -n $ns link set lo up; done; " +
    "ip -n hub link add br0 type bridge; ip -n hub link set br0 type bridge stp_state 0 forward_delay 0; ip -n hub link set br0 up; " +
    "ip link add v1a type veth peer name v1b; ip link set v1a netns hub; ip link set v1b netns alpha; ip -n hub link set v1a name p-a; ip -n alpha link set v1b name eth0; ip -n hub link set p-a master br0 up; ip -n alpha addr add 10.99.1.1/24 dev eth0; ip -n alpha link set eth0 up; " +
    "ip link add v2a type veth peer name v2b; ip link set v2a netns hub; ip link set v2b netns beta; ip -n hub link set v2a name p-b; ip -n beta link set v2b name eth0; ip -n hub link set p-b master br0 up; ip -n beta addr add 10.99.1.2/24 dev eth0; ip -n beta link set eth0 up; " +
    "ip link add v3a type veth peer name v3b; ip link set v3a netns hub; ip link set v3b netns svc; ip -n hub link set v3a name p-s; ip -n svc link set v3b name eth0; ip -n hub link set p-s master br0 up; ip -n svc addr add 10.99.1.3/24 dev eth0; ip -n svc link set eth0 up"
  let topology = sh_capture(topology_script, 15000)
  setup_check("topology", topology.exit == 0, f"bridge hub alpha=10.99.1.1 beta=10.99.1.2 svc=10.99.1.3 error={topology.stderr.trim()}")
  if topology.exit != 0 { fail "topology setup failed" }

  let certs = f"{work}/certs"
  let cert_script = "set -eu; cd " + certs + "; " +
    "openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 365 -subj /CN=xnet-n6-consumers-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1; " +
    "gen_leaf() { name=$1; openssl req -newkey rsa:2048 -nodes -keyout srv-$name.key -out $name.csr -subj /CN=$name >/dev/null 2>&1; printf 'basicConstraints=CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:%s\\n' $name > $name.ext; openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out chain-$name.pem -days 30 -extfile $name.ext >/dev/null 2>&1; rm -f $name.csr $name.ext; }; " +
    "gen_leaf ctrl; gen_leaf relay-a; chmod 644 ca.pem chain-ctrl.pem chain-relay-a.pem; chmod 600 ca.key srv-ctrl.key srv-relay-a.key"
  let certs_out = sh_capture(cert_script, 30000)
  setup_check("tls_certs", certs_out.exit == 0, f"ca=ca.pem leaves=ctrl,relay-a error={certs_out.stderr.trim()}")
  if certs_out.exit != 0 { fail "certificate generation failed" }
  let ca_sha = sh_capture(f"openssl dgst -sha256 -binary {certs}/ca.pem | openssl base64 -A", 5000).stdout.trim()

  let grant_key_bytes = hash.sha256(bytes.from_text("xnet-n6-consumers-grant-key")).base64().base64_decode()?
  let grant_key_b64 = grant_key_bytes.base64()

  let controller_json = "{\n" +
    "  \"name\": \"ctrl\",\n" +
    "  \"listen_host\": \"0.0.0.0\",\n" +
    "  \"listen_port\": 8443,\n" +
    "  \"advertise_address\": \"10.99.1.3\",\n" +
    "  \"advertise_port\": 8443,\n" +
    f"  \"cert_chain\": \"{certs}/chain-ctrl.pem\",\n" +
    f"  \"key\": \"{certs}/srv-ctrl.key\",\n" +
    f"  \"ca_file\": \"{certs}/ca.pem\",\n" +
    f"  \"state_db\": \"{work}/svc/registry.sqlite\",\n" +
    "  \"lease_ms\": 600000,\n" +
    "  \"relay_name\": \"relay-a\",\n" +
    "  \"relay_address\": \"10.99.1.3\",\n" +
    "  \"relay_port\": 9443,\n" +
    f"  \"relay_ca_file\": \"{certs}/ca.pem\",\n" +
    f"  \"relay_key\": \"{grant_key_b64}\"\n" +
    "}\n"
  if !write_text(f"{work}/svc/controller.json", controller_json, 0o600) { fail "write controller config failed" }
  let relay_json = "{\n" +
    "  \"relay\": \"relay-a\",\n" +
    "  \"listen_host\": \"0.0.0.0\",\n" +
    "  \"listen_port\": 9443,\n" +
    f"  \"cert_chain\": \"{certs}/chain-relay-a.pem\",\n" +
    f"  \"key\": \"{certs}/srv-relay-a.key\",\n" +
    f"  \"grant_key\": \"{grant_key_b64}\",\n" +
    "  \"quota_capacity\": 100000000,\n" +
    "  \"quota_per_second\": 100000000,\n" +
    "  \"binding_ms\": 600000,\n" +
    "  \"endpoints\": {\"alpha\": \"10.99.1.1:51820\", \"beta\": \"10.99.1.2:51820\"}\n" +
    "}\n"
  if !write_text(f"{work}/svc/relay.json", relay_json, 0o600) { fail "write relay config failed" }

  let _ = sh_capture(f"cp {certs}/ca.pem {work}/alpha/ca.pem; cp {certs}/ca.pem {work}/beta/ca.pem; chown 65534:65534 {work}/alpha/ca.pem {work}/beta/ca.pem; chmod 600 {work}/alpha/ca.pem {work}/beta/ca.pem", 5000)
  let alpha_agent = f"{work}/alpha/agent.json"
  let beta_agent = f"{work}/beta/agent.json"
  let agent_json = "{\n" +
    f"  \"device\": DEVICE,\n" +
    "  \"interface\": \"wg0\",\n" +
    "  \"listen_port\": 51820,\n" +
    "  \"wg_private_key\": \"\",\n" +
    "  \"control_seed\": \"\",\n" +
    "  \"controller\": {\n" +
    "    \"address\": \"10.99.1.3\",\n" +
    "    \"port\": 8443,\n" +
    "    \"server_name\": \"ctrl\",\n" +
    f"    \"ca_file\": \"{certs}/ca.pem\",\n" +
    f"    \"ca_sha256\": \"{ca_sha}\"\n" +
    "  },\n" +
    "  \"adapter_binary\": \"/usr/lib/xnet/xnet-adapter\",\n" +
    f"  \"state_dir\": \"{work}/alpha/state\",\n" +
    "  \"wg_bind_base\": 51830,\n" +
    "  \"underlay_bind_base\": 52840,\n" +
    "  \"lease_ms\": 600000,\n" +
    "  \"underlay_peers\": {},\n" +
    f"  \"relay_ca_file\": \"{certs}/ca.pem\"\n" +
    "}\n"
  let alpha_json = agent_json.replace("DEVICE", with: "\"alpha\"").replace(f"{certs}/ca.pem", with: f"{work}/alpha/ca.pem")
  let beta_json = agent_json.replace("DEVICE", with: "\"beta\"").replace(f"{work}/alpha/state", with: f"{work}/beta/state").replace(f"{certs}/ca.pem", with: f"{work}/beta/ca.pem")
  if !write_text(alpha_agent, alpha_json, 0o600) { fail "write alpha config failed" }
  if !write_text(beta_agent, beta_json, 0o600) { fail "write beta config failed" }
  let _ = sh_capture(f"chown 65534:65534 {alpha_agent} {beta_agent}; chmod 600 {alpha_agent} {beta_agent}", 5000)

  let ctrl_pid = spawn_shell(
    f"exec ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh serve --config {work}/svc/controller.json --stop-file {work}/svc/controller.stop --ready-file {work}/svc/controller.ready",
    f"{work}/logs/controller.log",
  )
  let ctrl_ready = wait_path(f"{work}/svc/controller.ready", 8000)
  setup_check("controller_started", ctrl_ready, "ready_file=present")
  if !ctrl_ready { fail "controller did not start" }
  let relay_pid = spawn_shell(
    f"exec ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/relay/relay.xsh --config {work}/svc/relay.json --stop-file {work}/svc/relay.stop",
    f"{work}/logs/relay.log",
  )
  let relay_started = wait_text(f"{work}/logs/relay.log", "relay listening=", 8000)
  setup_check("relay_started", relay_started, "log=" + read_text_opt(f"{work}/logs/relay.log").trim())
  if !relay_started { fail "relay did not start" }

  for device in ["alpha", "beta"] {
    let agent = if device == "alpha" { alpha_agent } else { beta_agent }
    let inv_path = f"{work}/invites/{device}.inv"
    let inv = sh_capture(
      f"ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh invite --config {work}/svc/controller.json --device {device} --out {inv_path}",
      15000,
    )
    let _ = sh_capture(f"chown 65534:65534 {inv_path}; chmod 600 {inv_path}", 5000)
    setup_check(f"invite_{device}", inv.exit == 0 and inv.stdout.find("invitation id=") != null, inv.stdout.trim())
    let enroll = run_sdk_capture("alpha", f"{root_text}/src/node/agent.xsh enroll --agent {agent} --invitation {inv_path}", 25000)
    setup_check(f"enroll_{device}", enroll.exit == 0 and enroll.stdout.find(f"enrolled device={device}") != null, f"stdout={enroll.stdout.trim()} stderr={enroll.stderr.trim()}")
  }

  let policy_json = "{\n  \"rules\": [\n" +
    "    {\"id\": \"alpha-to-beta-stats-ingest\", \"sources\": [\"alpha\"], \"destinations\": [\"beta\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7010, \"last\": 7010}], \"action\": \"accept\"},\n" +
    "    {\"id\": \"alpha-to-beta-stats-backlog\", \"sources\": [\"alpha\"], \"destinations\": [\"beta\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7011, \"last\": 7011}], \"action\": \"accept\"},\n" +
    "    {\"id\": \"alpha-to-beta-laputa-stats\", \"sources\": [\"alpha\"], \"destinations\": [\"beta\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7012, \"last\": 7012}], \"action\": \"accept\"}\n" +
    "  ]\n}\n"
  if !write_text(f"{work}/policy.json", policy_json, 0o600) { fail "write policy failed" }
  let policy_set = sh_capture(
    f"ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh policy-set --config {work}/svc/controller.json --policy {work}/policy.json",
    15000,
  )
  setup_check("policy_allows_stats_ports", policy_set.exit == 0 and policy_set.stdout.find("policy rules=3 stored=true") != null, f"stdout={policy_set.stdout.trim()} stderr={policy_set.stderr.trim()}")
  let refresh_alpha = run_sdk_capture("alpha", f"{root_text}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 25000)
  check("refresh_alpha", refresh_alpha.exit == 0 and refresh_alpha.stdout.find("relay=true") != null, f"stdout={refresh_alpha.stdout.trim()} stderr={refresh_alpha.stderr.trim()}")
  let refresh_beta = run_sdk_capture("beta", f"{root_text}/src/sdk/sdk.xsh refresh --agent {beta_agent}", 25000)
  check("refresh_beta", refresh_beta.exit == 0 and refresh_beta.stdout.find("relay=true") != null, f"stdout={refresh_beta.stdout.trim()} stderr={refresh_beta.stderr.trim()}")

  let marker = f"xnet-n6-stats-plaintext-marker-{time.now()}"
  let backlog_marker = f"xnet-n6-stats-backlog-marker-{time.now()}"

  # ---- stats fixture: config generations (agent/collector config rollback) ----
  let configs = f"{work}/configs"
  let gen1_text = "generation=1\nhost=beta\nupload_interval_ms=30000\nmax_batch_bytes=65536\n"
  let gen2_text = "generation=2\nhost=beta\nupload_interval_ms=15000\nmax_batch_bytes=4096\n"
  if !write_text(f"{configs}/config-gen-1.txt", gen1_text, 0o644) { fail "write config gen 1 failed" }
  if !write_text(f"{configs}/config-gen-2.txt", gen2_text, 0o644) { fail "write config gen 2 failed" }
  let deploy = sh_capture(f"set -eu; cp {configs}/config-gen-2.txt {configs}/current; cp {configs}/config-gen-1.txt {configs}/previous; chmod 644 {configs}/current {configs}/previous", 5000)
  setup_check("config_generation_2_active", deploy.exit == 0 and read_text_opt(f"{configs}/current").find("generation=2") != null, "current=gen-2 previous=gen-1")
  let ledger = f"{work}/stats-ledger.txt"
  let _ = sh_capture(f": > {ledger}; chown 65534:65534 {ledger}; chmod 600 {ledger}", 5000)

  let run1 = f"{work}/run-stats1"
  let col1_log = f"{work}/logs/collector-gen2.log"
  let col1_cmd = f"exec ip netns exec beta su -s /bin/sh nobody -c 'cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src:{root_text} {xsh_bin} {root_text}/integrations/n6/stats_collector.xsh --config {configs}/current --ledger {ledger} --ready-file {run1}/collector.ready --stop-file {run1}/collector.stop --max-ms 30000 --max-connections 4'"
  let col1_pid = spawn_shell(col1_cmd, col1_log)
  let col1_ready = wait_path(f"{run1}/collector.ready", 6000)
  let col1_port = field_int(read_text_opt(f"{run1}/collector.ready"), "port", -1)
  check("stats_collector_gen2_ready", col1_ready and col1_port > 0 and field_int(read_text_opt(f"{run1}/collector.ready"), "generation", 0) == 2, "ready=" + read_text_opt(f"{run1}/collector.ready").trim())
  let svc1_pid = spawn_sdk_bg("beta", f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name stats-ingest --port 7010 --target 127.0.0.1:{col1_port} --listen 0.0.0.0:52870 --stop-file {run1}/service.stop --ready-file {run1}/service.ready --max-ms 30000", f"{work}/logs/service-stats1.log")
  let svc1_ready = wait_path(f"{run1}/service.ready", 6000)
  check("stats_service_gen2_ready", svc1_ready and read_text_opt(f"{run1}/service.ready").find("direct=0.0.0.0:52870") != null, "ready=" + read_text_opt(f"{run1}/service.ready").trim())
  let cap_pid = start_capture("alpha", "eth0", f"{work}/cap/direct.pcap", "udp port 52870 or udp port 52871 or udp port 52872 or udp port 52873 or udp port 52874", f"{work}/logs/cap-direct.log")?

  # Upload 1: generation 2 config, 16 samples.
  let conn1 = upload_once("alpha", alpha_agent, "10.99.1.2:52870", "stats-ingest", 7010, f"{run1}/app.sock", f"{run1}/connect.ready", f"{run1}/producer.log", f"{work}/logs/connect-stats1.log")
  let conn1_ready = wait_path(f"{run1}/connect.ready", 6000)
  let up1 = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {run1}/app.sock --config {configs}/current --marker {marker} --seq 1 --samples 16 --deadline-ms 8000", 15000)
  log_line("upload1: " + up1.stdout.trim())
  check("stats_upload_gen2_delivered", conn1_ready and up1.exit == 0 and field(up1.stdout, "outcome") == "ok" and field_int(up1.stdout, "generation", -1) == 2 and field_int(up1.stdout, "ack_generation", -1) == 2 and field_int(up1.stdout, "accepted", -1) == 16 and field(up1.stdout, "ack_matches") == "true", f"exit={up1.exit} " + fields_line(up1.stdout, ["generation", "seq", "samples", "bytes_tx", "ack_generation", "accepted", "duplicates", "ack_matches", "blocked"]))
  let _ = wait_text(f"{work}/logs/connect-stats1.log", "sdk-connect summary", 8000)
  let conn1_log = read_text_opt(f"{work}/logs/connect-stats1.log")
  check("stats_upload_gen2_encrypted_stream", field(conn1_log, "outcome") == "done" and field(conn1_log, "transport") == "direct" and field_int(conn1_log, "bytes_tx", -1) == field_int(up1.stdout, "bytes_tx", -2) and field_positive_bounded(conn1_log, "max_outbound", 131072) and field_positive_bounded(conn1_log, "max_local_pending", 65536), fields_line(conn1_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]) + " " + fields_line(conn1_log, ["max_inbound", "max_outbound", "max_local_pending"]))
  stop_pid(conn1)

  # Upload 2 refused by the configured cap (4,096 bytes): nothing on the wire.
  let cap_prod = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {run1}/app.sock --config {configs}/current --marker {marker} --seq 2 --samples 200 --deadline-ms 3000", 8000)
  check("stats_upload_over_cap_refused_locally", cap_prod.exit == 0 and field(cap_prod.stdout, "outcome") == "refused" and field(cap_prod.stdout, "reason") == "cap" and field(cap_prod.stdout, "sent") == "0" and field_int(cap_prod.stdout, "cap", -1) == 4096, f"exit={cap_prod.exit} " + cap_prod.stdout.trim())

  # Stop gen-2 collector and service, then roll back to the previous config generation.
  let _ = write_text(f"{run1}/service.stop", "stop\n", 0o600)
  let svc1_summary = wait_summary(f"{work}/logs/service-stats1.log", "sdk-listen summary", 10000)
  let svc1_log = read_text_opt(f"{work}/logs/service-stats1.log")
  let _ = write_text(f"{run1}/collector.stop", "stop\n", 0o600)
  let col1_summary = wait_summary(col1_log, "stats-collector summary", 10000)
  let col1_text = read_text_opt(col1_log)
  check("stats_collector_gen2_counts", col1_summary and field_int(col1_text, "connections", -1) == 1 and field_int(col1_text, "accepted", -1) == 16 and field_int(col1_text, "samples", -1) == 16 and field_int(col1_text, "rejected", -1) == 0, field(col1_text.split("\n")[col1_text.trim().split("\n").len() - 1], "connections") + " " + fields_line(col1_text, ["generation", "connections", "accepted", "samples", "rejected", "bytes"]))
  let svc1_counts_ok = svc1_summary and field_int(svc1_log, "accepted", -1) == 1 and field_int(svc1_log, "bytes_to_target", -1) == field_int(up1.stdout, "bytes_tx", -2) and field_int(col1_text, "bytes", -1) == field_int(up1.stdout, "bytes_tx", -2) - 4 and field_positive_bounded(svc1_log, "max_inbound", 65536) and field_positive_bounded(svc1_log, "max_outbound", 131072) and field_positive_bounded(svc1_log, "max_target_pending", 65536)
  check("stats_service_gen2_bounded_and_accounted", svc1_counts_ok, fields_line(svc1_log, ["accepted", "sessions_completed", "bytes_to_peers", "bytes_to_target", "max_inbound", "max_outbound", "max_target_pending"]))
  stop_pid(svc1_pid)
  stop_pid(col1_pid)

  # Rollback the config generation: current becomes gen-1, previous becomes gen-2.
  let rollback_cmd = sh_capture(f"set -eu; cd {configs}; mv current swap.tmp; mv previous current; mv swap.tmp previous; chmod 644 current previous", 5000)
  let rolled_text = read_text_opt(f"{configs}/current")
  let prev_text = read_text_opt(f"{configs}/previous")
  setup_check("config_rollback_gen1_active", rollback_cmd.exit == 0 and rolled_text.find("generation=1\n") != null and rolled_text.find("max_batch_bytes=65536") != null and prev_text.find("generation=2\n") != null, "current=gen-1 previous=gen-2")

  let run2 = f"{work}/run-stats2"
  let col2_log = f"{work}/logs/collector-gen1.log"
  let col2_cmd = f"exec ip netns exec beta su -s /bin/sh nobody -c 'cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src:{root_text} {xsh_bin} {root_text}/integrations/n6/stats_collector.xsh --config {configs}/current --ledger {ledger} --ready-file {run2}/collector.ready --stop-file {run2}/collector.stop --max-ms 30000 --max-connections 4'"
  let col2_pid = spawn_shell(col2_cmd, col2_log)
  let col2_ready = wait_path(f"{run2}/collector.ready", 6000)
  let col2_port = field_int(read_text_opt(f"{run2}/collector.ready"), "port", -1)
  check("stats_collector_gen1_running_after_rollback", col2_ready and col2_port > 0 and field_int(read_text_opt(f"{run2}/collector.ready"), "generation", 0) == 1, "ready=" + read_text_opt(f"{run2}/collector.ready").trim())
  let svc2_pid = spawn_sdk_bg("beta", f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name stats-ingest --port 7010 --target 127.0.0.1:{col2_port} --listen 0.0.0.0:52871 --stop-file {run2}/service.stop --ready-file {run2}/service.ready --max-ms 30000", f"{work}/logs/service-stats2.log")
  let svc2_ready = wait_path(f"{run2}/service.ready", 6000)
  check("stats_service_gen1_ready_after_rollback", svc2_ready and read_text_opt(f"{run2}/service.ready").find("direct=0.0.0.0:52871") != null, "ready=" + read_text_opt(f"{run2}/service.ready").trim())
  let conn2 = upload_once("alpha", alpha_agent, "10.99.1.2:52871", "stats-ingest", 7010, f"{run2}/app.sock", f"{run2}/connect.ready", f"{run2}/producer.log", f"{work}/logs/connect-stats2.log")
  let conn2_ready = wait_path(f"{run2}/connect.ready", 6000)
  let up2 = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {run2}/app.sock --config {configs}/current --marker {marker} --seq 3 --samples 16 --deadline-ms 8000", 15000)
  log_line("upload2-after-rollback: " + up2.stdout.trim())
  check("stats_upload_gen1_after_rollback", conn2_ready and up2.exit == 0 and field(up2.stdout, "outcome") == "ok" and field_int(up2.stdout, "generation", -1) == 1 and field_int(up2.stdout, "ack_generation", -1) == 1 and field_int(up2.stdout, "accepted", -1) == 16 and field(up2.stdout, "ack_matches") == "true", f"exit={up2.exit} " + fields_line(up2.stdout, ["generation", "seq", "samples", "bytes_tx", "ack_generation", "accepted", "ack_matches"]))
  let _ = wait_text(f"{work}/logs/connect-stats2.log", "sdk-connect summary", 8000)
  let conn2_log = read_text_opt(f"{work}/logs/connect-stats2.log")
  check("stats_rollback_reconnected_cleanly", field(conn2_log, "outcome") == "done" and field(conn2_log, "transport") == "direct" and conn2_ready, fields_line(conn2_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]) + " connects=" + field(conn2_log, "connects"))
  stop_pid(conn2)
  let _ = write_text(f"{run2}/service.stop", "stop\n", 0o600)
  let svc2_summary = wait_summary(f"{work}/logs/service-stats2.log", "sdk-listen summary", 10000)
  let _ = write_text(f"{run2}/collector.stop", "stop\n", 0o600)
  let col2_summary = wait_summary(col2_log, "stats-collector summary", 10000)
  let col2_text = read_text_opt(col2_log)
  check("stats_collector_gen1_counts_after_rollback", col2_summary and field_int(col2_text, "generation", -1) == 1 and field_int(col2_text, "accepted", -1) == 16 and field_int(col2_text, "rejected", -1) == 0, fields_line(col2_text, ["generation", "connections", "accepted", "samples", "rejected", "bytes"]))
  stop_pid(svc2_pid)
  stop_pid(col2_pid)

  # Backpressure: nonconforming 1 MiB backlog to a delayed-draining collector.
  let run3 = f"{work}/run-stats-raw"
  let col3_log = f"{work}/logs/collector-raw.log"
  let col3_cmd = f"exec ip netns exec beta su -s /bin/sh nobody -c 'cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src:{root_text} {xsh_bin} {root_text}/integrations/n6/stats_collector.xsh --config {configs}/current --ledger {ledger} --ready-file {run3}/collector.ready --stop-file {run3}/collector.stop --max-ms 30000 --max-connections 1 --delay-ms 600 --raw-drain'"
  let col3_pid = spawn_shell(col3_cmd, col3_log)
  let col3_ready = wait_path(f"{run3}/collector.ready", 6000)
  let col3_port = field_int(read_text_opt(f"{run3}/collector.ready"), "port", -1)
  setup_check("stats_raw_collector_ready", col3_ready and col3_port > 0, "ready=" + read_text_opt(f"{run3}/collector.ready").trim())
  let svc3_pid = spawn_sdk_bg("beta", f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name stats-backlog --port 7011 --target 127.0.0.1:{col3_port} --listen 0.0.0.0:52872 --stop-file {run3}/service.stop --ready-file {run3}/service.ready --max-ms 30000", f"{work}/logs/service-stats-raw.log")
  let svc3_ready = wait_path(f"{run3}/service.ready", 6000)
  let conn3 = upload_once("alpha", alpha_agent, "10.99.1.2:52872", "stats-backlog", 7011, f"{run3}/app.sock", f"{run3}/connect.ready", f"{run3}/producer.log", f"{work}/logs/connect-stats-raw.log")
  let conn3_ready = wait_path(f"{run3}/connect.ready", 6000)
  let raw_prod = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {run3}/app.sock --config {configs}/current --marker {backlog_marker} --raw-bytes 1048576 --deadline-ms 20000", 30000)
  log_line("backlog: " + raw_prod.stdout.trim())
  let _ = wait_text(f"{work}/logs/connect-stats-raw.log", "sdk-connect summary", 25000)
  let _ = write_text(f"{run3}/service.stop", "stop\n", 0o600)
  let svc3_summary = wait_summary(f"{work}/logs/service-stats-raw.log", "sdk-listen summary", 12000)
  let col3_summary = wait_summary(col3_log, "stats-collector summary", 12000)
  let conn3_log = read_text_opt(f"{work}/logs/connect-stats-raw.log")
  let svc3_log = read_text_opt(f"{work}/logs/service-stats-raw.log")
  let col3_text = read_text_opt(col3_log)
  let ledger_text = read_text_opt(ledger)
  let ledger_lines = ledger_text.trim().split("\n")
  let ledger_ok = ledger_text.find("upload generation=2 batch_generation=2 seq=1 accepted=16") != null and ledger_text.find("upload generation=1 batch_generation=1 seq=3 accepted=16") != null and ledger_text.find("raw generation=1 received=1048576") != null and ledger_lines.len() == 3
  check("stats_ledger_generation_transition", ledger_ok, f"lines={ledger_lines.len()} entries=collector-gen2-seq1,collector-gen1-seq3,raw-gen1-1MiB")
  check("stats_backlog_delivered_all_bytes", svc3_ready and conn3_ready and raw_prod.exit == 0 and field_int(raw_prod.stdout, "bytes", -1) == 1048576 and field_int(col3_text, "bytes", -1) == 1048576 and field_int(svc3_log, "bytes_to_target", -1) == 1048576, f"producer_bytes={field(raw_prod.stdout, "bytes")} collector_bytes={field(col3_text, "bytes")} service_bytes_to_target={field(svc3_log, "bytes_to_target")}")
  let bp_blocked = field(raw_prod.stdout, "blocked")
  check("stats_backlog_backpressure_bounded", field_int(raw_prod.stdout, "blocked", 0) > 0 and field_positive_bounded(conn3_log, "max_outbound", 131072) and field_bounded(conn3_log, "max_local_pending", 65536) and field_bounded(conn3_log, "max_inbound", 65536) and field_positive_bounded(svc3_log, "max_inbound", 65536) and field_bounded(svc3_log, "max_outbound", 131072) and field_bounded(svc3_log, "max_target_pending", 65536), f"blocked={bp_blocked} " + fields_line(conn3_log, ["max_inbound", "max_outbound", "max_local_pending"]) + " " + fields_line(svc3_log, ["max_inbound", "max_outbound", "max_target_pending"]))
  stop_pid(conn3)
  stop_pid(svc3_pid)
  stop_pid(col3_pid)

  # Underlay capture: the direct SDK traffic has no stream plaintext.
  let _ = time.sleep(1200ms)?
  stop_pid(cap_pid)
  let direct_pcap = pcap_summary(f"{work}/cap/direct.pcap")?
  let marker_present = bytes_contains(f"{work}/cap/direct.pcap", marker)
  let backlog_present = bytes_contains(f"{work}/cap/direct.pcap", backlog_marker)
  check("stats_underlay_no_plaintext", direct_pcap.valid and direct_pcap.packets >= 20 and direct_pcap.bytes >= 2000 and !marker_present and !backlog_present, f"{direct_pcap.detail} stream_marker_present={marker_present} backlog_marker_present={backlog_present}")
  let control_cap_pid = start_capture("alpha", "eth0", f"{work}/cap/control.pcap", "udp port 52999", f"{work}/logs/cap-control.log")?
  var udp_ok = false
  var control_marker = false
  var control_rounds = 0
  while !control_marker and control_rounds < 20 {
    let udp_control = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/udp_marker.xsh --to 10.99.1.2:52999 --marker {marker} --count 3", 5000)
    if udp_control.exit == 0 { udp_ok = true }
    sleep_ms(100)
    control_marker = bytes_contains(f"{work}/cap/control.pcap", marker)
    control_rounds += 1
  }
  stop_pid(control_cap_pid)
  let control_pcap = pcap_summary(f"{work}/cap/control.pcap")?
  check("control_plaintext_marker_visible", udp_ok and control_marker and control_pcap.valid and control_pcap.packets >= 3, f"udp_ok={udp_ok} marker_present={control_marker} rounds={control_rounds} {control_pcap.detail}")

  # ---- Laputa generation fixture (activation record model + xnet service restore) ----
  log_line("== laputa generation fixture ==")
  let laputa = f"{work}/laputa"
  let gens = f"{laputa}/generations"
  let gen_copy = sh_capture(f"set -eu; mkdir -p {gens}/gen-1/etc {gens}/gen-2/etc; cp -r {root_text}/src {gens}/gen-1/src; cp -r {root_text}/src {gens}/gen-2/src; mkdir -p {gens}/gen-1/integrations {gens}/gen-2/integrations; cp -r {root_text}/integrations/n6 {gens}/gen-1/integrations/n6; cp -r {root_text}/integrations/n6 {gens}/gen-2/integrations/n6; ", 60000)
  if gen_copy.exit != 0 { fail f"generation copy failed: {gen_copy.stderr}" }
  if !write_text(f"{gens}/gen-1/etc/stats-config", "generation=1\nhost=beta\nupload_interval_ms=30000\nmax_batch_bytes=65536\n", 0o644) { fail "write gen-1 config failed" }
  if !write_text(f"{gens}/gen-2/etc/stats-config", "generation=2\nhost=beta\nupload_interval_ms=15000\nmax_batch_bytes=65536\n", 0o644) { fail "write gen-2 config failed" }
  let _ = sh_capture(f"chown -R 65534:65534 {gens}; chmod 755 {laputa} {gens}", 10000)
  let record = f"{laputa}/record.txt"
  let lap = f"env XSH_MODULE_PATH={root_text}/src:{root_text} {xsh_bin} {root_text}/integrations/n6/laputa_generation.xsh --record {record}"
  let init = sh_capture(f"{lap} init gen-1", 10000)
  setup_check("laputa_record_initial", init.exit == 0 and init.stdout.find("current=gen-1") != null and init.stdout.find("running=gen-1") != null, init.stdout.trim())
  let act = sh_capture(f"{lap} activate gen-2", 10000)
  let boot2 = sh_capture(f"{lap} boot gen-2", 10000)
  let conf2 = sh_capture(f"{lap} confirm", 10000)
  let rec2 = read_text_opt(record)
  setup_check("laputa_gen2_confirmed", act.exit == 0 and boot2.exit == 0 and conf2.exit == 0 and rec2.find("current=gen-2\n") != null and rec2.find("fallback=gen-1\n") != null and rec2.find("running=gen-2\n") != null and rec2.find("pending=-") != null, "current=gen-2 fallback=gen-1 running=gen-2")

  let lap_run1 = f"{work}/run-laputa1"
  let lap_col1_log = f"{work}/logs/laputa-gen2-collector.log"
  let gen2_root = f"{gens}/gen-2"
  let lap_col1_cmd = f"exec ip netns exec beta su -s /bin/sh nobody -c 'cd {gen2_root} && exec env XSH_MODULE_PATH={gen2_root}/src:{gen2_root} {xsh_bin} {gen2_root}/integrations/n6/stats_collector.xsh --config {gen2_root}/etc/stats-config --ledger {lap_run1}/ledger.txt --ready-file {lap_run1}/collector.ready --stop-file {lap_run1}/collector.stop --max-ms 30000 --max-connections 2'"
  let lap_col1_pid = spawn_shell(lap_col1_cmd, lap_col1_log)
  let lap_col1_ready = wait_path(f"{lap_run1}/collector.ready", 6000)
  let lap_col1_port = field_int(read_text_opt(f"{lap_run1}/collector.ready"), "port", -1)
  check("laputa_gen2_xnet_collector_ready", lap_col1_ready and lap_col1_port > 0 and field_int(read_text_opt(f"{lap_run1}/collector.ready"), "generation", 0) == 2, "ready=" + read_text_opt(f"{lap_run1}/collector.ready").trim())
  let lap_svc1_pid = spawn_sdk_bg("beta", f"{gen2_root}/src/sdk/sdk.xsh listen --agent {beta_agent} --name laputa-stats --port 7012 --target 127.0.0.1:{lap_col1_port} --listen 0.0.0.0:52873 --stop-file {lap_run1}/service.stop --ready-file {lap_run1}/service.ready --max-ms 30000", f"{work}/logs/laputa-gen2-service.log")
  let lap_svc1_ready = wait_path(f"{lap_run1}/service.ready", 6000)
  let lap_conn1 = upload_once("alpha", alpha_agent, "10.99.1.2:52873", "laputa-stats", 7012, f"{lap_run1}/app.sock", f"{lap_run1}/connect.ready", f"{lap_run1}/producer.log", f"{work}/logs/laputa-connect1.log")
  let lap_conn1_ready = wait_path(f"{lap_run1}/connect.ready", 6000)
  let lap_up1 = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {lap_run1}/app.sock --config {gen2_root}/etc/stats-config --marker {marker} --seq 1 --samples 16 --deadline-ms 8000", 15000)
  log_line("laputa-gen2: " + lap_up1.stdout.trim())
  check("laputa_gen2_xnet_service_delivers", lap_svc1_ready and lap_conn1_ready and lap_up1.exit == 0 and field(lap_up1.stdout, "outcome") == "ok" and field_int(lap_up1.stdout, "generation", -1) == 2 and field_int(lap_up1.stdout, "accepted", -1) == 16 and field(lap_up1.stdout, "ack_matches") == "true", f"exit={lap_up1.exit} " + fields_line(lap_up1.stdout, ["generation", "seq", "samples", "bytes_tx", "ack_generation", "accepted", "ack_matches"]))
  stop_pid(lap_conn1)
  let _ = write_text(f"{lap_run1}/service.stop", "stop\n", 0o600)
  let _ = wait_text(f"{work}/logs/laputa-gen2-service.log", "sdk-listen summary", 10000)
  let _ = write_text(f"{lap_run1}/collector.stop", "stop\n", 0o600)
  let _ = wait_text(lap_col1_log, "stats-collector summary", 10000)
  stop_pid(lap_svc1_pid)
  stop_pid(lap_col1_pid)

  # Rollback: stage fallback gen-1, boot it, restore the xnet service from the
  # running generation directory, confirm.
  let rb = sh_capture(f"{lap} rollback", 10000)
  let rec_rb = read_text_opt(record)
  setup_check("laputa_rollback_staged", rb.exit == 0 and rb.stdout.find("pending=gen-1") != null and rb.stdout.find("pending_kind=rollback") != null and rec_rb.find("current=gen-2\n") != null, "pending=gen-1 pending_kind=rollback current=gen-2")
  let booted_rb = sh_capture(f"{lap} boot gen-1", 10000)
  let rec_booted = read_text_opt(record)
  setup_check("laputa_rollback_booted", booted_rb.exit == 0 and booted_rb.stdout.find("running=gen-1") != null and rec_booted.find("current=gen-2\n") != null and rec_booted.find("pending=gen-1\n") != null and rec_booted.find("boot_attempts=1\n") != null, "running=gen-1 current=gen-2 pending=gen-1 boot_attempts=1")

  let lap_run2 = f"{work}/run-laputa2"
  let lap_col2_log = f"{work}/logs/laputa-gen1-collector.log"
  let gen1_root = f"{gens}/gen-1"
  let lap_col2_cmd = f"exec ip netns exec beta su -s /bin/sh nobody -c 'cd {gen1_root} && exec env XSH_MODULE_PATH={gen1_root}/src:{gen1_root} {xsh_bin} {gen1_root}/integrations/n6/stats_collector.xsh --config {gen1_root}/etc/stats-config --ledger {lap_run2}/ledger.txt --ready-file {lap_run2}/collector.ready --stop-file {lap_run2}/collector.stop --max-ms 30000 --max-connections 2'"
  let lap_col2_pid = spawn_shell(lap_col2_cmd, lap_col2_log)
  let lap_col2_ready = wait_path(f"{lap_run2}/collector.ready", 6000)
  let lap_col2_port = field_int(read_text_opt(f"{lap_run2}/collector.ready"), "port", -1)
  check("laputa_gen1_xnet_collector_restored", lap_col2_ready and lap_col2_port > 0 and field_int(read_text_opt(f"{lap_run2}/collector.ready"), "generation", 0) == 1, "ready=" + read_text_opt(f"{lap_run2}/collector.ready").trim())
  let lap_svc2_pid = spawn_sdk_bg("beta", f"{gen1_root}/src/sdk/sdk.xsh listen --agent {beta_agent} --name laputa-stats --port 7012 --target 127.0.0.1:{lap_col2_port} --listen 0.0.0.0:52874 --stop-file {lap_run2}/service.stop --ready-file {lap_run2}/service.ready --max-ms 30000", f"{work}/logs/laputa-gen1-service.log")
  let lap_svc2_ready = wait_path(f"{lap_run2}/service.ready", 6000)
  check("laputa_gen1_xnet_service_restored", lap_svc2_ready and read_text_opt(f"{lap_run2}/service.ready").find("direct=0.0.0.0:52874") != null, "ready=" + read_text_opt(f"{lap_run2}/service.ready").trim())
  let lap_conn2 = upload_once("alpha", alpha_agent, "10.99.1.2:52874", "laputa-stats", 7012, f"{lap_run2}/app.sock", f"{lap_run2}/connect.ready", f"{lap_run2}/producer.log", f"{work}/logs/laputa-connect2.log")
  let lap_conn2_ready = wait_path(f"{lap_run2}/connect.ready", 6000)
  let lap_up2 = run_sdk_capture("alpha", f"{root_text}/integrations/n6/stats_producer.xsh --socket {lap_run2}/app.sock --config {gen1_root}/etc/stats-config --marker {marker} --seq 2 --samples 16 --deadline-ms 8000", 15000)
  log_line("laputa-gen1-after-rollback: " + lap_up2.stdout.trim())
  check("laputa_rollback_service_restored_delivers", lap_conn2_ready and lap_up2.exit == 0 and field(lap_up2.stdout, "outcome") == "ok" and field_int(lap_up2.stdout, "generation", -1) == 1 and field_int(lap_up2.stdout, "accepted", -1) == 16 and field(lap_up2.stdout, "ack_matches") == "true", f"exit={lap_up2.exit} " + fields_line(lap_up2.stdout, ["generation", "seq", "samples", "bytes_tx", "ack_generation", "accepted", "ack_matches"]))
  stop_pid(lap_conn2)
  let _ = write_text(f"{lap_run2}/service.stop", "stop\n", 0o600)
  let _ = wait_text(f"{work}/logs/laputa-gen1-service.log", "sdk-listen summary", 10000)
  let _ = write_text(f"{lap_run2}/collector.stop", "stop\n", 0o600)
  let _ = wait_text(lap_col2_log, "stats-collector summary", 10000)
  stop_pid(lap_svc2_pid)
  stop_pid(lap_col2_pid)

  let conf_rb = sh_capture(f"{lap} confirm", 10000)
  let status_rb = sh_capture(f"{lap} status", 10000)
  let rec_final = read_text_opt(record)
  log_line("laputa-record: " + rec_final.trim().replace("\n", with: " "))
  check("laputa_rollback_confirmed", conf_rb.exit == 0 and status_rb.exit == 0 and rec_final.find("running=gen-1\n") != null and rec_final.find("current=gen-1\n") != null and rec_final.find("fallback=gen-2\n") != null and rec_final.find("pending=-\n") != null and status_rb.stdout.find("current=gen-1") != null and status_rb.stdout.find("fallback=gen-2") != null, "running=gen-1 current=gen-1 fallback=gen-2 pending=-")
  let unconfirmed = sh_capture(f"{lap} rollback", 10000)
  let unconf_boot = sh_capture(f"{lap} boot gen-2", 10000)
  let unconf_back = sh_capture(f"{lap} boot gen-1", 10000)
  check("laputa_unconfirmed_rollback_returns_to_confirmed", unconfirmed.exit == 0 and unconf_boot.exit == 0 and unconf_back.exit == 0 and unconf_back.stdout.find("running=gen-1") != null and unconf_back.stdout.find("current=gen-1") != null and unconf_back.stdout.find("failure=gen-2") != null, unconf_back.stdout.trim())

  let _ = write_text(f"{work}/svc/controller.stop", "stop\n", 0o600)
  let _ = write_text(f"{work}/svc/relay.stop", "stop\n", 0o600)
  stop_pid(ctrl_pid)
  stop_pid(relay_pid)
  log_line(f"workdir={work}")
  Ok(())
}

proc finish_receipt() {
  let _ = sh_capture(f"mkdir -p {receipt_dir}", 5000)
  let body = receipt_lines.join("\n") + "\n"
  match fp"{receipt_dir}/n6-consumers.txt".write(body, mode: 0o644) {
    Ok(_) => ()
    Err(problem) => { print f"receipt write failed: {problem.message}" }
  }
}

let outcome = try { run_all()? }
match outcome {
  Ok(_) => ()
  Err(problem) => {
    check("harness", false, f"error={problem.message}")
  }
}
for pid in child_pids {
  stop_pid(pid)
}
log_line(f"harness-summary passed={pass_count} failed={fail_count} setup={setup_count}")
finish_receipt()
if fail_count > 0 { exit 1 }
exit 0
