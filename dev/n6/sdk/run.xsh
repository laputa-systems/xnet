##! N6 rootless XSH SDK container harness (cases N6-F-UNIT-001 and N6-F-NEG-001).
##!
##! Runs as root inside the pinned Alpine container with --network none, builds
##! four network namespaces (hub, alpha, beta, svc) with a bridge, starts a real
##! controller and TLS relay in svc, enrolls alpha and beta into the controller
##! through their namespaces, refreshes their SDK state over the control TLS
##! channel, and then runs the SDK CLIs as unprivileged uid 65534:
##!
##!  * direct UDP named-service stream of 1 MiB through a stalled target with
##!    underlay packet capture (plaintext marker absent) and a plaintext UDP
##!    control capture (marker visible);
##!  * relay fallback named-service stream with capture on the relay TLS link;
##!  * policy denial, unknown-service denial and expired-map denial with stable
##!    reason tokens, target never reached and zero accepted sessions.
##!
##! Receipts are written to $XNET_RECEIPT_DIR/n6-sdk.txt; the harness exits 1
##! on any FAIL line.

use bytes
use contracts.error as xerr
use env
use fs
use hash
use io
use process
use time

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type TargetStart = {pid: Int, port: Int, ready: Str, stop: Str, log: Str}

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
    env: {XSH_MODULE_PATH: f"{root_text}/src"},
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

type PcapSummary = {valid: Bool, packets: Int, bytes: Int, detail: Str}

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

pure fields_line(text: Str, keys: List[Str]) -> Str {
  var parts: List[Str] = []
  for key in keys {
    parts += [key + "=" + field(text, key)]
  }
  parts.join(" ")
}

proc file_size(path_text: Str) -> Int {
  match fp"{path_text}".metadata() {
    Ok(meta) => meta.size
    Err(_) => -1
  }
}

proc bytes_contains(path_text: Str, needle: Str) -> Bool {
  match fp"{path_text}".read_bytes() {
    Ok(raw) => raw.find(bytes.from_text(needle)) != null
    Err(_) => false
  }
}

proc private_state_file_ok(path_text: Str, expected_uid: Int) -> Bool {
  match fp"{path_text}".metadata() {
    Ok(meta) => meta.kind == "file" and meta.uid == expected_uid and (meta.mode % 4096) == 384
    Err(_) => false
  }
}

proc private_state_dir_ok(path_text: Str, expected_uid: Int) -> Bool {
  match fp"{path_text}".metadata() {
    Ok(meta) => meta.kind == "dir" and meta.uid == expected_uid and (meta.mode % 4096) == 448
    Err(_) => false
  }
}

proc sdk_inner(tail: Str) -> Str {
  f"echo uid=$(id -u) >&2; cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src {xsh_bin} {tail}"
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

proc start_target(run_dir: Str, expect_bytes: Int, delay_ms: Int, max_ms: Int, log_path: Str) -> Result[TargetStart] {
  let ready = f"{run_dir}/target.ready"
  let stop = f"{run_dir}/target.stop"
  let tail = f"{root_text}/dev/n6/sdk/echo_target.xsh --listen 127.0.0.1:0 --ready-file {ready} --expect-bytes {expect_bytes} --delay-ms {delay_ms} --max-ms {max_ms} --stop-file {stop}"
  let inner = f"echo uid=$(id -u) >&2; cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src {xsh_bin} {tail}"
  let script = f"exec ip netns exec beta su -s /bin/sh nobody -c '{inner}'"
  let pid = spawn_shell(script, log_path)
  if !wait_path(ready, 5000) {
    fail f"target ready file did not appear: {log_path}"
  }
  let port = field_int(read_text_opt(ready), "port", -1)
  if port < 1 { fail f"target ready file has no port: {read_text_opt(ready)}" }
  Ok(TargetStart(pid: pid, port: port, ready: ready, stop: stop, log: log_path))
}

proc start_capture(ns: Str, iface: Str, pcap: Str, filter: Str, log_path: Str) -> Result[Int] {
  let script = f"exec ip netns exec {ns} tcpdump -i {iface} -nn -U -w {pcap} {filter}"
  let pid = spawn_shell(script, log_path)
  let _ = wait_text(log_path, "listening on", 3000)
  if !pid_alive(pid) { fail f"tcpdump capture did not stay running: {log_path}" }
  Ok(pid)
}

proc run_all() -> Result[Unit, Error] {
  root_text = env.get("XNET_ROOT") ?? "/xnet"
  xsh_bin = env.get("XNET_XSH") ?? "/xsh"
  receipt_dir = env.get("XNET_RECEIPT_DIR") ?? "/out"
  image_id = env.get("XNET_IMAGE_ID") ?? "unknown"
  commit = env.get("XNET_COMMIT") ?? "unknown"
  source_commit = env.get("XNET_SOURCE_COMMIT") ?? "unknown"

  let mk = sh_capture("mktemp -d /tmp/xnet-sdk-harness.XXXXXX", 5000)
  if mk.exit != 0 { fail f"mktemp failed: {mk.stderr}" }
  let work = mk.stdout.trim()
  if work.is_empty() { fail "mktemp returned no path" }

  let work_env = sh_capture(f"uname -srm; cat /etc/alpine-release 2>/dev/null || printf unknown; sha256sum {xsh_bin} | cut -d' ' -f1; id -u", 5000)
  log_line("== environment ==")
  log_line(f"xnet-commit={commit} source-commit={source_commit} image-id={image_id}")
  for line in work_env.stdout.split("\n") {
    if !line.trim().is_empty() { log_line(f"env: {line.trim()}") }
  }
  log_line("mode: lab-only, container --network none, SDK processes run as uid 65534 with no capabilities")

  let dirs_script = f"set -eu; mkdir -p {work}/certs {work}/svc {work}/logs {work}/cap {work}/invites {work}/alpha {work}/beta {work}/run-direct {work}/run-relay {work}/run-deny {work}/run-unknown {work}/run-expired {work}/run-hello {work}/run-peer {work}/run-backpressure; chmod 755 {work} {work}/certs {work}/invites; chmod 700 {work}/svc {work}/logs {work}/cap; chown 65534:65534 {work}/alpha {work}/beta {work}/run-direct {work}/run-relay {work}/run-deny {work}/run-unknown {work}/run-expired {work}/run-hello {work}/run-peer {work}/run-backpressure; chmod 700 {work}/alpha {work}/beta {work}/run-direct {work}/run-relay {work}/run-deny {work}/run-unknown {work}/run-expired {work}/run-hello {work}/run-peer {work}/run-backpressure"
  let dirs = sh_capture(dirs_script, 10000)
  if dirs.exit != 0 { fail f"work dir setup failed: {dirs.stderr}" }
  let _ = sh_capture(f"chmod 755 {work}", 5000)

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
    "openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 365 -subj /CN=xnet-n6-sdk-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1; " +
    "gen_leaf() { name=$1; openssl req -newkey rsa:2048 -nodes -keyout srv-$name.key -out $name.csr -subj /CN=$name >/dev/null 2>&1; printf 'basicConstraints=CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:%s\\n' $name > $name.ext; openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out chain-$name.pem -days 30 -extfile $name.ext >/dev/null 2>&1; rm -f $name.csr $name.ext; openssl x509 -in chain-$name.pem -noout -ext subjectAltName | grep -q DNS:$name; }; " +
    "gen_leaf ctrl; gen_leaf relay-a; chmod 644 ca.pem chain-ctrl.pem chain-relay-a.pem; chmod 600 ca.key srv-ctrl.key srv-relay-a.key"
  let certs_out = sh_capture(cert_script, 30000)
  setup_check("tls_certs", certs_out.exit == 0, f"ca=ca.pem leaves=ctrl,relay-a error={certs_out.stderr.trim()}")
  if certs_out.exit != 0 { fail "certificate generation failed" }
  let ca_sha = sh_capture(f"openssl dgst -sha256 -binary {certs}/ca.pem | openssl base64 -A", 5000).stdout.trim()

  let grant_key_bytes = hash.sha256(bytes.from_text("xnet-n6-sdk-harness-grant-key")).base64().base64_decode()?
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
  let chown_cfg = sh_capture(f"chown 65534:65534 {alpha_agent} {beta_agent}; chmod 600 {alpha_agent} {beta_agent}", 5000)
  if chown_cfg.exit != 0 { fail f"chown agent configs failed: {chown_cfg.stderr}" }

  let ctrl_pid = spawn_shell(
    f"exec ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh serve --config {work}/svc/controller.json --stop-file {work}/svc/controller.stop --ready-file {work}/svc/controller.ready",
    f"{work}/logs/controller.log",
  )
  let ctrl_ready = wait_path(f"{work}/svc/controller.ready", 8000)
  setup_check("controller_started", ctrl_ready, "ready_file=" + f"{work}/svc/controller.ready")
  if !ctrl_ready { fail "controller did not start" }

  let relay_pid = spawn_shell(
    f"exec ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/relay/relay.xsh --config {work}/svc/relay.json --stop-file {work}/svc/relay.stop",
    f"{work}/logs/relay.log",
  )
  let relay_started = wait_text(f"{work}/logs/relay.log", "relay listening=", 8000)
  let relay_log0 = read_text_opt(f"{work}/logs/relay.log").trim()
  setup_check("relay_started", relay_started, "log=" + relay_log0)
  if !relay_started { fail "relay did not start" }

  let inv_alpha = sh_capture(
    f"ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh invite --config {work}/svc/controller.json --device alpha --out {work}/invites/alpha.inv",
    15000,
  )
  let _ = sh_capture(f"chown 65534:65534 {work}/invites/alpha.inv; chmod 600 {work}/invites/alpha.inv", 5000)
  setup_check("invite_alpha", inv_alpha.exit == 0 and inv_alpha.stdout.find("invitation id=") != null, inv_alpha.stdout.trim())
  let enroll_alpha = run_sdk_capture("alpha", f"{root_text}/src/node/agent.xsh enroll --agent {alpha_agent} --invitation {work}/invites/alpha.inv", 25000)
  setup_check("enroll_alpha", enroll_alpha.exit == 0 and enroll_alpha.stdout.find("enrolled device=alpha") != null, f"stdout={enroll_alpha.stdout.trim()} stderr={enroll_alpha.stderr.trim()}")
  let inv_beta = sh_capture(
    f"ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh invite --config {work}/svc/controller.json --device beta --out {work}/invites/beta.inv",
    15000,
  )
  let _ = sh_capture(f"chown 65534:65534 {work}/invites/beta.inv; chmod 600 {work}/invites/beta.inv", 5000)
  setup_check("invite_beta", inv_beta.exit == 0 and inv_beta.stdout.find("invitation id=") != null, inv_beta.stdout.trim())
  let enroll_beta = run_sdk_capture("beta", f"{root_text}/src/node/agent.xsh enroll --agent {beta_agent} --invitation {work}/invites/beta.inv", 25000)
  setup_check("enroll_beta", enroll_beta.exit == 0 and enroll_beta.stdout.find("enrolled device=beta") != null, f"stdout={enroll_beta.stdout.trim()} stderr={enroll_beta.stderr.trim()}")

  let policy_json = "{\n  \"rules\": [\n    {\"id\": \"alpha-to-beta-echo\", \"sources\": [\"alpha\"], \"destinations\": [\"beta\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7000, \"last\": 7000}], \"action\": \"accept\"}\n  ]\n}\n"
  if !write_text(f"{work}/policy.json", policy_json, 0o600) { fail "write policy failed" }
  let policy_set = sh_capture(
    f"ip netns exec svc env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/src/control/controller.xsh policy-set --config {work}/svc/controller.json --policy {work}/policy.json",
    15000,
  )
  setup_check("policy_allows_echo_port_7000", policy_set.exit == 0 and policy_set.stdout.find("policy rules=1 stored=true") != null, f"stdout={policy_set.stdout.trim()} stderr={policy_set.stderr.trim()}")

  let refresh_alpha = run_sdk_capture("alpha", f"{root_text}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 25000)
  check("refresh_alpha", refresh_alpha.exit == 0 and refresh_alpha.stdout.find("relay=true") != null, f"stdout={refresh_alpha.stdout.trim()} stderr={refresh_alpha.stderr.trim()}")
  let refresh_beta = run_sdk_capture("beta", f"{root_text}/src/sdk/sdk.xsh refresh --agent {beta_agent}", 25000)
  check("refresh_beta", refresh_beta.exit == 0 and refresh_beta.stdout.find("relay=true") != null, f"stdout={refresh_beta.stdout.trim()} stderr={refresh_beta.stderr.trim()}")
  var state_private = true
  for path_text in [f"{work}/alpha/state/map.bin", f"{work}/alpha/state/policy.json", f"{work}/alpha/state/relay.json", f"{work}/alpha/state/relay.grant", f"{work}/beta/state/map.bin", f"{work}/beta/state/policy.json", f"{work}/beta/state/relay.json", f"{work}/beta/state/relay.grant"] {
    if !private_state_file_ok(path_text, 65534) { state_private = false }
  }
  check("sdk_state_private", state_private, "map.bin policy.json relay.json relay.grant mode=0600 uid=65534")
  let state_dirs_ok = private_state_dir_ok(f"{work}/alpha/state", 65534) and private_state_dir_ok(f"{work}/beta/state", 65534)
  check("sdk_state_dir_private", state_dirs_ok, "alpha/state beta/state mode=0700 uid=65534")

  let uid_check = sh_capture("ip netns exec alpha su -s /bin/sh nobody -c 'id -u'", 5000)
  setup_check("unprivileged_uid_available", uid_check.exit == 0 and uid_check.stdout.trim() == "65534", f"uid={uid_check.stdout.trim()}")
  let window_probe = sh_capture(f"env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/dev/n6/sdk/window_probe.xsh", 15000)
  check("window_zero_no_retransmit_storm", window_probe.exit == 0 and window_probe.stdout.find("window-probe ok retransmits=0") != null, f"exit={window_probe.exit} stdout={window_probe.stdout.trim()} stderr={window_probe.stderr.trim()}")

  let marker = f"xnet-sdk-plaintext-marker-{time.now()}"
  let payload_size = 1048576

  # ---- direct UDP named-service stream with stalled target and captures ----
  let run_direct = f"{work}/run-direct"
  let target_d = start_target(run_direct, payload_size, 500, 30000, f"{work}/logs/target-direct.log")?
  let direct_cap = start_capture("alpha", "eth0", f"{work}/cap/direct.pcap", "udp port 52860", f"{work}/logs/cap-direct.log")?
  let control_cap = start_capture("alpha", "eth0", f"{work}/cap/control.pcap", "udp port 52999", f"{work}/logs/cap-control.log")?
  sleep_ms(150)
  let svc_d_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_d.port} --listen 0.0.0.0:52860 --stop-file {run_direct}/service.stop --ready-file {run_direct}/service.ready --max-ms 30000",
    f"{work}/logs/service-direct.log",
  )
  let svc_d_ready = wait_path(f"{run_direct}/service.ready", 6000)
  let direct_ready_text = read_text_opt(f"{run_direct}/service.ready").trim()
  check("direct_service_ready", svc_d_ready and direct_ready_text.find("direct=0.0.0.0:52860") != null, "ready=" + direct_ready_text)
  let conn_d_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name echo --peer-addr 10.99.1.2:52860 --transport direct --socket {run_direct}/app.sock --once --ready-file {run_direct}/connect.ready --max-ms 25000 --handshake-timeout-ms 3000",
    f"{work}/logs/connect-direct.log",
  )
  let conn_d_ready = wait_path(f"{run_direct}/connect.ready", 6000)
  let conn_d_early = read_text_opt(f"{work}/logs/connect-direct.log")
  check("direct_connect_ready", conn_d_ready and conn_d_early.find("uid=65534") != null, "uid_log=" + field(conn_d_early, "uid"))
  let app_d = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_direct}/app.sock --bytes {payload_size} --marker {marker} --deadline-ms 15000", 30000)
  log_line("app-direct: " + app_d.stdout.trim())
  let app_d_exit = f"exit={app_d.exit}"
  check("direct_app_echo", app_d.exit == 0 and field(app_d.stdout, "match") == "true" and field(app_d.stdout, "eof") == "true" and field_int(app_d.stdout, "received", -1) == payload_size, app_d_exit + " " + fields_line(app_d.stdout, ["blocked"]))
  check("direct_backpressure_blocked_app", field_present(app_d.stdout, "blocked") and field_int(app_d.stdout, "blocked", -1) > 0, fields_line(app_d.stdout, ["blocked"]))
  let conn_d_summary = wait_text(f"{work}/logs/connect-direct.log", "sdk-connect summary", 15000)
  let conn_d_log = read_text_opt(f"{work}/logs/connect-direct.log")
  check("direct_connect_done", conn_d_summary and field(conn_d_log, "outcome") == "done" and field(conn_d_log, "transport") == "direct" and field_int(conn_d_log, "bytes_tx", -1) == payload_size and field_int(conn_d_log, "bytes_rx", -1) == payload_size, fields_line(conn_d_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]))
  check("direct_client_bounded", field_positive_bounded(conn_d_log, "max_outbound", 131072) and field_positive_bounded(conn_d_log, "max_inbound", 65536) and field_positive_bounded(conn_d_log, "max_local_pending", 65536), fields_line(conn_d_log, ["max_outbound", "max_inbound", "max_local_pending"]))
  let _ = write_text(f"{run_direct}/service.stop", "stop\n", 0o600)
  let svc_d_summary = wait_text(f"{work}/logs/service-direct.log", "sdk-listen summary", 10000)
  let svc_d_log = read_text_opt(f"{work}/logs/service-direct.log")
  check("direct_service_done", svc_d_summary and field(svc_d_log, "direct_bound") == "true" and field(svc_d_log, "relay_bound") == "false" and field(svc_d_log, "accepted") == "1" and field(svc_d_log, "sessions_completed") == "1" and field_int(svc_d_log, "bytes_to_peers", -1) == payload_size and field_int(svc_d_log, "bytes_to_target", -1) == payload_size, fields_line(svc_d_log, ["accepted", "sessions_completed", "bytes_to_peers", "bytes_to_target"]))
  check("direct_service_bounded", field_positive_bounded(svc_d_log, "max_inbound", 65536) and field_positive_bounded(svc_d_log, "max_outbound", 131072) and field_positive_bounded(svc_d_log, "max_target_pending", 65536), fields_line(svc_d_log, ["max_inbound", "max_outbound", "max_target_pending"]))
  let target_d_ok = wait_text(target_d.log, "target connections=", 5000)
  let target_d_log = read_text_opt(target_d.log)
  check("direct_target_echoed", target_d_ok and field_int(target_d_log, "received", -1) == payload_size and field_int(target_d_log, "echoed", -1) == payload_size, "target=" + target_d_log.trim())
  stop_pid(direct_cap)
  let direct_pcap = pcap_summary(f"{work}/cap/direct.pcap")?
  let direct_marker = bytes_contains(f"{work}/cap/direct.pcap", marker)
  check("direct_underlay_no_plaintext", direct_pcap.valid and direct_pcap.packets >= 1000 and direct_pcap.bytes >= 1000000 and !direct_marker, f"{direct_pcap.detail} marker_present={direct_marker} marker={marker}")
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
  stop_pid(control_cap)
  let control_pcap = pcap_summary(f"{work}/cap/control.pcap")?
  let cap_control_log = read_text_opt(f"{work}/logs/cap-control.log").trim().replace("\n", with: ";")
  check("control_plaintext_marker_visible", udp_ok and control_marker and control_pcap.valid and control_pcap.packets >= 3, "udp_ok=" + f"{udp_ok}" + " marker_present=" + f"{control_marker}" + f" rounds={control_rounds} {control_pcap.detail} log=" + cap_control_log)
  let links_a = sh_capture("ip -n alpha -brief link", 5000).stdout
  let links_b = sh_capture("ip -n beta -brief link", 5000).stdout
  let no_virtual = links_a.find("eth0") != null and links_b.find("eth0") != null and links_a.find("wg") == null and links_b.find("wg") == null and links_a.find("tun") == null and links_b.find("tun") == null
  check("direct_no_virtual_interface", no_virtual, "alpha=" + links_a.trim().replace("\n", with: ";") + " beta=" + links_b.trim().replace("\n", with: ";"))
  stop_pid(conn_d_pid)
  stop_pid(svc_d_pid)
  stop_pid(target_d.pid)

  # ---- relay fallback named-service stream ----
  let run_relay = f"{work}/run-relay"
  let target_r = start_target(run_relay, 4096, 0, 25000, f"{work}/logs/target-relay.log")?
  let relay_cap_a = start_capture("alpha", "eth0", f"{work}/cap/relay-alpha.pcap", "tcp port 9443", f"{work}/logs/cap-relay-alpha.log")?
  let relay_cap_b = start_capture("beta", "eth0", f"{work}/cap/relay-beta.pcap", "tcp port 9443", f"{work}/logs/cap-relay-beta.log")?
  sleep_ms(150)
  let svc_r_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_r.port} --relay --stop-file {run_relay}/service.stop --ready-file {run_relay}/service.ready --max-ms 30000",
    f"{work}/logs/service-relay.log",
  )
  let svc_r_ready = wait_path(f"{run_relay}/service.ready", 6000)
  let relay_ready_text = read_text_opt(f"{run_relay}/service.ready").trim()
  check("relay_service_ready", svc_r_ready and relay_ready_text.find("relay=relay-a") != null, "ready=" + relay_ready_text)
  let conn_r_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name echo --transport relay --socket {run_relay}/app.sock --once --ready-file {run_relay}/connect.ready --max-ms 25000 --handshake-timeout-ms 5000",
    f"{work}/logs/connect-relay.log",
  )
  let conn_r_ready = wait_path(f"{run_relay}/connect.ready", 6000)
  check("relay_connect_ready", conn_r_ready, "log=" + read_text_opt(f"{work}/logs/connect-relay.log").trim())
  let app_r = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_relay}/app.sock --bytes 4096 --marker {marker} --deadline-ms 10000", 20000)
  log_line("app-relay: " + app_r.stdout.trim())
  let app_r_exit = f"exit={app_r.exit}"
  check("relay_app_echo", app_r.exit == 0 and field(app_r.stdout, "match") == "true" and field(app_r.stdout, "eof") == "true" and field_int(app_r.stdout, "received", -1) == 4096, app_r_exit)
  let conn_r_summary = wait_text(f"{work}/logs/connect-relay.log", "sdk-connect summary", 15000)
  let conn_r_log = read_text_opt(f"{work}/logs/connect-relay.log")
  check("relay_connect_done", conn_r_summary and field(conn_r_log, "outcome") == "done" and field(conn_r_log, "transport") == "relay" and field_int(conn_r_log, "bytes_tx", -1) == 4096 and field_int(conn_r_log, "bytes_rx", -1) == 4096, fields_line(conn_r_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]))
  let _ = write_text(f"{run_relay}/service.stop", "stop\n", 0o600)
  let svc_r_summary = wait_text(f"{work}/logs/service-relay.log", "sdk-listen summary", 10000)
  let svc_r_log = read_text_opt(f"{work}/logs/service-relay.log")
  check("relay_service_done", svc_r_summary and field(svc_r_log, "relay_bound") == "true" and field(svc_r_log, "direct_bound") == "false" and field(svc_r_log, "accepted") == "1" and field(svc_r_log, "sessions_completed") == "1" and field_int(svc_r_log, "bytes_to_peers", -1) == 4096 and field_int(svc_r_log, "bytes_to_target", -1) == 4096, fields_line(svc_r_log, ["relay_bound", "direct_bound", "accepted", "sessions_completed"]))
  let target_r_ok = wait_text(target_r.log, "target connections=", 5000)
  let target_r_log = read_text_opt(target_r.log)
  check("relay_target_echoed", target_r_ok and field_int(target_r_log, "received", -1) == 4096 and field_int(target_r_log, "echoed", -1) == 4096, "target=" + target_r_log.trim())
  # Give libpcap's block buffer time to retire before tcpdump is signalled, so
  # the capture file receives the packets the filter counted.
  let _ = time.sleep(1500ms)?
  stop_pid(relay_cap_a)
  stop_pid(relay_cap_b)
  let relay_pcap_a = pcap_summary(f"{work}/cap/relay-alpha.pcap")?
  let relay_pcap_b = pcap_summary(f"{work}/cap/relay-beta.pcap")?
  let relay_marker_a = bytes_contains(f"{work}/cap/relay-alpha.pcap", marker)
  let relay_marker_b = bytes_contains(f"{work}/cap/relay-beta.pcap", marker)
  let relay_cap_a_ok = relay_pcap_a.valid and relay_pcap_a.packets >= 8 and relay_pcap_a.bytes >= 4096
  let relay_cap_b_ok = relay_pcap_b.valid and relay_pcap_b.packets >= 8 and relay_pcap_b.bytes >= 4096
  let relay_cap_ok = (relay_cap_a_ok or relay_cap_b_ok) and !relay_marker_a and !relay_marker_b
  let cap_relay_a = read_text_opt(f"{work}/logs/cap-relay-alpha.log").trim().replace("\n", with: ";")
  let cap_relay_b = read_text_opt(f"{work}/logs/cap-relay-beta.log").trim().replace("\n", with: ";")
  check("relay_tls_no_plaintext", relay_cap_ok, f"alpha={relay_pcap_a.detail} marker_a={relay_marker_a} beta={relay_pcap_b.detail} marker_b={relay_marker_b} log_a={cap_relay_a} log_b={cap_relay_b}")
  let _ = write_text(f"{work}/svc/relay.stop", "stop\n", 0o600)
  let relay_summary_ok = wait_text(f"{work}/logs/relay.log", "relay summary", 10000)
  let relay_log = read_text_opt(f"{work}/logs/relay.log")
  let relay_log_lines = relay_log.trim().split("\n")
  let relay_last = relay_log_lines[relay_log_lines.len() - 1].trim()
  check("relay_forwarded_opaque", relay_summary_ok and field_present(relay_log, "forwarded_bytes") and field_int(relay_log, "accepted", -1) >= 2 and field_int(relay_log, "binds", -1) >= 2 and field_int(relay_log, "forwarded_frames", -1) > 0 and field_int(relay_log, "forwarded_bytes", -1) > 0, "relay_summary=" + relay_last)
  stop_pid(conn_r_pid)
  stop_pid(svc_r_pid)
  stop_pid(target_r.pid)
  stop_pid(relay_pid)

  # ---- denial: policy ---
  let run_deny = f"{work}/run-deny"
  let target_deny = start_target(run_deny, 64, 0, 12000, f"{work}/logs/target-deny.log")?
  let svc_deny_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name denied --port 7001 --target 127.0.0.1:{target_deny.port} --listen 0.0.0.0:52861 --stop-file {run_deny}/service.stop --ready-file {run_deny}/service.ready --max-ms 15000",
    f"{work}/logs/service-deny.log",
  )
  let deny_ready = wait_path(f"{run_deny}/service.ready", 6000)
  let conn_deny_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name denied --peer-addr 10.99.1.2:52861 --transport direct --socket {run_deny}/app.sock --once --ready-file {run_deny}/connect.ready --max-ms 8000 --handshake-timeout-ms 2000",
    f"{work}/logs/connect-deny.log",
  )
  let deny_conn_ready = wait_path(f"{run_deny}/connect.ready", 6000)
  let _ = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_deny}/app.sock --bytes 64 --marker {marker} --deadline-ms 3000", 8000)
  let deny_denied = wait_text(f"{work}/logs/connect-deny.log", "sdk-denied reason=policy", 8000)
  let conn_deny_log = read_text_opt(f"{work}/logs/connect-deny.log")
  check("deny_policy_stable_reason", deny_ready and deny_conn_ready and deny_denied and field(conn_deny_log, "outcome") == "denied" and field(conn_deny_log, "reason") == "policy", fields_line(conn_deny_log, ["outcome", "reason", "detail"]))
  let _ = write_text(f"{run_deny}/service.stop", "stop\n", 0o600)
  let deny_svc_ok = wait_text(f"{work}/logs/service-deny.log", "sdk-listen summary", 10000)
  let svc_deny_log = read_text_opt(f"{work}/logs/service-deny.log")
  check("deny_policy_service_counts", deny_svc_ok and field_int(svc_deny_log, "denied_policy", 0) >= 1 and field(svc_deny_log, "accepted") == "0" and field(svc_deny_log, "target_failures") == "0", fields_line(svc_deny_log, ["denied_policy", "accepted", "target_failures"]))
  let _ = write_text(f"{run_deny}/target.stop", "stop\n", 0o600)
  let deny_target_ok = wait_text(target_deny.log, "target connections=0", 5000)
  check("deny_policy_target_unreached", deny_target_ok, "target=" + read_text_opt(target_deny.log).trim())
  stop_pid(conn_deny_pid)
  stop_pid(svc_deny_pid)
  stop_pid(target_deny.pid)

  # ---- denial: unknown service ---
  let run_unknown = f"{work}/run-unknown"
  let target_unknown = start_target(run_unknown, 64, 0, 12000, f"{work}/logs/target-unknown.log")?
  let svc_unknown_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_unknown.port} --listen 0.0.0.0:52862 --stop-file {run_unknown}/service.stop --ready-file {run_unknown}/service.ready --max-ms 15000",
    f"{work}/logs/service-unknown.log",
  )
  let unknown_ready = wait_path(f"{run_unknown}/service.ready", 6000)
  let conn_unknown_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name missing --peer-addr 10.99.1.2:52862 --transport direct --socket {run_unknown}/app.sock --once --ready-file {run_unknown}/connect.ready --max-ms 8000 --handshake-timeout-ms 2000",
    f"{work}/logs/connect-unknown.log",
  )
  let unknown_conn_ready = wait_path(f"{run_unknown}/connect.ready", 6000)
  let _ = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_unknown}/app.sock --bytes 64 --marker {marker} --deadline-ms 3000", 8000)
  let unknown_denied = wait_text(f"{work}/logs/connect-unknown.log", "sdk-denied reason=unknown-service", 8000)
  let conn_unknown_log = read_text_opt(f"{work}/logs/connect-unknown.log")
  check("deny_unknown_service_stable_reason", unknown_ready and unknown_conn_ready and unknown_denied and field(conn_unknown_log, "outcome") == "denied" and field(conn_unknown_log, "reason") == "unknown-service", fields_line(conn_unknown_log, ["outcome", "reason", "detail"]))
  let _ = write_text(f"{run_unknown}/service.stop", "stop\n", 0o600)
  let unknown_svc_ok = wait_text(f"{work}/logs/service-unknown.log", "sdk-listen summary", 10000)
  let svc_unknown_log = read_text_opt(f"{work}/logs/service-unknown.log")
  check("deny_unknown_service_service_counts", unknown_svc_ok and field_int(svc_unknown_log, "denied_unknown_service", 0) >= 1 and field(svc_unknown_log, "accepted") == "0", fields_line(svc_unknown_log, ["denied_unknown_service", "accepted"]))
  let _ = write_text(f"{run_unknown}/target.stop", "stop\n", 0o600)
  let unknown_target_ok = wait_text(target_unknown.log, "target connections=0", 5000)
  check("deny_unknown_service_target_unreached", unknown_target_ok, "target=" + read_text_opt(target_unknown.log).trim())
  stop_pid(conn_unknown_pid)
  stop_pid(svc_unknown_pid)
  stop_pid(target_unknown.pid)

  # ---- Hello handling probes: low-order ephemeral, unknown peer, bad signature ----
  let run_hello = f"{work}/run-hello"
  let target_hello = start_target(run_hello, 64, 0, 12000, f"{work}/logs/target-hello.log")?
  let svc_hello_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_hello.port} --listen 0.0.0.0:52864 --stop-file {run_hello}/service.stop --ready-file {run_hello}/service.ready --max-ms 20000",
    f"{work}/logs/service-hello.log",
  )
  let hello_ready = wait_path(f"{run_hello}/service.ready", 6000)
  let probe_low = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/hello_probe.xsh --agent {alpha_agent} --to 10.99.1.2:52864 --mode low-order --timeout-ms 800", 8000)
  check("probe_low_order_ephemeral_signed_bad_request", hello_ready and probe_low.exit == 0 and field(probe_low.stdout, "mode") == "low-order" and field(probe_low.stdout, "replies") == "1" and field(probe_low.stdout, "signed") == "true" and field(probe_low.stdout, "reason") == "bad-request", f"exit={probe_low.exit} stdout={probe_low.stdout.trim()} stderr={probe_low.stderr.trim()}")
  let probe_unknown = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/hello_probe.xsh --agent {alpha_agent} --to 10.99.1.2:52864 --mode unknown --timeout-ms 400", 8000)
  check("probe_unknown_peer_silent", probe_unknown.exit == 0 and field(probe_unknown.stdout, "mode") == "unknown" and field(probe_unknown.stdout, "replies") == "0", f"exit={probe_unknown.exit} stdout={probe_unknown.stdout.trim()} stderr={probe_unknown.stderr.trim()}")
  let probe_unauth = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/hello_probe.xsh --agent {alpha_agent} --to 10.99.1.2:52864 --mode unauthenticated --timeout-ms 400", 8000)
  check("probe_unauthenticated_silent", probe_unauth.exit == 0 and field(probe_unauth.stdout, "mode") == "unauthenticated" and field(probe_unauth.stdout, "replies") == "0", f"exit={probe_unauth.exit} stdout={probe_unauth.stdout.trim()} stderr={probe_unauth.stderr.trim()}")
  let _ = write_text(f"{run_hello}/service.stop", "stop\n", 0o600)
  let hello_svc_ok = wait_text(f"{work}/logs/service-hello.log", "sdk-listen summary", 10000)
  let svc_hello_log = read_text_opt(f"{work}/logs/service-hello.log")
  check("hello_probe_service_counts", hello_svc_ok and field_int(svc_hello_log, "denied_bad_request", 0) >= 1 and field_int(svc_hello_log, "denied_unknown_peer", 0) >= 1 and field_int(svc_hello_log, "denied_unauthenticated", 0) >= 1 and field(svc_hello_log, "accepted") == "0" and field(svc_hello_log, "target_failures") == "0", fields_line(svc_hello_log, ["hello_received", "denied_bad_request", "denied_unknown_peer", "denied_unauthenticated", "accepted", "target_failures"]))
  let _ = write_text(f"{run_hello}/target.stop", "stop\n", 0o600)
  let hello_target_ok = wait_text(target_hello.log, "target connections=0", 5000)
  check("hello_probe_target_unreached", hello_target_ok, "target=" + read_text_opt(target_hello.log).trim())
  stop_pid(svc_hello_pid)
  stop_pid(target_hello.pid)

  # ---- denial: unknown peer (local pre-dial check) ----
  let run_peer = f"{work}/run-peer"
  let conn_peer_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer alpha --name echo --socket {run_peer}/app.sock --once --ready-file {run_peer}/connect.ready --max-ms 8000",
    f"{work}/logs/connect-peer.log",
  )
  let peer_ready = wait_path(f"{run_peer}/connect.ready", 6000)
  let _ = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_peer}/app.sock --bytes 64 --marker {marker} --deadline-ms 1000", 6000)
  let peer_denied = wait_text(f"{work}/logs/connect-peer.log", "sdk-denied reason=unknown-peer", 8000)
  let conn_peer_log = read_text_opt(f"{work}/logs/connect-peer.log")
  check("deny_unknown_peer_stable_reason", peer_ready and peer_denied and field(conn_peer_log, "outcome") == "denied" and field(conn_peer_log, "reason") == "unknown-peer", fields_line(conn_peer_log, ["outcome", "reason", "detail"]))
  stop_pid(conn_peer_pid)

  # ---- denial: session capacity backpressure ----
  let run_bp = f"{work}/run-backpressure"
  let target_bp = start_target(run_bp, 64, 1500, 12000, f"{work}/logs/target-bp.log")?
  let svc_bp_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_bp.port} --listen 0.0.0.0:52865 --max-sessions 1 --stop-file {run_bp}/service.stop --ready-file {run_bp}/service.ready --max-ms 20000",
    f"{work}/logs/service-bp.log",
  )
  let bp_ready = wait_path(f"{run_bp}/service.ready", 6000)
  let cli_bp1_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name echo --peer-addr 10.99.1.2:52865 --transport direct --socket {run_bp}/app1.sock --once --ready-file {run_bp}/connect1.ready --max-ms 12000 --handshake-timeout-ms 3000",
    f"{work}/logs/connect-bp1.log",
  )
  let bp1_ready = wait_path(f"{run_bp}/connect1.ready", 6000)
  let app_bp1_inner = f"cd {root_text} && exec env XSH_MODULE_PATH={root_text}/src {xsh_bin} {root_text}/dev/n6/sdk/app_client.xsh --socket {run_bp}/app1.sock --bytes 64 --marker {marker} --deadline-ms 4000"
  let app_bp1_pid = spawn_shell(f"exec ip netns exec alpha su -s /bin/sh nobody -c '{app_bp1_inner}'", f"{work}/logs/app-bp1.log")
  sleep_ms(250)
  let cli_bp2_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name echo --peer-addr 10.99.1.2:52865 --transport direct --socket {run_bp}/app2.sock --once --ready-file {run_bp}/connect2.ready --max-ms 8000 --handshake-timeout-ms 2000",
    f"{work}/logs/connect-bp2.log",
  )
  let bp2_ready = wait_path(f"{run_bp}/connect2.ready", 6000)
  let _ = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_bp}/app2.sock --bytes 64 --marker {marker} --deadline-ms 1500", 6000)
  let bp_denied = wait_text(f"{work}/logs/connect-bp2.log", "sdk-denied reason=backpressure", 8000)
  let conn_bp2_log = read_text_opt(f"{work}/logs/connect-bp2.log")
  check("deny_backpressure_stable_reason", bp_ready and bp1_ready and bp2_ready and bp_denied and field(conn_bp2_log, "outcome") == "denied" and field(conn_bp2_log, "reason") == "backpressure", fields_line(conn_bp2_log, ["outcome", "reason", "detail"]))
  let _ = wait_text(f"{work}/logs/connect-bp1.log", "sdk-connect summary", 14000)
  let _ = write_text(f"{run_bp}/service.stop", "stop\n", 0o600)
  let bp_svc_ok = wait_text(f"{work}/logs/service-bp.log", "sdk-listen summary", 10000)
  let svc_bp_log = read_text_opt(f"{work}/logs/service-bp.log")
  check("backpressure_service_counts", bp_svc_ok and field_int(svc_bp_log, "accepted", 0) == 1 and field_int(svc_bp_log, "denied_backpressure", 0) >= 1 and field_int(svc_bp_log, "max_sessions_open", 0) == 1 and field(svc_bp_log, "sessions_completed") == "1", fields_line(svc_bp_log, ["accepted", "denied_backpressure", "max_sessions_open", "sessions_completed", "target_failures"]))
  let _ = write_text(f"{run_bp}/target.stop", "stop\n", 0o600)
  let bp_target_ok = wait_text(target_bp.log, "target connections=", 5000)
  let target_bp_log = read_text_opt(target_bp.log)
  check("backpressure_target_single_session", bp_target_ok and field_int(target_bp_log, "received", -1) == 64 and field_int(target_bp_log, "echoed", -1) == 64, "target=" + target_bp_log.trim())
  stop_pid(cli_bp1_pid)
  stop_pid(cli_bp2_pid)
  stop_pid(app_bp1_pid)
  stop_pid(svc_bp_pid)
  stop_pid(target_bp.pid)

  # ---- denial: expired local map ----
  let run_expired = f"{work}/run-expired"
  let target_expired = start_target(run_expired, 64, 0, 12000, f"{work}/logs/target-expired.log")?
  let future_now = time.now() + 3600000
  let svc_expired_pid = spawn_sdk_bg(
    "beta",
    f"{root_text}/src/sdk/sdk.xsh listen --agent {beta_agent} --name echo --port 7000 --target 127.0.0.1:{target_expired.port} --listen 0.0.0.0:52863 --stop-file {run_expired}/service.stop --ready-file {run_expired}/service.ready --max-ms 15000 --now-ms {future_now}",
    f"{work}/logs/service-expired.log",
  )
  let expired_ready = wait_path(f"{run_expired}/service.ready", 6000)
  let conn_expired_pid = spawn_sdk_bg(
    "alpha",
    f"{root_text}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer beta --name echo --peer-addr 10.99.1.2:52863 --transport direct --socket {run_expired}/app.sock --once --ready-file {run_expired}/connect.ready --max-ms 8000 --handshake-timeout-ms 2000",
    f"{work}/logs/connect-expired.log",
  )
  let expired_conn_ready = wait_path(f"{run_expired}/connect.ready", 6000)
  let _ = run_sdk_capture("alpha", f"{root_text}/dev/n6/sdk/app_client.xsh --socket {run_expired}/app.sock --bytes 64 --marker {marker} --deadline-ms 3000", 8000)
  let expired_denied = wait_text(f"{work}/logs/connect-expired.log", "sdk-denied reason=map-expired", 8000)
  let conn_expired_log = read_text_opt(f"{work}/logs/connect-expired.log")
  check("deny_map_expired_stable_reason", expired_ready and expired_conn_ready and expired_denied and field(conn_expired_log, "outcome") == "denied" and field(conn_expired_log, "reason") == "map-expired", fields_line(conn_expired_log, ["outcome", "reason", "detail"]))
  let _ = write_text(f"{run_expired}/service.stop", "stop\n", 0o600)
  let expired_svc_ok = wait_text(f"{work}/logs/service-expired.log", "sdk-listen summary", 10000)
  let svc_expired_log = read_text_opt(f"{work}/logs/service-expired.log")
  check("deny_map_expired_service_counts", expired_svc_ok and field_int(svc_expired_log, "denied_map_expired", 0) >= 1 and field(svc_expired_log, "accepted") == "0", fields_line(svc_expired_log, ["denied_map_expired", "accepted"]))
  let _ = write_text(f"{run_expired}/target.stop", "stop\n", 0o600)
  let expired_target_ok = wait_text(target_expired.log, "target connections=0", 5000)
  check("deny_map_expired_target_unreached", expired_target_ok, "target=" + read_text_opt(target_expired.log).trim())
  stop_pid(conn_expired_pid)
  stop_pid(svc_expired_pid)
  stop_pid(target_expired.pid)

  let _ = write_text(f"{work}/svc/controller.stop", "stop\n", 0o600)
  let ctrl_summary = wait_text(f"{work}/logs/controller.log", "serving name=ctrl", 1000)
  let _ = ctrl_summary
  stop_pid(ctrl_pid)
  log_line(f"workdir={work}")
  Ok(())
}

proc finish_receipt() {
  let _ = sh_capture(f"mkdir -p {receipt_dir}", 5000)
  let body = receipt_lines.join("\n") + "\n"
  match fp"{receipt_dir}/n6-sdk.txt".write(body, mode: 0o644) {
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
