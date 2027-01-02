##! N6-F-UNIT-002 boxes consumer fixture (runs on the Threadripper host,
##! lab-only).
##!
##! Provisions a REAL isolated box (`bin/boxes new n6xnet --template
##! container`, ctrs engine) in a scratch BOXES_DATA, stages the xnet payload
##! (pinned xsh + src + SDK helpers) inside the box, enrolls it as device `bx`
##! with the controller on the host, refreshes its public SDK state, and
##! proves an authenticated named-service stream in both directions:
##!   * alpha (host) connects to the box's `box-echo` service over the relay
##!     and gets its 4,096-byte marker payload echoed back;
##!   * the box connects to alpha's `alpha-echo` service and echoes 2,048
##!     bytes back to alpha.
##! Rollback = revoke `bx` on the controller, destroy the box (`boxes rm
##! --discard`, refusing alpha's connect with the revoked device gone from
##! the map), provision a fresh box, and re-enroll `bx` with new keys: alpha's
##! map changes and the box's named service serves again.
##!
##! Env: XSH_BIN (host xsh), XNET_ROOT (staged repo), BOXES_REPO, BOXES_DATA,
##!   RECEIPT_DIR. Receipt: $RECEIPT_DIR/n6-consumer-boxes.txt.

use bytes
use env
use fs
use hash
use io
use process
use time

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

var receipt_lines: List[Str] = []
var pass_count = 0
var fail_count = 0
var setup_count = 0
var child_pids: List[Int] = []
var xsh_bin = ""
var xnet_root = ""
var boxes_repo = ""
var boxes_data = ""
var receipt_dir = ""
var box_name = "n6xnet"
var gateway = "172.17.0.1"
var ctrl_port = 8743
var relay_port = 9743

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
      sleep_ms(20)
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
      sleep_ms(30)
    }
  }
  found
}

proc run_capture_argv(argv: List[Str], timeout_ms: Int, cwd: Str) -> ProcOut {
  let command = process.command_argv(
    argv[0], argv, cwd: fp"{cwd}", timeout: time.millis(timeout_ms),
  )
  match process.capture(command) {
    Ok(result) => {
      let out = match result.stdout.utf8() { Ok(value) => value, Err(_) => "" }
      let err = match result.stderr.utf8() { Ok(value) => value, Err(_) => "" }
      let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
      ProcOut(exit: code, stdout: out, stderr: err)
    }
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message)
  }
}

proc sh_capture(script: Str, timeout_ms: Int) -> ProcOut {
  run_capture_argv(["/bin/sh", "-c", script], timeout_ms, xnet_root)
}

proc spawn_shell(script: Str, log_path: Str) -> Int {
  let _ = fp"{log_path}".write("", mode: 0o600)
  let command = process.command_argv(
    "/bin/sh", ["sh", "-c", script], cwd: fp"{xnet_root}",
    env: {XSH_MODULE_PATH: f"{xnet_root}/src:{xnet_root}"},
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

proc pid_alive(pid: Int) -> Bool {
  if pid <= 0 { return false }
  match fp"/proc/{pid}".kind() {
    Ok(kind) => kind != null
    Err(_) => false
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

pure fields_line(text: Str, keys: List[Str]) -> Str {
  var parts: List[Str] = []
  for key in keys {
    parts += [key + "=" + field(text, key)]
  }
  parts.join(" ")
}

pure inspect_value(text: Str, key: Str) -> Str {
  var result = ""
  for line in text.split("\n") {
    var tokens: List[Str] = []
    for token in line.split(" ") {
      if !token.is_empty() { tokens += [token] }
    }
    if tokens.len() >= 2 and tokens[0] == key { result = tokens[1] }
  }
  result
}

proc sdk_env_prefix() -> Str {
  f"XSH_MODULE_PATH={xnet_root}/src:{xnet_root}"
}

proc boxes_prefix() -> Str {
  f"PATH={boxes_repo}/.tools/bin:$PATH BOXES_DATA={boxes_data}"
}

proc boxes_cmd(args_text: Str, timeout_ms: Int) -> ProcOut {
  return sh_capture(f"{boxes_prefix()} {boxes_repo}/bin/boxes {args_text}", timeout_ms)
}

proc boxes_exec(script: Str, timeout_ms: Int) -> ProcOut {
  return sh_capture(f"{boxes_prefix()} {boxes_repo}/bin/boxes exec {box_name} -- /bin/sh -c '{script}'", timeout_ms)
}

proc boxes_detach(script: Str, timeout_ms: Int) -> ProcOut {
  return sh_capture(f"{boxes_prefix()} {boxes_repo}/bin/boxes exec --detach {box_name} -- /bin/sh -c '{script}'", timeout_ms)
}

proc inspect_box() -> Str {
  let out = boxes_cmd(f"inspect {box_name}", 15000)
  out.stdout
}

proc stage_payload(workspace: Str, work: Str) -> ProcOut {
  let tools_dir = sh_capture(f"dirname {xsh_bin}", 5000).stdout.trim()
  let payload_script = f"mkdir -p {work}/payload-bin && cp {xsh_bin} {work}/payload-bin/xsh && chmod 755 {work}/payload-bin/xsh && tar cf - -C {xnet_root} src integrations dev/n6/sdk -C {work}/payload-bin xsh | {boxes_prefix()} {boxes_repo}/bin/boxes exec {box_name} -- /bin/sh -c 'mkdir -p /root/xnet/repo && tar xf - -C /root/xnet/repo && mkdir -p /workspace/run'"
  return sh_capture(payload_script, 120000)
}

proc write_box_file(path_in_box: Str, host_source: Str) -> ProcOut {
  return sh_capture(f"cat {host_source} | {boxes_prefix()} {boxes_repo}/bin/boxes exec {box_name} -- /bin/sh -c 'cat > {path_in_box} && chmod 600 {path_in_box}'", 15000)
}

proc box_xnet() -> Str {
  f"cd /root/xnet/repo && export XSH_MODULE_PATH=/root/xnet/repo/src:/root/xnet/repo && /root/xnet/repo/xsh"
}

proc box_enroll_and_refresh(work: Str, invite_host: Str) -> ProcOut {
  let _ = write_box_file("/root/xnet/bx.inv", invite_host)
  return boxes_exec(f"{box_xnet()} src/node/agent.xsh enroll --agent /root/xnet/agent.json --invitation /root/xnet/bx.inv && {box_xnet()} src/sdk/sdk.xsh refresh --agent /root/xnet/agent.json", 50000)
}

proc run_all() -> Result[Unit, Error] {
  xsh_bin = env.get("XSH_BIN") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb/xsh"
  xnet_root = env.get("XNET_ROOT") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-consumers-boxes/repo"
  boxes_repo = env.get("BOXES_REPO") ?? "/home/josh/repos/boxes"
  boxes_data = env.get("BOXES_DATA") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-consumers-boxes/boxes-data"
  receipt_dir = env.get("RECEIPT_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-consumers-boxes/out"

  let mk = sh_capture("mktemp -d /home/josh/repos/laputa-systems/xnet/.work/tmp/n6-consumers-boxes-run.XXXXXX", 5000)
  if mk.exit != 0 { fail f"mktemp failed: {mk.stderr}" }
  let work = mk.stdout.trim()
  if work.is_empty() { fail "mktemp returned no path" }
  let _ = sh_capture(f"mkdir -p {work}/certs {work}/logs {work}/run1 {work}/run2 {work}/run3 {work}/alpha; chmod 700 {work}/alpha", 5000)
  let gw_text = sh_capture("ip -4 route show default 2>/dev/null | awk '{print $3; exit}'", 5000).stdout.trim()
  if !gw_text.is_empty() { gateway = gw_text }

  let env_text = sh_capture(f"uname -srm; cat /etc/os-release 2>/dev/null | head -1; sha256sum {xsh_bin} | cut -d' ' -f1; id -un", 5000)
  log_line("== environment ==")
  log_line("fixture=boxes fixture-kind=real-boxes lab-only=yes")
  log_line(f"gateway={gateway} controller={gateway}:{ctrl_port} relay={gateway}:{relay_port} box={box_name}")
  for line in env_text.stdout.split("\n") {
    if !line.trim().is_empty() { log_line(f"env: {line.trim()}") }
  }
  let boxes_version = boxes_cmd("--version", 10000)
  log_line("boxes-version: " + boxes_version.stdout.trim())
  let doctor = boxes_cmd("doctor --json", 15000)
  setup_check("boxes_doctor_ssh_ok", doctor.exit == 0 and doctor.stdout.find("\"ok\":true") != null, doctor.stdout.trim())

  let _ = sh_capture(f"mkdir -p {boxes_data} && touch {boxes_data}/.boxes-data", 5000)
  # Clean any stale fixture environment before starting.
  let _ = boxes_cmd(f"rm {box_name} --discard", 30000)

  let certs = f"{work}/certs"
  let cert_script = "set -eu; cd " + certs + "; " +
    "openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 365 -subj /CN=xnet-n6-boxes-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1; " +
    "gen_leaf() { name=$1; openssl req -newkey rsa:2048 -nodes -keyout srv-$name.key -out $name.csr -subj /CN=$name >/dev/null 2>&1; printf 'basicConstraints=CA:FALSE\\nkeyUsage=critical,digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:%s\\n' $name > $name.ext; openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out chain-$name.pem -days 30 -extfile $name.ext >/dev/null 2>&1; rm -f $name.csr $name.ext; }; " +
    "gen_leaf ctrl; gen_leaf relay-a; chmod 644 ca.pem chain-ctrl.pem chain-relay-a.pem; chmod 600 ca.key srv-ctrl.key srv-relay-a.key"
  let certs_out = sh_capture(cert_script, 30000)
  setup_check("tls_certs", certs_out.exit == 0, f"error={certs_out.stderr.trim()}")
  if certs_out.exit != 0 { fail "certificate generation failed" }
  let ca_sha = sh_capture(f"openssl dgst -sha256 -binary {certs}/ca.pem | openssl base64 -A", 5000).stdout.trim()
  let grant_key_bytes = hash.sha256(bytes.from_text("xnet-n6-boxes-grant-key")).base64().base64_decode()?
  let grant_key_b64 = grant_key_bytes.base64()

  let controller_json = "{\n" +
    "  \"name\": \"ctrl\",\n" +
    "  \"listen_host\": \"0.0.0.0\",\n" +
    f"  \"listen_port\": {ctrl_port},\n" +
    f"  \"advertise_address\": \"{gateway}\",\n" +
    f"  \"advertise_port\": {ctrl_port},\n" +
    f"  \"cert_chain\": \"{certs}/chain-ctrl.pem\",\n" +
    f"  \"key\": \"{certs}/srv-ctrl.key\",\n" +
    f"  \"ca_file\": \"{certs}/ca.pem\",\n" +
    f"  \"state_db\": \"{work}/registry.sqlite\",\n" +
    "  \"lease_ms\": 600000,\n" +
    "  \"relay_name\": \"relay-a\",\n" +
    f"  \"relay_address\": \"{gateway}\",\n" +
    f"  \"relay_port\": {relay_port},\n" +
    f"  \"relay_ca_file\": \"{certs}/ca.pem\",\n" +
    f"  \"relay_key\": \"{grant_key_b64}\"\n" +
    "}\n"
  if !write_text(f"{work}/controller.json", controller_json, 0o600) { fail "write controller config failed" }
  let relay_json = "{\n" +
    "  \"relay\": \"relay-a\",\n" +
    "  \"listen_host\": \"0.0.0.0\",\n" +
    f"  \"listen_port\": {relay_port},\n" +
    f"  \"cert_chain\": \"{certs}/chain-relay-a.pem\",\n" +
    f"  \"key\": \"{certs}/srv-relay-a.key\",\n" +
    f"  \"grant_key\": \"{grant_key_b64}\",\n" +
    "  \"quota_capacity\": 100000000,\n" +
    "  \"quota_per_second\": 100000000,\n" +
    "  \"binding_ms\": 600000,\n" +
    f"  \"endpoints\": {{\"alpha\": \"{gateway}:51820\", \"bx\": \"{gateway}:51821\"}}\n" +
    "}\n"
  if !write_text(f"{work}/relay.json", relay_json, 0o600) { fail "write relay config failed" }

  let alpha_agent = f"{work}/alpha/agent.json"
  let alpha_json = "{\n" +
    "  \"device\": \"alpha\",\n" +
    "  \"interface\": \"wg0\",\n" +
    "  \"listen_port\": 51820,\n" +
    "  \"wg_private_key\": \"\",\n" +
    "  \"control_seed\": \"\",\n" +
    "  \"controller\": {\n" +
    f"    \"address\": \"{gateway}\",\n" +
    f"    \"port\": {ctrl_port},\n" +
    "    \"server_name\": \"ctrl\",\n" +
    f"    \"ca_file\": \"{work}/alpha/ca.pem\",\n" +
    f"    \"ca_sha256\": \"{ca_sha}\"\n" +
    "  },\n" +
    "  \"adapter_binary\": \"/usr/lib/xnet/xnet-adapter\",\n" +
    f"  \"state_dir\": \"{work}/alpha/state\",\n" +
    "  \"wg_bind_base\": 51830,\n" +
    "  \"underlay_bind_base\": 52840,\n" +
    "  \"lease_ms\": 600000,\n" +
    "  \"underlay_peers\": {},\n" +
    f"  \"relay_ca_file\": \"{work}/alpha/ca.pem\"\n" +
    "}\n"
  if !write_text(alpha_agent, alpha_json, 0o600) { fail "write alpha config failed" }
  let box_json = "{\n" +
    "  \"device\": \"bx\",\n" +
    "  \"interface\": \"wg0\",\n" +
    "  \"listen_port\": 51821,\n" +
    "  \"wg_private_key\": \"\",\n" +
    "  \"control_seed\": \"\",\n" +
    "  \"controller\": {\n" +
    f"    \"address\": \"{gateway}\",\n" +
    f"    \"port\": {ctrl_port},\n" +
    "    \"server_name\": \"ctrl\",\n" +
    "    \"ca_file\": \"/root/xnet/ca.pem\",\n" +
    f"    \"ca_sha256\": \"{ca_sha}\"\n" +
    "  },\n" +
    "  \"adapter_binary\": \"/usr/lib/xnet/xnet-adapter\",\n" +
    "  \"state_dir\": \"/root/xnet/state\",\n" +
    "  \"wg_bind_base\": 51830,\n" +
    "  \"underlay_bind_base\": 52840,\n" +
    "  \"lease_ms\": 600000,\n" +
    "  \"underlay_peers\": {},\n" +
    "  \"relay_ca_file\": \"/root/xnet/ca.pem\"\n" +
    "}\n"
  let box_agent_host = f"{work}/box-agent.json"
  if !write_text(box_agent_host, box_json, 0o600) { fail "write box agent config failed" }
  let _ = sh_capture(f"cp {certs}/ca.pem {work}/alpha/ca.pem; chmod 600 {work}/alpha/ca.pem; cp {certs}/ca.pem {work}/box-ca.pem; chmod 600 {work}/box-ca.pem", 5000)

  let ctrl_pid = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh serve --config {work}/controller.json --stop-file {work}/controller.stop --ready-file {work}/controller.ready",
    f"{work}/logs/controller.log",
  )
  let ctrl_ready = wait_path(f"{work}/controller.ready", 8000)
  setup_check("controller_started", ctrl_ready, "ready_file=present")
  let relay_pid = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/relay/relay.xsh --config {work}/relay.json --stop-file {work}/relay.stop",
    f"{work}/logs/relay.log",
  )
  let relay_started = wait_text(f"{work}/logs/relay.log", "relay listening=", 8000)
  setup_check("relay_started", relay_started, "log=" + read_text_opt(f"{work}/logs/relay.log").trim())
  if !ctrl_ready or !relay_started { fail "controller/relay did not start" }

  # Provision the real box and stage the xnet payload inside it.
  let created = boxes_cmd(f"new {box_name} --template container", 120000)
  let info = inspect_box()
  let box_id_before = inspect_value(info, "id")
  let box_workspace_before = inspect_value(info, "workspace")
  let box_address_before = inspect_value(info, "address")
  setup_check("box_created", created.exit == 0 and !box_id_before.is_empty() and !box_workspace_before.is_empty() and inspect_value(info, "isolation") == "container", f"id={box_id_before} workspace={box_workspace_before} address={box_address_before} template=container")
  let staged = stage_payload(box_workspace_before, work)
  check("box_payload_staged", staged.exit == 0, f"xnet payload (src, integrations, dev/n6/sdk, pinned xsh) inside the box exit={staged.exit} error={staged.stderr.trim()}")
  if staged.exit != 0 { fail "box payload staging failed" }

  let box_ca = write_box_file("/root/xnet/ca.pem", f"{certs}/ca.pem")
  let box_cfg = write_box_file("/root/xnet/agent.json", box_agent_host)
  check("box_xnet_config_installed", box_ca.exit == 0 and box_cfg.exit == 0, "agent.json mode=0600 ca.pem inside /root/xnet")

  # Enroll alpha on the host, invite and enroll bx inside the box.
  let inv_alpha = sh_capture(
    f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh invite --config {work}/controller.json --device alpha --out {work}/alpha.inv",
    15000,
  )
  let enroll_alpha = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/node/agent.xsh enroll --agent {alpha_agent} --invitation {work}/alpha.inv", 30000)
  setup_check("alpha_enrolled", inv_alpha.exit == 0 and enroll_alpha.exit == 0 and enroll_alpha.stdout.find("enrolled device=alpha") != null, enroll_alpha.stdout.trim())
  let inv_bx = sh_capture(
    f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh invite --config {work}/controller.json --device bx --out {work}/bx.inv",
    15000,
  )
  let bx_enroll = box_enroll_and_refresh(work, f"{work}/bx.inv")
  log_line("box-enroll: exit=" + f"{bx_enroll.exit}" + " stdout=" + bx_enroll.stdout.trim().replace("\n", with: ";") + " stderr=" + bx_enroll.stderr.trim())
  check("box_enrolled_and_refreshed", inv_bx.exit == 0 and bx_enroll.exit == 0 and bx_enroll.stdout.find("enrolled device=bx") != null and bx_enroll.stdout.find("sdk-refresh") != null, f"exit={bx_enroll.exit}")

  let policy_json = "{\n  \"rules\": [\n" +
    "    {\"id\": \"alpha-to-bx-box-echo\", \"sources\": [\"alpha\"], \"destinations\": [\"bx\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7020, \"last\": 7020}], \"action\": \"accept\"},\n" +
    "    {\"id\": \"bx-to-alpha-alpha-echo\", \"sources\": [\"bx\"], \"destinations\": [\"alpha\"], \"protocol\": \"tcp\", \"ports\": [{\"first\": 7021, \"last\": 7021}], \"action\": \"accept\"}\n" +
    "  ]\n}\n"
  if !write_text(f"{work}/policy.json", policy_json, 0o600) { fail "write policy failed" }
  let policy_set = sh_capture(
    f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh policy-set --config {work}/controller.json --policy {work}/policy.json",
    15000,
  )
  setup_check("policy_allows_box_services", policy_set.exit == 0 and policy_set.stdout.find("policy rules=2 stored=true") != null, policy_set.stdout.trim())
  let refresh_alpha = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 30000)
  check("alpha_refreshed_with_box", refresh_alpha.exit == 0 and refresh_alpha.stdout.find("relay=true") != null, refresh_alpha.stdout.trim())
  let box_refresh2 = boxes_exec(f"{box_xnet()} src/sdk/sdk.xsh refresh --agent /root/xnet/agent.json", 40000)
  check("box_refreshed_with_policy", box_refresh2.exit == 0 and box_refresh2.stdout.find("relay=true") != null, f"exit={box_refresh2.exit} stdout={box_refresh2.stdout.trim()} stderr={box_refresh2.stderr.trim()}")
  let map_sha_before = sh_capture(f"sha256sum {work}/alpha/state/map.bin | cut -d' ' -f1", 5000).stdout.trim()
  log_line(f"map-sha-before={map_sha_before}")

  let marker1 = f"xnet-n6-boxes-marker-alpha-{time.now()}"
  let marker2 = f"xnet-n6-boxes-marker-box-{time.now()}"

  # Direction 1: alpha connects to the box's named service over the relay.
  let box_target1 = boxes_detach(f"cd /root/xnet/repo && XSH_MODULE_PATH=/root/xnet/repo/src exec /root/xnet/repo/xsh dev/n6/sdk/echo_target.xsh --listen 127.0.0.1:7123 --ready-file /workspace/run/target1.ready --expect-bytes 4096 --max-ms 90000", 15000)
  let target1_ready = wait_path(f"{box_workspace_before}/run/target1.ready", 8000)
  let box_svc1 = boxes_detach(f"cd /root/xnet/repo && XSH_MODULE_PATH=/root/xnet/repo/src exec /root/xnet/repo/xsh src/sdk/sdk.xsh listen --agent /root/xnet/agent.json --name box-echo --port 7020 --target 127.0.0.1:7123 --relay --stop-file /workspace/run/service1.stop --ready-file /workspace/run/service1.ready --max-ms 90000", 15000)
  let svc1_ready = wait_path(f"{box_workspace_before}/run/service1.ready", 8000)
  check("box_named_service_listening", target1_ready and svc1_ready and box_target1.exit == 0 and box_svc1.exit == 0, "service=box-echo port=7020 relay=relay-a target=127.0.0.1:7123")
  let conn1 = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer bx --name box-echo --transport relay --socket {work}/run1/app.sock --once --ready-file {work}/run1/connect.ready --max-ms 20000 --handshake-timeout-ms 5000",
    f"{work}/logs/connect-box.log",
  )
  let conn1_ready = wait_path(f"{work}/run1/connect.ready", 8000)
  let app1 = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/dev/n6/sdk/app_client.xsh --socket {work}/run1/app.sock --bytes 4096 --marker {marker1} --deadline-ms 12000", 20000)
  log_line("box-inbound: " + app1.stdout.trim())
  check("box_inbound_named_stream_echo", conn1_ready and app1.exit == 0 and field(app1.stdout, "match") == "true" and field(app1.stdout, "eof") == "true" and field_int(app1.stdout, "received", -1) == 4096, f"exit={app1.exit}")
  let _ = wait_text(f"{work}/logs/connect-box.log", "sdk-connect summary", 12000)
  let conn1_log = read_text_opt(f"{work}/logs/connect-box.log")
  check("box_inbound_stream_over_relay", field(conn1_log, "outcome") == "done" and field(conn1_log, "transport") == "relay" and field_int(conn1_log, "bytes_tx", -1) == 4096 and field_int(conn1_log, "bytes_rx", -1) == 4096, fields_line(conn1_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]))
  stop_pid(conn1)
  let _ = write_text(f"{box_workspace_before}/run/service1.stop", "stop\n", 0o600)
  let _ = write_text(f"{box_workspace_before}/run/target1.stop", "stop\n", 0o600)
  let _ = boxes_cmd(f"jobs wait {box_name} 1", 15000)

  # Direction 2: the box connects to alpha's named service over the relay.
  # Refresh both sides first: a relay grant is single-use, and direction 1's
  # listener/client binds consumed the current grants.
  let refresh_alpha_d2 = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 30000)
  let refresh_box_d2 = boxes_exec(f"{box_xnet()} src/sdk/sdk.xsh refresh --agent /root/xnet/agent.json", 40000)
  check("relay_grants_refreshed_for_direction2", refresh_alpha_d2.exit == 0 and refresh_alpha_d2.stdout.find("relay=true") != null and refresh_box_d2.exit == 0 and refresh_box_d2.stdout.find("relay=true") != null, f"alpha={refresh_alpha_d2.stdout.trim()} box={refresh_box_d2.stdout.trim()}")
  let alpha_target = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/dev/n6/sdk/echo_target.xsh --listen 127.0.0.1:0 --ready-file {work}/run2/target.ready --expect-bytes 2048 --max-ms 60000 --stop-file {work}/run2/target.stop",
    f"{work}/logs/alpha-target.log",
  )
  let alpha_target_ready = wait_path(f"{work}/run2/target.ready", 6000)
  let alpha_target_port = field_int(read_text_opt(f"{work}/run2/target.ready"), "port", -1)
  let alpha_svc = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh listen --agent {alpha_agent} --name alpha-echo --port 7021 --target 127.0.0.1:{alpha_target_port} --relay --stop-file {work}/run2/service.stop --ready-file {work}/run2/service.ready --max-ms 60000",
    f"{work}/logs/alpha-service.log",
  )
  let alpha_svc_ready = wait_path(f"{work}/run2/service.ready", 6000)
  check("alpha_named_service_listening", alpha_target_ready and alpha_svc_ready and alpha_target_port > 0, "service=alpha-echo port=7021 relay=relay-a")
  let box_out = boxes_exec(f"cd /root/xnet/repo; export XSH_MODULE_PATH=/root/xnet/repo/src:/root/xnet/repo; /root/xnet/repo/xsh src/sdk/sdk.xsh connect --agent /root/xnet/agent.json --peer alpha --name alpha-echo --transport relay --socket /workspace/run/box-app.sock --once --ready-file /workspace/run/box-connect.ready --max-ms 20000 --handshake-timeout-ms 5000 > /workspace/run/box-connect.log 2>&1 & CPID=$!; i=0; while [ ! -f /workspace/run/box-connect.ready ] && [ $i -lt 120 ]; do sleep 0.05; i=$((i+1)); done; /root/xnet/repo/xsh dev/n6/sdk/app_client.xsh --socket /workspace/run/box-app.sock --bytes 2048 --marker {marker2} --deadline-ms 12000; RC=$?; wait $CPID; cat /workspace/run/box-connect.log; exit $RC", 45000)
  log_line("box-outbound: exit=" + f"{box_out.exit}" + " " + box_out.stdout.trim().replace("\n", with: " | "))
  let box_connect_log = read_text_opt(f"{box_workspace_before}/run/box-connect.log")
  check("box_outbound_named_stream_echo", box_out.exit == 0 and box_out.stdout.find("match=true") != null and box_out.stdout.find("received=2048") != null, f"exit={box_out.exit}")
  check("box_outbound_stream_over_relay", field(box_connect_log, "outcome") == "done" and field(box_connect_log, "transport") == "relay" and field_int(box_connect_log, "bytes_tx", -1) == 2048 and field_int(box_connect_log, "bytes_rx", -1) == 2048, fields_line(box_connect_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]))
  let _ = write_text(f"{work}/run2/service.stop", "stop\n", 0o600)
  let _ = write_text(f"{work}/run2/target.stop", "stop\n", 0o600)
  stop_pid(alpha_svc)
  stop_pid(alpha_target)

  # ---- rollback: revoke, destroy the box, verify refusal, reprovision ----
  log_line("== boxes rollback: revoke + destroy + reprovision ==")
  let revoked = sh_capture(
    f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh revoke --config {work}/controller.json --device bx",
    15000,
  )
  check("rollback_bx_revoked", revoked.exit == 0 and revoked.stdout.find("revoked device=bx") != null, revoked.stdout.trim())
  let alpha_refresh_revoked = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 30000)
  check("rollback_alpha_refreshed_revocation", alpha_refresh_revoked.exit == 0, alpha_refresh_revoked.stdout.trim())
  let removed = boxes_cmd(f"rm {box_name} --discard", 60000)
  let ls_after_rm = boxes_cmd("ls", 15000)
  let inspect_after_rm = boxes_cmd(f"inspect {box_name}", 15000)
  let still_listed = ls_after_rm.stdout.find("n6xnet") != null
  check("rollback_box_destroyed", removed.exit == 0 and !still_listed and inspect_after_rm.exit != 0, f"rm_exit={removed.exit} listed_after_rm={still_listed} inspect_exit={inspect_after_rm.exit}")
  let conn_denied = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer bx --name box-echo --transport relay --socket {work}/run3/app.sock --once --ready-file {work}/run3/connect.ready --max-ms 6000 --handshake-timeout-ms 2000",
    f"{work}/logs/connect-revoked.log",
  )
  let _ = wait_path(f"{work}/run3/connect.ready", 6000)
  let _ = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/dev/n6/sdk/app_client.xsh --socket {work}/run3/app.sock --bytes 64 --marker {marker1} --deadline-ms 3000", 8000)
  let _ = wait_text(f"{work}/logs/connect-revoked.log", "sdk-denied", 8000)
  let conn_denied_log = read_text_opt(f"{work}/logs/connect-revoked.log")
  stop_pid(conn_denied)
  check("rollback_service_refused_while_destroyed", field(conn_denied_log, "outcome") == "denied" and field(conn_denied_log, "reason") == "unknown-peer" and conn_denied_log.find("sdk-denied reason=unknown-peer") != null, fields_line(conn_denied_log, ["outcome", "reason"]) + " " + conn_denied_log.trim().replace("\n", with: " | "))

  let recreated = boxes_cmd(f"new {box_name} --template container", 120000)
  let info_after = inspect_box()
  let box_id_after = inspect_value(info_after, "id")
  let box_workspace_after = inspect_value(info_after, "workspace")
  setup_check("rollback_box_reprovisioned", recreated.exit == 0 and !box_id_after.is_empty() and box_id_after != box_id_before, f"id_before={box_id_before} id_after={box_id_after} workspace_after={box_workspace_after}")
  let staged_after = stage_payload(box_workspace_after, work)
  check("rollback_payload_reinstalled", staged_after.exit == 0, f"fresh box payload exit={staged_after.exit}")
  let box_ca_after = write_box_file("/root/xnet/ca.pem", f"{certs}/ca.pem")
  let box_cfg_after = write_box_file("/root/xnet/agent.json", box_agent_host)
  setup_check("rollback_config_reinstalled", box_ca_after.exit == 0 and box_cfg_after.exit == 0, "agent.json ca.pem")

  let inv_bx2 = sh_capture(
    f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/control/controller.xsh invite --config {work}/controller.json --device bx --out {work}/bx2.inv",
    15000,
  )
  let bx_enroll2 = box_enroll_and_refresh(work, f"{work}/bx2.inv")
  log_line("box-enroll-after-rollback: exit=" + f"{bx_enroll2.exit}" + " stdout=" + bx_enroll2.stdout.trim().replace("\n", with: ";") + " stderr=" + bx_enroll2.stderr.trim())
  check("rollback_bx_reenrolled_new_keys", inv_bx2.exit == 0 and bx_enroll2.exit == 0 and bx_enroll2.stdout.find("enrolled device=bx") != null, f"exit={bx_enroll2.exit}")
  let refresh_alpha2 = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh refresh --agent {alpha_agent}", 30000)
  let box_refresh3 = boxes_exec(f"{box_xnet()} src/sdk/sdk.xsh refresh --agent /root/xnet/agent.json", 40000)
  let map_sha_after = sh_capture(f"sha256sum {work}/alpha/state/map.bin | cut -d' ' -f1", 5000).stdout.trim()
  log_line(f"map-sha-after={map_sha_after}")
  check("rollback_map_changed_for_new_keys", refresh_alpha2.exit == 0 and box_refresh3.exit == 0 and !map_sha_before.is_empty() and map_sha_before != map_sha_after, f"before={map_sha_before} after={map_sha_after}")

  let box_target2 = boxes_detach(f"cd /root/xnet/repo && XSH_MODULE_PATH=/root/xnet/repo/src exec /root/xnet/repo/xsh dev/n6/sdk/echo_target.xsh --listen 127.0.0.1:7124 --ready-file /workspace/run/target2.ready --expect-bytes 4096 --max-ms 60000", 15000)
  let target2_ready = wait_path(f"{box_workspace_after}/run/target2.ready", 10000)
  let box_svc2 = boxes_detach(f"cd /root/xnet/repo && XSH_MODULE_PATH=/root/xnet/repo/src exec /root/xnet/repo/xsh src/sdk/sdk.xsh listen --agent /root/xnet/agent.json --name box-echo --port 7020 --target 127.0.0.1:7124 --relay --stop-file /workspace/run/service2.stop --ready-file /workspace/run/service2.ready --max-ms 60000", 15000)
  let svc2_ready = wait_path(f"{box_workspace_after}/run/service2.ready", 10000)
  let conn2 = spawn_shell(
    f"exec env {sdk_env_prefix()} {xsh_bin} {xnet_root}/src/sdk/sdk.xsh connect --agent {alpha_agent} --peer bx --name box-echo --transport relay --socket {work}/run1/app2.sock --once --ready-file {work}/run1/connect2.ready --max-ms 20000 --handshake-timeout-ms 5000",
    f"{work}/logs/connect-box2.log",
  )
  let conn2_ready = wait_path(f"{work}/run1/connect2.ready", 10000)
  let app2 = sh_capture(f"{sdk_env_prefix()} {xsh_bin} {xnet_root}/dev/n6/sdk/app_client.xsh --socket {work}/run1/app2.sock --bytes 4096 --marker {marker1} --deadline-ms 12000", 20000)
  log_line("box-after-rollback: " + app2.stdout.trim())
  let _ = wait_text(f"{work}/logs/connect-box2.log", "sdk-connect summary", 12000)
  let conn2_log = read_text_opt(f"{work}/logs/connect-box2.log")
  let echo2_match = field(app2.stdout, "match")
  let echo2_received = field(app2.stdout, "received")
  check("rollback_service_restored_after_reprovision", target2_ready and svc2_ready and conn2_ready and app2.exit == 0 and echo2_match == "true" and field_int(app2.stdout, "received", -1) == 4096 and field(conn2_log, "outcome") == "done" and field(conn2_log, "transport") == "relay" and field_int(conn2_log, "bytes_tx", -1) == 4096 and field_int(conn2_log, "bytes_rx", -1) == 4096, f"echo_match={echo2_match} received={echo2_received} " + fields_line(conn2_log, ["outcome", "transport", "bytes_tx", "bytes_rx"]))
  stop_pid(conn2)
  let _ = write_text(f"{box_workspace_after}/run/service2.stop", "stop\n", 0o600)
  let _ = boxes_cmd(f"rm {box_name} --discard", 60000)

  let _ = write_text(f"{work}/controller.stop", "stop\n", 0o600)
  let _ = write_text(f"{work}/relay.stop", "stop\n", 0o600)
  stop_pid(ctrl_pid)
  stop_pid(relay_pid)
  log_line(f"workdir={work}")
  Ok(())
}

proc finish_receipt() {
  let _ = sh_capture(f"mkdir -p {receipt_dir}", 5000)
  let body = receipt_lines.join("\n") + "\n"
  match fp"{receipt_dir}/n6-consumer-boxes.txt".write(body, mode: 0o644) {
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
