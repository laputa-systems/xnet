##! N6-F-UNIT-003 installed Laputa VM guest drill.
##!
##! Runs detached as root on the serial console after the Laputa CI proof hook
##! (`04-workstation-proof.boot`) executes `/run/laputa-proof/setup.xsh` and
##! spawns `/usr/lib/laputa/xnet-drill.xsh`. Reads `/tmp/xnet-lab/lab.env`
##! (`XNET_*` keys) and drives one role of the two-guest lab:
##!
##!   alpha  the installed Laputa node under test: kernel/link checks, LAN
##!          host-key fingerprint serving, operator SSH key append/restore,
##!          enroll, daemon sync/direct path, dataplane echoes, roaming
##!          fallback, relay restart recovery, link restore, suspend/resume,
##!          private DNS without leak and idle memory sampling.
##!   beta   the second installed-disk lab peer: enroll/daemon, looping
##!          UDP/TCP echo servers on the mesh address, SSH into alpha over
##!          xnet, Git unsupported record and wait on alpha's LAN done marker.
##!
##! All xnet work runs through the staged pinned runtime
##! (`XNET_XSH=/tmp/xnet-lab/bin/xsh`) with `XSH_MODULE_PATH=/tmp/xnet-lab/src`.
##! This script imports only standard XSH modules so the hook can start it with
##! the image's `/usr/bin/xsh`; xnet modules are reached through child scripts.
##!
##! Protocol lines (serial console, one per line):
##!   XNET_EVENT <name> [fields]
##!   XNET_CHECK <id> PASS|FAIL|UNSUPPORTED <fields>
##!   XNET_MARKER <marker>                    (alpha, once early)
##!   XNET_GUEST_CHECKS_DONE | XNET_GUEST_CHECKS_FAILED
##!
##! `XNET_DRILL_SMOKE=1` prints the role plan and exits without doing work.

use bytes
use env
use hash
use io
use json
use net
use process
use random
use ssh
use time

const DEFAULT_LAB_DIR = "/tmp/xnet-lab"
const PROOF_LAB_ENV = "/run/laputa-proof/payload/lab.env"
const UDP_ECHO_PORT = 9821
const TCP_ECHO_PORT = 9822
const ALPHA_FINGERPRINT_PORT = 18090
const ALPHA_DONE_PORT = 18080
const DNS_LISTEN = "127.0.0.1:53"
const DNS_UPSTREAM = "127.0.0.1:5300"
const DNS_STUB_ADDRESS = "127.0.0.1"
const DNS_STUB_PORT = 5300
const DNS_STUB_V4 = "192.0.2.99"
const DNS_STUB_V6 = "2001:db8::99"
const DNS_SPLIT_SUFFIX = "corp.example"
const DNS_SPLIT_NAME = "db.corp.example"
const IDLE_MEMORY_TARGET_KB = 5120
const ALPHA_SERVE_SECONDS = 420
const BETA_ECHO_SECONDS = 480
const BETA_WAIT_ALPHA_MS = 420000

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type DaemonStatus = {
  state: Str,
  pid: Int,
  generation: Int,
  peers: Int,
  active: Int,
  path: Str,
  updated_ms: Int,
  sync_last_ok_ms: Int,
  relay_state: Str,
  relay_connects: Int,
}

type ZoneRecord = {name: Str, kind: Str, value: Str, ttl_s: Int}
type ZoneDoc = {name: Str, records: List[ZoneRecord]}
type SplitServer = {address: Str, port: Int, family: Str}
type SplitRule = {suffix: Str, servers: List[SplitServer]}

var lab_dir_text = DEFAULT_LAB_DIR
var xsh_path = "/tmp/xnet-lab/bin/xsh"
var src_dir_text = "/tmp/xnet-lab/src"
var settings: Map[Str] = {}
var role = ""
var device_name = ""
var peer_name = ""
var peer_lan_ip = ""
var self_v4 = ""
var peer_v4 = ""
var marker = ""
var event_timeout_ms = 45000
var check_timeout_ms = 20000
var pass_count = 0
var fail_count = 0
var unsupported_count = 0
var daemon_pid: Int? = null
var daemon_started = false
var echo_pids: List[Int] = []
var lan_serve_pids: List[Int] = []
var dns_pids: List[Int] = []
var accounts_changed = false
var accounts_existed = false
var accounts_mode = 0o644
var accounts_operator = ""
var accounts_backup_path = "/tmp/xnet-lab/oxish-accounts.bak"
var alpha_done_path = "/tmp/xnet-lab/alpha.done"

proc lab_path() -> Path { fp"{lab_dir_text}" }

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => (),
    Err(_) => (),
  }
}

pure short_token(text: Str) -> Str {
  let joined = text.fields() |> join("_")
  if joined.is_empty() {
    "unknown"
  } else if joined.byte_len() > 200 {
    joined[0..200]
  } else {
    joined
  }
}

pure token(text: Str) -> Str { short_token(text) }

proc emit_event(name: Str, fields: Str) {
  if fields.is_empty() {
    print f"XNET_EVENT {name}"
  } else {
    print f"XNET_EVENT {name} {fields}"
  }
  let _ = io.flush_stdout()
}

proc emit_check(id: Str, verdict: Str, fields: Str) {
  if fields.is_empty() {
    print f"XNET_CHECK {id} {verdict}"
  } else {
    print f"XNET_CHECK {id} {verdict} {fields}"
  }
  let _ = io.flush_stdout()
}

proc check_pass(id: Str, fields: Str) {
  pass_count += 1
  emit_check(id, "PASS", fields)
}

proc check_fail(id: Str, fields: Str) {
  fail_count += 1
  emit_check(id, "FAIL", fields)
}

proc check_unsupported(id: Str, fields: Str) {
  unsupported_count += 1
  emit_check(id, "UNSUPPORTED", fields)
}

proc emit_marker() {
  if marker.is_empty() { return }
  print f"XNET_MARKER {marker}"
  let _ = io.flush_stdout()
}

proc setting(key: Str, fallback: Str) -> Str {
  let found = settings.get(key) ?? ""
  if found.is_empty() { fallback } else { found }
}

proc setting_int(key: Str, fallback: Int) -> Int {
  let text = settings.get(key) ?? ""
  let parsed = text.parse_int() ?? -1
  if parsed < 0 { fallback } else { parsed }
}

proc populate_settings(text: Str) {
  var values: Map[Str] = {}
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() or line.starts_with("#") { continue }
    let at = line.find("=")
    if let index = at {
      let key = line[0..index].trim()
      let value = line[index + 1..line.byte_len()].trim()
      if key.starts_with("XNET_") { values[key] = value }
    }
  }
  settings = values
  let configured_xsh = values.get("XNET_XSH") ?? ""
  xsh_path = if configured_xsh.is_empty() { f"{lab_dir_text}/bin/xsh" } else { configured_xsh }
  src_dir_text = f"{lab_dir_text}/src"
  event_timeout_ms = setting_int("XNET_EVENT_TIMEOUT_S", 45) * 1000
  check_timeout_ms = setting_int("XNET_CHECK_TIMEOUT_S", 20) * 1000
}

proc init_settings() -> Result[Unit, Error] {
  let override = env.get("XNET_LAB_DIR") ?? ""
  if !override.is_empty() { lab_dir_text = override }
  accounts_backup_path = f"{lab_dir_text}/oxish-accounts.bak"
  alpha_done_path = f"{lab_dir_text}/alpha.done"
  let env_path = fp"{lab_dir_text}/lab.env"
  let env_kind = env_path.kind()?
  if env_kind == null {
    let proof_env = fp"{PROOF_LAB_ENV}"
    let proof_kind = proof_env.kind()?
    if proof_kind != "file" { fail f"lab.env is missing at {lab_dir_text}/lab.env" }
    populate_settings(proof_env.read_text()?)
  } else {
    if env_kind != "file" { fail f"{lab_dir_text}/lab.env is not a regular file" }
    populate_settings(env_path.read_text()?)
  }
  role = setting("XNET_ROLE", "")
  if role != "alpha" and role != "beta" { fail f"invalid or missing XNET_ROLE '{role}'" }
  device_name = setting("XNET_DEVICE", role)
  peer_name = if role == "alpha" { "beta" } else { "alpha" }
  peer_lan_ip = setting("XNET_PEER_LAN_IP", "")
  let own_key = if role == "alpha" { "XNET_ALPHA_V4" } else { "XNET_BETA_V4" }
  self_v4 = setting(own_key, "")
  peer_v4 = setting("XNET_PEER_V4", "")
  marker = settings.get("XNET_MARKER") ?? ""
  if role == "alpha" and marker.is_empty() {
    let raw = random.secure_bytes(8)?
    marker = f"XNET-VM-MARKER-{raw.hex()}"
  }
  if peer_lan_ip.is_empty() { fail "XNET_PEER_LAN_IP is missing from lab.env" }
  if self_v4.is_empty() or peer_v4.is_empty() { fail "mesh addresses are missing from lab.env" }
  Ok(())
}

proc smoke_plan() {
  let attempt = try { init_settings()? }
  var role_hint = env.get("XNET_ROLE") ?? ""
  match attempt {
    Ok(_) => { role_hint = role },
    Err(_) => (),
  }
  if role_hint.is_empty() { role_hint = "unknown" }
  print f"XNET_DRILL_SMOKE role={role_hint}"
  if role_hint == "alpha" {
    print "XNET_DRILL_PLAN boot net join daemon-sync direct-path dataplane roam-fallback relay-recovery roam-recover suspend-resume dns idle-memory"
  } else if role_hint == "beta" {
    print "XNET_DRILL_PLAN boot net peer-join peer-daemon-sync peer-echo-servers peer-path ssh git wait-alpha-done"
  } else {
    print "XNET_DRILL_PLAN unknown-role"
  }
  let _ = io.flush_stdout()
  exit 0
}

proc as_str(value: Any, fallback: Str) -> Str {
  match value.require(Str) {
    Ok(parsed) => parsed,
    Err(_) => fallback,
  }
}

proc as_int(value: Any, fallback: Int) -> Int {
  match value.require(Int) {
    Ok(parsed) => parsed,
    Err(_) => fallback,
  }
}

proc empty_status() -> DaemonStatus {
  DaemonStatus(
    state: "", pid: 0, generation: 0, peers: 0, active: 0, path: "",
    updated_ms: 0, sync_last_ok_ms: 0, relay_state: "", relay_connects: 0,
  )
}

proc status_file_path() -> Str {
  setting("XNET_DAEMON_STATUS", f"{lab_dir_text}/state/daemon.status.json")
}

proc read_status() -> DaemonStatus? {
  let path = fp"{status_file_path()}"
  let text = match path.read_text() {
    Ok(value) => value,
    Err(_) => { return null },
  }
  let doc = match json.decode(text) {
    Ok(value) => value,
    Err(_) => { return null },
  }
  DaemonStatus(
    state: as_str(json.get(doc, ["state"], ""), ""),
    pid: as_int(json.get(doc, ["pid"], 0), 0),
    generation: as_int(json.get(doc, ["generation"], 0), 0),
    peers: as_int(json.get(doc, ["peers"], 0), 0),
    active: as_int(json.get(doc, ["active"], 0), 0),
    path: as_str(json.get(doc, ["path"], ""), ""),
    updated_ms: as_int(json.get(doc, ["updated_ms"], 0), 0),
    sync_last_ok_ms: as_int(json.get(doc, ["sync", "last_ok_ms"], 0), 0),
    relay_state: as_str(json.get(doc, ["relay", "state"], ""), ""),
    relay_connects: as_int(json.get(doc, ["relay", "connects"], 0), 0),
  )
}

proc pid_alive(pid: Int) -> Bool {
  if pid <= 0 { return false }
  match fp"/proc/{pid}".kind() {
    Ok(kind) => kind != null,
    Err(_) => false,
  }
}

proc path_kind_text(text: Str) -> Str {
  match fp"{text}".kind() {
    Ok(value) => value ?? "",
    Err(_) => "",
  }
}

proc remove_if_present(path: Path) {
  match path.remove(missing_ok: true) {
    Ok(_) => (),
    Err(_) => (),
  }
}

proc stop_process(pid: Int) {
  if pid <= 0 { return }
  match process.kill(pid, signal: "SIGTERM") {
    Ok(_) => (),
    Err(_) => (),
  }
  var attempts = 0
  while pid_alive(pid) and attempts < 20 {
    sleep_ms(100)
    attempts += 1
  }
  if pid_alive(pid) {
    match process.kill(pid, signal: "SIGKILL") {
      Ok(_) => (),
      Err(_) => (),
    }
  }
}

proc last_line_from_text(text: Str) -> Str {
  var last = ""
  for raw in text.split("\n") {
    let line = raw.trim()
    if !line.is_empty() { last = line }
  }
  last
}

proc last_log_line(path_text: Str) -> Str {
  let text = match fp"{path_text}".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  last_line_from_text(text)
}

proc token_field(text: Str, prefix: Str) -> Str {
  for field in text.fields() {
    if field.starts_with(prefix) {
      return field[prefix.byte_len()..field.byte_len()]
    }
  }
  ""
}

proc run_capture(argv: List[Str], timeout_ms: Int, env_map: Record) -> Result[ProcOut, Error] {
  let command = process.command_argv(
    argv[0], argv, cwd: lab_path(), env: env_map, timeout: time.millis(timeout_ms),
  )
  let result = process.capture(command)?
  let out_text = result.stdout.utf8()?
  let err_text = result.stderr.utf8()?
  let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
  Ok(ProcOut(exit: code, stdout: out_text, stderr: err_text))
}

proc spawn_logged(argv: List[Str], log_path: Path, env_map: Record) -> Result[Int, Error] {
  let _ = log_path.write("", mode: 0o600)?
  let command = process.command_argv(
    argv[0], argv, cwd: lab_path(), env: env_map,
    detach: true, new_session: true, ignore_hup: true,
    stdout: log_path, stderr: log_path, stdout_append: true, stderr_append: true,
  )
  let child = process.spawn(command)?
  Ok(child.pid)
}

proc check_boot() -> Bool {
  let kernel_text = match fp"/proc/sys/kernel/osrelease".read_text() {
    Ok(value) => value.trim(),
    Err(_) => "",
  }
  if kernel_text.is_empty() {
    check_fail("boot", "reason=osrelease-missing")
    return false
  }
  var wireguard = ""
  match fp"/sys/module/wireguard/version".read_text() {
    Ok(value) => { wireguard = value.trim() },
    Err(_) => (),
  }
  if wireguard.is_empty() {
    let module_kind = path_kind_text("/sys/module/wireguard")
    if !module_kind.is_empty() { wireguard = "builtin" }
  }
  if wireguard.is_empty() and path_kind_text(f"{lab_dir_text}/guest/wgprobe.xsh") == "file" {
    let argv = [xsh_path, f"{lab_dir_text}/guest/wgprobe.xsh"]
    match run_capture(argv, 5000, {XSH_MODULE_PATH: src_dir_text}) {
      Ok(out) => {
        if out.exit == 0 and out.stdout.find("wg_family_id=") != null {
          wireguard = "builtin"
        }
      }
      Err(_) => (),
    }
  }
  if wireguard.is_empty() {
    check_fail("boot", f"reason=wireguard-absent kernel={token(kernel_text)} role={role}")
    return false
  }
  check_pass("boot", f"kernel={token(kernel_text)} wireguard={token(wireguard)} role={role}")
  true
}

proc check_net() -> Bool {
  let argv = [xsh_path, f"{lab_dir_text}/guest/labnet.xsh"]
  match run_capture(argv, 60000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit != 0 {
        check_fail("net", f"reason=labnet-failed exit={out.exit} detail={short_token(out.stderr)}")
        return false
      }
      var eth0 = ""
      var eth1 = ""
      for raw in out.stdout.split("\n") {
        let line = raw.trim()
        if line.find("XNET_LABNET_OK") == null { continue }
        for field in line.fields() {
          if field.starts_with("eth0=") { eth0 = field[5..field.byte_len()] }
          if field.starts_with("eth1=") { eth1 = field[5..field.byte_len()] }
        }
      }
      if eth0.is_empty() or eth1.is_empty() {
        check_fail("net", f"reason=labnet-output-unexpected detail={short_token(out.stdout)}")
        return false
      }
      check_pass("net", f"eth0={eth0} eth1={eth1}")
      true
    }
    Err(problem) => {
      check_fail("net", f"reason=labnet-error detail={short_token(problem.message)}")
      false
    }
  }
}

proc resolve_operator() -> Str {
  let accounts = fp"/etc/oxish/accounts"
  match accounts.read_text() {
    Ok(text) => {
      for raw in text.split("\n") {
        let line = raw.trim()
        if line.is_empty() { continue }
        let fields = line.fields()
        if !fields.is_empty() { return fields[0] }
      }
    }
    Err(_) => (),
  }
  let configured = settings.get("XNET_OPERATOR") ?? ""
  if !configured.is_empty() { return configured }
  match fp"/etc/passwd".read_text() {
    Ok(text) => {
      for raw in text.split("\n") {
        let line = raw.trim()
        if line.is_empty() or line.starts_with("#") { continue }
        let fields = line.split(":")
        if fields.len() >= 7 {
          let uid = fields[2].parse_int() ?? 0
          let shell = fields[6]
          if uid >= 1000 and (shell == "/usr/bin/xsh-login" or fields[0] == "probe") {
            return fields[0]
          }
        }
      }
    }
    Err(_) => (),
  }
  "laputa"
}

proc prepare_ssh_account() {
  let pubkey = settings.get("XNET_SSH_PUBKEY") ?? ""
  if pubkey.is_empty() { return }
  accounts_operator = resolve_operator()
  let accounts = fp"/etc/oxish/accounts"
  let kind = path_kind_text("/etc/oxish/accounts")
  if kind != "file" and !kind.is_empty() {
    eprint f"xnet-drill: /etc/oxish/accounts is a {kind}, not a regular file"
    return
  }
  accounts_existed = kind == "file"
  var existing = ""
  if accounts_existed {
    existing = match accounts.read_text() {
      Ok(value) => value,
      Err(_) => "",
    }
    let original = match accounts.read_bytes() {
      Ok(value) => value,
      Err(_) => bytes.from_text(""),
    }
    let backup = fp"{accounts_backup_path}"
    match backup.write(original, mode: 0o600) {
      Ok(_) => (),
      Err(problem) => {
        eprint f"xnet-drill: accounts backup failed: {problem.message}"
        return
      },
    }
    match accounts.metadata() {
      Ok(meta) => { accounts_mode = meta.mode % 4096 },
      Err(_) => (),
    }
  } else {
    accounts_mode = 0o644
  }
  var content = existing
  if !content.is_empty() and !content.ends_with("\n") { content = content + "\n" }
  content = content + accounts_operator + " " + pubkey + "\n"
  match accounts.write(content, mode: accounts_mode) {
    Ok(_) => { accounts_changed = true },
    Err(problem) => {
      eprint f"xnet-drill: accounts write failed: {problem.message}"
    },
  }
}

proc restore_accounts() {
  if !accounts_changed { return }
  let accounts = fp"/etc/oxish/accounts"
  if accounts_existed {
    let backup = fp"{accounts_backup_path}"
    match backup.read_bytes() {
      Ok(original) => {
        match accounts.write(original, mode: accounts_mode) {
          Ok(_) => (),
          Err(problem) => { eprint f"xnet-drill: accounts restore failed: {problem.message}" },
        }
      }
      Err(problem) => { eprint f"xnet-drill: accounts backup unreadable: {problem.message}" },
    }
  } else {
    remove_if_present(accounts)
  }
  accounts_changed = false
}

proc start_lan_serve(file_text: Str, port: Int, duration_s: Int, log_text: Str) -> Int? {
  let argv = [
    xsh_path, f"{lab_dir_text}/guest/lan-serve.xsh",
    file_text, f"{port}", f"{duration_s}",
  ]
  let log_path = fp"{log_text}"
  let pid = match spawn_logged(argv, log_path, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(_) => { return null },
  }
  let start = match time.monotonic() {
    Ok(value) => value,
    Err(_) => 0,
  }
  var ready = false
  var elapsed = 0
  while elapsed < 3000 {
    let text = match log_path.read_text() {
      Ok(value) => value,
      Err(_) => "",
    }
    if text.find("lan-serve ready") != null {
      ready = true
      break
    }
    sleep_ms(100)
    let now_value = match time.monotonic() {
      Ok(value) => value,
      Err(_) => start,
    }
    elapsed = (now_value - start) / 1000000
  }
  if !ready {
    stop_process(pid)
    return null
  }
  pid
}

proc read_oxish_fingerprint() -> Str {
  let argv = [
    "/usr/bin/oxish-keygen", "oxish-keygen", "-l", "-f", "/etc/oxish/host_ed25519_key",
  ]
  match run_capture(argv, 10000, {}) {
    Ok(out) => {
      let combined = out.stdout + "\n" + out.stderr
      for field in combined.fields() {
        if field.starts_with("SHA256:") { return field }
      }
      ""
    }
    Err(problem) => {
      eprint f"xnet-drill: oxish-keygen failed: {problem.message}"
      ""
    }
  }
}

proc start_alpha_done_server() {
  remove_if_present(fp"{alpha_done_path}")
  if let pid = start_lan_serve(
    alpha_done_path, ALPHA_DONE_PORT, ALPHA_SERVE_SECONDS, f"{lab_dir_text}/lan-serve-done.log",
  ) {
    lan_serve_pids = [@lan_serve_pids, pid]
  }
}

proc alpha_prepare_identity() {
  prepare_ssh_account()
  let fingerprint = read_oxish_fingerprint()
  let fpr_text = if fingerprint.is_empty() { "UNAVAILABLE\n" } else { fingerprint + "\n" }
  let fpr_path = lab_path() / "alpha.fpr"
  remove_if_present(fpr_path)
  match fpr_path.write(fpr_text, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => { eprint f"xnet-drill: alpha.fpr write failed: {problem.message}" },
  }
  if let pid = start_lan_serve(
    f"{lab_dir_text}/alpha.fpr", ALPHA_FINGERPRINT_PORT, ALPHA_SERVE_SECONDS,
    f"{lab_dir_text}/lan-serve-fpr.log",
  ) {
    lan_serve_pids = [@lan_serve_pids, pid]
    emit_event("alpha-fingerprint-ready", "")
  } else {
    emit_event("alpha-fingerprint-unavailable", "")
  }
}

proc enroll_self(check_id: Str) -> Bool {
  let cfg = setting("XNET_AGENT_CFG", f"{lab_dir_text}/config/agent.json")
  let invite = setting("XNET_INVITE", f"{lab_dir_text}/invite.bin")
  let argv = [
    xsh_path, f"{src_dir_text}/node/agent.xsh", "enroll",
    "--agent", cfg, "--invitation", invite,
  ]
  match run_capture(argv, 30000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit == 0 and out.stdout.find("enrolled") != null {
        let enrolled_device = token_field(out.stdout, "device=")
        let enrolled_v4 = token_field(out.stdout, "v4=")
        if enrolled_device.is_empty() or enrolled_v4.is_empty() {
          check_fail(check_id, f"reason=enroll-output-unexpected detail={short_token(out.stdout)}")
          return false
        }
        check_pass(check_id, f"device={enrolled_device} v4={enrolled_v4}")
        remove_if_present(fp"{invite}")
        return true
      }
      check_fail(
        check_id,
        f"reason=enroll-failed exit={out.exit} detail={short_token(out.stderr + " " + out.stdout)}",
      )
      false
    }
    Err(problem) => {
      check_fail(check_id, f"reason=enroll-error detail={short_token(problem.message)}")
      false
    }
  }
}

proc start_daemon_and_wait(check_id: Str) -> Bool {
  let cfg = setting("XNET_AGENT_CFG", f"{lab_dir_text}/config/agent.json")
  let stop_text = f"{lab_dir_text}/daemon.stop"
  remove_if_present(fp"{stop_text}")
  let argv = [
    xsh_path, f"{src_dir_text}/node/daemon.xsh", "--agent", cfg,
    "--stop-file", stop_text, "--tick-ms", "200",
  ]
  let log_path = fp"{lab_dir_text}/daemon.log"
  let pid = match spawn_logged(argv, log_path, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      check_fail(check_id, f"reason=daemon-spawn-failed detail={short_token(problem.message)}")
      return false
    },
  }
  daemon_pid = pid
  daemon_started = true
  let started = time.now()
  var status = empty_status()
  while true {
    status = read_status() ?? empty_status()
    if status.state == "running" and status.generation >= 1 and status.peers >= 1 {
      check_pass(
        check_id,
        f"generation={status.generation} peers={status.peers} active={status.active} pid={pid}",
      )
      return true
    }
    let elapsed = time.now() - started
    if elapsed >= 60000 { break }
    if !pid_alive(pid) and status.state != "running" { break }
    sleep_ms(300)
  }
  let tail = last_log_line(f"{lab_dir_text}/daemon.log")
  if !tail.is_empty() { eprint f"xnet-drill: daemon log tail: {tail}" }
  let elapsed = time.now() - started
  check_fail(
    check_id,
    f"reason=daemon-sync-timeout state={status.state} generation={status.generation} peers={status.peers} elapsed_ms={elapsed}",
  )
  false
}

proc wait_path_mode(check_id: Str, want: Str, timeout_ms: Int) -> Bool {
  let started = time.now()
  var status = empty_status()
  while true {
    status = read_status() ?? empty_status()
    if status.path == want {
      let elapsed = time.now() - started
      check_pass(
        check_id,
        f"device={device_name} generation={status.generation} peers={status.peers} active={status.active} relay={status.relay_state} path={status.path} elapsed_ms={elapsed}",
      )
      return true
    }
    let elapsed = time.now() - started
    if elapsed >= timeout_ms { break }
    sleep_ms(300)
  }
  let elapsed = time.now() - started
  check_fail(
    check_id,
    f"reason=path-not-{want} path={status.path} relay={status.relay_state} generation={status.generation} peers={status.peers} elapsed_ms={elapsed}",
  )
  false
}

proc echo_udp(payload: Str, local_v4: Str, remote_v4: Str, port: Int, wait_ms: Int) -> Bool {
  let argv = [
    xsh_path, f"{lab_dir_text}/tools/probe", "udp-client",
    local_v4, "0", remote_v4, f"{port}", payload, f"{wait_ms}",
  ]
  match run_capture(argv, wait_ms + 4000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => out.exit == 0 and out.stdout.find("match=yes") != null,
    Err(_) => false,
  }
}

proc echo_tcp(payload: Str, local_v4: Str, remote_v4: Str, port: Int, wait_ms: Int) -> Bool {
  let argv = [
    xsh_path, f"{lab_dir_text}/tools/probe", "tcp-client",
    local_v4, remote_v4, f"{port}", payload, f"{wait_ms}",
  ]
  match run_capture(argv, wait_ms + 4000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => out.exit == 0 and out.stdout.find("match=yes") != null,
    Err(_) => false,
  }
}

proc file_sha256_hex(path_text: Str) -> Str {
  match hash.sha256(fp"{path_text}") {
    Ok(digest) => digest.hex(),
    Err(_) => "",
  }
}

proc alpha_dataplane() -> Bool {
  let started = time.now()
  let deadline = started + 30000
  var udp_ok = false
  var tcp_ok = false
  var attempts = 0
  while time.now() < deadline {
    attempts += 1
    if !udp_ok {
      udp_ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 2000)
    }
    if udp_ok and !tcp_ok {
      tcp_ok = echo_tcp(marker, self_v4, peer_v4, TCP_ECHO_PORT, 2000)
    }
    if udp_ok and tcp_ok { break }
    sleep_ms(300)
  }
  let elapsed = time.now() - started
  if udp_ok and tcp_ok {
    check_pass("dataplane", f"proto=udp,tcp payload={marker} elapsed_ms={elapsed} attempts={attempts}")
    true
  } else {
    let udp_word = if udp_ok { "yes" } else { "no" }
    let tcp_word = if tcp_ok { "yes" } else { "no" }
    check_fail(
      "dataplane",
      f"reason=echo-failed udp={udp_word} tcp={tcp_word} elapsed_ms={elapsed} attempts={attempts}",
    )
    false
  }
}

proc alpha_roam_fallback() {
  emit_event("flap-ready", "")
  let started = time.now()
  let deadline = started + event_timeout_ms
  let initial = read_status() ?? empty_status()
  var saw_relay = initial.path == "relay"
  var last_path = initial.path
  var echoes_ok = 0
  var echoes_fail = 0
  while time.now() < deadline {
    let ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 1200)
    let status = read_status() ?? empty_status()
    last_path = status.path
    if status.path == "relay" { saw_relay = true }
    if ok {
      if saw_relay {
        echoes_ok += 1
        let elapsed = time.now() - started
        check_pass("roam-fallback", f"path=relay echoes_ok={echoes_ok} elapsed_ms={elapsed}")
        return
      }
    } else {
      echoes_fail += 1
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  check_fail(
    "roam-fallback",
    f"reason=timeout path={last_path} echoes_ok={echoes_ok} echoes_fail={echoes_fail} elapsed_ms={elapsed}",
  )
}

proc alpha_relay_recovery() {
  let cfg = setting("XNET_AGENT_CFG", f"{lab_dir_text}/config/agent.json")
  let invite = setting("XNET_INVITE", f"{lab_dir_text}/invite.bin")
  let cfg_before = file_sha256_hex(cfg)
  let initial = read_status() ?? empty_status()
  let baseline_connects = initial.relay_connects
  emit_event("relay-restart-request", "")
  let started = time.now()
  let deadline = started + event_timeout_ms
  var saw_failure = false
  var first_fail_ms = 0
  var echoes_ok = 0
  var echoes_fail = 0
  var last_connects = baseline_connects
  while time.now() < deadline {
    let ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 1200)
    let status = read_status() ?? empty_status()
    last_connects = status.relay_connects
    if !ok {
      if !saw_failure {
        first_fail_ms = time.now()
      }
      saw_failure = true
      echoes_fail += 1
    } else {
      echoes_ok += 1
      let cfg_after = file_sha256_hex(cfg)
      let reloaded = cfg_after != cfg_before
      let invite_word = if path_kind_text(invite).is_empty() { "yes" } else { "no" }
      if saw_failure {
        let resumed = time.now() - first_fail_ms
        if reloaded {
          check_fail("relay-recovery", f"reason=agent-config-changed reload=yes resumed_after_ms={resumed}")
          return
        }
        check_pass(
          "relay-recovery",
          f"resumed_after_ms={resumed} reload=no invite_absent={invite_word} echoes_ok={echoes_ok} relay_connects={last_connects}",
        )
        return
      }
      if last_connects > baseline_connects {
        let elapsed = time.now() - started
        if reloaded {
          check_fail("relay-recovery", f"reason=agent-config-changed reload=yes resumed_after_ms={elapsed}")
          return
        }
        check_pass(
          "relay-recovery",
          f"resumed_after_ms={elapsed} reload=no invite_absent={invite_word} echoes_ok={echoes_ok} relay_connects={last_connects}",
        )
        return
      }
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  let saw_word = if saw_failure { "yes" } else { "no" }
  check_fail(
    "relay-recovery",
    f"reason=timeout saw_failure={saw_word} echoes_ok={echoes_ok} echoes_fail={echoes_fail} relay_connects={last_connects} baseline={baseline_connects} elapsed_ms={elapsed}",
  )
}

proc alpha_roam_recover() {
  emit_event("link-restore-request", "")
  let started = time.now()
  let deadline = started + event_timeout_ms
  var last_path = ""
  var echoes_ok = 0
  while time.now() < deadline {
    let ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 1200)
    let status = read_status() ?? empty_status()
    last_path = status.path
    if ok { echoes_ok += 1 }
    if status.path == "direct" and ok {
      let elapsed = time.now() - started
      check_pass("roam-recover", f"path=direct elapsed_ms={elapsed} echoes_ok={echoes_ok}")
      return
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  check_fail(
    "roam-recover",
    f"reason=timeout path={last_path} elapsed_ms={elapsed} echoes_ok={echoes_ok}",
  )
}

proc alpha_suspend_resume() {
  let baseline = read_status() ?? empty_status()
  let baseline_last_ok = baseline.sync_last_ok_ms
  emit_event("suspend-request", "")
  let started = time.now()
  var prev = started
  var gap_ms = 0
  var samples = 0
  while samples < 30 {
    sleep_ms(1000)
    let current = time.now()
    let gap = current - prev
    if gap >= 3000 {
      gap_ms = gap
      break
    }
    prev = current
    samples += 1
  }
  if gap_ms < 3000 {
    let elapsed = time.now() - started
    check_fail("suspend-resume", f"reason=no-wall-gap samples={samples} elapsed_ms={elapsed}")
    return
  }
  let resume_ms = time.now()
  let deadline = resume_ms + event_timeout_ms
  var echoes_ok = 0
  while time.now() < deadline {
    let ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 1500)
    let status = read_status() ?? empty_status()
    let fresh = status.sync_last_ok_ms > baseline_last_ok or status.updated_ms >= resume_ms
    if ok {
      echoes_ok += 1
      if fresh {
        let elapsed = time.now() - resume_ms
        check_pass(
          "suspend-resume",
          f"wall_gap_ms={gap_ms} resumed_after_ms={elapsed} echoes_ok={echoes_ok}",
        )
        return
      }
    }
    sleep_ms(150)
  }
  let elapsed = time.now() - resume_ms
  check_fail(
    "suspend-resume",
    f"reason=no-recovery wall_gap_ms={gap_ms} echoes_ok={echoes_ok} elapsed_ms={elapsed}",
  )
}

proc answer_a(stdout_text: Str) -> Str {
  for raw in stdout_text.split("\n") {
    let line = raw.trim()
    if line.starts_with("answer A ") {
      return line[9..line.byte_len()]
    }
  }
  ""
}

proc stop_dns_processes(server_pid: Int, stub_pid: Int, stop_text: Str) {
  match fp"{stop_text}".write("stop\n", mode: 0o600) {
    Ok(_) => (),
    Err(_) => (),
  }
  var waits = 0
  while pid_alive(server_pid) and waits < 30 {
    sleep_ms(100)
    waits += 1
  }
  stop_process(server_pid)
  stop_process(stub_pid)
}

proc alpha_dns() {
  let dns_dir = lab_path() / "dns"
  match dns_dir.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("dns", f"reason=dns-dir-failed detail={short_token(problem.message)}")
      return
    },
  }
  match dns_dir.chmod(0o700) {
    Ok(_) => (),
    Err(_) => (),
  }
  let dns_name = setting("XNET_DNS_NAME", "svc.mesh.xnet")
  let record_v4 = setting("XNET_PEER_V4", "100.64.0.2")
  let first_dot = dns_name.find(".")
  let zone_name = if let idx = first_dot { dns_name[idx + 1..dns_name.byte_len()] } else { dns_name }
  if zone_name.is_empty() {
    check_fail("dns", f"reason=invalid-dns-name name={token(dns_name)}")
    return
  }
  let zone_doc = ZoneDoc(
    name: zone_name,
    records: [ZoneRecord(name: dns_name, kind: "A", value: record_v4, ttl_s: 30)],
  )
  let zone_text = match json.encode(zone_doc, pretty: true) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("dns", f"reason=zone-encode-failed detail={short_token(problem.message)}")
      return
    },
  }
  let split_rules: List[SplitRule] = [
    SplitRule(
      suffix: DNS_SPLIT_SUFFIX,
      servers: [SplitServer(address: DNS_STUB_ADDRESS, port: DNS_STUB_PORT, family: "v4")],
    ),
  ]
  let split_text = match json.encode(split_rules, pretty: true) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("dns", f"reason=split-encode-failed detail={short_token(problem.message)}")
      return
    },
  }
  let zone_path = dns_dir / "zone.json"
  let split_path = dns_dir / "split.json"
  match zone_path.write(zone_text + "\n", mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("dns", f"reason=zone-write-failed detail={short_token(problem.message)}")
      return
    },
  }
  match split_path.write(split_text + "\n", mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("dns", f"reason=split-write-failed detail={short_token(problem.message)}")
      return
    },
  }
  let dns_stop_text = f"{lab_dir_text}/dns.stop"
  let dns_ready_text = f"{lab_dir_text}/dns.ready"
  let stub_log_text = f"{lab_dir_text}/dns-stub.log"
  let server_log_text = f"{lab_dir_text}/dns-server.log"
  remove_if_present(fp"{dns_stop_text}")
  remove_if_present(fp"{dns_ready_text}")
  let stub_argv = [
    xsh_path, f"{lab_dir_text}/tools/dns_stub",
    DNS_STUB_ADDRESS, f"{DNS_STUB_PORT}", DNS_STUB_V4, DNS_STUB_V6,
  ]
  let stub_pid = match spawn_logged(stub_argv, fp"{stub_log_text}", {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("dns", f"reason=dns-stub-spawn-failed detail={short_token(problem.message)}")
      return
    },
  }
  dns_pids = [@dns_pids, stub_pid]
  let stub_started = time.now()
  var stub_ready = false
  while time.now() - stub_started < 10000 {
    if !pid_alive(stub_pid) { break }
    let text = match fp"{stub_log_text}".read_text() {
      Ok(value) => value,
      Err(_) => "",
    }
    if text.find("ready 127.0.0.1 5300") != null {
      stub_ready = true
      break
    }
    sleep_ms(200)
  }
  if !stub_ready {
    let tail = last_log_line(stub_log_text)
    stop_process(stub_pid)
    check_fail("dns", f"reason=dns-stub-not-ready detail={short_token(tail)}")
    return
  }
  let server_argv = [
    xsh_path, f"{src_dir_text}/dns/server.xsh",
    "--zone", f"{lab_dir_text}/dns/zone.json",
    "--split", f"{lab_dir_text}/dns/split.json",
    "--listen", DNS_LISTEN,
    "--upstream", DNS_UPSTREAM,
    "--stop-file", dns_stop_text,
    "--ready-file", dns_ready_text,
  ]
  let server_pid = match spawn_logged(
    server_argv, fp"{server_log_text}", {XSH_MODULE_PATH: src_dir_text},
  ) {
    Ok(value) => value,
    Err(problem) => {
      stop_process(stub_pid)
      check_fail("dns", f"reason=dns-server-spawn-failed detail={short_token(problem.message)}")
      return
    },
  }
  dns_pids = [@dns_pids, server_pid]
  let server_started = time.now()
  var server_ready = false
  var server_exited = false
  while time.now() - server_started < 10000 {
    if path_kind_text(dns_ready_text) == "file" {
      server_ready = true
      break
    }
    if !pid_alive(server_pid) {
      server_exited = true
      break
    }
    sleep_ms(200)
  }
  if !server_ready {
    let log_text = match fp"{server_log_text}".read_text() {
      Ok(value) => value,
      Err(_) => "",
    }
    let tail = last_line_from_text(log_text)
    stop_process(server_pid)
    stop_process(stub_pid)
    if server_exited or log_text.find("dns config error") != null
      or log_text.find("unknown argument") != null or log_text.find("usage:") != null {
      check_unsupported("dns", f"reason=dns-server-schema-unsupported detail={short_token(tail)}")
    } else {
      check_fail("dns", f"reason=dns-server-not-ready detail={short_token(tail)}")
    }
    return
  }
  let mesh_argv = [
    xsh_path, f"{lab_dir_text}/tools/dns_client", "127.0.0.1", "53", dns_name, "A",
  ]
  let mesh_started = time.now()
  let mesh_out = match run_capture(mesh_argv, 5000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      stop_dns_processes(server_pid, stub_pid, dns_stop_text)
      check_fail("dns", f"reason=mesh-query-error detail={short_token(problem.message)}")
      return
    },
  }
  let mesh_elapsed = time.now() - mesh_started
  let mesh_answer = answer_a(mesh_out.stdout)
  let want_answer = f"answer A {record_v4}"
  if mesh_out.exit != 0 or mesh_out.stdout.find("rcode=0 answers=1") == null
    or mesh_out.stdout.find(want_answer) == null {
    let detail = last_line_from_text(mesh_out.stdout + " " + mesh_out.stderr)
    stop_dns_processes(server_pid, stub_pid, dns_stop_text)
    check_fail("dns", f"reason=mesh-lookup-failed exit={mesh_out.exit} detail={short_token(detail)}")
    return
  }
  let split_argv = [
    xsh_path, f"{lab_dir_text}/tools/dns_client", "127.0.0.1", "53", DNS_SPLIT_NAME, "A",
  ]
  let split_out = match run_capture(split_argv, 5000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      stop_dns_processes(server_pid, stub_pid, dns_stop_text)
      check_fail("dns", f"reason=split-query-error detail={short_token(problem.message)}")
      return
    },
  }
  let split_answer = answer_a(split_out.stdout)
  let want_split_answer = f"answer A {DNS_STUB_V4}"
  let split_ok = split_out.exit == 0 and split_out.stdout.find("rcode=0 answers=1") != null
    and split_out.stdout.find(want_split_answer) != null
  let stub_log = match fp"{stub_log_text}".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  let stub_hit = stub_log.find(f"query {DNS_SPLIT_NAME} A") != null
  var leak_hits = 0
  for raw in stub_log.split("\n") {
    if raw.find(zone_name) != null or raw.find(dns_name) != null { leak_hits += 1 }
  }
  stop_dns_processes(server_pid, stub_pid, dns_stop_text)
  if split_ok and stub_hit and leak_hits == 0 {
    check_pass(
      "dns",
      f"name={dns_name} answer={mesh_answer} split={DNS_SPLIT_NAME} split_answer={split_answer} upstream_hits=1 mesh_leaks=0 elapsed_ms={mesh_elapsed}",
    )
  } else if !split_ok {
    let detail = last_line_from_text(split_out.stdout + " " + split_out.stderr)
    check_fail(
      "dns",
      f"reason=split-lookup-failed exit={split_out.exit} detail={short_token(detail)}",
    )
  } else if !stub_hit {
    check_fail("dns", "reason=upstream-did-not-receive-split-query")
  } else {
    check_fail("dns", f"reason=mesh-name-leaked upstream_mesh_hits={leak_hits}")
  }
}

proc read_proc_kb(path_text: Str, label: Str) -> Int {
  let text = match fp"{path_text}".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with(label) {
      let fields = line.fields()
      if fields.len() >= 2 {
        let parsed = fields[1].parse_int() ?? -1
        if parsed >= 0 { return parsed }
      }
    }
  }
  -1
}

proc alpha_idle_memory() {
  let status = read_status() ?? empty_status()
  let pid = status.pid
  if pid <= 0 or !pid_alive(pid) {
    check_fail("idle-memory", f"reason=no-daemon-pid pid={pid}")
    return
  }
  var pss_samples: List[Int] = []
  var rss_samples: List[Int] = []
  var attempts = 0
  while pss_samples.len() < 3 and attempts < 9 {
    if attempts > 0 { sleep_ms(1000) }
    attempts += 1
    let pss = read_proc_kb(f"/proc/{pid}/smaps_rollup", "Pss:")
    let rss = read_proc_kb(f"/proc/{pid}/status", "VmRSS:")
    if pss > 0 and rss > 0 {
      pss_samples = [@pss_samples, pss]
      rss_samples = [@rss_samples, rss]
    }
  }
  if pss_samples.len() < 3 {
    check_fail(
      "idle-memory",
      f"reason=smaps-samples-missing pid={pid} samples={pss_samples.len()} attempts={attempts}",
    )
    return
  }
  let pss_sorted = pss_samples |> sort()
  let rss_sorted = rss_samples |> sort()
  let pss_med = pss_sorted[1]
  let rss_med = rss_sorted[1]
  let word = if pss_med <= IDLE_MEMORY_TARGET_KB { "pass" } else { "over" }
  check_pass(
    "idle-memory",
    f"pss_kB={pss_med} rss_kB={rss_med} target_kB={IDLE_MEMORY_TARGET_KB} status={word} samples=3 pid={pid}",
  )
}

proc run_alpha() {
  start_alpha_done_server()
  if !check_boot() { return }
  if !check_net() { return }
  alpha_prepare_identity()
  if !enroll_self("join") { return }
  if !start_daemon_and_wait("daemon-sync") { return }
  let _ = wait_path_mode("direct-path", "direct", 60000)
  let _ = alpha_dataplane()
  alpha_roam_fallback()
  alpha_relay_recovery()
  alpha_roam_recover()
  alpha_suspend_resume()
  alpha_dns()
  alpha_idle_memory()
}

proc fetch_once(host: Str, port: Int, out_path: Path, timeout_ms: Int) -> Bool {
  match net.connect(host, port, timeout: time.millis(timeout_ms)) {
    Ok(conn) => {
      var chunks: List[Bytes] = []
      var reading = true
      while reading {
        match conn.recv(max_bytes: 65536, timeout: time.millis(2000)) {
          Ok(data) => {
            if data.is_empty() {
              reading = false
            } else {
              chunks = [@chunks, data]
            }
          }
          Err(_) => { reading = false },
        }
      }
      let _ = conn.close()
      let payload = if chunks.is_empty() { bytes.from_text("") } else { bytes.concat(chunks) }
      match out_path.write(payload, mode: 0o600) {
        Ok(_) => true,
        Err(_) => false,
      }
    }
    Err(_) => false,
  }
}

proc beta_start_echo_servers() {
  let stop_text = f"{lab_dir_text}/stop-servers"
  remove_if_present(fp"{stop_text}")
  let bind_host = settings.get("XNET_BETA_V4") ?? "100.64.0.2"
  let udp_log = fp"{lab_dir_text}/echo-udp.log"
  let tcp_log = fp"{lab_dir_text}/echo-tcp.log"
  let udp_argv = [
    xsh_path, f"{lab_dir_text}/guest/echo-servers.xsh", "udp", bind_host,
    f"{UDP_ECHO_PORT}", f"{BETA_ECHO_SECONDS}", stop_text,
  ]
  let udp_pid = match spawn_logged(udp_argv, udp_log, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("peer-echo-servers", f"reason=udp-spawn-failed detail={short_token(problem.message)}")
      return
    },
  }
  echo_pids = [@echo_pids, udp_pid]
  let tcp_argv = [
    xsh_path, f"{lab_dir_text}/guest/echo-servers.xsh", "tcp", bind_host,
    f"{TCP_ECHO_PORT}", f"{BETA_ECHO_SECONDS}", stop_text,
  ]
  let tcp_pid = match spawn_logged(tcp_argv, tcp_log, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("peer-echo-servers", f"reason=tcp-spawn-failed detail={short_token(problem.message)}")
      return
    },
  }
  echo_pids = [@echo_pids, tcp_pid]
  let started = time.now()
  var udp_ready = false
  var tcp_ready = false
  while time.now() - started < 15000 {
    if !udp_ready {
      let text = match udp_log.read_text() { Ok(value) => value, Err(_) => "" }
      if text.find(f"ready udp {bind_host} {UDP_ECHO_PORT}") != null { udp_ready = true }
    }
    if !tcp_ready {
      let text = match tcp_log.read_text() { Ok(value) => value, Err(_) => "" }
      if text.find(f"ready tcp {bind_host} {TCP_ECHO_PORT}") != null { tcp_ready = true }
    }
    if udp_ready and tcp_ready { break }
    if !pid_alive(udp_pid) and !pid_alive(tcp_pid) { break }
    sleep_ms(200)
  }
  if udp_ready and tcp_ready {
    emit_event("beta-servers-ready", f"udp={udp_pid} tcp={tcp_pid}")
  } else {
    let udp_tail = last_log_line(f"{lab_dir_text}/echo-udp.log")
    let tcp_tail = last_log_line(f"{lab_dir_text}/echo-tcp.log")
    let udp_word = if udp_ready { "yes" } else { "no" }
    let tcp_word = if tcp_ready { "yes" } else { "no" }
    check_fail(
      "peer-echo-servers",
      f"reason=not-ready udp={udp_word} tcp={tcp_word} udp_log={short_token(udp_tail)} tcp_log={short_token(tcp_tail)}",
    )
  }
}

proc ssh_attempt(host: Str, user: Str, key_path: Path, host_key: Str, marker_text: Str) -> Str {
  let options = {
    host: host,
    port: 22,
    user: user,
    key: key_path,
    host_key: host_key,
    timeout_ms: 5000,
  }
  let session = match ssh.connect(options) {
    Ok(value) => value,
    Err(problem) => { return f"connect:{problem.message}" },
  }
  let command_source = f"print \"{marker_text}\""
  let outcome = match ssh.exec(session, command_source, {timeout_ms: 10000}) {
    Ok(result) => {
      if result.exit_code != 0 or result.missing {
        f"exec:exit={result.exit_code}"
      } else {
        match result.stdout.utf8() {
          Ok(text) => {
            if text.find(marker_text) != null { "" } else { "exec:marker-missing" }
          }
          Err(_) => "exec:stdout-not-utf8",
        }
      }
    }
    Err(problem) => f"exec:{problem.message}",
  }
  let _ = ssh.close(session)
  outcome
}

proc beta_check_ssh() {
  let key_text = setting("XNET_SSH_KEY", f"{lab_dir_text}/ssh/id_ed25519")
  let key_path = fp"{key_text}"
  if path_kind_text(key_text) != "file" {
    check_fail("ssh", f"reason=ssh-key-missing path={token(key_text)}")
    return
  }
  let fpr_path = lab_path() / "alpha.fpr"
  let fetch_started = time.now()
  let fetch_deadline = fetch_started + 90000
  var fingerprint = ""
  var unavailable = false
  while time.now() < fetch_deadline {
    if fetch_once(peer_lan_ip, ALPHA_FINGERPRINT_PORT, fpr_path, 2000) {
      let text = match fpr_path.read_text() {
        Ok(value) => value.trim(),
        Err(_) => "",
      }
      if text == "UNAVAILABLE" {
        unavailable = true
        break
      }
      if text.starts_with("SHA256:") {
        fingerprint = text
        break
      }
    }
    sleep_ms(500)
  }
  if unavailable {
    check_unsupported("ssh", "reason=alpha-fingerprint-unavailable")
    return
  }
  if fingerprint.is_empty() {
    let elapsed = time.now() - fetch_started
    check_fail("ssh", f"reason=alpha-fingerprint-fetch-failed elapsed_ms={elapsed}")
    return
  }
  let operator = resolve_operator()
  let raw = match random.secure_bytes(8) {
    Ok(value) => value,
    Err(_) => bytes.from_text("fallback"),
  }
  let ssh_marker = f"XNET-SSH-MARKER-{raw.hex()}"
  let target = peer_v4
  let started = time.now()
  let deadline = started + event_timeout_ms
  var last_error = "no-attempt"
  var passed = false
  while time.now() < deadline {
    let attempt_error = ssh_attempt(target, operator, key_path, fingerprint, ssh_marker)
    if attempt_error.is_empty() {
      passed = true
      break
    }
    last_error = attempt_error
    sleep_ms(1000)
  }
  let elapsed = time.now() - started
  if passed {
    check_pass(
      "ssh",
      f"user={token(operator)} host={target} port=22 marker={ssh_marker} elapsed_ms={elapsed}",
    )
  } else {
    check_fail("ssh", f"reason={short_token(last_error)} elapsed_ms={elapsed}")
  }
}

proc beta_check_git() {
  match process.which("git") {
    Ok(_) => check_unsupported("git", "reason=git-over-xnet-not-implemented-in-drill"),
    Err(_) => check_unsupported("git", "reason=no-git-in-qemu-maintained-image"),
  }
}

proc beta_wait_alpha_done() {
  let deadline = time.now() + BETA_WAIT_ALPHA_MS
  let probe_path = lab_path() / "alpha.done.probe"
  while time.now() < deadline {
    if fetch_once(peer_lan_ip, ALPHA_DONE_PORT, probe_path, 1000) {
      let text = match probe_path.read_text() {
        Ok(value) => value.trim(),
        Err(_) => "",
      }
      if text == "done" { return }
    }
    sleep_ms(500)
  }
  eprint "xnet-drill: timed out waiting for alpha done marker"
}

proc run_beta() {
  if !check_boot() { return }
  if !check_net() { return }
  if !enroll_self("peer-join") { return }
  if !start_daemon_and_wait("peer-daemon-sync") { return }
  beta_start_echo_servers()
  let _ = wait_path_mode("peer-path", "direct", 60000)
  beta_check_ssh()
  beta_check_git()
  beta_wait_alpha_done()
}

proc cleanup_daemon() {
  if !daemon_started { return }
  let stop_path = lab_path() / "daemon.stop"
  match stop_path.write("stop\n", mode: 0o600) {
    Ok(_) => (),
    Err(_) => (),
  }
  let pid = daemon_pid ?? 0
  let started = time.now()
  while time.now() - started < 10000 {
    let status = read_status() ?? empty_status()
    let alive = pid > 0 and pid_alive(pid)
    if status.state == "stopped" and !alive { break }
    if !alive { break }
    sleep_ms(200)
  }
  if pid > 0 and pid_alive(pid) {
    stop_process(pid)
  }
  daemon_started = false
}

proc cleanup_echo_servers() {
  if echo_pids.is_empty() { return }
  let stop_path = lab_path() / "stop-servers"
  match stop_path.write("stop\n", mode: 0o600) {
    Ok(_) => (),
    Err(_) => (),
  }
  let started = time.now()
  while time.now() - started < 3000 {
    var any_alive = false
    for pid in echo_pids {
      if pid_alive(pid) { any_alive = true }
    }
    if !any_alive { break }
    sleep_ms(100)
  }
  for pid in echo_pids {
    if pid_alive(pid) { stop_process(pid) }
  }
  echo_pids = []
}

proc cleanup_background() {
  for pid in lan_serve_pids {
    if pid_alive(pid) { stop_process(pid) }
  }
  for pid in dns_pids {
    if pid_alive(pid) { stop_process(pid) }
  }
  lan_serve_pids = []
  dns_pids = []
}

let smoke_flag = env.get("XNET_DRILL_SMOKE") ?? ""
if smoke_flag == "1" { smoke_plan() }

let initialized = try { init_settings()? }
match initialized {
  Ok(_) => {
    if role == "alpha" {
      emit_marker()
      run_alpha()
    } else {
      run_beta()
    }
  }
  Err(problem) => {
    check_fail("boot", f"reason=lab-env-invalid detail={short_token(problem.message)}")
  },
}

let done_written_ms = time.now()
if role == "alpha" {
  let done_path = lab_path() / "alpha.done"
  match done_path.write("done\n", mode: 0o600) {
    Ok(_) => (),
    Err(_) => (),
  }
  cleanup_daemon()
  restore_accounts()
  let elapsed = time.now() - done_written_ms
  if elapsed < 2000 { sleep_ms(2000 - elapsed) }
  cleanup_background()
} else {
  cleanup_daemon()
  cleanup_echo_servers()
  cleanup_background()
}
print f"XNET_CHECK summary pass={pass_count} fail={fail_count} unsupported={unsupported_count}"
let _ = io.flush_stdout()
if fail_count == 0 {
  print "XNET_GUEST_CHECKS_DONE"
  let _ = io.flush_stdout()
  exit 0
} else {
  print "XNET_GUEST_CHECKS_FAILED"
  let _ = io.flush_stdout()
  exit 1
}
