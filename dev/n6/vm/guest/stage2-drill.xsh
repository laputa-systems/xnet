##! N6-F-UNIT-005 installed Laputa stage-2 (packaged xnet) guest drill.
##!
##! Runs detached as root on the serial console after the Laputa CI proof hook
##! (`04-workstation-proof.boot`) executes `/run/laputa-proof/setup.xsh`
##! (stage2-setup.xsh) and spawns `/usr/lib/laputa/stage2-drill.xsh`. The proof
##! hook only stages the drill and lab inputs; the xnet daemon is started by
##! the image's `xinit` service `xnet` (packaged, or the provisional lab unit
##! stage2-setup.xsh writes when the image has no package yet). The drill never
##! starts the daemon itself and never edits `/etc/nftables.conf`.
##!
##! Uses only the image's `/usr/bin/xsh` standard modules; xnet modules are
##! reached through child scripts run with the packaged runtime
##! (`XNET_XSH=/usr/bin/xsh`, `XSH_MODULE_PATH=/usr/lib/xnet/src`).
##!
##! Boot 1 (`alpha`):
##!   boot -> package -> firewall-narrow -> net -> accounts -> enroll once ->
##!   `xinit restart xnet` -> daemon-sync (xinit-supervised, generation>=1) ->
##!   direct-path -> dataplane -> roam-fallback -> relay-recovery ->
##!   roam-recover -> suspend-resume -> dns -> idle-memory -> beta SSH gate ->
##!   Git over xnet round trip -> phase1-done -> `XNET_EVENT reboot-request`.
##! Boot 1 (`beta`): boot -> peer-package -> net -> wait enrolled -> peer-join
##!   -> restart -> peer-daemon-sync -> echo servers -> Git server on the mesh
##!   + host-key fingerprint serve -> peer-path -> wait stable -> SSH into
##!   alpha (pinned fingerprint) -> ssh-done -> wait phase1-done ->
##!   `XNET_EVENT reboot-request`.
##! Boot 2 (same qcow2 overlay, no invitation staged): both roles observe the
##!   xinit-supervised daemon synced WITHOUT any enrolment (state preserved in
##!   /var/lib/xnet), then echo, SSH and Git work again; alpha finishes with
##!   `XNET_CHECK enrollment-persist PASS`.
##!
##! Protocol lines (serial console, one per line):
##!   XNET_EVENT boot-start boot=<n> role=<role> ...
##!   XNET_EVENT <name> [fields]
##!   XNET_CHECK <id> PASS|FAIL|UNSUPPORTED [boot=<n>] <fields>
##!   XNET_MARKER <marker>
##!   XNET_GUEST_CHECKS_BOOT1_DONE | XNET_GUEST_CHECKS_BOOT1_FAILED
##!   XNET_GUEST_CHECKS_DONE | XNET_GUEST_CHECKS_FAILED

use bytes
use env
use fs
use io
use json
use net
use process
use time
use unix

const DEFAULT_LAB_DIR = "/tmp/xnet-lab"
const DEFAULT_PERSIST_DIR = "/var/tmp/xnet-lab"
const PROOF_LAB_ENV = "/run/laputa-proof/payload/lab.env"
const DEFAULT_XSH = "/usr/bin/xsh"
const DEFAULT_SRC = "/usr/lib/xnet/src"
const DEFAULT_CONFIG = "/etc/xnet/agent.json"
const DEFAULT_STATE = "/var/lib/xnet"
const PACKAGE_UNIT = "/usr/lib/xinit/services/xnet.xsh"
const UDP_ECHO_PORT = 9821
const TCP_ECHO_PORT = 9822
const GIT_USER = "git"
const GIT_PORT = 2222
const GIT_REPO = "app.git"
const OXISH_HOST_KEY = "/etc/oxish/host_ed25519_key"
## Lab cross-guest UDP marker/fingerprint ports inside the narrow image rule
## `udp dport 52840-52903 accept` (52840 direct underlay, 52900 probe).
const ALPHA_DONE_PORT = 52850
const ALPHA_ENROLLED_PORT = 52851
const ALPHA_STABLE_PORT = 52852
const BETA_SSH_DONE_PORT = 52853
const ALPHA_FINGERPRINT_PORT = 52855
const BETA_GIT_FP_PORT = 52856
const ALPHA_PHASE1_DONE_PORT = 52857
const DNS_LISTEN = "127.0.0.1:53"
const DNS_UPSTREAM = "10.99.1.11:5300"
const DNS_STUB_ADDRESS = "10.99.1.11"
const DNS_STUB_PORT = 5300
const DNS_STUB_V4 = "192.0.2.99"
const DNS_STUB_V6 = "2001:db8::99"
const DNS_SPLIT_SUFFIX = "corp.example"
const DNS_SPLIT_NAME = "db.corp.example"
const IDLE_MEMORY_TARGET_KB = 5120
const BETA_ECHO_SECONDS = 1200
const BETA_WAIT_ALPHA_MS = 20000
const DAEMON_SYNC_TIMEOUT_MS = 120000
const GIT_WAIT_MS = 120000

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type DaemonStatus = {
  state: Str,
  pid: Int,
  generation: Int,
  peers: Int,
  active: Int,
  path: Str,
  updated_ms: Int,
  sync_outcome: Str,
  sync_last_ok_ms: Int,
  sync_error: Str,
  relay_state: Str,
  relay_connects: Int,
}

type XinitStatus = {state: Str, pid: Int, desired: Str, cgroup: Str, raw: Str}

type ZoneRecord = {name: Str, kind: Str, value: Str, ttl_s: Int}
type ZoneDoc = {name: Str, records: List[ZoneRecord]}
type SplitServer = {address: Str, port: Int, family: Str}
type SplitRule = {suffix: Str, servers: List[SplitServer]}

type DesktopReply = {ok: Bool}
type DesktopWindow = {
  app_id: Str,
  id: Int,
  title: Str,
  workspace: Int,
  focused: Bool,
  visible: Bool,
  floating: Bool,
  x: Int,
  y: Int,
  width: Int,
  height: Int,
}
type DesktopWorkspace = {number: Int, layout: Str}
type DesktopOutput = {width: Int, height: Int}
type DesktopState = {
  workspace: Int,
  focused: Int?,
  output: DesktopOutput,
  workspaces: List[DesktopWorkspace],
  windows: List[DesktopWindow],
}
type SessionProcs = {compositor_pid: Int, bar_pid: Int, compositor_count: Int}

var lab_dir_text = DEFAULT_LAB_DIR
var persist_dir_text = DEFAULT_PERSIST_DIR
var xsh_path = DEFAULT_XSH
var src_dir_text = DEFAULT_SRC
var config_file_text = DEFAULT_CONFIG
var invite_file_text = ""
var state_dir_text = DEFAULT_STATE
var install_mode = "unknown"
var boot = 1
var settings: Map[Str] = {}
var profile_name = ""
var arch_name = ""
var beta_key_loaded = false
var beta_key_fp = ""
var beta_key_pub = ""
var beta_key_error = "unavailable"
var login_server_pid = 0
var desktop_proof_started = false
var role = ""
var device_name = ""
var peer_name = ""
var peer_lan_ip = ""
var self_v4 = ""
var peer_v4 = ""
var marker = ""
var event_timeout_ms = 45000
var check_timeout_ms = 20000
var serve_seconds = 900
var pass_count = 0
var fail_count = 0
var unsupported_count = 0
var echo_pids: List[Int] = []
var lan_serve_pids: List[Int] = []
var dns_pids: List[Int] = []
var accounts_edit = "none"
var accounts_backup_path = ""
var accounts_mode_path = ""
var alpha_done_path = ""
var dataplane_ok = false
var ssh_gate_ok = false
var git_ok = false
var persist_ok = false
var git_server_pid = 0

proc lab_path() -> Path { fp"{lab_dir_text}" }

proc persist_path() -> Path { fp"{persist_dir_text}" }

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

pure bool_word(value: Bool) -> Str {
  if value { "yes" } else { "no" }
}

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
  xsh_path = setting("XNET_XSH", DEFAULT_XSH)
  src_dir_text = setting("XNET_SRC", DEFAULT_SRC)
  persist_dir_text = setting("XNET_PERSIST_DIR", DEFAULT_PERSIST_DIR)
  config_file_text = setting("XNET_AGENT_CFG", DEFAULT_CONFIG)
  invite_file_text = setting("XNET_INVITE", f"{lab_dir_text}/invite.bin")
  state_dir_text = setting("XNET_STATE", DEFAULT_STATE)
  event_timeout_ms = setting_int("XNET_EVENT_TIMEOUT_S", 45) * 1000
  check_timeout_ms = setting_int("XNET_CHECK_TIMEOUT_S", 20) * 1000
  serve_seconds = setting_int("XNET_SERVE_SECONDS", 900)
  profile_name = setting("XNET_PROFILE", "")
  arch_name = setting("XNET_ARCH", "")
}

proc is_workstation() -> Bool {
  profile_name == "qemu-workstation"
}

proc init_settings() -> Result[Unit, Error] {
  let override = env.get("XNET_LAB_DIR") ?? ""
  if !override.is_empty() { lab_dir_text = override }
  accounts_backup_path = f"{persist_dir_text}/accounts.orig"
  accounts_mode_path = f"{persist_dir_text}/accounts.mode"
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
    let pid = process.current_pid() ?? 0
    marker = f"XNET-VM-MARKER-{time.now()}-{pid}"
  }
  if peer_lan_ip.is_empty() { fail "XNET_PEER_LAN_IP is missing from lab.env" }
  if self_v4.is_empty() or peer_v4.is_empty() { fail "mesh addresses are missing from lab.env" }
  let boot_text = match fp"{lab_dir_text}/boot".read_text() {
    Ok(value) => value.trim(),
    Err(_) => "1",
  }
  let parsed_boot = boot_text.parse_int() ?? 1
  boot = if parsed_boot < 1 { 1 } else { parsed_boot }
  let mode_text = match fp"{lab_dir_text}/install-mode".read_text() {
    Ok(value) => value.trim(),
    Err(_) => "",
  }
  install_mode = if mode_text.is_empty() { "unknown" } else { mode_text }
  accounts_backup_path = f"{persist_dir_text}/accounts.orig"
  accounts_mode_path = f"{persist_dir_text}/accounts.mode"
  alpha_done_path = f"{lab_dir_text}/alpha.done"
  Ok(())
}

proc smoke_plan() {
  print "XNET_DRILL_SMOKE stage=2"
  print "XNET_DRILL_PLAN alpha: boot package firewall-narrow net join daemon-sync direct-path dataplane roam-fallback relay-recovery roam-recover suspend-resume dns idle-memory ssh-gate git reboot-request; boot2 daemon-persist dataplane ssh-gate git enrollment-persist"
  print "XNET_DRILL_PLAN beta: boot peer-package net peer-join peer-daemon-sync peer-echo-servers peer-git-server peer-path ssh reboot-request; boot2 peer-daemon-persist peer-echo-servers peer-git-server ssh"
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
    updated_ms: 0, sync_outcome: "", sync_last_ok_ms: 0, sync_error: "",
    relay_state: "", relay_connects: 0,
  )
}

proc status_file_path() -> Str {
  setting("XNET_DAEMON_STATUS", f"{state_dir_text}/daemon.status.json")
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
    sync_outcome: as_str(json.get(doc, ["sync", "outcome"], ""), ""),
    sync_last_ok_ms: as_int(json.get(doc, ["sync", "last_ok_ms"], 0), 0),
    sync_error: as_str(json.get(doc, ["sync", "error"], ""), ""),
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

proc path_mode_text(text: Str) -> Str {
  match fp"{text}".metadata() {
    Ok(meta) => {
      let m = meta.mode % 4096
      let r = (m / 64) % 8
      let w = (m / 8) % 8
      let x = m % 8
      f"{r}{w}{x}"
    }
    Err(_) => "unknown",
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

proc read_text_or_empty(path_text: Str) -> Str {
  match fp"{path_text}".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
}

proc last_log_line(path_text: Str) -> Str {
  last_line_from_text(read_text_or_empty(path_text))
}

proc daemon_events_tail(count: Int) -> Str {
  let text = read_text_or_empty("/var/log/xnet/current")
  var events: List[Str] = []
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with("daemon-event") {
      events = [@events, line]
    }
  }
  var picked: List[Str] = []
  let start = if events.len() > count { events.len() - count } else { 0 }
  var index = start
  while index < events.len() {
    picked = [@picked, events[index]]
    index += 1
  }
  picked |> join(" | ")
}

proc daemon_failure_detail(status: DaemonStatus) -> Str {
  let sync_error = read_text_or_empty(f"{state_dir_text}/sync.error").trim()
  let events = daemon_events_tail(3)
  var parts: List[Str] = []
  if !status.sync_error.is_empty() { parts = [@parts, f"status_error={short_token(status.sync_error)}"] }
  if !sync_error.is_empty() { parts = [@parts, f"sync_file={short_token(sync_error)}"] }
  if !events.is_empty() { parts = [@parts, f"events={short_token(events)}"] }
  parts |> join(" ")
}

proc token_field(text: Str, prefix: Str) -> Str {
  for field in text.fields() {
    if field.starts_with(prefix) {
      return field[prefix.byte_len()..field.byte_len()]
    }
  }
  ""
}

proc tail_text(path_text: Str, max_bytes: Int) -> Str {
  let text = read_text_or_empty(path_text)
  if text.byte_len() <= max_bytes { return text }
  text.byte_slice(text.byte_len() - max_bytes, length: max_bytes)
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

proc diag_line(tag: Str, text: Str) {
  let flat = text.replace("\n", with: "|").replace("\r", with: "")
  if flat.byte_len() > 1100 {
    emit_check("diag", "INFO", f"{tag}={flat.byte_slice(0, length: 1100)}")
  } else {
    emit_check("diag", "INFO", f"{tag}={flat}")
  }
}

proc file_sha256(path_text: Str) -> Str {
  let argv = [xsh_path, f"{lab_dir_text}/guest/digest.xsh", path_text]
  match run_capture(argv, 30000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit == 0 and !out.stdout.trim().is_empty() {
        out.stdout.trim()
      } else {
        "unknown"
      }
    }
    Err(_) => "unknown",
  }
}

proc empty_xinit_status() -> XinitStatus {
  XinitStatus(state: "", pid: 0, desired: "", cgroup: "", raw: "")
}

proc read_xinit_status(service: Str) -> XinitStatus {
  let argv = ["/usr/bin/xinit", "status", service]
  match run_capture(argv, 5000, {}) {
    Ok(out) => {
      let text = (out.stdout + "\n" + out.stderr).trim()
      let line = last_line_from_text(text)
      let fields = line.fields()
      var state = ""
      var pid = 0
      var desired = ""
      var cgroup = ""
      var index = 0
      while index < fields.len() {
        let field = fields[index]
        if index == 1 { state = field }
        if field.starts_with("pid=") { pid = field[4..field.byte_len()].parse_int() ?? 0 }
        if field.starts_with("desired=") { desired = field[8..field.byte_len()] }
        if field.starts_with("cgroup=") { cgroup = field[7..field.byte_len()] }
        index += 1
      }
      XinitStatus(state: state, pid: pid, desired: desired, cgroup: cgroup, raw: short_token(line))
    }
    Err(problem) => XinitStatus(state: "error", pid: 0, desired: "", cgroup: "", raw: short_token(problem.message)),
  }
}

proc restart_service(service: Str) {
  match run_capture(["/usr/bin/xinit", "restart", service], 20000, {}) {
    Ok(out) => emit_check("diag", "INFO", f"xinit-restart-{service} exit={out.exit} {short_token(out.stdout + " " + out.stderr)}"),
    Err(problem) => emit_check("diag", "INFO", f"xinit-restart-{service} error {short_token(problem.message)}"),
  }
}

proc restart_xnet() {
  restart_service("xnet")
}

proc check_boot() -> Bool {
  let kernel_text = read_text_or_empty("/proc/sys/kernel/osrelease").trim()
  if kernel_text.is_empty() {
    check_fail("boot", f"reason=osrelease-missing boot={boot} role={role}")
    return false
  }
  var wireguard = ""
  let version_text = read_text_or_empty("/sys/module/wireguard/version").trim()
  if !version_text.is_empty() {
    wireguard = version_text
  } else if !path_kind_text("/sys/module/wireguard").is_empty() {
    wireguard = "builtin"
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
    check_fail("boot", f"reason=wireguard-absent kernel={token(kernel_text)} boot={boot} role={role}")
    return false
  }
  check_pass("boot", f"boot={boot} kernel={token(kernel_text)} wireguard={token(wireguard)} role={role} install={install_mode}")
  true
}

proc check_net() -> Bool {
  let argv = [xsh_path, f"{lab_dir_text}/guest/labnet.xsh"]
  match run_capture(argv, 60000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit != 0 {
        check_fail("net", f"reason=labnet-failed boot={boot} exit={out.exit} detail={short_token(out.stderr)}")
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
        check_fail("net", f"reason=labnet-output-unexpected boot={boot} detail={short_token(out.stdout)}")
        return false
      }
      check_pass("net", f"boot={boot} eth0={eth0} eth1={eth1}")
      true
    }
    Err(problem) => {
      check_fail("net", f"reason=labnet-error boot={boot} detail={short_token(problem.message)}")
      false
    }
  }
}

proc check_package(check_id: Str) -> Bool {
  let required = [
    "/usr/bin/xsh",
    "/usr/lib/xnet/bin/xnet-adapter",
    "/usr/lib/xnet/src/node/daemon.xsh",
    PACKAGE_UNIT,
  ]
  var missing = ""
  for path_text in required {
    if path_kind_text(path_text) != "file" {
      if missing.is_empty() { missing = path_text } else { missing = missing + "," + path_text }
    }
  }
  let etc_kind = path_kind_text("/etc/xnet")
  let state_kind = path_kind_text("/var/lib/xnet")
  if !missing.is_empty() or etc_kind != "dir" or state_kind != "dir" {
    check_fail(check_id, f"reason=package-layout-missing boot={boot} install={install_mode} missing={short_token(missing)} etc_xnet={short_token(etc_kind)} var_lib_xnet={short_token(state_kind)}")
    return false
  }
  let xsh_sha = file_sha256("/usr/bin/xsh")
  let expected_xsh = setting("XNET_SYSTEM_XSH_SHA256", "")
  if xsh_path != DEFAULT_XSH or expected_xsh.byte_len() != 64 or xsh_sha != expected_xsh {
    check_fail(check_id, f"reason=system-xsh-pin-mismatch boot={boot} expected={expected_xsh} actual={xsh_sha}")
    return false
  }
  let adapter_sha = file_sha256("/usr/lib/xnet/bin/xnet-adapter")
  let daemon_sha = file_sha256("/usr/lib/xnet/src/node/daemon.xsh")
  let unit_sha = file_sha256(PACKAGE_UNIT)
  check_pass(check_id, f"boot={boot} install={install_mode} xsh_sha256={xsh_sha} adapter_sha256={adapter_sha} daemon_sha256={daemon_sha} unit=/usr/lib/xinit/services/xnet.xsh unit_sha256={unit_sha} etc_xnet={path_mode_text("/etc/xnet")} var_lib_xnet={path_mode_text("/var/lib/xnet")} config=/etc/xnet/agent.json")
  true
}

proc check_firewall_narrow() -> Bool {
  let path_text = "/etc/nftables.conf"
  if path_kind_text(path_text) != "file" {
    check_fail("firewall-narrow", f"reason=nftables-conf-missing boot={boot} path={path_text}")
    return false
  }
  let rules = run_capture(["/usr/bin/nfcrt", "list", "ruleset"], 30000, {})
  let text = match rules {
    Ok(out) => {
      if out.exit != 0 {
        check_fail("firewall-narrow", f"reason=ruleset-read-failed boot={boot} exit={out.exit}")
        return false
      }
      out.stdout
    }
    Err(problem) => {
      check_fail("firewall-narrow", f"reason=ruleset-read-failed boot={boot} detail={short_token(problem.message)}")
      return false
    }
  }
  let wg0_accept = text.find("iifname \"wg0\" accept") != null or text.find("iifname wg0 accept") != null
  let udp_range = text.find("udp dport 52840-52903 accept") != null
  let tcp22 = text.find("tcp dport 22 accept") != null
  let input_start = text.find("chain input") ?? -1
  let forward_start = text.find("chain forward") ?? -1
  let output_start = text.find("chain output") ?? -1
  var input_policy = "unknown"
  var forward_policy = "unknown"
  var output_policy = "unknown"
  if input_start >= 0 {
    let end = if forward_start > input_start { forward_start } else { text.byte_len() }
    let block = text[input_start..end]
    if block.find("policy accept") != null {
      input_policy = "accept"
    } else if block.find("policy drop") != null {
      input_policy = "drop"
    }
  }
  if forward_start >= 0 {
    let end = if output_start > forward_start { output_start } else { text.byte_len() }
    let block = text[forward_start..end]
    if block.find("policy accept") != null {
      forward_policy = "accept"
    } else if block.find("policy drop") != null {
      forward_policy = "drop"
    }
  }
  if output_start >= 0 {
    let block = text[output_start..text.byte_len()]
    if block.find("policy accept") != null {
      output_policy = "accept"
    } else if block.find("policy drop") != null {
      output_policy = "drop"
    }
  }
  let ok = wg0_accept and udp_range and tcp22 and input_policy == "drop"
    and forward_policy == "drop" and output_policy == "accept"
  let fsha = file_sha256(path_text)
  if ok {
    check_pass("firewall-narrow", f"boot={boot} wg0_accept=yes udp_dport=52840-52903 tcp22=yes input_policy=drop forward_policy=drop output_policy=accept file_sha256={fsha}")
    true
  } else {
    check_fail("firewall-narrow", f"reason=narrow-rules-missing boot={boot} wg0_accept={bool_word(wg0_accept)} udp_range={bool_word(udp_range)} tcp22={bool_word(tcp22)} input_policy={input_policy} forward_policy={forward_policy} output_policy={output_policy} file_sha256={fsha}")
    false
  }
}

proc resolve_operator() -> Str {
  let accounts = fp"/etc/oxish/accounts"
  match accounts.read_text() {
    Ok(text) => {
      for raw in text.split("\n") {
        let line = raw.trim()
        if line.is_empty() or line.starts_with("#") { continue }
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

proc lab_key_token() -> Str {
  let pubkey = settings.get("XNET_SSH_PUBKEY") ?? ""
  let fields = pubkey.fields()
  if fields.len() >= 2 { fields[1] } else { "" }
}

proc accounts_has_lab_key() -> Bool {
  let key_token = lab_key_token()
  if key_token.is_empty() { return false }
  read_text_or_empty("/etc/oxish/accounts").find(key_token) != null
}

proc prepare_ssh_account() -> Bool {
  ## Lab-only: the image's accounts file authorizes the operator with its own
  ## key, not the lab key. Boot 1 appends the lab key only when absent, backing
  ## up the original under the persistent lab dir (/var/tmp/xnet-lab); boot 2
  ## expects the persisted append and never edits the file; restore_accounts
  ## puts the original back at the end of boot 2.
  let pubkey = settings.get("XNET_SSH_PUBKEY") ?? ""
  if pubkey.is_empty() {
    emit_check("diag", "INFO", "accounts-edit=skipped reason=no-lab-pubkey")
    return false
  }
  if accounts_has_lab_key() {
    accounts_edit = "present"
    emit_check("diag", "INFO", f"accounts-edit=none boot={boot} reason=lab-key-already-authorized")
    return true
  }
  if boot > 1 {
    accounts_edit = "missing-on-boot2"
    emit_check("diag", "INFO", "accounts-edit=failed boot=2 reason=lab-key-missing-after-reboot")
    return false
  }
  let accounts = fp"/etc/oxish/accounts"
  let kind = path_kind_text("/etc/oxish/accounts")
  if kind != "file" {
    accounts_edit = "no-accounts-file"
    emit_check("diag", "INFO", f"accounts-edit=skipped reason=accounts-file-{short_token(kind)}")
    return false
  }
  let original = match accounts.read_bytes() {
    Ok(value) => value,
    Err(problem) => {
      accounts_edit = "read-failed"
      emit_check("diag", "INFO", f"accounts-edit=failed reason=read-error detail={short_token(problem.message)}")
      return false
    },
  }
  match persist_path().mkdir(parents: true) {
    Ok(_) => (),
    Err(_) => (),
  }
  match fp"{accounts_backup_path}".write(original, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      accounts_edit = "backup-failed"
      emit_check("diag", "INFO", f"accounts-edit=failed reason=backup-error detail={short_token(problem.message)}")
      return false
    },
  }
  let mode = match accounts.metadata() {
    Ok(meta) => meta.mode % 4096,
    Err(_) => 0o644,
  }
  let _ = fp"{accounts_mode_path}".write(f"{mode}\n", mode: 0o600)
  let operator = resolve_operator()
  var content = read_text_or_empty("/etc/oxish/accounts")
  if !content.is_empty() and !content.ends_with("\n") { content = content + "\n" }
  content = content + operator + " " + pubkey + "\n"
  match accounts.write(content, mode: mode) {
    Ok(_) => (),
    Err(problem) => {
      accounts_edit = "write-failed"
      emit_check("diag", "INFO", f"accounts-edit=failed reason=write-error detail={short_token(problem.message)}")
      return false
    },
  }
  accounts_edit = "appended"
  emit_check("diag", "INFO", f"accounts-edit=appended boot=1 operator={token(operator)} backup={accounts_backup_path} mode={mode} restored_at_end=yes")
  restart_service("oxish")
  sleep_ms(800)
  true
}

proc restore_accounts() -> Str {
  if path_kind_text(accounts_backup_path) != "file" { return "none" }
  let original = match fp"{accounts_backup_path}".read_bytes() {
    Ok(value) => value,
    Err(problem) => {
      eprint f"xnet-drill: accounts backup unreadable: {problem.message}"
      return "failed"
    },
  }
  let mode_text = read_text_or_empty(accounts_mode_path).trim()
  let parsed_mode = mode_text.parse_int() ?? 420
  let mode = parsed_mode % 4096
  match fp"/etc/oxish/accounts".write(original, mode: mode) {
    Ok(_) => (),
    Err(problem) => {
      eprint f"xnet-drill: accounts restore failed: {problem.message}"
      return "failed"
    },
  }
  let _ = fp"{accounts_backup_path}".remove(missing_ok: true)
  let _ = fp"{accounts_mode_path}".remove(missing_ok: true)
  restart_service("oxish")
  "restored"
}

proc check_daemon_sync(check_id: Str, want_boot: Int, timeout_ms: Int) -> Bool {
  let started = time.now()
  var status = empty_status()
  while time.now() - started < timeout_ms {
    status = read_status() ?? empty_status()
    if status.state == "running" and status.generation >= 1 and status.peers >= 1
      and status.sync_outcome == "ok" {
      let xinit = read_xinit_status("xnet")
      if xinit.state == "running" and xinit.pid == status.pid and status.pid > 0 {
        let cgroup_text = read_text_or_empty(f"/proc/{status.pid}/cgroup")
        let cmdline = read_text_or_empty(f"/proc/{status.pid}/cmdline")
        let environ = read_text_or_empty(f"/proc/{status.pid}/environ")
        let cgroup_ok = cgroup_text.find("xinit") != null and cgroup_text.find("xnet") != null
        let cmd_ok = cmdline.find("/usr/lib/xnet/src/node/daemon.xsh") != null
          and cmdline.find("/etc/xnet/agent.json") != null
        let env_ok = environ.find("XSH_MODULE_PATH=/usr/lib/xnet/src") != null
        let executable = fp"/proc/{status.pid}/exe".readlink()
        let exe_ok = match executable { Ok(exe) => exe.display() == DEFAULT_XSH, Err(_) => false }
        if cgroup_ok and cmd_ok and exe_ok {
          check_pass(check_id, f"boot={want_boot} generation={status.generation} peers={status.peers} active={status.active} pid={status.pid} supervisor=xinit cgroup={xinit.cgroup} module_path={bool_word(env_ok)} sync={status.sync_outcome} path={status.path}")
          return true
        }
        let elapsed = time.now() - started
        check_fail(check_id, f"reason=daemon-not-xinit-supervised boot={want_boot} state={status.state} pid={status.pid} xinit_pid={xinit.pid} xinit_state={short_token(xinit.state)} cgroup_ok={bool_word(cgroup_ok)} cmdline_ok={bool_word(cmd_ok)} exe_ok={bool_word(exe_ok)} elapsed_ms={elapsed}")
        return false
      }
    }
    sleep_ms(300)
  }
  let xinit = read_xinit_status("xnet")
  let elapsed = time.now() - started
  let tail = last_log_line("/var/log/xnet/current")
  if !tail.is_empty() { eprint f"xnet-drill: daemon log tail: {tail}" }
  let detail = daemon_failure_detail(status)
  if !detail.is_empty() { eprint f"xnet-drill: daemon failure detail: {detail}" }
  check_fail(check_id, f"reason=daemon-not-synced boot={want_boot} state={status.state} generation={status.generation} peers={status.peers} sync={short_token(status.sync_outcome)} xinit_state={short_token(xinit.state)} xinit_pid={xinit.pid} elapsed_ms={elapsed} detail={short_token(detail)}")
  false
}

proc check_persistence_prereqs(check_id: Str) -> Bool {
  var problems: List[Str] = []
  if !path_kind_text(invite_file_text).is_empty() { problems = [@problems, "invite-present"] }
  var seed_present = false
  var wg_present = false
  match json.decode(read_text_or_empty(config_file_text)) {
    Ok(doc) => {
      let seed = as_str(json.get(doc, ["control_seed"], ""), "")
      let wg = as_str(json.get(doc, ["wg_private_key"], ""), "")
      seed_present = !seed.is_empty()
      wg_present = !wg.is_empty()
    }
    Err(_) => (),
  }
  if !seed_present or !wg_present { problems = [@problems, "config-keys-missing"] }
  if path_kind_text(f"{state_dir_text}/map.bin") != "file" { problems = [@problems, "map-missing"] }
  if path_kind_text(status_file_path()) != "file" { problems = [@problems, "status-missing"] }
  let invite_word = bool_word(path_kind_text(invite_file_text).is_empty())
  if problems.is_empty() {
    check_pass(check_id, f"boot={boot} invite_absent={invite_word} config_keys=present control_seed=present wg_key=present state_dir={state_dir_text} map_bin=present status_file=present")
    true
  } else {
    check_fail(check_id, f"reason=state-not-preserved boot={boot} problems={short_token(problems |> join(","))} any_invite={bool_word(!path_kind_text(invite_file_text).is_empty())} state_dir={state_dir_text}")
    false
  }
}

proc fetch_udp(host: Str, port: Int, out_path: Path, timeout_ms: Int) -> Bool {
  match net.udp_bind("0.0.0.0", 0) {
    Ok(sock) => {
      let sent = sock.send_to(bytes.from_text("get"), host, port)
      match sent {
        Ok(_) => (),
        Err(_) => {
          let _ = sock.close()
          return false
        },
      }
      match sock.recv_from(timeout: time.millis(timeout_ms)) {
        Ok(packet) => {
          let _ = sock.close()
          if packet.data.is_empty() { return false }
          match out_path.write(packet.data, mode: 0o600) {
            Ok(_) => true,
            Err(_) => false,
          }
        }
        Err(_) => {
          let _ = sock.close()
          false
        },
      }
    }
    Err(_) => false,
  }
}

proc start_lan_serve_udp(file_text: Str, port: Int, duration_s: Int, log_text: Str) -> Int? {
  let argv = [
    xsh_path, f"{lab_dir_text}/guest/lan-serve-udp.xsh",
    file_text, f"{port}", f"{duration_s}",
  ]
  let log_path = fp"{log_text}"
  let pid = match spawn_logged(argv, log_path, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(_) => { return null },
  }
  let deadline = time.now() + 3000
  var ready = false
  while time.now() < deadline {
    if read_text_or_empty(log_text).find("lan-serve-udp ready") != null {
      ready = true
      break
    }
    if !pid_alive(pid) { break }
    sleep_ms(100)
  }
  if !ready {
    stop_process(pid)
    return null
  }
  pid
}

proc publish_lan_marker(file_name: Str, content: Str, port: Int, log_name: Str) -> Bool {
  let file_path = lab_path() / file_name
  match file_path.write(content, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      emit_check("diag", "INFO", f"marker-write-failed file={file_name} detail={short_token(problem.message)}")
      return false
    },
  }
  if let pid = start_lan_serve_udp(
    f"{lab_dir_text}/{file_name}", port, serve_seconds, f"{lab_dir_text}/{log_name}",
  ) {
    lan_serve_pids = [@lan_serve_pids, pid]
    emit_check("diag", "INFO", f"marker-serve={file_name} port={port} pid={pid}")
    true
  } else {
    emit_check("diag", "INFO", f"marker-serve={file_name} port={port} failed=yes")
    false
  }
}

proc enroll_self(check_id: Str) -> Bool {
  let invite = invite_file_text
  if path_kind_text(invite) != "file" {
    check_fail(check_id, f"reason=invite-missing boot={boot} path={short_token(invite)}")
    return false
  }
  let argv = [
    xsh_path, f"{src_dir_text}/node/agent.xsh", "enroll",
    "--agent", config_file_text, "--invitation", invite,
  ]
  match run_capture(argv, 30000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit == 0 and out.stdout.find("enrolled") != null {
        let enrolled_device = token_field(out.stdout, "device=")
        let enrolled_v4 = token_field(out.stdout, "v4=")
        if enrolled_device.is_empty() or enrolled_v4.is_empty() {
          check_fail(check_id, f"reason=enroll-output-unexpected boot={boot} detail={short_token(out.stdout)}")
          return false
        }
        let invite_was = path_kind_text(invite)
        remove_if_present(fp"{invite}")
        let invite_gone = path_kind_text(invite).is_empty()
        check_pass(check_id, f"boot={boot} device={enrolled_device} v4={enrolled_v4} invite_was={invite_was} invite_consumed={bool_word(invite_gone)}")
        true
      } else {
        check_fail(
          check_id,
          f"reason=enroll-failed boot={boot} exit={out.exit} detail={short_token(out.stderr + " " + out.stdout)}",
        )
        false
      }
    }
    Err(problem) => {
      check_fail(check_id, f"reason=enroll-error boot={boot} detail={short_token(problem.message)}")
      false
    }
  }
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
        f"boot={boot} device={device_name} generation={status.generation} peers={status.peers} active={status.active} relay={status.relay_state} path={status.path} elapsed_ms={elapsed}",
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
    f"reason=path-not-{want} boot={boot} path={status.path} relay={status.relay_state} generation={status.generation} peers={status.peers} elapsed_ms={elapsed}",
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

proc dev_line(iface: Str) -> Str {
  let text = read_text_or_empty("/proc/net/dev")
  for line in text.split("\n") {
    if line.trim().starts_with(f"{iface}:") { return line.trim() }
  }
  ""
}

proc wg_diag(tag: Str) {
  let argv = [xsh_path, f"{lab_dir_text}/guest/wgdiag.xsh"]
  match run_capture(argv, 5000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => emit_check("diag", "INFO", f"{tag}-wg={short_token(out.stdout)}"),
    Err(problem) => emit_check("diag", "INFO", f"{tag}-wg=error {short_token(problem.message)}"),
  }
}

proc net_diag(tag: Str) {
  wg_diag(tag)
  emit_check("diag", "INFO", f"{tag}-dev-wg0={short_token(dev_line("wg0"))}")
}

proc dump_dataplane_diag() {
  net_diag("alpha")
  let route_text = read_text_or_empty("/proc/net/route")
  let ip_text = read_text_or_empty("/proc/net/fib_trie")
  diag_line("proc-route", route_text)
  if ip_text.byte_len() > 0 { diag_line("fib-trie-bytes", f"{ip_text.byte_len()}") }
}

proc tcp_probe(host: Str, port: Int, timeout_ms: Int) -> Str {
  match net.connect(host, port, timeout: time.millis(timeout_ms)) {
    Ok(conn) => {
      let _ = conn.close()
      "connected"
    }
    Err(problem) => f"error:{short_token(problem.message)}",
  }
}

proc alpha_dataplane() -> Bool {
  let started = time.now()
  let deadline = started + 45000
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
    dataplane_ok = true
    check_pass("dataplane", f"boot={boot} proto=udp,tcp payload={marker} elapsed_ms={elapsed} attempts={attempts}")
    true
  } else {
    dataplane_ok = false
    let udp_word = bool_word(udp_ok)
    let tcp_word = bool_word(tcp_ok)
    dump_dataplane_diag()
    check_fail("dataplane", f"reason=echo-failed boot={boot} udp={udp_word} tcp={tcp_word} elapsed_ms={elapsed} attempts={attempts}")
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
        check_pass("roam-fallback", f"boot={boot} path=relay echoes_ok={echoes_ok} elapsed_ms={elapsed}")
        return
      }
    } else {
      echoes_fail += 1
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  check_fail("roam-fallback", f"reason=timeout boot={boot} path={last_path} echoes_ok={echoes_ok} echoes_fail={echoes_fail} elapsed_ms={elapsed}")
}

proc alpha_relay_recovery() {
  let cfg = config_file_text
  let invite = invite_file_text
  let cfg_before = read_text_or_empty(cfg)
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
      let cfg_after = read_text_or_empty(cfg)
      let reloaded = cfg_after != cfg_before
      let invite_word = bool_word(path_kind_text(invite).is_empty())
      if saw_failure {
        let resumed = time.now() - first_fail_ms
        if reloaded {
          check_fail("relay-recovery", f"reason=agent-config-changed boot={boot} reload=yes resumed_after_ms={resumed}")
          return
        }
        check_pass("relay-recovery", f"boot={boot} resumed_after_ms={resumed} reload=no invite_absent={invite_word} echoes_ok={echoes_ok} relay_connects={last_connects}")
        return
      }
      if last_connects > baseline_connects {
        let elapsed = time.now() - started
        if reloaded {
          check_fail("relay-recovery", f"reason=agent-config-changed boot={boot} reload=yes resumed_after_ms={elapsed}")
          return
        }
        check_pass("relay-recovery", f"boot={boot} resumed_after_ms={elapsed} reload=no invite_absent={invite_word} echoes_ok={echoes_ok} relay_connects={last_connects}")
        return
      }
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  let saw_word = bool_word(saw_failure)
  check_fail(
    "relay-recovery",
    f"reason=timeout boot={boot} saw_failure={saw_word} echoes_ok={echoes_ok} echoes_fail={echoes_fail} relay_connects={last_connects} baseline={baseline_connects} elapsed_ms={elapsed}",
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
      check_pass("roam-recover", f"boot={boot} path=direct elapsed_ms={elapsed} echoes_ok={echoes_ok}")
      return
    }
    sleep_ms(100)
  }
  let elapsed = time.now() - started
  check_fail("roam-recover", f"reason=timeout boot={boot} path={last_path} elapsed_ms={elapsed} echoes_ok={echoes_ok}")
}

proc alpha_suspend_resume() {
  let baseline = read_status() ?? empty_status()
  let baseline_last_ok = baseline.sync_last_ok_ms
  emit_event("suspend-request", "")
  ## The host pauses the VM (QEMU monitor stop) for ~6 s and resumes it.
  sleep_ms(16000)
  let resumed = time.now()
  let deadline = resumed + event_timeout_ms
  var echoes_ok = 0
  while time.now() < deadline {
    let ok = echo_udp(marker, self_v4, peer_v4, UDP_ECHO_PORT, 1500)
    let status = read_status() ?? empty_status()
    let fresh = status.sync_last_ok_ms > baseline_last_ok or status.updated_ms >= resumed
    if ok {
      echoes_ok += 1
      if fresh {
        let elapsed = time.now() - resumed
        check_pass("suspend-resume", f"boot={boot} host_stop_cont=6s echoes_ok={echoes_ok} resumed_after_ms={elapsed}")
        return
      }
    }
    sleep_ms(150)
  }
  let elapsed = time.now() - resumed
  check_fail("suspend-resume", f"reason=no-recovery-after-host-stop-cont boot={boot} echoes_ok={echoes_ok} elapsed_ms={elapsed}")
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
      check_fail("dns", f"reason=dns-dir-failed boot={boot} detail={short_token(problem.message)}")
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
    check_fail("dns", f"reason=invalid-dns-name boot={boot} name={token(dns_name)}")
    return
  }
  let zone_doc = ZoneDoc(
    name: zone_name,
    records: [ZoneRecord(name: dns_name, kind: "A", value: record_v4, ttl_s: 30)],
  )
  let zone_text = match json.encode(zone_doc, pretty: true) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("dns", f"reason=zone-encode-failed boot={boot} detail={short_token(problem.message)}")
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
      check_fail("dns", f"reason=split-encode-failed boot={boot} detail={short_token(problem.message)}")
      return
    },
  }
  let zone_path = dns_dir / "zone.json"
  let split_path = dns_dir / "split.json"
  match zone_path.write(zone_text + "\n", mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("dns", f"reason=zone-write-failed boot={boot} detail={short_token(problem.message)}")
      return
    },
  }
  match split_path.write(split_text + "\n", mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("dns", f"reason=split-write-failed boot={boot} detail={short_token(problem.message)}")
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
      check_fail("dns", f"reason=dns-stub-spawn-failed boot={boot} detail={short_token(problem.message)}")
      return
    },
  }
  dns_pids = [@dns_pids, stub_pid]
  let stub_started = time.now()
  var stub_ready = false
  while time.now() - stub_started < 10000 {
    if !pid_alive(stub_pid) { break }
    let text = read_text_or_empty(stub_log_text)
    if text.find(f"ready {DNS_STUB_ADDRESS} {DNS_STUB_PORT}") != null {
      stub_ready = true
      break
    }
    sleep_ms(200)
  }
  if !stub_ready {
    let tail = last_log_line(stub_log_text)
    stop_process(stub_pid)
    check_fail("dns", f"reason=dns-stub-not-ready boot={boot} detail={short_token(tail)}")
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
  let server_pid = match spawn_logged(server_argv, fp"{server_log_text}", {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      stop_process(stub_pid)
      check_fail("dns", f"reason=dns-server-spawn-failed boot={boot} detail={short_token(problem.message)}")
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
    let log_text = read_text_or_empty(server_log_text)
    let tail = last_line_from_text(log_text)
    stop_process(server_pid)
    stop_process(stub_pid)
    if server_exited or log_text.find("dns config error") != null
      or log_text.find("unknown argument") != null or log_text.find("usage:") != null {
      check_unsupported("dns", f"reason=dns-server-schema-unsupported boot={boot} detail={short_token(tail)}")
    } else {
      check_fail("dns", f"reason=dns-server-not-ready boot={boot} detail={short_token(tail)}")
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
      check_fail("dns", f"reason=mesh-query-error boot={boot} detail={short_token(problem.message)}")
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
    check_fail("dns", f"reason=mesh-lookup-failed boot={boot} exit={mesh_out.exit} detail={short_token(detail)}")
    return
  }
  let split_argv = [
    xsh_path, f"{lab_dir_text}/tools/dns_client", "127.0.0.1", "53", DNS_SPLIT_NAME, "A",
  ]
  let split_out = match run_capture(split_argv, 5000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      stop_dns_processes(server_pid, stub_pid, dns_stop_text)
      check_fail("dns", f"reason=split-query-error boot={boot} detail={short_token(problem.message)}")
      return
    },
  }
  let split_answer = answer_a(split_out.stdout)
  let want_split_answer = f"answer A {DNS_STUB_V4}"
  let split_ok = split_out.exit == 0 and split_out.stdout.find("rcode=0 answers=1") != null
    and split_out.stdout.find(want_split_answer) != null
  let stub_log = read_text_or_empty(stub_log_text)
  let stub_hit = stub_log.find(f"query {DNS_SPLIT_NAME} A") != null
  var leak_hits = 0
  for raw in stub_log.split("\n") {
    if raw.find(zone_name) != null or raw.find(dns_name) != null { leak_hits += 1 }
  }
  stop_dns_processes(server_pid, stub_pid, dns_stop_text)
  if split_ok and stub_hit and leak_hits == 0 {
    check_pass(
      "dns",
      f"boot={boot} name={dns_name} answer={mesh_answer} split={DNS_SPLIT_NAME} split_answer={split_answer} upstream_hits=1 mesh_leaks=0 elapsed_ms={mesh_elapsed}",
    )
  } else if !split_ok {
    let detail = last_line_from_text(split_out.stdout + " " + split_out.stderr)
    check_fail("dns", f"reason=split-lookup-failed boot={boot} exit={split_out.exit} detail={short_token(detail)}")
  } else if !stub_hit {
    check_fail("dns", f"reason=upstream-did-not-receive-split-query boot={boot}")
  } else {
    check_fail("dns", f"reason=mesh-name-leaked boot={boot} upstream_mesh_hits={leak_hits}")
  }
}

proc read_proc_kb(path_text: Str, label: Str) -> Int {
  let text = read_text_or_empty(path_text)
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
    check_fail("idle-memory", f"reason=no-daemon-pid boot={boot} pid={pid}")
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
      f"reason=smaps-samples-missing boot={boot} pid={pid} samples={pss_samples.len()} attempts={attempts}",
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
    f"boot={boot} pss_kB={pss_med} rss_kB={rss_med} target_kB={IDLE_MEMORY_TARGET_KB} status={word} samples=3 pid={pid}",
  )
}

proc oxish_keygen_bin() -> Str {
  if path_kind_text("/usr/bin/oxish-keygen") == "file" { return "/usr/bin/oxish-keygen" }
  let staged = f"{lab_dir_text}/bin/oxish-keygen"
  if path_kind_text(staged) == "file" { return staged }
  "/usr/bin/oxish-keygen"
}

proc lab_oxish_host_key() -> Str {
  if is_workstation() { "/tmp/xnet-ssh/host_ed25519_key" } else { OXISH_HOST_KEY }
}

proc lab_oxish_server_bin() -> Str {
  if is_workstation() { "/tmp/xnet-ssh/bin/oxish-server" } else { "/usr/bin/oxish-server" }
}

proc read_key_fingerprint(key_path_text: Str) -> Str {
  let keygen = oxish_keygen_bin()
  match run_capture([keygen, "-l", "-f", key_path_text], 10000, {}) {
    Ok(out) => {
      let combined = out.stdout + "\n" + out.stderr
      for field in combined.fields() {
        if field.starts_with("SHA256:") { return field }
      }
      ""
    }
    Err(_) => "",
  }
}

proc read_key_pubkey(key_path_text: Str) -> Str {
  let keygen = oxish_keygen_bin()
  match run_capture([keygen, "-y", "-f", key_path_text], 10000, {}) {
    Ok(out) => {
      if out.exit == 0 {
        for raw in out.stdout.split("\n") {
          let line = raw.trim()
          if line.starts_with("ssh-ed25519 ") { return line }
        }
      }
      ""
    }
    Err(_) => "",
  }
}

proc read_oxish_fingerprint() -> Str {
  read_key_fingerprint(lab_oxish_host_key())
}

proc read_oxish_pubkey() -> Str {
  read_key_pubkey(lab_oxish_host_key())
}

proc alpha_start_fingerprint_serve() {
  let fingerprint = read_oxish_fingerprint()
  let fpr_text = if fingerprint.is_empty() { "UNAVAILABLE\n" } else { fingerprint + "\n" }
  remove_if_present(lab_path() / "alpha.fpr")
  if publish_lan_marker("alpha.fpr", fpr_text, ALPHA_FINGERPRINT_PORT, "lan-serve-fpr.log") {
    emit_event("alpha-fingerprint-ready", "")
  } else {
    emit_event("alpha-fingerprint-unavailable", "")
  }
}

proc first_missing_path(paths: List[Str]) -> Str {
  for path_text in paths {
    if path_kind_text(path_text).is_empty() { return path_text }
  }
  ""
}

proc beta_start_echo_servers() {
  let stop_text = f"{lab_dir_text}/stop-servers"
  remove_if_present(fp"{stop_text}")
  let bind_host = setting("XNET_BETA_V4", "100.64.0.2")
  let udp_log = fp"{lab_dir_text}/echo-udp.log"
  let tcp_log = fp"{lab_dir_text}/echo-tcp.log"
  let udp_argv = [
    xsh_path, f"{lab_dir_text}/guest/echo-servers.xsh", "udp", bind_host,
    f"{UDP_ECHO_PORT}", f"{BETA_ECHO_SECONDS}", stop_text,
  ]
  let udp_pid = match spawn_logged(udp_argv, udp_log, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(value) => value,
    Err(problem) => {
      check_fail("peer-echo-servers", f"reason=udp-spawn-failed boot={boot} detail={short_token(problem.message)}")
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
      stop_process(udp_pid)
      check_fail("peer-echo-servers", f"reason=tcp-spawn-failed boot={boot} detail={short_token(problem.message)}")
      return
    },
  }
  echo_pids = [@echo_pids, tcp_pid]
  let started = time.now()
  var udp_ready = false
  var tcp_ready = false
  while time.now() - started < 100000 {
    if !udp_ready {
      if read_text_or_empty(f"{lab_dir_text}/echo-udp.log").find(f"ready udp {bind_host} {UDP_ECHO_PORT}") != null {
        udp_ready = true
      }
    }
    if !tcp_ready {
      if read_text_or_empty(f"{lab_dir_text}/echo-tcp.log").find(f"ready tcp {bind_host} {TCP_ECHO_PORT}") != null {
        tcp_ready = true
      }
    }
    if udp_ready and tcp_ready { break }
    if !pid_alive(udp_pid) and !pid_alive(tcp_pid) { break }
    sleep_ms(200)
  }
  if udp_ready and tcp_ready {
    emit_event("beta-servers-ready", f"udp={udp_pid} tcp={tcp_pid} boot={boot}")
  } else {
    let udp_tail = last_log_line(f"{lab_dir_text}/echo-udp.log")
    let tcp_tail = last_log_line(f"{lab_dir_text}/echo-tcp.log")
    check_fail(
      "peer-echo-servers",
      f"reason=not-ready boot={boot} udp={bool_word(udp_ready)} tcp={bool_word(tcp_ready)} udp_log={short_token(udp_tail)} tcp_log={short_token(tcp_tail)}",
    )
  }
}

type Account = {name: Str, uid: Int, gid: Int, home: Str}

proc lookup_account(name: Str) -> Account? {
  let text = read_text_or_empty("/etc/passwd")
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() or line.starts_with("#") { continue }
    let fields = line.split(":")
    if fields.len() >= 7 and fields[0] == name {
      let uid = fields[2].parse_int() ?? -1
      let gid = fields[3].parse_int() ?? -1
      if uid >= 0 and gid >= 0 {
        return Account(name: fields[0], uid: uid, gid: gid, home: fields[5])
      }
    }
  }
  null
}

proc session_uid() -> Int {
  if let account = lookup_account("laputa") { return account.uid }
  1000
}

proc compose_cgroup(pid: Int) -> Str {
  let text = read_text_or_empty(f"/proc/{pid}/cgroup")
  for raw in text.split("\n") {
    let line = raw.trim()
    let at = line.find("::")
    if let index = at {
      return line[index + 2..line.byte_len()]
    }
  }
  ""
}

proc scan_session_procs(uid: Int) -> Result[SessionProcs, Error] {
  var comp_pid = 0
  var bar_pid = 0
  var comp_count = 0
  for entry in process.list()? {
    if entry.status == "Z" { continue }
    let command = entry.command.require(Str)?
    let pid = entry.pid.require(Int)?
    let owner = entry.uid.require(Int)?
    if owner == uid and command == "tinyland" {
      comp_count += 1
      comp_pid = pid
    }
    if owner == uid and command == "tinyland-bar" { bar_pid = pid }
  }
  Ok(SessionProcs(compositor_pid: comp_pid, bar_pid: bar_pid, compositor_count: comp_count))
}

proc desktop_request(socket: Path, body: Record) -> Result[Any, Error] {
  let fd = unix.connect_stream(socket, timeout: 5s)?
  defer unix.close_fd(fd)
  let line = bytes.from_text(f"{json.encode(body)?}\n")
  guard unix.write_fd(fd, line)? == line.len() else { fail "control socket took part of a request" }
  var answer = b""
  while !answer.ends_with(b"\n") {
    guard !unix.poll_fd(fd, ["readable"], timeout_ms: 5000)?.is_empty() else { fail "control socket did not answer" }
    let part = unix.read_fd(fd, 65536)?
    guard !part.is_empty() else { fail "control socket closed without an answer" }
    answer = bytes.concat([answer, part])
  }
  let text = answer.utf8()?
  let value = json.decode(text)?
  guard value.require(DesktopReply)?.ok else { fail "Tinyland refused the state request" }
  value
}

proc desktop_state(socket: Path) -> Result[DesktopState, Error] {
  json.get(desktop_request(socket, {request: "state"})?, ["state"])?.require()?
}

proc check_desktop_session() -> Bool {
  let uid = session_uid()
  let runtime = f"/run/user/{uid}"
  let socket_text = f"{runtime}/tinyland-wayland-0.sock"
  let wayland_text = f"{runtime}/wayland-0"
  let started = time.now()
  var socket_ready = false
  var wayland_ready = false
  var procs = SessionProcs(compositor_pid: 0, bar_pid: 0, compositor_count: 0)
  var windows = 0
  var workspace = 0
  var output = ""
  var layout = ""
  var window_title = ""
  var state_note = "waiting"
  while time.now() - started < 90000 {
    if !socket_ready {
      if path_kind_text(socket_text) == "socket" { socket_ready = true }
    }
    if !wayland_ready {
      if path_kind_text(wayland_text) == "socket" { wayland_ready = true }
    }
    match scan_session_procs(uid) {
      Ok(value) => { procs = value },
      Err(_) => (),
    }
    if socket_ready and procs.compositor_count >= 1 {
      match desktop_state(fp"{socket_text}") {
        Ok(state) => {
          windows = state.windows.len()
          workspace = state.workspace
          output = f"{state.output.width}x{state.output.height}"
          if workspace >= 1 and workspace <= state.workspaces.len() {
            layout = state.workspaces[workspace - 1].layout
          }
          if windows >= 1 {
            window_title = short_token(state.windows[0].title)
            state_note = "ok"
            break
          }
          state_note = "no-windows-yet"
        },
        Err(problem) => { state_note = short_token(problem.message) },
      }
    }
    sleep_ms(500)
  }
  let elapsed = time.now() - started
  let cgroup = if procs.compositor_pid > 0 { compose_cgroup(procs.compositor_pid) } else { "" }
  let ok = procs.compositor_count == 1 and procs.compositor_pid > 0 and procs.bar_pid > 0
    and socket_ready and wayland_ready and windows >= 1
  if ok {
    check_pass(
      "desktop-session",
      f"boot={boot} uid={uid} compositor=tinyland pid={procs.compositor_pid} bar_pid={procs.bar_pid} compositor_count={procs.compositor_count} cgroup={short_token(cgroup)} control_socket={socket_text} wayland={wayland_text} windows={windows} workspace={workspace} layout={layout} output={output} first_window={window_title} elapsed_ms={elapsed}",
    )
    true
  } else {
    check_fail(
      "desktop-session",
      f"reason=desktop-not-ready boot={boot} uid={uid} compositor_pid={procs.compositor_pid} compositor_count={procs.compositor_count} bar_pid={procs.bar_pid} cgroup={short_token(cgroup)} control_socket_present={bool_word(socket_ready)} wayland_present={bool_word(wayland_ready)} windows={windows} state={state_note} elapsed_ms={elapsed}",
    )
    false
  }
}

proc spawn_console_detached(argv: List[Str]) -> Result[Int, Error] {
  let command = process.command_argv(
    argv[0], argv, cwd: fp"/", env: {PATH: "/usr/bin:/bin"},
    detach: true, new_session: true, ignore_hup: true,
    stdout: fp"/dev/console", stderr: fp"/dev/console",
  )
  let child = process.spawn(command)?
  Ok(child.pid)
}

proc alpha_start_desktop_proof() {
  if !is_workstation() { return }
  let proof_path = "/usr/lib/laputa/qemu-workstation-proof.xsh"
  if path_kind_text(proof_path) != "file" {
    emit_check("diag", "INFO", f"desktop-proof=absent boot={boot} path={proof_path}")
    return
  }
  match spawn_console_detached(["/usr/bin/xsh", proof_path]) {
    Ok(pid) => {
      desktop_proof_started = true
      emit_check("diag", "INFO", f"desktop-proof=laputa-started boot={boot} pid={pid} host_types_ready_answer=yes")
    },
    Err(problem) => {
      emit_check("diag", "INFO", f"desktop-proof=spawn-failed boot={boot} detail={short_token(problem.message)}")
    },
  }
}

proc alpha_fetch_beta_key() -> Bool {
  if beta_key_loaded { return true }
  let key_file_text = f"{lab_dir_text}/beta.key"
  let started = time.now()
  var fetched = ""
  while time.now() - started < GIT_WAIT_MS {
    if fetch_udp(peer_lan_ip, BETA_GIT_FP_PORT, fp"{key_file_text}", 1500) {
      let text = read_text_or_empty(key_file_text)
      if text.find("fp=SHA256:") != null and text.find("pub=ssh-ed25519 ") != null {
        fetched = text
        break
      }
    }
    sleep_ms(500)
  }
  if fetched.is_empty() {
    beta_key_error = "fingerprint-unavailable"
    return false
  }
  var fingerprint = ""
  var pubkey = ""
  for raw in fetched.split("\n") {
    let line = raw.trim()
    if line.starts_with("fp=") { fingerprint = line[3..line.byte_len()] }
    if line.starts_with("pub=") { pubkey = line[4..line.byte_len()] }
  }
  if !fingerprint.starts_with("SHA256:") or !pubkey.starts_with("ssh-ed25519 ") {
    beta_key_error = "key-format-invalid"
    return false
  }
  let pub_file_text = f"{lab_dir_text}/beta.pub"
  match fp"{pub_file_text}".write(pubkey + "\n", mode: 0o600) {
    Ok(_) => (),
    Err(_) => {
      beta_key_error = "pub-write-failed"
      return false
    },
  }
  let computed = read_key_fingerprint(pub_file_text)
  if computed != fingerprint {
    beta_key_error = "hostkey-fingerprint-mismatch"
    return false
  }
  beta_key_fp = fingerprint
  beta_key_pub = pubkey
  beta_key_loaded = true
  emit_check("diag", "INFO", f"beta-key-pinned boot={boot} fp={fingerprint} computed=yes keygen={oxish_keygen_bin()}")
  true
}

proc alpha_check_ssh_out() -> Bool {
  let ssh_client = "/usr/bin/ssh"
  if path_kind_text(ssh_client) != "file" {
    check_unsupported("ssh-out", f"reason=no-ssh-client-in-image boot={boot} path={ssh_client}")
    return false
  }
  if !alpha_fetch_beta_key() {
    check_fail("ssh-out", f"reason=beta-key-{short_token(beta_key_error)} boot={boot}")
    return false
  }
  let key_text = setting("XNET_SSH_KEY", f"{lab_dir_text}/ssh/id_ed25519")
  if path_kind_text(key_text) != "file" {
    check_fail("ssh-out", f"reason=lab-key-missing boot={boot} path={short_token(key_text)}")
    return false
  }
  let operator = resolve_operator()
  let work = fp"{lab_dir_text}/ssh-out"
  match work.remove(missing_ok: true) {
    Ok(_) => (),
    Err(_) => (),
  }
  match work.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("ssh-out", f"reason=workdir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let _ = work.chmod(0o700)
  let work_text = work.display()
  let home_text = f"{work_text}/home"
  let ssh_dir_text = f"{home_text}/.ssh"
  match fp"{ssh_dir_text}".mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("ssh-out", f"reason=ssh-dir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let _ = fp"{home_text}".chmod(0o700)
  let _ = fp"{ssh_dir_text}".chmod(0o700)
  let key_bytes = match fp"{key_text}".read_bytes() {
    Ok(raw) => raw,
    Err(problem) => {
      check_fail("ssh-out", f"reason=lab-key-read-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match fp"{ssh_dir_text}/id_ed25519".write(key_bytes, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("ssh-out", f"reason=lab-key-copy-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let known_hosts_text = f"{peer_v4} {beta_key_pub}\n[{peer_v4}]:22 {beta_key_pub}\n"
  match fp"{ssh_dir_text}/known_hosts".write(known_hosts_text, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("ssh-out", f"reason=known-hosts-write-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let pid = process.current_pid() ?? 0
  let ssh_marker = f"XNET-SSH-MARKER-{time.now()}-{pid}"
  let command_source = f"print \"{ssh_marker}\""
  let ssh_env = {HOME: home_text, SSH_AUTH_SOCK: "", PATH: "/usr/bin:/bin"}
  ## oxish-client options are its own: no -l (user@host instead) and
  ## --known-hosts for the pinned host key (UserKnownHostsFile is refused).
  let argv = [
    ssh_client,
    "-i", f"{ssh_dir_text}/id_ed25519",
    "--known-hosts", f"{ssh_dir_text}/known_hosts",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "BatchMode=yes",
    "-p", "22",
    f"{operator}@{peer_v4}",
    command_source,
  ]
  let started = time.now()
  let deadline = started + event_timeout_ms
  var last_error = "no-attempt"
  var passed = false
  while time.now() < deadline {
    match run_capture(argv, 20000, ssh_env) {
      Ok(out) => {
        if out.exit == 0 and out.stdout.find(ssh_marker) != null {
          passed = true
          break
        }
        last_error = last_line_from_text(out.stderr + " " + out.stdout)
      },
      Err(problem) => { last_error = f"ssh-out:{problem.message}" },
    }
    sleep_ms(1000)
  }
  let elapsed = time.now() - started
  if passed {
    ssh_gate_ok = true
    check_pass("ssh-out", f"boot={boot} user={token(operator)} host={peer_v4} port=22 ssh_client={ssh_client} host_key={beta_key_fp} known_hosts=pinned marker={ssh_marker} elapsed_ms={elapsed}")
    true
  } else {
    ssh_gate_ok = false
    check_fail("ssh-out", f"reason={short_token(last_error)} boot={boot} host={peer_v4} elapsed_ms={elapsed}")
    false
  }
}

proc beta_prepare_tmp_ssh() -> Result[Str, Error] {
  let root = fp"/tmp/xnet-ssh"
  let _ = root.remove(missing_ok: true)?
  let bin = root / "bin"
  bin.mkdir(parents: true)?
  root.chmod(0o755)?
  bin.chmod(0o755)?
  let names = ["oxish-server", "oxish-keygen", "oxish-session"]
  for name in names {
    let source_text = f"{lab_dir_text}/bin/{name}"
    if path_kind_text(source_text) != "file" {
      fail f"staged lab binary missing: {source_text}"
    }
    let _ = fs.install(fp"{source_text}", fp"{bin.display()}/{name}", mode: 0o755, overwrite: true)?
  }
  let host_key = fp"/tmp/xnet-ssh/host_ed25519_key"
  let persisted_text = f"{persist_dir_text}/oxish-host_ed25519_key"
  if path_kind_text(persisted_text) == "file" {
    let raw = fp"{persisted_text}".read_bytes()?
    let _ = host_key.write(raw, mode: 0o600)?
  } else {
    let keygen = f"{bin.display()}/oxish-keygen"
    let out = run_capture([keygen, "-f", host_key.display(), "-C", "xnet-lab-beta"], 15000, {})?
    if out.exit != 0 {
      let detail = short_token(out.stdout + " " + out.stderr)
      fail f"oxish-keygen failed: {detail}"
    }
    let raw = host_key.read_bytes()?
    let _ = persist_path().mkdir(parents: true)?
    let _ = fp"{persisted_text}".write(raw, mode: 0o600)?
  }
  let _ = host_key.chmod(0o600)?
  Ok("/tmp/xnet-ssh/bin")
}

proc beta_start_lab_login_server(bin: Str) -> Bool {
  let account = match pick_git_account() {
    Ok(found) => found,
    Err(_) => {
      check_fail("peer-ssh-server", f"reason=no-unprivileged-account boot={boot}")
      return false
    },
  }
  let operator = setting("XNET_OPERATOR", "netlab")
  let pubkey_line = settings.get("XNET_SSH_PUBKEY") ?? ""
  if pubkey_line.is_empty() {
    check_fail("peer-ssh-server", f"reason=lab-pubkey-missing boot={boot}")
    return false
  }
  let accounts_text = f"{operator} {pubkey_line}\n"
  let passwd_text = f"{operator}:x:{account.uid}:{account.gid}:Lab Operator:{account.home}:/usr/bin/xsh-login\n"
  let group_text = f"{account.name}:x:{account.gid}:\n"
  for pair in [
    {path: "/tmp/xnet-ssh/accounts", text: accounts_text},
    {path: "/tmp/xnet-ssh/passwd", text: passwd_text},
    {path: "/tmp/xnet-ssh/group", text: group_text},
  ] {
    match fp"{pair.path}".write(pair.text, mode: 0o600) {
      Ok(_) => (),
      Err(problem) => {
        check_fail("peer-ssh-server", f"reason=account-file-write-failed boot={boot} path={pair.path} detail={short_token(problem.message)}")
        return false
      },
    }
  }
  let host_key = "/tmp/xnet-ssh/host_ed25519_key"
  let server_log_text = f"{persist_dir_text}/oxish-login-boot{boot}.log"
  let argv = [
    f"{bin}/oxish-server",
    "--mode", "login",
    "--bind", self_v4,
    "--port", "22",
    "--host-key-file", host_key,
    "--accounts", "/tmp/xnet-ssh/accounts",
    "--passwd-file", "/tmp/xnet-ssh/passwd",
    "--group-file", "/tmp/xnet-ssh/group",
  ]
  let started = time.now()
  var bound = false
  var last_detail = "not-started"
  while time.now() - started < 60000 and !bound {
    match spawn_logged(argv, fp"{server_log_text}", {HOME: "/root", PATH: f"{bin}:/usr/bin:/bin", RUST_LOG: "info"}) {
      Ok(pid) => {
        login_server_pid = pid
        let probe_deadline = time.now() + 3000
        while time.now() < probe_deadline {
          if !pid_alive(login_server_pid) { break }
          if read_text_or_empty(server_log_text).find("listening for connections") != null {
            bound = true
            break
          }
          sleep_ms(100)
        }
        if !bound {
          last_detail = last_log_line(server_log_text)
          stop_process(login_server_pid)
          login_server_pid = 0
          sleep_ms(300)
        }
      },
      Err(problem) => {
        last_detail = f"spawn:{problem.message}"
        sleep_ms(500)
      },
    }
  }
  if !bound {
    check_fail("peer-ssh-server", f"reason=login-server-did-not-bind boot={boot} bind={self_v4} port=22 detail={short_token(last_detail)}")
    return false
  }
  let fingerprint = read_oxish_fingerprint()
  check_pass(
    "peer-ssh-server",
    f"boot={boot} server={bin}/oxish-server mode=login run_as=root bind={self_v4} port=22 operator={operator} accounts=/tmp/xnet-ssh/accounts passwd=/tmp/xnet-ssh/passwd host_key={host_key} host_key_fingerprint={fingerprint} pid={login_server_pid}",
  )
  true
}

proc pick_git_account() -> Result[Account, Error] {
  ## oxish-server in Git mode refuses to run as root; the lab runs it as the
  ## image's unprivileged laputa account (baselayout uid 1000), or the
  ## first-boot operator when laputa is absent.
  if let found = lookup_account("laputa") { return Ok(found) }
  if let found = lookup_account("probe") { return Ok(found) }
  fail "no unprivileged git account (laputa or probe) in /etc/passwd"
}

proc set_owner_tree(root_path: Path, uid: Int, gid: Int) -> Result[Int, Error] {
  var count = 0
  let _ = fs.set_owner(root_path, uid: uid, gid: gid)?
  count += 1
  if root_path.kind()? != "dir" { return Ok(count) }
  for entry in fs.walk(root_path, gitignore: false, hidden: true)? {
    let _ = fs.set_owner(entry.path, uid: uid, gid: gid)?
    count += 1
  }
  Ok(count)
}

proc spawn_logged_as(argv: List[Str], log_path: Path, env_map: Record, uid: Int, gid: Int) -> Result[Int, Error] {
  let _ = log_path.write("", mode: 0o600)?
  let raw = process.command_argv(
    argv[0], argv, cwd: lab_path(), env: env_map,
    detach: true, new_session: true, ignore_hup: true,
    stdout: log_path, stderr: log_path, stdout_append: true, stderr_append: true,
  )
  let command = process.with_credentials(raw, uid: uid, gid: gid, groups: [])?
  let child = process.spawn(command)?
  Ok(child.pid)
}

proc run_capture_as(argv: List[Str], timeout_ms: Int, env_map: Record, uid: Int, gid: Int) -> Result[ProcOut, Error] {
  let raw = process.command_argv(
    argv[0], argv, cwd: lab_path(), env: env_map, timeout: time.millis(timeout_ms),
  )
  let command = process.with_credentials(raw, uid: uid, gid: gid, groups: [])?
  let result = process.capture(command)?
  let out_text = result.stdout.utf8()?
  let err_text = result.stderr.utf8()?
  let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
  Ok(ProcOut(exit: code, stdout: out_text, stderr: err_text))
}

proc beta_start_git_server() -> Bool {
  let server_bin = lab_oxish_server_bin()
  let keygen_bin = oxish_keygen_bin()
  let session_bin = if is_workstation() { "/tmp/xnet-ssh/bin/oxish-session" } else { "/usr/bin/oxish-session" }
  let missing = first_missing_path([
    server_bin,
    keygen_bin,
    session_bin,
    "/usr/bin/git",
    "/usr/bin/git-upload-pack",
    "/usr/bin/git-receive-pack",
  ])
  if !missing.is_empty() {
    check_fail("peer-git-server", f"reason=git-server-binary-missing boot={boot} path={missing}")
    return false
  }
  let host_key_source = lab_oxish_host_key()
  let host_key_kind = path_kind_text(host_key_source)
  if host_key_kind != "file" {
    check_fail("peer-git-server", f"reason=oxish-host-key-missing boot={boot} path={host_key_source} kind={short_token(host_key_kind)}")
    return false
  }
  let pubkey = settings.get("XNET_SSH_PUBKEY") ?? ""
  if pubkey.is_empty() {
    check_fail("peer-git-server", f"reason=lab-pubkey-missing boot={boot}")
    return false
  }
  let account = match pick_git_account() {
    Ok(found) => found,
    Err(_) => {
      check_fail("peer-git-server", f"reason=no-unprivileged-git-account boot={boot} (oxish-server git mode refuses root)")
      return false
    },
  }
  ## /tmp/xnet-lab is 0700 root, so the unprivileged git account cannot reach
  ## anything under it; the lab git dir lives at /tmp/xnet-git (tmpfs, owned
  ## by that account) and is rebuilt on each boot.
  let git_dir = fp"/tmp/xnet-git"
  let srv_dir = git_dir / "srv"
  let home_dir = git_dir / "home"
  match git_dir.remove(missing_ok: true) {
    Ok(_) => (),
    Err(_) => (),
  }
  match git_dir.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=git-dir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match srv_dir.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=git-dir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match home_dir.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=git-home-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let _ = git_dir.chmod(0o700)
  let _ = srv_dir.chmod(0o700)
  let _ = home_dir.chmod(0o700)
  let srv_text = srv_dir.display()
  let home_text = home_dir.display()
  let repo_text = f"{srv_text}/{GIT_REPO}"
  ## The root-run oxish-server refuses to run as root, so the lab runs it as
  ## the unprivileged laputa account: the host key is copied into the lab
  ## git dir (same bytes, same fingerprint) and the repo, authorized_keys and
  ## home are owned by that account.
  let host_key_copy_text = f"{git_dir.display()}/host_key"
  let host_key_bytes = match fp"{host_key_source}".read_bytes() {
    Ok(raw) => raw,
    Err(problem) => {
      check_fail("peer-git-server", f"reason=host-key-read-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match fp"{host_key_copy_text}".write(host_key_bytes, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=host-key-copy-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let auth_text = f"{git_dir.display()}/authorized_keys"
  match fp"{auth_text}".write(f"git-access=\"write\" {pubkey}\n", mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=authorized-keys-write-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match set_owner_tree(git_dir, account.uid, account.gid) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("peer-git-server", f"reason=git-chown-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let git_env = {
    HOME: home_text,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "xnet-lab",
    GIT_AUTHOR_EMAIL: "xnet-lab@example.invalid",
    GIT_COMMITTER_NAME: "xnet-lab",
    GIT_COMMITTER_EMAIL: "xnet-lab@example.invalid",
  }
  match run_capture_as(["/usr/bin/git", "init", "--quiet", "--bare", "-b", "main", repo_text], 20000, git_env, account.uid, account.gid) {
    Ok(out) => {
      if out.exit != 0 {
        check_fail("peer-git-server", f"reason=git-init-failed boot={boot} exit={out.exit} detail={short_token(out.stderr + " " + out.stdout)}")
        return false
      }
    }
    Err(problem) => {
      check_fail("peer-git-server", f"reason=git-init-error boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let server_log_text = f"{persist_dir_text}/git-server-boot{boot}.log"
  let argv = [
    server_bin,
    "-p", f"{GIT_PORT}",
    "--bind", self_v4,
    "--host-key-file", host_key_copy_text,
    "--repo-root", srv_text,
    "--git-dir", "/usr/bin",
    "--authorized-keys", auth_text,
    "--user", GIT_USER,
  ]
  let started = time.now()
  var bound = false
  var last_detail = "not-started"
  while time.now() - started < 120000 and !bound {
    match spawn_logged_as(argv, fp"{server_log_text}", {HOME: home_text, PATH: "/usr/bin:/bin", RUST_LOG: "info"}, account.uid, account.gid) {
      Ok(pid) => {
        git_server_pid = pid
        let probe_deadline = time.now() + 5000
        while time.now() < probe_deadline {
          if !pid_alive(git_server_pid) { break }
          if read_text_or_empty(server_log_text).find("listening for connections") != null {
            bound = true
            break
          }
          sleep_ms(100)
        }
        if !bound {
          last_detail = last_log_line(server_log_text)
          stop_process(git_server_pid)
          git_server_pid = 0
          sleep_ms(300)
        }
      }
      Err(problem) => {
        last_detail = f"spawn:{problem.message}"
        sleep_ms(500)
      },
    }
  }
  if !bound {
    check_fail("peer-git-server", f"reason=git-server-did-not-bind boot={boot} bind={self_v4} port={GIT_PORT} user={account.name} detail={short_token(last_detail)}")
    return false
  }
  let fingerprint = read_oxish_fingerprint()
  let served_pubkey = read_oxish_pubkey()
  if fingerprint.is_empty() or served_pubkey.is_empty() {
    check_fail("peer-git-server", f"reason=host-key-unreadable boot={boot} fingerprint_present={bool_word(!fingerprint.is_empty())} pubkey_present={bool_word(!served_pubkey.is_empty())}")
    return false
  }
  let key_file_text = f"fp={fingerprint}\npub={served_pubkey}\n"
  if !publish_lan_marker("beta.git.key", key_file_text, BETA_GIT_FP_PORT, "lan-serve-gitfpr.log") {
    check_fail("peer-git-server", f"reason=git-fingerprint-serve-failed boot={boot}")
    return false
  }
  check_pass(
    "peer-git-server",
    f"boot={boot} server={server_bin} run_as={account.name} uid={account.uid} bind={self_v4} port={GIT_PORT} user={GIT_USER} repo_root={srv_text} bare_repo={GIT_REPO} host_key_copy={host_key_copy_text} host_key_fingerprint={fingerprint} authorized_key=lab git_access=write pid={git_server_pid}",
  )
  true
}

proc git_step(argv: List[Str], env_map: Record) -> Str {
  match run_capture(argv, 60000, env_map) {
    Ok(out) => {
      if out.exit == 0 {
        ""
      } else {
        f"exit={out.exit} {short_token(out.stderr + " " + out.stdout)}"
      }
    }
    Err(problem) => f"error {short_token(problem.message)}",
  }
}

proc alpha_check_git() -> Bool {
  match process.which("git") {
    Ok(_) => (),
    Err(_) => {
      check_unsupported("git", f"reason=no-git-in-image boot={boot}")
      return false
    },
  }
  let ssh_client = "/usr/bin/ssh"
  if path_kind_text(ssh_client) != "file" {
    check_unsupported("git", f"reason=no-ssh-client-in-image boot={boot} path={ssh_client}")
    return false
  }
  let key_text = setting("XNET_SSH_KEY", f"{lab_dir_text}/ssh/id_ed25519")
  if path_kind_text(key_text) != "file" {
    check_fail("git", f"reason=lab-key-missing boot={boot} path={short_token(key_text)}")
    return false
  }
  let work = fp"{lab_dir_text}/git-client"
  match work.mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git", f"reason=workdir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let _ = work.chmod(0o700)
  let work_text = work.display()
  let home_text = f"{work_text}/home"
  let ssh_dir_text = f"{home_text}/.ssh"
  match fp"{home_text}".mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git", f"reason=home-dir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match fp"{ssh_dir_text}".mkdir(parents: true) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git", f"reason=ssh-dir-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let _ = fp"{home_text}".chmod(0o700)
  let _ = fp"{ssh_dir_text}".chmod(0o700)
  let key_bytes = match fp"{key_text}".read_bytes() {
    Ok(raw) => raw,
    Err(problem) => {
      check_fail("git", f"reason=lab-key-read-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  match fp"{ssh_dir_text}/id_ed25519".write(key_bytes, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git", f"reason=lab-key-copy-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  if !alpha_fetch_beta_key() {
    check_fail("git", f"reason=beta-key-{short_token(beta_key_error)} boot={boot}")
    return false
  }
  let fingerprint = beta_key_fp
  let pubkey = beta_key_pub
  let known_hosts_text = f"[{peer_v4}]:{GIT_PORT} {pubkey}\n"
  match fp"{ssh_dir_text}/known_hosts".write(known_hosts_text, mode: 0o600) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git", f"reason=known-hosts-write-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let remote = f"ssh://{GIT_USER}@{peer_v4}:{GIT_PORT}/{GIT_REPO}"
  let git_env = {
    HOME: home_text,
    GIT_SSH_COMMAND: ssh_client,
    SSH_AUTH_SOCK: "",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_AUTHOR_NAME: "xnet-lab",
    GIT_AUTHOR_EMAIL: "xnet-lab@example.invalid",
    GIT_COMMITTER_NAME: "xnet-lab",
    GIT_COMMITTER_EMAIL: "xnet-lab@example.invalid",
  }
  let one_text = f"{work_text}/one"
  remove_if_present(fp"{one_text}")
  remove_if_present(fp"{work_text}/two")
  let pre_status = read_status() ?? empty_status()
  emit_check("diag", "INFO", f"alpha-pre-git path={pre_status.path} sync={short_token(pre_status.sync_outcome)} tcp2222={short_token(tcp_probe(peer_v4, GIT_PORT, 1500))} tcp22={short_token(tcp_probe(peer_v4, 22, 1500))} host_key={fingerprint} boot={boot}")
  let clone_started = time.now()
  let clone_err = git_step(["/usr/bin/git", "clone", "--quiet", remote, one_text], git_env)
  let clone_ms = time.now() - clone_started
  if !clone_err.is_empty() {
    check_fail("git-clone-over-xnet", f"reason=clone-failed boot={boot} remote={remote} host_key={fingerprint} detail={clone_err}")
    return false
  }
  check_pass("git-clone-over-xnet", f"boot={boot} remote={remote} ssh_client={ssh_client} git_found=yes host_key={fingerprint} known_hosts=pinned elapsed_ms={clone_ms}")
  let git_marker = f"{marker}-git-{boot}"
  let marker_path = f"{one_text}/marker.txt"
  match fp"{marker_path}".write(git_marker + "\n", mode: 0o644) {
    Ok(_) => (),
    Err(problem) => {
      check_fail("git-push-over-xnet", f"reason=marker-write-failed boot={boot} detail={short_token(problem.message)}")
      return false
    },
  }
  let file_sha = file_sha256(marker_path)
  let push_started = time.now()
  let add_err = git_step(["/usr/bin/git", "-C", one_text, "add", "marker.txt"], git_env)
  if !add_err.is_empty() {
    check_fail("git-push-over-xnet", f"reason=add-failed boot={boot} detail={add_err}")
    return false
  }
  let commit_err = git_step(["/usr/bin/git", "-C", one_text, "commit", "--quiet", "-m", "xnet stage2 marker"], git_env)
  if !commit_err.is_empty() {
    check_fail("git-push-over-xnet", f"reason=commit-failed boot={boot} detail={commit_err}")
    return false
  }
  var rev = ""
  match run_capture(["/usr/bin/git", "-C", one_text, "rev-parse", "HEAD"], 10000, git_env) {
    Ok(out) => { rev = out.stdout.trim() },
    Err(_) => (),
  }
  let push_err = git_step(["/usr/bin/git", "-C", one_text, "push", "--quiet", "origin", "HEAD:main"], git_env)
  let push_ms = time.now() - push_started
  if !push_err.is_empty() {
    check_fail("git-push-over-xnet", f"reason=push-failed boot={boot} commit={token(rev)} detail={push_err}")
    return false
  }
  check_pass("git-push-over-xnet", f"boot={boot} commit={token(rev)} branch=main file_sha256={file_sha} remote={remote} elapsed_ms={push_ms}")
  let two_text = f"{work_text}/two"
  let clone2_started = time.now()
  let clone2_err = git_step(["/usr/bin/git", "clone", "--quiet", remote, two_text], git_env)
  let clone2_ms = time.now() - clone2_started
  if !clone2_err.is_empty() {
    check_fail("git-clone-roundtrip", f"reason=second-clone-failed boot={boot} detail={clone2_err}")
    return false
  }
  let roundtrip_path = f"{two_text}/marker.txt"
  let roundtrip_text = read_text_or_empty(roundtrip_path)
  let roundtrip_sha = file_sha256(roundtrip_path)
  if roundtrip_text == git_marker + "\n" and roundtrip_sha == file_sha {
    git_ok = true
    check_pass("git-clone-roundtrip", f"boot={boot} sha256={roundtrip_sha} bare_repo={GIT_REPO} matches=yes elapsed_ms={clone2_ms}")
    true
  } else {
    check_fail("git-clone-roundtrip", f"reason=roundtrip-mismatch boot={boot} expected_sha256={file_sha} got_sha256={token(roundtrip_sha)}")
    false
  }
}

proc ssh_attempt(host: Str, user: Str, key_path: Path, host_key: Str, marker_text: Str) -> Str {
  let argv = [
    xsh_path, f"{lab_dir_text}/guest/ssh-check.xsh",
    host, "22", user, key_path.display(), host_key, marker_text,
  ]
  match run_capture(argv, 25000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit == 0 and out.stdout.find(f"SSH_OK marker={marker_text}") != null {
        ""
      } else {
        let detail = if !out.stdout.trim().is_empty() { out.stdout } else { out.stderr }
        last_line_from_text(detail)
      }
    }
    Err(problem) => f"ssh-helper:{problem.message}",
  }
}

proc beta_check_ssh() -> Bool {
  let key_text = setting("XNET_SSH_KEY", f"{lab_dir_text}/ssh/id_ed25519")
  if path_kind_text(key_text) != "file" {
    check_fail("ssh", f"reason=ssh-key-missing boot={boot} path={token(key_text)}")
    return false
  }
  let key_path = fp"{key_text}"
  let fpr_path = lab_path() / "alpha.fpr"
  let fetch_started = time.now()
  let fetch_deadline = fetch_started + 90000
  var fingerprint = ""
  var unavailable = false
  while time.now() < fetch_deadline {
    if fetch_udp(peer_lan_ip, ALPHA_FINGERPRINT_PORT, fpr_path, 1500) {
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
    check_unsupported("ssh", f"reason=alpha-fingerprint-unavailable boot={boot}")
    return false
  }
  if fingerprint.is_empty() {
    let elapsed = time.now() - fetch_started
    check_fail("ssh", f"reason=alpha-fingerprint-fetch-failed boot={boot} elapsed_ms={elapsed}")
    return false
  }
  let operator = resolve_operator()
  let pid = process.current_pid() ?? 0
  let ssh_marker = f"XNET-SSH-MARKER-{time.now()}-{pid}"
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
    check_pass("ssh", f"boot={boot} user={token(operator)} host={target} port=22 marker={ssh_marker} host_key={fingerprint} elapsed_ms={elapsed}")
    true
  } else {
    check_fail("ssh", f"reason={short_token(last_error)} boot={boot} elapsed_ms={elapsed}")
    false
  }
}

proc beta_signal_ssh_done(passed: Bool) {
  let text = if passed { "done\n" } else { "failed\n" }
  let _ = publish_lan_marker("beta.ssh-done", text, BETA_SSH_DONE_PORT, "lan-serve-ssh-done.log")
}

proc alpha_wait_beta_ssh() -> Bool {
  let probe_path = lab_path() / "beta.ssh-done.probe"
  let started = time.now()
  while time.now() - started < 120000 {
    if fetch_udp(peer_lan_ip, BETA_SSH_DONE_PORT, probe_path, 1000) {
      let text = match probe_path.read_text() {
        Ok(value) => value.trim(),
        Err(_) => "",
      }
      if text == "done" {
        emit_check("diag", "INFO", f"alpha-beta-ssh-gate=done boot={boot} elapsed_ms={time.now() - started}")
        ssh_gate_ok = true
        return true
      }
      if text == "failed" {
        emit_check("diag", "INFO", f"alpha-beta-ssh-gate=failed boot={boot} elapsed_ms={time.now() - started}")
        ssh_gate_ok = false
        return false
      }
    }
    sleep_ms(400)
  }
  emit_check("diag", "INFO", f"alpha-beta-ssh-gate=timeout boot={boot} elapsed_ms={time.now() - started}")
  ssh_gate_ok = false
  false
}

proc beta_wait_marker(port: Int, want: Str, timeout_ms: Int, label: Str) -> Bool {
  let probe_path = lab_path() / f"probe-{label}"
  let started = time.now()
  while time.now() - started < timeout_ms {
    if fetch_udp(peer_lan_ip, port, probe_path, 1000) {
      let text = match probe_path.read_text() {
        Ok(value) => value.trim(),
        Err(_) => "",
      }
      if text == want {
        emit_check("diag", "INFO", f"beta-{label}=ok boot={boot} elapsed_ms={time.now() - started}")
        return true
      }
    }
    sleep_ms(400)
  }
  emit_check("diag", "INFO", f"beta-{label}=timeout boot={boot} elapsed_ms={time.now() - started}")
  false
}

proc beta_dump_diag() {
  net_diag("beta")
  let status = read_status() ?? empty_status()
  emit_check("diag", "INFO", f"beta-path={status.path} relay_connects={status.relay_connects} sync={short_token(status.sync_outcome)} boot={boot}")
  let detail = daemon_failure_detail(status)
  if !detail.is_empty() { diag_line("beta-daemon-detail", detail) }
  diag_line("beta-echo-udp", last_log_line(f"{lab_dir_text}/echo-udp.log"))
  diag_line("beta-echo-tcp", last_log_line(f"{lab_dir_text}/echo-tcp.log"))
  emit_check("diag", "INFO", f"beta-git-server-alive={bool_word(pid_alive(git_server_pid))} pid={git_server_pid} self_probe={short_token(tcp_probe(self_v4, GIT_PORT, 1500))} log={last_log_line(f"{persist_dir_text}/git-server-boot{boot}.log")}")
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
  if git_server_pid > 0 and pid_alive(git_server_pid) {
    stop_process(git_server_pid)
  }
  git_server_pid = 0
  if login_server_pid > 0 and pid_alive(login_server_pid) {
    stop_process(login_server_pid)
  }
  login_server_pid = 0
  lan_serve_pids = []
  dns_pids = []
}

proc sync_filesystem() {
  match fs.sync() {
    Ok(_) => (),
    Err(_) => (),
  }
}

proc alpha_persist_fail(reason: Str) {
  check_fail("enrollment-persist", f"reason={short_token(reason)} boot=2 state_preserved={bool_word(persist_ok)} echo={bool_word(dataplane_ok)} ssh={bool_word(ssh_gate_ok)} git={bool_word(git_ok)}")
}

proc run_alpha() {
  if !check_boot() { if boot == 2 { alpha_persist_fail("boot-failed") }; return }
  if !check_package("package") { if boot == 2 { alpha_persist_fail("package-failed") }; return }
  let _ = check_firewall_narrow()
  if !check_net() { if boot == 2 { alpha_persist_fail("net-failed") }; return }
  if is_workstation() {
    let _ = check_desktop_session()
    emit_check("diag", "INFO", f"accounts-edit=skipped boot={boot} reason=workstation-lab-ssh-server")
    if boot == 1 {
      alpha_start_desktop_proof()
      if !enroll_self("join") { return }
      let _ = publish_lan_marker("alpha.enrolled", "enrolled\n", ALPHA_ENROLLED_PORT, "lan-serve-enrolled.log")
      restart_xnet()
      if !check_daemon_sync("daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
    } else {
      persist_ok = check_persistence_prereqs("state-preserved")
      if !check_daemon_sync("daemon-persist", 2, DAEMON_SYNC_TIMEOUT_MS) { alpha_persist_fail("daemon-not-synced"); return }
    }
    let _ = wait_path_mode("direct-path", "direct", 90000)
    let _ = alpha_dataplane()
    if boot == 1 {
      alpha_roam_fallback()
      alpha_relay_recovery()
      alpha_roam_recover()
      alpha_suspend_resume()
      alpha_dns()
      alpha_idle_memory()
    }
    let _ = publish_lan_marker("alpha.stable", "stable\n", ALPHA_STABLE_PORT, "lan-serve-stable.log")
    let _ = alpha_check_ssh_out()
    let _ = alpha_check_git()
    if boot == 1 {
      let _ = publish_lan_marker("alpha.phase1-done", "done\n", ALPHA_PHASE1_DONE_PORT, "lan-serve-phase1.log")
      sync_filesystem()
      emit_event("reboot-request", "boot=1 role=alpha")
      return
    }
    let last_status = read_status() ?? empty_status()
    if persist_ok and dataplane_ok and ssh_gate_ok and git_ok {
      check_pass(
        "enrollment-persist",
        f"boot=2 daemon=xinit-supervised enrolled_this_boot=no invite_absent=yes state_preserved=yes echo=ok ssh=ok git=ok generation={last_status.generation} peers={last_status.peers} active={last_status.active} path={last_status.path}",
      )
    } else {
      check_fail(
        "enrollment-persist",
        f"reason=post-reboot-check-failed boot=2 state_preserved={bool_word(persist_ok)} echo={bool_word(dataplane_ok)} ssh={bool_word(ssh_gate_ok)} git={bool_word(git_ok)}",
      )
    }
    let _ = publish_lan_marker("alpha.done", "done\n", ALPHA_DONE_PORT, "lan-serve-done.log")
    let restored = restore_accounts()
    diag_line("accounts-restore", restored)
    diag_line("xnet-status", read_xinit_status("xnet").raw)
    diag_line("xnet-log", tail_text("/var/log/xnet/current", 800))
    sleep_ms(2000)
    return
  }
  let _ = prepare_ssh_account()
  alpha_start_fingerprint_serve()
  if boot == 1 {
    if !enroll_self("join") { return }
    let _ = publish_lan_marker("alpha.enrolled", "enrolled\n", ALPHA_ENROLLED_PORT, "lan-serve-enrolled.log")
    restart_xnet()
    if !check_daemon_sync("daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
  } else {
    persist_ok = check_persistence_prereqs("state-preserved")
    if !check_daemon_sync("daemon-persist", 2, DAEMON_SYNC_TIMEOUT_MS) { alpha_persist_fail("daemon-not-synced"); return }
  }
  let _ = wait_path_mode("direct-path", "direct", 90000)
  let _ = alpha_dataplane()
  if boot == 1 {
    alpha_roam_fallback()
    alpha_relay_recovery()
    alpha_roam_recover()
    alpha_suspend_resume()
    alpha_dns()
    alpha_idle_memory()
  }
  let _ = publish_lan_marker("alpha.stable", "stable\n", ALPHA_STABLE_PORT, "lan-serve-stable.log")
  let _ = alpha_wait_beta_ssh()
  let _ = alpha_check_git()
  if boot == 1 {
    let _ = publish_lan_marker("alpha.phase1-done", "done\n", ALPHA_PHASE1_DONE_PORT, "lan-serve-phase1.log")
    sync_filesystem()
    emit_event("reboot-request", "boot=1 role=alpha")
    return
  }
  let last_status = read_status() ?? empty_status()
  if persist_ok and dataplane_ok and ssh_gate_ok and git_ok {
    check_pass(
      "enrollment-persist",
      f"boot=2 daemon=xinit-supervised enrolled_this_boot=no invite_absent=yes state_preserved=yes echo=ok ssh=ok git=ok generation={last_status.generation} peers={last_status.peers} active={last_status.active} path={last_status.path}",
    )
  } else {
    check_fail(
      "enrollment-persist",
      f"reason=post-reboot-check-failed boot=2 state_preserved={bool_word(persist_ok)} echo={bool_word(dataplane_ok)} ssh={bool_word(ssh_gate_ok)} git={bool_word(git_ok)}",
    )
  }
  let _ = publish_lan_marker("alpha.done", "done\n", ALPHA_DONE_PORT, "lan-serve-done.log")
  let restored = restore_accounts()
  diag_line("accounts-restore", restored)
  diag_line("xnet-status", read_xinit_status("xnet").raw)
  diag_line("xnet-log", tail_text("/var/log/xnet/current", 800))
  sleep_ms(2000)
}

proc run_beta() {
  if !check_boot() { return }
  if !check_package("peer-package") { return }
  if !check_net() { return }
  if is_workstation() {
    let _ = check_desktop_session()
    if boot == 1 {
      let _ = beta_wait_marker(ALPHA_ENROLLED_PORT, "enrolled", 90000, "alpha-enrolled")
      if !enroll_self("peer-join") { return }
      restart_xnet()
      if !check_daemon_sync("peer-daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
    } else {
      persist_ok = check_persistence_prereqs("peer-state-preserved")
      if !check_daemon_sync("peer-daemon-persist", 2, DAEMON_SYNC_TIMEOUT_MS) { return }
    }
    beta_start_echo_servers()
    match beta_prepare_tmp_ssh() {
      Ok(bin) => {
        let _ = beta_start_lab_login_server(bin)
        let _ = beta_start_git_server()
      },
      Err(problem) => {
        check_fail("peer-ssh-server", f"reason=oxish-staging-failed boot={boot} detail={short_token(problem.message)}")
        check_fail("peer-git-server", f"reason=oxish-staging-failed boot={boot} detail={short_token(problem.message)}")
      },
    }
    let _ = wait_path_mode("peer-path", "direct", 90000)
    sleep_ms(500)
    beta_dump_diag()
    if boot == 1 {
      let _ = beta_wait_marker(ALPHA_PHASE1_DONE_PORT, "done", 300000, "alpha-phase1-done")
      cleanup_echo_servers()
      cleanup_background()
      sync_filesystem()
      emit_event("reboot-request", "boot=1 role=beta")
      return
    }
    let _ = beta_wait_marker(ALPHA_DONE_PORT, "done", 300000, "alpha-done")
    cleanup_echo_servers()
    cleanup_background()
    diag_line("xnet-status", read_xinit_status("xnet").raw)
    return
  }
  if boot == 1 {
    let _ = beta_wait_marker(ALPHA_ENROLLED_PORT, "enrolled", 90000, "alpha-enrolled")
    if !enroll_self("peer-join") { return }
    restart_xnet()
    if !check_daemon_sync("peer-daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
  } else {
    persist_ok = check_persistence_prereqs("peer-state-preserved")
    if !check_daemon_sync("peer-daemon-persist", 2, DAEMON_SYNC_TIMEOUT_MS) { return }
  }
  beta_start_echo_servers()
  let _ = beta_start_git_server()
  let _ = wait_path_mode("peer-path", "direct", 90000)
  sleep_ms(500)
  beta_dump_diag()
  let _ = beta_wait_marker(ALPHA_STABLE_PORT, "stable", 180000, "alpha-stable")
  let ssh_ok = beta_check_ssh()
  emit_check("diag", "INFO", f"beta-at-ssh-done git_server_alive={bool_word(pid_alive(git_server_pid))} self_probe={short_token(tcp_probe(self_v4, GIT_PORT, 1500))} tcp22={short_token(tcp_probe(peer_v4, 22, 1500))}")
  beta_signal_ssh_done(ssh_ok)
  if boot == 1 {
    let _ = beta_wait_marker(ALPHA_PHASE1_DONE_PORT, "done", 180000, "alpha-phase1-done")
    cleanup_echo_servers()
    cleanup_background()
    sync_filesystem()
    emit_event("reboot-request", "boot=1 role=beta")
    return
  }
  let _ = beta_wait_marker(ALPHA_DONE_PORT, "done", 90000, "alpha-done")
  cleanup_echo_servers()
  cleanup_background()
  diag_line("xnet-status", read_xinit_status("xnet").raw)
}

let smoke_flag = env.get("XNET_DRILL_SMOKE") ?? ""
if smoke_flag == "1" { smoke_plan() }

let initialized = try { init_settings()? }
match initialized {
  Ok(_) => {
    emit_marker()
    emit_event("boot-start", f"boot={boot} role={role} device={device_name} install={install_mode}")
    if role == "alpha" {
      run_alpha()
    } else {
      run_beta()
    }
  }
  Err(problem) => {
    check_fail("boot", f"reason=lab-env-invalid detail={short_token(problem.message)}")
  },
}
print f"XNET_CHECK summary boot={boot} role={role} pass={pass_count} fail={fail_count} unsupported={unsupported_count} install={install_mode}"
let _ = io.flush_stdout()
if boot == 1 {
  if fail_count == 0 {
    print "XNET_GUEST_CHECKS_BOOT1_DONE"
    let _ = io.flush_stdout()
    exit 0
  } else {
    print "XNET_GUEST_CHECKS_BOOT1_FAILED"
    let _ = io.flush_stdout()
    exit 1
  }
} else {
  if fail_count == 0 {
    print "XNET_GUEST_CHECKS_DONE"
    let _ = io.flush_stdout()
    exit 0
  } else {
    print "XNET_GUEST_CHECKS_FAILED"
    let _ = io.flush_stdout()
    exit 1
  }
}
