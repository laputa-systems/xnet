##! N6-F-UNIT-002 installed Laputa generation rollback guest drill (x86_64
##! qemu-workstation, packaged xnet under xinit).
##!
##! Runs detached as root from the Laputa CI proof hook
##! (`04-workstation-proof.boot` -> `/run/laputa-proof/setup.xsh`
##! (stage2-setup.xsh) -> `/usr/lib/laputa/rollback-drill.xsh`). The generation
##! hook (`02-installed-generation-proof.boot`) runs before it on each boot and
##! settles `LAPUTA_GENERATION_PROOF=<action>`; this drill verifies the settled
##! generation record, the packaged xnet daemon of the running generation and
##! the meshed dataplane.
##!
##! Boots (alpha, one qcow2 overlay + one persistent OVMF vars file):
##!   1 A activate       gen-1 enrolled, pending gen-2 after 0 boots
##!   2 B report         gen-2 candidate unconfirmed, attempt 1, current gen-1
##!   3 C report         auto-fallback to gen-1, failed gen-2 after 1 boots
##!   4 D activate       gen-2 re-activated, pending after 0 boots
##!   5 E confirm,rollback  gen-2 current, gen-1 pending after 0 boots
##!   6 F confirm        rolled-back gen-1 confirmed, fallback gen-2, pending none
##!
##! Beta is a stable gen-1 lab peer VM (same installed disk, its own overlay)
##! that enrolls once, runs the echo servers and waits for alpha's done marker;
##! it never switches generation. No Git/SSH checks here: this drill is the
##! generation rollback and xnet service restore evidence.
##!
##! Protocol lines (serial console, one per line):
##!   XNET_EVENT boot-start boot=<n> letter=<A..F> role=<role> ...
##!   XNET_EVENT boot-ready-<n> boot=<n> letter=<A..F> role=<role>
##!   XNET_CHECK <id> PASS|FAIL|UNSUPPORTED [boot=<n>] <fields>
##!   XNET_MARKER <marker>
##!   XNET_GUEST_CHECKS_BOOT<n>_DONE | XNET_GUEST_CHECKS_BOOT<n>_FAILED

use env
use io
use json
use net
use process
use time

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
const ALPHA_DONE_PORT = 52850
const ALPHA_ENROLLED_PORT = 52851
const BETA_ECHO_SECONDS = 1200
const DAEMON_SYNC_TIMEOUT_MS = 120000
const STATUS_TIMEOUT_MS = 15000
const LAPUTA_GENERATION = "/usr/bin/laputa-generation"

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

type GenerationStatus = {
  ok: Bool,
  raw: Str,
  running: Str,
  running_dev: Str,
  current: Str,
  fallback: Str,
  pending: Str,
  pending_after: Int,
  failed: Str,
  failed_after: Int,
}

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
var role = ""
var device_name = ""
var peer_lan_ip = ""
var self_v4 = ""
var peer_v4 = ""
var marker = ""
var event_timeout_ms = 60000
var check_timeout_ms = 20000
var serve_seconds = 900
var pass_count = 0
var fail_count = 0
var unsupported_count = 0
var echo_pids: List[Int] = []
var lan_serve_pids: List[Int] = []
var gen1_id = ""
var gen2_id = ""
var gen1_daemon = ""
var gen2_daemon = ""
var persist_ok = false
var dataplane_ok = false
var path_ok = false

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
  } else if joined.byte_len() > 220 {
    joined[0..220]
  } else {
    joined
  }
}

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

proc emit_marker() {
  if marker.is_empty() { return }
  print f"XNET_MARKER {marker}"
  let _ = io.flush_stdout()
}

proc boot_letter(index: Int) -> Str {
  if index == 1 { return "A" }
  if index == 2 { return "B" }
  if index == 3 { return "C" }
  if index == 4 { return "D" }
  if index == 5 { return "E" }
  if index == 6 { return "F" }
  "?"
}

proc alpha_expected_gen(index: Int) -> Int {
  if index == 2 or index == 5 { return 2 }
  1
}

proc alpha_expected_action(index: Int) -> Str {
  if index == 1 or index == 4 { return "activate" }
  if index == 2 or index == 3 { return "report" }
  if index == 5 { return "confirm,rollback" }
  if index == 6 { return "confirm" }
  ""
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
  event_timeout_ms = setting_int("XNET_EVENT_TIMEOUT_S", 60) * 1000
  check_timeout_ms = setting_int("XNET_CHECK_TIMEOUT_S", 20) * 1000
  serve_seconds = setting_int("XNET_SERVE_SECONDS", 900)
  profile_name = setting("XNET_PROFILE", "")
  arch_name = setting("XNET_ARCH", "")
  gen1_id = setting("XNET_ROLLBACK_GEN1_ID", "")
  gen2_id = setting("XNET_ROLLBACK_GEN2_ID", "")
  gen1_daemon = setting("XNET_ROLLBACK_GEN1_DAEMON", "")
  gen2_daemon = setting("XNET_ROLLBACK_GEN2_DAEMON", "")
}

proc init_settings() -> Result[Unit, Error] {
  let override = env.get("XNET_LAB_DIR") ?? ""
  if !override.is_empty() { lab_dir_text = override }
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
  let own_key = if role == "alpha" { "XNET_ALPHA_V4" } else { "XNET_BETA_V4" }
  self_v4 = setting(own_key, "")
  peer_v4 = setting("XNET_PEER_V4", "")
  peer_lan_ip = setting("XNET_PEER_LAN_IP", "")
  marker = settings.get("XNET_MARKER") ?? ""
  if peer_lan_ip.is_empty() { fail "XNET_PEER_LAN_IP is missing from lab.env" }
  if self_v4.is_empty() or peer_v4.is_empty() { fail "mesh addresses are missing from lab.env" }
  if setting("XNET_ROLLBACK_GEN1_ID", "").is_empty() or setting("XNET_ROLLBACK_GEN2_ID", "").is_empty() {
    fail "rollback generation ids are missing from lab.env"
  }
  if setting("XNET_ROLLBACK_GEN1_DAEMON", "").is_empty() or setting("XNET_ROLLBACK_GEN2_DAEMON", "").is_empty() {
    fail "rollback daemon pins are missing from lab.env"
  }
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
  Ok(())
}

proc smoke_plan() {
  print "XNET_DRILL_SMOKE stage=rollback"
  print "XNET_DRILL_PLAN alpha: boots A..F activate/report/report/activate/confirm,rollback/confirm; per boot boot package net generation-status generation-<action> state-preserved daemon-sync direct-path dataplane enrollment-persist(boots B-F)"
  print "XNET_DRILL_PLAN beta: boot peer-package net peer-join peer-daemon-sync peer-path peer-echo-servers wait alpha-done"
  let _ = io.flush_stdout()
  exit 0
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

proc tail_text(path_text: Str, max_bytes: Int) -> Str {
  let text = read_text_or_empty(path_text)
  if text.byte_len() <= max_bytes { return text }
  text.byte_slice(text.byte_len() - max_bytes, length: max_bytes)
}

proc last_log_line(path_text: Str) -> Str {
  last_line_from_text(read_text_or_empty(path_text))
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
  let letter = boot_letter(boot)
  let kernel_text = read_text_or_empty("/proc/sys/kernel/osrelease").trim()
  if kernel_text.is_empty() {
    check_fail("boot", f"reason=osrelease-missing boot={boot} letter={letter} role={role}")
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
    check_fail("boot", f"reason=wireguard-absent kernel={short_token(kernel_text)} boot={boot} letter={letter} role={role}")
    return false
  }
  check_pass("boot", f"boot={boot} letter={letter} kernel={short_token(kernel_text)} wireguard={short_token(wireguard)} role={role} install={install_mode}")
  true
}

proc check_net() -> Bool {
  let letter = boot_letter(boot)
  let argv = [xsh_path, f"{lab_dir_text}/guest/labnet.xsh"]
  match run_capture(argv, 60000, {XSH_MODULE_PATH: src_dir_text}) {
    Ok(out) => {
      if out.exit != 0 {
        check_fail("net", f"reason=labnet-failed boot={boot} letter={letter} exit={out.exit} detail={short_token(out.stderr)}")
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
        check_fail("net", f"reason=labnet-output-unexpected boot={boot} letter={letter} detail={short_token(out.stdout)}")
        return false
      }
      check_pass("net", f"boot={boot} letter={letter} eth0={eth0} eth1={eth1}")
      true
    }
    Err(problem) => {
      check_fail("net", f"reason=labnet-error boot={boot} letter={letter} detail={short_token(problem.message)}")
      false
    }
  }
}

proc check_package_pin(check_id: Str, want_gen: Int) -> Bool {
  let letter = boot_letter(boot)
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
    check_fail(check_id, f"reason=package-layout-missing boot={boot} letter={letter} install={install_mode} missing={short_token(missing)} etc_xnet={short_token(etc_kind)} var_lib_xnet={short_token(state_kind)}")
    return false
  }
  let xsh_sha = file_sha256("/usr/bin/xsh")
  let expected_xsh = if want_gen == 2 { setting("XNET_SYSTEM_XSH_GEN2_SHA256", "") } else { setting("XNET_SYSTEM_XSH_GEN1_SHA256", "") }
  if xsh_path != DEFAULT_XSH or expected_xsh.byte_len() != 64 or xsh_sha != expected_xsh {
    check_fail(check_id, f"reason=system-xsh-pin-mismatch boot={boot} expected={expected_xsh} actual={xsh_sha}")
    return false
  }
  let adapter_sha = file_sha256("/usr/lib/xnet/bin/xnet-adapter")
  let daemon_sha = file_sha256("/usr/lib/xnet/src/node/daemon.xsh")
  let unit_sha = file_sha256(PACKAGE_UNIT)
  let expect_daemon = if want_gen == 2 { gen2_daemon } else { gen1_daemon }
  let expect_id = if want_gen == 2 { gen2_id } else { gen1_id }
  let fields = f"boot={boot} letter={letter} install={install_mode} generation=gen-{want_gen} gen_id={expect_id} xsh_sha256={xsh_sha} adapter_sha256={adapter_sha} daemon_sha256={daemon_sha} expected_daemon={expect_daemon} unit=/usr/lib/xinit/services/xnet.xsh unit_sha256={unit_sha} etc_xnet={path_mode_text("/etc/xnet")} var_lib_xnet={path_mode_text("/var/lib/xnet")} config=/etc/xnet/agent.json"
  if daemon_sha != expect_daemon {
    check_fail(check_id, f"reason=daemon-pin-mismatch {fields}")
    return false
  }
  check_pass(check_id, fields)
  true
}

proc read_generation_status() -> GenerationStatus {
  let empty = GenerationStatus(
    ok: false, raw: "unavailable", running: "", running_dev: "",
    current: "", fallback: "", pending: "", pending_after: -1,
    failed: "", failed_after: -1,
  )
  let out = match run_capture([LAPUTA_GENERATION, "status"], STATUS_TIMEOUT_MS, {}) {
    Ok(value) => value,
    Err(problem) => { return empty },
  }
  let raw = short_token(out.stdout + " " + out.stderr)
  if out.exit != 0 {
    return GenerationStatus(
      ok: false, raw:, running: "", running_dev: "",
      current: "", fallback: "", pending: "", pending_after: -1,
      failed: "", failed_after: -1,
    )
  }
  var running = ""
  var running_dev = ""
  var current = ""
  var fallback = ""
  var pending = ""
  var pending_after = -1
  var failed = ""
  var failed_after = -1
  for raw_line in out.stdout.split("\n") {
    let line = raw_line.trim()
    let fields = line.fields()
    if fields.is_empty() { continue }
    if line.starts_with("running ") and fields.len() >= 4 {
      running = fields[1]
      running_dev = fields[3]
    } else if line.starts_with("current ") and fields.len() >= 2 {
      current = fields[1]
    } else if line.starts_with("fallback ") and fields.len() >= 2 {
      fallback = fields[1]
    } else if line.starts_with("pending ") {
      if fields.len() >= 2 and fields[1] == "none" {
        pending = "none"
      } else if fields.len() >= 5 {
        pending = fields[1]
        pending_after = fields[3].parse_int() ?? -1
      }
    } else if line.starts_with("failed ") and fields.len() >= 5 {
      failed = fields[1]
      failed_after = fields[3].parse_int() ?? -1
    }
  }
  let ok = !running.is_empty() and !running_dev.is_empty() and !current.is_empty()
    and !fallback.is_empty() and !pending.is_empty()
  GenerationStatus(
    ok:, raw:, running:, running_dev:, current:, fallback:,
    pending:, pending_after:, failed:, failed_after:,
  )
}

proc gen_fields(st: GenerationStatus) -> Str {
  let pending_id = if st.pending == "none" or st.pending.is_empty() { "none" } else { st.pending }
  let failed_id = if st.failed.is_empty() { "none" } else { st.failed }
  f"running={st.running} running_on={st.running_dev} current={st.current} fallback={st.fallback} pending={pending_id} pending_after={st.pending_after} failed={failed_id} failed_after={st.failed_after}"
}

proc check_generation_cmdline(letter: Str, index: Int) -> Bool {
  let want_action = alpha_expected_action(index)
  let cmdline = read_text_or_empty("/proc/cmdline")
  let action_word = token_field(cmdline, "LAPUTA_GENERATION_PROOF=")
  let bundle_word = token_field(cmdline, "LAPUTA_GENERATION_BUNDLE_DISK=")
  let action_ok = action_word == want_action
  let bundle_ok = bundle_word == "/dev/vdc"
  if action_ok and bundle_ok {
    check_pass("generation-cmdline", f"boot={letter} index={index} proof_action={action_word} bundle_disk={bundle_word}")
    true
  } else {
    check_fail("generation-cmdline", f"boot={letter} index={index} reason=cmdline-mismatch expected_action={want_action} proof_action={short_token(action_word)} bundle_disk={short_token(bundle_word)}")
    false
  }
}

proc verify_generation(letter: Str, index: Int) -> Bool {
  let st = read_generation_status()
  if !st.ok {
    check_fail("generation-status", f"boot={letter} index={index} reason=status-unreadable raw={short_token(st.raw)}")
  } else {
    check_pass("generation-status", f"boot={letter} index={index} {gen_fields(st)}")
  }
  let want_gen = alpha_expected_gen(index)
  let want_id = if want_gen == 1 { gen1_id } else { gen2_id }
  let want_dev = if want_gen == 1 { "/dev/vda3" } else { "/dev/vda4" }
  var ok = st.ok and st.running == want_id and st.running_dev == want_dev
  var check_id = "generation-status"
  var detail = ""
  if index == 1 {
    check_id = "generation-activate"
    ok = ok and st.current == gen1_id and st.fallback == gen1_id
      and st.pending == gen2_id and st.pending_after == 0 and st.failed.is_empty()
    detail = f"action=activate pending-gen=2 pending_after=0 current-gen=1 fallback-gen=1 running-gen=1"
  } else if index == 2 {
    check_id = "generation-switch"
    ok = ok and st.current == gen1_id and st.fallback == gen1_id
      and st.pending == gen2_id and st.pending_after == 1 and st.failed.is_empty()
    detail = f"from-gen=1 gen={gen2_id} running-gen=2 root=/dev/vda4 current-gen=1 fallback-gen=1 pending-gen=2 pending_after=1"
  } else if index == 3 {
    check_id = "auto-rollback"
    ok = ok and st.current == gen1_id and st.fallback == gen1_id
      and st.pending == "none" and st.failed == gen2_id and st.failed_after == 1
    detail = f"fell-back-gen={gen1_id} running-gen=1 root=/dev/vda3 current-gen=1 fallback-gen=1 pending=none failed-gen=2 failed_after=1"
  } else if index == 4 {
    check_id = "generation-activate"
    ok = ok and st.current == gen1_id and st.fallback == gen1_id
      and st.pending == gen2_id and st.pending_after == 0 and st.failed.is_empty()
    detail = f"action=activate pending-gen=2 pending_after=0 current-gen=1 fallback-gen=1 running-gen=1"
  } else if index == 5 {
    check_id = "confirm-rollback"
    ok = ok and st.current == gen2_id and st.fallback == gen1_id
      and st.pending == gen1_id and st.pending_after == 0 and st.failed.is_empty()
    detail = f"from-gen=1 gen={gen2_id} running-gen=2 root=/dev/vda4 current-gen=2 fallback-gen=1 pending-gen=1 pending_after=0"
  } else {
    check_id = "fallback-confirm"
    ok = ok and st.current == gen1_id and st.fallback == gen2_id
      and st.pending == "none" and st.failed.is_empty()
    detail = f"from-gen=2 gen={gen1_id} running-gen=1 root=/dev/vda3 current-gen=1 fallback-gen=2 pending=none"
  }
  if ok {
    check_pass(check_id, f"boot={letter} index={index} {detail} {gen_fields(st)}")
  } else {
    check_fail(check_id, f"boot={letter} index={index} reason=generation-state-mismatch expected_running={want_id} expected_root={want_dev} expected_gen={want_gen} {detail} {gen_fields(st)}")
  }
  ok
}

proc check_daemon_sync(check_id: Str, want_boot: Int, timeout_ms: Int) -> Bool {
  let letter = boot_letter(boot)
  let started = time.now()
  var status = empty_status()
  while time.now() - started < timeout_ms {
    status = read_status() ?? empty_status()
    if status.state == "running" and status.generation >= 2 and status.peers == 1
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
          check_pass(check_id, f"boot={boot} letter={letter} want_boot={want_boot} generation={status.generation} peers={status.peers} active={status.active} pid={status.pid} supervisor=xinit cgroup={xinit.cgroup} module_path={bool_word(env_ok)} sync={status.sync_outcome} path={status.path}")
          return true
        }
        let elapsed = time.now() - started
        check_fail(check_id, f"reason=daemon-not-xinit-supervised boot={boot} letter={letter} want_boot={want_boot} state={status.state} pid={status.pid} xinit_pid={xinit.pid} xinit_state={short_token(xinit.state)} cgroup_ok={bool_word(cgroup_ok)} cmdline_ok={bool_word(cmd_ok)} exe_ok={bool_word(exe_ok)} elapsed_ms={elapsed}")
        return false
      }
    }
    sleep_ms(300)
  }
  let xinit = read_xinit_status("xnet")
  let elapsed = time.now() - started
  let tail = last_log_line("/var/log/xnet/current")
  if !tail.is_empty() { eprint f"rollback-drill: daemon log tail: {tail}" }
  let detail = daemon_failure_detail(status)
  if !detail.is_empty() { eprint f"rollback-drill: daemon failure detail: {detail}" }
  check_fail(check_id, f"reason=daemon-not-synced boot={boot} letter={letter} want_boot={want_boot} state={status.state} generation={status.generation} peers={status.peers} sync={short_token(status.sync_outcome)} xinit_state={short_token(xinit.state)} xinit_pid={xinit.pid} elapsed_ms={elapsed} detail={short_token(detail)}")
  false
}

proc check_persistence_prereqs(check_id: Str) -> Bool {
  let letter = boot_letter(boot)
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
    check_pass(check_id, f"boot={boot} letter={letter} invite_absent={invite_word} config_keys=present control_seed=present wg_key=present state_dir={state_dir_text} map_bin=present status_file=present")
    true
  } else {
    check_fail(check_id, f"reason=state-not-preserved boot={boot} letter={letter} problems={short_token(problems |> join(","))} any_invite={bool_word(!path_kind_text(invite_file_text).is_empty())} state_dir={state_dir_text}")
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
  let letter = boot_letter(boot)
  let invite = invite_file_text
  if path_kind_text(invite) != "file" {
    check_fail(check_id, f"reason=invite-missing boot={boot} letter={letter} path={short_token(invite)}")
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
          check_fail(check_id, f"reason=enroll-output-unexpected boot={boot} letter={letter} detail={short_token(out.stdout)}")
          return false
        }
        let invite_was = path_kind_text(invite)
        remove_if_present(fp"{invite}")
        let invite_gone = path_kind_text(invite).is_empty()
        check_pass(check_id, f"boot={boot} letter={letter} device={enrolled_device} v4={enrolled_v4} invite_was={invite_was} invite_consumed={bool_word(invite_gone)}")
        true
      } else {
        check_fail(
          check_id,
          f"reason=enroll-failed boot={boot} letter={letter} exit={out.exit} detail={short_token(out.stderr + " " + out.stdout)}",
        )
        false
      }
    }
    Err(problem) => {
      check_fail(check_id, f"reason=enroll-error boot={boot} letter={letter} detail={short_token(problem.message)}")
      false
    }
  }
}

proc wait_path_mode(check_id: Str, want: Str, timeout_ms: Int) -> Bool {
  let letter = boot_letter(boot)
  let started = time.now()
  var status = empty_status()
  while true {
    status = read_status() ?? empty_status()
    if status.path == want {
      let elapsed = time.now() - started
      check_pass(
        check_id,
        f"boot={boot} letter={letter} device={device_name} generation={status.generation} peers={status.peers} active={status.active} relay={status.relay_state} path={status.path} elapsed_ms={elapsed}",
      )
      return true
    }
    let elapsed = time.now() - started
    if elapsed >= timeout_ms { break }
    sleep_ms(300)
  }
  let elapsed = time.now() - started
  diag_line("xnet-log", tail_text("/var/log/xnet/current", 700))
  check_fail(
    check_id,
    f"reason=path-not-{want} boot={boot} letter={letter} path={status.path} relay={status.relay_state} generation={status.generation} peers={status.peers} elapsed_ms={elapsed}",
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

proc alpha_dataplane() -> Bool {
  let letter = boot_letter(boot)
  let started = time.now()
  let deadline = started + 90000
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
    check_pass("dataplane", f"boot={boot} letter={letter} proto=udp,tcp payload={marker} elapsed_ms={elapsed} attempts={attempts}")
    true
  } else {
    dataplane_ok = false
    let udp_word = bool_word(udp_ok)
    let tcp_word = bool_word(tcp_ok)
    let status = read_status() ?? empty_status()
    diag_line("xnet-status", f"state={status.state} pid={status.pid} generation={status.generation} peers={status.peers} active={status.active} sync={status.sync_outcome} path={status.path} relay={status.relay_state}")
    diag_line("xnet-log", tail_text("/var/log/xnet/current", 700))
    check_fail("dataplane", f"reason=echo-failed boot={boot} letter={letter} udp={udp_word} tcp={tcp_word} elapsed_ms={elapsed} attempts={attempts}")
    false
  }
}

proc sync_filesystem() {
  match fs.sync() {
    Ok(_) => (),
    Err(_) => (),
  }
}

## The drill is installed in the running generation's root filesystem; a file
## left there would be a saved file at the next `laputa-generation activate`
## or `rollback` check. Remove it (and the directory the setup created for it)
## before this boot ends.
proc cleanup_root_drill() {
  let _ = fp"/usr/lib/laputa/rollback-drill.xsh".remove(missing_ok: true)
  let marker = fp"{lab_dir_text}/laputa-dir-created"
  let marker_kind = path_kind_text(f"{lab_dir_text}/laputa-dir-created")
  if marker_kind == "file" {
    let _ = marker.remove(missing_ok: true)
    match fp"/usr/lib/laputa".remove(missing_ok: true) {
      Ok(_) => emit_check("diag", "INFO", f"cleanup-created-dir=/usr/lib/laputa removed=yes"),
      Err(problem) => emit_check("diag", "INFO", f"cleanup-created-dir=/usr/lib/laputa removed=no detail={short_token(problem.message)}"),
    }
  }
  sync_filesystem()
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
    check_pass("peer-echo-servers", f"boot={boot} proto=udp,tcp bind={bind_host} udp_pid={udp_pid} tcp_pid={tcp_pid} elapsed_ms={time.now() - started}")
  } else {
    let udp_tail = last_log_line(f"{lab_dir_text}/echo-udp.log")
    let tcp_tail = last_log_line(f"{lab_dir_text}/echo-tcp.log")
    check_fail(
      "peer-echo-servers",
      f"reason=not-ready boot={boot} udp={bool_word(udp_ready)} tcp={bool_word(tcp_ready)} udp_log={short_token(udp_tail)} tcp_log={short_token(tcp_tail)}",
    )
  }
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
  lan_serve_pids = []
}

proc alpha_persist_fail(reason: Str) {
  let letter = boot_letter(boot)
  let status = read_status() ?? empty_status()
  check_fail("enrollment-persist", f"reason={short_token(reason)} boot={boot} letter={letter} daemon=xinit-supervised enrolled_this_boot=no invite_absent={bool_word(path_kind_text(invite_file_text).is_empty())} state_preserved={bool_word(persist_ok)} echo={bool_word(dataplane_ok)} path={status.path} generation={status.generation} peers={status.peers}")
}

proc run_alpha() {
  let letter = boot_letter(boot)
  let want_gen = alpha_expected_gen(boot)
  let want_gen_id = if want_gen == 2 { gen2_id } else { gen1_id }
  if !check_boot() { return }
  if !check_package_pin("package", want_gen) { return }
  if !check_net() { return }
  let cmdline_ok = check_generation_cmdline(letter, boot)
  let gen_ok = verify_generation(letter, boot) and cmdline_ok
  if boot == 1 {
    if !enroll_self("join") { return }
    let _ = publish_lan_marker("alpha.enrolled", "enrolled\n", ALPHA_ENROLLED_PORT, "lan-serve-enrolled.log")
    restart_xnet()
    if !check_daemon_sync("daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
    path_ok = wait_path_mode("direct-path", "direct", 90000)
    let _ = alpha_dataplane()
  } else {
    persist_ok = check_persistence_prereqs("state-preserved")
    if !check_daemon_sync("daemon-persist", boot, DAEMON_SYNC_TIMEOUT_MS) {
      alpha_persist_fail("daemon-not-synced")
      return
    }
    path_ok = wait_path_mode("direct-path", "direct", 90000)
    let _ = alpha_dataplane()
    let status = read_status() ?? empty_status()
    if persist_ok and dataplane_ok and path_ok and gen_ok {
      check_pass(
        "enrollment-persist",
        f"boot={boot} letter={letter} daemon=xinit-supervised enrolled_this_boot=no invite_absent=yes state_preserved=yes echo=ok path=direct generation={status.generation} peers={status.peers} active={status.active} gen={want_gen_id}",
      )
    } else {
      alpha_persist_fail("post-switch-check-failed")
    }
  }
  if boot == 6 {
    let _ = publish_lan_marker("alpha.done", "done\n", ALPHA_DONE_PORT, "lan-serve-done.log")
    sync_filesystem()
    sleep_ms(2000)
  } else {
    sync_filesystem()
  }
}

proc run_peer() {
  if !check_boot() { return }
  if !check_package_pin("peer-package", 1) { return }
  if !check_net() { return }
  let _ = beta_wait_marker(ALPHA_ENROLLED_PORT, "enrolled", 180000, "alpha-enrolled")
  if !enroll_self("peer-join") { return }
  restart_xnet()
  if !check_daemon_sync("peer-daemon-sync", 1, DAEMON_SYNC_TIMEOUT_MS) { return }
  if !wait_path_mode("peer-path", "direct", 90000) { return }
  beta_start_echo_servers()
  let started = time.now()
  if beta_wait_marker(ALPHA_DONE_PORT, "done", 900000, "alpha-done") {
    check_pass("peer-wait-alpha-done", f"boot={boot} role=beta elapsed_ms={time.now() - started}")
  } else {
    check_fail("peer-wait-alpha-done", f"reason=timeout boot={boot} role=beta elapsed_ms={time.now() - started}")
  }
  cleanup_echo_servers()
  cleanup_background()
  sync_filesystem()
  sleep_ms(500)
}

let smoke_flag = env.get("XNET_DRILL_SMOKE") ?? ""
if smoke_flag == "1" { smoke_plan() }

let initialized = try { init_settings()? }
match initialized {
  Ok(_) => {
    emit_marker()
    let letter = if role == "beta" { "P" } else { boot_letter(boot) }
    emit_event("boot-start", f"boot={boot} letter={letter} role={role} device={device_name} install={install_mode}")
    if role == "alpha" {
      run_alpha()
    } else {
      run_peer()
    }
    emit_event(f"boot-ready-{boot}", f"boot={boot} letter={letter} role={role} pass={pass_count} fail={fail_count}")
    cleanup_root_drill()
  }
  Err(problem) => {
    check_fail("boot", f"reason=lab-env-invalid detail={short_token(problem.message)}")
  },
}
print f"XNET_CHECK summary boot={boot} role={role} pass={pass_count} fail={fail_count} unsupported={unsupported_count} install={install_mode}"
let _ = io.flush_stdout()
if fail_count == 0 {
  print f"XNET_GUEST_CHECKS_BOOT{boot}_DONE"
  let _ = io.flush_stdout()
  exit 0
} else {
  print f"XNET_GUEST_CHECKS_BOOT{boot}_FAILED"
  let _ = io.flush_stdout()
  exit 1
}
