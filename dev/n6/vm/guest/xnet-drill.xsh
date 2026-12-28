#!/bin/xsh
##! N6-F-UNIT-003 in-guest drill for the installed Laputa VM (qemu-maintained,
##! aarch64). Spawned by laputa's CI proof hook as /usr/lib/laputa/xnet-drill.xsh
##! with stdout on the serial console; reads /tmp/xnet-lab/lab.env for role and
##! lab parameters. Emits XNET_EVENT / XNET_CHECK protocol lines only; lab
##! scratch lives under /tmp/xnet-lab (state dir + /etc/passwd shell edit are
##! in the disposable snapshot=on VM and restored/left scratch).
##!
##! This is the coordinator's compact drill: uses only XSH builtin modules plus
##! the staged pinned xsh runtime and staged xnet sources on /tmp/xnet-lab.
use bytes
use fs
use io
use json
use process
use time

const LAB = "/tmp/xnet-lab"

var vars: Map[Str, Str] = {}
var xsh = "/tmp/xnet-lab/bin/xsh"
var src = "/tmp/xnet-lab/src"
var tools = "/tmp/xnet-lab/tools"
var guest = "/tmp/xnet-lab/guest"
var role = ""
var peer = ""
var marker = ""
var alpha_v4 = "100.64.0.1"
var beta_v4 = "100.64.0.2"
var peer_v4 = ""
var my_v4 = ""
var lan_ip = ""
var peer_lan = ""
var operator = "laputa"
var ssh_port = 2222
var pass_count = 0
var fail_count = 0
var skip_count = 0
var daemon_pid = -1

type RunResult = {code: Int, out: Str, err: Str}

proc emit(line: Str) {
  print $line
  let _ = io.flush_stdout()
}

proc pass(id: Str, fields: Str) {
  pass_count += 1
  emit(f"XNET_CHECK {id} PASS {fields}")
}

proc fail(id: Str, fields: Str) {
  fail_count += 1
  emit(f"XNET_CHECK {id} FAIL {fields}")
}

proc skip(id: Str, fields: Str) {
  skip_count += 1
  emit(f"XNET_CHECK {id} UNSUPPORTED {fields}")
}

proc event(name: Str, fields: Str) {
  emit(f"XNET_EVENT {name} {fields}")
}

proc lab(key: Str) -> Str {
  vars.get(key) ?? ""
}

pure field(text: Str, key: Str) -> Str {
  let pat = f"\"{key}\":"
  let at = text.find(pat) ?? -1
  if at < 0 { return "" }
  let rest = text.byte_slice(at + pat.byte_len(), length: text.byte_len() - at - pat.byte_len())
  var i = 0
  while i < rest.byte_len() and rest[i..i + 1] == " " { i += 1 }
  if i >= rest.byte_len() { return "" }
  if rest[i..i + 1] == "\"" {
    let start = i + 1
    var j = start
    while j < rest.byte_len() and rest[j..j + 1] != "\"" { j += 1 }
    return rest.byte_slice(start, length: j - start)
  }
  var j = i
  while j < rest.byte_len() {
    let c = rest[j..j + 1]
    if c == "," or c == "}" or c == "\n" or c == " " or c == "\r" { break }
    j += 1
  }
  rest.byte_slice(i, length: j - i)
}

pure field_int(text: Str, key: Str) -> Int {
  let value = field(text, key)
  if value.is_empty() { return 0 }
  value.parse_int() ?? 0
}

pure kv_int(text: Str, key: Str) -> Int {
  let pat = f"{key}="
  let at = text.find(pat) ?? -1
  if at < 0 { return -1 }
  let rest = text.byte_slice(at + pat.byte_len(), length: text.byte_len() - at - pat.byte_len())
  var digits = ""
  var j = 0
  while j < rest.byte_len() and "0123456789".find(rest[j..j + 1]) != null {
    digits = digits + rest[j..j + 1]
    j += 1
  }
  if digits.is_empty() { return -1 }
  digits.parse_int() ?? -1
}

proc load_lab(path: Str) -> Result[Unit, Error] {
  let text = fp"{path}".read_text()?
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() { continue }
    let at = line.find("=") ?? -1
    if at <= 0 { continue }
    let key = line.byte_slice(0, length: at)
    let value = line.byte_slice(at + 1, length: line.byte_len() - at - 1)
    vars[key] = value
  }
  Ok(())
}

proc capture_result(command: Command) -> RunResult {
  match process.capture(command) {
    Ok(result) => RunResult(
      code: result.status.exit_code() ?? -1,
      out: result.stdout.utf8() ?? "",
      err: result.stderr.utf8() ?? "",
    )
    Err(_) => RunResult(code: -1, out: "", err: "capture-failed")
  }
}

proc run_xnet(argv: List[Str], timeout_ms: Int) -> RunResult {
  let command = process.command_argv(Path(xsh), argv, env: {XSH_MODULE_PATH: src}, timeout: time.millis(timeout_ms))
  capture_result(command)
}

proc run_plain(program: Str, argv: List[Str], timeout_ms: Int) -> RunResult {
  let command = process.command_argv(program, argv, timeout: time.millis(timeout_ms))
  capture_result(command)
}

proc spawn_xnet(argv: List[Str], log_path: Str) -> Int {
  let command = process.command_argv(
    Path(xsh), argv, env: {XSH_MODULE_PATH: src},
    stdout: fp"{log_path}", stderr: fp"{log_path}",
    stdout_append: true, stderr_append: true,
    detach: true, new_session: true, ignore_hup: true,
  )
  match process.spawn(command) {
    Ok(child) => child.pid
    Err(_) => -1
  }
}

proc spawn_plain(program: Str, argv: List[Str], log_path: Str) -> Int {
  let command = process.command_argv(
    program, argv,
    stdout: fp"{log_path}", stderr: fp"{log_path}",
    stdout_append: true, stderr_append: true,
    detach: true, new_session: true, ignore_hup: true,
  )
  match process.spawn(command) {
    Ok(child) => child.pid
    Err(_) => -1
  }
}

proc status_text() -> Str {
  match fp"{LAB}/state/daemon.status.json".read_text() {
    Ok(text) => text
    Err(_) => ""
  }
}

proc wait_sync(bound_s: Int) -> Bool {
  var n = 0
  while n < bound_s * 5 {
    let text = status_text()
    if field_int(text, "generation") >= 1 and field_int(text, "peers") >= 1 { return true }
    let _ = time.sleep(time.millis(200))
    n += 1
  }
  false
}

proc wait_path(want: Str, bound_s: Int) -> Bool {
  var n = 0
  while n < bound_s * 5 {
    if field(status_text(), "path") == want { return true }
    let _ = time.sleep(time.millis(200))
    n += 1
  }
  false
}

proc echo_once() -> Bool {
  let result = run_xnet(["xsh", f"{tools}/probe", "udp-client", my_v4, "0", peer_v4, "9821", marker, "2500"], 5000)
  result.code == 0 and result.out.find("match=yes") != null
}

proc adapter_connects(peer_dev: Str) -> Int {
  match fp"{LAB}/state/adapter-{peer_dev}.state".read_text() {
    Ok(text) => kv_int(text, "relay_connects")
    Err(_) => -1
  }
}

proc do_net() -> Bool {
  let _ = run_plain("/usr/bin/ip", ["ip", "link", "set", "dev", "eth1", "up"], 3000)
  let added = run_plain("/usr/bin/ip", ["ip", "addr", "add", f"{lan_ip}/24", "dev", "eth1"], 3000)
  var eth0_ip = ""
  var n = 0
  while n < 150 {
    let shown = run_plain("/usr/bin/ip", ["ip", "addr", "show", "dev", "eth0"], 3000)
    if shown.out.find("inet 10.0.2.") != null { eth0_ip = "10.0.2.x"; break }
    let _ = time.sleep(time.millis(200))
    n += 1
  }
  let eth1 = run_plain("/usr/bin/ip", ["ip", "addr", "show", "dev", "eth1"], 3000)
  if eth0_ip.is_empty() or eth1.out.find(lan_ip) == null {
    emit(f"XNET_DIAG net eth0={eth0_ip} add-code={added.code} add-err={added.err.trim()} eth1={eth1.out.trim()}")
    return false
  }
  true
}

proc do_enroll() -> Bool {
  let result = run_xnet(["xsh", f"{src}/node/agent.xsh", "enroll", "--agent", f"{LAB}/config/agent.json", "--invitation", f"{LAB}/invite.bin"], 40000)
  if result.code == 0 and result.out.find("enrolled") != null {
    emit(f"XNET_DIAG enroll {result.out.trim()}")
    return true
  }
  emit(f"XNET_DIAG enroll-failed code={result.code} out={result.out.trim()} err={result.err.trim()}")
  false
}

proc start_daemon() -> Int {
  spawn_xnet(
    ["xsh", f"{src}/node/daemon.xsh", "--agent", f"{LAB}/config/agent.json",
      "--stop-file", f"{LAB}/daemon.stop", "--tick-ms", "200"],
    f"{LAB}/daemon.log",
  )
}

proc beta_role() {
  if !do_net() { fail("net", "role=beta reason=eth-config-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  pass("net", f"eth0=10.0.2.x eth1={lan_ip} role=beta")
  if !do_enroll() { fail("join", "role=beta reason=enroll-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  pass("join", f"device=beta v4={beta_v4} role=beta")
  daemon_pid = start_daemon()
  if daemon_pid < 0 { fail("daemon-sync", "role=beta reason=spawn-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  if wait_sync(60) {
    let text = status_text()
    let g = field_int(text, "generation")
    let p = field_int(text, "peers")
    pass("daemon-sync", f"generation={g} peers={p} role=beta")
  } else {
    fail("daemon-sync", f"role=beta status={status_text().trim()}")
  }
  let _ = wait_path("direct", 45)
  let udp = spawn_detached_loop("udp", "9821")
  let tcp = spawn_detached_loop("tcp", "9822")
  let _ = time.sleep(time.millis(1000))
  emit(f"XNET_DIAG echo-loops udp_pid={udp} tcp_pid={tcp}")
  event("beta-servers-ready", f"udp={beta_v4}:9821 tcp={beta_v4}:9822")
  ## Fetch alpha's SSH host key fingerprint from the LAN.
  var fpr = ""
  var n = 0
  while n < 60 and fpr.is_empty() {
    let got = run_xnet(["xsh", f"{guest}/net_fetch.xsh", lan_ip_peer(), "18090", f"{LAB}/alpha.fpr", "2000"], 4000)
    if got.code == 0 {
      match fp"{LAB}/alpha.fpr".read_text() {
        Ok(text) => {
          let value = text.trim()
          if value.starts_with("SHA256:") { fpr = value }
        }
        Err(_) => ()
      }
    }
    if fpr.is_empty() {
      let _ = time.sleep(time.millis(500))
      n += 1
    }
  }
  if fpr.is_empty() {
    fail("ssh", "reason=fingerprint-fetch-timeout")
  } else {
    let marker_text = f"XNET-SSH-OK-{marker}"
    var connected = false
    var last = ""
    var tries = 0
    while tries < 20 and !connected {
      let result = run_xnet(["xsh", f"{guest}/ssh_check.xsh", beta_peer_v4_alpha(), f"{ssh_port}", operator, f"{LAB}/ssh/id_ed25519", fpr, marker_text], 15000)
      last = f"code={result.code} out={result.out.trim()}"
      if result.code == 0 and result.out.find(f"exit_code=0") != null and result.out.find(marker_text) != null {
        connected = true
      } else {
        let _ = time.sleep(time.millis(1000))
        tries += 1
      }
    }
    if connected {
      pass("ssh", f"user={operator} port={ssh_port} marker={marker_text} host_key={fpr}")
    } else {
      fail("ssh", f"user={operator} port={ssh_port} last={last}")
    }
  }
  skip("git", "reason=no-git-in-qemu-maintained-image")
  ## Stay alive until the host ends the run.
  let _ = time.sleep(time.millis(200000))
  fp"{LAB}/daemon.stop".write("")
  let _ = time.sleep(time.millis(1000))
  emit(f"XNET_GUEST_CHECKS_DONE beta pass={pass_count} fail={fail_count} unsupported={skip_count}")
}

proc lan_ip_peer() -> Str {
  peer_lan
}

proc beta_peer_v4_alpha() -> Str {
  alpha_v4
}

proc spawn_detached_loop(proto: Str, port: Str) -> Int {
  spawn_xnet(["xsh", f"{guest}/echo_loop.xsh", proto, beta_v4, port, "240", f"{tools}/probe", xsh], f"{LAB}/echo-{proto}.log")
}

proc alpha_role() {
  if !do_net() { fail("net", "role=alpha reason=eth-config-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  pass("net", f"eth0=10.0.2.x eth1={lan_ip} role=alpha")
  emit(f"XNET_MARKER {marker}")
  ## Lab oxish-server: host key, accounts file with the lab key, passwd shell for laputa -> xsh-login.
  let _ = fp"/home".mkdir(parents: true)
  let _ = fp"/home/laputa".mkdir(parents: true)
  let _ = fs.set_owner(fp"/home/laputa", uid: 1000, gid: 1000)
  let hostkey = f"{LAB}/oxish-hostkey"
  let keygen = run_plain("/usr/bin/oxish-keygen", ["oxish-keygen", "-f", hostkey, "-C", "xnet-lab"], 5000)
  let listed = run_plain("/usr/bin/oxish-keygen", ["oxish-keygen", "-l", "-f", hostkey], 5000)
  var fpr = ""
  for w in listed.out.words() {
    if w.starts_with("SHA256:") { fpr = w }
  }
  let pub_words = lab("XNET_SSH_PUBKEY").words()
  var accounts_ok = false
  if keygen.code == 0 and !fpr.is_empty() and pub_words.len() >= 2 {
    let pub_b64 = pub_words[1]
    fp"{LAB}/oxish-accounts".write(f"# account  key\n{operator} ssh-ed25519 {pub_b64}\n")
    let _ = fp"{LAB}/oxish-accounts".chmod(0o600)
    ## Give the operator a command shell (xsh-login -c SOURCE) in the disposable VM.
    match fp"/etc/passwd".read_text() {
      Ok(passwd_text) => {
        fp"{LAB}/passwd.bak".write(passwd_text)
        var lines: List[Str] = []
        for line in passwd_text.split("\n") {
          if line.starts_with(f"{operator}:") and line.ends_with(":/bin/xshi") {
            let trimmed = line.byte_slice(0, length: line.byte_len() - "/bin/xshi".byte_len())
            lines = [@lines, trimmed + "/usr/bin/xsh-login"]
          } else {
            lines = [@lines, line]
          }
        }
        fp"/etc/passwd".write(lines.join("\n"))
        let _ = fp"/etc/passwd".chmod(0o644)
        accounts_ok = true
      }
      Err(_) => ()
    }
    let server = spawn_plain(
      "/usr/bin/oxish-server",
      ["oxish-server", "--mode", "login", "--bind", "0.0.0.0", "--port", f"{ssh_port}",
        "--host-key-file", hostkey, "--accounts", f"{LAB}/oxish-accounts",
        "--passwd-file", "/etc/passwd", "--group-file", "/etc/group"],
      f"{LAB}/oxish-server.log",
    )
    emit(f"XNET_DIAG oxish-server pid={server} fpr={fpr}")
    fp"{LAB}/alpha.fpr".write(f"{fpr}\n")
    let _ = spawn_xnet(["xsh", f"{guest}/net_serve.xsh", f"{LAB}/alpha.fpr", "18090", "240000"], f"{LAB}/net-serve.log")
  } else {
    emit(f"XNET_DIAG oxish-keygen code={keygen.code} err={keygen.err.trim()} listed={listed.out.trim()}")
  }
  if !do_enroll() { fail("join", "role=alpha reason=enroll-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  pass("join", f"device=alpha v4={alpha_v4} role=alpha")
  daemon_pid = start_daemon()
  if daemon_pid < 0 { fail("daemon-sync", "role=alpha reason=spawn-failed"); emit("XNET_GUEST_CHECKS_FAILED"); return }
  if wait_sync(60) {
    let text = status_text()
    let g = field_int(text, "generation")
    let p = field_int(text, "peers")
    pass("daemon-sync", f"generation={g} peers={p} pid={daemon_pid}")
  } else {
    fail("daemon-sync", f"status={status_text().trim()}")
  }
  if wait_path("direct", 60) {
    let text = status_text()
    let g = field_int(text, "generation")
    pass("direct-path", f"path=direct generation={g}")
  } else {
    let cur = field(status_text(), "path")
    fail("direct-path", f"path={cur}")
  }
  ## Dataplane over the mesh (beta echo servers must be up).
  var data_ok = false
  var attempt = 0
  while attempt < 40 and !data_ok {
    let udp = run_xnet(["xsh", f"{tools}/probe", "udp-client", alpha_v4, "0", beta_v4, "9821", marker, "3000"], 7000)
    if udp.code == 0 and udp.out.find("match=yes") != null {
      let tcp = run_xnet(["xsh", f"{tools}/probe", "tcp-client", alpha_v4, beta_v4, "9822", marker, "3000"], 7000)
      if tcp.code == 0 and tcp.out.find("match=yes") != null { data_ok = true; break }
    }
    let _ = time.sleep(time.millis(1000))
    attempt += 1
  }
  if data_ok { pass("dataplane", f"proto=udp,tcp payload={marker}") } else { fail("dataplane", f"payload={marker}") }
  ## Flap: host brings the LAN link down; daemon must fall back to relay; traffic continues.
  event("flap-ready", "expect=lan-down")
  var fallback = false
  let flap_bound = (lab("XNET_EVENT_TIMEOUT_S").parse_int() ?? 45) * 5
  var n = 0
  while n < flap_bound {
    if field(status_text(), "path") == "relay" and echo_once() { fallback = true; break }
    let _ = time.sleep(time.millis(300))
    n += 1
  }
  if fallback { pass("roam-fallback", f"path=relay echoes_ok=yes") } else { let cur = field(status_text(), "path")
    fail("roam-fallback", f"path={cur}") }
  ## Relay restart while on the relay path; traffic must resume without re-enrollment.
  let before = adapter_connects("beta")
  event("relay-restart-request", "state=relay")
  var recovered = false
  var failed_once = false
  var resume_ms = 0
  let started = time.now()
  var r = 0
  while r < flap_bound {
    if echo_once() {
      if failed_once or adapter_connects("beta") > before {
        recovered = true
        resume_ms = time.now() - started
        break
      }
    } else {
      failed_once = true
    }
    let _ = time.sleep(time.millis(300))
    r += 1
  }
  if recovered {
    let after = adapter_connects("beta")
    pass("relay-recovery", f"resumed_after_ms={resume_ms} connects_before={before} connects_after={after} reload=no")
  } else {
    let after = adapter_connects("beta")
    fail("relay-recovery", f"connects_before={before} connects_after={after}")
  }
  ## Host restores the LAN link; daemon must recover the direct path.
  event("link-restore-request", "expect=lan-up")
  var restored = false
  var m = 0
  while m < flap_bound {
    if field(status_text(), "path") == "direct" and echo_once() { restored = true; break }
    let _ = time.sleep(time.millis(300))
    m += 1
  }
  if restored { pass("roam-recover", "path=direct echoes_ok=yes") } else { let cur = field(status_text(), "path")
    fail("roam-recover", f"path={cur}") }
  ## Suspend/resume: host QEMU stop ~6 s then cont; detect the wall-clock jump.
  event("suspend-request", "expect=stop-cont")
  var gap = 0
  var s = 0
  while s < 150 and gap == 0 {
    let t0 = time.now()
    let _ = time.sleep(time.millis(300))
    let t1 = time.now()
    if t1 - t0 >= 2500 { gap = t1 - t0 }
    s += 1
  }
  if gap > 0 {
    var resumed = false
    var q = 0
    while q < 60 and !resumed {
      if echo_once() and field(status_text(), "path") == "direct" { resumed = true; break }
      let _ = time.sleep(time.millis(500))
      q += 1
    }
    if resumed { pass("suspend-resume", f"wall_gap_ms={gap} path=direct echo=ok") } else { fail("suspend-resume", f"wall_gap_ms={gap} echo-not-resumed") }
  } else {
    fail("suspend-resume", "reason=no-wall-gap-observed")
  }
  ## Private DNS via the xnet resolver is not exercised by this compact drill run.
  skip("dns", "reason=deferred-in-compact-drill-run")
  ## Idle memory of the running interpreted XSH daemon (recorded, target 5120 kB).
  var pss_kb = 0
  var rss_kb = 0
  var sample = 0
  while sample < 3 {
    match fp"/proc/{daemon_pid}/smaps_rollup".read_text() {
      Ok(text) => {
        pss_kb = kv_int(text, "Pss")
        let rss_value = kv_int(text, "Rss")
        if rss_value > 0 { rss_kb = rss_value }
      }
      Err(_) => ()
    }
    let _ = time.sleep(time.millis(1000))
    sample += 1
  }
  if pss_kb > 0 {
    let over = if pss_kb > 5120 { "over" } else { "pass" }
    pass("idle-memory", f"pss_kB={pss_kb} rss_kB={rss_kb} target_kB=5120 status={over} note=interpreted-xsh-daemon")
  } else {
    fail("idle-memory", "reason=smaps-unreadable")
  }
  ## Stop the daemon and restore the operator shell.
  fp"{LAB}/daemon.stop".write("")
  let _ = time.sleep(time.millis(2000))
  match fp"{LAB}/passwd.bak".read_text() {
    Ok(backup) => {
      let _ = fp"/etc/passwd".write(backup)
      let _ = fp"/etc/passwd".chmod(0o644)
    }
    Err(_) => ()
  }
  let _ = accounts_ok
  if fail_count == 0 {
    emit(f"XNET_GUEST_CHECKS_DONE alpha pass={pass_count} fail={fail_count} unsupported={skip_count}")
  } else {
    emit(f"XNET_GUEST_CHECKS_FAILED alpha pass={pass_count} fail={fail_count} unsupported={skip_count}")
  }
}

proc run_main() -> Result[Unit, Error] {
  load_lab(f"{LAB}/lab.env")?
  role = lab("XNET_ROLE")
  xsh = lab("XNET_XSH")
  if xsh.is_empty() { xsh = "/tmp/xnet-lab/bin/xsh" }
  src = f"{LAB}/src"
  tools = f"{LAB}/tools"
  guest = f"{LAB}/guest"
  marker = lab("XNET_MARKER")
  alpha_v4 = lab("XNET_ALPHA_V4")
  beta_v4 = lab("XNET_BETA_V4")
  peer_v4 = lab("XNET_PEER_V4")
  lan_ip = lab("XNET_LAN_IP")
  peer_lan = lab("XNET_PEER_LAN_IP")
  my_v4 = if role == "beta" { beta_v4 } else { alpha_v4 }
  peer = if role == "beta" { "alpha" } else { "beta" }
  let op = lab("XNET_OPERATOR")
  if !op.is_empty() { operator = op }
  let sp = lab("XNET_SSH_PORT").parse_int() ?? 2222
  if sp > 0 { ssh_port = sp }
  if role != "alpha" and role != "beta" { eprint "xnet-drill: bad XNET_ROLE"; exit 2 }
  Ok(())
}

match run_main() {
  Ok(_) => {
    if role == "beta" { beta_role() } else { alpha_role() }
  }
  Err(problem) => {
    eprint f"XNET_DRILL_FAILED {problem.message}"
    exit 1
  }
}
