##! N6-E-BENCH-001 Iroh workload measurement driver (container side).
##!
##! Runs as root inside a privileged Alpine container with --network none,
##! builds a hub bridge with namespaces a (10.99.1.1/24) and b (10.99.1.2/24)
##! over veth pairs at MTU 1420 (the same topology shape used by the xnet
##! n3-bench and direct-throughput receipts), and runs the `iroh-bench` binary
##! with relay and address lookup disabled over direct IP transport.
##!
##! Workloads:
##!   rtt64x500      64-byte request/response echo over one bidirectional QUIC
##!                  stream, 500 samples at 1 ms spacing
##!   blast1200x2000 one-way 1200-byte x 2000 frames over one QUIC stream with
##!                  a sink acknowledgement
##!   echo1m         1 MiB stream echo over one bidirectional QUIC stream
##!   setup          20 fresh connection establishments
##!
##! Writes a JSON receipt to $XNET_RECEIPT_DIR/$XNET_IROH_RECEIPT (default
##! /out/n6-iroh-measured.json). Lab measurement only; qualification_claim is
##! false.

use env
use io
use json
use process
use time

const DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Row = {
  workload: Str,
  repeat: Int,
  mode: Str,
  exit: Int,
  raw_client: Str,
  raw_server: Str,
  server_cpu_ms: Float,
  bind_us: Int,
  setup_us: Int,
  rtt_us_min: Int,
  rtt_us_p50: Int,
  rtt_us_p95: Int,
  rtt_us_max: Int,
  rtt_us_mean: Float,
  sent: Int,
  received: Int,
  failed: Int,
  offered_mbps: Float,
  sink_mbps: Float,
  offered_ms: Float,
  elapsed_ms: Float,
  mbps: Float,
  bytes: Int,
  verify: Bool,
  setup_us_min: Int,
  setup_us_p50: Int,
  setup_us_p95: Int,
  setup_us_max: Int,
  setup_us_mean: Float,
  client_cpu_ms: Float,
  client_cpu_ms_per_mib: Float,
  payload_mib: Float,
}

type Environment = {
  hostname: Str,
  sysname: Str,
  kernel_release: Str,
  kernel_version: Str,
  machine: Str,
  os_name: Str,
  os_version: Str,
  cpu_count: Int,
  load1_before: Float,
  load5_before: Float,
  load15_before: Float,
  load1_after: Float,
  load5_after: Float,
  load15_after: Float,
  topology: Str,
  mtu: Int,
  alpha_addr: Str,
  beta_addr: Str,
  binary_sha256: Str,
  xsh_version: Str,
  image_id: Str,
  source_commit: Str,
  container_id: Str,
  notes: Str,
}

type Tool = {
  name: Str,
  version: Str,
  iroh_version: Str,
  iroh_features: Str,
  relay_mode: Str,
  address_lookup: Str,
  alpn: Str,
  rustc: Str,
  cargo_lock_sha256: Str,
}

type Receipt = {
  schema: Str,
  kind: Str,
  qualification_claim: Bool,
  status: Str,
  case: Str,
  generated_at_ms: Int,
  environment: Environment,
  tool: Tool,
  workloads: List[Row],
  notes: Str,
}

var bin_path = "/bin/iroh-bench"
var receipt_dir = "/out"
var receipt_name = "n6-iroh-measured.json"
var repeats = 5
var rtt_payload = 64
var rtt_count = 500
var rtt_interval_us = 1000
var blast_payload = 1200
var blast_count = 2000
var echo_bytes = 1048576
var setup_connections = 20
var work_dir = ""
var child_pids: List[Int] = []

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => ()
    Err(_) => ()
  }
}

proc read_text_opt(path_text: Str) -> Str {
  match fp"{path_text}".kind() {
    Ok(_) => match fp"{path_text}".read_text() {
      Ok(text) => text
      Err(_) => ""
    }
    Err(_) => ""
  }
}

proc run_capture_argv(argv: List[Str], timeout_ms: Int) -> ProcOut {
  let command = process.command_argv(
    argv[0], argv, cwd: fp"/", timeout: time.millis(timeout_ms),
    env: {PATH: DEFAULT_PATH},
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
    "/bin/sh", ["sh", "-c", script], cwd: fp"/",
    env: {PATH: DEFAULT_PATH},
    detach: true, new_session: true, ignore_hup: true,
    stdout: fp"{log_path}", stderr: fp"{log_path}", stdout_append: true, stderr_append: true,
  )
  match process.spawn(command) {
    Ok(child) => {
      child_pids += [child.pid]
      child.pid
    }
    Err(problem) => {
      eprint f"spawn failed: {problem.message}"
      -1
    }
  }
}

proc pid_alive(pid: Int) -> Bool {
  if pid <= 0 { return false }
  match fp"/proc/{pid}".kind() {
    Ok(_) => true
    Err(_) => false
  }
}

proc stop_pid(pid: Int) {
  if pid <= 0 or !pid_alive(pid) { return }
  let _ = process.kill_group(pid, signal: "SIGTERM")
  let _ = process.kill(pid, signal: "SIGTERM")
  var attempts = 0
  while pid_alive(pid) and attempts < 20 {
    sleep_ms(50)
    attempts += 1
  }
  if pid_alive(pid) {
    let _ = process.kill_group(pid, signal: "SIGKILL")
    let _ = process.kill(pid, signal: "SIGKILL")
    sleep_ms(50)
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
  if value.is_empty() { return fallback }
  value.parse_int() ?? fallback
}

pure field_float(text: Str, key: Str, fallback: Float) -> Float {
  let value = field(text, key)
  if value.is_empty() { return fallback }
  value.parse_float() ?? fallback
}

proc proc_cpu_ms(pid: Int) -> Float {
  var result = 0.0
  match fp"/proc/{pid}/stat".read_text() {
    Ok(stat) => {
      if let at = stat.find(")") {
        let rest = stat[at + 2..stat.byte_len()]
        let fields = [token for token in rest.split(" ") if !token.is_empty()]
        if fields.len() > 12 {
          let utime = fields[11].parse_int() ?? 0
          let stime = fields[12].parse_int() ?? 0
          result = (utime + stime).float() * 10.0
        }
      }
    }
    Err(_) => ()
  }
  result
}

proc last_server_line(text: Str) -> Str {
  var found = ""
  for line in text.split("\n") {
    if line.starts_with("SERVER ") {
      found = line
    }
  }
  found
}

proc setup_topology() -> ProcOut {
  let script = [
    "set -eu",
    "ip netns add hub",
    "ip netns add a",
    "ip netns add b",
    "ip -n hub link set lo up",
    "ip -n a link set lo up",
    "ip -n b link set lo up",
    "ip -n hub link add br0 type bridge",
    "ip -n hub link set br0 type bridge stp_state 0 forward_delay 0",
    "ip -n hub link set br0 mtu 1420 up",
    "ip link add va type veth peer name pa",
    "ip link set va netns a",
    "ip link set pa netns hub",
    "ip -n a link set va name eth0",
    "ip -n hub link set pa name p-a",
    "ip -n a link set eth0 mtu 1420 up",
    "ip -n hub link set p-a master br0",
    "ip -n hub link set p-a mtu 1420 up",
    "ip -n a addr add 10.99.1.1/24 dev eth0",
    "ip link add vb type veth peer name pb",
    "ip link set vb netns b",
    "ip link set pb netns hub",
    "ip -n b link set vb name eth0",
    "ip -n hub link set pb name p-b",
    "ip -n b link set eth0 mtu 1420 up",
    "ip -n hub link set p-b master br0",
    "ip -n hub link set p-b mtu 1420 up",
    "ip -n b addr add 10.99.1.2/24 dev eth0",
    "ip -n a -4 route show",
  ].join("\n")
  sh_capture(script, 15000)
}

proc cleanup_topology() {
  let _ = sh_capture("ip netns del a 2>/dev/null || true; ip netns del b 2>/dev/null || true; ip netns del hub 2>/dev/null || true", 10000)
}

proc run_workload(label: Str, mode: Str, extra_args: List[Str], repeat: Int, work: Str) -> Row {
  let log_path = f"{work}/server-{label}-{repeat}.log"
  let server_script = f"exec ip netns exec b {bin_path} server --bind 10.99.1.2:0"
  let server_pid = spawn_shell(server_script, log_path)
  var ready = false
  var attempts = 0
  while attempts < 200 {
    let log_text = read_text_opt(log_path)
    if log_text.find("READY id=") != null {
      ready = true
      break
    }
    if server_pid > 0 and !pid_alive(server_pid) {
      break
    }
    sleep_ms(50)
    attempts += 1
  }
  var server_id = ""
  var server_addr = ""
  if ready {
    let log_text = read_text_opt(log_path)
    let ready_line = if let at = log_text.find("READY ") { log_text[at..log_text.byte_len()] } else { "" }
    server_id = field(ready_line, "id")
    server_addr = field(ready_line, "bind")
  }
  var client_out = ProcOut(exit: -1, stdout: "", stderr: "server not ready")
  if ready and !server_id.is_empty() and !server_addr.is_empty() {
    let server_cpu_before = proc_cpu_ms(server_pid)
    var argv_parts: List[Str] = [
      "exec", "ip", "netns", "exec", "a", bin_path, "client",
      "--server-id", server_id, "--server-addr", server_addr,
      "--local-bind", "10.99.1.1:0", "--mode", mode,
    ]
    for extra in extra_args {
      argv_parts = [@argv_parts, extra]
    }
    let client_script = argv_parts.join(" ")
    client_out = run_capture_argv(["/bin/sh", "-c", client_script], 60000)
    sleep_ms(50)
    let server_cpu_after = proc_cpu_ms(server_pid)
    let raw_client = client_out.stdout.trim()
    let raw_server = last_server_line(read_text_opt(log_path))
    let exit_code = client_out.exit
    stop_pid(server_pid)
    let proc_delta = server_cpu_after - server_cpu_before
    let row = Row(
      workload: label, repeat: repeat, mode: mode, exit: exit_code,
      raw_client: raw_client, raw_server: raw_server,
      server_cpu_ms: field_float(raw_server, "cpu_ms", proc_delta),
      bind_us: field_int(raw_client, "bind_us", 0),
      setup_us: field_int(raw_client, "setup_us", 0),
      rtt_us_min: field_int(raw_client, "rtt_us_min", 0),
      rtt_us_p50: field_int(raw_client, "rtt_us_p50", 0),
      rtt_us_p95: field_int(raw_client, "rtt_us_p95", 0),
      rtt_us_max: field_int(raw_client, "rtt_us_max", 0),
      rtt_us_mean: field_float(raw_client, "rtt_us_mean", 0.0),
      sent: field_int(raw_client, "sent", 0),
      received: field_int(raw_client, "received", 0),
      failed: field_int(raw_client, "failed", 0),
      offered_mbps: field_float(raw_client, "offered_mbps", 0.0),
      sink_mbps: field_float(raw_client, "sink_mbps", 0.0),
      offered_ms: field_float(raw_client, "offered_ms", 0.0),
      elapsed_ms: field_float(raw_client, "elapsed_ms", 0.0),
      mbps: field_float(raw_client, "mbps", 0.0),
      bytes: field_int(raw_client, "bytes", 0),
      verify: field(raw_client, "verify") == "true",
      setup_us_min: field_int(raw_client, "setup_us_min", 0),
      setup_us_p50: field_int(raw_client, "setup_us_p50", 0),
      setup_us_p95: field_int(raw_client, "setup_us_p95", 0),
      setup_us_max: field_int(raw_client, "setup_us_max", 0),
      setup_us_mean: field_float(raw_client, "setup_us_mean", 0.0),
      client_cpu_ms: field_float(raw_client, "cpu_ms", 0.0),
      client_cpu_ms_per_mib: field_float(raw_client, "cpu_ms_per_mib", 0.0),
      payload_mib: field_float(raw_client, "payload_mib", 0.0),
    )
    return row
  }
  stop_pid(server_pid)
  Row(
    workload: label, repeat: repeat, mode: mode, exit: client_out.exit,
    raw_client: client_out.stdout.trim(), raw_server: last_server_line(read_text_opt(log_path)),
    server_cpu_ms: 0.0, bind_us: 0, setup_us: 0,
    rtt_us_min: 0, rtt_us_p50: 0, rtt_us_p95: 0, rtt_us_max: 0, rtt_us_mean: 0.0,
    sent: 0, received: 0, failed: 0,
    offered_mbps: 0.0, sink_mbps: 0.0, offered_ms: 0.0, elapsed_ms: 0.0,
    mbps: 0.0, bytes: 0, verify: false,
    setup_us_min: 0, setup_us_p50: 0, setup_us_p95: 0, setup_us_max: 0, setup_us_mean: 0.0,
    client_cpu_ms: 0.0, client_cpu_ms_per_mib: 0.0, payload_mib: 0.0,
  )
}

proc read_load_average() -> List[Float] {
  let parts = read_text_opt("/proc/loadavg").trim().split(" ")
  var values: List[Float] = []
  for index in range(3) {
    if index < parts.len() {
      values = [@values, parts[index].parse_float() ?? 0.0]
    } else {
      values = [@values, 0.0]
    }
  }
  values
}

proc cpu_count() -> Int {
  match fp"/proc/cpuinfo".read_text() {
    Ok(text) => {
      var count = 0
      for line in text.split("\n") {
        if line.starts_with("processor") { count += 1 }
      }
      if count > 0 { count } else { 1 }
    }
    Err(_) => 1
  }
}

proc main() -> Result[Unit, Str] {
  let image_id = env.get("XNET_IMAGE_ID") ?? "unknown"
  let source_commit = env.get("XNET_SOURCE_COMMIT") ?? "unknown"
  let container_id = sh_capture("hostname 2>/dev/null || true", 3000).stdout.trim()
  let uname_fields = sh_capture("uname -s; uname -r; uname -v; uname -m", 3000).stdout.trim().split("\n")
  var sysname = "unknown"
  var kernel_release = "unknown"
  var kernel_version = "unknown"
  var machine = "unknown"
  if uname_fields.len() > 0 { sysname = uname_fields[0].trim() }
  if uname_fields.len() > 1 { kernel_release = uname_fields[1].trim() }
  if uname_fields.len() > 2 { kernel_version = uname_fields[2].trim() }
  if uname_fields.len() > 3 { machine = uname_fields[3].trim() }
  let os_text = read_text_opt("/etc/os-release")
  var os_name = "unknown"
  var os_version = "unknown"
  for line in os_text.split("\n") {
    if line.starts_with("ID=") {
      os_name = line[3..line.byte_len()].trim().replace("\"", with: "")
    }
    if line.starts_with("VERSION_ID=") {
      os_version = line[11..line.byte_len()].trim().replace("\"", with: "")
    }
  }
  let hostname = sh_capture("hostname 2>/dev/null || true", 3000).stdout.trim()
  let load_before = read_load_average()
  let cpus = cpu_count()
  let xsh_bin = env.get("XNET_XSH_BIN") ?? "/xsh"
  let xsh_version = sh_capture(f"{xsh_bin} -V 2>/dev/null || true", 3000).stdout.trim()
  let binary_sha = sh_capture(f"sha256sum {bin_path} 2>/dev/null | cut -d' ' -f1", 5000).stdout.trim()

  let bindir = work_dir
  let mk = sh_capture(f"mkdir -p {bindir}", 5000)
  if mk.exit != 0 {
    eprint f"workdir setup failed: {mk.stderr.trim()}"
    return Err("workdir setup failed")
  }
  let topo = setup_topology()
  if topo.exit != 0 {
    eprint f"topology setup failed: {topo.stderr.trim()}"
    return Err("topology setup failed")
  }
  print "TOPOLOGY: hub bridge; a=10.99.1.1/24 b=10.99.1.2/24, veth/bridge MTU 1420, no external network"
  let _ = io.flush_stdout()

  var rows: List[Row] = []
  let warm = run_workload("warmup", "rtt", ["--payload-bytes", "64", "--count", "20", "--interval-us", "1000"], 0, bindir)
  print f"WARMUP exit={warm.exit} {warm.raw_client}"
  let _ = io.flush_stdout()
  for repeat in range(1, repeats + 1) {
    let rtt_args = ["--payload-bytes", f"{rtt_payload}", "--count", f"{rtt_count}", "--interval-us", f"{rtt_interval_us}"]
    let row = run_workload("rtt64x500", "rtt", rtt_args, repeat, bindir)
    print f"ROW rtt64x500 repeat={repeat} exit={row.exit} {row.raw_client}"
    let _ = io.flush_stdout()
    rows = [@rows, row]
  }
  for repeat in range(1, repeats + 1) {
    let blast_args = ["--payload-bytes", f"{blast_payload}", "--count", f"{blast_count}"]
    let row = run_workload("blast1200x2000", "blast", blast_args, repeat, bindir)
    print f"ROW blast1200x2000 repeat={repeat} exit={row.exit} {row.raw_client}"
    let _ = io.flush_stdout()
    rows = [@rows, row]
  }
  for repeat in range(1, repeats + 1) {
    let echo_args = ["--size-bytes", f"{echo_bytes}"]
    let row = run_workload("echo1m", "echo1m", echo_args, repeat, bindir)
    print f"ROW echo1m repeat={repeat} exit={row.exit} {row.raw_client}"
    let _ = io.flush_stdout()
    rows = [@rows, row]
  }
  for repeat in range(1, repeats + 1) {
    let setup_args = ["--connections", f"{setup_connections}"]
    let row = run_workload("setup", "setup", setup_args, repeat, bindir)
    print f"ROW setup repeat={repeat} exit={row.exit} {row.raw_client}"
    let _ = io.flush_stdout()
    rows = [@rows, row]
  }

  let load_after = read_load_average()
  var failures = 0
  for row in rows {
    var ok = row.exit == 0
    if row.mode == "rtt" {
      ok = ok and row.received == row.sent and row.failed == 0 and row.sent > 0
    } else if row.mode == "blast" {
      ok = ok and row.verify and row.bytes > 0 and row.sink_mbps > 0.0
    } else if row.mode == "echo1m" {
      ok = ok and row.verify and row.bytes > 0 and row.mbps > 0.0
    } else if row.mode == "setup" {
      ok = ok and row.setup_us_p50 > 0
    }
    if !ok {
      failures += 1
      print f"FAIL: workload={row.workload} repeat={row.repeat} exit={row.exit} raw={row.raw_client}"
    }
  }
  let status = if failures == 0 { "ok" } else { "failed" }
  let environment = Environment(
    hostname:, sysname:, kernel_release:, kernel_version:, machine:, os_name:, os_version:,
    cpu_count: cpus,
    load1_before: load_before[0], load5_before: load_before[1], load15_before: load_before[2],
    load1_after: load_after[0], load5_after: load_after[1], load15_after: load_after[2],
    topology: "hub bridge + veth pairs; a=10.99.1.1/24 b=10.99.1.2/24; MTU 1420; container --network none",
    mtu: 1420, alpha_addr: "10.99.1.1", beta_addr: "10.99.1.2",
    binary_sha256: binary_sha, xsh_version:, image_id:, source_commit:, container_id:,
    notes: "In-container loopback netns topology; outer host load recorded by the host-side wrapper.",
  )
  let tool = Tool(
    name: "iroh-bench", version: "0.1.0",
    iroh_version: env.get("XNET_IROH_VERSION") ?? "1.4.1",
    iroh_features: "tls-ring only (default-features=false; no metrics, portmapper, fast-apple-datapath)",
    relay_mode: "disabled (RelayMode::Disabled)",
    address_lookup: "none (no address lookup services)",
    alpn: "xnet/iroh-bench/1",
    rustc: env.get("XNET_IROH_RUSTC") ?? "unknown",
    cargo_lock_sha256: env.get("XNET_IROH_CARGO_LOCK_SHA256") ?? "unknown",
  )
  let receipt = Receipt(
    schema: "xnet-iroh-bench-v1", kind: "benchmark", qualification_claim: false,
    status:, case: "N6-E-BENCH-001", generated_at_ms: time.now(),
    environment:, tool:, workloads: rows,
    notes: "Iroh application-level workload measurements (QUIC streams over direct IP transport, relay disabled). Lab-only comparison input; no product parity claim.",
  )
  let encoded = json.encode(receipt, pretty: true)
  var rendered = ""
  match encoded {
    Ok(text) => { rendered = text + "\n" }
    Err(problem) => { return Err(f"json encode failed: {problem.message}") }
  }
  let out_path = f"{receipt_dir}/{receipt_name}"
  match fp"{out_path}".write(rendered, mode: 0o644) {
    Ok(_) => print f"RECEIPT: {out_path} status={status} rows={rows.len()} failures={failures}"
    Err(problem) => {
      eprint f"receipt write failed: {problem.message}"
      return Err("receipt write failed")
    }
  }
  let _ = io.flush_stdout()
  if failures > 0 { return Err("workload failures") }
  Ok(())
}

for argument in args {
  if argument == "--help" {
    print "usage: xsh dev/n6/iroh-bench/run.xsh (env: XNET_IROH_BIN, XNET_RECEIPT_DIR, XNET_IROH_RECEIPT, XNET_IROH_REPEATS)"
    exit 0
  }
}
bin_path = env.get("XNET_IROH_BIN") ?? bin_path
receipt_dir = env.get("XNET_RECEIPT_DIR") ?? receipt_dir
receipt_name = env.get("XNET_IROH_RECEIPT") ?? receipt_name
repeats = (env.get("XNET_IROH_REPEATS") ?? f"{repeats}").parse_int() ?? repeats
rtt_payload = (env.get("XNET_IROH_RTT_PAYLOAD") ?? f"{rtt_payload}").parse_int() ?? rtt_payload
rtt_count = (env.get("XNET_IROH_RTT_COUNT") ?? f"{rtt_count}").parse_int() ?? rtt_count
rtt_interval_us = (env.get("XNET_IROH_RTT_INTERVAL_US") ?? f"{rtt_interval_us}").parse_int() ?? rtt_interval_us
blast_payload = (env.get("XNET_IROH_BLAST_PAYLOAD") ?? f"{blast_payload}").parse_int() ?? blast_payload
blast_count = (env.get("XNET_IROH_BLAST_COUNT") ?? f"{blast_count}").parse_int() ?? blast_count
echo_bytes = (env.get("XNET_IROH_ECHO_BYTES") ?? f"{echo_bytes}").parse_int() ?? echo_bytes
setup_connections = (env.get("XNET_IROH_SETUP_CONNECTIONS") ?? f"{setup_connections}").parse_int() ?? setup_connections
work_dir = env.get("XNET_IROH_WORK") ?? "/tmp/xnet-iroh-bench"

let outcome = try { main()? }
match outcome {
  Ok(_) => ()
  Err(problem) => {
    eprint f"iroh-bench driver error: {problem}"
    cleanup_topology()
    for pid in child_pids { stop_pid(pid) }
    exit 1
  }
}
cleanup_topology()
for pid in child_pids { stop_pid(pid) }
exit 0
