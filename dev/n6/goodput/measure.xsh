##! N6 compiled-generator goodput measurement (in-container driver).
##!
##! Runs as root inside the pinned privileged Alpine container (`--network
##! none`, host kernel WireGuard module loaded) with the repository staged
##! read-only at /xnet and the compiled `goodput` generator mounted at /bin/
##! goodput. Phases (XNET_PHASE):
##!
##!   ceiling  generator self-test, loopback two-process ceiling, raw veth
##!            bridge ceiling (no WireGuard)
##!   direct   kernel WireGuard baseline alone, then xnet direct path (agent
##!            enrolled and synced; `XNET_ADAPTER_MODE=c|xsh`; relay disabled);
##!            with XNET_NET_BENCH=1 also runs the interpreted net_bench paced
##!            blast on the kernel WireGuard baseline for a side-by-side ceiling
##!            comparison
##!   relay    xnet relay path (kernel WireGuard + adapter relay mode + TLS
##!            relay server in svc; `XNET_ADAPTER_MODE=c|xsh`)
##!   sweep-baseline  kernel WireGuard baseline offered-rate sweep (paced
##!            `blast --rate-mbps`, `XNET_SWEEP_RATES_MBPS` points, repeats)
##!   sweep-direct    xnet direct path offered-rate sweep (`XNET_ADAPTER_MODE=c|xsh`)
##!   sweep-relay     xnet relay path offered-rate sweep (`XNET_ADAPTER_MODE=c|xsh`)
##!
##! Each saturation run blasts 1200-byte UDP datagrams uncapped for
##! XNET_DURATION_MS in namespace a and counts sink-received payload bytes
##! over the sink's first-to-last packet window, sequence-gap loss, generator
##! CPU (getrusage in the generator), adapter process CPU (schedstat over all
##! tasks per namespace), relay process CPU and the container cgroup CPU
##! delta (`/sys/fs/cgroup/cpu.stat` usage_usec). A sweep run instead paces
##! `XNET_FLOWS` parallel flows at offered_rate/flows for each
##! `XNET_SWEEP_RATES_MBPS` point (defaults: relay 50,100,125,150,200 Mbps;
##! baseline/direct 1000,2500,3500,4500,5500 Mbps), repeats each point
##! XNET_REPEATS times and records the same CPU/loss metrics plus each flow's
##! paced actual-vs-target rate; one 64-byte echo RTT run per path. Saturation
##! receipts go to $XNET_RECEIPT_DIR/$XNET_RECEIPT_NAME; sweep receipts to
##! $XNET_RECEIPT_DIR/$XNET_RECEIPT_NAME with schema xnet-goodput-sweep-v1.
##! Lab measurement only; qualification_claim=false.

use env
use io
use json
use process
use time

const DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
const REPO = "/xnet"
const GIB = 1073741824.0

const SHELL_LIB = r"""
adapter_all_pids() {
  for d in /proc/[0-9]*; do
    [ -d "$d" ] || continue
    exe=$(readlink "$d/exe" 2>/dev/null || true)
    case "$exe" in
      */xnet-adapter) printf '%s\n' "${d#/proc/}"; continue ;;
    esac
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null || true)
    case "$cmd" in
      "xnet-adapter "*) printf '%s\n' "${d#/proc/}"; continue ;;
      *"/adapter/loop.xsh"*) printf '%s\n' "${d#/proc/}"; continue ;;
    esac
  done
}

adapter_pids_in_ns() {
  target=$(ip netns exec "$1" readlink /proc/self/ns/net)
  for pid in $(adapter_all_pids); do
    link=$(readlink "/proc/$pid/ns/net" 2>/dev/null || true)
    if [ "$link" = "$target" ]; then
      printf '%s\n' "$pid"
    fi
  done
}

pid_cpu_ms() {
  p=$1
  total=0
  ok=1
  for t in /proc/$p/task/*; do
    [ -r "$t/schedstat" ] || { ok=0; continue; }
    v=$(awk '{ print $1 }' "$t/schedstat" 2>/dev/null || true)
    case "$v" in
      ''|*[!0-9]*) ok=0 ;;
      *) total=$((total + v)) ;;
    esac
  done
  if [ "$ok" = 1 ]; then
    echo $((total / 1000000))
    return 0
  fi
  ticks=$(awk '{ print $14 + $15 }' "/proc/$p/stat" 2>/dev/null || echo 0)
  echo $((ticks * 1000 / 100))
}

adapter_cpu_ms() {
  ns=$1
  total=0
  for pid in $(adapter_pids_in_ns "$ns"); do
    v=$(pid_cpu_ms "$pid")
    total=$((total + v))
  done
  echo "$total"
}

adapter_state_file() {
  ns=$1
  for pid in $(adapter_pids_in_ns "$ns"); do
    tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | awk -v flag="--state" 'prev == flag { print; exit } { prev = $0 }'
  done
}

refresh_adapter_state() {
  for pid in $(adapter_pids_in_ns "$1"); do
    kill -HUP "$pid" 2>/dev/null || true
  done
  sleep 0.15
}
"""

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Transfer = {
  blast_exit: Int,
  blast_raw: Str,
  sink_raw: Str,
  sent: Int,
  blast_bytes: Int,
  blast_elapsed_ms: Float,
  offered_mbps: Float,
  send_errors: Int,
  blast_cpu_ms: Float,
  received: Int,
  unique: Int,
  sink_bytes: Int,
  sink_elapsed_ms: Float,
  goodput_mbps: Float,
  sink_pps: Float,
  seq_gaps: Int,
  out_of_order: Int,
  duplicates: Int,
  sink_cpu_ms: Float,
  rate_target_mbps: Float,
  rate_actual_mbps: Float,
  per_flow_rate_mbps: Float,
}

type CpuSample = {
  alpha_ms: Float,
  beta_ms: Float,
  relay_ms: Float,
  container_ms: Float,
  drops_a: Int,
  drops_b: Int,
}

type SweepPoint = {
  path: Str,
  rate_target_mbps: Float,
  per_flow_rate_mbps: Float,
  repeat: Int,
  flows: Int,
  payload_bytes: Int,
  duration_ms: Int,
  rate_actual_mbps: Float,
  rate_error_percent: Float,
  offered_mbps: Float,
  sink_goodput_mbps: Float,
  sink_pps: Float,
  blast_sent: Int,
  sink_unique: Int,
  loss_percent: Float,
  blast_elapsed_ms: Float,
  sink_elapsed_ms: Float,
  blast_cpu_ms: Float,
  sink_cpu_ms: Float,
  generator_cpu_ms_per_gib: Float,
  adapter_alpha_cpu_ms: Float,
  adapter_beta_cpu_ms: Float,
  adapter_alpha_cpu_ms_per_gib: Float,
  adapter_beta_cpu_ms_per_gib: Float,
  adapter_total_cpu_ms_per_gib: Float,
  relay_cpu_ms: Float,
  relay_cpu_ms_per_gib: Float,
  container_cpu_ms: Float,
  container_cpu_ms_per_gib: Float,
  total_userspace_cpu_ms_per_gib: Float,
  adapter_alpha_drops: Int,
  adapter_beta_drops: Int,
  seq_gaps: Int,
  out_of_order: Int,
  duplicates: Int,
  send_errors: Int,
  raw_blast: Str,
  raw_sink: Str,
}

type SaturationRow = {
  path: Str,
  repeat: Int,
  flows: Int,
  payload_bytes: Int,
  duration_ms: Int,
  offered_mbps: Float,
  sink_goodput_mbps: Float,
  sink_pps: Float,
  blast_sent: Int,
  sink_unique: Int,
  loss_percent: Float,
  blast_elapsed_ms: Float,
  sink_elapsed_ms: Float,
  blast_cpu_ms: Float,
  sink_cpu_ms: Float,
  generator_cpu_ms_per_gib: Float,
  adapter_alpha_cpu_ms: Float,
  adapter_beta_cpu_ms: Float,
  adapter_alpha_cpu_ms_per_gib: Float,
  adapter_beta_cpu_ms_per_gib: Float,
  adapter_total_cpu_ms_per_gib: Float,
  relay_cpu_ms: Float,
  relay_cpu_ms_per_gib: Float,
  container_cpu_ms: Float,
  container_cpu_ms_per_gib: Float,
  total_userspace_cpu_ms_per_gib: Float,
  adapter_alpha_drops: Int,
  adapter_beta_drops: Int,
  seq_gaps: Int,
  out_of_order: Int,
  duplicates: Int,
  send_errors: Int,
  raw_blast: Str,
  raw_sink: Str,
}

type RttRow = {
  path: Str,
  repeat: Int,
  payload_bytes: Int,
  count: Int,
  interval_us: Int,
  received: Int,
  failed: Int,
  rtt_us_min: Float,
  rtt_us_p50: Float,
  rtt_us_p95: Float,
  rtt_us_max: Float,
  rtt_us_mean: Float,
  client_cpu_ms: Float,
  raw_client: Str,
  raw_server: Str,
}

type LegacyRow = {
  path: Str,
  repeat: Int,
  workload: Str,
  offered_mbps: Float,
  sink_mbps: Float,
  sink_received: Int,
  requested: Int,
  raw_blast: Str,
  raw_sink: Str,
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
  image_id: Str,
  source_commit: Str,
  xsh_version: Str,
  xsh_sha256: Str,
  adapter_mode: Str,
  xsh_adapter_bin: Str,
  xsh_adapter_sha256: Str,
  load1_before: Float,
  load5_before: Float,
  load15_before: Float,
  load1_after: Float,
  load5_after: Float,
  load15_after: Float,
  load_gate: Float,
  topology: Str,
  mtu: Int,
  inner_src: Str,
  inner_dst: Str,
  container_rmem_max: Str,
  cgroup_cpu_stat: Bool,
}

type Tool = {
  name: Str,
  version: Str,
  sha256: Str,
  rustc: Str,
  cargo_lock_sha256: Str,
  payload_bytes: Int,
  protocol: Str,
}

type Receipt = {
  schema: Str,
  kind: Str,
  case: Str,
  qualification_claim: Bool,
  status: Str,
  generated_at_ms: Int,
  phase: Str,
  adapter_mode: Str,
  environment: Environment,
  tool: Tool,
  selftest: Str,
  saturation: List[SaturationRow],
  rtt: List[RttRow],
  legacy_net_bench: List[LegacyRow],
  relay_summary: Str,
  xnet_path_verified: Str,
  notes: Str,
}

type SweepReceipt = {
  schema: Str,
  kind: Str,
  case: Str,
  qualification_claim: Bool,
  status: Str,
  generated_at_ms: Int,
  phase: Str,
  adapter_mode: Str,
  path: Str,
  reduced: Bool,
  reduced_reason: Str,
  plan_repeats: Int,
  plan_min_points: Int,
  flows: Int,
  payload_bytes: Int,
  duration_ms: Int,
  repeats: Int,
  rates_mbps: List[Float],
  environment: Environment,
  tool: Tool,
  selftest: Str,
  paced_selftest: Str,
  points: List[SweepPoint],
  rtt: List[RttRow],
  relay_summary: Str,
  xnet_path_verified: Str,
  notes: Str,
}

var bin_path = "/bin/goodput"
var xsh_bin = "/xsh"
var relay_bin = ""
var work = "/tmp/xnet-goodput"
var lib_path = ""
var phase = "direct"
var adapter_mode = "c"
var repeats = 5
var rtt_repeats = 3
var duration_ms = 2000
var payload_bytes = 1200
var flows = 4
var net_bench = false
var port_next = 20000
var child_pids: List[Int] = []
var sat_rows: List[SaturationRow] = []
var rtt_rows: List[RttRow] = []
var legacy_rows: List[LegacyRow] = []
var adapter_bin = ""
var certs_dir = ""
var ca_sha256 = ""
var ctrl_conf = ""
var ctrl_stop = ""
var ctrl_ready = ""
var ctrl_log = ""
var ctrl_pid = 0
var relay_conf = ""
var relay_stop = ""
var relay_log = ""
var relay_pid = 0
var relay_summary = ""
var xsh_adapter_bin = ""
var xsh_adapter_sha256 = ""
var xsh_adapter_profile_dir = ""
var xsh_adapter_profile_hz = ""
var xnet_path_verified = "not-run"
var xnet_phase_mode = ""
var sweep_points: List[SweepPoint] = []
var sweep_path = ""
var sweep_rates: List[Float] = []
var paced_selftest_line = ""

proc die(message: Str) {
  eprint f"FAIL: {message}"
  exit 1
}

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

proc child_env() -> Map[Bytes] {
  var values: Map[Bytes] = {PATH: bytes.from_text(DEFAULT_PATH), XSH_MODULE_PATH: bytes.from_text("/xnet/src"), XNET_ROOT: bytes.from_text(REPO), XNET_XSH: bytes.from_text(xsh_bin)}
  if !relay_bin.is_empty() { values["XNET_RELAY_BIN"] = bytes.from_text(relay_bin) }
  if !xsh_adapter_bin.is_empty() { values["XNET_XSH_ADAPTER_BIN"] = bytes.from_text(xsh_adapter_bin) }
  if !xsh_adapter_profile_dir.is_empty() { values["XNET_XSH_ADAPTER_PROFILE_DIR"] = bytes.from_text(xsh_adapter_profile_dir) }
  if !xsh_adapter_profile_hz.is_empty() { values["XNET_XSH_ADAPTER_PROFILE_HZ"] = bytes.from_text(xsh_adapter_profile_hz) }
  values
}

proc run_capture(script: Str, timeout_ms: Int) -> ProcOut {
  let command = process.command_argv(
    "/bin/sh", ["/bin/sh", "-c", script], cwd: fp"/", timeout: time.millis(timeout_ms),
    env: child_env(),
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
  run_capture(script, timeout_ms)
}

proc must_sh(script: Str, timeout_ms: Int, label: Str) -> Str {
  let result = sh_capture(script, timeout_ms)
  if result.exit != 0 {
    die(f"{label}: exit={result.exit} stdout={result.stdout.trim()} stderr={result.stderr.trim()}")
  }
  result.stdout
}

proc sh_lib(query: Str) -> Str {
  let result = sh_capture(f". {lib_path}\n{query}", 20000)
  if result.exit != 0 {
    die(f"shell helper failed: {query}: {result.stderr.trim()}")
  }
  result.stdout.trim()
}

proc spawn_shell(script: Str, log_path: Str) -> Int {
  let _ = fp"{log_path}".write("", mode: 0o600)
  let command = process.command_argv(
    "/bin/sh", ["sh", "-c", script], cwd: fp"/",
    env: child_env(),
    detach: true, new_session: true, ignore_hup: true,
    stdout: fp"{log_path}", stderr: fp"{log_path}", stdout_append: true, stderr_append: true,
  )
  match process.spawn(command) {
    Ok(child) => {
      child_pids += [child.pid]
      child.pid
    }
    Err(problem) => {
      die(f"spawn failed: {problem.message}")
      0
    }
  }
}

proc pid_alive(pid: Int) -> Bool {
  if pid <= 0 { return false }
  match fp"/proc/{pid}/stat".read_text() {
    Ok(stat) => {
      if let at = stat.find(") ") {
        let rest = stat[at + 2..stat.byte_len()]
        if rest.byte_len() > 0 {
          let state = rest[0..1]
          if state == "Z" or state == "X" { return false }
        }
        return true
      }
      true
    }
    Err(_) => false
  }
}

proc path_exists(path_text: Str) -> Bool {
  match fp"{path_text}".kind() {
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

pure state_value(text: Str, key: Str) -> Str {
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

proc line_prefix(text: Str, prefix: Str) -> Str {
  var found = ""
  for line in text.split("\n") {
    let trimmed = line.trim()
    if trimmed.starts_with(prefix) { found = trimmed }
  }
  found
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

proc container_cpu_ms() -> Float {
  let text = read_text_opt("/sys/fs/cgroup/cpu.stat")
  var value = 0.0
  for line in text.split("\n") {
    if line.starts_with("usage_usec ") {
      let rest = line[11..line.byte_len()].trim()
      let micros = rest.parse_float() ?? 0.0
      value = micros / 1000.0
    }
  }
  value
}

proc cgroup_cpu_stat_readable() -> Bool {
  !read_text_opt("/sys/fs/cgroup/cpu.stat").is_empty()
}

proc next_port() -> Int {
  port_next += 1
  port_next
}

proc next_port_block(count: Int) -> Int {
  let base = port_next + 1
  port_next += count
  base
}

proc adapter_cpu_ms(netns: Str) -> Float {
  let text = sh_lib(f"adapter_cpu_ms {netns}")
  ((text.parse_int() ?? 0).float())
}

proc pid_cpu_ms(pid: Int) -> Float {
  var result = 0.0
  if pid > 0 {
    let text = sh_lib(f"pid_cpu_ms {pid}")
    result = ((text.parse_int() ?? 0).float())
  }
  result
}

proc refresh_adapters(netns: Str) {
  let _ = sh_lib(f"refresh_adapter_state {netns}")
}

proc adapter_state(netns: Str) -> Str {
  let path = sh_lib(f"adapter_state_file {netns}")
  if path.is_empty() { return "" }
  read_text_opt(path)
}

proc wait_adapter_mode(netns: Str, expected: Str) -> Str {
  var attempts = 0
  while attempts < 150 {
    refresh_adapters(netns)
    let text = adapter_state(netns)
    if state_value(text, "mode") == expected {
      return text
    }
    sleep_ms(150)
    attempts += 1
  }
  die(f"adapter in {netns} did not reach mode {expected}; state={adapter_state(netns)}")
  ""
}

proc setup_topology() {
  let script = r"""
set -eu
ip netns add hub
ip netns add a
ip netns add b
ip netns add svc
for x in hub a b svc; do ip -n "$x" link set lo up; done
ip -n hub link add br0 type bridge
ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
ip -n hub link set br0 mtu 1420
ip -n hub link set br0 up
ip link add va0 type veth peer name pa0
ip link add vb0 type veth peer name pb0
ip link add vs0 type veth peer name ps0
ip link set va0 netns a
ip link set pa0 netns hub
ip link set vb0 netns b
ip link set pb0 netns hub
ip link set vs0 netns svc
ip link set ps0 netns hub
ip -n a link set va0 name eth0
ip -n b link set vb0 name eth0
ip -n svc link set vs0 name eth0
ip -n hub link set pa0 name p-a
ip -n hub link set pb0 name p-b
ip -n hub link set ps0 name p-s
ip -n hub link set p-a master br0 mtu 1420 up
ip -n hub link set p-b master br0 mtu 1420 up
ip -n hub link set p-s master br0 mtu 1420 up
ip -n a link set eth0 mtu 1420 up
ip -n b link set eth0 mtu 1420 up
ip -n svc link set eth0 mtu 1420 up
ip -n a addr add 10.99.1.1/24 dev eth0
ip -n b addr add 10.99.1.2/24 dev eth0
ip -n svc addr add 10.99.1.3/24 dev eth0
"""
  let _ = must_sh(script, 30000, "topology")
  print "topology: hub bridge; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24; MTU 1420 on veth/bridge"
}

proc setup_baseline_wg() {
  let script = f"""
set -eu
mkdir -p {work}/baseline-keys
chmod 700 {work}/baseline-keys
wg genkey > {work}/baseline-keys/a.key
wg pubkey < {work}/baseline-keys/a.key > {work}/baseline-keys/a.pub
wg genkey > {work}/baseline-keys/b.key
wg pubkey < {work}/baseline-keys/b.key > {work}/baseline-keys/b.pub
chmod 600 {work}/baseline-keys/a.key {work}/baseline-keys/b.key
ip -n a link add wg0 type wireguard
ip -n a link set wg0 mtu 1420
ip -n a addr add 100.64.0.1/32 dev wg0
ip -n a link set wg0 up
ip -n b link add wg0 type wireguard
ip -n b link set wg0 mtu 1420
ip -n b addr add 100.64.0.2/32 dev wg0
ip -n b link set wg0 up
ip -n a route add 100.64.0.2/32 dev wg0
ip -n b route add 100.64.0.1/32 dev wg0
ip netns exec a wg set wg0 private-key {work}/baseline-keys/a.key listen-port 51820 peer "$(cat {work}/baseline-keys/b.pub)" endpoint 10.99.1.2:51820 allowed-ips 100.64.0.2/32
ip netns exec b wg set wg0 private-key {work}/baseline-keys/b.key listen-port 51820 peer "$(cat {work}/baseline-keys/a.pub)" endpoint 10.99.1.1:51820 allowed-ips 100.64.0.1/32
ip netns exec a ping -c 2 -W 3 100.64.0.2 >/dev/null
ip netns exec b ping -c 1 -W 3 100.64.0.1 >/dev/null
"""
  let _ = must_sh(script, 30000, "baseline-wg-setup")
  let wg_a = must_sh("ip netns exec a wg show wg0", 5000, "wg-show-a").trim().replace("\n", with: ";")
  let wg_b = must_sh("ip netns exec b wg show wg0", 5000, "wg-show-b").trim().replace("\n", with: ";")
  print f"baseline-wg-a: {wg_a}"
  print f"baseline-wg-b: {wg_b}"
}

proc build_adapter() {
  let script = f"""
set -eu
rm -rf {work}/build-repo
mkdir -p {work}/build-repo
cp -R {REPO}/. {work}/build-repo/
cd {work}/build-repo
sh native/adapter/build.sh
if [ -x {work}/build-repo/native/adapter/xnet-adapter ]; then
  echo {work}/build-repo/native/adapter/xnet-adapter
else
  find {work}/build-repo -type f -name xnet-adapter | head -1
fi
"""
  let out = must_sh(script, 180000, "adapter-build").trim()
  var last = ""
  for line in out.split("\n") {
    let trimmed = line.trim()
    if !trimmed.is_empty() { last = trimmed }
  }
  if last.is_empty() {
    fail "adapter build produced no binary path"
  }
  adapter_bin = last
  print f"adapter-binary: {adapter_bin}"
}

proc gen_ca() {
  certs_dir = f"{work}/certs"
  let script = f"""
set -eu
mkdir -p {certs_dir}
chmod 700 {certs_dir}
openssl req -x509 -newkey rsa:2048 -nodes -keyout {certs_dir}/ca.key -out {certs_dir}/ca.pem -days 365 -subj /CN=xnet-n6-goodput-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
chmod 600 {certs_dir}/ca.key {certs_dir}/ca.pem
openssl dgst -sha256 -binary {certs_dir}/ca.pem | openssl base64 -A
"""
  ca_sha256 = must_sh(script, 60000, "gen-ca").trim()
  if ca_sha256.is_empty() { fail "CA SHA-256 computation failed" }
  print f"ca: {certs_dir}/ca.pem ca-sha256={ca_sha256}"
}

proc gen_leaf_cert(name: Str) {
  let script = f"""
set -eu
cd {certs_dir}
openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj /CN={name} >/dev/null 2>&1
cat > {name}.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:{name}
EOF
openssl x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out {name}.pem -days 30 -extfile {name}.ext >/dev/null 2>&1
openssl x509 -in {name}.pem -noout -ext subjectAltName | grep -q "DNS:{name}"
chmod 600 {name}.key
rm -f {name}.csr {name}.ext
"""
  let _ = must_sh(script, 60000, f"gen-leaf-{name}")
  print f"certificate: name={name} san=DNS:{name} chain={certs_dir}/{name}.pem"
}

proc write_controller_config(lease_ms: Int, with_relay: Bool, relay_key: Str) {
  let relay_part = if with_relay {
    ",\n  \"relay_name\": \"relay-a\",\n  \"relay_address\": \"10.99.1.3\",\n  \"relay_port\": 443,\n  \"relay_ca_file\": \"" + certs_dir + "/ca.pem\",\n  \"relay_key\": \"" + relay_key + "\"\n"
  } else {
    "\n"
  }
  let template = """
{
  "name": "ctrl",
  "listen_host": "0.0.0.0",
  "listen_port": 8443,
  "advertise_address": "10.99.1.3",
  "advertise_port": 8443,
  "cert_chain": "__CERTS__/ctrl.pem",
  "key": "__CERTS__/ctrl.key",
  "ca_file": "__CERTS__/ca.pem",
  "state_db": "__WORK__/ctrl/registry.sqlite",
  "lease_ms": __LEASE__"""
  ctrl_conf = f"{work}/ctrl/controller.json"
  ctrl_stop = f"{work}/ctrl/stop"
  ctrl_ready = f"{work}/ctrl/ready"
  let text = template
    .replace("__CERTS__", with: certs_dir)
    .replace("__WORK__", with: work)
    .replace("__LEASE__", with: f"{lease_ms}")
    + relay_part + "}\n"
  let _ = must_sh(f"mkdir -p {work}/ctrl && chmod 700 {work}/ctrl", 10000, "ctrl-dir")
  match fp"{ctrl_conf}".write(text, mode: 0o600) {
    Ok(_) => ()
    Err(problem) => die(f"controller config write failed: {problem.message}")
  }
  print f"controller-config: {ctrl_conf} lease_ms={lease_ms} relay={with_relay}"
}

proc write_relay_config(grant_key: Str) {
  relay_conf = f"{work}/relay/relay.json"
  relay_stop = f"{work}/relay/stop"
  relay_log = f"{work}/relay/relay.log"
  let template = """
{
  "relay": "relay-a",
  "listen_host": "0.0.0.0",
  "listen_port": 443,
  "cert_chain": "__CERTS__/relay-a.pem",
  "key": "__CERTS__/relay-a.key",
  "grant_key": "__GRANT__",
  "quota_capacity": 100000000,
  "quota_per_second": 100000000,
  "binding_ms": 600000,
  "endpoints": {"alpha": "10.99.1.1:51820", "beta": "10.99.1.2:51820"}
}
"""
  let text = template.replace("__CERTS__", with: certs_dir).replace("__GRANT__", with: grant_key)
  let _ = must_sh(f"mkdir -p {work}/relay && chmod 700 {work}/relay", 10000, "relay-dir")
  match fp"{relay_conf}".write(text, mode: 0o600) {
    Ok(_) => ()
    Err(problem) => die(f"relay config write failed: {problem.message}")
  }
  print f"relay-config: {relay_conf} relay=relay-a quota=100000000"
}

proc start_relay() {
  let _ = must_sh(f"rm -f {relay_stop}", 5000, "relay-stop-rm")
  let selection = must_sh(f"{xsh_bin} {REPO}/dev/n6/relay-launch.xsh -- --check", 10000, "relay-selection").trim()
  print f"relay-selection: {selection}"
  let script = f"exec ip netns exec svc {xsh_bin} {REPO}/dev/n6/relay-launch.xsh -- --config {relay_conf} --stop-file {relay_stop}"
  relay_pid = spawn_shell(script, relay_log)
  var attempts = 0
  while attempts < 200 {
    if read_text_opt(relay_log).find("relay listening=") != null {
      print f"relay-started: pid={relay_pid}"
      return
    }
    if !pid_alive(relay_pid) {
      die(f"relay exited before listening: {read_text_opt(relay_log)}")
    }
    sleep_ms(100)
    attempts += 1
  }
  die(f"relay did not listen: {read_text_opt(relay_log)}")
}

proc stop_relay() {
  if relay_pid <= 0 { return }
  let _ = must_sh(f"touch {relay_stop}", 5000, "relay-stop-touch")
  var attempts = 0
  while pid_alive(relay_pid) and attempts < 80 {
    sleep_ms(100)
    attempts += 1
  }
  if pid_alive(relay_pid) { stop_pid(relay_pid) }
  relay_summary = line_prefix(read_text_opt(relay_log), "relay summary ")
  if relay_summary.is_empty() {
    relay_summary = "unknown"
  }
  print f"relay-summary: {relay_summary}"
}

proc start_controller() {
  ctrl_log = f"{work}/ctrl/controller.log"
  let _ = must_sh(f": > {ctrl_log}; rm -f {ctrl_stop} {ctrl_ready}", 5000, "ctrl-prep")
  let script = f"exec ip netns exec svc {xsh_bin} {REPO}/src/control/controller.xsh serve --config {ctrl_conf} --stop-file {ctrl_stop} --ready-file {ctrl_ready}"
  ctrl_pid = spawn_shell(script, ctrl_log)
  var ready = false
  var attempts = 0
  while attempts < 200 {
    if path_exists(ctrl_ready) { ready = true; break }
    if !pid_alive(ctrl_pid) {
      die(f"controller exited before ready: {read_text_opt(ctrl_log)}")
    }
    sleep_ms(100)
    attempts += 1
  }
  if !ready {
    die(f"controller ready file missing: {read_text_opt(ctrl_log)}")
  }
  print f"controller-started: pid={ctrl_pid} ready={ctrl_ready}"
}

proc stop_controller() {
  if ctrl_pid <= 0 { return }
  let _ = must_sh(f"touch {ctrl_stop}", 5000, "ctrl-stop-touch")
  var attempts = 0
  while pid_alive(ctrl_pid) and attempts < 80 {
    sleep_ms(100)
    attempts += 1
  }
  if pid_alive(ctrl_pid) { stop_pid(ctrl_pid) }
  print "controller-stopped"
}

proc write_agent_config(device: Str, netns: Str, is_relay: Bool) {
  let state_dir = f"{work}/state/{device}"
  let relay_ca = if is_relay { "\"" + certs_dir + "/ca.pem\"" } else { "null" }
  let peers = if is_relay {
    "{}"
  } else if device == "alpha" {
    "{\"beta\": \"10.99.1.2:52840\"}"
  } else {
    "{\"alpha\": \"10.99.1.1:52840\"}"
  }
  let mode_tail = if adapter_mode == "xsh" {
    ",\n  \"adapter_mode\": \"xsh\"\n"
  } else {
    "\n"
  }
  let template = """
{
  "device": "__DEVICE__",
  "interface": "wg0",
  "listen_port": 51820,
  "wg_private_key": "",
  "control_seed": "",
  "controller": {
    "address": "10.99.1.3",
    "port": 8443,
    "server_name": "ctrl",
    "ca_file": "__CERTS__/ca.pem",
    "ca_sha256": "__CA_SHA__"
  },
  "adapter_binary": "__ADAPTER__",
  "state_dir": "__STATE__",
  "wg_bind_base": 51830,
  "underlay_bind_base": 52840,
  "lease_ms": 600000,
  "underlay_peers": __PEERS__,
  "relay_ca_file": __RELAY_CA__"""
  let text = template
    .replace("__DEVICE__", with: device)
    .replace("__CERTS__", with: certs_dir)
    .replace("__CA_SHA__", with: ca_sha256)
    .replace("__ADAPTER__", with: adapter_bin)
    .replace("__STATE__", with: state_dir)
    .replace("__PEERS__", with: peers)
    .replace("__RELAY_CA__", with: relay_ca)
    + mode_tail + "}\n"
  let config_path = f"{work}/config/{device}.json"
  match fp"{config_path}".write(text, mode: 0o600) {
    Ok(_) => ()
    Err(problem) => die(f"agent config write failed: {problem.message}")
  }
  let validated = must_sh(f"XNET_AGENT_PATH={config_path} {xsh_bin} {REPO}/tests/netns/validate_agent", 30000, f"validate-agent-{device}").trim()
  if validated.find("agent-ok") == null {
    die(f"agent config validation unexpected output: {validated}")
  }
  print f"agent-config: device={device} netns={netns} path={config_path} relay_ca={relay_ca} adapter_mode={adapter_mode}"
}

proc xnet_setup(is_relay: Bool) {
  build_adapter()
  gen_ca()
  gen_leaf_cert("ctrl")
  var relay_grant_key = ""
  if is_relay {
    relay_grant_key = must_sh("openssl rand -base64 32 | tr -d '\\n'", 10000, "relay-grant-key").trim()
    if relay_grant_key.is_empty() { fail "relay grant key generation failed" }
    gen_leaf_cert("relay-a")
    write_relay_config(relay_grant_key)
    start_relay()
  }
  write_controller_config(600000, is_relay, relay_grant_key)
  start_controller()
  let _ = must_sh(f"mkdir -p {work}/config {work}/state {work}/state/alpha {work}/state/beta; chmod 700 {work}/config {work}/state {work}/state/alpha {work}/state/beta", 10000, "agent-dirs")
  for device in ["alpha", "beta"] {
    let _ = must_sh(f"{xsh_bin} {REPO}/src/control/controller.xsh invite --config {ctrl_conf} --device {device} --ttl-ms 120000 --name inv-{device} --out {work}/invite-{device}.bin", 30000, f"invite-{device}")
  }
  write_agent_config("alpha", "a", is_relay)
  write_agent_config("beta", "b", is_relay)
  let enroll_alpha = must_sh(f"ip netns exec a {xsh_bin} {REPO}/src/node/agent.xsh enroll --agent {work}/config/alpha.json --invitation {work}/invite-alpha.bin", 60000, "enroll-alpha")
  if enroll_alpha.find("enrolled device=alpha v4=100.64.0.1 ") == null {
    die(f"unexpected alpha enrollment output: {enroll_alpha.trim()}")
  }
  let enroll_beta = must_sh(f"ip netns exec b {xsh_bin} {REPO}/src/node/agent.xsh enroll --agent {work}/config/beta.json --invitation {work}/invite-beta.bin", 60000, "enroll-beta")
  if enroll_beta.find("enrolled device=beta v4=100.64.0.2 ") == null {
    die(f"unexpected beta enrollment output: {enroll_beta.trim()}")
  }
  print "enrolled: alpha=100.64.0.1 beta=100.64.0.2"
  let policy = """
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
"""
  match fp"{work}/policy-all.json".write(policy, mode: 0o600) {
    Ok(_) => ()
    Err(problem) => die(f"policy write failed: {problem.message}")
  }
  let _ = must_sh(f"{xsh_bin} {REPO}/src/control/controller.xsh policy-set --config {ctrl_conf} --policy {work}/policy-all.json", 30000, "policy-set")
  print "policy: allow-all stored"
  for device in ["alpha", "beta"] {
    let netns = if device == "alpha" { "a" } else { "b" }
    let sync_out = must_sh(f"ip netns exec {netns} {xsh_bin} {REPO}/src/node/agent.xsh sync --agent {work}/config/{device}.json", 60000, f"sync-{device}")
    if sync_out.find("sync device=" + device) == null {
      die(f"unexpected sync output for {device}: {sync_out.trim()}")
    }
  }
  let expected_mode = if is_relay { "relay" } else { "direct" }
  let state_a = wait_adapter_mode("a", expected_mode)
  let state_b = wait_adapter_mode("b", expected_mode)
  print f"xnet-adapter-mode={expected_mode} adapter_mode={adapter_mode}"
  let pre_text_a = state_a.replace("\n", with: ";")
  let pre_text_b = state_b.replace("\n", with: ";")
  print f"xnet-adapter-state-alpha-pre={pre_text_a}"
  print f"xnet-adapter-state-beta-pre={pre_text_b}"
  # Warm the path with ping; retry in relay mode while the adapter settles.
  var ping_ok = false
  var ping_attempt = 0
  while ping_attempt < 10 and !ping_ok {
    let ping = sh_capture("ip netns exec a ping -c 2 -W 3 100.64.0.2", 15000)
    if ping.exit == 0 and ping.stdout.find("0% packet loss") != null {
      ping_ok = true
    } else {
      sleep_ms(500)
      ping_attempt += 1
    }
  }
  if !ping_ok {
    die(f"xnet ping a->b failed (relay={is_relay} mode={adapter_mode}) state_a={state_a}")
  }
  refresh_adapters("a")
  refresh_adapters("b")
  let post_a = adapter_state("a")
  let post_b = adapter_state("b")
  let mode_a = state_value(post_a, "mode")
  let mode_b = state_value(post_b, "mode")
  if mode_a != expected_mode or mode_b != expected_mode {
    die(f"adapter mode changed after ping: a={mode_a} b={mode_b}")
  }
  let relay_tx_a = (state_value(post_a, "relay_frames_tx").parse_int() ?? 0)
  let relay_tx_b = (state_value(post_b, "relay_frames_tx").parse_int() ?? 0)
  if is_relay {
    if relay_tx_a <= 0 or relay_tx_b <= 0 {
      die(f"relay adapter frames did not advance: a={relay_tx_a} b={relay_tx_b}")
    }
    xnet_path_verified = f"mode=relay alpha_relay_frames_tx={relay_tx_a} beta_relay_frames_tx={relay_tx_b}"
  } else {
    if relay_tx_a != 0 or relay_tx_b != 0 {
      die(f"direct adapter relay frames nonzero: a={relay_tx_a} b={relay_tx_b}")
    }
    let fwg_a = state_value(post_a, "from_wg_pkts")
    let fwg_b = state_value(post_b, "from_wg_pkts")
    xnet_path_verified = f"mode=direct relay_frames=0 alpha_from_wg_pkts={fwg_a} beta_from_wg_pkts={fwg_b}"
  }
  print f"xnet-path-verified: {xnet_path_verified}"
}

proc all_dead(pids: List[Int]) -> Bool {
  var alive = false
  for pid in pids {
    if pid_alive(pid) { alive = true }
  }
  !alive
}

proc run_transfer(blast_ns: Str, sink_ns: Str, src_ip: Str, dst_ip: Str, base_port: Int, flow_count: Int, size: Int, run_ms: Int, tag: Str, rate_mbps: Float) -> Transfer {
  let sink_prefix = if sink_ns.is_empty() { "" } else { f"ip netns exec {sink_ns} " }
  let blast_prefix = if blast_ns.is_empty() { "" } else { f"ip netns exec {blast_ns} " }
  var sink_pids: List[Int] = []
  var sink_logs: List[Str] = []
  var blast_pids: List[Int] = []
  var blast_logs: List[Str] = []
  let sink_wait = if rate_mbps > 0.0 { " --wait-for-one" } else { "" }
  for flow in range(flow_count) {
    let port = base_port + flow
    let sink_log = f"{work}/sink-{tag}-{flow}.log"
    let sink_cmd = f"exec {sink_prefix}{bin_path} sink --bind {dst_ip}:{port} --count 0 --idle-ms 600 --max-ms {run_ms + 20000}{sink_wait}"
    sink_pids = [@sink_pids, spawn_shell(sink_cmd, sink_log)]
    sink_logs = [@sink_logs, sink_log]
  }
  var ready_count = 0
  var attempts = 0
  while ready_count < flow_count and attempts < 600 {
    ready_count = 0
    for index in range(flow_count) {
      if read_text_opt(sink_logs[index]).find("ready addr=") != null { ready_count += 1 }
    }
    if ready_count < flow_count {
      for pid in sink_pids {
        if !pid_alive(pid) {
          die(f"sink exited before ready tag={tag} ready={ready_count}/{flow_count}")
        }
      }
      sleep_ms(25)
      attempts += 1
    }
  }
  if ready_count < flow_count {
    die(f"sinks did not become ready tag={tag} ready={ready_count}/{flow_count}")
  }
  let per_flow_rate = if rate_mbps > 0.0 { rate_mbps / flow_count.float() } else { 0.0 }
  var per_flow_text = ""
  if per_flow_rate > 0.0 {
    per_flow_text = per_flow_rate.format_number("f", precision: 4) ?? ""
    if per_flow_text.is_empty() { per_flow_text = f"{per_flow_rate}" }
  }
  let pace_flag = if per_flow_rate > 0.0 { f" --rate-mbps {per_flow_text}" } else { "" }
  for flow in range(flow_count) {
    let port = base_port + flow
    let blast_log = f"{work}/blast-{tag}-{flow}.log"
    let blast_cmd = if blast_ns.is_empty() {
      f"exec {bin_path} blast --local {src_ip} --dst {dst_ip}:{port} --payload {size} --duration-ms {run_ms} --count 100000000{pace_flag}"
    } else {
      f"exec ip netns exec {blast_ns} {bin_path} blast --local {src_ip} --dst {dst_ip}:{port} --payload {size} --duration-ms {run_ms} --count 100000000{pace_flag}"
    }
    blast_pids = [@blast_pids, spawn_shell(blast_cmd, blast_log)]
    blast_logs = [@blast_logs, blast_log]
  }
  var blast_waits = 0
  while !all_dead(blast_pids) and blast_waits < 1200 {
    sleep_ms(50)
    blast_waits += 1
  }
  if !all_dead(blast_pids) {
    for pid in blast_pids { stop_pid(pid) }
    die(f"blast processes did not finish tag={tag}")
  }
  var sink_waits = 0
  while !all_dead(sink_pids) and sink_waits < 400 {
    sleep_ms(50)
    sink_waits += 1
  }
  for pid in sink_pids {
    if pid_alive(pid) { stop_pid(pid) }
  }
  var sent: Int = 0
  var blast_bytes: Int = 0
  var send_errors: Int = 0
  var blast_cpu_ms: Float = 0.0
  var max_blast_elapsed_ms: Float = 0.0
  var received: Int = 0
  var unique: Int = 0
  var sink_bytes: Int = 0
  var max_sink_elapsed_ms: Float = 0.0
  var goodput_sum: Float = 0.0
  var pps_sum: Float = 0.0
  var seq_gaps: Int = 0
  var out_of_order: Int = 0
  var duplicates: Int = 0
  var sink_cpu_ms: Float = 0.0
  var rate_actual_sum: Float = 0.0
  var raw_blast = ""
  var raw_sink = ""
  for flow in range(flow_count) {
    let blast_text = read_text_opt(blast_logs[flow])
    let sink_text = read_text_opt(sink_logs[flow])
    let blast_line = line_prefix(blast_text, "result mode=blast")
    let sink_line = line_prefix(sink_text, "result mode=sink")
    if blast_line.is_empty() {
      die(f"blast produced no result tag={tag} flow={flow} log={blast_text}")
    }
    if sink_line.is_empty() {
      die(f"sink produced no result tag={tag} flow={flow} log={sink_text}")
    }
    if flow > 0 {
      raw_blast += " || "
      raw_sink += " || "
    }
    raw_blast += f"flow{flow}: {blast_line}"
    raw_sink += f"flow{flow}: {sink_line}"
    sent += field_int(blast_line, "sent", 0)
    blast_bytes += field_int(blast_line, "bytes", 0)
    send_errors += field_int(blast_line, "send_errors", 0)
    blast_cpu_ms += field_float(blast_line, "cpu_ms", 0.0)
    rate_actual_sum += field_float(blast_line, "rate_actual_mbps", 0.0)
    let be = field_float(blast_line, "elapsed_ms", 0.0)
    if be > max_blast_elapsed_ms { max_blast_elapsed_ms = be }
    received += field_int(sink_line, "received", 0)
    unique += field_int(sink_line, "unique", 0)
    sink_bytes += field_int(sink_line, "bytes", 0)
    goodput_sum += field_float(sink_line, "goodput_mbps", 0.0)
    pps_sum += field_float(sink_line, "pps", 0.0)
    let se = field_float(sink_line, "elapsed_ms", 0.0)
    if se > max_sink_elapsed_ms { max_sink_elapsed_ms = se }
    seq_gaps += field_int(sink_line, "seq_gaps", 0)
    out_of_order += field_int(sink_line, "out_of_order", 0)
    duplicates += field_int(sink_line, "duplicates", 0)
    sink_cpu_ms += field_float(sink_line, "cpu_ms", 0.0)
  }
  let offered_mbps = if max_blast_elapsed_ms > 0.0 {
    blast_bytes.float() * 8.0 / (max_blast_elapsed_ms * 1000.0)
  } else {
    0.0
  }
  Transfer(
    blast_exit: 0,
    blast_raw: raw_blast,
    sink_raw: raw_sink,
    sent: sent,
    blast_bytes: blast_bytes,
    blast_elapsed_ms: max_blast_elapsed_ms,
    offered_mbps: offered_mbps,
    send_errors: send_errors,
    blast_cpu_ms: blast_cpu_ms,
    received: received,
    unique: unique,
    sink_bytes: sink_bytes,
    sink_elapsed_ms: max_sink_elapsed_ms,
    goodput_mbps: goodput_sum,
    sink_pps: pps_sum,
    seq_gaps: seq_gaps,
    out_of_order: out_of_order,
    duplicates: duplicates,
    sink_cpu_ms: sink_cpu_ms,
    rate_target_mbps: rate_mbps,
    rate_actual_mbps: rate_actual_sum,
    per_flow_rate_mbps: per_flow_rate,
  )
}

proc default_sweep_rates(phase_name: Str) -> Str {
  if phase_name == "sweep-relay" {
    "50,100,125,150,200"
  } else {
    "1000,2500,3500,4500,5500"
  }
}

proc parse_sweep_rates(phase_name: Str) -> List[Float] {
  let raw_text = env.get("XNET_SWEEP_RATES_MBPS") ?? ""
  let text = if raw_text.trim().is_empty() { default_sweep_rates(phase_name) } else { raw_text }
  var rates: List[Float] = []
  for part in text.split(",") {
    let trimmed = part.trim()
    if trimmed.is_empty() { continue }
    let parsed = trimmed.parse_float() ?? null
    if parsed == null {
      die(f"invalid XNET_SWEEP_RATES_MBPS entry '{trimmed}' in '{text}'")
    }
    let value = parsed ?? 0.0
    if value <= 0.0 {
      die(f"XNET_SWEEP_RATES_MBPS entry must be positive: '{trimmed}' in '{text}'")
    }
    rates = [@rates, value]
  }
  if rates.is_empty() {
    die(f"no sweep rates parsed from '{text}'")
  }
  rates
}

proc rates_text(rates: List[Float]) -> Str {
  var text = ""
  for rate in rates {
    if !text.is_empty() { text = text + "," }
    text = text + (rate.format_number("g", precision: 6) ?? f"{rate}")
  }
  text
}

proc cpu_mark(with_adapters: Bool) -> CpuSample {
  let alpha_ms = if with_adapters { adapter_cpu_ms("a") } else { 0.0 }
  let beta_ms = if with_adapters { adapter_cpu_ms("b") } else { 0.0 }
  let relay_ms = if relay_pid > 0 { pid_cpu_ms(relay_pid) } else { 0.0 }
  let container_ms = container_cpu_ms()
  var drops_a = 0
  var drops_b = 0
  if with_adapters {
    refresh_adapters("a")
    refresh_adapters("b")
    drops_a = state_value(adapter_state("a"), "drops").parse_int() ?? 0
    drops_b = state_value(adapter_state("b"), "drops").parse_int() ?? 0
  }
  CpuSample(
    alpha_ms: alpha_ms,
    beta_ms: beta_ms,
    relay_ms: relay_ms,
    container_ms: container_ms,
    drops_a: drops_a,
    drops_b: drops_b,
  )
}

proc cpu_delta(before: CpuSample, after: CpuSample) -> CpuSample {
  let alpha_ms = if after.alpha_ms >= before.alpha_ms { after.alpha_ms - before.alpha_ms } else { after.alpha_ms }
  let beta_ms = if after.beta_ms >= before.beta_ms { after.beta_ms - before.beta_ms } else { after.beta_ms }
  let relay_ms = if after.relay_ms >= before.relay_ms { after.relay_ms - before.relay_ms } else { after.relay_ms }
  let container_ms = if after.container_ms >= before.container_ms { after.container_ms - before.container_ms } else { after.container_ms }
  let drops_a = if after.drops_a >= before.drops_a { after.drops_a - before.drops_a } else { after.drops_a }
  let drops_b = if after.drops_b >= before.drops_b { after.drops_b - before.drops_b } else { after.drops_b }
  CpuSample(
    alpha_ms: alpha_ms,
    beta_ms: beta_ms,
    relay_ms: relay_ms,
    container_ms: container_ms,
    drops_a: drops_a,
    drops_b: drops_b,
  )
}

proc measure_saturation(path: Str, repeat: Int, flow_count: Int, blast_ns: Str, sink_ns: Str, src_ip: Str, dst_ip: Str, with_adapters: Bool) -> SaturationRow {
  let base_port = next_port_block(flow_count)
  let tag = f"{path}-{repeat}-{base_port}"
  let before = cpu_mark(with_adapters)
  let xfer = run_transfer(blast_ns, sink_ns, src_ip, dst_ip, base_port, flow_count, payload_bytes, duration_ms, tag, 0.0)
  let after = cpu_mark(with_adapters)
  let delta = cpu_delta(before, after)
  let gib = xfer.sink_bytes.float() / GIB
  let loss_percent = if xfer.sent > 0 {
    100.0 * (1.0 - xfer.unique.float() / xfer.sent.float())
  } else {
    100.0
  }
  let generator_cpu_ms = xfer.blast_cpu_ms + xfer.sink_cpu_ms
  let generator_per_gib = if gib > 0.0 { generator_cpu_ms / gib } else { 0.0 }
  let alpha_per_gib = if gib > 0.0 { delta.alpha_ms / gib } else { 0.0 }
  let beta_per_gib = if gib > 0.0 { delta.beta_ms / gib } else { 0.0 }
  let adapter_per_gib = if gib > 0.0 { (delta.alpha_ms + delta.beta_ms) / gib } else { 0.0 }
  let relay_per_gib = if gib > 0.0 { delta.relay_ms / gib } else { 0.0 }
  let container_per_gib = if gib > 0.0 { delta.container_ms / gib } else { 0.0 }
  let total_per_gib = if gib > 0.0 {
    (generator_cpu_ms + delta.alpha_ms + delta.beta_ms + delta.relay_ms) / gib
  } else {
    0.0
  }
  let row = SaturationRow(
    path: path,
    repeat: repeat,
    flows: flow_count,
    payload_bytes: payload_bytes,
    duration_ms: duration_ms,
    offered_mbps: xfer.offered_mbps,
    sink_goodput_mbps: xfer.goodput_mbps,
    sink_pps: xfer.sink_pps,
    blast_sent: xfer.sent,
    sink_unique: xfer.unique,
    loss_percent: loss_percent,
    blast_elapsed_ms: xfer.blast_elapsed_ms,
    sink_elapsed_ms: xfer.sink_elapsed_ms,
    blast_cpu_ms: xfer.blast_cpu_ms,
    sink_cpu_ms: xfer.sink_cpu_ms,
    generator_cpu_ms_per_gib: generator_per_gib,
    adapter_alpha_cpu_ms: delta.alpha_ms,
    adapter_beta_cpu_ms: delta.beta_ms,
    adapter_alpha_cpu_ms_per_gib: alpha_per_gib,
    adapter_beta_cpu_ms_per_gib: beta_per_gib,
    adapter_total_cpu_ms_per_gib: adapter_per_gib,
    relay_cpu_ms: delta.relay_ms,
    relay_cpu_ms_per_gib: relay_per_gib,
    container_cpu_ms: delta.container_ms,
    container_cpu_ms_per_gib: container_per_gib,
    total_userspace_cpu_ms_per_gib: total_per_gib,
    adapter_alpha_drops: delta.drops_a,
    adapter_beta_drops: delta.drops_b,
    seq_gaps: xfer.seq_gaps,
    out_of_order: xfer.out_of_order,
    duplicates: xfer.duplicates,
    send_errors: xfer.send_errors,
    raw_blast: xfer.blast_raw,
    raw_sink: xfer.sink_raw,
  )
  print f"measure path={path} repeat={repeat} flows={flow_count} offered_mbps={row.offered_mbps} sink_goodput_mbps={row.sink_goodput_mbps} loss_percent={row.loss_percent} blast_sent={row.blast_sent} sink_unique={row.sink_unique} seq_gaps={row.seq_gaps} adapter_alpha_cpu_ms_per_gib={row.adapter_alpha_cpu_ms_per_gib} adapter_beta_cpu_ms_per_gib={row.adapter_beta_cpu_ms_per_gib} generator_cpu_ms_per_gib={row.generator_cpu_ms_per_gib} relay_cpu_ms_per_gib={row.relay_cpu_ms_per_gib} container_cpu_ms_per_gib={row.container_cpu_ms_per_gib}"
  print f"  raw-blast={row.raw_blast}"
  print f"  raw-sink={row.raw_sink}"
  row
}

proc measure_sweep_point(path: Str, rate_mbps: Float, repeat: Int, flow_count: Int, blast_ns: Str, sink_ns: Str, src_ip: Str, dst_ip: Str, with_adapters: Bool) -> SweepPoint {
  let base_port = next_port_block(flow_count)
  let tag = f"{path}-sweep-{rate_mbps}-{repeat}-{base_port}"
  let before = cpu_mark(with_adapters)
  let xfer = run_transfer(blast_ns, sink_ns, src_ip, dst_ip, base_port, flow_count, payload_bytes, duration_ms, tag, rate_mbps)
  let after = cpu_mark(with_adapters)
  let delta = cpu_delta(before, after)
  let gib = xfer.sink_bytes.float() / GIB
  let loss_percent = if xfer.sent > 0 {
    100.0 * (1.0 - xfer.unique.float() / xfer.sent.float())
  } else {
    100.0
  }
  let generator_cpu_ms = xfer.blast_cpu_ms + xfer.sink_cpu_ms
  let generator_per_gib = if gib > 0.0 { generator_cpu_ms / gib } else { 0.0 }
  let alpha_per_gib = if gib > 0.0 { delta.alpha_ms / gib } else { 0.0 }
  let beta_per_gib = if gib > 0.0 { delta.beta_ms / gib } else { 0.0 }
  let adapter_per_gib = if gib > 0.0 { (delta.alpha_ms + delta.beta_ms) / gib } else { 0.0 }
  let relay_per_gib = if gib > 0.0 { delta.relay_ms / gib } else { 0.0 }
  let container_per_gib = if gib > 0.0 { delta.container_ms / gib } else { 0.0 }
  let total_per_gib = if gib > 0.0 {
    (generator_cpu_ms + delta.alpha_ms + delta.beta_ms + delta.relay_ms) / gib
  } else {
    0.0
  }
  let rate_error_percent = if xfer.rate_target_mbps > 0.0 {
    (xfer.rate_actual_mbps - xfer.rate_target_mbps) / xfer.rate_target_mbps * 100.0
  } else {
    0.0
  }
  let row = SweepPoint(
    path: path,
    rate_target_mbps: xfer.rate_target_mbps,
    per_flow_rate_mbps: xfer.per_flow_rate_mbps,
    repeat: repeat,
    flows: flow_count,
    payload_bytes: payload_bytes,
    duration_ms: duration_ms,
    rate_actual_mbps: xfer.rate_actual_mbps,
    rate_error_percent: rate_error_percent,
    offered_mbps: xfer.offered_mbps,
    sink_goodput_mbps: xfer.goodput_mbps,
    sink_pps: xfer.sink_pps,
    blast_sent: xfer.sent,
    sink_unique: xfer.unique,
    loss_percent: loss_percent,
    blast_elapsed_ms: xfer.blast_elapsed_ms,
    sink_elapsed_ms: xfer.sink_elapsed_ms,
    blast_cpu_ms: xfer.blast_cpu_ms,
    sink_cpu_ms: xfer.sink_cpu_ms,
    generator_cpu_ms_per_gib: generator_per_gib,
    adapter_alpha_cpu_ms: delta.alpha_ms,
    adapter_beta_cpu_ms: delta.beta_ms,
    adapter_alpha_cpu_ms_per_gib: alpha_per_gib,
    adapter_beta_cpu_ms_per_gib: beta_per_gib,
    adapter_total_cpu_ms_per_gib: adapter_per_gib,
    relay_cpu_ms: delta.relay_ms,
    relay_cpu_ms_per_gib: relay_per_gib,
    container_cpu_ms: delta.container_ms,
    container_cpu_ms_per_gib: container_per_gib,
    total_userspace_cpu_ms_per_gib: total_per_gib,
    adapter_alpha_drops: delta.drops_a,
    adapter_beta_drops: delta.drops_b,
    seq_gaps: xfer.seq_gaps,
    out_of_order: xfer.out_of_order,
    duplicates: xfer.duplicates,
    send_errors: xfer.send_errors,
    raw_blast: xfer.blast_raw,
    raw_sink: xfer.sink_raw,
  )
  print f"measure path={path} rate_mbps={row.rate_target_mbps} repeat={repeat} flows={flow_count} per_flow_mbps={row.per_flow_rate_mbps} offered_mbps={row.offered_mbps} rate_actual_mbps={row.rate_actual_mbps} rate_error_percent={row.rate_error_percent} sink_goodput_mbps={row.sink_goodput_mbps} loss_percent={row.loss_percent} blast_sent={row.blast_sent} sink_unique={row.sink_unique} seq_gaps={row.seq_gaps} generator_cpu_ms_per_gib={row.generator_cpu_ms_per_gib} adapter_alpha_cpu_ms_per_gib={row.adapter_alpha_cpu_ms_per_gib} adapter_beta_cpu_ms_per_gib={row.adapter_beta_cpu_ms_per_gib} relay_cpu_ms_per_gib={row.relay_cpu_ms_per_gib} container_cpu_ms_per_gib={row.container_cpu_ms_per_gib}"
  print f"  raw-blast={row.raw_blast}"
  print f"  raw-sink={row.raw_sink}"
  row
}

proc measure_rtt(path: Str, repeat: Int) -> RttRow {
  let port = next_port()
  let tag = f"rtt-{path}-{repeat}-{port}"
  let server_log = f"{work}/{tag}.server.log"
  let server_cmd = f"exec ip netns exec b {bin_path} echo-server --bind 100.64.0.2:{port} --count 500"
  let server_pid = spawn_shell(server_cmd, server_log)
  var ready = false
  var attempts = 0
  while attempts < 400 {
    if read_text_opt(server_log).find("ready addr=") != null { ready = true; break }
    if !pid_alive(server_pid) { break }
    sleep_ms(25)
    attempts += 1
  }
  if !ready { die(f"echo-server did not become ready tag={tag} log={read_text_opt(server_log)}") }
  let client_cmd = f"exec ip netns exec a {bin_path} echo-client --local 100.64.0.1 --dst 100.64.0.2:{port} --payload 64 --count 500 --interval-us 1000"
  let client_out = run_capture(client_cmd, 30000)
  var waits = 0
  while pid_alive(server_pid) and waits < 100 {
    sleep_ms(50)
    waits += 1
  }
  if pid_alive(server_pid) { stop_pid(server_pid) }
  let cline = line_prefix(client_out.stdout, "result mode=echo-client")
  let sline = line_prefix(read_text_opt(server_log), "result mode=echo-server")
  if client_out.exit != 0 or cline.is_empty() {
    die(f"echo-client failed tag={tag} exit={client_out.exit} stdout={client_out.stdout.trim()} stderr={client_out.stderr.trim()}")
  }
  let received = field_int(cline, "received", 0)
  let failed = field_int(cline, "failed", 0)
  if sline.is_empty() and received > 0 {
    die(f"echo-server produced no result tag={tag} log={read_text_opt(server_log)}")
  }
  let row = RttRow(
    path: path,
    repeat: repeat,
    payload_bytes: 64,
    count: 500,
    interval_us: 1000,
    received: received,
    failed: failed,
    rtt_us_min: field_float(cline, "rtt_us_min", 0.0),
    rtt_us_p50: field_float(cline, "rtt_us_p50", 0.0),
    rtt_us_p95: field_float(cline, "rtt_us_p95", 0.0),
    rtt_us_max: field_float(cline, "rtt_us_max", 0.0),
    rtt_us_mean: field_float(cline, "rtt_us_mean", 0.0),
    client_cpu_ms: field_float(cline, "cpu_ms", 0.0),
    raw_client: cline,
    raw_server: sline,
  )
  print f"measure path={path} workload=rtt64x500 repeat={repeat} p50_us={row.rtt_us_p50} p95_us={row.rtt_us_p95} received={row.received} failed={row.failed}"
  print f"  raw-client={row.raw_client}"
  print f"  raw-server={row.raw_server}"
  row
}

proc measure_net_bench(path: Str, repeat: Int, nb_payload: Int, nb_count: Int) -> LegacyRow {
  let port = next_port()
  let tag = f"nb-{path}-{repeat}-{port}"
  let sink_log = f"{work}/{tag}.sink.log"
  let sink_cmd = f"exec ip netns exec b {xsh_bin} {REPO}/tests/netns/net_bench sink 100.64.0.2 {port} {nb_count}"
  let sink_pid = spawn_shell(sink_cmd, sink_log)
  var ready = false
  var attempts = 0
  while attempts < 400 {
    if read_text_opt(sink_log).find("ready ") != null { ready = true; break }
    if !pid_alive(sink_pid) { break }
    sleep_ms(25)
    attempts += 1
  }
  if !ready { die(f"net_bench sink not ready tag={tag} log={read_text_opt(sink_log)}") }
  let blast_cmd = f"exec ip netns exec a {xsh_bin} {REPO}/tests/netns/net_bench blast 100.64.0.1 100.64.0.2 {port} {nb_payload} {nb_count}"
  let blast_out = run_capture(blast_cmd, 60000)
  var waits = 0
  while pid_alive(sink_pid) and waits < 200 {
    sleep_ms(100)
    waits += 1
  }
  if pid_alive(sink_pid) { stop_pid(sink_pid) }
  let bline = line_prefix(blast_out.stdout, "blast ")
  let sline = line_prefix(read_text_opt(sink_log), "sink ")
  if blast_out.exit != 0 or bline.is_empty() {
    die(f"net_bench blast failed tag={tag} exit={blast_out.exit} stdout={blast_out.stdout.trim()} stderr={blast_out.stderr.trim()}")
  }
  if sline.is_empty() { die(f"net_bench sink produced no result tag={tag} log={read_text_opt(sink_log)}") }
  let row = LegacyRow(
    path: path,
    repeat: repeat,
    workload: f"net_bench_{nb_payload}x{nb_count}",
    offered_mbps: field_float(bline, "offered_mbps", 0.0),
    sink_mbps: field_float(sline, "mbps", 0.0),
    sink_received: field_int(sline, "received", 0),
    requested: nb_count,
    raw_blast: bline,
    raw_sink: sline,
  )
  print f"measure path={path} workload={row.workload} repeat={repeat} offered_mbps={row.offered_mbps} sink_mbps={row.sink_mbps} sink_received={row.sink_received} requested={row.requested}"
  print f"  raw-blast={row.raw_blast}"
  print f"  raw-sink={row.raw_sink}"
  row
}

proc run_selftest() -> Str {
  let result = run_capture(f"exec {bin_path} selftest --count 20000 --payload 1200", 120000)
  let line = line_prefix(result.stdout, "result mode=selftest")
  let paced_line = line_prefix(result.stdout, "paced_selftest=")
  if result.exit != 0 or line.find("status=PASS") == null or paced_line.find("paced_selftest=ok") == null {
    die(f"generator selftest failed exit={result.exit} stdout={result.stdout.trim()} stderr={result.stderr.trim()}")
  }
  paced_selftest_line = paced_line
  print f"selftest: {line}"
  print f"selftest-paced: {paced_line}"
  line
}

proc environment_record(env_before: List[Float], env_after: List[Float]) -> Environment {
  let hostname = sh_capture("hostname 2>/dev/null || true", 3000).stdout.trim()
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
  let xsh_version = sh_capture(f"{xsh_bin} -V 2>/dev/null || true", 3000).stdout.trim()
  let xsh_sha = sh_capture(f"sha256sum {xsh_bin} 2>/dev/null | cut -d' ' -f1", 5000).stdout.trim()
  let rmem = read_text_opt("/proc/sys/net/core/rmem_max").trim()
  Environment(
    hostname: hostname,
    sysname: sysname,
    kernel_release: kernel_release,
    kernel_version: kernel_version,
    machine: machine,
    os_name: os_name,
    os_version: os_version,
    cpu_count: cpu_count(),
    image_id: env.get("XNET_IMAGE_ID") ?? "unknown",
    source_commit: env.get("XNET_SOURCE_COMMIT") ?? "unknown",
    xsh_version: xsh_version,
    xsh_sha256: xsh_sha,
    adapter_mode: adapter_mode,
    xsh_adapter_bin: xsh_adapter_bin,
    xsh_adapter_sha256: xsh_adapter_sha256,
    load1_before: env_before[0],
    load5_before: env_before[1],
    load15_before: env_before[2],
    load1_after: env_after[0],
    load5_after: env_after[1],
    load15_after: env_after[2],
    load_gate: (env.get("XNET_LOAD_GATE") ?? "0").parse_float() ?? 0.0,
    topology: "hub bridge + veth pairs; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24; MTU 1420; container --network none; inner wg0 100.64.0.1/.2 MTU 1420",
    mtu: 1420,
    inner_src: "100.64.0.1",
    inner_dst: "100.64.0.2",
    container_rmem_max: rmem,
    cgroup_cpu_stat: cgroup_cpu_stat_readable(),
  )
}

proc tool_record() -> Tool {
  let bin_sha = sh_capture(f"sha256sum {bin_path} 2>/dev/null | cut -d' ' -f1", 5000).stdout.trim()
  Tool(
    name: "goodput",
    version: "0.1.0",
    sha256: bin_sha,
    rustc: env.get("XNET_GOODPUT_RUSTC") ?? "unknown",
    cargo_lock_sha256: env.get("XNET_CARGO_LOCK_SHA256") ?? "unknown",
    payload_bytes: payload_bytes,
    protocol: "UDP datagram = payload_bytes; first 8 bytes little-endian sequence number; sendmmsg/recvmmsg batches of up to 64; sink goodput over first-to-last received packet window",
  )
}

proc write_receipt(root: Str, selftest_line: Str, env_before: List[Float], env_after: List[Float], started_ms: Int) {
  let environment = environment_record(env_before, env_after)
  let tool = tool_record()
  var failures = 0
  for row in sat_rows {
    if row.blast_sent <= 0 or row.sink_unique <= 0 {
      failures += 1
      print f"FAIL: saturation path={row.path} repeat={row.repeat} empty"
    }
  }
  for row in rtt_rows {
    if row.received != row.count or row.failed != 0 {
      failures += 1
      print f"FAIL: rtt path={row.path} repeat={row.repeat} received={row.received} failed={row.failed}"
    }
  }
  for row in legacy_rows {
    if row.sink_received <= 0 {
      failures += 1
      print f"FAIL: legacy path={row.path} repeat={row.repeat} sink_received={row.sink_received}"
    }
  }
  let status = if failures == 0 { "ok" } else { "failed" }
  let receipt = Receipt(
    schema: "xnet-goodput-v1",
    kind: "benchmark",
    case: "N5-E-BENCH-002/N6-B-UNIT-003",
    qualification_claim: false,
    status: status,
    generated_at_ms: started_ms,
    phase: phase,
    adapter_mode: adapter_mode,
    environment: environment,
    tool: tool,
    selftest: selftest_line,
    saturation: sat_rows,
    rtt: rtt_rows,
    legacy_net_bench: legacy_rows,
    relay_summary: relay_summary,
    xnet_path_verified: xnet_path_verified,
    notes: "Compiled Rust generator saturation measurement (uncapped blast for duration_ms; sink-received goodput, sequence-gap loss, generator getrusage CPU, adapter/relay schedstat CPU, container cgroup cpu.stat delta). Lab-only single-host in-container veth/bridge; qualification_claim=false; kernel softirq work is not separable from container/process CPU; container_cpu_ms is the /sys/fs/cgroup/cpu.stat usage_usec delta (covers container tasks, excludes host ksoftirqd outside the container cgroup).",
  )
  match json.encode(receipt, pretty: true) {
    Ok(text) => {
      let default_name = f"goodput-{phase}-{adapter_mode}.json"
      let receipt_name = env.get("XNET_RECEIPT_NAME") ?? default_name
      let out_path = f"{root}/{receipt_name}"
      match fp"{out_path}".write(text + "\n", mode: 0o644) {
        Ok(_) => print f"RECEIPT: {out_path} status={status} saturation_rows={sat_rows.len()} rtt_rows={rtt_rows.len()} legacy_rows={legacy_rows.len()}"
        Err(problem) => die(f"receipt write failed: {problem.message}")
      }
    }
    Err(problem) => die(f"json encode failed: {problem.message}")
  }
  if failures > 0 { exit 1 }
}

proc write_sweep_receipt(root: Str, selftest_line: Str, env_before: List[Float], env_after: List[Float], started_ms: Int) {
  let environment = environment_record(env_before, env_after)
  let tool = tool_record()
  let plan_repeats = 5
  let plan_min_points = 5
  let reduced = repeats < plan_repeats or sweep_rates.len() < plan_min_points
  var reduced_reason = ""
  if repeats < plan_repeats {
    reduced_reason = f"repeats={repeats} below plan {plan_repeats}"
  }
  if sweep_rates.len() < plan_min_points {
    if !reduced_reason.is_empty() { reduced_reason = reduced_reason + "; " }
    reduced_reason = reduced_reason + f"points={sweep_rates.len()} below plan {plan_min_points}"
  }
  var failures = 0
  for row in sweep_points {
    if row.blast_sent <= 0 or row.sink_unique <= 0 {
      failures += 1
      print f"FAIL: sweep path={row.path} rate_mbps={row.rate_target_mbps} repeat={row.repeat} empty"
    }
    if row.rate_target_mbps <= 0.0 {
      failures += 1
      print f"FAIL: sweep path={row.path} rate_mbps={row.rate_target_mbps} repeat={row.repeat} unpaced"
    }
  }
  for row in rtt_rows {
    if row.received != row.count or row.failed != 0 {
      failures += 1
      print f"FAIL: rtt path={row.path} repeat={row.repeat} received={row.received} failed={row.failed}"
    }
  }
  if sweep_points.is_empty() {
    failures += 1
    print "FAIL: sweep produced no points"
  }
  let status = if failures == 0 { "ok" } else { "failed" }
  let receipt = SweepReceipt(
    schema: "xnet-goodput-sweep-v1",
    kind: "benchmark",
    case: "N6-E-BENCH-002",
    qualification_claim: false,
    status: status,
    generated_at_ms: started_ms,
    phase: phase,
    adapter_mode: adapter_mode,
    path: sweep_path,
    reduced: reduced,
    reduced_reason: reduced_reason,
    plan_repeats: plan_repeats,
    plan_min_points: plan_min_points,
    flows: flows,
    payload_bytes: payload_bytes,
    duration_ms: duration_ms,
    repeats: repeats,
    rates_mbps: sweep_rates,
    environment: environment,
    tool: tool,
    selftest: selftest_line,
    paced_selftest: paced_selftest_line,
    points: sweep_points,
    rtt: rtt_rows,
    relay_summary: relay_summary,
    xnet_path_verified: xnet_path_verified,
    notes: "Offered-rate sweep with paced blast --rate-mbps (XNET_FLOWS parallel flows each paced at offered_rate/flows with a token-bucket pacer; sink-received goodput over its first-to-last packet window; loss_percent = 1 - sink_unique/blast_sent; rate_actual_mbps = sum over flows of payload bits / first-to-last sent window; RTT is one 64-byte echo run of 500 samples at 1 ms spacing per path; adapter/relay CPU from schedstat, container CPU from cgroup cpu.stat usage_usec delta). Lab-only single-host in-container veth/bridge; qualification_claim=false; kernel softirq work is not separable; CPU per GiB at low offered rates is dominated by process startup and is not a throughput-cost estimate.",
  )
  match json.encode(receipt, pretty: true) {
    Ok(text) => {
      let default_name = f"goodput-sweep-{phase}-{adapter_mode}.json"
      let receipt_name = env.get("XNET_RECEIPT_NAME") ?? default_name
      let out_path = f"{root}/{receipt_name}"
      match fp"{out_path}".write(text + "\n", mode: 0o644) {
        Ok(_) => print f"RECEIPT: {out_path} status={status} path={sweep_path} points={sweep_points.len()} rtt_rows={rtt_rows.len()} reduced={reduced}"
        Err(problem) => die(f"receipt write failed: {problem.message}")
      }
    }
    Err(problem) => die(f"json encode failed: {problem.message}")
  }
  if failures > 0 { exit 1 }
}

proc run_baseline_phase(include_net_bench: Bool) {
  setup_baseline_wg()
  for repeat in range(1, repeats + 1) {
    sat_rows = [@sat_rows, measure_saturation("kernel-wg", repeat, flows, "a", "b", "100.64.0.1", "100.64.0.2", false)]
  }
  for repeat in range(1, rtt_repeats + 1) {
    rtt_rows = [@rtt_rows, measure_rtt("kernel-wg", repeat)]
  }
  if include_net_bench {
    for repeat in range(1, 4) {
      legacy_rows = [@legacy_rows, measure_net_bench("kernel-wg", repeat, 1200, 20000)]
    }
  }
  let _ = must_sh("ip -n a link del wg0 2>/dev/null || true; ip -n b link del wg0 2>/dev/null || true", 10000, "baseline-teardown")
  print "baseline-teardown: wg0 deleted from a and b"
}

proc safe_absolute_path(text: Str) -> Bool {
  if !text.starts_with("/") or text.byte_len() <= 1 { return false }
  if !rx"^/[A-Za-z0-9_./-]+$".matches(text) { return false }
  for component in text.split("/") {
    if component == "." or component == ".." { return false }
  }
  true
}

proc stop_adapters_gracefully() {
  var pids: List[Int] = []
  for ns in ["a", "b"] {
    let listing = sh_lib(f"adapter_pids_in_ns {ns}")
    for line in listing.split("\n") {
      let trimmed = line.trim()
      if !trimmed.is_empty() {
        let pid = trimmed.parse_int() ?? 0
        if pid > 0 { pids = [@pids, pid] }
      }
    }
  }
  for pid in pids { let _ = process.kill(pid, signal: "SIGTERM") }
  var attempts = 0
  var alive = true
  while alive and attempts < 100 {
    alive = false
    for pid in pids {
      if pid_alive(pid) { alive = true }
    }
    if alive {
      sleep_ms(50)
      attempts += 1
    }
  }
  var forced = 0
  for pid in pids {
    if pid_alive(pid) {
      let _ = process.kill(pid, signal: "SIGKILL")
      forced += 1
    }
  }
  print f"xsh-adapter-stop: pids={pids.len()} graceful={forced == 0} forced={forced}"
}

proc report_adapter_profiles() {
  let listing = sh_capture(f"ls -l {xsh_adapter_profile_dir} 2>/dev/null || true", 5000).stdout.trim()
  print f"xsh-adapter-profile-files: {listing.replace("\n", with: "; ")}"
}

proc finish_xnet_phase(is_relay: Bool) {
  refresh_adapters("a")
  refresh_adapters("b")
  let post_text_a = adapter_state("a").replace("\n", with: ";")
  let post_text_b = adapter_state("b").replace("\n", with: ";")
  print f"xnet-adapter-state-alpha-post={post_text_a}"
  print f"xnet-adapter-state-beta-post={post_text_b}"
  let expected = if is_relay { "relay" } else { "direct" }
  let mode_a = state_value(adapter_state("a"), "mode")
  let mode_b = state_value(adapter_state("b"), "mode")
  if mode_a != expected or mode_b != expected {
    die(f"adapter mode changed after traffic: a={mode_a} b={mode_b}")
  }
  if is_relay {
    stop_relay()
  } else {
    let relay_tx_a = state_value(adapter_state("a"), "relay_frames_tx").parse_int() ?? 0
    let relay_tx_b = state_value(adapter_state("b"), "relay_frames_tx").parse_int() ?? 0
    if relay_tx_a != 0 or relay_tx_b != 0 {
      die(f"direct adapter relay frames nonzero after traffic: a={relay_tx_a} b={relay_tx_b}")
    }
  }
  stop_controller()
  if !xsh_adapter_profile_dir.is_empty() {
    stop_adapters_gracefully()
    report_adapter_profiles()
  }
}

proc run_xnet_phase(is_relay: Bool) {
  xnet_setup(is_relay)
  let path = if is_relay { "xnet-relay" } else { "xnet-direct" }
  for repeat in range(1, repeats + 1) {
    sat_rows = [@sat_rows, measure_saturation(path, repeat, flows, "a", "b", "100.64.0.1", "100.64.0.2", true)]
  }
  for repeat in range(1, rtt_repeats + 1) {
    rtt_rows = [@rtt_rows, measure_rtt(path, repeat)]
  }
  finish_xnet_phase(is_relay)
}

proc run_sweep_baseline_phase() {
  setup_baseline_wg()
  sweep_path = "kernel-wg"
  print f"sweep: path={sweep_path} rates_mbps={rates_text(sweep_rates)} flows={flows} repeats={repeats} duration_ms={duration_ms}"
  for rate in sweep_rates {
    for repeat in range(1, repeats + 1) {
      sweep_points = [@sweep_points, measure_sweep_point("kernel-wg", rate, repeat, flows, "a", "b", "100.64.0.1", "100.64.0.2", false)]
    }
  }
  rtt_rows = [@rtt_rows, measure_rtt("kernel-wg", 1)]
  let _ = must_sh("ip -n a link del wg0 2>/dev/null || true; ip -n b link del wg0 2>/dev/null || true", 10000, "baseline-teardown")
  print "baseline-teardown: wg0 deleted from a and b"
}

proc run_sweep_xnet_phase(is_relay: Bool) {
  xnet_setup(is_relay)
  let path = if is_relay { "xnet-relay" } else { "xnet-direct" }
  sweep_path = path
  print f"sweep: path={path} rates_mbps={rates_text(sweep_rates)} flows={flows} repeats={repeats} duration_ms={duration_ms}"
  for rate in sweep_rates {
    for repeat in range(1, repeats + 1) {
      sweep_points = [@sweep_points, measure_sweep_point(path, rate, repeat, flows, "a", "b", "100.64.0.1", "100.64.0.2", true)]
    }
  }
  rtt_rows = [@rtt_rows, measure_rtt(path, 1)]
  finish_xnet_phase(is_relay)
}

proc run_ceiling_phase() {
  sat_rows = [@sat_rows, measure_saturation("loopback-1flow", 1, 1, "", "", "127.0.0.1", "127.0.0.1", false)]
  setup_topology()
  for repeat in range(1, 4) {
    sat_rows = [@sat_rows, measure_saturation("loopback", repeat, flows, "", "", "127.0.0.1", "127.0.0.1", false)]
  }
  for repeat in range(1, 4) {
    sat_rows = [@sat_rows, measure_saturation("veth-raw", repeat, flows, "a", "b", "10.99.1.1", "10.99.1.2", false)]
  }
}

proc main() {
  bin_path = env.get("XNET_GOODPUT_BIN") ?? bin_path
  xsh_bin = env.get("XNET_XSH_BIN") ?? xsh_bin
  if let Ok(selected) = e"XNET_RELAY_BIN" {
    if selected.is_empty() { die("XNET_RELAY_BIN must name an executable file") }
    relay_bin = selected
    let selection = must_sh(f"{xsh_bin} {REPO}/dev/n6/relay-launch.xsh -- --check", 10000, "relay-selection").trim()
    print f"relay-selection: {selection}"
  }
  work = env.get("XNET_WORK") ?? work
  phase = env.get("XNET_PHASE") ?? phase
  adapter_mode = env.get("XNET_ADAPTER_MODE") ?? adapter_mode
  repeats = (env.get("XNET_REPEATS") ?? f"{repeats}").parse_int() ?? repeats
  rtt_repeats = (env.get("XNET_RTT_REPEATS") ?? f"{rtt_repeats}").parse_int() ?? rtt_repeats
  duration_ms = (env.get("XNET_DURATION_MS") ?? f"{duration_ms}").parse_int() ?? duration_ms
  payload_bytes = (env.get("XNET_PAYLOAD") ?? f"{payload_bytes}").parse_int() ?? payload_bytes
  flows = (env.get("XNET_FLOWS") ?? f"{flows}").parse_int() ?? flows
  if flows < 1 or flows > 16 {
    die(f"XNET_FLOWS out of range: {flows}")
  }
  net_bench = (env.get("XNET_NET_BENCH") ?? "0") == "1"
  let receipt_dir = env.get("XNET_RECEIPT_DIR") ?? "/out"
  let is_sweep = phase == "sweep-baseline" or phase == "sweep-direct" or phase == "sweep-relay"
  if phase != "ceiling" and phase != "direct" and phase != "relay" and !is_sweep {
    die(f"unknown XNET_PHASE {phase}")
  }
  if phase == "ceiling" or phase == "sweep-baseline" {
    adapter_mode = "none"
  } else if adapter_mode != "c" and adapter_mode != "xsh" {
    die(f"unknown XNET_ADAPTER_MODE {adapter_mode}")
  }
  if let Ok(selected) = e"XNET_XSH_ADAPTER_BIN" {
    if selected.is_empty() { die("XNET_XSH_ADAPTER_BIN must name an executable file") }
    xsh_adapter_bin = selected
  }
  if let Ok(selected) = e"XNET_XSH_ADAPTER_PROFILE_DIR" {
    if selected.is_empty() { die("XNET_XSH_ADAPTER_PROFILE_DIR must name a directory") }
    xsh_adapter_profile_dir = selected
  }
  if let Ok(selected) = e"XNET_XSH_ADAPTER_PROFILE_HZ" {
    xsh_adapter_profile_hz = selected
  }
  if !xsh_adapter_bin.is_empty() {
    if adapter_mode != "xsh" {
      die(f"XNET_XSH_ADAPTER_BIN requires XNET_ADAPTER_MODE=xsh (got {adapter_mode})")
    }
    if !safe_absolute_path(xsh_adapter_bin) {
      die(f"XNET_XSH_ADAPTER_BIN must be a safe absolute path: {xsh_adapter_bin}")
    }
    let checked = sh_capture(f"test -f {xsh_adapter_bin} && test -x {xsh_adapter_bin}", 5000)
    if checked.exit != 0 {
      die(f"XNET_XSH_ADAPTER_BIN must be a regular executable file: {xsh_adapter_bin}")
    }
    xsh_adapter_sha256 = sh_capture(f"sha256sum {xsh_adapter_bin} 2>/dev/null | cut -d' ' -f1 || shasum -a 256 {xsh_adapter_bin} | cut -d' ' -f1", 5000).stdout.trim()
    print f"xsh-adapter-selection: xsh-adapter-mode=compiled xsh-adapter-bin={xsh_adapter_bin} sha256={xsh_adapter_sha256}"
  } else if adapter_mode == "xsh" {
    print "xsh-adapter-selection: xsh-adapter-mode=interpreted"
  }
  if !xsh_adapter_profile_dir.is_empty() {
    if xsh_adapter_bin.is_empty() {
      die("XNET_XSH_ADAPTER_PROFILE_DIR requires XNET_XSH_ADAPTER_BIN")
    }
    if !safe_absolute_path(xsh_adapter_profile_dir) {
      die(f"XNET_XSH_ADAPTER_PROFILE_DIR must be a safe absolute path: {xsh_adapter_profile_dir}")
    }
    let made = sh_capture(f"mkdir -p {xsh_adapter_profile_dir}", 5000)
    if made.exit != 0 { die(f"XNET_XSH_ADAPTER_PROFILE_DIR cannot be created: {xsh_adapter_profile_dir}") }
    print f"xsh-adapter-profile-dir={xsh_adapter_profile_dir} hz={xsh_adapter_profile_hz}"
  }
  for argument in args {
    if argument == "--check" {
      print f"xsh-adapter-check: ok phase={phase} adapter_mode={adapter_mode}"
      exit 0
    }
  }
  if is_sweep {
    sweep_rates = parse_sweep_rates(phase)
  }
  let started_ms = time.now()
  let load_before = read_load_average()
  let mk = sh_capture(f"rm -rf {work} && mkdir -p {work} && chmod 700 {work}", 10000)
  if mk.exit != 0 { die(f"workdir setup failed: {mk.stderr.trim()}") }
  lib_path = f"{work}/goodput-lib.sh"
  match fp"{lib_path}".write(SHELL_LIB, mode: 0o600) {
    Ok(_) => ()
    Err(problem) => die(f"shell lib write failed: {problem.message}")
  }
  print "== environment =="
  print "qualification_claim=false"
  print "measurement_only=true"
  print f"phase={phase} adapter_mode={adapter_mode} repeats={repeats} rtt_repeats={rtt_repeats} duration_ms={duration_ms} payload_bytes={payload_bytes} flows={flows} net_bench={net_bench}"
  if is_sweep {
    print f"sweep_rates_mbps={rates_text(sweep_rates)} sweep_points_per_rate={repeats} sweep_enabled=true"
  }
  let source_commit_text = env.get("XNET_SOURCE_COMMIT") ?? "unknown"
  let image_id_text = env.get("XNET_IMAGE_ID") ?? "unknown"
  let kernel_text = sh_capture("uname -s; uname -r; uname -m", 3000).stdout.trim().replace("\n", with: " ")
  let bin_sha_text = sh_capture(f"sha256sum {bin_path} | cut -d' ' -f1", 5000).stdout.trim()
  let rmem_text = read_text_opt("/proc/sys/net/core/rmem_max").trim()
  let load_start_text = read_text_opt("/proc/loadavg").trim()
  print f"source_commit={source_commit_text}"
  print f"image_id={image_id_text}"
  print f"kernel={kernel_text}"
  print f"goodput={bin_path} sha256={bin_sha_text}"
  print f"rmem_max={rmem_text} cgroup_cpu_stat={cgroup_cpu_stat_readable()}"
  print f"loadavg_start={load_start_text}"
  let load_gate_text = env.get("XNET_LOAD_GATE") ?? "0"
  print f"load_gate={load_gate_text}"
  let selftest_line = run_selftest()
  if phase == "ceiling" {
    run_ceiling_phase()
  } else if phase == "direct" {
    setup_topology()
    run_baseline_phase(net_bench)
    run_xnet_phase(false)
  } else if phase == "relay" {
    setup_topology()
    run_xnet_phase(true)
  } else if phase == "sweep-baseline" {
    setup_topology()
    run_sweep_baseline_phase()
  } else if phase == "sweep-direct" {
    setup_topology()
    run_sweep_xnet_phase(false)
  } else {
    setup_topology()
    run_sweep_xnet_phase(true)
  }
  let load_after = read_load_average()
  let load_end_text = read_text_opt("/proc/loadavg").trim()
  print f"loadavg_end={load_end_text}"
  print "qualification_claim=false"
  if is_sweep {
    write_sweep_receipt(receipt_dir, selftest_line, load_before, load_after, started_ms)
  } else {
    write_receipt(receipt_dir, selftest_line, load_before, load_after, started_ms)
  }
}

for argument in args {
  if argument == "--help" {
    print "usage: /xsh /xnet/dev/n6/goodput/measure.xsh [--check] (env: XNET_PHASE=ceiling|direct|relay|sweep-baseline|sweep-direct|sweep-relay, XNET_ADAPTER_MODE=c|xsh, XNET_XSH_ADAPTER_BIN, XNET_XSH_ADAPTER_PROFILE_DIR, XNET_XSH_ADAPTER_PROFILE_HZ, XNET_REPEATS, XNET_DURATION_MS, XNET_FLOWS, XNET_SWEEP_RATES_MBPS, XNET_GOODPUT_BIN, XNET_RECEIPT_DIR, XNET_RECEIPT_NAME)"
    exit 0
  }
}

main()
exit 0
