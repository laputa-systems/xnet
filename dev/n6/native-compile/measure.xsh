##! N6-B-UNIT-002 native-compilation gate measurement harness (xnet side).
##!
##! Measures the three deployed-closure gates for either the current
##! interpreted closure (`--mode interpreted-baseline`: pinned XSH runtime +
##! shipped src tree + optional adapter) or a candidate compiled binary
##! (`--mode compiled-candidate --binary PATH`: binary + optional adapter and
##! assets). Emits a key=value receipt:
##!
##!   - shipped size vs the 2 MiB target (2,097,152 B) and vs the recorded
##!     52,277,612 B x86_64-linux-musl interpreted closure receipt;
##!   - idle private memory of a running process: Pss/Private/VmRSS/VmHWM from
##!     /proc/<pid>/smaps_rollup and /proc/<pid>/status on Linux (primary
##!     metric Pss vs the 5 MiB target 5,242,880 B); RSS via process.stats on
##!     the macOS reference;
##!   - direct-path throughput parsed from a dev/n5/closure/direct-throughput.sh
##!     style receipt (`GATE direct_throughput=...`, paced and unpaced). The
##!     bench driver itself stays dev/n5/closure/direct-throughput.sh; this
##!     harness records and gates its receipt and never claims a timing run it
##!     did not execute.
##!
##! Every measured target emits `target_compare ... status=PASS|OVER-TARGET|UNRUN`
##! and `GATE <name>=PASS|FAIL|UNRUN`; `qualification_claim=false` marks a
##! measurement-only receipt. A skipped or missing measurement is UNRUN, never
##! PASS.
##!
##! Usage (run from the xnet repository root):
##!   xsh dev/n6/native-compile/measure.xsh --mode interpreted-baseline \
##!       --runtime PATH [--adapter PATH] [--asset PATH]... \
##!       [--target LABEL] [--source-commit SHA] [--pid N | --spawn] \
##!       [--settle-ms N] [--samples N] [--interval-ms N] \
##!       [--throughput-receipt PATH] [--out PATH]
##!   xsh dev/n6/native-compile/measure.xsh --mode compiled-candidate \
##!       --binary PATH [--adapter PATH] [--asset PATH]... \
##!       [--pid N | --spawn [--spawn-arg VALUE]...] ...
##!
##! Exit status: 0 receipt emitted (even when gates are over/unrun); 2 invalid
##! usage or a missing required input file.

use fs
use hash
use json
use process
use system
use time
use unix

const SIZE_TARGET_BYTES = 2097152
const MEMORY_TARGET_BYTES = 5242880
const THROUGHPUT_TARGET_PERCENT = "95.00"
const RECORDED_INTERPRETED_CLOSURE_BYTES = 52277612
const DEFAULT_IDLE_SCRIPT = "dev/n6/native-compile/idle-loop.xsh"
const MANIFEST_PATH = "dev/n6/native-compile/closure.json"

type Piece = {name: Str, path: Str, bytes: Int, sha256: Str}
type ManifestInfo = {present: Bool, sha256: Str, modules: Int, lines: Int, bytes: Int}
type SrcTree = {files: Int, bytes: Int, lines: Int}
type ProcSample = {pss_kb: Int, private_kb: Int, rss_kb: Int, hwm_kb: Int}
type MemoryReport = {
  measured: Bool,
  reason: Str,
  metric: Str,
  method: Str,
  pid: Int,
  command: Str,
  samples: List[Int],
  rss_samples: List[Int],
  private_samples: List[Int],
  hwm_peak_bytes: Int,
}
type ThroughputReport = {
  receipt: Str,
  receipt_gate: Str,
  unpaced: Str,
  workload: Str,
  ratio: Str,
  gate: Str,
  reason: Str,
}

proc usage() {
  eprint "usage: xsh dev/n6/native-compile/measure.xsh --mode MODE [options]"
  eprint "  --mode interpreted-baseline|compiled-candidate"
  eprint "  --runtime PATH          pinned XSH runtime (interpreted-baseline)"
  eprint "  --binary PATH           candidate compiled binary (compiled-candidate)"
  eprint "  --adapter PATH          separate adapter binary to count in the closure"
  eprint "  --asset PATH            extra shipped asset (repeatable)"
  eprint "  --target LABEL          target label recorded in the receipt"
  eprint "  --source-commit SHA     xnet commit recorded in the receipt (default git HEAD)"
  eprint "  --pid N                 sample this running process"
  eprint "  --spawn                 spawn the runtime idle loop / candidate to sample"
  eprint "  --spawn-arg VALUE       argument for the spawned compiled candidate (repeatable)"
  eprint "  --settle-ms N           settle delay before sampling (default 1000)"
  eprint "  --samples N             samples to take (default 3)"
  eprint "  --interval-ms N         delay between samples (default 1000)"
  eprint "  --memory-label LABEL    process label in the memory row"
  eprint "  --throughput-receipt P  N5-style direct-throughput receipt to parse"
  eprint "  --interpreted-baseline-bytes N  recorded closure bytes to compare against"
  eprint "  --idle-script PATH      idle workload for interpreted-baseline spawn"
  eprint "  --out PATH              also write the receipt to PATH"
  exit 2
}

proc usage_error(message: Str) {
  eprint f"measure: {message}"
  exit 2
}

proc need_value(values: List[Str], index: Int, option: Str) -> Str {
  if index + 1 >= values.len() { usage_error(f"{option} requires a value") }
  values[index + 1]
}

proc parse_int_option(option: Str, text: Str) -> Int {
  let value = text.parse_int() ?? -2147483648
  if value == -2147483648 { usage_error(f"{option} requires an integer, got {text}") }
  value
}

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => (),
    Err(_) => (),
  }
}

pure ratio_text(value: Int, target: Int) -> Str {
  let ratio = value.float() / target.float()
  f"{ratio.format(precision: 2)}x"
}

pure threshold_status(value: Int, target: Int) -> Str {
  if value <= target { "PASS" } else { "OVER-TARGET" }
}

pure gate_from_status(status: Str) -> Str {
  if status == "PASS" { "PASS" } else if status == "UNRUN" { "UNRUN" } else { "FAIL" }
}

pure ints_csv(values: List[Int]) -> Str {
  [f"{value}" for value in values].join(",")
}

pure count_lines(text: Str) -> Int {
  let parts = text.split("\n")
  if text.ends_with("\n") { parts.len() - 1 } else { parts.len() }
}

pure field_kb(text: Str, label: Str) -> Int {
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

pure token_value(text: Str, name: Str) -> Str {
  let prefix = name + "="
  for token in text.fields() {
    if token.starts_with(prefix) {
      return token[prefix.byte_len()..token.byte_len()]
    }
  }
  ""
}

proc absolute_path(root: Path, text: Str) -> Path {
  if text.starts_with("/") { fp"{text}" } else { root / text }
}

proc file_piece(name: Str, path: Path) -> Result[Piece, Error] {
  let meta = fs.stat(path, follow_symlinks: true)?
  if meta.kind != "file" { fail f"not a regular file: {path.display()}" }
  let digest = match hash.sha256(path) {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  Ok(Piece(name:, path: path.display(), bytes: meta.size, sha256: digest))
}

proc collect_src(dir: Path, root: Path, acc: List[Str]) -> Result[List[Str], Error] {
  var files = acc
  for entry in fs.children(dir, ordered: true)? {
    if entry.kind == "dir" {
      files = collect_src(entry.path, root, files)?
    } else if entry.kind == "file" {
      if entry.name.ends_with(".xsh") {
        files = [@files, entry.path.relative_to(root).display()]
      }
    } else {
      fail f"unsupported entry kind {entry.kind}: {entry.path}"
    }
  }
  files
}

proc src_tree(root: Path) -> Result[SrcTree, Error] {
  let files = collect_src(root / "src", root, [])?
  var total_bytes = 0
  var total_lines = 0
  for rel in files {
    let path = root / rel
    let meta = path.metadata()?
    total_bytes += meta.size
    total_lines += count_lines(path.read_text()?)
  }
  Ok(SrcTree(files: files.len(), bytes: total_bytes, lines: total_lines))
}

proc read_manifest_info(root: Path) -> Result[ManifestInfo, Error] {
  let path = root / MANIFEST_PATH
  if !(path.exists()?) {
    return Ok(ManifestInfo(present: false, sha256: "absent", modules: -1, lines: -1, bytes: -1))
  }
  let digest = match hash.sha256(path) {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  let value = json.read(path)?
  let map = value.require(Map[Any])?
  let totals = map.get("totals")?.require(Map[Any])?
  let reachable = totals.get("reachable")?.require(Map[Any])?
  let modules = reachable.get("modules")?.require(Int)?
  let lines = reachable.get("lines")?.require(Int)?
  let total_bytes = reachable.get("bytes")?.require(Int)?
  Ok(ManifestInfo(present: true, sha256: digest, modules:, lines:, bytes: total_bytes))
}

proc source_commit(root: Path) -> Str {
  let command = process.command_argv(
    "git", ["git", "rev-parse", "HEAD"], cwd: root, env: {XSH_MODULE_PATH: ""}, timeout: time.millis(5000),
  )
  match process.capture(command) {
    Ok(result) => {
      if result.status.exited() and (result.status.exit_code() ?? -1) == 0 {
        match result.stdout.utf8() {
          Ok(text) => text.trim(),
          Err(_) => "unknown",
        }
      } else {
        "unknown"
      }
    }
    Err(_) => "unknown",
  }
}

proc read_linux_sample(pid: Int) -> ProcSample {
  let smaps = match fp"/proc/{pid}/smaps_rollup".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  let status = match fp"/proc/{pid}/status".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  let pss = field_kb(smaps, "Pss:")
  let clean = field_kb(smaps, "Private_Clean:")
  let dirty = field_kb(smaps, "Private_Dirty:")
  let rss = field_kb(status, "VmRSS:")
  let hwm = field_kb(status, "VmHWM:")
  let private_kb = if clean >= 0 and dirty >= 0 { clean + dirty } else { -1 }
  ProcSample(pss_kb: pss, private_kb:, rss_kb: rss, hwm_kb: hwm)
}

proc read_darwin_sample(pid: Int) -> ProcSample {
  match process.stats(pid) {
    Ok(stats) => ProcSample(pss_kb: -1, private_kb: -1, rss_kb: stats.rss_kb, hwm_kb: -1),
    Err(_) => ProcSample(pss_kb: -1, private_kb: -1, rss_kb: -1, hwm_kb: -1),
  }
}

proc sample_process(pid: Int, linux: Bool) -> ProcSample {
  if linux { read_linux_sample(pid) } else { read_darwin_sample(pid) }
}

proc sample_valid(sample: ProcSample, linux: Bool) -> Bool {
  if linux { sample.pss_kb > 0 or sample.rss_kb > 0 } else { sample.rss_kb > 0 }
}

proc collect_samples(pid: Int, linux: Bool, count: Int, interval_ms: Int) -> List[ProcSample] {
  var samples: List[ProcSample] = []
  var index = 0
  while index < count {
    if index > 0 { sleep_ms(interval_ms) }
    let sample = sample_process(pid, linux)
    if sample_valid(sample, linux) { samples = [@samples, sample] }
    index += 1
  }
  samples
}

proc median_value(values: List[Int]) -> Int {
  if values.is_empty() { return 0 }
  let sorted = values |> sort()
  sorted[sorted.len() / 2]
}

proc process_alive(pid: Int) -> Bool {
  match process.stats(pid) {
    Ok(_) => true,
    Err(_) => false,
  }
}

proc terminate_process(pid: Int) {
  if pid <= 0 { return }
  match process.kill(pid, signal: "SIGTERM") {
    Ok(_) => (),
    Err(_) => (),
  }
  var attempts = 0
  while process_alive(pid) and attempts < 20 {
    sleep_ms(50)
    attempts += 1
  }
  if process_alive(pid) {
    match process.kill(pid, signal: "SIGKILL") {
      Ok(_) => (),
      Err(_) => (),
    }
  }
}

proc sample_owned_process(pid: Int, linux: Bool, settle_ms: Int, count: Int, interval_ms: Int) -> List[ProcSample] {
  defer { terminate_process(pid) }
  if settle_ms > 0 { sleep_ms(settle_ms) }
  collect_samples(pid, linux, count, interval_ms)
}

proc parse_throughput(receipt_path: Str, root: Path) -> ThroughputReport {
  if receipt_path.is_empty() {
    return ThroughputReport(
      receipt: "none", receipt_gate: "UNRUN", unpaced: "absent", workload: "", ratio: "", gate: "UNRUN",
      reason: "no-throughput-receipt-supplied",
    )
  }
  let path = absolute_path(root, receipt_path)
  let exists = match path.exists() {
    Ok(value) => value,
    Err(_) => false,
  }
  if !exists {
    return ThroughputReport(
      receipt: receipt_path, receipt_gate: "UNRUN", unpaced: "absent", workload: "", ratio: "", gate: "UNRUN",
      reason: "throughput-receipt-missing",
    )
  }
  let text = match path.read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  var receipt_gate = "UNRUN"
  var unpaced = "absent"
  var workload = ""
  var ratio = ""
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with("GATE direct_throughput=") {
      let status = line["GATE direct_throughput=".byte_len()..].fields().get(0) ?? "UNRUN"
      if status == "PASS" or status == "FAIL" { receipt_gate = status }
      let found_workload = token_value(line, "worst_workload")
      if !found_workload.is_empty() { workload = found_workload }
      let found_ratio = token_value(line, "worst_sink_ratio_percent")
      if !found_ratio.is_empty() { ratio = found_ratio }
    }
    if line.starts_with("measure ") {
      let measured_workload = token_value(line, "workload")
      if measured_workload.find("unpaced") != null or measured_workload.find("line-rate") != null {
        unpaced = "present"
      }
    }
    if line.starts_with("GATE direct_throughput_unpaced=") { unpaced = "present" }
  }
  var gate = "UNRUN"
  var reason = "no-direct-throughput-gate-line"
  if receipt_gate == "FAIL" {
    gate = "FAIL"
    reason = "receipt-gate-fail"
  } else if receipt_gate == "PASS" and unpaced == "present" {
    gate = "PASS"
    reason = "paced-and-unpaced-pass"
  } else if receipt_gate == "PASS" {
    gate = "UNRUN"
    reason = "paced-pass-only-unpaced-measurement-absent"
  }
  ThroughputReport(receipt: receipt_path, receipt_gate:, unpaced:, workload:, ratio:, gate:, reason:)
}

proc piece_line(piece: Piece) -> Str {
  f"size_component name={piece.name} path={piece.path} bytes={piece.bytes} sha256={piece.sha256}"
}

# --- CLI parsing ---
var mode = ""
var binary_text = ""
var runtime_text = ""
var adapter_text = ""
var assets: List[Str] = []
var target_label = "host"
var source_commit_override = ""
var pid_option = 0
var spawn_enabled = false
var spawn_args: List[Str] = []
var settle_ms = 1000
var sample_count = 3
var interval_ms = 1000
var memory_label = ""
var throughput_receipt = ""
var interpreted_baseline_bytes = RECORDED_INTERPRETED_CLOSURE_BYTES
var idle_script = DEFAULT_IDLE_SCRIPT
var out_path = ""

var arg_index = 0
while arg_index < args.len() {
  let option = args[arg_index]
  if option == "--mode" {
    mode = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--binary" {
    binary_text = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--runtime" {
    runtime_text = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--adapter" {
    adapter_text = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--asset" {
    assets = [@assets, need_value(args, arg_index, option)]
    arg_index += 2
  } else if option == "--target" {
    target_label = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--source-commit" {
    source_commit_override = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--pid" {
    pid_option = parse_int_option(option, need_value(args, arg_index, option))
    arg_index += 2
  } else if option == "--spawn" {
    spawn_enabled = true
    arg_index += 1
  } else if option == "--spawn-arg" {
    spawn_args = [@spawn_args, need_value(args, arg_index, option)]
    arg_index += 2
  } else if option == "--settle-ms" {
    settle_ms = parse_int_option(option, need_value(args, arg_index, option))
    arg_index += 2
  } else if option == "--samples" {
    sample_count = parse_int_option(option, need_value(args, arg_index, option))
    arg_index += 2
  } else if option == "--interval-ms" {
    interval_ms = parse_int_option(option, need_value(args, arg_index, option))
    arg_index += 2
  } else if option == "--memory-label" {
    memory_label = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--throughput-receipt" {
    throughput_receipt = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--interpreted-baseline-bytes" {
    interpreted_baseline_bytes = parse_int_option(option, need_value(args, arg_index, option))
    arg_index += 2
  } else if option == "--idle-script" {
    idle_script = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--out" {
    out_path = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--help" or option == "-h" {
    usage()
  } else {
    usage_error(f"unknown argument: {option}")
  }
}

if mode != "interpreted-baseline" and mode != "compiled-candidate" {
  usage_error("--mode must be interpreted-baseline or compiled-candidate")
}
if mode == "interpreted-baseline" {
  if !binary_text.is_empty() { usage_error("--binary is only valid for compiled-candidate") }
  if runtime_text.is_empty() {
    runtime_text = match process.which("xsh") {
      Ok(value) => value.display(),
      Err(_) => "",
    }
    if runtime_text.is_empty() { usage_error("--runtime PATH is required (xsh not found on PATH)") }
  }
  if memory_label.is_empty() { memory_label = "xsh_runtime_idle_loop" }
} else {
  if binary_text.is_empty() { usage_error("--binary PATH is required for compiled-candidate") }
  if !runtime_text.is_empty() { usage_error("--runtime is only valid for interpreted-baseline") }
  if !spawn_args.is_empty() and !spawn_enabled { usage_error("--spawn-arg requires --spawn") }
  if memory_label.is_empty() { memory_label = "compiled_xnet_daemon" }
}
if pid_option > 0 and spawn_enabled { usage_error("--pid and --spawn are mutually exclusive") }
if settle_ms < 0 { usage_error("--settle-ms must be non-negative") }
if sample_count < 1 { usage_error("--samples must be at least 1") }
if interval_ms < 0 { usage_error("--interval-ms must be non-negative") }

let root = fs.cwd()?
if !((root / "src").is_dir()?) { usage_error("run from the xnet repository root (src/ missing)") }

# --- host identity ---
var sysname = "unknown"
var kernel_release = "unknown"
var kernel_version = "unknown"
var machine = "unknown"
match system.uname() {
  Ok(value) => {
    sysname = value.sysname
    kernel_release = value.release
    kernel_version = value.version
    machine = value.machine
  }
  Err(_) => (),
}
let linux = sysname == "Linux"
let hostname = match system.hostname() {
  Ok(value) => value,
  Err(_) => "unknown",
}
let loadavg_text = match unix.load_average() {
  Ok(value) => f"{value.one.format(precision: 2)} {value.five.format(precision: 2)} {value.fifteen.format(precision: 2)}",
  Err(_) => "unknown",
}
let date_text = match time.format_ms(time.now(), format: "%Y-%m-%dT%H:%M:%SZ", utc: true) {
  Ok(value) => value,
  Err(_) => "unknown",
}
let commit = if source_commit_override.is_empty() { source_commit(root) } else { source_commit_override }
let manifest_info = read_manifest_info(root)?
let tree = src_tree(root)?

# --- size ---
var pieces: List[Piece] = []
if mode == "interpreted-baseline" {
  pieces = [@pieces, file_piece("xsh_runtime", absolute_path(root, runtime_text))?]
  pieces = [@pieces, Piece(name: "xnet_src_tree", path: f"src ({tree.files} .xsh files)", bytes: tree.bytes, sha256: "tree") ]
  if !adapter_text.is_empty() {
    pieces = [@pieces, file_piece("xnet_adapter", absolute_path(root, adapter_text))?]
  }
} else {
  pieces = [@pieces, file_piece("compiled_binary", absolute_path(root, binary_text))?]
  if !adapter_text.is_empty() {
    pieces = [@pieces, file_piece("xnet_adapter", absolute_path(root, adapter_text))?]
  }
}
var asset_index = 0
for asset in assets {
  asset_index += 1
  pieces = [@pieces, file_piece(f"asset_{asset_index}", absolute_path(root, asset))?]
}
var size_total = 0
for piece in pieces { size_total += piece.bytes }
let size_status = threshold_status(size_total, SIZE_TARGET_BYTES)
let size_gap = size_total - SIZE_TARGET_BYTES
let size_ratio_to_interpreted = size_total.float() / interpreted_baseline_bytes.float()

# --- idle memory ---
var pid = pid_option
var spawned = false
var spawn_command = ""
var memory_reason = ""
if pid > 0 {
  spawn_command = f"pid {pid} (existing process)"
} else if mode == "interpreted-baseline" {
  let runtime_path = absolute_path(root, runtime_text)
  let idle_path = absolute_path(root, idle_script)
  spawn_command = f"{runtime_path.display()} {idle_path.display()}"
  let command = process.command_argv(
    runtime_path, [runtime_path.display(), idle_path.display()], cwd: root,
    env: {XSH_MODULE_PATH: "", XSH_PREPARED_CACHE: "off"},
  )
  match process.spawn(command) {
    Ok(child) => {
      pid = child.pid
      spawned = true
    }
    Err(_) => { memory_reason = "spawn-failed" }
  }
} else if spawn_enabled {
  let binary_path = absolute_path(root, binary_text)
  var argv = [binary_path.display()]
  for spawn_arg in spawn_args { argv = [@argv, spawn_arg] }
  let spawn_joined = spawn_args.join(" ")
  spawn_command = if spawn_joined.is_empty() { binary_path.display() } else { f"{binary_path.display()} {spawn_joined}" }
  let command = process.command_argv(binary_path, argv, cwd: root, env: {XSH_MODULE_PATH: "", XSH_PREPARED_CACHE: "off"})
  match process.spawn(command) {
    Ok(child) => {
      pid = child.pid
      spawned = true
    }
    Err(_) => { memory_reason = "spawn-failed" }
  }
} else {
  memory_reason = "no-pid-or-spawn"
}

var memory_measured = false
var memory_metric = if linux { "Pss" } else { "RSS" }
var memory_method = if linux {
  "/proc/<pid>/smaps_rollup (Pss, Private_Clean, Private_Dirty) + /proc/<pid>/status (VmRSS, VmHWM)"
} else {
  "process.stats(pid) rss_kb (macOS reference; PSS unavailable)"
}
var memory_samples: List[Int] = []
var memory_rss_samples: List[Int] = []
var memory_private_samples: List[Int] = []
var memory_hwm_peak = 0
var sample_lines: List[Str] = []
if pid > 0 and memory_reason.is_empty() {
  let samples = if spawned {
    sample_owned_process(pid, linux, settle_ms, sample_count, interval_ms)
  } else {
    if settle_ms > 0 { sleep_ms(settle_ms) }
    collect_samples(pid, linux, sample_count, interval_ms)
  }
  if samples.is_empty() {
    memory_reason = "no-valid-samples"
  } else {
    memory_measured = true
    var sample_index = 0
    for sample in samples {
      sample_index += 1
      let primary_kb = if linux { sample.pss_kb } else { sample.rss_kb }
      memory_samples = [@memory_samples, primary_kb * 1024]
      if sample.rss_kb >= 0 { memory_rss_samples = [@memory_rss_samples, sample.rss_kb * 1024] }
      if sample.private_kb >= 0 { memory_private_samples = [@memory_private_samples, sample.private_kb * 1024] }
      if sample.hwm_kb * 1024 > memory_hwm_peak { memory_hwm_peak = sample.hwm_kb * 1024 }
      sample_lines = [@sample_lines, f"memory_sample index={sample_index} pss_kB={sample.pss_kb} private_kB={sample.private_kb} rss_kB={sample.rss_kb} hwm_kB={sample.hwm_kb}"]
    }
  }
}
let memory_median = median_value(memory_samples)
let memory_last = if memory_samples.is_empty() { 0 } else { memory_samples[-1] }
let memory_status = if memory_measured {
  threshold_status(memory_median, MEMORY_TARGET_BYTES)
} else {
  "UNRUN"
}
let memory_gap = memory_median - MEMORY_TARGET_BYTES

# --- direct throughput ---
let throughput = parse_throughput(throughput_receipt, root)

# --- gates ---
let size_gate = gate_from_status(size_status)
let memory_gate = gate_from_status(memory_status)
let overall = if size_gate == "PASS" and memory_gate == "PASS" and throughput.gate == "PASS" {
  "PASS"
} else if size_gate == "FAIL" or memory_gate == "FAIL" or throughput.gate == "FAIL" {
  "FAIL"
} else {
  "UNRUN"
}

# --- receipt ---
var lines: List[Str] = []
lines = [@lines, "== xnet N6-B-UNIT-002 native-compilation gate measurement =="]
lines = [@lines, "case=N6-B-UNIT-002"]
lines = [@lines, "qualification_claim=false"]
lines = [@lines, "measurement_only=true"]
lines = [@lines, f"date={date_text}"]
lines = [@lines, f"mode={mode}"]
lines = [@lines, f"target={target_label}"]
lines = [@lines, f"source_commit={commit}"]
lines = [@lines, f"host={hostname} sysname={sysname} kernel={kernel_release} machine={machine}"]
lines = [@lines, f"kernel_version={kernel_version}"]
lines = [@lines, f"loadavg={loadavg_text}"]
lines = [@lines, f"manifest={MANIFEST_PATH}"]
lines = [@lines, f"manifest_present={manifest_info.present}"]
lines = [@lines, f"manifest_sha256={manifest_info.sha256}"]
lines = [@lines, f"manifest_reachable_modules={manifest_info.modules} manifest_reachable_lines={manifest_info.lines} manifest_reachable_bytes={manifest_info.bytes}"]
lines = [@lines, f"src_tree_files={tree.files} src_tree_lines={tree.lines} src_tree_bytes={tree.bytes}"]
lines = [@lines, f"target_size_bytes={SIZE_TARGET_BYTES}"]
lines = [@lines, f"target_idle_memory_bytes={MEMORY_TARGET_BYTES}"]
lines = [@lines, f"target_throughput_percent={THROUGHPUT_TARGET_PERCENT}"]
lines = [@lines, f"interpreted_closure_reference_bytes={interpreted_baseline_bytes}"]
let size_note = if mode == "interpreted-baseline" and adapter_text.is_empty() {
  "recorded 52,277,612 B x86_64 interpreted closure includes the 20,398,240 B static xnet-adapter; pass --adapter PATH to count a separate adapter"
} else {
  "all supplied shipped pieces are counted; assets are listed individually"
}
lines = [@lines, "--- size ---"]
lines = [@lines, f"size_note={size_note}"]
for piece in pieces { lines = [@lines, piece_line(piece)] }
lines = [@lines, f"size_total_bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status}"]
lines = [@lines, f"size_vs_interpreted_bytes={interpreted_baseline_bytes} ratio_to_interpreted={size_ratio_to_interpreted.format(precision: 2)}x"]
lines = [@lines, f"target_compare kind=size bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status}"]
lines = [@lines, "--- idle memory ---"]
let memory_reason_text = if memory_reason.is_empty() { "none" } else { memory_reason }
let memory_note = if linux {
  "Linux primary metric is Pss from /proc/<pid>/smaps_rollup; Private_Clean+Private_Dirty and VmRSS/VmHWM are recorded; PSS splits pages shared with another process mapping the same executable inode, so measure the interpreted runtime from a distinct copy or --pid via a non-XSH driver"
} else {
  "macOS reference uses RSS via process.stats; Pss is Linux-only"
}
lines = [@lines, f"memory_measured={memory_measured} reason={memory_reason_text}"]
lines = [@lines, f"memory_metric={memory_metric} method={memory_method}"]
lines = [@lines, f"memory_note={memory_note}"]
lines = [@lines, f"memory_pid={pid} spawned={spawned} command={spawn_command}"]
lines = [@lines, "memory_spawn_env=XSH_MODULE_PATH= XSH_PREPARED_CACHE=off"]
lines = [@lines, f"settle_ms={settle_ms} samples_requested={sample_count} interval_ms={interval_ms}"]
for line in sample_lines { lines = [@lines, line] }
lines = [@lines, f"memory_samples_bytes={ints_csv(memory_samples)}"]
lines = [@lines, f"memory_rss_samples_bytes={ints_csv(memory_rss_samples)}"]
lines = [@lines, f"memory_private_samples_bytes={ints_csv(memory_private_samples)}"]
lines = [@lines, f"memory_hwm_peak_bytes={memory_hwm_peak}"]
lines = [@lines, f"memory_median_bytes={memory_median} memory_last_bytes={memory_last}"]
if memory_measured {
  lines = [@lines, f"target_compare process={memory_label} metric={memory_metric} bytes={memory_median} target_bytes={MEMORY_TARGET_BYTES} ratio_to_target={ratio_text(memory_median, MEMORY_TARGET_BYTES)} gap_bytes={memory_gap} status={memory_status} samples={memory_samples.len()}"]
} else {
  lines = [@lines, f"target_compare process={memory_label} metric={memory_metric} bytes=0 target_bytes={MEMORY_TARGET_BYTES} ratio_to_target=0.00x gap_bytes=0 status=UNRUN reason={memory_reason}"]
}
lines = [@lines, "--- direct throughput ---"]
lines = [@lines, f"throughput_receipt={throughput.receipt} receipt_gate={throughput.receipt_gate} unpaced_measurement={throughput.unpaced} worst_workload={throughput.workload} worst_sink_ratio_percent={throughput.ratio} status={throughput.gate} reason={throughput.reason}"]
lines = [@lines, f"target_compare kind=direct_throughput target_percent={THROUGHPUT_TARGET_PERCENT} status={throughput.gate} receipt_gate={throughput.receipt_gate} unpaced_measurement={throughput.unpaced}"]
lines = [@lines, "--- gates ---"]
lines = [@lines, f"GATE size={size_gate}"]
lines = [@lines, f"GATE idle_memory={memory_gate}"]
lines = [@lines, f"GATE direct_throughput={throughput.gate}"]
lines = [@lines, f"GATE native_compile={overall}"]
lines = [@lines, f"overall={overall}"]

let body = lines.join("\n") + "\n"
print $body
if !out_path.is_empty() {
  (absolute_path(root, out_path)).write_atomic(body)?
}
