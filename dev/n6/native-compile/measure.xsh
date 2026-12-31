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
##! Compiled-relay mode (`N6-B-UNIT-004`, docs/n6-qualification-workloads.md
##! section 1): `--mode compiled-relay --binary PATH` measures the compiled
##! relay server (`xnet-relay`):
##!
##!   - size: the supplied binary (plus optional --adapter/--asset pieces)
##!     against 2,097,152 B. The relay size gate is PROPOSED pending owner
##!     confirmation (docs/n6-qualification-workloads.md (e)): the receipt
##!     marks it `(proposed)` and never claims it frozen;
##!   - idle memory: same sampling as compiled-candidate. With --spawn the relay
##!     CLI arguments go in --spawn-arg (e.g. `--config relay.json
##!     [--stop-file PATH]`); the spawned relay is terminated after sampling;
##!   - relay throughput parsed from `--relay-throughput-receipt PATH`, a
##!     key=value summary with per adapter (c, xsh) keys
##!     relay_sustainable_mbps_loss1_{compiled,interpreted}_<adapter>,
##!     relay_saturation_mbps_{compiled,interpreted}_<adapter>,
##!     relay_cpu_ms_per_gib_{compiled,interpreted}_<adapter> and optional
##!     relay_total_cpu_ms_per_gib_{compiled,interpreted}_<adapter>. Gate:
##!     compiled sustainable Mbps at <=1% loss is >= the interpreted relay in
##!     the same session and > 0, compiled relay process CPU ms/GiB is below
##!     the interpreted relay, and when both optional total userspace CPU/GiB
##!     keys are present there is no total regression;
##!   - relay functional parity parsed from `--functional-receipt PATH`, a
##!     key=value summary: relay_functional_sections (netns sections run and
##!     passed with the compiled relay), relay_functional_failures (failure
##!     count), optional relay_functional_unrun and relay_functional_expected
##!     (partial coverage keeps the gate UNRUN) and
##!     relay_functional_relay_sha256 (checked against the candidate digest).
##!
##! Compiled-relay receipts emit `GATE relay_size` and `GATE size` (both
##! annotated proposed), `GATE idle_memory`, `GATE relay_throughput`,
##! `GATE relay_functional` and `GATE native_compile` (the conjunction of the
##! four, following compiled-candidate's convention).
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
##!   xsh dev/n6/native-compile/measure.xsh --mode compiled-relay \
##!       --binary PATH [--target LABEL] [--source-commit SHA] \
##!       [--pid N | --spawn [--spawn-arg VALUE]...] \
##!       [--relay-throughput-receipt PATH] [--functional-receipt PATH] \
##!       [--out PATH]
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
  eprint "  --mode interpreted-baseline|compiled-candidate|compiled-relay"
  eprint "  --runtime PATH          pinned XSH runtime (interpreted-baseline)"
  eprint "  --binary PATH           candidate compiled binary (compiled-candidate, compiled-relay)"
  eprint "  --adapter PATH          separate adapter binary to count in the closure"
  eprint "  --asset PATH            extra shipped asset (repeatable)"
  eprint "  --target LABEL          target label recorded in the receipt"
  eprint "  --source-commit SHA     xnet commit recorded in the receipt (default git HEAD)"
  eprint "  --pid N                 sample this running process"
  eprint "  --spawn                 spawn the runtime idle loop / candidate / relay to sample"
  eprint "  --spawn-arg VALUE       argument for the spawned compiled candidate/relay (repeatable)"
  eprint "  --settle-ms N           settle delay before sampling (default 1000)"
  eprint "  --samples N             samples to take (default 3)"
  eprint "  --interval-ms N         delay between samples (default 1000)"
  eprint "  --memory-label LABEL    process label in the memory row"
  eprint "  --throughput-receipt P  N5-style direct-throughput receipt to parse"
  eprint "  --relay-throughput-receipt P  relay throughput summary key=value (compiled-relay)"
  eprint "  --functional-receipt P  relay functional parity summary key=value (compiled-relay)"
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

type RelayTputRow = {
  adapter: Str,
  sustainable_compiled: Str,
  sustainable_interpreted: Str,
  sustainable_ratio: Str,
  saturation_compiled: Str,
  saturation_interpreted: Str,
  saturation_ratio: Str,
  cpu_compiled: Str,
  cpu_interpreted: Str,
  cpu_ratio: Str,
  total_cpu_compiled: Str,
  total_cpu_interpreted: Str,
  total_cpu_ratio: Str,
  complete: Bool,
  status: Str,
  detail: Str,
}

type RelayThroughputReport = {
  receipt: Str,
  session: Str,
  rows: List[RelayTputRow],
  missing: Str,
  gate: Str,
  reason: Str,
}

type RelayFunctionalReport = {
  receipt: Str,
  sections: Str,
  sections_count: Int,
  failures: Str,
  unrun: Str,
  expected_missing: Str,
  relay_sha256: Str,
  relay_sha256_match: Str,
  gate: Str,
  reason: Str,
}

type XshIdentity = {path: Str, sha256: Str}

proc kv_value(text: Str, key: Str) -> Str {
  var found = ""
  let marker = key + "="
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with(marker) {
      found = line[marker.byte_len()..line.byte_len()].trim()
    }
  }
  found
}

proc parse_metric(text: Str) -> Float {
  if text.is_empty() { return -1.0 }
  match text.parse_float() {
    Ok(value) => value,
    Err(_) => -1.0,
  }
}

proc ratio_text_or_na(numerator: Float, denominator: Float) -> Str {
  if numerator < 0.0 or denominator < 0.0 { return "n/a" }
  if denominator <= 0.0 {
    if numerator > 0.0 { "inf" } else { "n/a" }
  } else {
    (numerator / denominator).format(precision: 3)
  }
}

proc text_or_absent(value: Str) -> Str {
  if value.is_empty() { "absent" } else { value }
}

proc trim_items(text: Str) -> List[Str] {
  var items: List[Str] = []
  for part in text.split(",") {
    let item = part.trim()
    if !item.is_empty() { items = [@items, item] }
  }
  items
}

proc relay_throughput_row(text: Str, adapter: Str) -> RelayTputRow {
  let sus_c_text = kv_value(text, f"relay_sustainable_mbps_loss1_compiled_{adapter}")
  let sus_i_text = kv_value(text, f"relay_sustainable_mbps_loss1_interpreted_{adapter}")
  let sat_c_text = kv_value(text, f"relay_saturation_mbps_compiled_{adapter}")
  let sat_i_text = kv_value(text, f"relay_saturation_mbps_interpreted_{adapter}")
  let cpu_c_text = kv_value(text, f"relay_cpu_ms_per_gib_compiled_{adapter}")
  let cpu_i_text = kv_value(text, f"relay_cpu_ms_per_gib_interpreted_{adapter}")
  let total_c_text = kv_value(text, f"relay_total_cpu_ms_per_gib_compiled_{adapter}")
  let total_i_text = kv_value(text, f"relay_total_cpu_ms_per_gib_interpreted_{adapter}")
  let sus_c = parse_metric(sus_c_text)
  let sus_i = parse_metric(sus_i_text)
  let sat_c = parse_metric(sat_c_text)
  let sat_i = parse_metric(sat_i_text)
  let cpu_c = parse_metric(cpu_c_text)
  let cpu_i = parse_metric(cpu_i_text)
  let total_c = parse_metric(total_c_text)
  let total_i = parse_metric(total_i_text)
  var missing: List[Str] = []
  if sus_c < 0.0 { missing = [@missing, f"relay_sustainable_mbps_loss1_compiled_{adapter}"] }
  if sus_i < 0.0 { missing = [@missing, f"relay_sustainable_mbps_loss1_interpreted_{adapter}"] }
  if sat_c < 0.0 { missing = [@missing, f"relay_saturation_mbps_compiled_{adapter}"] }
  if sat_i < 0.0 { missing = [@missing, f"relay_saturation_mbps_interpreted_{adapter}"] }
  if cpu_c < 0.0 { missing = [@missing, f"relay_cpu_ms_per_gib_compiled_{adapter}"] }
  if cpu_i < 0.0 { missing = [@missing, f"relay_cpu_ms_per_gib_interpreted_{adapter}"] }
  let sus_ratio = ratio_text_or_na(sus_c, sus_i)
  let sat_ratio = ratio_text_or_na(sat_c, sat_i)
  let cpu_ratio = ratio_text_or_na(cpu_c, cpu_i)
  let total_ratio = ratio_text_or_na(total_c, total_i)
  if !missing.is_empty() {
    return RelayTputRow(
      adapter:, sustainable_compiled: text_or_absent(sus_c_text), sustainable_interpreted: text_or_absent(sus_i_text),
      sustainable_ratio: sus_ratio, saturation_compiled: text_or_absent(sat_c_text),
      saturation_interpreted: text_or_absent(sat_i_text), saturation_ratio: sat_ratio,
      cpu_compiled: text_or_absent(cpu_c_text), cpu_interpreted: text_or_absent(cpu_i_text),
      cpu_ratio:, total_cpu_compiled: text_or_absent(total_c_text),
      total_cpu_interpreted: text_or_absent(total_i_text), total_cpu_ratio: total_ratio,
      complete: false, status: "UNRUN", detail: "missing-keys:" + missing.join(","),
    )
  }
  let sustainable_ok = sus_c > 0.0 and sus_c >= sus_i
  let cpu_ok = cpu_c > 0.0 and cpu_c < cpu_i
  var total_ok = true
  var total_ratio_final = "not-compared"
  if total_c >= 0.0 and total_i >= 0.0 {
    total_ratio_final = total_ratio
    total_ok = total_c <= total_i
  }
  var detail = "sustainable-and-relay-cpu-and-total-userspace-cpu-ok"
  if !sustainable_ok {
    detail = if sus_c <= 0.0 { "compiled-sustainable-none-tested-or-invalid" } else { "compiled-sustainable-below-interpreted" }
  } else if !cpu_ok {
    detail = if cpu_c <= 0.0 { "compiled-relay-cpu-unmeasured-or-invalid" } else { "compiled-relay-cpu-not-below-interpreted" }
  } else if !total_ok {
    detail = "total-userspace-cpu-regression"
  }
  let status = if sustainable_ok and cpu_ok and total_ok { "PASS" } else { "FAIL" }
  RelayTputRow(
    adapter:, sustainable_compiled: sus_c_text, sustainable_interpreted: sus_i_text,
    sustainable_ratio: sus_ratio, saturation_compiled: sat_c_text,
    saturation_interpreted: sat_i_text, saturation_ratio: sat_ratio,
    cpu_compiled: cpu_c_text, cpu_interpreted: cpu_i_text, cpu_ratio:,
    total_cpu_compiled: text_or_absent(total_c_text), total_cpu_interpreted: text_or_absent(total_i_text),
    total_cpu_ratio: total_ratio_final, complete: true, status:, detail:,
  )
}

proc parse_relay_throughput(receipt_path: Str, root: Path) -> RelayThroughputReport {
  if receipt_path.is_empty() {
    return RelayThroughputReport(receipt: "none", session: "absent", rows: [], missing: "", gate: "UNRUN", reason: "no-relay-throughput-receipt-supplied")
  }
  let path = absolute_path(root, receipt_path)
  let exists = match path.exists() {
    Ok(value) => value,
    Err(_) => false,
  }
  if !exists {
    return RelayThroughputReport(receipt: receipt_path, session: "absent", rows: [], missing: "", gate: "UNRUN", reason: "throughput-receipt-missing")
  }
  let text = match path.read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  let session = text_or_absent(kv_value(text, "session"))
  var rows: List[RelayTputRow] = []
  for adapter in ["c", "xsh"] {
    rows = [@rows, relay_throughput_row(text, adapter)]
  }
  var all_complete = true
  var any_fail = false
  var missing_parts: List[Str] = []
  for row in rows {
    if !row.complete {
      all_complete = false
      missing_parts = [@missing_parts, row.detail]
    }
    if row.status == "FAIL" { any_fail = true }
  }
  var gate = "PASS"
  var reason = "sustainable-and-relay-cpu-pass"
  if any_fail {
    gate = "FAIL"
    reason = "comparison-failed"
  } else if !all_complete {
    gate = "UNRUN"
    reason = "missing-keys"
  }
  RelayThroughputReport(receipt: receipt_path, session:, rows:, missing: missing_parts.join(";"), gate:, reason:)
}

proc parse_relay_functional(receipt_path: Str, root: Path, binary_sha: Str) -> RelayFunctionalReport {
  if receipt_path.is_empty() {
    return RelayFunctionalReport(receipt: "none", sections: "absent", sections_count: 0, failures: "absent", unrun: "absent", expected_missing: "absent", relay_sha256: "absent", relay_sha256_match: "absent", gate: "UNRUN", reason: "no-functional-receipt-supplied")
  }
  let path = absolute_path(root, receipt_path)
  let exists = match path.exists() {
    Ok(value) => value,
    Err(_) => false,
  }
  if !exists {
    return RelayFunctionalReport(receipt: receipt_path, sections: "absent", sections_count: 0, failures: "absent", unrun: "absent", expected_missing: "absent", relay_sha256: "absent", relay_sha256_match: "absent", gate: "UNRUN", reason: "functional-receipt-missing")
  }
  let text = match path.read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  let sections_text = kv_value(text, "relay_functional_sections")
  let failures_text = kv_value(text, "relay_functional_failures")
  let unrun_text = kv_value(text, "relay_functional_unrun")
  let expected_text = kv_value(text, "relay_functional_expected")
  let sha_text = kv_value(text, "relay_functional_relay_sha256")
  let sections = trim_items(sections_text)
  let failures = failures_text.parse_int() ?? -1
  let unrun_items = trim_items(unrun_text)
  var missing_expected: List[Str] = []
  if !expected_text.trim().is_empty() {
    for item in trim_items(expected_text) {
      var present = false
      for section in sections {
        if section == item { present = true }
      }
      if !present { missing_expected = [@missing_expected, item] }
    }
  }
  var sha_match = "absent"
  if !sha_text.is_empty() {
    sha_match = if sha_text == binary_sha { "true" } else { "false" }
  }
  var gate = "PASS"
  var reason = "sections-passed"
  if sections.len() == 0 or failures < 0 {
    gate = "UNRUN"
    reason = "missing-keys"
  } else if failures > 0 {
    gate = "FAIL"
    reason = "failures-recorded"
  } else if sha_match == "false" {
    gate = "FAIL"
    reason = "relay-sha256-mismatch"
  } else if unrun_items.len() > 0 or missing_expected.len() > 0 {
    gate = "UNRUN"
    reason = "partial-coverage"
  }
  RelayFunctionalReport(
    receipt: receipt_path,
    sections: text_or_absent(sections_text),
    sections_count: sections.len(),
    failures: text_or_absent(failures_text),
    unrun: text_or_absent(unrun_text),
    expected_missing: if missing_expected.is_empty() { "absent" } else { missing_expected.join(",") },
    relay_sha256: text_or_absent(sha_text),
    relay_sha256_match: sha_match,
    gate:, reason:,
  )
}

proc xsh_identity() -> XshIdentity {
  var path_text = ""
  if let Ok(explicit) = e"XNET_XSH_BIN" {
    if !explicit.is_empty() { path_text = explicit }
  }
  if path_text.is_empty() {
    match fp"/proc/self/exe".readlink() {
      Ok(value) => { path_text = value.display() },
      Err(_) => (),
    }
  }
  if path_text.is_empty() {
    match process.which("xsh") {
      Ok(value) => { path_text = value.display() },
      Err(_) => (),
    }
  }
  if path_text.is_empty() {
    return XshIdentity(path: "unknown", sha256: "unknown")
  }
  let digest = match hash.sha256(fp"{path_text}") {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  XshIdentity(path: path_text, sha256: digest)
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
var relay_throughput_receipt = ""
var functional_receipt = ""
var interpreted_baseline_bytes = RECORDED_INTERPRETED_CLOSURE_BYTES
var interpreted_baseline_bytes_set = false
var idle_script = DEFAULT_IDLE_SCRIPT
var idle_script_set = false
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
  } else if option == "--relay-throughput-receipt" {
    relay_throughput_receipt = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--functional-receipt" {
    functional_receipt = need_value(args, arg_index, option)
    arg_index += 2
  } else if option == "--interpreted-baseline-bytes" {
    interpreted_baseline_bytes = parse_int_option(option, need_value(args, arg_index, option))
    interpreted_baseline_bytes_set = true
    arg_index += 2
  } else if option == "--idle-script" {
    idle_script = need_value(args, arg_index, option)
    idle_script_set = true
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

if mode != "interpreted-baseline" and mode != "compiled-candidate" and mode != "compiled-relay" {
  usage_error("--mode must be interpreted-baseline, compiled-candidate or compiled-relay")
}
if mode != "compiled-relay" {
  if !relay_throughput_receipt.is_empty() { usage_error("--relay-throughput-receipt is only valid for compiled-relay") }
  if !functional_receipt.is_empty() { usage_error("--functional-receipt is only valid for compiled-relay") }
}
if mode == "interpreted-baseline" {
  if !binary_text.is_empty() { usage_error("--binary is not valid for interpreted-baseline") }
  if runtime_text.is_empty() {
    runtime_text = match process.which("xsh") {
      Ok(value) => value.display(),
      Err(_) => "",
    }
    if runtime_text.is_empty() { usage_error("--runtime PATH is required (xsh not found on PATH)") }
  }
  if memory_label.is_empty() { memory_label = "xsh_runtime_idle_loop" }
} else if mode == "compiled-candidate" {
  if binary_text.is_empty() { usage_error("--binary PATH is required for compiled-candidate") }
  if !runtime_text.is_empty() { usage_error("--runtime is only valid for interpreted-baseline") }
  if !spawn_args.is_empty() and !spawn_enabled { usage_error("--spawn-arg requires --spawn") }
  if memory_label.is_empty() { memory_label = "compiled_xnet_daemon" }
} else {
  if binary_text.is_empty() { usage_error("--binary PATH is required for compiled-relay") }
  if !runtime_text.is_empty() { usage_error("--runtime is only valid for interpreted-baseline") }
  if !throughput_receipt.is_empty() { usage_error("--throughput-receipt is only valid for interpreted-baseline and compiled-candidate") }
  if idle_script_set { usage_error("--idle-script is only valid for interpreted-baseline") }
  if interpreted_baseline_bytes_set { usage_error("--interpreted-baseline-bytes is only valid for interpreted-baseline and compiled-candidate") }
  if !spawn_args.is_empty() and !spawn_enabled { usage_error("--spawn-arg requires --spawn") }
  if memory_label.is_empty() { memory_label = "compiled_xnet_relay" }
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
let xsh_info = xsh_identity()

# --- size ---
var pieces: List[Piece] = []
var binary_sha = "absent"
var binary_bytes = -1
var binary_path_text = "absent"
if mode == "interpreted-baseline" {
  pieces = [@pieces, file_piece("xsh_runtime", absolute_path(root, runtime_text))?]
  pieces = [@pieces, Piece(name: "xnet_src_tree", path: f"src ({tree.files} .xsh files)", bytes: tree.bytes, sha256: "tree") ]
  if !adapter_text.is_empty() {
    pieces = [@pieces, file_piece("xnet_adapter", absolute_path(root, adapter_text))?]
  }
} else {
  let binary_piece_name = if mode == "compiled-relay" { "compiled_relay_binary" } else { "compiled_binary" }
  let binary_piece = file_piece(binary_piece_name, absolute_path(root, binary_text))?
  binary_sha = binary_piece.sha256
  binary_bytes = binary_piece.bytes
  binary_path_text = binary_piece.path
  pieces = [@pieces, binary_piece]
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

# --- relay throughput and functional parity (compiled-relay) ---
var relay_throughput = RelayThroughputReport(receipt: "not-applicable", session: "absent", rows: [], missing: "", gate: "UNRUN", reason: "not-compiled-relay-mode")
var relay_functional = RelayFunctionalReport(receipt: "not-applicable", sections: "absent", sections_count: 0, failures: "absent", unrun: "absent", expected_missing: "absent", relay_sha256: "absent", relay_sha256_match: "absent", gate: "UNRUN", reason: "not-compiled-relay-mode")
if mode == "compiled-relay" {
  relay_throughput = parse_relay_throughput(relay_throughput_receipt, root)
  relay_functional = parse_relay_functional(functional_receipt, root, binary_sha)
}

# --- gates ---
let size_gate = gate_from_status(size_status)
let memory_gate = gate_from_status(memory_status)
var overall = "UNRUN"
if mode == "compiled-relay" {
  if size_gate == "PASS" and memory_gate == "PASS" and relay_throughput.gate == "PASS" and relay_functional.gate == "PASS" {
    overall = "PASS"
  } else if size_gate == "FAIL" or memory_gate == "FAIL" or relay_throughput.gate == "FAIL" or relay_functional.gate == "FAIL" {
    overall = "FAIL"
  }
} else {
  if size_gate == "PASS" and memory_gate == "PASS" and throughput.gate == "PASS" {
    overall = "PASS"
  } else if size_gate == "FAIL" or memory_gate == "FAIL" or throughput.gate == "FAIL" {
    overall = "FAIL"
  }
}

# --- receipt ---
var lines: List[Str] = []
let receipt_title = if mode == "compiled-relay" { "== xnet N6-B-UNIT-004 compiled relay qualification gate measurement ==" } else { "== xnet N6-B-UNIT-002 native-compilation gate measurement ==" }
let receipt_case = if mode == "compiled-relay" { "N6-B-UNIT-004" } else { "N6-B-UNIT-002" }
lines = [@lines, receipt_title]
lines = [@lines, f"case={receipt_case}"]
lines = [@lines, "qualification_claim=false"]
lines = [@lines, "measurement_only=true"]
lines = [@lines, f"date={date_text}"]
lines = [@lines, f"mode={mode}"]
if mode == "compiled-relay" {
  lines = [@lines, f"binary={binary_path_text}"]
  lines = [@lines, f"binary_sha256={binary_sha} binary_bytes={binary_bytes}"]
  lines = [@lines, f"xsh_runtime={xsh_info.path} xsh_sha256={xsh_info.sha256}"]
}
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
if mode != "compiled-relay" {
  lines = [@lines, f"target_throughput_percent={THROUGHPUT_TARGET_PERCENT}"]
  lines = [@lines, f"interpreted_closure_reference_bytes={interpreted_baseline_bytes}"]
}
let size_note = if mode == "interpreted-baseline" and adapter_text.is_empty() {
  "recorded 52,277,612 B x86_64 interpreted closure includes the 20,398,240 B static xnet-adapter; pass --adapter PATH to count a separate adapter"
} else if mode == "compiled-relay" {
  "compiled relay binary against the PROPOSED 2,097,152 B relay size target (docs/n6-qualification-workloads.md (e)); this relay size gate is not frozen pending owner confirmation; all supplied pieces are counted"
} else {
  "all supplied shipped pieces are counted; assets are listed individually"
}
lines = [@lines, "--- size ---"]
lines = [@lines, f"size_note={size_note}"]
if mode == "compiled-relay" {
  lines = [@lines, "gate_size_note=GATE relay_size and GATE size are the PROPOSED relay binary size gate against 2097152 B (docs/n6-qualification-workloads.md (e)); never frozen; their PASS/FAIL/UNRUN states compare against the proposal only"]
}
for piece in pieces { lines = [@lines, piece_line(piece)] }
lines = [@lines, f"size_total_bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status}"]
if mode == "compiled-relay" {
  lines = [@lines, "relay_interpreted_size_reference=unrecorded (no standalone interpreted relay executable; the interpreted relay runs under the pinned xsh runtime)"]
  lines = [@lines, f"target_compare kind=relay_size bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status} proposed=true"]
  lines = [@lines, f"target_compare kind=size bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status} proposed=true"]
} else {
  lines = [@lines, f"size_vs_interpreted_bytes={interpreted_baseline_bytes} ratio_to_interpreted={size_ratio_to_interpreted.format(precision: 2)}x"]
  lines = [@lines, f"target_compare kind=size bytes={size_total} target_bytes={SIZE_TARGET_BYTES} ratio_to_target={ratio_text(size_total, SIZE_TARGET_BYTES)} gap_bytes={size_gap} status={size_status}"]
}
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
if mode == "compiled-relay" {
  lines = [@lines, "--- relay throughput ---"]
  lines = [@lines, f"relay_throughput_receipt={relay_throughput.receipt} session={relay_throughput.session}"]
  let relay_missing_text = if relay_throughput.missing.is_empty() { "none" } else { relay_throughput.missing }
  lines = [@lines, f"relay_throughput_gate={relay_throughput.gate} reason={relay_throughput.reason} missing={relay_missing_text}"]
  lines = [@lines, "relay_throughput_note=per adapter c and xsh: GATE relay_throughput requires compiled sustainable Mbps at <=1% loss >= interpreted same-session (and > 0), compiled relay process CPU ms/GiB below interpreted, and no total userspace CPU ms/GiB regression when both optional totals are present; missing keys stay UNRUN"]
  for row in relay_throughput.rows {
    lines = [@lines, f"target_compare kind=relay_throughput adapter={row.adapter} sustainable_mbps_loss1_compiled={row.sustainable_compiled} sustainable_mbps_loss1_interpreted={row.sustainable_interpreted} sustainable_ratio={row.sustainable_ratio} saturation_mbps_compiled={row.saturation_compiled} saturation_mbps_interpreted={row.saturation_interpreted} saturation_ratio={row.saturation_ratio} relay_cpu_ms_per_gib_compiled={row.cpu_compiled} relay_cpu_ms_per_gib_interpreted={row.cpu_interpreted} relay_cpu_ratio={row.cpu_ratio} total_userspace_cpu_ms_per_gib_compiled={row.total_cpu_compiled} total_userspace_cpu_ms_per_gib_interpreted={row.total_cpu_interpreted} total_userspace_cpu_ratio={row.total_cpu_ratio} status={row.status} detail={row.detail}"]
  }
  lines = [@lines, "--- relay functional ---"]
  lines = [@lines, f"relay_functional_receipt={relay_functional.receipt} sections={relay_functional.sections} sections_count={relay_functional.sections_count} failures={relay_functional.failures} unrun={relay_functional.unrun} expected_missing={relay_functional.expected_missing} relay_sha256={relay_functional.relay_sha256} relay_sha256_match={relay_functional.relay_sha256_match}"]
  lines = [@lines, f"relay_functional_gate={relay_functional.gate} reason={relay_functional.reason}"]
  lines = [@lines, f"target_compare kind=relay_functional status={relay_functional.gate} failures={relay_functional.failures} sections={relay_functional.sections_count} unrun={relay_functional.unrun}"]
  lines = [@lines, "relay_functional_note=GATE relay_functional requires relay_functional_sections non-empty, relay_functional_failures=0, no relay_functional_unrun or missing relay_functional_expected sections, and a matching relay_functional_relay_sha256 when present; unrun coverage stays UNRUN"]
  lines = [@lines, "--- gates ---"]
  lines = [@lines, f"GATE relay_size={size_gate} (proposed; relay size target 2097152 B not frozen)"]
  lines = [@lines, f"GATE size={size_gate} (proposed; same comparison as relay_size; not frozen)"]
  lines = [@lines, f"GATE idle_memory={memory_gate}"]
  lines = [@lines, f"GATE relay_throughput={relay_throughput.gate}"]
  lines = [@lines, f"GATE relay_functional={relay_functional.gate}"]
  lines = [@lines, f"GATE native_compile={overall}"]
  lines = [@lines, f"overall={overall}"]
} else {
  lines = [@lines, "--- direct throughput ---"]
  lines = [@lines, f"throughput_receipt={throughput.receipt} receipt_gate={throughput.receipt_gate} unpaced_measurement={throughput.unpaced} worst_workload={throughput.workload} worst_sink_ratio_percent={throughput.ratio} status={throughput.gate} reason={throughput.reason}"]
  lines = [@lines, f"target_compare kind=direct_throughput target_percent={THROUGHPUT_TARGET_PERCENT} status={throughput.gate} receipt_gate={throughput.receipt_gate} unpaced_measurement={throughput.unpaced}"]
  lines = [@lines, "--- gates ---"]
  lines = [@lines, f"GATE size={size_gate}"]
  lines = [@lines, f"GATE idle_memory={memory_gate}"]
  lines = [@lines, f"GATE direct_throughput={throughput.gate}"]
  lines = [@lines, f"GATE native_compile={overall}"]
  lines = [@lines, f"overall={overall}"]
}

let body = lines.join("\n") + "\n"
print $body
if !out_path.is_empty() {
  (absolute_path(root, out_path)).write_atomic(body)?
}
