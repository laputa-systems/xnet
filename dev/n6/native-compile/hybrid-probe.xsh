##! M0b step-2 measurement-only probe for N6-B-UNIT-002: runs the XSH
##! `native-lex package [--hybrid]` experiment over the reachable-closure
##! entrypoints in closure.json and reports compiled/interpreted/boundary
##! counts per entrypoint, deduplicated union totals, per-module counts over
##! the reachable closure, shared functions (present in >= 2 entrypoints) and
##! the refusal construct histogram. It is measurement-only: no compiled
##! artifact, link, runtime size or performance claim.
##!
##! Usage (run from the repository root):
##!   xsh dev/n6/native-compile/hybrid-probe.xsh --native-lex PATH [--out DIR]
##!
##! --out defaults to .work/tmp/m0-probe; outputs go to DIR/out/<entry>-hybrid
##! and DIR/out/<entry>-strict, raw stdout/stderr to DIR/logs/. Exit status:
##! 0 probe completed (nonzero package exit is reported as data), 1 parser /
##! consistency mismatch, 2 invalid usage or missing input.

use fs
use hash
use json
use process
use time

const MANIFEST_PATH = "dev/n6/native-compile/closure.json"
const DEFAULT_OUT = ".work/tmp/m0-probe"
const PACKAGE_TIMEOUT_MS = 300000
const STDLIB_PREFIX = "<xsh-stdlib:"

type Options = {native_lex: Str, out: Str}
type ManifestInfo = {entrypoints: List[Str], reachable: List[Str]}
type RunLog = {rc: Int, stdout: Str, stderr: Str}
type BoundaryConst = {id: Int, count: Int}
type PackageScan = {names: List[Str], boundaries: List[Int]}
type FnOccurrence = {name: Str, entry: Str, compiled: Bool, construct: Str, boundaries: Int}
type ParsedRun = {
  rc: Int,
  compiled: Int,
  total: Int,
  interpreted: Int,
  boundary_sites: Int,
  boundary_functions: Int,
  error: Str,
  occurrences: List[FnOccurrence],
}
type FnAgg = {
  name: Str,
  entries: Int,
  compiled: Int,
  interpreted: Int,
  construct: Str,
  boundaries: Int,
  conflicts: Int,
}
type ModuleRow = {
  path: Str,
  seen: Int,
  compiled: Int,
  interpreted: Int,
  shared: Int,
  boundary_sites: Int,
  boundary_functions: Int,
}
type HistRow = {construct: Str, count: Int}

proc parse_args(values: List[Str]) -> Result[Options, Error] {
  var native_lex_text = ""
  var out_text = DEFAULT_OUT
  var index = 0
  while index < values.len() {
    let option = values[index]
    if option == "--native-lex" {
      if index + 1 >= values.len() { fail "--native-lex requires a value" }
      native_lex_text = values[index + 1]
      index += 2
    } else if option == "--out" {
      if index + 1 >= values.len() { fail "--out requires a value" }
      out_text = values[index + 1]
      index += 2
    } else {
      fail f"unknown argument: {option}"
    }
  }
  if native_lex_text == "" { fail "--native-lex PATH is required" }
  Ok(Options(native_lex: native_lex_text, out: out_text))
}

proc absolute_path(root: Path, text: Str) -> Path {
  if text.starts_with("/") { fp"{text}" } else { root / text }
}

pure contains_str(items: List[Str], value: Str) -> Bool {
  items |> any { . == value }
}

pure unique_sorted(items: List[Str]) -> List[Str] {
  items |> unique-by { . } |> sort()
}

pure oneline(text: Str) -> Str {
  let trimmed = text.trim()
  if trimmed == "" { "none" } else { trimmed.split("\n").join(" ") }
}

pure strip_root(text: Str, root_prefix: Str) -> Str {
  if root_prefix == "" { return text }
  var out = ""
  var rest = text
  while true {
    let at = rest.find(root_prefix) ?? -1
    if at < 0 { return out + rest }
    out = out + rest[0..at]
    rest = rest[at + root_prefix.byte_len()..]
  }
  out
}

pure slug_for(entry: Str) -> Str {
  let joined = entry.split("/").join("-")
  if joined.ends_with(".xsh") { joined[0..joined.byte_len() - 4] } else { joined }
}

pure normalize_name(name: Str, entry: Str, root_prefix: Str) -> Str {
  if root_prefix != "" and name.starts_with(root_prefix) {
    return name[root_prefix.byte_len()..name.byte_len()]
  }
  if name.starts_with("/") or name.starts_with("<") { return name }
  entry + "." + name
}

pure module_of(name: Str) -> Str {
  if name.starts_with(STDLIB_PREFIX) {
    let close = name.find(">") ?? -1
    if close >= 0 { return name[0..close + 1] }
  }
  let at = name.find(".xsh.") ?? -1
  if at >= 0 { return name[0..at + 4] }
  name
}

pure split_constructs(text: Str) -> List[Str] {
  var parts: List[Str] = []
  var current = ""
  var depth = 0
  var index = 0
  while index < text.byte_len() {
    let ch = text[index..index + 1]
    if ch == "(" or ch == "[" or ch == "{" {
      depth += 1
      current = current + ch
    } else if ch == ")" or ch == "]" or ch == "}" {
      depth -= 1
      current = current + ch
    } else if ch == "," and depth == 0 and index + 1 < text.byte_len() and text[index + 1..index + 2] == " " {
      if current.trim() != "" { parts = [@parts, current.trim()] }
      current = ""
      index += 1
    } else {
      current = current + ch
    }
    index += 1
  }
  if current.trim() != "" { parts = [@parts, current.trim()] }
  parts
}

proc load_manifest(root: Path) -> Result[ManifestInfo, Error] {
  let value = json.read(root / MANIFEST_PATH)?
  let map = value.require(Map[Any])?
  let entrypoints = map.get("entrypoints")?.require(List[Str])?
  let rows = map.get("reachable_modules")?.require(List[Map[Any]])?
  var reachable: List[Str] = []
  for row in rows { reachable = [@reachable, row.get("path")?.require(Str)?] }
  Ok(ManifestInfo(entrypoints:, reachable:))
}

proc run_package(native_lex: Path, root: Path, entry: Str, out_dir: Path, hybrid: Bool) -> Result[RunLog, Error] {
  out_dir.mkdir(parents: true)?
  let env = { XSH_MODULE_PATH: f"{root.display()}/src:{root.display()}" }
  let argv = if hybrid {
    [native_lex.display(), "package", "--hybrid", entry, out_dir.display()]
  } else {
    [native_lex.display(), "package", entry, out_dir.display()]
  }
  let command = process.command_argv(
    native_lex.display(), argv, cwd: root, env: env, timeout: time.millis(PACKAGE_TIMEOUT_MS),
  )
  let result = process.capture(command)?
  let rc = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
  let stdout = result.stdout.utf8()?
  let stderr = result.stderr.utf8()?
  Ok(RunLog(rc:, stdout:, stderr:))
}

pure parse_compiled_rs(text: Str, entry: Str, root_prefix: Str) -> PackageScan {
  let lines = text.split("\n")
  var consts: List[BoundaryConst] = []
  var current_id = -1
  var names: List[Str] = []
  var boundaries: List[Int] = []
  for raw in lines {
    let line = raw.trim()
    if line.starts_with("const BOUNDARIES_") {
      let rest = line["const BOUNDARIES_".byte_len()..]
      let colon = rest.find(":") ?? -1
      if colon > 0 {
        let id = rest[0..colon].parse_int() ?? -1
        current_id = id
        consts = [@consts, BoundaryConst(id:, count: 0)]
      }
    } else if current_id >= 0 and line == "];" {
      current_id = -1
    } else if current_id >= 0 and line.starts_with("Boundary {") {
      var next: List[BoundaryConst] = []
      for item in consts {
        if item.id == current_id {
          next = [@next, BoundaryConst(id: item.id, count: item.count + 1)]
        } else {
          next = [@next, item]
        }
      }
      consts = next
    } else if line.starts_with("Native { index: ") {
      let name_marker = "name: \""
      let name_start = line.find(name_marker) ?? -1
      if name_start >= 0 {
        let rest = line[name_start + name_marker.byte_len()..]
        let name_end = rest.find("\"") ?? -1
        if name_end >= 0 {
          names = [@names, normalize_name(rest[0..name_end], entry, root_prefix)]
        }
      }
      let boundary_marker = "boundaries: "
      let boundary_start = line.find(boundary_marker) ?? -1
      if boundary_start >= 0 {
        let rest = line[boundary_start + boundary_marker.byte_len()..]
        let space = rest.find(" ") ?? rest.byte_len()
        let token = rest[0..space]
        if token.starts_with("BOUNDARIES_") {
          let id = token["BOUNDARIES_".byte_len()..].parse_int() ?? -1
          var count = 0
          for item in consts {
            if item.id == id { count = item.count }
          }
          boundaries = [@boundaries, count]
        } else {
          boundaries = [@boundaries, 0]
        }
      }
    }
  }
  PackageScan(names:, boundaries:)
}

proc parse_run(log: RunLog, entry: Str, root_prefix: Str, out_dir: Path, hybrid: Bool) -> Result[ParsedRun, Error] {
  let error_text = oneline(strip_root(log.stderr, root_prefix))
  if log.rc != 0 {
    return Ok(ParsedRun(
      rc: log.rc, compiled: -1, total: -1, interpreted: -1,
      boundary_sites: -1, boundary_functions: -1, error: error_text, occurrences: [],
    ))
  }
  var compiled = -1
  var total = -1
  var printed_sites = 0
  var printed_functions = 0
  var interpreted_lines: List[Str] = []
  for raw in log.stdout.split("\n") {
    let line = raw.trim()
    if line.starts_with("interpreted: ") {
      interpreted_lines = [@interpreted_lines, line["interpreted: ".byte_len()..]]
    } else if line.starts_with("compiled: ") {
      let fields = line.fields()
      if fields.len() >= 5 {
        compiled = fields[1].parse_int() ?? -1
        total = fields[3].parse_int() ?? -1
      }
    } else if line.starts_with("boundaries: ") {
      let fields = line.fields()
      if fields.len() >= 6 {
        printed_sites = fields[1].parse_int() ?? -1
        printed_functions = fields[4].parse_int() ?? -1
      }
    } else if line != "" {
      fail f"{entry}: unrecognized package output line: {line}"
    }
  }
  if compiled < 0 or total < 0 { fail f"{entry}: missing compiled line in package output" }
  if compiled + interpreted_lines.len() != total {
    fail f"{entry}: compiled {compiled} + interpreted {interpreted_lines.len()} != total {total}"
  }
  let compiled_rs = (out_dir / "compiled.rs").read_text()?
  let scan = parse_compiled_rs(compiled_rs, entry, root_prefix)
  if scan.names.len() != compiled {
    fail f"{entry}: compiled.rs lists {scan.names.len()} functions, output says {compiled}"
  }
  var occurrences: List[FnOccurrence] = []
  var index = 0
  while index < scan.names.len() {
    occurrences = [@occurrences, FnOccurrence(
      name: scan.names[index], entry:, compiled: true, construct: "", boundaries: scan.boundaries[index],
    )]
    index += 1
  }
  var sites = 0
  var boundary_functions = 0
  if hybrid {
    for count in scan.boundaries {
      sites += count
      if count > 0 { boundary_functions += 1 }
    }
    if sites != printed_sites or boundary_functions != printed_functions {
      fail f"{entry}: compiled.rs boundaries {sites}/{boundary_functions} != output {printed_sites}/{printed_functions}"
    }
  } else {
    sites = 0
    boundary_functions = 0
  }
  for raw in interpreted_lines {
    let sep = raw.find(": ") ?? -1
    let name = if sep >= 0 { raw[0..sep] } else { raw }
    let construct = if sep >= 0 { strip_root(raw[sep + 2..], root_prefix) } else { "" }
    occurrences = [@occurrences, FnOccurrence(
      name: normalize_name(name, entry, root_prefix), entry:, compiled: false, construct:, boundaries: 0,
    )]
  }
  var seen: List[Str] = []
  for occ in occurrences {
    if contains_str(seen, occ.name) { fail f"{entry}: duplicate function {occ.name}" }
    seen = [@seen, occ.name]
  }
  Ok(ParsedRun(
    rc: log.rc, compiled:, total:, interpreted: interpreted_lines.len(),
    boundary_sites: sites, boundary_functions:, error: error_text, occurrences:,
  ))
}

proc aggregate(occs: List[FnOccurrence]) -> List[FnAgg] {
  let sorted = occs |> sort-by .name
  var aggs: List[FnAgg] = []
  var index = 0
  while index < sorted.len() {
    let name = sorted[index].name
    var entries: List[Str] = []
    var compiled = 0
    var interpreted = 0
    var construct = ""
    var boundaries = 0
    var conflicts = 0
    while index < sorted.len() and sorted[index].name == name {
      let occ = sorted[index]
      if !contains_str(entries, occ.entry) { entries = [@entries, occ.entry] }
      if occ.compiled {
        compiled += 1
        if compiled == 1 {
          boundaries = occ.boundaries
        } else if occ.boundaries != boundaries {
          conflicts += 1
        }
      } else {
        interpreted += 1
        if interpreted == 1 {
          construct = occ.construct
        } else if occ.construct != construct {
          conflicts += 1
        }
      }
      index += 1
    }
    aggs = [@aggs, FnAgg(
      name:, entries: entries.len(), compiled:, interpreted:, construct:, boundaries:, conflicts:,
    )]
  }
  aggs
}

proc module_row(path: Str, aggs: List[FnAgg]) -> ModuleRow {
  var seen = 0
  var compiled = 0
  var interpreted = 0
  var shared = 0
  var boundary_sites = 0
  var boundary_functions = 0
  for agg in aggs {
    if module_of(agg.name) == path {
      seen += 1
      if agg.compiled > 0 {
        compiled += 1
        boundary_sites += agg.boundaries
        if agg.boundaries > 0 { boundary_functions += 1 }
      }
      if agg.interpreted > 0 { interpreted += 1 }
      if agg.entries >= 2 { shared += 1 }
    }
  }
  ModuleRow(path:, seen:, compiled:, interpreted:, shared:, boundary_sites:, boundary_functions:)
}

proc bump_hist(rows: List[HistRow], construct: Str) -> List[HistRow] {
  var found = false
  var next: List[HistRow] = []
  for row in rows {
    if row.construct == construct {
      found = true
      next = [@next, HistRow(construct:, count: row.count + 1)]
    } else {
      next = [@next, row]
    }
  }
  if !found { next = [@next, HistRow(construct:, count: 1)] }
  next
}

# --- arguments ---
let options = match parse_args(args) {
  Ok(value) => value,
  Err(problem) => {
    eprint f"hybrid-probe: {problem.message}"
    exit 2
  }
}

let root = fs.cwd()?
if !((root / "src").is_dir()?) {
  eprint "hybrid-probe: run from the xnet repository root (src/ missing)"
  exit 2
}
let native_lex = absolute_path(root, options.native_lex)
let out_root = absolute_path(root, options.out)
let manifest = load_manifest(root)?
let root_prefix = root.display() + "/"
let logs_dir = out_root / "logs"
logs_dir.mkdir(parents: true)?
let native_meta = match fs.stat(native_lex, follow_symlinks: true) {
  Ok(value) => value,
  Err(problem) => {
    eprint f"hybrid-probe: native-lex: {problem.message}"
    exit 2
  }
}
if native_meta.kind != "file" {
  eprint f"hybrid-probe: native-lex is not a regular file: {native_lex.display()}"
  exit 2
}
let native_digest = hash.sha256(native_lex)?.hex()

print "== N6-B-UNIT-002 M0b hybrid probe (measurement only) =="
print f"manifest={MANIFEST_PATH}"
print f"native_lex={native_lex.display()} bytes={native_meta.size} sha256={native_digest}"
print f"entrypoints={manifest.entrypoints.len()} reachable_modules={manifest.reachable.len()}"

var union_occurrences: List[FnOccurrence] = []
for entry in manifest.entrypoints {
  let slug = slug_for(entry)
  let hybrid_dir = out_root / "out" / (slug + "-hybrid")
  let strict_dir = out_root / "out" / (slug + "-strict")
  let hybrid_log = run_package(native_lex, root, entry, hybrid_dir, true)?
  let strict_log = run_package(native_lex, root, entry, strict_dir, false)?
  (logs_dir / (slug + ".hybrid.log")).write_atomic(strip_root(hybrid_log.stdout, root_prefix))?
  (logs_dir / (slug + ".hybrid.err")).write_atomic(strip_root(hybrid_log.stderr, root_prefix))?
  (logs_dir / (slug + ".strict.log")).write_atomic(strip_root(strict_log.stdout, root_prefix))?
  (logs_dir / (slug + ".strict.err")).write_atomic(strip_root(strict_log.stderr, root_prefix))?
  let hybrid = parse_run(hybrid_log, entry, root_prefix, hybrid_dir, true)?
  let strict = parse_run(strict_log, entry, root_prefix, strict_dir, false)?
  for occ in hybrid.occurrences { union_occurrences = [@union_occurrences, occ] }
  let strict_interp_text = if strict.interpreted >= 0 { f"{strict.interpreted}" } else { "na" }
  print f"entry {entry} hybrid_rc={hybrid.rc} hybrid_compiled={hybrid.compiled} hybrid_total={hybrid.total} hybrid_interpreted={hybrid.interpreted} hybrid_boundary_sites={hybrid.boundary_sites} hybrid_boundary_functions={hybrid.boundary_functions} hybrid_error={hybrid.error} strict_rc={strict.rc} strict_compiled={strict.compiled} strict_total={strict.total} strict_interpreted={strict_interp_text} strict_error={strict.error}"
}

let aggs = aggregate(union_occurrences)
var total_compiled = 0
var total_interpreted = 0
var total_shared = 0
var shared_all = 0
var mixed_status = 0
var boundary_sites_union = 0
var boundary_functions_union = 0
var conflicts = 0
var closure_compiled = 0
var closure_interpreted = 0
var stdlib_seen = 0
var stdlib_interpreted = 0
for agg in aggs {
  if agg.conflicts > 0 { conflicts += 1 }
  if agg.compiled > 0 and agg.interpreted > 0 { mixed_status += 1 }
  if agg.compiled > 0 {
    total_compiled += 1
    boundary_sites_union += agg.boundaries
    if agg.boundaries > 0 { boundary_functions_union += 1 }
  }
  if agg.interpreted > 0 { total_interpreted += 1 }
  if agg.entries >= 2 { total_shared += 1 }
  if agg.entries == manifest.entrypoints.len() { shared_all += 1 }
  if agg.name.starts_with(STDLIB_PREFIX) {
    stdlib_seen += 1
    if agg.interpreted > 0 { stdlib_interpreted += 1 }
  } else if agg.compiled > 0 {
    closure_compiled += 1
  } else if agg.interpreted > 0 {
    closure_interpreted += 1
  }
}
print "--- union ---"
print f"union_seen={aggs.len()} compiled={total_compiled} interpreted={total_interpreted} mixed_status={mixed_status} boundary_conflicts={conflicts}"
print f"union_closure seen={closure_compiled + closure_interpreted} compiled={closure_compiled} interpreted={closure_interpreted} stdlib_seen={stdlib_seen} stdlib_interpreted={stdlib_interpreted}"
print f"union_shared functions_in_2plus_entrypoints={total_shared} in_all_entrypoints={shared_all}"
print f"union_boundaries sites={boundary_sites_union} functions={boundary_functions_union}"
var entry_count = 1
while entry_count <= manifest.entrypoints.len() {
  var count = 0
  for agg in aggs { if agg.entries == entry_count { count += 1 } }
  print f"entrypoint_membership functions_in_entrypoints={entry_count} count={count}"
  entry_count += 1
}

print "--- modules ---"
for path in manifest.reachable {
  let row = module_row(path, aggs)
  print f"module {row.path} seen={row.seen} compiled={row.compiled} interpreted={row.interpreted} shared={row.shared} boundary_sites={row.boundary_sites} boundary_functions={row.boundary_functions}"
}
var seen_modules: List[Str] = []
for agg in aggs {
  let module = module_of(agg.name)
  if !contains_str(seen_modules, module) { seen_modules = [@seen_modules, module] }
}
for module in seen_modules |> sort() {
  if !contains_str(manifest.reachable, module) {
    let row = module_row(module, aggs)
    print f"module {row.path} seen={row.seen} compiled={row.compiled} interpreted={row.interpreted} shared={row.shared} boundary_sites={row.boundary_sites} boundary_functions={row.boundary_functions}"
  }
}

print "--- refusal constructs ---"
var hist: List[HistRow] = []
for agg in aggs {
  if agg.interpreted > 0 and agg.construct != "" {
    for part in unique_sorted(split_constructs(agg.construct)) { hist = bump_hist(hist, part) }
  }
}
let sorted_hist = hist |> sort-by { |row| row.construct } |> sort-by(desc: true) { |row| row.count }
for row in sorted_hist {
  print f"refusal_count={row.count} construct={row.construct}"
}
