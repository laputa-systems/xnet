##! Converts `xsht-native-profile/1` sampler documents written by the compiled
##! hybrid XSH adapter into a profile-weighted per-function table and an
##! `xsht-profile/1`-shaped sites document for `native-lex coverage`.
##!
##! The adapter process writes one document per device when
##! `XNET_XSH_ADAPTER_PROFILE_DIR` names a directory (the agent passes
##! `XSH_NATIVE_PROFILE` to the compiled child). Each function row carries the
##! compiled/interpreted flag, entry calls, exclusive and inclusive samples,
##! allocation and copy-on-write counters, and the native/interpreted boundary
##! calls recorded at its sites; samples are converted to nanoseconds with the
##! recorded sampling period (`1e9 / rate_hz`) exactly as `xsht profile` does.
##!
##! Usage:
##!   xsh dev/n6/native-compile/adapter-profile.xsh --profile RAW [--profile RAW ...]
##!     --out-sites FILE [--out-table FILE] [--out-json FILE] [--top N]
##!
##! --out-sites is the `sites[]` document that `native-lex coverage` reads with
##! --profile; it matches functions by definition span. --out-table also writes
##! the full ranked per-function table. Exit status 0 on success, 2 on invalid
##! usage or unreadable input.

use json

const PROFILE_FORMAT = "xsht-native-profile/1"
const SITES_FORMAT = "xsht-profile/1"

type FunctionDef = {
  index: Int,
  name: Str,
  kind: Str,
  file: Str,
  line: Int,
  start: Int,
  end: Int,
  has_definition: Bool,
  compiled: Bool,
}

type FunctionRow = {
  index: Int,
  name: Str,
  kind: Str,
  file: Str,
  line: Int,
  start: Int,
  end: Int,
  has_definition: Bool,
  compiled: Bool,
  calls: Int,
  samples: Int,
  inclusive: Int,
  alloc_count: Int,
  alloc_bytes: Int,
  cow_events: Int,
  boundary_calls: Int,
  boundary_ns: Int,
}

type BoundaryRow = {
  kind: Str,
  function: Int,
  name: Str,
  file: Str,
  start: Int,
  end: Int,
  calls: Int,
  ns: Int,
}

type Options = {
  profiles: List[Str],
  out_sites: Str,
  out_table: Str,
  out_json: Str,
  top: Int,
}

proc usage() -> Unit {
  eprint "usage: xsh dev/n6/native-compile/adapter-profile.xsh --profile RAW [--profile RAW ...] --out-sites FILE [--out-table FILE] [--out-json FILE] [--top N]"
  exit 2
}

proc die(message: Str) {
  eprint f"adapter-profile: {message}"
  exit 2
}

proc map_of(value: Any) -> Map[Any] {
  value.require(Map[Any]) ?? {}
}

proc list_of(value: Any) -> List[Any] {
  value.require(List[Any]) ?? []
}

proc int_of(value: Any, fallback: Int) -> Int {
  match value.require(Int) {
    Ok(found) => found
    Err(_) => fallback
  }
}

proc str_of(value: Any, fallback: Str) -> Str {
  match value.require(Str) {
    Ok(found) => found
    Err(_) => fallback
  }
}

proc bool_of(value: Any, fallback: Bool) -> Bool {
  match value.require(Bool) {
    Ok(found) => found
    Err(_) => fallback
  }
}

proc load_json(path_text: Str) -> Any {
  let text = match fp"{path_text}".read_text() {
    Ok(value) => value
    Err(problem) => {
      die(f"cannot read {path_text}: {problem.message}")
      ""
    }
  }
  match json.decode(text) {
    Ok(value) => value
    Err(problem) => {
      die(f"cannot decode {path_text}: {problem.message}")
      ""
    }
  }
}

proc parse_options(values: List[Str]) -> Options {
  var profiles: List[Str] = []
  var out_sites = ""
  var out_table = ""
  var out_json = ""
  var top = 40
  var index = 0
  while index < values.len() {
    let option = values[index]
    if option == "--profile" and index + 1 < values.len() {
      profiles = [@profiles, values[index + 1]]
      index += 2
    } else if option == "--out-sites" and index + 1 < values.len() {
      out_sites = values[index + 1]
      index += 2
    } else if option == "--out-table" and index + 1 < values.len() {
      out_table = values[index + 1]
      index += 2
    } else if option == "--out-json" and index + 1 < values.len() {
      out_json = values[index + 1]
      index += 2
    } else if option == "--top" and index + 1 < values.len() {
      top = values[index + 1].parse_int() ?? top
      index += 2
    } else if option == "--help" or option == "-h" {
      usage()
    } else {
      die(f"unknown argument: {option}")
    }
  }
  if profiles.is_empty() or out_sites.is_empty() { usage() }

  Options(profiles:, out_sites:, out_table:, out_json:, top:)
}

proc zeros(count: Int) -> List[Int] {
  var values: List[Int] = []
  var index = 0
  while index < count {
    values = [@values, 0]
    index += 1
  }
  values
}

proc xsh_index(token: Str) -> Int {
  if !token.starts_with("xsh:") { return -1 }
  token[4..token.byte_len()].parse_int() ?? -1
}

proc add_at(values: List[Int], position: Int, amount: Int) -> List[Int] {
  var out: List[Int] = []
  var index = 0
  while index < values.len() {
    if index == position {
      out = [@out, values[index] + amount]
    } else {
      out = [@out, values[index]]
    }
    index += 1
  }
  out
}

proc main() {
  let options = parse_options(args)
  var defs: List[FunctionDef] = []
  var calls: List[Int] = []
  var samples: List[Int] = []
  var inclusive: List[Int] = []
  var alloc_counts: List[Int] = []
  var alloc_bytes: List[Int] = []
  var cow_events: List[Int] = []
  var boundary_calls: List[Int] = []
  var boundary_ns: List[Int] = []
  var boundary_map: Map[BoundaryRow] = {}
  var total_samples = 0
  var total_dropped = 0
  var total_unattributed = 0
  var mode_text = ""
  var rate_hz = 0
  var attached = 0
  for profile_path in options.profiles {
    let root = map_of(load_json(profile_path))
    let format_text = str_of(json.get(root, ["format"], ""), "")
    if format_text != PROFILE_FORMAT {
      die(f"{profile_path}: unsupported format {format_text}")
    }
    let profile_mode = str_of(json.get(root, ["mode"], ""), "")
    let profile_rate = int_of(json.get(root, ["rate_hz"], 0), 0)
    if profile_rate <= 0 or profile_rate > 10000 {
      die(f"{profile_path}: invalid sampling rate {profile_rate}")
    }
    if mode_text.is_empty() {
      mode_text = profile_mode
      rate_hz = profile_rate
    } else if mode_text != profile_mode or rate_hz != profile_rate {
      die(f"{profile_path}: mode {profile_mode} at {profile_rate} Hz disagrees with {mode_text} at {rate_hz} Hz")
    }
    let profile_samples = int_of(json.get(root, ["samples"], 0), 0)
    total_samples += profile_samples
    total_dropped += int_of(json.get(root, ["dropped"], 0), 0)
    let functions_raw = list_of(json.get(root, ["functions"], []))
    if defs.is_empty() {
      var position = 0
      for entry in functions_raw {
        let item = map_of(entry)
        let index = int_of(json.get(item, ["index"], position), position)
        if index != position { die(f"{profile_path}: function index {index} out of order at {position}") }
        defs = [@defs, FunctionDef(
          index: index,
          name: str_of(json.get(item, ["name"], ""), ""),
          kind: str_of(json.get(item, ["kind"], ""), ""),
          file: str_of(json.get(item, ["file"], ""), ""),
          line: int_of(json.get(item, ["line"], 0), 0),
          start: int_of(json.get(item, ["start"], 0), 0),
          end: int_of(json.get(item, ["end"], 0), 0),
          has_definition: bool_of(json.get(item, ["has_definition"], false), false),
          compiled: bool_of(json.get(item, ["compiled"], false), false),
        )]
        position += 1
      }
      let count = defs.len()
      calls = zeros(count)
      samples = zeros(count)
      inclusive = zeros(count)
      alloc_counts = zeros(count)
      alloc_bytes = zeros(count)
      cow_events = zeros(count)
      boundary_calls = zeros(count)
      boundary_ns = zeros(count)
    } else if functions_raw.len() != defs.len() {
      die(f"{profile_path}: function table has {functions_raw.len()} entries, expected {defs.len()}")
    }
    var entry_position = 0
    for entry in functions_raw {
      let item = map_of(entry)
      let index = int_of(json.get(item, ["index"], entry_position), entry_position)
      let count = int_of(json.get(item, ["calls"], 0), 0)
      calls = add_at(calls, index, count)
      if str_of(json.get(item, ["name"], ""), "") != defs[index].name {
        die(f"{profile_path}: function {index} name changed")
      }
      entry_position += 1
    }
    var profile_unattributed = profile_samples
    for entry in list_of(json.get(root, ["stacks"], [])) {
      let stack = map_of(entry)
      let count = int_of(json.get(stack, ["count"], 0), 0)
      if count <= 0 { continue }
      var chain: List[Int] = []
      let leaf = json.get(stack, ["leaf"], null)
      if leaf is Str {
        let token = str_of(leaf, "")
        let leaf_index = xsh_index(token)
        if leaf_index >= 0 and leaf_index < defs.len() { chain = [@chain, leaf_index] }
      }
      for frame_value in list_of(json.get(stack, ["frames"], [])) {
        let frame_index = xsh_index(str_of(frame_value, ""))
        if frame_index >= 0 and frame_index < defs.len() {
          var seen = false
          for existing in chain {
            if existing == frame_index { seen = true }
          }
          if !seen { chain = [@chain, frame_index] }
        }
      }
      if chain.is_empty() { continue }
      profile_unattributed -= count
      let leaf_index = chain[0]
      samples = add_at(samples, leaf_index, count)
      for member in chain {
        inclusive = add_at(inclusive, member, count)
      }
    }
    total_unattributed += profile_unattributed
    let allocations = map_of(json.get(root, ["allocations"], null))
    for entry in list_of(json.get(allocations, ["by_function"], [])) {
      let item = map_of(entry)
      let index = int_of(json.get(item, ["index"], -1), -1)
      if index < 0 or index >= defs.len() { continue }
      alloc_counts = add_at(alloc_counts, index, int_of(json.get(item, ["alloc_count"], 0), 0))
      alloc_bytes = add_at(alloc_bytes, index, int_of(json.get(item, ["alloc_bytes"], 0), 0))
    }
    let cow = map_of(json.get(root, ["cow"], null))
    for entry in list_of(json.get(cow, ["by_function"], [])) {
      let item = map_of(entry)
      let index = int_of(json.get(item, ["index"], -1), -1)
      if index < 0 or index >= defs.len() { continue }
      cow_events = add_at(cow_events, index, int_of(json.get(item, ["events"], 0), 0))
    }
    for entry in list_of(json.get(root, ["boundaries"], [])) {
      let item = map_of(entry)
      let kind = str_of(json.get(item, ["kind"], ""), "")
      let function = int_of(json.get(item, ["function"], -1), -1)
      if function < 0 or function >= defs.len() { continue }
      let file = str_of(json.get(item, ["file"], ""), "")
      let start = int_of(json.get(item, ["start"], 0), 0)
      let end = int_of(json.get(item, ["end"], 0), 0)
      let calls_count = int_of(json.get(item, ["calls"], 0), 0)
      let ns = int_of(json.get(item, ["ns"], 0), 0)
      boundary_calls = add_at(boundary_calls, function, calls_count)
      boundary_ns = add_at(boundary_ns, function, ns)
      let key = f"{kind}|{function}|{file}|{start}|{end}"
      if key in boundary_map {
        let old = boundary_map[key]
        boundary_map[key] = BoundaryRow(kind: old.kind, function: old.function, name: old.name, file: old.file, start: old.start, end: old.end, calls: old.calls + calls_count, ns: old.ns + ns)
      } else {
        boundary_map[key] = BoundaryRow(kind:, function:, name: defs[function].name, file:, start:, end:, calls: calls_count, ns:)
      }
    }
    attached += 1
  }
  let period_ns = 1000000000 / rate_hz
  var rows: List[FunctionRow] = []
  var compiled_functions = 0
  var compiled_samples = 0
  var attributed_samples = 0
  for def in defs {
    let row = FunctionRow(
      index: def.index, name: def.name, kind: def.kind, file: def.file, line: def.line,
      start: def.start, end: def.end, has_definition: def.has_definition, compiled: def.compiled,
      calls: calls[def.index], samples: samples[def.index], inclusive: inclusive[def.index],
      alloc_count: alloc_counts[def.index], alloc_bytes: alloc_bytes[def.index],
      cow_events: cow_events[def.index], boundary_calls: boundary_calls[def.index],
      boundary_ns: boundary_ns[def.index],
    )
    rows = [@rows, row]
    if def.compiled { compiled_functions += 1 }
    attributed_samples += row.samples
    if def.compiled { compiled_samples += row.samples }
  }
  let ranked = rows |> sort-by(desc: true) .samples
  var boundaries: List[BoundaryRow] = []
  for key in boundary_map.keys() {
    boundaries = [@boundaries, boundary_map[f"{key}"]]
  }
  let ranked_boundaries = boundaries |> sort-by(desc: true) .ns

  # `xsht-profile/1`-shaped sites for native-lex coverage.
  var sites: List[Any] = []
  for row in rows {
    var span: Any = null
    if row.has_definition and !row.file.is_empty() {
      span = {file: row.file, start: row.start, end: row.end}
    }
    sites = [@sites, {
      kind: row.kind, name: row.name, file: row.file, line: row.line,
      definition_span: span, call_site_span: null, calls: row.calls,
      scalar_plan_calls: 0, inclusive_ns: row.inclusive * period_ns,
      exclusive_ns: row.samples * period_ns, blocked_ns: 0,
      alloc_count: row.alloc_count, alloc_bytes: row.alloc_bytes,
      samples: row.samples, inclusive_samples: row.inclusive,
    }]
  }
  let sites_doc = {
    format: SITES_FORMAT,
    execution_status: 0,
    complete: total_dropped == 0 and total_samples > 0,
    completeness: {mode: "sampling", dropped: total_dropped, omitted_path_calls: 0, overhead_ns_per_hook: 0},
    sites: sites,
  }
  let sites_text = match json.encode(sites_doc, pretty: true) {
    Ok(text) => text
    Err(problem) => {
      die(f"cannot encode sites: {problem.message}")
      ""
    }
  }
  match fp"{options.out_sites}".write(sites_text + "\n", mode: 0o644) {
    Ok(_) => ()
    Err(problem) => die(f"cannot write {options.out_sites}: {problem.message}")
  }

  let compiled_share = if attributed_samples > 0 { 100.0 * compiled_samples.float() / attributed_samples.float() } else { 0.0 }
  let share_text = compiled_share.format_number("f", precision: 2) ?? f"{compiled_share}"
  var table = ""
  table += f"profile: files={attached} mode={mode_text} rate_hz={rate_hz} period_ns={period_ns}\n"
  table += f"profile: samples={total_samples} attributed={attributed_samples} unattributed={total_unattributed} dropped={total_dropped}\n"
  table += f"profile: functions={defs.len()} compiled_functions={compiled_functions} interpreted_functions={defs.len() - compiled_functions}\n"
  table += f"profile: compiled_share_of_attributed_samples={share_text}% compiled_samples={compiled_samples} interpreted_samples={attributed_samples - compiled_samples}\n"
  table += "columns: compiled samples share_percent calls alloc_bytes boundary_calls boundary_ns kind line name file\n"
  var rank = 0
  for row in ranked {
    if rank >= options.top and row.samples == 0 { break }
    let share = if attributed_samples > 0 { 100.0 * row.samples.float() / attributed_samples.float() } else { 0.0 }
    let share_row = share.format_number("f", precision: 2) ?? f"{share}"
    let mark = if row.compiled { "compiled" } else { "interpreted" }
    table += f"{mark} samples={row.samples} share={share_row}% calls={row.calls} alloc_bytes={row.alloc_bytes} boundary_calls={row.boundary_calls} boundary_ns={row.boundary_ns} kind={row.kind} line={row.line} name={row.name} file={row.file}\n"
    rank += 1
  }
  table += "boundary sites by wall time:\n"
  for boundary in ranked_boundaries {
    let mark = if boundary.kind == "interpreted" { "native->interpreted" } else { "interpreted->native" }
    table += f"{mark} calls={boundary.calls} ns={boundary.ns} function={boundary.function} name={boundary.name} file={boundary.file} start={boundary.start} end={boundary.end}\n"
  }
  if !options.out_table.is_empty() {
    match fp"{options.out_table}".write(table, mode: 0o644) {
      Ok(_) => ()
      Err(problem) => die(f"cannot write {options.out_table}: {problem.message}")
    }
  }
  if !options.out_json.is_empty() {
    let report = {
      format: "xnet-adapter-profile-summary/1",
      profiles: options.profiles,
      mode: mode_text,
      rate_hz: rate_hz,
      period_ns: period_ns,
      samples: total_samples,
      attributed_samples: attributed_samples,
      unattributed_samples: total_unattributed,
      dropped: total_dropped,
      functions: defs.len(),
      compiled_functions: compiled_functions,
      interpreted_functions: defs.len() - compiled_functions,
      compiled_samples: compiled_samples,
      interpreted_samples: attributed_samples - compiled_samples,
      compiled_share_of_attributed_samples: compiled_share / 100.0,
      rows: ranked |> map { |row| {
        name: row.name, kind: row.kind, compiled: row.compiled, samples: row.samples,
        calls: row.calls, alloc_bytes: row.alloc_bytes, boundary_calls: row.boundary_calls,
        boundary_ns: row.boundary_ns, line: row.line, file: row.file,
      } },
      boundaries: ranked_boundaries |> map { |boundary| {
        kind: boundary.kind, function: boundary.function, name: boundary.name,
        file: boundary.file, start: boundary.start, end: boundary.end,
        calls: boundary.calls, ns: boundary.ns,
      } },
    }
    let encoded = match json.encode(report, pretty: true) {
      Ok(text) => text
      Err(problem) => {
        die(f"cannot encode report: {problem.message}")
        ""
      }
    }
    match fp"{options.out_json}".write(encoded + "\n", mode: 0o644) {
      Ok(_) => ()
      Err(problem) => die(f"cannot write {options.out_json}: {problem.message}")
    }
  }
  print $table
}

main()
exit 0
