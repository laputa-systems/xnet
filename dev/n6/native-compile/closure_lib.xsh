##! Reachable-use closure walk and deterministic manifest codec for xnet's XSH
##! native-compilation input (case N6-B-UNIT-002).
##!
##! Entry scripts: `closure.xsh` (generator named in the manifest) and
##! `closure-check.xsh` (reference checker expected by XSH-733); both delegate
##! here so the reachable-set walk and `--check`/`--write` behavior have one
##! implementation.

use bytes
use fs
use hash

const DEFAULT_ENTRIES = [
  "src/node/daemon.xsh",
  "src/node/agent.xsh",
  "src/node/node.xsh",
  "src/path/agent.xsh",
  "src/control/controller.xsh",
  "src/relay/relay.xsh",
  "src/adapter/loop.xsh",
]

# Default entrypoints that may be absent while another lane lands them; absence
# is recorded in the manifest instead of failing the default run.
const PENDING_ENTRIES = ["src/node/daemon.xsh"]

const MANIFEST_PATH = "dev/n6/native-compile/closure.json"

# Receiver methods that mark a capability XSH modules do not show by name: TLS
# is reached only through connection methods, and Path methods perform fs
# operations without importing `fs`.
const METHOD_CALLS = [
  "accept",
  "chmod",
  "connect",
  "exists",
  "listen",
  "metadata",
  "mkdir",
  "read_bytes",
  "read_text",
  "recv",
  "recv_from",
  "rename",
  "send",
  "send_to",
  "shutdown",
  "tls_accept",
  "tls_connect",
  "write",
  "write_atomic",
]

type ModuleFile = {path: Str, size: Int}
type Import = {name: Str, alias: Str}
type SourceModule = {path: Str, lines: Int, bytes: Int, imports: List[Import], text: Str}
type ModuleRow = {path: Str, lines: Int, bytes: Int}
type Capability = {name: Str, used_by: List[Str], symbols: List[Str]}
type MethodCall = {name: Str, used_by: List[Str]}
type Totals = {modules: Int, lines: Int, bytes: Int}
type ManifestTotals = {reachable: Totals, unreachable: Totals, all: Totals}
type AdapterRetirement = {
  replacement: Str,
  linux_x86_64_adapter_bytes: Int,
  linux_aarch64_adapter_bytes: Int,
  expected_linux_closure_reduction_bytes: Int,
  macos_adapter: Str,
  status: Str,
}
type Manifest = {
  schema_version: Int,
  generator: Str,
  entrypoints: List[Str],
  pending_entrypoints: List[Str],
  reachable_modules: List[ModuleRow],
  unreachable_modules: List[ModuleRow],
  xsh_modules: List[Capability],
  xsh_method_calls: List[MethodCall],
  totals: ManifestTotals,
  adapter_retirement: AdapterRetirement,
}

proc usage_error(message: Str) {
  eprint f"closure: {message}"
  exit 2
}

pure unique_sorted(items: List[Str]) -> List[Str] {
  items |> unique-by { . } |> sort()
}

pure contains_str(items: List[Str], value: Str) -> Bool {
  items |> any { . == value }
}

pure count_lines(text: Str) -> Int {
  let parts = text.split("\n")
  if text.ends_with("\n") { parts.len() - 1 } else { parts.len() }
}

pure parse_use(line: Str) -> Import? {
  guard line.starts_with("use ") else { return null }
  let trimmed = line.trim_end()
  let rest = trimmed[4..]
  let fields = [field for field in rest.split(" ") if field != ""]
  guard !fields.is_empty() else { return null }
  let name = fields[0]
  let alias = if fields.len() >= 3 and fields[1] == "as" {
    fields[2]
  } else {
    let segments = name.split(".")
    segments[-1]
  }
  Import(name:, alias:)
}

pure module_file(name: Str) -> Str {
  f"src/{name.split(".").join("/")}.xsh"
}

pure identifier_byte(text: Str, index: Int) -> Bool {
  guard index >= 0 and index < text.byte_len() else { return false }
  let byte = text[index..index + 1]
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_".find(byte) != null
}

pure starts_ident(byte: Str) -> Bool {
  return false when byte == ""
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_".find(byte) != null
}

pure leading_ident(text: Str) -> Str {
  return "" when text.is_empty()
  return "" when !starts_ident(text[0..1])
  var end = 1
  while end < text.byte_len() {
    return text[0..end] when !identifier_byte(text, end)
    end += 1
  }
  text
}

pure module_symbols(text: Str, alias: Str) -> List[Str] {
  let marker = alias + "."
  let parts = text.split(marker)
  return [] when parts.len() <= 1
  var names = []
  var index = 1
  while index < parts.len() {
    let before = parts[index - 1]
    var boundary = before == ""
    if !boundary {
      let last = before[before.byte_len() - 1 .. before.byte_len()]
      boundary = !identifier_byte(before, before.byte_len() - 1) and last != "."
    }
    if boundary {
      let symbol = leading_ident(parts[index])
      if symbol != "" { names = [@names, symbol] }
    }
    index += 1
  }
  unique_sorted(names)
}

proc collect_xsh(dir: Path, root: Path, acc: List[ModuleFile]) -> Result[List[ModuleFile]] {
  var files = acc
  for entry in fs.children(dir, ordered: true)? {
    if entry.kind == "dir" {
      files = collect_xsh(entry.path, root, files)?
    } else if entry.kind == "file" {
      if entry.name.ends_with(".xsh") {
        files = [@files, ModuleFile(path: entry.path.relative_to(root).display(), size: entry.size)]
      }
    } else {
      fail f"unsupported entry kind {entry.kind}: {entry.path}"
    }
  }
  files
}

proc load_module(root: Path, file: ModuleFile) -> Result[SourceModule] {
  let text = (root / file.path).read_text()?
  var imports: List[Import] = []
  for line in text.split("\n") {
    if let parsed = parse_use(line) { imports = [@imports, parsed] }
  }
  SourceModule(path: file.path, lines: count_lines(text), bytes: file.size, imports:, text:)
}

proc load_modules(root: Path, files: List[ModuleFile]) -> Result[List[SourceModule]] {
  var modules: List[SourceModule] = []
  for file in files { modules = [@modules, load_module(root, file)?] }
  modules
}

proc find_module(modules: List[SourceModule], path: Str) -> SourceModule? {
  for item in modules {
    return item when item.path == path
  }
  null
}

proc module_exists(modules: List[SourceModule], path: Str) -> Bool {
  for item in modules {
    return true when item.path == path
  }
  false
}

proc reachable_paths(entries: List[Str], modules: List[SourceModule]) -> List[Str] {
  var queue = unique_sorted(entries)
  var seen = []
  var index = 0
  while index < queue.len() {
    let path = queue[index]
    index += 1
    seen = [@seen, path]
    if let item = find_module(modules, path) {
      for imp in item.imports {
        let candidate = module_file(imp.name)
        if module_exists(modules, candidate) and !contains_str(seen, candidate) and !contains_str(queue, candidate) {
          queue = [@queue, candidate]
        }
      }
    }
  }
  unique_sorted(seen)
}

proc rows_for(paths: List[Str], modules: List[SourceModule]) -> List[ModuleRow] {
  var rows: List[ModuleRow] = []
  for path in paths {
    if let item = find_module(modules, path) {
      rows = [@rows, ModuleRow(path: item.path, lines: item.lines, bytes: item.bytes)]
    }
  }
  rows
}

proc totals_for(rows: List[ModuleRow]) -> Totals {
  var lines = 0
  var bytes = 0
  for row in rows {
    lines += row.lines
    bytes += row.bytes
  }
  Totals(modules: rows.len(), lines:, bytes:)
}

proc add_capability(caps: List[Capability], name: Str, file: Str, symbols: List[Str]) -> List[Capability] {
  var found = false
  var next = []
  for cap in caps {
    if cap.name == name {
      found = true
      next = [@next, Capability(name:, used_by: unique_sorted([@cap.used_by, file]), symbols: unique_sorted([@cap.symbols, @symbols]))]
    } else {
      next = [@next, cap]
    }
  }
  if !found {
    next = [@next, Capability(name:, used_by: [file], symbols: unique_sorted(symbols))]
  }
  next
}

proc capabilities_for(reachable: List[Str], modules: List[SourceModule]) -> List[Capability] {
  var caps = []
  for path in reachable {
    if let item = find_module(modules, path) {
      for imp in item.imports {
        if !module_exists(modules, module_file(imp.name)) {
          let names = module_symbols(item.text, imp.alias)
          let qualified = [f"{imp.name}.{symbol}" for symbol in names]
          caps = add_capability(caps, imp.name, item.path, qualified)
        }
      }
    }
  }
  caps |> sort-by .name
}

proc method_calls_for(reachable: List[Str], modules: List[SourceModule]) -> List[MethodCall] {
  var calls = []
  for method in METHOD_CALLS {
    var used_by = []
    let needle = "." + method + "("
    for path in reachable {
      if let item = find_module(modules, path) {
        if item.text.find(needle) != null { used_by = [@used_by, item.path] }
      }
    }
    if !used_by.is_empty() {
      calls = [@calls, MethodCall(name: method, used_by: unique_sorted(used_by))]
    }
  }
  calls |> sort-by .name
}

proc build_manifest(root: Path, entries: List[Str], pending: List[Str]) -> Result[Manifest] {
  let files = collect_xsh(root / "src", root, [])?
  let modules = load_modules(root, files)?
  let all_paths = unique_sorted([file.path for file in files])
  let reachable = reachable_paths(entries, modules)
  let unreachable = [path for path in all_paths if !contains_str(reachable, path)]
  let reachable_rows = rows_for(reachable, modules)
  let unreachable_rows = rows_for(unreachable, modules)
  let all_rows = rows_for(all_paths, modules)
  Manifest(
    schema_version: 1,
    generator: "dev/n6/native-compile/closure.xsh",
    entrypoints: unique_sorted(entries),
    pending_entrypoints: unique_sorted(pending),
    reachable_modules: reachable_rows,
    unreachable_modules: unreachable_rows,
    xsh_modules: capabilities_for(reachable, modules),
    xsh_method_calls: method_calls_for(reachable, modules),
    totals: {
      reachable: totals_for(reachable_rows),
      unreachable: totals_for(unreachable_rows),
      all: totals_for(all_rows),
    },
    adapter_retirement: AdapterRetirement(
      replacement: "src/adapter/loop.xsh",
      linux_x86_64_adapter_bytes: 20398240,
      linux_aarch64_adapter_bytes: 19804776,
      expected_linux_closure_reduction_bytes: 20398240,
      macos_adapter: "retained for its separate utun work",
      status: "not retired; the C/OpenSSL adapter stays default until XSH adapter parity is accepted",
    ),
  )
}


## Run the closure CLI: default manifest on stdout, `--check` bytes+SHA compare,
## `--write` deterministic regeneration, or `--entry PATH` custom entrypoints.
export proc run_cli(cli_args: List[Str]) -> Result[Unit, Error] {
  let root = fs.cwd()?
  let is_repository = (root / "src").is_dir()?
  if !is_repository { usage_error("run from the xnet repository root") }

  var explicit: List[Str] = []
  var check = false
  var write = false
  var arg_index = 0
  while arg_index < cli_args.len() {
    let arg = cli_args[arg_index]
    if arg == "--entry" {
      if arg_index + 1 >= cli_args.len() { usage_error("--entry requires a repository-relative module path") }
      explicit = [@explicit, cli_args[arg_index + 1]]
      arg_index += 2
    } else if arg == "--check" {
      check = true
      arg_index += 1
    } else if arg == "--write" {
      write = true
      arg_index += 1
    } else {
      usage_error(f"unknown argument: {arg}")
    }
  }
  if check and write { usage_error("--check and --write are mutually exclusive") }
  if write and !explicit.is_empty() { usage_error("--write requires the default entrypoints") }

  let files = collect_xsh(root / "src", root, [])?
  let all_paths = unique_sorted([file.path for file in files])
  var entries: List[Str] = []
  var pending: List[Str] = []
  if explicit.is_empty() {
    for candidate in DEFAULT_ENTRIES {
      if contains_str(all_paths, candidate) {
        entries = [@entries, candidate]
      } else if contains_str(PENDING_ENTRIES, candidate) {
        pending = [@pending, candidate]
      } else {
        eprint f"closure: default entrypoint missing: {candidate}"
        exit 1
      }
    }
    entries = unique_sorted(entries)
  } else {
    entries = unique_sorted(explicit)
    for entry in entries {
      if !contains_str(all_paths, entry) {
        usage_error(f"entrypoint is not a module under src/: {entry}")
      }
    }
  }

  let manifest = build_manifest(root, entries, pending)?
  let encoded = json.encode(manifest, pretty: true)?
  let content = encoded + "\n"
  let manifest_sha = hash.sha256(bytes.from_text(content)).hex()
  if check {
    let committed_path = root / MANIFEST_PATH
    let committed_exists = committed_path.exists()?
    if !committed_exists {
      eprint f"closure-check: committed manifest missing: {MANIFEST_PATH}"
      exit 1
    }
    let committed = committed_path.read_text()?
    if committed != content {
      let committed_sha = hash.sha256(bytes.from_text(committed)).hex()
      let reachable = manifest.totals.reachable
      eprint "closure-check: manifest is stale; regenerate with: xsh dev/n6/native-compile/closure.xsh --write"
      eprint f"closure-check: committed_sha256={committed_sha} tree_sha256={manifest_sha} tree_reachable_modules={reachable.modules} tree_reachable_lines={reachable.lines} tree_reachable_bytes={reachable.bytes} tree_unreachable_modules={manifest.totals.unreachable.modules}"
      exit 1
    }
    let reachable = manifest.totals.reachable
    print f"closure-check ok reachable_modules={reachable.modules} reachable_lines={reachable.lines} reachable_bytes={reachable.bytes} unreachable_modules={manifest.totals.unreachable.modules} xsh_modules={manifest.xsh_modules.len()} method_calls={manifest.xsh_method_calls.len()} pending={manifest.pending_entrypoints.len()} manifest_sha256={manifest_sha}"
  } else if write {
    (root / MANIFEST_PATH).write_atomic(content)?
    let reachable = manifest.totals.reachable
    print f"closure-write ok manifest={MANIFEST_PATH} bytes={content.byte_len()} sha256={manifest_sha} reachable_modules={reachable.modules} reachable_lines={reachable.lines} reachable_bytes={reachable.bytes} unreachable_modules={manifest.totals.unreachable.modules} pending={manifest.pending_entrypoints.len()}"
  } else {
    print $encoded
  }
  Ok(())
}
