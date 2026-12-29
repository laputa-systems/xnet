##! The native-compilation closure manifest and checker (N6-B-UNIT-002):
##! committed manifest consistency, reachable-use walk, and --write/--check
##! determinism with SHA-256.

use fs
use hash
use json
use process

const CLOSURE_SCRIPT = "dev/n6/native-compile/closure.xsh"
const CLOSURE_CHECK_SCRIPT = "dev/n6/native-compile/closure-check.xsh"
const CLOSURE_MANIFEST = "dev/n6/native-compile/closure.json"

type ClosureRun = {code: Int, stdout: Str, stderr: Str}

pure output_token(text: Str, name: Str) -> Str {
  let prefix = name + "="
  for raw_line in text.split("\n") {
    for token in raw_line.trim().fields() {
      if token.starts_with(prefix) {
        return token[prefix.byte_len()..token.byte_len()]
      }
    }
  }
  ""
}

proc run_closure(xsh_bin: Path, arguments: List[Str], cwd: Path) -> Result[ClosureRun, Error] {
  let command = process.command_argv(xsh_bin, ["xsh", @arguments], cwd:, env: {XSH_MODULE_PATH: ""})
  let result = process.capture(command)?
  let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
  Ok(ClosureRun(code:, stdout: result.stdout as Str, stderr: result.stderr as Str))
}

test closure_manifest_matches_committed_copy { |ctx| {
  let command = process.command_argv(
    ctx.xsh_bin,
    ["xsh", "dev/n6/native-compile/closure.xsh", "--check"],
    env: {XSH_MODULE_PATH: ""},
  )
  let result = process.capture(command)?
  let output = result.stdout as Str
  let errors = result.stderr as Str
  assert result.status.exited() and (result.status.exit_code() ?? -1) == 0, output + errors
  assert result.stderr.is_empty(), errors
  assert output.starts_with("closure-check ok reachable_modules="), output
}}

test closure_check_rejects_a_stale_manifest { |ctx| {
  let command = process.command_argv(
    ctx.xsh_bin,
    ["xsh", "dev/n6/native-compile/closure.xsh", "--check", "--entry", "src/node/node.xsh"],
    env: {XSH_MODULE_PATH: ""},
  )
  let result = process.capture(command)?
  let errors = result.stderr as Str
  assert result.status.exited() and (result.status.exit_code() ?? -1) == 1, errors
  assert errors.starts_with("closure-check: manifest is stale; regenerate with: "), errors
}}

test closure_check_reports_committed_manifest_sha256 { |ctx| {
  let generator = run_closure(ctx.xsh_bin, [CLOSURE_SCRIPT, "--check"], fs.cwd()?)?
  let checker = run_closure(ctx.xsh_bin, [CLOSURE_CHECK_SCRIPT, "--check"], fs.cwd()?)?
  assert generator.code == 0, generator.stdout + generator.stderr
  assert checker.code == 0, checker.stdout + checker.stderr
  assert generator.stdout == checker.stdout, "closure.xsh and closure-check.xsh must agree"
  let reported = output_token(checker.stdout, "manifest_sha256")
  let expected = hash.sha256(p"dev/n6/native-compile/closure.json")?.hex()
  assert reported == expected, f"reported {reported} expected {expected}"
  assert reported.byte_len() == 64
}}

test closure_manifest_totals_match_sorted_module_rows {
  let manifest = json.read(p"dev/n6/native-compile/closure.json")?.require(Map[Any])?
  assert manifest.get("schema_version")? == 1
  let reachable = manifest.get("reachable_modules")?.require(List[Map[Any]])?
  let unreachable = manifest.get("unreachable_modules")?.require(List[Map[Any]])?
  let all = manifest.get("totals")?.require(Map[Any])?.get("all")?.require(Map[Any])?
  let reachable_totals = manifest.get("totals")?.require(Map[Any])?.get("reachable")?.require(Map[Any])?
  var reachable_paths: List[Str] = []
  var reachable_bytes = 0
  var reachable_lines = 0
  for row in reachable {
    reachable_paths = [@reachable_paths, row.get("path")?.require(Str)?]
    reachable_bytes += row.get("bytes")?.require(Int)?
    reachable_lines += row.get("lines")?.require(Int)?
  }
  var unreachable_bytes = 0
  var unreachable_lines = 0
  var unreachable_paths: List[Str] = []
  for row in unreachable {
    unreachable_paths = [@unreachable_paths, row.get("path")?.require(Str)?]
    unreachable_bytes += row.get("bytes")?.require(Int)?
    unreachable_lines += row.get("lines")?.require(Int)?
  }
  assert reachable_paths == (reachable_paths |> sort()), "reachable modules sorted"
  assert unreachable_paths == (unreachable_paths |> sort()), "unreachable modules sorted"
  assert reachable.len() + unreachable.len() == all.get("modules")?.require(Int)?
  assert reachable_bytes + unreachable_bytes == all.get("bytes")?.require(Int)?
  assert reachable_lines + unreachable_lines == all.get("lines")?.require(Int)?
  assert reachable_totals.get("modules")?.require(Int)? == reachable.len()
  assert reachable_totals.get("bytes")?.require(Int)? == reachable_bytes
  assert reachable_totals.get("lines")?.require(Int)? == reachable_lines
  for entry in manifest.get("entrypoints")?.require(List[Str])? {
    assert entry.starts_with("src/"), entry
  }
}

test closure_walk_from_single_entry_follows_use_edges { |ctx| {
  let via_generator = run_closure(ctx.xsh_bin, [CLOSURE_SCRIPT, "--entry", "src/contracts/wire.xsh"], fs.cwd()?)?
  let via_checker = run_closure(ctx.xsh_bin, [CLOSURE_CHECK_SCRIPT, "--entry", "src/contracts/wire.xsh"], fs.cwd()?)?
  assert via_generator.code == 0 and via_checker.code == 0, via_generator.stderr + via_checker.stderr
  assert via_generator.stdout == via_checker.stdout, "closure entrypoint outputs must agree"
  let manifest = json.decode(via_checker.stdout)?.require(Map[Any])?
  assert manifest.get("entrypoints")?.require(List[Str])? == ["src/contracts/wire.xsh"]
  let rows = manifest.get("reachable_modules")?.require(List[Map[Any]])?
  let paths = [row.get("path")?.require(Str)? for row in rows]
  let shown = paths.join(",")
  assert paths == ["src/contracts/error.xsh", "src/contracts/identity.xsh", "src/contracts/wire.xsh"], shown
  let totals = manifest.get("totals")?.require(Map[Any])?.get("reachable")?.require(Map[Any])?
  assert totals.get("modules")?.require(Int)? == 3
  assert totals.get("bytes")?.require(Int)? == 530 + 11243 + 9713
  assert totals.get("lines")?.require(Int)? == 8 + 311 + 231
  let unreachable = manifest.get("unreachable_modules")?.require(List[Map[Any]])?
  for row in unreachable {
    let path = row.get("path")?.require(Str)?
    assert !(path in paths), f"reachable module reported unreachable: {path}"
  }
}}

test closure_write_regenerates_and_check_detects_drift { |ctx| {
  let temp = fs.tempdir()?
  defer { let _ = temp.close() }
  let root = temp.host_path()?
  temp.mkdir(p"src/node", parents: true)
  temp.mkdir(p"src/path", parents: true)
  temp.mkdir(p"src/control", parents: true)
  temp.mkdir(p"src/relay", parents: true)
  temp.mkdir(p"src/adapter", parents: true)
  temp.mkdir(p"dev/n6/native-compile", parents: true)
  let entries = [
    "src/node/daemon.xsh", "src/node/agent.xsh", "src/node/node.xsh",
    "src/path/agent.xsh", "src/control/controller.xsh", "src/relay/relay.xsh",
    "src/adapter/loop.xsh",
  ]
  temp.write(p"src/node/daemon.xsh", "##! fixture entry\n")
  temp.write(p"src/node/agent.xsh", "##! fixture entry\n")
  temp.write(p"src/node/node.xsh", "##! fixture entry\n")
  temp.write(p"src/path/agent.xsh", "##! fixture entry\n")
  temp.write(p"src/control/controller.xsh", "##! fixture entry\n")
  temp.write(p"src/relay/relay.xsh", "##! fixture entry\n")
  temp.write(p"src/adapter/loop.xsh", "##! fixture entry\n")
  temp.write(p"src/unused.xsh", "##! unreachable fixture module\n")
  let script = (fs.cwd()? / CLOSURE_CHECK_SCRIPT).display()
  let write = run_closure(ctx.xsh_bin, [script, "--write"], root)?
  assert write.code == 0, write.stdout + write.stderr
  assert write.stdout.starts_with("closure-write ok manifest=dev/n6/native-compile/closure.json "), write.stdout
  let manifest_path = root / CLOSURE_MANIFEST
  assert manifest_path.exists()?
  let written = manifest_path.read_text()?
  let written_sha = hash.sha256(manifest_path)?.hex()
  assert output_token(write.stdout, "sha256") == written_sha
  assert output_token(write.stdout, "bytes") == f"{written.byte_len()}"
  let parsed = json.decode(written)?.require(Map[Any])?
  assert parsed.get("entrypoints")?.require(List[Str])? == (entries |> sort())
  let reachable = parsed.get("reachable_modules")?.require(List[Map[Any]])?
  assert reachable.len() == entries.len()
  assert reachable[0].get("path")?.require(Str)? == "src/adapter/loop.xsh"
  assert reachable[-1].get("path")?.require(Str)? == "src/relay/relay.xsh"
  let again = run_closure(ctx.xsh_bin, [script, "--check"], root)?
  assert again.code == 0, again.stdout + again.stderr
  assert f"closure-check ok reachable_modules={entries.len()} " in again.stdout
  assert output_token(again.stdout, "manifest_sha256") == written_sha
  temp.write(p"src/unused.xsh", "##! unreachable fixture module with drifted bytes\n")
  let drifted = run_closure(ctx.xsh_bin, [script, "--check"], root)?
  assert drifted.code == 1, drifted.stdout + drifted.stderr
  assert drifted.stderr.starts_with("closure-check: manifest is stale; regenerate with: "), drifted.stderr
  temp.write(p"src/unused.xsh", "##! unreachable fixture module\n")
  let restored = run_closure(ctx.xsh_bin, [script, "--check"], root)?
  assert restored.code == 0, restored.stdout + restored.stderr
  assert output_token(restored.stdout, "manifest_sha256") == written_sha
}}

test closure_write_rejects_partial_and_conflicting_usage { |ctx| {
  let partial = run_closure(
    ctx.xsh_bin, [CLOSURE_CHECK_SCRIPT, "--write", "--entry", "src/node/node.xsh"], fs.cwd()?,
  )?
  assert partial.code == 2 and "--write requires the default entrypoints" in partial.stderr, partial.stderr
  let both = run_closure(ctx.xsh_bin, [CLOSURE_CHECK_SCRIPT, "--write", "--check"], fs.cwd()?)?
  assert both.code == 2 and "--check and --write are mutually exclusive" in both.stderr, both.stderr
  let missing = run_closure(ctx.xsh_bin, [CLOSURE_SCRIPT, "--entry", "src/nope.xsh"], fs.cwd()?)?
  assert missing.code == 2 and "entrypoint is not a module under src/" in missing.stderr, missing.stderr
}}
