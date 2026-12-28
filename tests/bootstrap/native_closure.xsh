##! The committed native-compilation closure manifest matches the tree (N6-B-UNIT-002).

use process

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
