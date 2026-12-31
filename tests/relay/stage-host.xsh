##! Exercise the goodput driver's generated remote preparation locally.
use bytes
use path
use process

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}
type Output = {code: Int, stdout: Str, stderr: Str}

proc run_host(ctx: TestCtx, stage: Path, relay: Str, stub_dir: Path) -> Result[Output, Error] {
  let root = path.absolute(p".")?.display()
  let xsh = ctx.xsh_bin.display()
  let driver = f"{root}/dev/n6/goodput/run-host.xsh"
  let envs: Map[Bytes] = {PATH: bytes.from_text(f"{stub_dir}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")}
  let command = process.command_argv(xsh, ["xsh", driver, "--allow-dirty", "--host", "test",
    "--tools", ctx.xsh_bin.parent().display(), "--bin", xsh, "--stage", stage.display(), "--relay-bin", relay],
    env: envs, timeout: 20s)
  let out = process.capture(command)?
  Ok(Output(code: out.status.exit_code() ?? -1, stdout: out.stdout.utf8() ?? "", stderr: out.stderr.utf8() ?? ""))
}

test stage_refuses_invalid_and_existing_paths { |ctx| {
  let dir = fp"{ctx.temp_root}/relay-stage"
  let stub_dir = fp"{dir}/bin"
  let existing = fp"{dir}/existing"
  let fresh = fp"{dir}/new"
  dir.mkdir()?
  stub_dir.mkdir()?
  existing.mkdir()?
  fp"{existing}/repo".mkdir()?
  fp"{existing}/repo/keep".write("sentinel", mode: 0o600)?
  let noexec = fp"{dir}/noexec"
  noexec.write("nonexecutable", mode: 0o600)?
  let link = fp"{dir}/symlink"
  let linked = run.status ln -s $noexec $link
  assert linked.ok
  let stub = fp"{stub_dir}/ssh"
  let source = r"""use bytes
use io
use process
let script = io.stdin_text()?
if "rustup run stable" in script {
  print "rustc test"
  print "cargo test"
} else if "invalid relay binary" in script {
  let command = process.command_argv("/bin/sh", ["/bin/sh", "-s"], stdin: bytes.from_text(script), timeout: 10s)
  let output = process.capture(command)?
  io.write_stdout_bytes(output.stdout)?
  io.write_stderr_bytes(output.stderr)?
  exit output.status.exit_code() ?? 1
} else { exit 2 }
"""
  stub.write(f"#!{ctx.xsh_bin}\n" + source, mode: 0o755)?
  stub.chmod(0o755)?
  for bad in [f"{dir}/missing", noexec.display(), link.display()] {
    let out = run_host(ctx, fresh, bad, stub_dir)?
    assert out.code != 0 and "invalid relay binary" in out.stderr
    assert fresh.kind()? == null
  }
  let reused = run_host(ctx, existing, ctx.xsh_bin.display(), stub_dir)?
  assert reused.code != 0 and "relay stage already exists" in reused.stderr
  assert fp"{existing}/repo/keep".read_text()? == "sentinel"
  let prepared = run_host(ctx, fresh, ctx.xsh_bin.display(), stub_dir)?
  assert prepared.code != 0 and "image inspect failed" in prepared.stderr
  assert fp"{fresh}/relay-bin".read_bytes()? == ctx.xsh_bin.read_bytes()?
  assert fp"{fresh}/repo".kind()? == "dir" and fp"{fresh}/out".kind()? == "dir"
} }
