##! Relay selection and unprivileged loopback parity.
use bytes
use json
use path
use process
use time

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}
type Output = {code: Int, stdout: Str, stderr: Str}

proc invoke(ctx: TestCtx, arguments: List[Str], variables: Map[Bytes]) -> Result[Output, Error] {
  let root = path.absolute(p".")?.display()
  let launcher = f"{root}/dev/n6/relay-launch.xsh"
  let command = process.command_argv(ctx.xsh_bin, ["xsh", launcher, @arguments], env: variables, timeout: 10s)
  let out = process.capture(command)?
  Ok(Output(code: out.status.exit_code() ?? -1, stdout: out.stdout.utf8() ?? "", stderr: out.stderr.utf8() ?? ""))
}

proc variables(ctx: TestCtx, root: Str) -> Map[Bytes] {
  {PATH: bytes.from_text("/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"), XNET_ROOT: bytes.from_text(root), XNET_XSH: ctx.xsh_bin.bytes(), XSH_MODULE_PATH: bytes.from_text(f"{root}/src")}
}

proc with_bin(base: Map[Bytes], bin: Str) -> Map[Bytes] {
  var result = base
  result["XNET_RELAY_BIN"] = bytes.from_text(bin)
  result
}

proc with_var(base: Map[Bytes], key: Str, value: Str) -> Map[Bytes] {
  var result = base
  result[key] = bytes.from_text(value)
  result
}

test selection_rejects_invalid_and_execs_selected { |ctx| {
  let root = path.absolute(p".")?.display()
  let base = variables(ctx, root)
  let interpreted = invoke(ctx, ["--check"], base)?
  assert interpreted.code == 0 and interpreted.stdout.starts_with("relay-mode=interpreted ")
  let noexec = fp"{ctx.temp_root}/noexec"
  noexec.write("no", mode: 0o600)
  for bad in ["", "relative", f"{ctx.temp_root}/missing", noexec.display()] {
    let out = invoke(ctx, ["--check"], with_bin(base, bad))?
    assert out.code != 0
  }
  let checked = invoke(ctx, ["--check"], with_bin(base, "/bin/false"))?
  assert checked.code == 0 and checked.stdout.starts_with("relay-mode=compiled ")
  let failed = invoke(ctx, ["--config", "unused"], with_bin(base, "/bin/false"))?
  assert failed.code == 1 and failed.stderr.is_empty()
  for bad in ["", f"{ctx.temp_root}/missing"] {
    let goodput = process.command_argv(ctx.xsh_bin, ["xsh", f"{root}/dev/n6/goodput/measure.xsh"],
      env: with_bin(base, bad), timeout: 10s)
    let refused = process.capture(goodput)?
    assert (refused.status.exit_code() ?? -1) != 0
    assert "XNET_RELAY_BIN" in (refused.stderr.utf8() ?? "") or "relay-selection" in (refused.stderr.utf8() ?? "")
  }
} }

test xsh_adapter_selection_validates { |ctx| {
  let root = path.absolute(p".")?.display()
  let measure = f"{root}/dev/n6/goodput/measure.xsh"
  let base = variables(ctx, root)
  let xsh_mode = with_var(with_var(base, "XNET_PHASE", "relay"), "XNET_ADAPTER_MODE", "xsh")
  let interpreted = process.capture(process.command_argv(ctx.xsh_bin, ["xsh", measure, "--check"], env: xsh_mode, timeout: 10s)?)?
  assert (interpreted.status.exit_code() ?? -1) == 0
  assert "xsh-adapter-selection: xsh-adapter-mode=interpreted" in (interpreted.stdout.utf8() ?? "")
  let noexec = fp"{ctx.temp_root}/adapter-noexec"
  noexec.write("no", mode: 0o600)
  for bad in ["", "relative", f"{ctx.temp_root}/missing", noexec.display()] {
    let refused = process.capture(process.command_argv(ctx.xsh_bin, ["xsh", measure, "--check"],
      env: with_var(xsh_mode, "XNET_XSH_ADAPTER_BIN", bad), timeout: 10s)?)?
    assert (refused.status.exit_code() ?? -1) != 0
    let err = refused.stderr.utf8() ?? ""
    assert "XNET_XSH_ADAPTER_BIN" in err
  }
  let wrong_mode = with_var(with_var(with_var(base, "XNET_PHASE", "relay"), "XNET_ADAPTER_MODE", "c"), "XNET_XSH_ADAPTER_BIN", "/bin/true")
  let mode_refused = process.capture(process.command_argv(ctx.xsh_bin, ["xsh", measure, "--check"], env: wrong_mode, timeout: 10s)?)?
  assert (mode_refused.status.exit_code() ?? -1) != 0
  assert "requires XNET_ADAPTER_MODE=xsh" in (mode_refused.stderr.utf8() ?? "")
  let profile_only = with_var(xsh_mode, "XNET_XSH_ADAPTER_PROFILE_DIR", "/tmp/xnet-adapter-profile-test")
  let profile_refused = process.capture(process.command_argv(ctx.xsh_bin, ["xsh", measure, "--check"], env: profile_only, timeout: 10s)?)?
  assert (profile_refused.status.exit_code() ?? -1) != 0
  assert "XNET_XSH_ADAPTER_PROFILE_DIR requires XNET_XSH_ADAPTER_BIN" in (profile_refused.stderr.utf8() ?? "")
  let executable = fp"{ctx.temp_root}/adapter-exec"
  executable.write("#!/bin/sh\nexit 0\n", mode: 0o600)
  executable.chmod(0o700)
  let selected = with_var(xsh_mode, "XNET_XSH_ADAPTER_BIN", executable.display())
  let accepted = process.capture(process.command_argv(ctx.xsh_bin, ["xsh", measure, "--check"], env: selected, timeout: 10s)?)?
  assert (accepted.status.exit_code() ?? -1) == 0
  let out = accepted.stdout.utf8() ?? ""
  assert f"xsh-adapter-selection: xsh-adapter-mode=compiled xsh-adapter-bin={executable.display()} sha256=" in out
  assert "xsh-adapter-check: ok phase=relay adapter_mode=xsh" in out
} }

test selected_process_receives_signal { |ctx| {
  let root = path.absolute(p".")?.display()
  let launcher = f"{root}/dev/n6/relay-launch.xsh"
  let xsh = ctx.xsh_bin.display()
  let vars = {PATH: "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", XNET_ROOT: root,
    XNET_XSH: xsh, XNET_RELAY_BIN: "/bin/sleep"}
  env (vars) {
    let child = spawn run $xsh $launcher 30 ?
    var running = true
    defer { if running { let _ = process.kill(child.pid, signal: "SIGKILL") } }
    var execed = false
    for _ in range(100) {
      if (fp"/proc/{child.pid}/comm".read_text() ?? "").trim().ends_with("sleep") { execed = true; break }
      time.sleep(20ms)
    }
    assert execed
    process.kill(child.pid, signal: "SIGTERM")
    if let ended = process.wait_timeout([child], 5s)? {
      running = false
      assert ended.status.shell_code()? == 143
    } else { assert false }
  }
} }

proc relay_run(ctx: TestCtx, dir: Path, bin: Str?, client_bin: Str?) -> Result[Str, Error] {
  let root = path.absolute(p".")?.display()
  let stop = fp"{dir}/stop"
  let log = fp"{dir}/relay.log"
  let _ = stop.remove()
  log.write("", mode: 0o600)
  var envs = variables(ctx, root)
  if let value = bin { envs = with_bin(envs, value) }
  let launcher = f"{root}/dev/n6/relay-launch.xsh"
  let executable = ctx.xsh_bin.display()
  let config = f"{dir}/relay.json"
  var launch_env: Map[Str] = {PATH: "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", XNET_ROOT: root, XNET_XSH: executable, XSH_MODULE_PATH: f"{root}/src"}
  if let value = bin { launch_env["XNET_RELAY_BIN"] = value }
  let output = env (launch_env) {
  let child = spawn run $executable $launcher --config $config --stop-file $stop > $log 2>> $log ?
  var running = true
  defer { if running { let _ = process.kill(child.pid, signal: "SIGKILL") } }
  var ready = false
  for _ in range(200) {
    let text = log.read_text() ?? ""
    if "relay listening=127.0.0.1:28753" in text { ready = true; break }
    time.sleep(50ms)
  }
  assert ready
  let client_argv = if let binary = client_bin { [binary, dir.display()] } else {
    [ctx.xsh_bin.display(), f"{root}/dev/n6/goodput/relay-launch-client.xsh", dir.display()]
  }
  let client = process.command_argv(client_argv[0], client_argv, env: envs, timeout: 10s)
  let result = process.capture(client)?
  assert (result.status.exit_code() ?? -1) == 0
  let client_output = result.stdout as Str
  stop.write("", mode: 0o600)
  let summary = "relay summary accepted=3 binds=2 rejections=1 forwarded_frames=1 forwarded_bytes=27 backpressure=0"
  var finished = false
  for _ in range(200) {
    if summary in (log.read_text() ?? "") { finished = true; break }
    time.sleep(50ms)
  }
  assert finished
  if let ended = process.wait_timeout([child], 10s)? {
    running = false
    assert (ended.status.exit_code() ?? -1) == 0
  } else {
    assert false
  }
  client_output
  }?
  Ok(output)
}

test loopback_modes_match { |ctx| {
  let root = path.absolute(p".")?.display()
  let dir = fp"{ctx.temp_root}/relay-loopback"
  dir.mkdir()
  for name in ["ca.pem", "server.pem", "server.key"] {
    fp"{dir}/{name}".write(fp"{root}/tests/relay/fixtures/{name}".read_bytes()?, mode: 0o600)
  }
  let config = json.encode({relay: "relay-a", listen_host: "127.0.0.1", listen_port: 28753,
    cert_chain: f"{dir}/server.pem", key: f"{dir}/server.key",
    grant_key: "Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8=", quota_capacity: 100000,
    quota_per_second: 100000, binding_ms: 10000,
    endpoints: {alpha: "192.0.2.10:51820", beta: "192.0.2.11:51821"}, max_connections: 8,
    handshake_timeout_ms: 2000, idle_timeout_ms: 10000})?
  fp"{dir}/relay.json".write(config, mode: 0o600)
  let interpreted = relay_run(ctx, dir, null, null)?
  if let Ok(client) = e"XNET_TEST_CLIENT_BIN" {
    assert relay_run(ctx, dir, null, client)? == interpreted
  }
  if let Ok(bin) = e"XNET_TEST_RELAY_BIN" {
    assert relay_run(ctx, dir, bin, null)? == interpreted
    if let Ok(client) = e"XNET_TEST_CLIENT_BIN" {
      assert relay_run(ctx, dir, bin, client)? == interpreted
    }
  }
} }
