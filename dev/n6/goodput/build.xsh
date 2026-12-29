##! Builds the dev/n6/goodput Rust generator on the Linux host with the
##! pinned Rust toolchain and reports the binary path, digest and toolchain.
##!
##! Usage: xsh dev/n6/goodput/build.xsh [--host threadripper]
##!        [--stage DIR] [--target-dir DIR]
##! Env: XNET_HOST, XNET_GOODPUT_STAGE, XNET_GOODPUT_TARGET_DIR

use env
use process
use time

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  stage: Str,
  target_dir: Str,
}

proc run_capture(argv: List[Str], timeout_ms: Int) -> ProcOut {
  let command = process.command_argv(argv[0], argv, timeout: time.millis(timeout_ms))
  match process.capture(command) {
    Ok(result) => {
      let out = match result.stdout.utf8() { Ok(value) => value, Err(_) => "" }
      let err = match result.stderr.utf8() { Ok(value) => value, Err(_) => "" }
      let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
      ProcOut(exit: code, stdout: out, stderr: err)
    }
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message)
  }
}

proc sh(script: Str, timeout_ms: Int) -> ProcOut {
  run_capture(["/bin/sh", "-c", script], timeout_ms)
}

proc ssh_run(host: Str, script: Str, timeout_ms: Int) -> ProcOut {
  let command = process.command_argv(
    "ssh", ["ssh", "-o", "BatchMode=yes", host, "/bin/sh", "-s"],
    stdin: bytes.from_text(script), timeout: time.millis(timeout_ms),
  )
  match process.capture(command) {
    Ok(result) => {
      let out = match result.stdout.utf8() { Ok(value) => value, Err(_) => "" }
      let err = match result.stderr.utf8() { Ok(value) => value, Err(_) => "" }
      let code = if result.status.exited() { result.status.exit_code() ?? -1 } else { -1 }
      ProcOut(exit: code, stdout: out, stderr: err)
    }
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message)
  }
}

proc build() -> Result[Unit, Str] {
  let options = Options(
    host: env.get("XNET_HOST") ?? "threadripper",
    stage: env.get("XNET_GOODPUT_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput",
    target_dir: env.get("XNET_GOODPUT_TARGET_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-target",
  )
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { return Err("cannot determine repository root") }
  let lock_sha = sh(f"shasum -a 256 {root}/dev/n6/goodput/Cargo.lock 2>/dev/null | cut -d' ' -f1 || sha256sum {root}/dev/n6/goodput/Cargo.lock | cut -d' ' -f1", 5000).stdout.trim()
  print f"host={options.host}"
  print f"stage={options.stage}"
  print f"target-dir={options.target_dir}"
  print f"cargo-lock-sha256={lock_sha}"
  let prep = "set -eu\nrm -rf '" + options.stage + "/crate'\nmkdir -p '" + options.stage + "/crate'\n"
  let verify = ssh_run(options.host, prep, 30000)
  if verify.exit != 0 {
    return Err(f"remote prep failed: {verify.stderr.trim()}")
  }
  let pack = "tar --no-xattrs -cf - -C '" + root + "/dev/n6/goodput' Cargo.toml Cargo.lock src | ssh -o BatchMode=yes " + options.host + " \"tar xf - -C '" + options.stage + "/crate'\""
  let packing = sh(pack, 60000)
  if packing.exit != 0 {
    return Err(f"staging failed: {packing.stderr.trim()}")
  }
  let build_script = "set -eu\nexport PATH=/home/josh/.cargo/bin:$PATH\n" +
    "cd '" + options.stage + "/crate'\n" +
    "CARGO_TARGET_DIR='" + options.target_dir + "' rustup run stable cargo build --release --offline --locked 1>&2\n" +
    "rustup run stable rustc --version\n" +
    "rustup run stable cargo --version\n" +
    "BIN='" + options.target_dir + "/release/goodput'\n" +
    "test -x \"$BIN\"\n" +
    "sha256sum \"$BIN\" | cut -d' ' -f1\n" +
    "wc -c < \"$BIN\"\n" +
    "echo \"$BIN\"\n"
  let built = ssh_run(options.host, build_script, 300000)
  if built.exit != 0 {
    return Err(f"cargo build failed: {built.stderr.trim()}")
  }
  let lines = built.stdout.trim().split("\n")
  var safe: List[Str] = []
  for line in lines {
    safe = [@safe, line.trim()]
  }
  if safe.len() < 5 {
    return Err(f"unexpected build output: {built.stdout.trim()}")
  }
  print f"rustc={safe[0]}"
  print f"cargo={safe[1]}"
  print f"binary-sha256={safe[2]}"
  print f"binary-bytes={safe[3]}"
  print f"binary-path={safe[4]}"
  Ok(())
}

let outcome = try { build()? }
match outcome {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"goodput build error: {problem}"
    exit 1
  }
}
