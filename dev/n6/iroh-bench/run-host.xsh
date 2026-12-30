##! Host-side driver for the N6-E-BENCH-001 Iroh workload benchmark.
##!
##! Stages this repository worktree to the Linux host, verifies the pinned
##! xsh digest, runs dev/n6/iroh-bench/run.xsh inside the pinned Alpine image
##! (`xnet-netns:alpine3.25-n3`) with --privileged --network none and the
##! prebuilt iroh-bench binary mounted read-only at /bin/iroh-bench, and copies
##! the measured JSON receipt back to dev/n6/iroh-bench/receipts/.
##!
##! The binary is built separately on the Linux host with the pinned Rust
##! toolchain (see README.md); this driver only checks it exists and records
##! its SHA-256 in the receipt.
##!
##! Usage: xsh dev/n6/iroh-bench/run-host.xsh [--host threadripper]
##!   [--image NAME] [--tools DIR] [--stage DIR] [--bin HOST_PATH]
##!   [--receipt-dest LOCAL_DIR] [--allow-dirty]
##! Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N3_IMAGE, XNET_ALLOW_DIRTY

use env
use process
use time

const XSH_SHA_LINUX_X86_64 = "a0a332d49c2f89129bb878865d9ae92c9e448893d992ff4a3bb37f01cc5a5ca1"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  image: Str,
  tools: Str,
  stage: Str,
  bin: Str,
  receipt_dest: Str,
  allow_dirty: Bool,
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
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message),
  }
}

proc run_host() -> Result[Unit, Str] {
  var options = Options(
    host: env.get("XNET_HOST") ?? "threadripper",
    image: env.get("XNET_N3_IMAGE") ?? "xnet-netns:alpine3.25-n3",
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2",
    stage: env.get("XNET_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-iroh-e",
    bin: env.get("XNET_IROH_BIN_REMOTE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench-target/release/iroh-bench",
    receipt_dest: "dev/n6/iroh-bench/receipts",
    allow_dirty: (env.get("XNET_ALLOW_DIRTY") ?? "") == "1",
  )
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--host" and index + 1 < args.len() {
      options.host = args[index + 1]
      index += 2
    } else if argument == "--image" and index + 1 < args.len() {
      options.image = args[index + 1]
      index += 2
    } else if argument == "--tools" and index + 1 < args.len() {
      options.tools = args[index + 1]
      index += 2
    } else if argument == "--stage" and index + 1 < args.len() {
      options.stage = args[index + 1]
      index += 2
    } else if argument == "--bin" and index + 1 < args.len() {
      options.bin = args[index + 1]
      index += 2
    } else if argument == "--receipt-dest" and index + 1 < args.len() {
      options.receipt_dest = args[index + 1]
      index += 2
    } else if argument == "--allow-dirty" {
      options.allow_dirty = true
      index += 1
    } else if argument == "--help" {
      print "usage: xsh dev/n6/iroh-bench/run-host.xsh [--host H] [--image NAME] [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--receipt-dest DIR] [--allow-dirty]"
      return Ok(())
    } else {
      eprint "usage: xsh dev/n6/iroh-bench/run-host.xsh [--host H] [--image NAME] [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--receipt-dest DIR] [--allow-dirty]"
      return Err("bad option")
    }
  }
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { return Err("cannot determine repository root") }
  let commit = sh(f"git -C {root} rev-parse HEAD", 5000).stdout.trim()
  let dirty = sh(f"git -C {root} status --porcelain", 5000).stdout.trim()
  if !dirty.is_empty() and !options.allow_dirty {
    return Err("worktree has uncommitted changes; commit them or pass --allow-dirty")
  }
  let source_commit = sh(f"git -C {root} merge-base HEAD origin/main 2>/dev/null || true", 5000).stdout.trim()
  let lock_sha = sh(f"shasum -a 256 {root}/dev/n6/iroh-bench/Cargo.lock 2>/dev/null | cut -d' ' -f1 || sha256sum {root}/dev/n6/iroh-bench/Cargo.lock | cut -d' ' -f1", 5000).stdout.trim()
  let rustc_version = ssh_run(options.host, "export PATH=/home/josh/.cargo/bin:$PATH; rustup run stable rustc --version; rustup run stable cargo --version\n", 15000).stdout.trim().replace("\n", with: "; ")
  print f"host={options.host}"
  print f"harness-commit={commit}"
  print f"source-commit={source_commit}"
  print f"stage={options.stage}"
  print f"tools={options.tools}"
  print f"image={options.image}"
  print f"bin={options.bin}"
  print f"cargo-lock-sha256={lock_sha}"
  print f"toolchain={rustc_version}"

  let remote_prep = "set -eu\ntest -x '" + options.tools + "/xsh'\ntest \"$(sha256sum '" + options.tools + "/xsh' | cut -d' ' -f1)\" = '" + XSH_SHA_LINUX_X86_64 + "'\ntest -x '" + options.bin + "'\nrm -rf '" + options.stage + "/repo' '" + options.stage + "/out'\nmkdir -p '" + options.stage + "/repo' '" + options.stage + "/out'\n"
  let verify = ssh_run(options.host, remote_prep, 30000)
  if verify.exit != 0 {
    return Err(f"remote prep failed: {verify.stderr.trim()}")
  }
  let pack_cmd = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + options.host + " \"tar xf - -C '" + options.stage + "/repo'\""
  let packing = sh(pack_cmd, 60000)
  if packing.exit != 0 {
    return Err(f"staging failed: {packing.stderr.trim()}")
  }
  let image_id = ssh_run(options.host, "sudo -n docker image inspect '" + options.image + "' --format '{{.Id}}'\n", 15000).stdout.trim()
  print f"image-id={image_id}"
  let container = f"xnet-iroh-bench-{time.now()}"
  let docker_script = "set -eu\n" +
    "sudo -n timeout -k 10 300 docker run --rm --privileged --network none --name '" + container + "'" +
    " -e XNET_IROH_BIN=/bin/iroh-bench" +
    " -e XNET_RECEIPT_DIR=/out" +
    " -e XNET_IROH_RECEIPT='n6-iroh-measured.json'" +
    " -e XNET_IMAGE_ID='" + image_id + "'" +
    " -e XNET_SOURCE_COMMIT='" + commit + "'" +
    " -e XNET_XSH_BIN=/xsh" +
    " -e XNET_IROH_VERSION='1.4.1'" +
    " -e XNET_IROH_RUSTC='" + rustc_version + "'" +
    " -e XNET_IROH_CARGO_LOCK_SHA256='" + lock_sha + "'" +
    " -v '" + options.stage + "/repo:/xnet:ro'" +
    " -v '" + options.stage + "/out:/out'" +
    " -v '" + options.bin + ":/bin/iroh-bench:ro'" +
    " -v '" + options.tools + "/xsh:/xsh:ro'" +
    " '" + options.image + "' /xsh /xnet/dev/n6/iroh-bench/run.xsh\n"
  let docker_line = docker_script.replace("\n", with: "; ")
  print f"docker-command: ssh {options.host} {docker_line}"
  let container_run = ssh_run(options.host, docker_script, 320000)
  let container_stdout = container_run.stdout
  let container_stderr = container_run.stderr.trim()
  if !container_stdout.trim().is_empty() {
    print $container_stdout
  }
  if !container_stderr.is_empty() {
    print f"stderr: {container_stderr}"
  }
  let run_code = container_run.exit
  if run_code != 0 {
    return Err(f"container run failed (exit {run_code})")
  }
  let dest = f"{root}/{options.receipt_dest}"
  let _ = sh(f"mkdir -p {dest}", 5000)
  let fetch = ssh_run(options.host, "cat '" + options.stage + "/out/n6-iroh-measured.json'\n", 30000)
  if fetch.exit != 0 or fetch.stdout.is_empty() {
    return Err("measured receipt missing from container output")
  }
  match fp"{dest}/n6-iroh-measured.json".write(fetch.stdout, mode: 0o644) {
    Ok(_) => print f"receipt={dest}/n6-iroh-measured.json"
    Err(problem) => { return Err(f"receipt write failed: {problem.message}") }
  }
  Ok(())
}

let outcome = try { run_host()? }
match outcome {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"iroh-bench host driver error: {problem}"
    exit 1
  }
}
