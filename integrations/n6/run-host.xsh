##! Host-side driver for the N6-F-UNIT-002 stats and Laputa generation
##! consumer fixture container harness.
##!
##! Stages this repository worktree to the Linux host, verifies the pinned
##! xsh digest, runs integrations/n6/run.xsh inside the existing pinned Alpine image
##! (`xnet-netns:alpine3.25-n3`) with --privileged --network none, and copies
##! the receipt back to dev/n6/consumers/receipts/n6-consumers.txt.
##!
##! Usage: xsh integrations/n6/run-host.xsh [--host threadripper] [--image NAME]
##!   [--tools DIR] [--stage DIR] [--allow-dirty]
##! Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N3_IMAGE, XNET_ALLOW_DIRTY

use env
use process

const XSH_SHA_LINUX_X86_64 = "f3a93bb7f20b83c7bbf1f38fee2abf1546237dfc807b329f457f4083777a7de6"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  image: Str,
  tools: Str,
  stage: Str,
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
    Err(problem) => ProcOut(exit: -1, stdout: "", stderr: problem.message)
  }
}

proc run_host() -> Result[Unit, Error] {
  var options = Options(
    host: env.get("XNET_HOST") ?? "threadripper",
    image: env.get("XNET_N3_IMAGE") ?? "xnet-netns:alpine3.25-n3",
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb",
    stage: env.get("XNET_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-consumers-e",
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
    } else if argument == "--allow-dirty" {
      options.allow_dirty = true
      index += 1
    } else {
      eprint "usage: xsh integrations/n6/run-host.xsh [--host H] [--image NAME] [--tools DIR] [--stage DIR] [--allow-dirty]"
      exit 2
    }
  }
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { eprint "run-host: cannot determine repository root"; exit 1 }
  let commit = sh(f"git -C {root} rev-parse HEAD", 5000).stdout.trim()
  let dirty = sh(f"git -C {root} status --porcelain", 5000).stdout.trim()
  if !dirty.is_empty() and !options.allow_dirty {
    eprint "run-host: worktree has uncommitted changes; commit them or pass --allow-dirty"
    exit 1
  }
  let source_commit = sh(f"git -C {root} merge-base HEAD origin/main 2>/dev/null || true", 5000).stdout.trim()
  print f"host={options.host}"
  print f"harness-commit={commit}"
  print f"source-commit={source_commit}"
  print f"stage={options.stage}"
  print f"tools={options.tools}"
  print f"image={options.image}"

  let remote_prep = "set -eu\ntest -x '" + options.tools + "/xsh'\ntest \"$(sha256sum '" + options.tools + "/xsh' | cut -d' ' -f1)\" = '" + XSH_SHA_LINUX_X86_64 + "'\nrm -rf '" + options.stage + "/repo' '" + options.stage + "/out'\nmkdir -p '" + options.stage + "/repo' '" + options.stage + "/out'\n"
  let verify = ssh_run(options.host, remote_prep, 30000)
  if verify.exit != 0 {
    eprint f"run-host: remote prep failed: {verify.stderr.trim()}"
    exit verify.exit
  }
  let pack_cmd = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + options.host + " \"tar xf - -C '" + options.stage + "/repo'\""
  let packing = sh(pack_cmd, 60000)
  if packing.exit != 0 {
    eprint f"run-host: staging failed: {packing.stderr.trim()}"
    exit packing.exit
  }
  let image_id = ssh_run(options.host, "sudo -n docker image inspect '" + options.image + "' --format '{{.Id}}'\n", 15000).stdout.trim()
  print f"image-id={image_id}"
  let docker = "sudo -n docker run --rm --privileged --network none"
    + " -v " + options.stage + "/repo:/xnet:ro"
    + " -v " + options.stage + "/out:/out"
    + " -v " + options.tools + "/xsh:/xsh:ro"
    + " -e XNET_XSH=/xsh -e XNET_ROOT=/xnet -e XNET_RECEIPT_DIR=/out"
    + " -e XNET_COMMIT=" + commit
    + " -e XNET_SOURCE_COMMIT=" + source_commit
    + " -e XNET_IMAGE_ID=" + image_id
    + " " + options.image + " /xsh /xnet/integrations/n6/run.xsh\n"
  let run_result = ssh_run(options.host, docker, 300000)
  print $run_result.stdout
  if !run_result.stderr.trim().is_empty() { eprint $run_result.stderr.trim() }
  let copy_cmd = "mkdir -p '" + root + "/dev/n6/consumers/receipts'; ssh -o BatchMode=yes " + options.host + " \"sudo -n chmod -R a+rX '" + options.stage + "/out' 2>/dev/null || true; tar cf - -C '" + options.stage + "/out' .\" 2>/dev/null | tar xf - -C '" + root + "/dev/n6/consumers/receipts'"
  let copy = sh(copy_cmd, 30000)
  print f"receipt-copied={copy.exit == 0} harness-exit={run_result.exit}"
  if run_result.exit != 0 { exit run_result.exit }
  Ok(())
}

let _ = run_host()?
