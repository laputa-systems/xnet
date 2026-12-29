##! Host-side driver for the N6-F-UNIT-002 boxes consumer fixture.
##!
##! Stages this repository worktree to the Threadripper host, verifies the
##! pinned Linux xsh digest, and runs integrations/n6/boxes-run.xsh there
##! against the real `~/repos/boxes` (ctrs container template) with a scratch
##! BOXES_DATA. The receipt lands in dev/n6/consumers/receipts/n6-consumer-boxes.txt.
##!
##! Usage: xsh integrations/n6/boxes-host.xsh [--host threadripper]
##!   [--tools DIR] [--stage DIR] [--boxes-repo DIR] [--allow-dirty]

use bytes
use env
use process

const XSH_SHA_LINUX_X86_64 = "59f9f3455f6f5867a345bd06073fb6c884b74e09ce875e8336069499ccd65b36"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  tools: Str,
  stage: Str,
  boxes_repo: Str,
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
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-7455894643bc47e87b0b9a108772652d0dbc5203",
    stage: env.get("XNET_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-consumers-boxes",
    boxes_repo: env.get("BOXES_REPO") ?? "/home/josh/repos/boxes",
    allow_dirty: (env.get("XNET_ALLOW_DIRTY") ?? "") == "1",
  )
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--host" and index + 1 < args.len() {
      options.host = args[index + 1]
      index += 2
    } else if argument == "--tools" and index + 1 < args.len() {
      options.tools = args[index + 1]
      index += 2
    } else if argument == "--stage" and index + 1 < args.len() {
      options.stage = args[index + 1]
      index += 2
    } else if argument == "--boxes-repo" and index + 1 < args.len() {
      options.boxes_repo = args[index + 1]
      index += 2
    } else if argument == "--allow-dirty" {
      options.allow_dirty = true
      index += 1
    } else {
      eprint "usage: xsh integrations/n6/boxes-host.xsh [--host H] [--tools DIR] [--stage DIR] [--boxes-repo DIR] [--allow-dirty]"
      exit 2
    }
  }
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { eprint "boxes-host: cannot determine repository root"; exit 1 }
  let commit = sh(f"git -C {root} rev-parse HEAD", 5000).stdout.trim()
  let dirty = sh(f"git -C {root} status --porcelain", 5000).stdout.trim()
  if !dirty.is_empty() and !options.allow_dirty {
    eprint "boxes-host: worktree has uncommitted changes; commit them or pass --allow-dirty"
    exit 1
  }
  print f"host={options.host}"
  print f"harness-commit={commit}"
  print f"stage={options.stage}"
  print f"tools={options.tools}"
  let remote_prep = "set -eu\ntest -x '" + options.tools + "/xsh'\ntest \"$(sha256sum '" + options.tools + "/xsh' | cut -d' ' -f1)\" = '" + XSH_SHA_LINUX_X86_64 + "'\nrm -rf '" + options.stage + "/repo' '" + options.stage + "/out'\nmkdir -p '" + options.stage + "/repo' '" + options.stage + "/out' '" + options.stage + "/boxes-data'\ntouch '" + options.stage + "/boxes-data/.boxes-data'\n"
  let verify = ssh_run(options.host, remote_prep, 30000)
  if verify.exit != 0 {
    eprint f"boxes-host: remote prep failed: {verify.stderr.trim()}"
    exit verify.exit
  }
  let pack_cmd = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + options.host + " \"tar xf - -C '" + options.stage + "/repo'\""
  let packing = sh(pack_cmd, 90000)
  if packing.exit != 0 {
    eprint f"boxes-host: staging failed: {packing.stderr.trim()}"
    exit packing.exit
  }
  let run_script = "set -eu\ncd '" + options.stage + "/repo'\nenv XSH_BIN='" + options.tools + "/xsh' XNET_ROOT='" + options.stage + "/repo' BOXES_REPO='" + options.boxes_repo + "' BOXES_DATA='" + options.stage + "/boxes-data' RECEIPT_DIR='" + options.stage + "/out' '" + options.tools + "/xsh' integrations/n6/boxes-run.xsh\n"
  let run_result = ssh_run(options.host, run_script, 360000)
  print $run_result.stdout
  if !run_result.stderr.trim().is_empty() { eprint $run_result.stderr.trim() }
  let copy_cmd = "mkdir -p '" + root + "/dev/n6/consumers/receipts'; ssh -o BatchMode=yes " + options.host + " \"tar cf - -C '" + options.stage + "/out' .\" 2>/dev/null | tar xf - -C '" + root + "/dev/n6/consumers/receipts'"
  let copy = sh(copy_cmd, 30000)
  print f"receipt-copied={copy.exit == 0} harness-exit={run_result.exit}"
  if run_result.exit != 0 { exit run_result.exit }
  Ok(())
}

let _ = run_host()?
