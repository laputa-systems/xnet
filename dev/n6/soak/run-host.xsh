##! Host-side driver for N6-E-UNIT-001 long-running daemon soak.
##!
##! Stages this repository worktree to the Linux host (threadripper), verifies
##! the pinned xsh/xsht digests, ensures the pinned Alpine image exists, and
##! runs the `n3-soak` section inside a privileged --network none container
##! (mount points /xnet read-only, /xsh and /xsht read-only, /out writable).
##! Container output `/out` is copied back (receipt, raw harness log and
##! raw/{meta.txt,events.jsonl,samples.jsonl}) to the local receipt directory.
##!
##! Usage:
##!   xsh dev/n6/soak/run-host.xsh --smoke
##!   xsh dev/n6/soak/run-host.xsh --duration 14400 --detach
##!   xsh dev/n6/soak/run-host.xsh --status --name xnet-soak-soak-1234
##!   xsh dev/n6/soak/run-host.xsh --collect --name xnet-soak-soak-1234
##!   xsh dev/n6/soak/run-host.xsh --collect --name NAME --remove
##!
##! Options: --host H --image NAME --tools DIR --stage DIR --local-tools DIR
##!   --relay-bin HOST_PATH --duration S --event-min S --event-max S --sample S
##!   --seed N --label NAME --name NAME --dest DIR --smoke --detach --status
##!   --collect --wait --partial-render --remove --allow-dirty
##! Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N3_IMAGE, XNET_ALLOW_DIRTY,
##!   XNET_RELAY_BIN_HOST (same as --relay-bin).
##! --relay-bin names an absolute executable file on the remote host: it is
##! copied to $stage/relay-bin (the stage must not already contain relay-bin),
##! its sha256 is verified against the source, the digest is printed in the
##! launch output, and the file is mounted read-only at /xnet-relay with
##! XNET_RELAY_BIN=/xnet-relay. The run must use its own fresh stage.

use env
use process
use time

const XSH_SHA_LINUX_X86_64 = "bd0871b64f165c83db5c4ca4f4af838ede26d2018e5605d4c44f3caff44c90de"
const XSHT_SHA_LINUX_X86_64 = "4218a57b2674ce5481bb60469dbd300ffdb4d07b5f82afd78a7442f15435d631"
const TOOL_PIN = "release-8303f25fb8bbb90a7e740ec895511c4a959f67ad"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  image: Str,
  tools: Str,
  stage: Str,
  relay_bin: Str?,
  local_tools: Str,
  receipt_dest: Str,
  label: Str,
  name: Str,
  duration_s: Int,
  event_min_s: Int,
  event_max_s: Int,
  sample_s: Int,
  seed: Int,
  smoke: Bool,
  detach: Bool,
  status: Bool,
  collect: Bool,
  wait: Bool,
  partial_render: Bool,
  remove: Bool,
  allow_dirty: Bool,
  dest_set: Bool,
  name_set: Bool,
  duration_set: Bool,
  event_min_set: Bool,
  event_max_set: Bool,
  sample_set: Bool,
  seed_set: Bool,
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

proc exists(path: Str) -> Bool {
  match fp"{path}".kind() {
    Ok(kind) => kind != null
    Err(_) => false
  }
}

proc read_text_opt(path: Str) -> Str {
  match fp"{path}".kind() {
    Ok(kind) => {
      if kind == null { return "" }
      match fp"{path}".read_text() {
        Ok(text) => text
        Err(_) => ""
      }
    }
    Err(_) => ""
  }
}

proc last_nonempty_line(text: Str) -> Str {
  var last = ""
  for raw in text.split("\n") {
    let line = raw.trim()
    if !line.is_empty() { last = line }
  }
  last
}

proc line_value(text: Str, key: Str) -> Str {
  var found = ""
  let marker = key + "="
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with(marker) {
      found = line[marker.byte_len()..line.byte_len()]
    }
  }
  found
}

proc print_usage() {
  eprint "usage: xsh dev/n6/soak/run-host.xsh [--smoke] [--duration S] [--event-min S] [--event-max S]"
  eprint "       [--sample S] [--seed N] [--detach] [--label NAME] [--name NAME]"
  eprint "       [--status | --collect] [--wait] [--partial-render] [--remove]"
  eprint "       [--host H] [--image NAME] [--tools DIR] [--stage DIR]"
  eprint "       [--relay-bin HOST_PATH] [--local-tools DIR] [--dest DIR]"
  eprint "       [--allow-dirty]"
}

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => ()
    Err(_) => ()
  }
}

proc docker_script(options: Options, name: Str, image_id: Str, commit: Str, source_commit: Str, mode: Str) -> Str {
  let duration = if options.duration_set { options.duration_s } else if options.smoke { 600 } else { 14400 }
  let gate_profile = if options.smoke { "smoke" } else { "qualification" }
  var script = "set -eu\n"
  if mode == "detach" {
    script = script + "sudo -n docker run -d --name '" + name + "' --privileged --network none"
  } else {
    script = script + "sudo -n docker run --rm --name '" + name + "' --privileged --network none"
  }
  script = script + " -v '" + options.stage + "/repo:/xnet:ro'"
  script = script + " -v '" + options.stage + "/out:/out'"
  if options.relay_bin != null {
    script = script + " -v '" + options.stage + "/relay-bin:/xnet-relay:ro'"
  }
  script = script + " -v '" + options.tools + "/xsh:/xsh:ro'"
  script = script + " -v '" + options.tools + "/xsht:/xsht:ro'"
  script = script + " -e XNET_XSH=/xsh -e XNET_ROOT=/xnet -e XNET_RECEIPT_DIR=/out"
  if options.relay_bin != null {
    script = script + " -e XNET_RELAY_BIN=/xnet-relay"
  }
  script = script + " -e XNET_COMMIT='" + commit + "'"
  script = script + " -e XNET_SOURCE_COMMIT='" + source_commit + "'"
  script = script + " -e XNET_IMAGE_ID='" + image_id + "'"
  script = script + " -e XNET_SOAK_GATE_PROFILE='" + gate_profile + "'"
  script = script + " -e XNET_SOAK_DURATION_S='" + f"{duration}" + "'"
  if options.event_min_set {
    script = script + " -e XNET_SOAK_EVENT_INTERVAL_MIN_S='" + f"{options.event_min_s}" + "'"
  }
  if options.event_max_set {
    script = script + " -e XNET_SOAK_EVENT_INTERVAL_MAX_S='" + f"{options.event_max_s}" + "'"
  }
  if options.sample_set {
    script = script + " -e XNET_SOAK_SAMPLE_INTERVAL_S='" + f"{options.sample_s}" + "'"
  }
  if options.seed_set {
    script = script + " -e XNET_SOAK_SEED='" + f"{options.seed}" + "'"
  }
  script = script + " '" + options.image + "' sh /xnet/tests/netns/n3.sh n3-soak\n"
  if mode == "detach" {
    script = script + "printf 'container='%s'\\n' '" + name + "'\n"
  }
  script
}

proc prepare_remote(options: Options, root: Str, commit: Str) -> Result[Str, Str] {
  let relay_check = if let relay_bin = options.relay_bin {
    "if ! test -f '" + relay_bin + "' || ! test -x '" + relay_bin + "' || test -L '" + relay_bin + "'; then printf 'invalid relay binary (missing, not a regular executable file, or a symlink): %s\\n' '" + relay_bin + "' >&2; exit 1; fi\n"
    + "if test -e '" + options.stage + "/relay-bin' || test -L '" + options.stage + "/relay-bin'; then printf 'relay stage already contains relay-bin from a previous run: %s\\n' '" + options.stage + "/relay-bin' >&2; exit 1; fi\n"
  } else { "" }
  let relay_copy = if let relay_bin = options.relay_bin {
    "relay_source_sha=$(sha256sum '" + relay_bin + "' | cut -d' ' -f1)\n"
    + "cp '" + relay_bin + "' '" + options.stage + "/relay-bin'\n"
    + "chmod 0755 '" + options.stage + "/relay-bin'\n"
    + "test -x '" + options.stage + "/relay-bin'\n"
    + "relay_staged_sha=$(sha256sum '" + options.stage + "/relay-bin' | cut -d' ' -f1)\n"
    + "if [ \"$relay_staged_sha\" != \"$relay_source_sha\" ]; then printf 'staged relay-bin sha256 mismatch: staged=%s source=%s\\n' \"$relay_staged_sha\" \"$relay_source_sha\" >&2; exit 1; fi\n"
    + "printf 'relay-bin-sha256=%s\\n' \"$relay_staged_sha\"\n"
  } else { "" }
  let prep = "set -eu\n"
    + "test -x '" + options.tools + "/xsh'\n"
    + "test -x '" + options.tools + "/xsht'\n"
    + "xshsha=$(sha256sum '" + options.tools + "/xsh' | cut -d' ' -f1)\n"
    + "xshtsha=$(sha256sum '" + options.tools + "/xsht' | cut -d' ' -f1)\n"
    + "if [ \"$xshsha\" != '" + XSH_SHA_LINUX_X86_64 + "' ]; then printf 'xsh sha256 mismatch: %s\\n' \"$xshsha\" >&2; exit 3; fi\n"
    + "if [ \"$xshtsha\" != '" + XSHT_SHA_LINUX_X86_64 + "' ]; then printf 'xsht sha256 mismatch: %s\\n' \"$xshtsha\" >&2; exit 3; fi\n"
    + relay_check
    + "mkdir -p '" + options.stage + "'\n"
    + "mkdir '" + options.stage + "/repo'\n"
    + "mkdir '" + options.stage + "/out'\n"
    + "uname -srm\n"
    + "cat /proc/loadavg\n"
    + relay_copy
  let prepared = ssh_run(options.host, prep, 30000)
  if prepared.exit != 0 {
    return Err(f"remote prep failed: {prepared.stderr.trim()}")
  }
  let pack_cmd = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + options.host + " \"tar xf - -C '" + options.stage + "/repo' 2>/dev/null\""
  let packing = sh(pack_cmd, 60000)
  if packing.exit != 0 {
    return Err(f"staging failed: {packing.stderr.trim()}")
  }
  let image_script = "set -eu\n"
    + "if ! sudo -n docker image inspect '" + options.image + "' >/dev/null 2>&1; then\n"
    + "  sudo -n docker build --pull=false -t '" + options.image + "' -f '" + options.stage + "/repo/tests/netns/Dockerfile' '" + options.stage + "/repo/tests/netns' >&2\n"
    + "fi\n"
    + "sudo -n docker image inspect '" + options.image + "' --format '{{.Id}}'\n"
  let image = ssh_run(options.host, image_script, 600000)
  if image.exit != 0 {
    return Err(f"image inspect/build failed: {image.stderr.trim()}")
  }
  let image_id = image.stdout.trim()
  print f"host={options.host}"
  print f"harness-commit={commit}"
  print f"stage={options.stage}"
  print f"tools={options.tools}"
  print f"image={options.image}"
  print f"image-id={image_id}"
  let host_lines = prepared.stdout.split("\n")
  let host_kernel = if host_lines.len() > 0 { host_lines[0].trim() } else { "" }
  let host_load = if host_lines.len() > 1 { host_lines[1].trim() } else { "" }
  print f"host-kernel={host_kernel}"
  print f"host-load={host_load}"
  if options.relay_bin != null {
    let relay_sha = line_value(prepared.stdout, "relay-bin-sha256")
    print f"relay-bin-sha256={relay_sha}"
  }
  Ok(image_id)
}

proc collect(options: Options, root: Str, dest: Str) -> Int {
  let mk = sh("mkdir -p '" + dest + "'", 10000)
  if mk.exit != 0 {
    eprint f"collect: cannot create {dest}: {mk.stderr.trim()}"
    return 1
  }
  let copy_cmd = "ssh -o BatchMode=yes " + options.host + " \"sudo -n chmod -R a+rX '" + options.stage + "/out' 2>/dev/null || true; tar cf - -C '" + options.stage + "/out' .\" 2>/dev/null | tar xf - -C '" + dest + "' 2>/dev/null"
  let copy = sh(copy_cmd, 30000)
  if copy.exit != 0 {
    eprint f"collect: copy failed: {copy.stderr.trim()}"
    return 1
  }
  let receipt_path = dest + "/n6-daemon-soak.txt"
  if options.partial_render or !exists(receipt_path) {
    let local_xsh = options.local_tools + "/xsh"
    if !exists(local_xsh) {
      eprint f"collect: receipt {receipt_path} absent and local xsh not found at {local_xsh}; run dev/n6/soak/run.xsh render --raw {dest}/raw --out {receipt_path} --partial"
      return 1
    }
    var argv = [local_xsh, root + "/dev/n6/soak/run.xsh", "render", "--raw", dest + "/raw", "--out", receipt_path]
    if options.partial_render { argv = [@argv, "--partial"] }
    let render = run_capture(argv, 60000)
    if !render.stdout.trim().is_empty() { print $render.stdout.trim() }
    if !render.stderr.trim().is_empty() { eprint $render.stderr.trim() }
  }
  if exists(receipt_path) {
    let text = read_text_opt(receipt_path)
    let line = last_nonempty_line(text)
    print f"receipt={receipt_path}"
    print f"receipt-final={line}"
    if options.partial_render and line.find("N6_SOAK PASS") != null { print "warning: partial render produced PASS" }
  } else {
    print f"receipt={receipt_path} (absent)"
  }
  print f"collected={dest}"
  0
}

proc status_report(options: Options, name: Str) -> Int {
  let script = "if ! sudo -n docker inspect '" + name + "' >/dev/null 2>&1; then printf 'container=missing name=%s\\n' '" + name + "'; exit 0; fi\n"
    + "sudo -n docker inspect --format 'container={{.State.Status}} running={{.State.Running}} exit={{.State.ExitCode}} started={{.State.StartedAt}} finished={{.State.FinishedAt}} name={{.Name}}' '" + name + "'\n"
    + "out='" + options.stage + "/out'\n"
    + "if sudo -n test -d \"$out/raw\"; then\n"
    + "  printf 'events_lines=%s\\n' \"$(sudo -n cat \"$out/raw/events.jsonl\" 2>/dev/null | wc -l | tr -d ' ')\"\n"
    + "  printf 'samples_lines=%s\\n' \"$(sudo -n cat \"$out/raw/samples.jsonl\" 2>/dev/null | wc -l | tr -d ' ')\"\n"
    + "  sudo -n tail -n 3 \"$out/raw/events.jsonl\" 2>/dev/null | sed 's/^/event: /'\n"
    + "  sudo -n tail -n 2 \"$out/n6-daemon-soak-run.txt\" 2>/dev/null | sed 's/^/log: /'\n"
    + "fi\n"
  let result = ssh_run(options.host, script, 30000)
  print $result.stdout.trim()
  if !result.stderr.trim().is_empty() { eprint $result.stderr.trim() }
  result.exit
}

proc run_host() -> Result[Unit, Str] {
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { return Err("cannot determine repository root") }
  let local_tools_default = root + "/.work/tools/" + TOOL_PIN
  var options = Options(
    host: env.get("XNET_HOST") ?? "threadripper",
    image: env.get("XNET_N3_IMAGE") ?? "xnet-netns:alpine3.25-n3",
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/" + TOOL_PIN,
    stage: env.get("XNET_STAGE") ?? "",
    relay_bin: env.get("XNET_RELAY_BIN_HOST") ?? null,
    local_tools: env.get("XNET_LOCAL_TOOLS_DIR") ?? local_tools_default,
    receipt_dest: "",
    label: "",
    name: "",
    duration_s: 14400,
    event_min_s: 0,
    event_max_s: 0,
    sample_s: 0,
    seed: 0,
    smoke: false,
    detach: false,
    status: false,
    collect: false,
    wait: false,
    partial_render: false,
    remove: false,
    allow_dirty: (env.get("XNET_ALLOW_DIRTY") ?? "") == "1",
    dest_set: false,
    name_set: false,
    duration_set: false,
    event_min_set: false,
    event_max_set: false,
    sample_set: false,
    seed_set: false,
  )
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--host" and index + 1 < args.len() {
      options.host = args[index + 1]; index += 2
    } else if argument == "--image" and index + 1 < args.len() {
      options.image = args[index + 1]; index += 2
    } else if argument == "--tools" and index + 1 < args.len() {
      options.tools = args[index + 1]; index += 2
    } else if argument == "--stage" and index + 1 < args.len() {
      options.stage = args[index + 1]; index += 2
    } else if argument == "--local-tools" and index + 1 < args.len() {
      options.local_tools = args[index + 1]; index += 2
    } else if argument == "--dest" and index + 1 < args.len() {
      options.receipt_dest = args[index + 1]; options.dest_set = true; index += 2
    } else if argument == "--label" and index + 1 < args.len() {
      options.label = args[index + 1]; index += 2
    } else if argument == "--name" and index + 1 < args.len() {
      options.name = args[index + 1]; options.name_set = true; index += 2
    } else if argument == "--duration" and index + 1 < args.len() {
      options.duration_s = args[index + 1].parse_int() ?? -1; options.duration_set = true; index += 2
    } else if argument == "--event-min" and index + 1 < args.len() {
      options.event_min_s = args[index + 1].parse_int() ?? -1; options.event_min_set = true; index += 2
    } else if argument == "--event-max" and index + 1 < args.len() {
      options.event_max_s = args[index + 1].parse_int() ?? -1; options.event_max_set = true; index += 2
    } else if argument == "--sample" and index + 1 < args.len() {
      options.sample_s = args[index + 1].parse_int() ?? -1; options.sample_set = true; index += 2
    } else if argument == "--seed" and index + 1 < args.len() {
      options.seed = args[index + 1].parse_int() ?? -1; options.seed_set = true; index += 2
    } else if argument == "--smoke" {
      options.smoke = true; index += 1
    } else if argument == "--detach" {
      options.detach = true; index += 1
    } else if argument == "--status" {
      options.status = true; index += 1
    } else if argument == "--collect" {
      options.collect = true; index += 1
    } else if argument == "--wait" {
      options.wait = true; index += 1
    } else if argument == "--partial-render" {
      options.partial_render = true; index += 1
    } else if argument == "--remove" {
      options.remove = true; index += 1
    } else if argument == "--relay-bin" and index + 1 < args.len() {
      options.relay_bin = args[index + 1]; index += 2
    } else if argument == "--allow-dirty" {
      options.allow_dirty = true; index += 1
    } else if argument == "--help" or argument == "-h" {
      print_usage()
      return Ok(())
    } else {
      eprint f"run-host: unknown argument {argument}"
      print_usage()
      return Err("bad option")
    }
  }
  if options.status and options.collect {
    return Err("--status and --collect are mutually exclusive")
  }
  if options.duration_set and options.duration_s < 30 {
    return Err("--duration must be >= 30 seconds")
  }
  if options.event_min_set and options.event_min_s < 1 { return Err("--event-min must be >= 1") }
  if options.event_max_set and options.event_max_s < 1 { return Err("--event-max must be >= 1") }
  if options.sample_set and options.sample_s < 2 { return Err("--sample must be >= 2") }
  let label = if !options.label.is_empty() { options.label } else if options.smoke { "smoke" } else { "soak" }
  let default_dest = if options.smoke { root + "/dev/n6/soak/receipts/smoke" } else if !options.label.is_empty() { root + "/dev/n6/soak/receipts/" + options.label } else { root + "/dev/n6/soak/receipts" }
  let dest = if options.dest_set { options.receipt_dest } else { default_dest }
  let epoch = sh("date +%s", 5000).stdout.trim()
  let name = if options.name_set { options.name } else { "xnet-soak-" + label + "-" + epoch }
  if !rx"^[A-Za-z0-9][A-Za-z0-9_.-]*$".matches(name) {
    return Err("invalid container name")
  }
  if options.stage.is_empty() {
    if options.collect and !options.name_set {
      return Err("--collect requires --name or an explicit stage")
    }
    options.stage = "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-soak/" + name
  }
  for path in [options.stage, dest] {
    guard !path.starts_with("-") and rx"^[A-Za-z0-9_./ +@-]+$".matches(path) else {
      return Err("unsupported stage or receipt path")
    }
  }
  if let relay_bin = options.relay_bin {
    if !relay_bin.starts_with("/") or !rx"^/[A-Za-z0-9_./-]+$".matches(relay_bin) {
      return Err("--relay-bin/XNET_RELAY_BIN_HOST must be a safe absolute path on the remote host")
    }
    for component in relay_bin.split("/") {
      if component == "." or component == ".." {
        return Err("--relay-bin/XNET_RELAY_BIN_HOST must not contain dot components")
      }
    }
    if options.status or options.collect {
      return Err("--relay-bin is only valid when launching a soak run")
    }
  }

  if !exists(options.local_tools + "/xsh") {
    let common = sh("cd '" + root + "' && cd \"$(git rev-parse --git-common-dir)\" 2>/dev/null && dirname \"$(pwd)\"", 5000).stdout.trim()
    if !common.is_empty() {
      let candidate = common + "/.work/tools/" + TOOL_PIN
      if exists(candidate + "/xsh") { options.local_tools = candidate }
    }
  }
  if options.status {
    if !options.name_set { eprint "--status requires --name"; return Err("missing --name") }
    let code = status_report(options, options.name)
    if code != 0 { return Err("status failed") }
    return Ok(())
  }
  if options.collect {
    if options.name_set {
      let _ = status_report(options, options.name)
    }
    let code = collect(options, root, dest)
    if code != 0 { return Err("collect failed") }
    if options.remove and options.name_set {
      let rm = ssh_run(options.host, "sudo -n docker rm '" + options.name + "'\n", 30000)
      return Err(f"remove failed: {rm.stderr.trim()}") when rm.exit != 0
    }
    return Ok(())
  }
  if options.wait and !options.name_set {
    return Err("--wait requires --name")
  }
  if options.wait and !options.detach {
    return Err("--wait requires --detach")
  }

  let commit = sh(f"git -C {root} rev-parse HEAD", 5000).stdout.trim()
  let dirty = sh(f"git -C {root} status --porcelain -- . ':(exclude)dev/n6/soak/receipts'", 5000).stdout.trim()
  if !dirty.is_empty() and !options.allow_dirty {
    return Err("worktree has uncommitted changes outside dev/n6/soak/receipts; commit them or pass --allow-dirty")
  }
  let source_commit = sh(f"git -C {root} merge-base HEAD origin/main 2>/dev/null || true", 5000).stdout.trim()
  let image_id = match prepare_remote(options, root, commit) {
    Ok(value) => value
    Err(problem) => { return Err(problem) }
  }
  let gate_profile = if options.smoke { "smoke" } else { "qualification" }
  print f"gate-profile={gate_profile}"
  print f"name={name}"
  print f"receipt-dest={dest}"
  let mode = if options.detach { "detach" } else { "run" }
  let script = docker_script(options, name, image_id, commit, source_commit, mode)
  if options.detach {
    let launched = ssh_run(options.host, script, 120000)
    if !launched.stdout.trim().is_empty() { print $launched.stdout.trim() }
    if !launched.stderr.trim().is_empty() { eprint $launched.stderr.trim() }
    if launched.exit != 0 {
      return Err(f"detached soak launch failed (exit {launched.exit})")
    }
    print f"resume-status: xsh dev/n6/soak/run-host.xsh --status --name {name} --stage '{options.stage}' --dest '{dest}'"
    print f"resume-collect: xsh dev/n6/soak/run-host.xsh --collect --name {name} --stage '{options.stage}' --dest '{dest}'"
    if options.wait {
      var waited = 0
      let duration_s = if options.duration_set { options.duration_s } else if options.smoke { 600 } else { 14400 }
      let limit_ms = duration_s * 1000 + 1800000
      while waited < limit_ms {
        sleep_ms(30000)
        waited += 30000
        let state = ssh_run(options.host, "if sudo -n docker inspect '" + name + "' >/dev/null 2>&1; then sudo -n docker inspect --format '{{.State.Running}} {{.State.ExitCode}}' '" + name + "'; else printf 'missing 0\\n'; fi\n", 30000).stdout.trim()
        print f"wait: {state}"
        if state.starts_with("false") or state.starts_with("missing") { break }
      }
      let code = collect(options, root, dest)
      if code != 0 { return Err("collect failed") }
    }
    return Ok(())
  }
  let duration_s = if options.duration_set { options.duration_s } else if options.smoke { 600 } else { 14400 }
  let run_result = ssh_run(options.host, script, duration_s * 1000 + 1200000)
  if !run_result.stdout.trim().is_empty() { print $run_result.stdout.trim() }
  if !run_result.stderr.trim().is_empty() { eprint $run_result.stderr.trim() }
  let code = collect(options, root, dest)
  if code != 0 { return Err("collect failed") }
  if run_result.exit != 0 {
    return Err(f"soak container exited {run_result.exit}")
  }
  Ok(())
}

let outcome = run_host()
match outcome {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"run-host: {problem}"
    exit 1
  }
}
