##! Host-side driver for the N6 compiled-generator goodput measurement.
##!
##! Stages this repository worktree to the Linux host, verifies the pinned
##! xsh digest and the prebuilt `goodput` binary, waits for the quiet window
##! (load1 <= cpus/4 by default, or <= --load-gate N when given; polling up to
##! 10 minutes), runs
##! dev/n6/goodput/measure.xsh inside the pinned Alpine image
##! (`xnet-netns:alpine3.25-n3`) with --privileged --network none, and writes
##! one wrapper .txt and one raw .json receipt per stage to
##! dev/n6/goodput/receipts/.
##!
##! Stages: ceiling, direct-c, direct-xsh, relay-c, relay-xsh (direct-c also
##! runs the interpreted net_bench paced baseline comparison).
##!
##! Usage: xsh dev/n6/goodput/run-host.xsh [--host H] [--image NAME]
##!   [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--receipt-dest DIR]
##!   [--only STAGE[,STAGE...]] [--repeats N] [--duration-ms N]
##!   [--rtt-repeats N] [--max-wait-secs N] [--load-gate N] [--allow-dirty]
##!
##! --load-gate N (env XNET_GOODPUT_LOAD_GATE) replaces the default load1
##! threshold cpus/4 with N for that run; the wrapper records the gate used,
##! load1 before/after, quiet=<load1 before <= gate> (the host was quiet when
##! the stage started; the after load1 includes the stage's own CPU) and
##! uncontended=<load1 before and after <= gate>.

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
  only: Str,
  repeats: Int,
  duration_ms: Int,
  flows: Int,
  rtt_repeats: Int,
  max_wait_secs: Int,
  load_gate: Float,
  allow_dirty: Bool,
}

type HostState = {
  uname: Str,
  loadavg: Str,
  uptime: Str,
  cpus: Int,
  load1: Float,
  load5: Float,
  load15: Float,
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

proc sleep_ms(ms: Int) {
  match time.sleep(time.millis(ms)) {
    Ok(_) => ()
    Err(_) => ()
  }
}

pure prefixed(text: Str, key: Str) -> Str {
  let marker = key + "="
  var found = ""
  for line in text.split("\n") {
    let trimmed = line.trim()
    if trimmed.starts_with(marker) {
      found = trimmed[marker.byte_len()..trimmed.byte_len()]
    }
  }
  found
}

proc host_state(host: Str) -> HostState {
  let script = "echo uname=$(uname -a)\necho loadavg=$(cat /proc/loadavg)\necho uptime=$(uptime)\necho cpus=$(nproc)\n"
  let out = ssh_run(host, script, 15000)
  let uname = prefixed(out.stdout, "uname")
  let loadavg = prefixed(out.stdout, "loadavg")
  let uptime = prefixed(out.stdout, "uptime")
  let cpus_text = prefixed(out.stdout, "cpus")
  let cpus = cpus_text.parse_int() ?? 1
  let parts = loadavg.split(" ")
  var load1 = 0.0
  var load5 = 0.0
  var load15 = 0.0
  if parts.len() > 0 { load1 = parts[0].parse_float() ?? 0.0 }
  if parts.len() > 1 { load5 = parts[1].parse_float() ?? 0.0 }
  if parts.len() > 2 { load15 = parts[2].parse_float() ?? 0.0 }
  HostState(uname: uname, loadavg: loadavg, uptime: uptime, cpus: cpus, load1: load1, load5: load5, load15: load15)
}

proc wait_quiet(host: Str, threshold: Float, max_wait_secs: Int) -> HostState {
  let state = host_state(host)
  var elapsed = 0
  var current = state
  while current.load1 > threshold and elapsed < max_wait_secs {
    print f"quiet-window: load1={current.load1} above threshold={threshold}; waiting 15s (elapsed={elapsed}s/{max_wait_secs}s)"
    let _ = io.flush_stdout()
    sleep_ms(15000)
    elapsed += 15
    current = host_state(host)
  }
  current
}

proc stage_selected(only: Str, stage: Str) -> Bool {
  if only == "all" { return true }
  for part in only.split(",") {
    if part.trim() == stage { return true }
  }
  false
}

proc run_stage(options: Options, stage: Str, phase: Str, adapter_mode: Str, net_bench_flag: Bool, image_id: Str, binary_sha: Str, binary_rustc: Str, lock_sha: Str, source_commit: Str, root: Str, xsh_sha: Str, docker_meta: Str) -> Result[Unit, Str] {
  let override = options.load_gate > 0.0
  let state = host_state(options.host)
  let threshold = if override { options.load_gate } else { state.cpus.float() / 4.0 }
  let before = wait_quiet(options.host, threshold, options.max_wait_secs)
  print f"stage={stage} host={options.host} load_before={before.load1}/{before.load5}/{before.load15} threshold={threshold} override={override}"
  let _ = io.flush_stdout()
  let container = f"xnet-goodput-{stage}-{time.now()}"
  let receipt_name = f"{stage}.json"
  let net_bench_value = if net_bench_flag { "1" } else { "0" }
  let docker_script = "set -eu\n" +
    "sudo -n timeout -k 10 900 docker run --rm --privileged --network none --name '" + container + "'" +
    " -e XNET_PHASE='" + phase + "'" +
    " -e XNET_ADAPTER_MODE='" + adapter_mode + "'" +
    " -e XNET_RECEIPT_DIR=/out" +
    " -e XNET_RECEIPT_NAME='" + receipt_name + "'" +
    " -e XNET_GOODPUT_BIN=/bin/goodput" +
    " -e XNET_XSH_BIN=/xsh" +
    " -e XSH_MODULE_PATH=/xnet/src" +
    " -e XNET_IMAGE_ID='" + image_id + "'" +
    " -e XNET_SOURCE_COMMIT='" + source_commit + "'" +
    " -e XNET_GOODPUT_SHA256='" + binary_sha + "'" +
    " -e XNET_GOODPUT_RUSTC='" + binary_rustc + "'" +
    " -e XNET_CARGO_LOCK_SHA256='" + lock_sha + "'" +
    " -e XNET_REPEATS='" + f"{options.repeats}" + "'" +
    " -e XNET_RTT_REPEATS='" + f"{options.rtt_repeats}" + "'" +
    " -e XNET_DURATION_MS='" + f"{options.duration_ms}" + "'" +
    " -e XNET_FLOWS='" + f"{options.flows}" + "'" +
    " -e XNET_LOAD_GATE='" + f"{threshold}" + "'" +
    " -e XNET_NET_BENCH='" + net_bench_value + "'" +
    " -v '" + options.stage + "/repo:/xnet:ro'" +
    " -v '" + options.stage + "/out:/out'" +
    " -v '" + options.bin + ":/bin/goodput:ro'" +
    " -v '" + options.tools + "/xsh:/xsh:ro'" +
    " '" + options.image + "' /xsh /xnet/dev/n6/goodput/measure.xsh\n"
  let docker_line = docker_script.replace("\n", with: "; ").trim()
  let run_out = ssh_run(options.host, docker_script, 960000)
  let after = host_state(options.host)
  let before_ok = before.load1 <= threshold
  let after_ok = after.load1 <= threshold
  let uncontended = before_ok and after_ok
  let gate_source = if override { "load_gate override" } else { "cpus/4" }
  let dest = f"{root}/{options.receipt_dest}"
  let _ = sh(f"mkdir -p {dest}", 5000)
  let date_text = sh("date -u +%Y-%m-%dT%H:%M:%SZ", 5000).stdout.trim()
  let driver_host = sh("hostname", 5000).stdout.trim()
  var header = ""
  header += "== xnet N6 compiled-generator goodput receipt ==\n"
  header += f"case=N5-E-BENCH-002/N6-B-UNIT-003\n"
  header += f"stage={stage}\n"
  header += f"phase={phase}\n"
  header += f"adapter_mode={adapter_mode}\n"
  header += "qualification_claim=false\n"
  header += "measurement_only=true\n"
  header += f"date={date_text}\n"
  header += f"source_commit={source_commit}\n"
  header += f"worktree={root}\n"
  header += f"driver_host={driver_host}\n"
  header += f"x86_64_tools={options.tools} (mounted read-only at /tools)\n"
  header += f"xsh_sha256={xsh_sha}\n"
  header += f"image_name={options.image}\n"
  header += f"image_inspect={docker_meta}\n"
  header += f"goodput_bin={options.bin}\n"
  header += f"goodput_sha256={binary_sha}\n"
  header += f"goodput_rustc={binary_rustc}\n"
  header += f"cargo_lock_sha256={lock_sha}\n"
  header += f"remote_host={options.host}\n"
  header += f"remote_uname={before.uname}\n"
  header += f"remote_cpus={before.cpus}\n"
  header += f"load_threshold={threshold} ({gate_source})\n"
  header += f"load_gate={threshold} gate_source={gate_source}\n"
  header += f"remote_loadavg_before={before.loadavg}\n"
  header += f"remote_uptime_before={before.uptime}\n"
  header += f"remote_loadavg_after={after.loadavg}\n"
  header += f"remote_uptime_after={after.uptime}\n"
  header += f"load1_before={before.load1} load1_after={after.load1}\n"
  header += f"uncontended={uncontended}\n"
  header += f"quiet={before_ok}\n"
  header += "quiet_legend=quiet is load1_before <= load_gate (host quiet when the stage started); load1_after includes the stage's own CPU; uncontended is load1 <= load_gate before and after\n"
  header += f"repeats={options.repeats} duration_ms={options.duration_ms} rtt_repeats={options.rtt_repeats} flows={options.flows}\n"
  header += f"docker_command=ssh {options.host} {docker_line}\n"
  header += "receipt_legend=measure lines are per-repeat results; raw-blast/raw-sink/raw-client/raw-server lines are the generator output; the JSON receipt carries the full row set (sink goodput, offered, loss, per-process CPU per GiB, container cgroup CPU per GiB)\n\n"
  let body = "----- inside container -----\n" + run_out.stdout + "\n----- overall -----\nexit=" + f"{run_out.exit}" + "\n"
  match fp"{dest}/{stage}.txt".write(header + body, mode: 0o644) {
    Ok(_) => ()
    Err(problem) => return Err(f"receipt txt write failed: {problem.message}")
  }
  if run_out.exit != 0 {
    eprint f"stage {stage} container exit={run_out.exit}"
    let stderr_text = run_out.stderr.trim()
    if !stderr_text.is_empty() { eprint $stderr_text }
    return Err(f"stage {stage} failed (exit {run_out.exit})")
  }
  let fetch = ssh_run(options.host, "cat '" + options.stage + "/out/" + receipt_name + "'\n", 30000)
  if fetch.exit != 0 or fetch.stdout.is_empty() {
    return Err(f"stage {stage} receipt missing")
  }
  match fp"{dest}/{receipt_name}".write(fetch.stdout, mode: 0o644) {
    Ok(_) => print f"receipt={dest}/{receipt_name} uncontended={uncontended} load_before={before.load1} load_after={after.load1}"
    Err(problem) => return Err(f"receipt json write failed: {problem.message}")
  }
  Ok(())
}

proc run_host() -> Result[Unit, Str] {
  let options = Options(
    host: env.get("XNET_HOST") ?? "threadripper",
    image: env.get("XNET_N6_IMAGE") ?? env.get("XNET_N3_IMAGE") ?? "xnet-netns:alpine3.25-n3",
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2",
    stage: env.get("XNET_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput",
    bin: env.get("XNET_GOODPUT_BIN_REMOTE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-target/release/goodput",
    receipt_dest: env.get("XNET_GOODPUT_RECEIPT_DEST") ?? "dev/n6/goodput/receipts",
    only: env.get("XNET_GOODPUT_ONLY") ?? "all",
    repeats: (env.get("XNET_GOODPUT_REPEATS") ?? "5").parse_int() ?? 5,
    duration_ms: (env.get("XNET_GOODPUT_DURATION_MS") ?? "2000").parse_int() ?? 2000,
    flows: (env.get("XNET_GOODPUT_FLOWS") ?? "4").parse_int() ?? 4,
    rtt_repeats: (env.get("XNET_GOODPUT_RTT_REPEATS") ?? "3").parse_int() ?? 3,
    max_wait_secs: (env.get("XNET_GOODPUT_MAX_WAIT_SECS") ?? "600").parse_int() ?? 600,
    load_gate: (env.get("XNET_GOODPUT_LOAD_GATE") ?? "0").parse_float() ?? 0.0,
    allow_dirty: (env.get("XNET_ALLOW_DIRTY") ?? "") == "1",
  )
  var opts = options
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--host" and index + 1 < args.len() {
      opts.host = args[index + 1]
      index += 2
    } else if argument == "--image" and index + 1 < args.len() {
      opts.image = args[index + 1]
      index += 2
    } else if argument == "--tools" and index + 1 < args.len() {
      opts.tools = args[index + 1]
      index += 2
    } else if argument == "--stage" and index + 1 < args.len() {
      opts.stage = args[index + 1]
      index += 2
    } else if argument == "--bin" and index + 1 < args.len() {
      opts.bin = args[index + 1]
      index += 2
    } else if argument == "--receipt-dest" and index + 1 < args.len() {
      opts.receipt_dest = args[index + 1]
      index += 2
    } else if argument == "--only" and index + 1 < args.len() {
      opts.only = args[index + 1]
      index += 2
    } else if argument == "--repeats" and index + 1 < args.len() {
      opts.repeats = args[index + 1].parse_int() ?? opts.repeats
      index += 2
    } else if argument == "--duration-ms" and index + 1 < args.len() {
      opts.duration_ms = args[index + 1].parse_int() ?? opts.duration_ms
      index += 2
    } else if argument == "--flows" and index + 1 < args.len() {
      opts.flows = args[index + 1].parse_int() ?? opts.flows
      index += 2
    } else if argument == "--rtt-repeats" and index + 1 < args.len() {
      opts.rtt_repeats = args[index + 1].parse_int() ?? opts.rtt_repeats
      index += 2
    } else if argument == "--max-wait-secs" and index + 1 < args.len() {
      opts.max_wait_secs = args[index + 1].parse_int() ?? opts.max_wait_secs
      index += 2
    } else if argument == "--load-gate" and index + 1 < args.len() {
      opts.load_gate = args[index + 1].parse_float() ?? opts.load_gate
      index += 2
    } else if argument == "--allow-dirty" {
      opts.allow_dirty = true
      index += 1
    } else if argument == "--help" {
      print "usage: xsh dev/n6/goodput/run-host.xsh [--host H] [--image NAME] [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--receipt-dest DIR] [--only STAGE[,STAGE...]] [--repeats N] [--duration-ms N] [--flows N] [--rtt-repeats N] [--max-wait-secs N] [--load-gate N] [--allow-dirty]"
      return Ok(())
    } else {
      return Err(f"bad option {argument}")
    }
  }
  let root = sh("pwd", 5000).stdout.trim()
  if root.is_empty() { return Err("cannot determine repository root") }
  let commit = sh(f"git -C {root} rev-parse HEAD", 5000).stdout.trim()
  let dirty = sh(f"git -C {root} status --porcelain", 5000).stdout.trim()
  if !dirty.is_empty() and !opts.allow_dirty {
    return Err("worktree has uncommitted changes; commit them or pass --allow-dirty")
  }
  let lock_sha = sh(f"shasum -a 256 {root}/dev/n6/goodput/Cargo.lock 2>/dev/null | cut -d' ' -f1 || sha256sum {root}/dev/n6/goodput/Cargo.lock | cut -d' ' -f1", 5000).stdout.trim()
  let rustc_line = ssh_run(opts.host, "export PATH=/home/josh/.cargo/bin:$PATH; rustup run stable rustc --version; rustup run stable cargo --version\n", 15000)
  if rustc_line.exit != 0 {
    return Err(f"rust toolchain probe failed: {rustc_line.stderr.trim()}")
  }
  let toolchain = rustc_line.stdout.trim().replace("\n", with: "; ")
  print f"host={opts.host}"
  print f"harness-commit={commit}"
  print f"stage={opts.stage}"
  print f"tools={opts.tools}"
  print f"image={opts.image}"
  print f"bin={opts.bin}"
  print f"cargo-lock-sha256={lock_sha}"
  print f"toolchain={toolchain}"
  let prepare = "set -eu\n" +
    "test -x '" + opts.tools + "/xsh'\n" +
    "test \"$(sha256sum '" + opts.tools + "/xsh' | cut -d' ' -f1)\" = '" + XSH_SHA_LINUX_X86_64 + "'\n" +
    "test -x '" + opts.bin + "'\n" +
    "rm -rf '" + opts.stage + "/repo' '" + opts.stage + "/out'\n" +
    "mkdir -p '" + opts.stage + "/repo' '" + opts.stage + "/out'\n" +
    "sha256sum '" + opts.bin + "' | cut -d' ' -f1\n"
  let prepared = ssh_run(opts.host, prepare, 30000)
  if prepared.exit != 0 {
    return Err(f"remote prep failed: {prepared.stderr.trim()}")
  }
  let binary_sha = prepared.stdout.trim().split("\n")[0].trim()
  let image_meta = ssh_run(opts.host, "sudo -n docker image inspect '" + opts.image + "' --format '{{.Id}} {{.Architecture}} {{.Os}}'\n", 15000).stdout.trim()
  if !image_meta.starts_with("sha256:") {
    return Err(f"image inspect failed for {opts.image}: {image_meta}")
  }
  let image_id = image_meta.split(" ")[0].trim()
  print f"image-id={image_id}"
  print f"binary-sha256={binary_sha}"
  let pack = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + opts.host + " \"tar xf - -C '" + opts.stage + "/repo'\""
  let packing = sh(pack, 90000)
  if packing.exit != 0 {
    return Err(f"staging failed: {packing.stderr.trim()}")
  }
  let stages: List[Str] = ["ceiling", "direct-c", "direct-xsh", "relay-c", "relay-xsh"]
  for stage in stages {
    if !stage_selected(opts.only, stage) { continue }
    var phase = "direct"
    var adapter_mode = "c"
    var net_bench_flag = false
    if stage == "ceiling" { phase = "ceiling" }
    if stage == "direct-c" { phase = "direct"; adapter_mode = "c"; net_bench_flag = true }
    if stage == "direct-xsh" { phase = "direct"; adapter_mode = "xsh" }
    if stage == "relay-c" { phase = "relay"; adapter_mode = "c" }
    if stage == "relay-xsh" { phase = "relay"; adapter_mode = "xsh" }
    let result = run_stage(opts, stage, phase, adapter_mode, net_bench_flag, image_id, binary_sha, toolchain, lock_sha, commit, root, XSH_SHA_LINUX_X86_64, image_meta)
    match result {
      Ok(_) => ()
      Err(problem) => return Err(f"stage {stage}: {problem}")
    }
  }
  Ok(())
}

let outcome = try { run_host()? }
match outcome {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"goodput host driver error: {problem}"
    exit 1
  }
}
