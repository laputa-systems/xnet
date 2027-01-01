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
##! runs the interpreted net_bench paced baseline comparison); offered-rate
##! sweep stages sweep-kernel-wg, sweep-direct-c, sweep-direct-xsh,
##! sweep-relay-c, sweep-relay-xsh (N6-E-BENCH-002; paced `blast --rate-mbps`
##! at XNET_SWEEP_RATES_MBPS points; receipts land under
##! dev/n6/goodput/receipts/sweep/ and the summary is written by
##! dev/n6/goodput/sweep-summary.xsh).
##!
##! Usage: xsh dev/n6/goodput/run-host.xsh [--host H] [--image NAME]
##!   [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--relay-bin HOST_PATH]
##!   [--adapter-bin HOST_PATH] [--receipt-dest DIR]
##!   [--only STAGE[,STAGE...]] [--repeats N] [--duration-ms N]
##!   [--rtt-repeats N] [--max-wait-secs N] [--load-gate N] [--allow-dirty]
##!   [--sweep-rates MBPS[,MBPS...]]
##!
##! --relay-bin (env XNET_RELAY_BIN) and --adapter-bin (env
##! XNET_XSH_ADAPTER_BIN) stage an absolute executable path from the remote
##! host into a fresh --stage directory, verify its sha256 and mount it
##! read-only: the relay at /xnet-relay with XNET_RELAY_BIN=/xnet-relay, the
##! hybrid-compiled XSH adapter at /xnet-adapter-xsh with
##! XNET_XSH_ADAPTER_BIN=/xnet-adapter-xsh for stages with adapter_mode=xsh
##! only (C-adapter stages keep the built adapter). The wrapper header records
##! the staged path and sha256 of both.
##!
##! --only accepts `all` (the saturation stages), `sweep` (all five sweep
##! stages), or comma-separated stage names; `--only all,sweep` runs both.
##! --sweep-rates (env XNET_SWEEP_RATES_MBPS) overrides the offered-rate
##! points for the selected sweep stages; without it measure.xsh uses the
##! phase defaults (relay 50,100,125,150,200 Mbps; baseline/direct
##! 1000,2500,3500,4500,5500 Mbps). Each sweep stage runs its own container
##! and wrapper .txt per path; the JSON receipt carries schema
##! xnet-goodput-sweep-v1 with points[], rtt[] and reduced/reduced_reason
##! (reduced=true when repeats < 5 or fewer than 5 rate points).
##!
##! --load-gate N (env XNET_GOODPUT_LOAD_GATE) replaces the default load1
##! threshold cpus/4 with N for that run; the wrapper records the gate used,
##! load1 before/after, quiet=<load1 before <= gate> (the host was quiet when
##! the stage started; the after load1 includes the stage's own CPU) and
##! uncontended=<load1 before and after <= gate>.

use env
use process
use time

const XSH_SHA_LINUX_X86_64 = "bd0871b64f165c83db5c4ca4f4af838ede26d2018e5605d4c44f3caff44c90de"

type ProcOut = {exit: Int, stdout: Str, stderr: Str}

type Options = {
  host: Str,
  image: Str,
  tools: Str,
  stage: Str,
  bin: Str,
  relay_bin: Str?,
  adapter_bin: Str?,
  receipt_dest: Str,
  only: Str,
  repeats: Int,
  duration_ms: Int,
  flows: Int,
  rtt_repeats: Int,
  max_wait_secs: Int,
  load_gate: Float,
  allow_dirty: Bool,
  sweep_rates: Str,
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
  let sweep = stage.starts_with("sweep-")
  for part in only.split(",") {
    let name = part.trim()
    if name == stage { return true }
    if sweep and name == "sweep" { return true }
    if !sweep and name == "all" { return true }
  }
  false
}

proc valid_sweep_rates(text: Str) -> Bool {
  let pattern = rx"^[0-9., ]*$"
  pattern.matches(text)
}

proc find_xsh() -> Str {
  let explicit = env.get("XNET_XSH_BIN_HOST") ?? ""
  if !explicit.is_empty() { return explicit }
  match process.current_pid() {
    Ok(pid) => {
      let comm_text = sh(f"ps -p {pid} -o comm= 2>/dev/null | tr -d ' '", 5000).stdout.trim()
      if comm_text.starts_with("/") { return comm_text }
      let exe_text = sh(f"readlink /proc/{pid}/exe 2>/dev/null || true", 5000).stdout.trim()
      if !exe_text.is_empty() { return exe_text }
    }
    Err(_) => {}
  }
  sh("command -v xsh 2>/dev/null || true", 5000).stdout.trim()
}

proc run_sweep_summary(root: Str, options: Options) -> Result[Unit, Str] {
  let dir_text = f"{root}/{options.receipt_dest}/sweep"
  let xsh_path = find_xsh()
  if xsh_path.is_empty() {
    print f"sweep-summary: xsh not found; run: xsh dev/n6/goodput/sweep-summary.xsh --dir {dir_text}"
    return Ok(())
  }
  let out = sh(f"cd '{root}' && '{xsh_path}' dev/n6/goodput/sweep-summary.xsh --dir '{dir_text}'", 120000)
  let text = out.stdout.trim()
  if !text.is_empty() { print $text }
  if out.exit != 0 {
    return Err(f"sweep summary failed exit={out.exit} stderr={out.stderr.trim()}")
  }
  Ok(())
}

proc run_stage(options: Options, stage: Str, phase: Str, adapter_mode: Str, net_bench_flag: Bool, image_id: Str, binary_sha: Str, adapter_sha: Str, binary_rustc: Str, lock_sha: Str, source_commit: Str, root: Str, xsh_sha: Str, docker_meta: Str) -> Result[Unit, Str] {
  let override = options.load_gate > 0.0
  let state = host_state(options.host)
  let threshold = if override { options.load_gate } else { state.cpus.float() / 4.0 }
  let before = wait_quiet(options.host, threshold, options.max_wait_secs)
  print f"stage={stage} host={options.host} load_before={before.load1}/{before.load5}/{before.load15} threshold={threshold} override={override}"
  let _ = io.flush_stdout()
  let container = f"xnet-goodput-{stage}-{time.now()}"
  let receipt_name = f"{stage}.json"
  let net_bench_value = if net_bench_flag { "1" } else { "0" }
  let sweep = stage.starts_with("sweep-")
  var sweep_path = ""
  if stage == "sweep-kernel-wg" { sweep_path = "kernel-wg" }
  if stage == "sweep-direct-c" or stage == "sweep-direct-xsh" { sweep_path = "xnet-direct" }
  if stage == "sweep-relay-c" or stage == "sweep-relay-xsh" { sweep_path = "xnet-relay" }
  let timeout_secs = if sweep { 1800 } else { 900 }
  let ssh_timeout_ms = if sweep { 1900000 } else { 960000 }
  let relay_mount = if options.relay_bin != null { " -e XNET_RELAY_BIN=/xnet-relay -v '" + options.stage + "/relay-bin:/xnet-relay:ro'" } else { "" }
  let adapter_override = options.adapter_bin != null and adapter_mode == "xsh"
  let adapter_mount = if adapter_override {
    " -e XNET_XSH_ADAPTER_BIN=/xnet-adapter-xsh -v '" + options.stage + "/adapter-bin:/xnet-adapter-xsh:ro'"
  } else { "" }
  let docker_script = "set -eu\n" +
    "sudo -n timeout -k 10 " + f"{timeout_secs}" + " docker run --rm --privileged --network none --name '" + container + "'" +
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
    " -e XNET_SWEEP_RATES_MBPS='" + options.sweep_rates + "'" +
    " -v '" + options.stage + "/repo:/xnet:ro'" +
    " -v '" + options.stage + "/out:/out'" +
    " -v '" + options.bin + ":/bin/goodput:ro'" +
    " -v '" + options.tools + "/xsh:/xsh:ro'" +
    relay_mount +
    adapter_mount +
    " '" + options.image + "' /xsh /xnet/dev/n6/goodput/measure.xsh\n"
  let docker_line = docker_script.replace("\n", with: "; ").trim()
  let run_out = ssh_run(options.host, docker_script, ssh_timeout_ms)
  let after = host_state(options.host)
  let before_ok = before.load1 <= threshold
  let after_ok = after.load1 <= threshold
  let uncontended = before_ok and after_ok
  let gate_source = if override { "load_gate override" } else { "cpus/4" }
  let base_dest = f"{root}/{options.receipt_dest}"
  let dest = if sweep { f"{base_dest}/sweep" } else { base_dest }
  let _ = sh(f"mkdir -p {dest}", 5000)
  let date_text = sh("date -u +%Y-%m-%dT%H:%M:%SZ", 5000).stdout.trim()
  let driver_host = sh("hostname", 5000).stdout.trim()
  var header = ""
  header += "== xnet N6 compiled-generator goodput receipt ==\n"
  if sweep {
    header += "case=N6-E-BENCH-002\n"
    header += "measurement=sweep\n"
    header += f"sweep_path={sweep_path}\n"
  } else {
    header += "case=N5-E-BENCH-002/N6-B-UNIT-003\n"
  }
  header += f"stage={stage}\n"
  header += f"phase={phase}\n"
  header += f"adapter_mode={adapter_mode}\n"
  if adapter_override {
    header += f"xsh_adapter_bin={options.adapter_bin} mounted=/xnet-adapter-xsh\n"
    header += f"xsh_adapter_sha256={adapter_sha}\n"
  } else if options.adapter_bin != null {
    header += "xsh_adapter_override=unused (adapter_mode=c runs the C adapter)\n"
  }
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
  if sweep {
    let rates_label = if options.sweep_rates.trim().is_empty() { "phase-default (relay 50,100,125,150,200; baseline/direct 1000,2500,3500,4500,5500)" } else { options.sweep_rates.trim() }
    header += f"sweep_rates_mbps={rates_label}\n"
    header += "sweep_plan=5-8 points per path, 5 repeats, 2-5 s per point; the JSON carries reduced=true when repeats<5 or points<5 (with reduced_reason); sustainable operating points are computed by dev/n6/goodput/sweep-summary.xsh into sweep/summary.md\n"
  }
  header += f"docker_command=ssh {options.host} {docker_line}\n"
  header += "receipt_legend=measure lines are per-repeat results; raw-blast/raw-sink/raw-client/raw-server lines are the generator output; the JSON receipt carries the full row set (sink goodput, offered, loss, per-process CPU per GiB, container cgroup CPU per GiB)\n"
  if sweep {
    header += "sweep_receipt_legend=sweep measure lines carry path, rate_mbps (offered target), per_flow_mbps, offered_mbps, rate_actual_mbps, rate_error_percent, sink_goodput_mbps, loss_percent and CPU per GiB per point; the JSON receipt has schema xnet-goodput-sweep-v1 with points[] and rtt[]\n"
  }
  header += "\n"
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
    tools: env.get("XNET_TOOLS_DIR") ?? "/home/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad",
    stage: env.get("XNET_STAGE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput",
    bin: env.get("XNET_GOODPUT_BIN_REMOTE") ?? "/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-target/release/goodput",
    relay_bin: e"XNET_RELAY_BIN" ?? null,
    adapter_bin: e"XNET_XSH_ADAPTER_BIN" ?? null,
    receipt_dest: env.get("XNET_GOODPUT_RECEIPT_DEST") ?? "dev/n6/goodput/receipts",
    only: env.get("XNET_GOODPUT_ONLY") ?? "all",
    repeats: (env.get("XNET_GOODPUT_REPEATS") ?? "5").parse_int() ?? 5,
    duration_ms: (env.get("XNET_GOODPUT_DURATION_MS") ?? "2000").parse_int() ?? 2000,
    flows: (env.get("XNET_GOODPUT_FLOWS") ?? "4").parse_int() ?? 4,
    rtt_repeats: (env.get("XNET_GOODPUT_RTT_REPEATS") ?? "3").parse_int() ?? 3,
    max_wait_secs: (env.get("XNET_GOODPUT_MAX_WAIT_SECS") ?? "600").parse_int() ?? 600,
    load_gate: (env.get("XNET_GOODPUT_LOAD_GATE") ?? "0").parse_float() ?? 0.0,
    allow_dirty: (env.get("XNET_ALLOW_DIRTY") ?? "") == "1",
    sweep_rates: env.get("XNET_SWEEP_RATES_MBPS") ?? "",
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
    } else if argument == "--relay-bin" and index + 1 < args.len() {
      opts.relay_bin = args[index + 1]
      index += 2
    } else if argument == "--adapter-bin" and index + 1 < args.len() {
      opts.adapter_bin = args[index + 1]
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
    } else if argument == "--sweep-rates" and index + 1 < args.len() {
      opts.sweep_rates = args[index + 1]
      index += 2
    } else if argument == "--allow-dirty" {
      opts.allow_dirty = true
      index += 1
    } else if argument == "--help" {
      print "usage: xsh dev/n6/goodput/run-host.xsh [--host H] [--image NAME] [--tools DIR] [--stage DIR] [--bin HOST_PATH] [--relay-bin HOST_PATH] [--adapter-bin HOST_PATH] [--receipt-dest DIR] [--only STAGE[,STAGE...]|all|sweep] [--repeats N] [--duration-ms N] [--flows N] [--rtt-repeats N] [--max-wait-secs N] [--load-gate N] [--sweep-rates MBPS[,MBPS...]] [--allow-dirty]"
      return Ok(())
    } else {
      return Err(f"bad option {argument}")
    }
  }
  if !valid_sweep_rates(opts.sweep_rates) {
    return Err(f"bad --sweep-rates value: {opts.sweep_rates} (expected comma-separated Mbps numbers)")
  }
  if let relay_bin = opts.relay_bin {
    if !relay_bin.starts_with("/") or !rx"^/[A-Za-z0-9_./-]+$".matches(relay_bin) {
      return Err("XNET_RELAY_BIN must be a safe absolute path on the remote host")
    }
    for component in relay_bin.split("/") {
      if component == "." or component == ".." { return Err("XNET_RELAY_BIN must not contain dot components") }
    }
  }
  if let adapter_bin = opts.adapter_bin {
    if !adapter_bin.starts_with("/") or !rx"^/[A-Za-z0-9_./-]+$".matches(adapter_bin) {
      return Err("XNET_XSH_ADAPTER_BIN must be a safe absolute path on the remote host")
    }
    for component in adapter_bin.split("/") {
      if component == "." or component == ".." { return Err("XNET_XSH_ADAPTER_BIN must not contain dot components") }
    }
  }
  if opts.relay_bin != null or opts.adapter_bin != null {
    if !opts.stage.starts_with("/") or !rx"^/[A-Za-z0-9_./-]+$".matches(opts.stage) {
      return Err("a staged relay or adapter binary requires a safe absolute stage path")
    }
    for component in opts.stage.split("/") {
      if component == "." or component == ".." { return Err("stage must not contain dot components") }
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
  let staged_prepare = if opts.relay_bin != null or opts.adapter_bin != null {
    "if test -e '" + opts.stage + "' || test -L '" + opts.stage + "'; then printf '%s\\n' 'binary stage already exists' >&2; exit 1; fi\n" +
    "mkdir '" + opts.stage + "'\n"
  } else { "" }
  let relay_prepare = if let relay_bin = opts.relay_bin {
    "if ! test -f '" + relay_bin + "' || ! test -x '" + relay_bin + "' || test -L '" + relay_bin + "'; then printf '%s\\n' 'invalid relay binary' >&2; exit 1; fi\n" +
    "cp '" + relay_bin + "' '" + opts.stage + "/relay-bin'\n" +
    "source_sum=$(sha256sum '" + relay_bin + "')\n" +
    "staged_sum=$(sha256sum '" + opts.stage + "/relay-bin')\n" +
    "source_hash=$(printf '%s' \"$source_sum\" | cut -d' ' -f1)\n" +
    "staged_hash=$(printf '%s' \"$staged_sum\" | cut -d' ' -f1)\n" +
    "test \"$source_hash\" = \"$staged_hash\"\n"
  } else { "" }
  let adapter_prepare = if let adapter_bin = opts.adapter_bin {
    "if ! test -f '" + adapter_bin + "' || ! test -x '" + adapter_bin + "' || test -L '" + adapter_bin + "'; then printf '%s\\n' 'invalid adapter binary' >&2; exit 1; fi\n" +
    "cp '" + adapter_bin + "' '" + opts.stage + "/adapter-bin'\n" +
    "source_sum=$(sha256sum '" + adapter_bin + "')\n" +
    "staged_sum=$(sha256sum '" + opts.stage + "/adapter-bin')\n" +
    "source_hash=$(printf '%s' \"$source_sum\" | cut -d' ' -f1)\n" +
    "staged_hash=$(printf '%s' \"$staged_sum\" | cut -d' ' -f1)\n" +
    "test \"$source_hash\" = \"$staged_hash\"\n"
  } else { "" }
  let stage_dirs = if opts.relay_bin != null or opts.adapter_bin != null {
    "mkdir '" + opts.stage + "/repo' '" + opts.stage + "/out'\n"
  } else {
    "rm -rf '" + opts.stage + "/repo' '" + opts.stage + "/out'\n" +
    "mkdir -p '" + opts.stage + "/repo' '" + opts.stage + "/out'\n"
  }
  let prepare = "set -eu\n" +
    "test -x '" + opts.tools + "/xsh'\n" +
    "test \"$(sha256sum '" + opts.tools + "/xsh' | cut -d' ' -f1)\" = '" + XSH_SHA_LINUX_X86_64 + "'\n" +
    "test -x '" + opts.bin + "'\n" +
    staged_prepare +
    relay_prepare +
    adapter_prepare +
    stage_dirs +
    "sha256sum '" + opts.bin + "' | cut -d' ' -f1\n" +
    (if opts.adapter_bin != null { "printf 'adapter-sha256=%s\\n' \"$(sha256sum '" + opts.stage + "/adapter-bin' | cut -d' ' -f1)\"\n" } else { "" })
  let prepared = ssh_run(opts.host, prepare, 30000)
  if prepared.exit != 0 {
    return Err(f"remote prep failed: {prepared.stderr.trim()}")
  }
  let prepared_lines = prepared.stdout.trim().split("\n")
  let binary_sha = prepared_lines[0].trim()
  var adapter_sha = ""
  for line in prepared_lines {
    let trimmed = line.trim()
    if trimmed.starts_with("adapter-sha256=") { adapter_sha = trimmed["adapter-sha256=".byte_len()..] }
  }
  if opts.adapter_bin != null and adapter_sha.is_empty() {
    return Err("adapter binary sha256 missing after staging")
  }
  let image_meta = ssh_run(opts.host, "sudo -n docker image inspect '" + opts.image + "' --format '{{.Id}} {{.Architecture}} {{.Os}}'\n", 15000).stdout.trim()
  if !image_meta.starts_with("sha256:") {
    return Err(f"image inspect failed for {opts.image}: {image_meta}")
  }
  let image_id = image_meta.split(" ")[0].trim()
  print f"image-id={image_id}"
  print f"binary-sha256={binary_sha}"
  if opts.adapter_bin != null {
    print f"adapter-bin={opts.adapter_bin}"
    print f"adapter-sha256={adapter_sha}"
  }
  let pack = "tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C '" + root + "' . 2>/dev/null | ssh -o BatchMode=yes " + opts.host + " \"tar xf - -C '" + opts.stage + "/repo'\""
  let packing = sh(pack, 90000)
  if packing.exit != 0 {
    return Err(f"staging failed: {packing.stderr.trim()}")
  }
  let stages: List[Str] = ["ceiling", "direct-c", "direct-xsh", "relay-c", "relay-xsh", "sweep-kernel-wg", "sweep-direct-c", "sweep-direct-xsh", "sweep-relay-c", "sweep-relay-xsh"]
  var sweep_stages_run = 0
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
    if stage == "sweep-kernel-wg" { phase = "sweep-baseline"; adapter_mode = "none"; sweep_stages_run += 1 }
    if stage == "sweep-direct-c" { phase = "sweep-direct"; adapter_mode = "c"; sweep_stages_run += 1 }
    if stage == "sweep-direct-xsh" { phase = "sweep-direct"; adapter_mode = "xsh"; sweep_stages_run += 1 }
    if stage == "sweep-relay-c" { phase = "sweep-relay"; adapter_mode = "c"; sweep_stages_run += 1 }
    if stage == "sweep-relay-xsh" { phase = "sweep-relay"; adapter_mode = "xsh"; sweep_stages_run += 1 }
    let result = run_stage(opts, stage, phase, adapter_mode, net_bench_flag, image_id, binary_sha, adapter_sha, toolchain, lock_sha, commit, root, XSH_SHA_LINUX_X86_64, image_meta)
    match result {
      Ok(_) => ()
      Err(problem) => return Err(f"stage {stage}: {problem}")
    }
  }
  if sweep_stages_run > 0 {
    match run_sweep_summary(root, opts) {
      Ok(_) => ()
      Err(problem) => return Err(f"sweep summary: {problem}")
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
