##! Compiled-relay qualification harness: host-driver relay-bin validation
##! (netns and soak) and measure.xsh --mode compiled-relay gate parsing.
use path
use process

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}
type Output = {code: Int, stdout: Str, stderr: Str}

proc capture_argv(argv: List[Str], env: Map[Bytes], timeout: Duration) -> Result[Output, Error] {
  let command = process.command_argv(argv[0], argv, env: env, timeout: timeout)
  let out = process.capture(command)?
  Ok(Output(code: out.status.exit_code() ?? -1, stdout: out.stdout.utf8() ?? "", stderr: out.stderr.utf8() ?? ""))
}

proc stub_ssh(marker: Path, dir: Path) -> Result[Unit, Error] {
  dir.mkdir()?
  let stub = dir / "ssh"
  stub.write(f"#!/bin/sh\n: > '{marker}'\nexit 77\n", mode: 0o755)?
  stub.chmod(0o755)?
  Ok(())
}

proc base_env(stub_dir: Path) -> Map[Bytes] {
  {PATH: bytes.from_text(f"{stub_dir}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"), XSH_MODULE_PATH: bytes.from_text("")}
}

proc run_n3(driver: Str, arguments: List[Str], envs: Map[Bytes]) -> Result[Output, Error] {
  capture_argv(["/bin/sh", driver, @arguments], envs, 20s)
}

test run_n3_rejects_invalid_relay_bin_without_contacting_the_host { |ctx| {
  let root = path.absolute(p".")?.display()
  let dir = fp"{ctx.temp_root}/run-n3-relay-bin"
  let stub_dir = fp"{dir}/bin"
  let marker = fp"{dir}/ssh-called"
  dir.mkdir()?
  stub_ssh(marker, stub_dir)?
  let driver = f"{root}/tests/netns/run-n3.sh"
  var envs = base_env(stub_dir)
  envs["XNET_HOST"] = bytes.from_text("stub-host")
  envs["XNET_STAGE"] = bytes.from_text("/home/nowhere/xnet-stage-test")
  envs["XNET_RECEIPT_DEST"] = bytes.from_text(f"{dir}/receipts")
  envs["XNET_ALLOW_DIRTY"] = bytes.from_text("1")
  let relative = run_n3(driver, ["--relay-bin", "relative/path", "n3-daemon"], envs)?
  assert relative.code == 1 and "relay binary must be an absolute path" in relative.stderr
  assert "relative/path" in relative.stderr
  let empty = run_n3(driver, ["--relay-bin", "", "n3-daemon"], envs)?
  assert empty.code == 1 and "relay binary must be an absolute path" in empty.stderr
  let parent = run_n3(driver, ["--relay-bin=/opt/a/../b", "n3-daemon"], envs)?
  assert parent.code == 1 and "dot components" in parent.stderr
  let dot = run_n3(driver, ["--relay-bin", "/opt/./bin", "n3-daemon"], envs)?
  assert dot.code == 1 and "dot components" in dot.stderr
  let quoting = run_n3(driver, ["--relay-bin", "/opt/relay bin", "n3-daemon"], envs)?
  assert quoting.code == 1 and "unsupported characters" in quoting.stderr
  let bad_option = run_n3(driver, ["--bogus", "n3-daemon"], envs)?
  assert bad_option.code == 2 and "unknown option" in bad_option.stderr
  let help = run_n3(driver, ["--help"], envs)?
  assert help.code == 0 and help.stdout.starts_with("usage: sh tests/netns/run-n3.sh ")
  assert !marker.exists()?
  var env_value = base_env(stub_dir)
  env_value["XNET_HOST"] = bytes.from_text("stub-host")
  env_value["XNET_STAGE"] = bytes.from_text("/home/nowhere/xnet-stage-test")
  env_value["XNET_ALLOW_DIRTY"] = bytes.from_text("1")
  env_value["XNET_RELAY_BIN_HOST"] = bytes.from_text("")
  let empty_env = run_n3(driver, ["n3-daemon"], env_value)?
  assert empty_env.code == 1 and "relay binary must be an absolute path" in empty_env.stderr
  assert !marker.exists()?
} }

test soak_run_host_validates_relay_bin_before_the_host { |ctx| {
  let root = path.absolute(p".")?.display()
  let dir = fp"{ctx.temp_root}/soak-relay-bin"
  let stub_dir = fp"{dir}/bin"
  let marker = fp"{dir}/ssh-called"
  dir.mkdir()?
  stub_ssh(marker, stub_dir)?
  let driver = f"{root}/dev/n6/soak/run-host.xsh"
  let envs = base_env(stub_dir)
  let bad = capture_argv([ctx.xsh_bin.display(), driver, "--allow-dirty", "--relay-bin", "relative", "--smoke"], envs, 20s)?
  assert bad.code == 1 and "must be a safe absolute path" in bad.stderr
  let parent = capture_argv([ctx.xsh_bin.display(), driver, "--allow-dirty", "--relay-bin", "/opt/a/../b", "--smoke"], envs, 20s)?
  assert parent.code == 1 and "dot components" in parent.stderr
  let status = capture_argv([ctx.xsh_bin.display(), driver, "--relay-bin", "/opt/relay", "--status", "--name", "xnet-soak-test"], envs, 20s)?
  assert status.code == 1 and "only valid when launching" in status.stderr
  assert !marker.exists()?
  var env_value = base_env(stub_dir)
  env_value["XNET_RELAY_BIN_HOST"] = bytes.from_text("relative")
  let env_bad = capture_argv([ctx.xsh_bin.display(), driver, "--allow-dirty", "--smoke"], env_value, 20s)?
  assert env_bad.code == 1 and "must be a safe absolute path" in env_bad.stderr
  assert !marker.exists()?
  let reachable = capture_argv([ctx.xsh_bin.display(), driver, "--allow-dirty", "--relay-bin", "/opt/relay", "--smoke",
    "--stage", f"{dir}/stage", "--name", "xnet-soak-test"], envs, 20s)?
  assert reachable.code != 0 and "remote prep failed" in reachable.stderr
  assert marker.exists()?
} }

pure gate_value(text: Str, name: Str) -> Str {
  let prefix = f"GATE {name}="
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with(prefix) {
      let rest = line[prefix.byte_len()..line.byte_len()]
      return rest.fields().get(0) ?? ""
    }
  }
  ""
}

proc run_measure(ctx: TestCtx, arguments: List[Str]) -> Result[Output, Error] {
  let root = path.absolute(p".")?.display()
  capture_argv([ctx.xsh_bin.display(), f"{root}/dev/n6/native-compile/measure.xsh", @arguments],
    {XSH_MODULE_PATH: bytes.from_text("")}, 60s)
}

test measure_compiled_relay_gates { |ctx| {
  let dir = fp"{ctx.temp_root}/measure-compiled-relay"
  dir.mkdir()?
  let binary = fp"{dir}/fake-relay"
  binary.write("not a real relay binary", mode: 0o755)?
  let throughput = fp"{dir}/throughput.txt"
  throughput.write("""# synthetic summary for the compiled-relay gate parser test
session=harness-test
relay_sustainable_mbps_loss1_compiled_c=200
relay_sustainable_mbps_loss1_interpreted_c=150
relay_saturation_mbps_compiled_c=300
relay_saturation_mbps_interpreted_c=250
relay_cpu_ms_per_gib_compiled_c=30000
relay_cpu_ms_per_gib_interpreted_c=55000
relay_total_cpu_ms_per_gib_compiled_c=40000
relay_total_cpu_ms_per_gib_interpreted_c=70000
relay_sustainable_mbps_loss1_compiled_xsh=125
relay_sustainable_mbps_loss1_interpreted_xsh=125
relay_saturation_mbps_compiled_xsh=200
relay_saturation_mbps_interpreted_xsh=190
relay_cpu_ms_per_gib_compiled_xsh=32000
relay_cpu_ms_per_gib_interpreted_xsh=50000
relay_total_cpu_ms_per_gib_compiled_xsh=42000
relay_total_cpu_ms_per_gib_interpreted_xsh=65000
""", mode: 0o600)?
  let functional = fp"{dir}/functional.txt"
  functional.write("""relay_functional_sections=n3-direct-relay,n3-daemon
relay_functional_failures=0
relay_functional_expected=n3-direct-relay,n3-daemon
""", mode: 0o600)?
  let passing = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--target", "test",
    "--relay-throughput-receipt", throughput.display(), "--functional-receipt", functional.display()])?
  assert passing.code == 0, passing.stderr
  assert "== xnet N6-B-UNIT-004 compiled relay qualification gate measurement ==" in passing.stdout
  assert "case=N6-B-UNIT-004" in passing.stdout
  assert "qualification_claim=false" in passing.stdout
  assert "mode=compiled-relay" in passing.stdout
  assert "binary_sha256=" in passing.stdout and "binary_bytes=" in passing.stdout
  assert "xsh_runtime=" in passing.stdout and "xsh_sha256=" in passing.stdout
  assert "gate_size_note=" in passing.stdout and "PROPOSED" in passing.stdout
  assert gate_value(passing.stdout, "relay_size") == "PASS"
  assert gate_value(passing.stdout, "size") == "PASS"
  assert gate_value(passing.stdout, "idle_memory") == "UNRUN"
  assert gate_value(passing.stdout, "relay_throughput") == "PASS"
  assert gate_value(passing.stdout, "relay_functional") == "PASS"
  assert gate_value(passing.stdout, "native_compile") == "UNRUN"
  assert "GATE relay_size=PASS (proposed" in passing.stdout
  assert "GATE size=PASS (proposed" in passing.stdout
  assert "target_compare kind=relay_size " in passing.stdout and "proposed=true" in passing.stdout
  assert "session=harness-test" in passing.stdout
  assert "target_compare kind=relay_throughput adapter=c " in passing.stdout
  assert "sustainable_ratio=1.333" in passing.stdout
  assert "relay_cpu_ratio=0.545" in passing.stdout
  assert "target_compare kind=relay_throughput adapter=xsh " in passing.stdout
  assert "sustainable_ratio=1.000" in passing.stdout
  let oversized = run_measure(ctx, ["--mode", "compiled-relay", "--binary", ctx.xsh_bin.display(), "--target", "test"])?
  assert oversized.code == 0, oversized.stderr
  assert gate_value(oversized.stdout, "relay_size") == "FAIL"
  assert gate_value(oversized.stdout, "size") == "FAIL"
  assert gate_value(oversized.stdout, "idle_memory") == "UNRUN"
  assert gate_value(oversized.stdout, "relay_throughput") == "UNRUN"
  assert gate_value(oversized.stdout, "relay_functional") == "UNRUN"
  assert gate_value(oversized.stdout, "native_compile") == "FAIL"
  assert "target_compare kind=relay_size bytes=" in oversized.stdout and "status=OVER-TARGET proposed=true" in oversized.stdout
  let missing = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(),
    "--relay-throughput-receipt", f"{dir}/absent-throughput.txt",
    "--functional-receipt", f"{dir}/absent-functional.txt"])?
  assert missing.code == 0, missing.stderr
  assert gate_value(missing.stdout, "relay_throughput") == "UNRUN"
  assert gate_value(missing.stdout, "relay_functional") == "UNRUN"
  assert "reason=throughput-receipt-missing" in missing.stdout
  assert "reason=functional-receipt-missing" in missing.stdout
  let failed = fp"{dir}/functional-failed.txt"
  failed.write("relay_functional_sections=n3-direct-relay\nrelay_functional_failures=2\n", mode: 0o600)?
  let failed_run = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--functional-receipt", failed.display()])?
  assert gate_value(failed_run.stdout, "relay_functional") == "FAIL"
  let partial = fp"{dir}/functional-partial.txt"
  partial.write("relay_functional_sections=n3-direct-relay\nrelay_functional_failures=0\nrelay_functional_unrun=n3-soak\n", mode: 0o600)?
  let partial_run = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--functional-receipt", partial.display()])?
  assert gate_value(partial_run.stdout, "relay_functional") == "UNRUN"
  assert "reason=partial-coverage" in partial_run.stdout
  let mismatch = fp"{dir}/functional-mismatch.txt"
  mismatch.write("relay_functional_sections=n3-direct-relay\nrelay_functional_failures=0\nrelay_functional_relay_sha256=0000\n", mode: 0o600)?
  let mismatch_run = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--functional-receipt", mismatch.display()])?
  assert gate_value(mismatch_run.stdout, "relay_functional") == "FAIL"
  assert "reason=relay-sha256-mismatch" in mismatch_run.stdout
  let below = fp"{dir}/throughput-below.txt"
  below.write("""relay_sustainable_mbps_loss1_compiled_c=100
relay_sustainable_mbps_loss1_interpreted_c=150
relay_saturation_mbps_compiled_c=300
relay_saturation_mbps_interpreted_c=250
relay_cpu_ms_per_gib_compiled_c=30000
relay_cpu_ms_per_gib_interpreted_c=55000
relay_sustainable_mbps_loss1_compiled_xsh=125
relay_sustainable_mbps_loss1_interpreted_xsh=125
relay_saturation_mbps_compiled_xsh=200
relay_saturation_mbps_interpreted_xsh=190
relay_cpu_ms_per_gib_compiled_xsh=32000
relay_cpu_ms_per_gib_interpreted_xsh=50000
""", mode: 0o600)?
  let below_run = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--relay-throughput-receipt", below.display()])?
  assert gate_value(below_run.stdout, "relay_throughput") == "FAIL"
  assert "compiled-sustainable-below-interpreted" in below_run.stdout
  let incomplete = fp"{dir}/throughput-incomplete.txt"
  incomplete.write("relay_sustainable_mbps_loss1_compiled_c=200\n", mode: 0o600)?
  let incomplete_run = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--relay-throughput-receipt", incomplete.display()])?
  assert gate_value(incomplete_run.stdout, "relay_throughput") == "UNRUN"
  assert "reason=missing-keys" in incomplete_run.stdout
  let incompatible_direct = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--throughput-receipt", "x"])?
  assert incompatible_direct.code == 2 and "--throughput-receipt is only valid" in incompatible_direct.stderr
  let incompatible_relay = run_measure(ctx, ["--mode", "compiled-candidate", "--binary", binary.display(), "--functional-receipt", "x"])?
  assert incompatible_relay.code == 2 and "--functional-receipt is only valid for compiled-relay" in incompatible_relay.stderr
  let incompatible_script = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--idle-script", "x"])?
  assert incompatible_script.code == 2 and "--idle-script is only valid" in incompatible_script.stderr
  let spawn_arg = run_measure(ctx, ["--mode", "compiled-relay", "--binary", binary.display(), "--spawn-arg", "x"])?
  assert spawn_arg.code == 2 and "--spawn-arg requires --spawn" in spawn_arg.stderr
} }

test compiled_relay_summary_reduces_committed_receipts { |ctx| {
  let root = path.absolute(p".")?.display()
  let dir = fp"{ctx.temp_root}/compiled-relay-summary"
  dir.mkdir()?
  let out_path = fp"{dir}/throughput-summary.txt"
  let invoked = capture_argv([ctx.xsh_bin.display(), f"{root}/dev/n6/goodput/compiled-relay-summary.xsh",
    "--interpreted-dir", f"{root}/dev/n6/goodput/receipts/compiled-relay/interpreted",
    "--compiled-dir", f"{root}/dev/n6/goodput/receipts/compiled-relay/compiled",
    "--session", "harness-test", "--out", out_path.display()],
    {XSH_MODULE_PATH: bytes.from_text("")}, 60s)?
  assert invoked.code == 0, invoked.stderr
  let text = out_path.read_text()?
  assert kv_check(text, "session") == "harness-test"
  assert kv_check(text, "relay_sustainable_mbps_loss1_compiled_c") == "150.000"
  assert kv_check(text, "relay_sustainable_mbps_loss1_interpreted_c") == "200.000"
  assert kv_check(text, "relay_sustainable_mbps_loss1_compiled_xsh") == "125.000"
  assert kv_check(text, "relay_sustainable_mbps_loss1_interpreted_xsh") == "200.000"
  assert kv_check(text, "relay_saturation_mbps_compiled_c") == "29.910"
  assert kv_check(text, "relay_saturation_mbps_interpreted_c") == "105.130"
  assert kv_check(text, "relay_saturation_mbps_compiled_xsh") == "24.370"
  assert kv_check(text, "relay_saturation_mbps_interpreted_xsh") == "98.770"
  assert kv_check(text, "relay_cpu_ms_per_gib_compiled_c") == "293208.049"
  assert kv_check(text, "relay_cpu_ms_per_gib_interpreted_c") == "75579.008"
  assert kv_check(text, "relay_cpu_ms_per_gib_compiled_xsh") == "341978.348"
  assert kv_check(text, "relay_cpu_ms_per_gib_interpreted_xsh") == "76745.610"
  let gate = run_measure(ctx, ["--mode", "compiled-relay", "--binary", ctx.xsh_bin.display(),
    "--relay-throughput-receipt", out_path.display()])?
  assert gate.code == 0, gate.stderr
  assert gate_value(gate.stdout, "relay_throughput") == "FAIL"
  assert "target_compare kind=relay_throughput adapter=c " in gate.stdout
  assert "compiled-sustainable-below-interpreted" in gate.stdout
  assert "target_compare kind=relay_throughput adapter=xsh " in gate.stdout
} }

pure kv_check(text: Str, key: Str) -> Str {
  let prefix = key + "="
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.starts_with(prefix) {
      let rest = line[prefix.byte_len()..line.byte_len()]
      return rest.fields().get(0) ?? ""
    }
  }
  ""
}
