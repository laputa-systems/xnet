##! Path agent config validation, path-file mapping, atomic path file writes
##! and authenticated Ed25519 probe exchanges with keytool.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.path as paths
use discovery.probe as probe
use fs
use json
use net
use path.agentlib as agent
use path.machine as machine
use process

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const ALPHA_PUBLIC = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
const BETA_SEED = "TM0Imyj/ltqdtsNG7BFOD1uKMZ81q6Yk2oz27U+4pvs="
const BETA_PUBLIC = "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="

type TestCtx = {core_dir: Path, file: Path, name: Str, temp_root: Path, xsh_bin: Path}

pure is_answer(kind: probe.ProbeKind) -> Bool { kind == .Answer }
pure is_challenge(kind: probe.ProbeKind) -> Bool { kind == .Challenge }

pure sample_raw() -> agent.RawConfig {
  agent.RawConfig(
    device: "alpha",
    peer: "beta",
    adapter_pid: 4321,
    path_file: "/run/xnet/agent-alpha.path",
    candidates: ["192.0.2.10:51820", "192.0.2.11:51821"],
    relay_ready: true,
    probe_interval_ms: 100,
    control_seed: ALPHA_SEED,
    peer_control_key: BETA_PUBLIC,
    keytool_binary: "/usr/local/libexec/xnet-keytool",
    fallback_mode: "none",
  )
}

proc build_keytool(ctx: TestCtx, out: Path) -> Result[Unit, Error] {
  let outcome = process.capture(process.command_argv("sh", ["sh", "native/keytool/build.sh", out.display()]), max_output: 65536)
  let captured = match outcome {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"keytool build failed: {failure.message}"))
    }
  }
  if !captured.status.exited() {
    return Err(xerr.XnetError.Denied("keytool build terminated by a signal"))
  }
  let code = captured.status.exit_code() ?? -1
  if code != 0 {
    let stderr = captured.stderr.utf8() ?? ""
    return Err(xerr.XnetError.Denied(f"keytool build exited with {code}: {stderr.trim()}"))
  }
  let meta = out.metadata()?
  if meta.kind != "file" or !meta.owner_executable {
    return Err(xerr.XnetError.Invalid("keytool build produced no executable"))
  }
  Ok(())
}

proc private_dir(ctx: TestCtx, name: Str) -> Result[Path, Error] {
  let dir = fp"{ctx.temp_root}/{name}"
  dir.mkdir()?
  dir.chmod(0o700)?
  Ok(dir)
}

proc count_children(dir: Path) -> Result[Int, Error] {
  let entries = fs.children(dir)?
  var total = 0
  for _entry in entries { total += 1 }
  Ok(total)
}

test config_validation_accepts_valid_and_refuses_bad_fields {
  let base = sample_raw()
  let parsed = agent.parse_config_text(json.encode(base)?)?
  assert parsed.device == "alpha" and parsed.peer == "beta"
  assert parsed.adapter_pid == 4321
  assert parsed.path_file == p"/run/xnet/agent-alpha.path"
  assert parsed.relay_ready
  assert parsed.probe_interval_ms == 100
  assert parsed.fallback_mode == "none"
  assert parsed.control_seed == id.key_from_text(ALPHA_SEED)?
  assert parsed.peer_control_key == id.key_from_text(BETA_PUBLIC)?
  assert parsed.keytool_binary == p"/usr/local/libexec/xnet-keytool"
  assert parsed.candidates.len() == 2
  assert parsed.candidates[0].address == "192.0.2.10" and parsed.candidates[0].port == 51820
  assert parsed.candidates[1].address == "192.0.2.11" and parsed.candidates[1].port == 51821

  var bad = base
  bad.device = "Alpha"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.peer = "beta-"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.adapter_pid = 0
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.adapter_pid = -5
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)

  bad = base
  bad.path_file = "run/xnet/a.path"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.path_file = "/run/xnet/../a.path"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.path_file = "/run/xnet/a.path "
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.path_file = "/"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)

  bad = base
  bad.candidates = []
  assert agent.parse_config_text(json.encode(bad)?) is Ok(_)
  bad = base
  bad.candidates = ["127.0.0.1:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Ok(_)
  bad = base
  bad.candidates = ["0.0.0.0:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["224.0.0.1:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["255.255.255.255:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:0"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:65536"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:51820:1"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:abc"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:51820", "192.0.2.10:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.candidates = ["192.0.2.10:51820", "192.0.2.11:51820", "192.0.2.12:51820",
    "192.0.2.13:51820", "192.0.2.14:51820", "192.0.2.15:51820", "192.0.2.16:51820",
    "192.0.2.17:51820", "192.0.2.18:51820", "192.0.2.19:51820", "192.0.2.20:51820",
    "192.0.2.21:51820", "192.0.2.22:51820", "192.0.2.23:51820", "192.0.2.24:51820",
    "192.0.2.25:51820", "192.0.2.26:51820"]
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)

  bad = base
  bad.probe_interval_ms = 0
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.probe_interval_ms = -1
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.probe_interval_ms = agent.MAX_PROBE_INTERVAL_MS + 1
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.probe_interval_ms = agent.MAX_PROBE_INTERVAL_MS
  assert agent.parse_config_text(json.encode(bad)?) is Ok(_)

  bad = base
  bad.relay_ready = false
  assert agent.parse_config_text(json.encode(bad)?)?.relay_ready == false

  bad = base
  bad.direct_peer = "10.0.0.2:51900"
  let with_peer = agent.parse_config_text(json.encode(bad)?)?
  if let peer = with_peer.direct_peer {
    assert peer.address == "10.0.0.2" and peer.port == 51900
  } else {
    fail "direct_peer did not parse"
  }
  bad = base
  bad.direct_peer = "0.0.0.0:51900"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.direct_peer = "10.0.0.2:0"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.direct_peer = "10.0.0.2"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)

  bad = base
  bad.control_seed = "not-base64!!"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.control_seed = (bytes.zero(31)?).base64()
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.peer_control_key = "not-base64!!"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.peer_control_key = (bytes.zero(32)?).base64()
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.peer_control_key = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.keytool_binary = "xnet-keytool"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.keytool_binary = "/usr/local/../bin/xnet-keytool"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.keytool_binary = "/usr/local/bin/xnet keytool"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)

  bad = base
  bad.fallback_mode = "direct"
  assert agent.parse_config_text(json.encode(bad)?) is Err(_)
  bad = base
  bad.fallback_mode = "relay"
  assert agent.parse_config_text(json.encode(bad)?)?.fallback_mode == "relay"
  bad = base
  bad.fallback_mode = "none"
  assert agent.parse_config_text(json.encode(bad)?)?.fallback_mode == "none"
  bad = base
  bad.fallback_mode = null
  assert agent.parse_config_text(json.encode(bad)?)?.fallback_mode == "none"
}

test path_file_text_maps_decisions_and_refuses_partial_direct {
  let target = ctl.Endpoint(address: "192.0.2.10", port: 51820, family: id.V4)
  assert agent.path_file_text(paths.initial(0))? == "mode=none\n"
  assert agent.path_file_text_for(paths.initial(0), null, "relay")? == "mode=relay\n"

  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  assert agent.path_file_text(relay)? == "mode=relay\n"
  let one = paths.transition(.ProbeAnswered(relay, target, 100, 10))
  assert agent.path_file_text(one)? == "mode=relay\n"
  let direct = paths.transition(.ProbeAnswered(one, target, 200, 10))
  assert agent.path_file_text(direct)? == "mode=direct peer=192.0.2.10:51820\n"

  var current = machine.start(0)
  current = machine.relay_ready(current, 0)
  assert agent.path_file_text(current.path)? == "mode=relay\n"
  current = machine.observe_endpoint(current, target)
  current = machine.probe_answered(current, target, 50, 10)
  assert agent.path_file_text(current.path)? == "mode=relay\n"
  current = machine.probe_answered(current, target, 100, 10)
  assert current.path.kind == .Direct
  assert agent.path_file_text(current.path)? == "mode=direct peer=192.0.2.10:51820\n"
  let silent = paths.transition(.Silence(current.path, 100 + paths.SILENCE_MS + 1))
  assert silent.kind == .Relay and agent.path_file_text(silent)? == "mode=relay\n"
  let failed = paths.transition(.ProbeFailed(current.path, 200))
  let failed2 = paths.transition(.ProbeFailed(failed, 300))
  let failed3 = paths.transition(.ProbeFailed(failed2, 400))
  assert failed3.kind == .Relay and agent.path_file_text(failed3)? == "mode=relay\n"

  let no_relay_direct = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(paths.initial(0), target, 100, 10)), target, 200, 10))
  assert no_relay_direct.kind == .Direct
  let gone = paths.transition(.Silence(no_relay_direct, 200 + paths.SILENCE_MS + 1))
  assert gone.kind == .None
  assert agent.path_file_text(gone)? == "mode=none\n"
  assert agent.path_file_text_for(gone, null, "relay")? == "mode=relay\n"
  assert agent.path_file_text_for(gone, target, "none")? == "mode=none\n"

  let broken: paths.PathState = paths.PathState(
    kind: .Direct, endpoint: null, answers: 0, failures: 0, last_rx_ms: null,
    changed_ms: 0, nat: .Unknown, relay_ok: true,
  )
  assert agent.path_file_text(broken) is Err(_)
  let v6: ctl.Endpoint = ctl.Endpoint(address: "2001:db8::1", port: 51820, family: id.V6)
  let direct_v6 = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(paths.initial(0), v6, 100, 10)), v6, 200, 10))
  assert direct_v6.kind == .Direct and agent.path_file_text(direct_v6) is Err(_)

  let override = ctl.Endpoint(address: "10.0.0.2", port: 51900, family: id.V4)
  assert agent.path_file_text_for(direct, override, "none")? == "mode=direct peer=10.0.0.2:51900\n"
  assert agent.path_file_text_for(relay, override, "none")? == "mode=relay\n"
  assert agent.path_file_text_for(paths.initial(0), override, "none")? == "mode=none\n"
}

test path_file_write_is_atomic_mode_0600_and_never_follows_symlinks { |ctx| {
  let dir = fp"{ctx.temp_root}/agent"
  dir.mkdir()?
  dir.chmod(0o700)?
  let file = fp"{dir}/alpha.path"
  agent.write_path_file(file, "mode=relay\n")?
  let meta = file.metadata()?
  assert meta.kind == "file" and meta.mode % 4096 == 384
  assert file.read_text()? == "mode=relay\n"
  agent.write_path_file(file, "mode=direct peer=192.0.2.10:51820\n")?
  assert file.read_text()? == "mode=direct peer=192.0.2.10:51820\n"
  let meta2 = file.metadata()?
  assert meta2.kind == "file" and meta2.mode % 4096 == 384

  let target = fp"{dir}/target"
  target.write("keep")?
  let link = fp"{dir}/link.path"
  link.symlink(to: target)?
  agent.write_path_file(link, "mode=relay\n")?
  assert target.read_text()? == "keep"
  let link_meta = link.metadata()?
  assert link_meta.kind == "file" and link_meta.mode % 4096 == 384
  assert link.read_text()? == "mode=relay\n"

  let wide = fp"{dir}/wide"
  wide.mkdir()?
  wide.chmod(0o777)?
  assert agent.write_path_file(fp"{wide}/path", "mode=relay\n") is Err(_)

  let blocked = fp"{dir}/blocked.path"
  blocked.mkdir()?
  assert agent.write_path_file(blocked, "mode=relay\n") is Err(_)
  let still_dir = blocked.metadata()?
  assert still_dir.kind == "dir"
}}

test load_config_reads_regular_json_file { |ctx| {
  let raw = sample_raw()
  let config_file = fp"{ctx.temp_root}/agent.json"
  config_file.write(json.encode(raw)?, mode: 0o600)?
  config_file.chmod(0o600)
  let loaded = agent.load_config(config_file)?
  assert loaded.device == "alpha" and loaded.peer == "beta"
  assert loaded.candidates.len() == 2
  assert agent.load_config(ctx.temp_root) is Err(_)
  assert agent.load_config(fp"{ctx.temp_root}/missing.json") is Err(_)
  let bad_file = fp"{ctx.temp_root}/bad.json"
  bad_file.write("not json", mode: 0o600)?
  bad_file.chmod(0o600)
  assert agent.load_config(bad_file) is Err(_)
  let text = json.encode(raw)?
  let wide_file = fp"{ctx.temp_root}/wide.json"
  wide_file.write(text)?
  wide_file.chmod(0o644)
  assert agent.load_config(wide_file) is Err(_)
  let group_file = fp"{ctx.temp_root}/group.json"
  group_file.write(text)?
  group_file.chmod(0o640)
  assert agent.load_config(group_file) is Err(_)
  let link_file = fp"{ctx.temp_root}/link.json"
  link_file.symlink(to: config_file)?
  assert agent.load_config(link_file) is Err(_)
  let big_file = fp"{ctx.temp_root}/big.json"
  big_file.write(bytes.zero(agent.MAX_CONFIG_BYTES + 1)?)?
  big_file.chmod(0o600)
  assert agent.load_config(big_file) is Err(_)
  let empty_file = fp"{ctx.temp_root}/empty.json"
  empty_file.write("")?
  empty_file.chmod(0o600)
  assert agent.load_config(empty_file) is Err(_)
}}

test keytool_file_form_refusal_fails_closed_without_argv_seed { |ctx| {
  let log = fp"{ctx.temp_root}/refuse-argv.log"
  let script_lines = [
    "#!/bin/sh",
    "printf 'argc=%s\\n' \"$#\" >> \"" + log.display() + "\"",
    "for a in \"$0\" \"$@\"; do printf 'arg=[%s]\\n' \"$a\" >> \"" + log.display() + "\"; done",
    "printf 'file form refused\\n' >&2",
    "exit 1",
  ]
  let script = fp"{ctx.temp_root}/refuse-keytool"
  script.write((script_lines |> join("\n")) + "\n", mode: 0o755)?
  script.chmod(0o755)
  let tmp = private_dir(ctx, "refuse-tmp")?
  let failed = agent.sign_probe_message(script, ALPHA_SEED, bytes.from_text("probe-sign"), tmp)
  let denied = match failed {
    Err(failure) => match failure {
      xerr.XnetError.Denied { .. } => true
      else => false
    }
    Ok(_) => false
  }
  assert denied
  assert (count_children(tmp)?) == 0
  let first_log = log.read_text()?
  assert first_log.find(ALPHA_SEED) == null
  assert first_log.find(id.key_text(id.key_from_text(ALPHA_SEED)?)?) == null
  assert first_log.find("ed-sign") != null
  assert first_log.find("xnet-seed-") != null

  let path_file = fp"{ctx.temp_root}/refuse.path"
  let raw = agent.RawConfig(
    device: "alpha", peer: "beta", adapter_pid: 1234, path_file: path_file.display(),
    candidates: ["127.0.0.1:51820"], relay_ready: false, probe_interval_ms: 100,
    control_seed: ALPHA_SEED, peer_control_key: BETA_PUBLIC,
    keytool_binary: script.display(), fallback_mode: "none",
  )
  let cfg = agent.parse_config_text(json.encode(raw)?)?
  let sock = net.udp_bind("127.0.0.1", 0)?
  defer { let _ = sock.close() }
  let outcome = agent.run_agent(cfg, sock, tmp, 1, null, false, false, false)
  let run_denied = match outcome {
    Err(failure) => match failure {
      xerr.XnetError.Denied { .. } => true
      else => false
    }
    Ok(_) => false
  }
  assert run_denied
  assert path_file.read_text()? == "mode=none\n"
  let all_log = log.read_text()?
  assert all_log.find(ALPHA_SEED) == null
  assert all_log.find("ed-sign") != null
  assert (count_children(tmp)?) == 0
}}

test signed_probe_messages_verify_with_keytool { |ctx| {
  let keytool = fp"{ctx.temp_root}/xnet-keytool"
  let _ = build_keytool(ctx, keytool)?
  let tmp = private_dir(ctx, "sign-tmp")?
  let nonce = bytes.from_ints([i for i in range(16)])?
  let payload = bytes.from_text("xnet-probe")
  let challenge_bytes = agent.signed_challenge(keytool, ALPHA_SEED, tmp, nonce, payload)?
  let decoded = probe.decode(challenge_bytes)?
  assert decoded.kind == .Challenge and decoded.nonce == nonce and decoded.payload == payload
  assert decoded.endpoint == null and decoded.auth.len() == probe.AUTH_BYTES
  assert probe.verify_auth(decoded, id.key_from_text(ALPHA_PUBLIC)?)?
  assert !(probe.verify_auth(decoded, id.key_from_text(BETA_PUBLIC)?)?)
  let tampered = probe.ProbeMessage(
    kind: decoded.kind, nonce: decoded.nonce, endpoint: decoded.endpoint,
    payload: bytes.from_text("xnet-probE"), auth: decoded.auth,
  )
  assert !(probe.verify_auth(tampered, id.key_from_text(ALPHA_PUBLIC)?)?)

  let observed = ctl.Endpoint(address: "192.0.2.7", port: 51820, family: id.V4)
  let answer_bytes = agent.signed_answer(keytool, BETA_SEED, tmp, challenge_bytes, observed)?
  let answer = probe.decode(answer_bytes)?
  assert answer.kind == .Answer and answer.nonce == nonce and answer.payload == payload
  if let ep = answer.endpoint { assert ep == observed } else { fail "signed answer carries no endpoint" }
  assert probe.verify_auth(answer, id.key_from_text(BETA_PUBLIC)?)?
  assert !(probe.verify_auth(answer, id.key_from_text(ALPHA_PUBLIC)?)?)
  assert agent.signed_answer(keytool, BETA_SEED, tmp, answer_bytes, observed) is Err(_)
  assert agent.signed_answer(keytool, BETA_SEED, tmp, challenge_bytes, ctl.Endpoint(address: "0.0.0.0", port: 0, family: id.V4)) is Err(_)
  assert (count_children(tmp)?) == 0
  assert agent.sign_probe_message(keytool, ALPHA_SEED, bytes.from_text("probe-sign"), tmp)? == agent.sign_probe_message(keytool, ALPHA_SEED, bytes.from_text("probe-sign"), tmp)?
  assert (count_children(tmp)?) == 0
}}

test forged_challenge_is_ignored_and_authenticated_challenge_answered { |ctx| {
  let keytool = fp"{ctx.temp_root}/xnet-keytool"
  let _ = build_keytool(ctx, keytool)?
  let tmp = private_dir(ctx, "agent-tmp")?
  let gate = net.listen("127.0.0.1", 0)?
  let gate_port = gate.port
  defer { let _ = gate.close() }
  let path_file = fp"{ctx.temp_root}/alpha.path"
  let raw = agent.RawConfig(
    device: "alpha", peer: "beta", adapter_pid: 1234, path_file: path_file.display(),
    candidates: [], relay_ready: false, probe_interval_ms: 700,
    control_seed: ALPHA_SEED, peer_control_key: BETA_PUBLIC,
    keytool_binary: keytool.display(), fallback_mode: "none",
  )
  let cfg = agent.parse_config_text(json.encode(raw)?)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let sock = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = sock.close() }
      let announce = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      announce.send(bytes.pack_be(sock.port, 2)?, timeout: 2s)?
      let _ = announce.close()
      let summary = agent.run_agent(cfg, sock, tmp, 1, null, false, false, false)?
      f"summary answers_sent={summary.answers_sent} answers_received={summary.answers_received} probes_sent={summary.probes_sent}"
    } else {
      let announce = gate.accept(timeout: 3s)?
      let port_bytes = announce.recv(2, timeout: 2s)?
      let _ = announce.close()
      let port = bytes.unpack_be(port_bytes, 2, 0)?
      let client = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = client.close() }
      let nonce = bytes.from_ints([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6])?
      let payload = bytes.from_text("forged-p")
      let forged = probe.challenge_message(nonce, payload, bytes.zero(probe.AUTH_BYTES)?)?
      let forged_sent = client.send_to(forged, "127.0.0.1", port)?
      assert forged_sent == forged.len()
      let _ = time.sleep(30ms)?
      let valid_nonce = bytes.from_ints([1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8])?
      let valid = agent.signed_challenge(keytool, BETA_SEED, tmp, valid_nonce, bytes.from_text("valid-ch"))?
      let valid_sent = client.send_to(valid, "127.0.0.1", port)?
      assert valid_sent == valid.len()
      let reply = client.recv_from(timeout: 3s)?
      let decoded = probe.decode(reply.data)?
      assert is_answer(decoded.kind) and decoded.nonce == valid_nonce
      assert decoded.payload == bytes.from_text("valid-ch")
      assert probe.verify_auth(decoded, id.key_from_text(ALPHA_PUBLIC)?)?
      if let ep = decoded.endpoint {
        assert ep.address == "127.0.0.1" and ep.port == client.port
      } else {
        fail "answer carries no observed endpoint"
      }
      "answered"
    }
  }
  assert results[1] == "answered"
  assert results[0] == "summary answers_sent=1 answers_received=0 probes_sent=0"
  assert path_file.read_text()? == "mode=none\n"
}}

test unauthenticated_answer_does_not_upgrade { |ctx| {
  let keytool = fp"{ctx.temp_root}/xnet-keytool"
  let _ = build_keytool(ctx, keytool)?
  let tmp = private_dir(ctx, "agent-tmp")?
  let gate = net.listen("127.0.0.1", 0)?
  let gate_port = gate.port
  defer { let _ = gate.close() }
  let path_file = fp"{ctx.temp_root}/alpha.path"
  let path_file_text_addr = path_file.display()
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let announce = gate.accept(timeout: 3s)?
      let port_bytes = announce.recv(2, timeout: 2s)?
      let _ = announce.close()
      let responder_port = bytes.unpack_be(port_bytes, 2, 0)?
      let raw = agent.RawConfig(
        device: "alpha", peer: "beta", adapter_pid: 1234, path_file: path_file_text_addr,
        candidates: [f"127.0.0.1:{responder_port}"], relay_ready: false, probe_interval_ms: 150,
        control_seed: ALPHA_SEED, peer_control_key: BETA_PUBLIC,
        keytool_binary: keytool.display(), fallback_mode: "relay",
      )
      let cfg = agent.parse_config_text(json.encode(raw)?)?
      let sock = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = sock.close() }
      let summary = agent.run_agent(cfg, sock, tmp, 2, null, false, false, false)?
      f"summary mode={summary.mode} answers_received={summary.answers_received} probes_sent={summary.probes_sent}"
    } else {
      let responder = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = responder.close() }
      let announce = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      announce.send(bytes.pack_be(responder.port, 2)?, timeout: 2s)?
      let _ = announce.close()
      for _round in range(2) {
        let challenge = responder.recv_from(timeout: 3s)?
        let decoded = probe.decode(challenge.data)?
        assert is_challenge(decoded.kind)
        assert probe.verify_auth(decoded, id.key_from_text(ALPHA_PUBLIC)?)?
        let observed = ctl.Endpoint(address: challenge.host, port: challenge.port, family: id.V4)
        let forged = probe.answer_message(challenge.data, observed, bytes.zero(probe.AUTH_BYTES)?)?
        let sent = responder.send_to(forged, challenge.host, challenge.port)?
        assert sent == forged.len()
      }
      "forged"
    }
  }
  assert results[1] == "forged"
  assert results[0] == "summary mode=none answers_received=0 probes_sent=2"
  assert path_file.read_text()? == "mode=relay\n"
}}

test loopback_two_agents_exchange_authenticated_probes { |ctx| {
  let keytool = fp"{ctx.temp_root}/xnet-keytool"
  let _ = build_keytool(ctx, keytool)?
  let dir = private_dir(ctx, "agents")?
  let tmp_a = fp"{dir}/tmp-a"
  tmp_a.mkdir()?
  tmp_a.chmod(0o700)?
  let tmp_b = fp"{dir}/tmp-b"
  tmp_b.mkdir()?
  tmp_b.chmod(0o700)?
  let reserve_a = net.udp_bind("127.0.0.1", 0)?
  let port_a = reserve_a.port
  let _ = reserve_a.close()
  let reserve_b = net.udp_bind("127.0.0.1", 0)?
  let port_b = reserve_b.port
  let _ = reserve_b.close()
  let pid = process.current_pid()?
  let path_a = fp"{dir}/alpha.path"
  let path_b = fp"{dir}/beta.path"
  let raw_a = agent.RawConfig(
    device: "alpha", peer: "beta", adapter_pid: pid, path_file: path_a.display(),
    candidates: [f"127.0.0.1:{port_b}"], relay_ready: true, probe_interval_ms: 800,
    control_seed: ALPHA_SEED, peer_control_key: BETA_PUBLIC,
    keytool_binary: keytool.display(), fallback_mode: "none",
  )
  let raw_b = agent.RawConfig(
    device: "beta", peer: "alpha", adapter_pid: pid, path_file: path_b.display(),
    candidates: [f"127.0.0.1:{port_a}"], relay_ready: true, probe_interval_ms: 800,
    control_seed: BETA_SEED, peer_control_key: ALPHA_PUBLIC,
    keytool_binary: keytool.display(), fallback_mode: "none",
  )
  let cfg_a = agent.parse_config_text(json.encode(raw_a)?)?
  let cfg_b = agent.parse_config_text(json.encode(raw_b)?)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let sock = net.udp_bind("127.0.0.1", port_a)?
      defer { let _ = sock.close() }
      let summary = agent.run_agent(cfg_a, sock, tmp_a, 4, null, false, false, false)?
      assert summary.probes_sent >= 2 and summary.answers_sent >= 1 and summary.answers_received >= 1
      if summary.mode == "direct" {
        assert summary.endpoint == f"127.0.0.1:{port_b}"
      } else {
        assert summary.mode == "relay"
      }
      "alpha"
    } else {
      let sock = net.udp_bind("127.0.0.1", port_b)?
      defer { let _ = sock.close() }
      let summary = agent.run_agent(cfg_b, sock, tmp_b, 4, null, false, false, false)?
      assert summary.probes_sent >= 2 and summary.answers_sent >= 1 and summary.answers_received >= 1
      if summary.mode == "direct" {
        assert summary.endpoint == f"127.0.0.1:{port_a}"
      } else {
        assert summary.mode == "relay"
      }
      "beta"
    }
  }
  assert results[0] == "alpha" and results[1] == "beta"
  let text_a = path_a.read_text()?
  let text_b = path_b.read_text()?
  assert text_a == f"mode=direct peer=127.0.0.1:{port_b}\n" or text_a == "mode=relay\n"
  assert text_b == f"mode=direct peer=127.0.0.1:{port_a}\n" or text_b == "mode=relay\n"
  let meta_a = path_a.metadata()?
  let meta_b = path_b.metadata()?
  assert meta_a.kind == "file" and meta_a.mode % 4096 == 384
  assert meta_b.kind == "file" and meta_b.mode % 4096 == 384
  assert (count_children(tmp_a)?) == 0 and (count_children(tmp_b)?) == 0
}}
