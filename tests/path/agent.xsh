##! Path agent config validation, path-file mapping, atomic path file writes
##! and a loopback two-agent challenge/answer upgrade.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.path as paths
use fs
use json
use net
use path.agentlib as agent
use path.machine as machine
use process

pure sample_raw() -> agent.RawConfig {
  agent.RawConfig(
    device: "alpha",
    peer: "beta",
    adapter_pid: 4321,
    path_file: "/run/xnet/agent-alpha.path",
    candidates: ["192.0.2.10:51820", "192.0.2.11:51821"],
    relay_ready: true,
    probe_interval_ms: 100,
  )
}

test config_validation_accepts_valid_and_refuses_bad_fields {
  let base = sample_raw()
  let parsed = agent.parse_config_text(json.encode(base)?)?
  assert parsed.device == "alpha" and parsed.peer == "beta"
  assert parsed.adapter_pid == 4321
  assert parsed.path_file == p"/run/xnet/agent-alpha.path"
  assert parsed.relay_ready
  assert parsed.probe_interval_ms == 100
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
}

test path_file_text_maps_decisions_and_refuses_partial_direct {
  let target = ctl.Endpoint(address: "192.0.2.10", port: 51820, family: id.V4)
  assert agent.path_file_text(paths.initial(0))? == null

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
  assert gone.kind == .None and agent.path_file_text(gone)? == null

  let broken: paths.PathState = paths.PathState(
    kind: .Direct, endpoint: null, answers: 0, failures: 0, last_rx_ms: null,
    changed_ms: 0, nat: .Unknown, relay_ok: true,
  )
  assert agent.path_file_text(broken) is Err(_)
  let v6: ctl.Endpoint = ctl.Endpoint(address: "2001:db8::1", port: 51820, family: id.V6)
  let direct_v6 = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(paths.initial(0), v6, 100, 10)), v6, 200, 10))
  assert direct_v6.kind == .Direct and agent.path_file_text(direct_v6) is Err(_)

  let override = ctl.Endpoint(address: "10.0.0.2", port: 51900, family: id.V4)
  assert agent.path_file_text_for(direct, override)? == "mode=direct peer=10.0.0.2:51900\n"
  assert agent.path_file_text_for(relay, override)? == "mode=relay\n"
  assert agent.path_file_text_for(paths.initial(0), override)? == null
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
  config_file.write(json.encode(raw)?)?
  let loaded = agent.load_config(config_file)?
  assert loaded.device == "alpha" and loaded.peer == "beta"
  assert loaded.candidates.len() == 2
  assert agent.load_config(ctx.temp_root) is Err(_)
  assert agent.load_config(fp"{ctx.temp_root}/missing.json") is Err(_)
  let bad_file = fp"{ctx.temp_root}/bad.json"
  bad_file.write("not json")?
  assert agent.load_config(bad_file) is Err(_)
}}

test loopback_two_agents_upgrade_to_direct { |ctx| {
  let dir = fp"{ctx.temp_root}/agents"
  dir.mkdir()?
  dir.chmod(0o700)?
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
    candidates: [f"127.0.0.1:{port_b}"], relay_ready: true, probe_interval_ms: 40,
  )
  let raw_b = agent.RawConfig(
    device: "beta", peer: "alpha", adapter_pid: pid, path_file: path_b.display(),
    candidates: [f"127.0.0.1:{port_a}"], relay_ready: true, probe_interval_ms: 40,
  )
  let cfg_a = agent.parse_config_text(json.encode(raw_a)?)?
  let cfg_b = agent.parse_config_text(json.encode(raw_b)?)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let sock = net.udp_bind("127.0.0.1", port_a)?
      defer { let _ = sock.close() }
      let summary = agent.run_agent(cfg_a, sock, 12, null, false, false, false)?
      assert summary.mode == "direct"
      assert summary.endpoint == f"127.0.0.1:{port_b}"
      assert summary.probes_sent >= 2 and summary.answers_received >= 2 and summary.answers_sent >= 2
      assert summary.path_writes >= 2
      "alpha"
    } else {
      let sock = net.udp_bind("127.0.0.1", port_b)?
      defer { let _ = sock.close() }
      let summary = agent.run_agent(cfg_b, sock, 12, null, false, false, false)?
      assert summary.mode == "direct"
      assert summary.endpoint == f"127.0.0.1:{port_a}"
      assert summary.probes_sent >= 2 and summary.answers_received >= 2 and summary.answers_sent >= 2
      "beta"
    }
  }
  assert results[0] == "alpha" and results[1] == "beta"
  assert path_a.read_text()? == f"mode=direct peer=127.0.0.1:{port_b}\n"
  assert path_b.read_text()? == f"mode=direct peer=127.0.0.1:{port_a}\n"
  let meta_a = path_a.metadata()?
  let meta_b = path_b.metadata()?
  assert meta_a.kind == "file" and meta_a.mode % 4096 == 384
  assert meta_b.kind == "file" and meta_b.mode % 4096 == 384
}}
