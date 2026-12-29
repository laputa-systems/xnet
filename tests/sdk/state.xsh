##! SDK device state: persisted high-water mark rollback resistance, live
##! reload after `sdk refresh`, relay CA pin enforcement and private files.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use control.keys as keys
use fs
use hash
use json
use node.agentlib as agentlib
use node.apply as apply
use node.lib as lib
use sdk.authz as authz
use sdk.state as state
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="
const ALPHA_WG = "qvJhAuLueoSZQof0zD5gfzovDfnrjZ5tT9Xsb16rGFY="
const CA_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

type StateFixture = {
  root: FsRoot,
  dir: Str,
  state_dir: Str,
  agent_path: Str,
  config: node.AgentConfig,
  map: ctl.PeerMap,
  policy: pol.Policy,
}

proc make_peer(seed: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(seed)?)?
  let wg = keys.wg_keygen()?
  let wg_public = id.key_from_text(wg.public)?
  let binding = keys.sign(seed, ctl.binding_message(device, wg_public)?)?
  ctl.validate_peer(ctl.Peer(
    device: device, control_key: control, wg_key: wg_public, binding: binding,
    v4: v4, v6: v6, endpoints: [], expires_ms: expires_ms,
  ))
}

proc self_peer(now_ms: Int, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(ALPHA_SEED)?)?
  let wg_public = id.key_from_text(keys.wg_public(ALPHA_WG)?)?
  let binding = keys.sign(ALPHA_SEED, ctl.binding_message("alpha", wg_public)?)?
  ctl.validate_peer(ctl.Peer(
    device: "alpha", control_key: control, wg_key: wg_public, binding: binding,
    v4: "100.64.0.1", v6: "fd00::1", endpoints: [], expires_ms: expires_ms,
  ))
}

proc build_map(
  current: ctl.PeerMap?,
  generation: Int,
  issued_ms: Int,
  expires_ms: Int,
  self_peer: ctl.Peer,
  peers: List[ctl.Peer],
) -> Result[ctl.PeerMap] {
  let snapshot = ctl.Snapshot(
    generation: generation, issued_ms: issued_ms, expires_ms: expires_ms,
    self: self_peer, peers: peers, continuity: [],
  )
  ctl.apply(current, .Full(snapshot), issued_ms)
}

proc allow_policy(port: Int) -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(
      id: "alpha-to-beta", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: port, last: port)], action: .Accept,
    ),
  ])
}

proc write_map(state_dir: Str, map: ctl.PeerMap) -> Result[Unit, Error] {
  lib.write_atomic_private(apply.map_path(state_dir), codecx.encode_map(map)?)
}

proc write_policy(state_dir: Str, policy: pol.Policy) -> Result[Unit, Error] {
  let text = json.encode(policy, pretty: true)? + "\n"
  lib.write_atomic_private(apply.policy_path(state_dir), bytes.from_text(text))
}

proc fixture(now_ms: Int, expires_ms: Int) -> Result[StateFixture] {
  let root = fs.tempdir()?
  let dir = f"{root.host_path()?}"
  let state_dir = f"{dir}/state"
  let state_path = fp"{state_dir}"
  state_path.mkdir()?
  state_path.chmod(0o700)?
  let self = self_peer(now_ms, expires_ms)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_ms)?
  let map = build_map(null, 1, now_ms - 1000, expires_ms, self, [beta])?
  let policy = allow_policy(7000)
  let config = node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: ALPHA_WG,
    control_seed: ALPHA_SEED,
    controller: node.ControllerConfig(
      address: "127.0.0.1", port: 1, server_name: "ctrl", ca_file: f"{dir}/ca.pem", ca_sha256: CA_B64,
    ),
    adapter_binary: "/bin/true", state_dir: state_dir,
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let agent_path = f"{dir}/agent.json"
  agentlib.write_agent_config(agent_path, config)?
  write_map(state_dir, map)?
  write_policy(state_dir, policy)?
  Ok(StateFixture(
    root: root, dir: dir, state_dir: state_dir, agent_path: agent_path,
    config: config, map: map, policy: policy,
  ))
}

proc denial_reason(result: Result[ctl.Peer, Error]) -> Result[Str, Error] {
  match result {
    Ok(_) => Ok("")
    Err(problem) => match problem {
      xerr.XnetError.Denied { reason } => Ok(reason)
      else => Err(problem)
    }
  }
}

test high_water_persists_and_blocks_clock_rollback {
  let now_ms = 1000
  let expires_ms = 50000
  let fx = fixture(now_ms, expires_ms)?
  # Loading at a later time observes it and persists the map high-water mark.
  let expired_load = state.load_state(fx.agent_path, 60000)?
  assert expired_load.map.high_water_ms == 60000
  assert state.active_peer(expired_load, "beta", 60000) is Err(_)
  # A wall clock step backwards after the persisted observation stays expired.
  let rolled_back = state.load_state(fx.agent_path, 1000)?
  assert rolled_back.map.high_water_ms == 60000
  assert ctl.effective_now(rolled_back.map, 1000) == 60000
  let reason = denial_reason(state.active_peer(rolled_back, "beta", 1000))?
  assert reason == "xnet-sdk-denied:map-expired"
  assert !ctl.map_live(rolled_back.map, 1000)
  # In-memory observation and explicit persistence behave the same way.
  let fresh = fixture(now_ms, expires_ms)?
  let loaded = state.load_state(fresh.agent_path, 2000)?
  assert loaded.map.high_water_ms == 2000
  let observed = state.observe_state(loaded, 70000)
  assert observed.map.high_water_ms == 70000
  let persisted = state.persist_high_water(loaded, 70000)?
  assert persisted.map.high_water_ms == 70000
  let after_rollback = state.load_state(fresh.agent_path, 1500)?
  assert after_rollback.map.high_water_ms == 70000
  assert !ctl.map_live(after_rollback.map, 1500)
  let reason2 = denial_reason(state.active_peer(after_rollback, "beta", 1500))?
  assert reason2 == "xnet-sdk-denied:map-expired"
  let _ = fresh.root.close()
  let _ = fx.root.close()
}

test state_files_private_and_fingerprint_tracks_refresh {
  let fx = fixture(1000, 50000)?
  let first = state.fingerprint(fx.config)
  let policy_path = fp"{apply.policy_path(fx.state_dir)}"
  let expanded = pol.Policy(rules: [
    pol.Rule(
      id: "alpha-to-beta", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: 7000, last: 7000)], action: .Accept,
    ),
    pol.Rule(
      id: "alpha-to-beta-2", sources: ["alpha"], destinations: ["beta"], protocol: .Udp,
      ports: [pol.PortRange(first: 7001, last: 7001)], action: .Accept,
    ),
  ])
  write_policy(fx.state_dir, expanded)?
  let second = state.fingerprint(fx.config)
  assert second != first
  # State dir must be mode 0700.
  let state_path = fp"{fx.state_dir}"
  state_path.chmod(0o755)?
  assert state.load_state(fx.agent_path, 2000) is Err(_)
  state_path.chmod(0o700)?
  let loaded = state.load_state(fx.agent_path, 2000)?
  assert loaded.policy.rules.len() == 2
  # Private state files must not be group or world accessible.
  policy_path.chmod(0o644)?
  assert state.load_state(fx.agent_path, 2000) is Err(_)
  policy_path.chmod(0o600)?
  assert state.load_state(fx.agent_path, 2000) is Ok(_)
  let _ = fx.root.close()
}

test reload_picks_up_refreshed_map_and_policy {
  let now_ms = 1000
  let expires_ms = 50000
  let fx = fixture(now_ms, expires_ms)?
  let loaded = state.load_state(fx.agent_path, now_ms)?
  let peer = state.active_peer(loaded, "beta", now_ms)?
  assert peer.device == "beta"
  # Policy revoked: reload sees the deny policy and the next decision denies.
  write_policy(fx.state_dir, pol.Policy(rules: []))?
  let denied_state = state.reload_state(loaded, now_ms)?
  assert denied_state.policy.rules.len() == 0
  let spec = authz.ServiceSpec(name: "echo", port: 7000)
  let decision = authz.authorize(denied_state.map, denied_state.policy, "alpha", "beta", spec, now_ms)
  assert !decision.accept and decision.reason == .DeniedPolicy
  # Peer revoked from a newer map: reload drops it and sessions see unknown-peer.
  write_policy(fx.state_dir, allow_policy(7000))?
  let self = self_peer(now_ms, expires_ms)?
  let reduced = build_map(loaded.map, 2, now_ms - 500, expires_ms, self, [])?
  write_map(fx.state_dir, reduced)?
  let reloaded = state.reload_state(loaded, now_ms)?
  assert reloaded.map.generation == 2
  assert !("beta" in reloaded.map.peers)
  let reason = denial_reason(state.active_peer(reloaded, "beta", now_ms))?
  assert reason == "xnet-sdk-denied:unknown-peer"
  let _ = fx.root.close()
}

test persist_high_water_does_not_clobber_refreshed_map {
  let now_ms = 1000
  let expires_ms = 50000
  let fx = fixture(now_ms, expires_ms)?
  let loaded = state.load_state(fx.agent_path, 2000)?
  let old_observed = 10000
  # `sdk refresh` writes a newer map (generation 2, beta revoked) while an
  # endpoint still holds the generation 1 state loaded above.
  let self = self_peer(3000, expires_ms)?
  let refreshed = build_map(loaded.map, 2, 3000, expires_ms, self, [])?
  write_map(fx.state_dir, refreshed)?
  let refreshed_sig = state.map_signature(fx.config)
  # Both a periodic persist tick and the stop-time write skip because the
  # on-disk map signature no longer matches the loaded state.
  let tick = state.persist_high_water(loaded, old_observed)?
  assert tick.map.high_water_ms == old_observed
  let stop = state.persist_high_water(tick, old_observed + 2000)?
  assert stop.map.high_water_ms == old_observed + 2000
  # The refreshed map survives untouched: generation 2 without beta and the
  # refresh's own high-water mark, not the old state's advanced one.
  let on_disk = agentlib.load_map_for(fx.config)?
  if let disk_map = on_disk {
    assert disk_map.generation == 2
    assert !("beta" in disk_map.peers)
    assert disk_map.high_water_ms < old_observed
  } else {
    assert false
  }
  assert state.map_signature(fx.config) == refreshed_sig
  # Reload picks up generation 2, keeps the previously observed high-water
  # mark even when the wall clock moved backwards, and applies the revocation.
  let reloaded = state.reload_state(stop, 5000)?
  assert reloaded.map.generation == 2
  assert !("beta" in reloaded.map.peers)
  assert reloaded.map.high_water_ms >= old_observed + 2000
  let reason = denial_reason(state.active_peer(reloaded, "beta", 5000))?
  assert reason == "xnet-sdk-denied:unknown-peer"
  # A later persist writes the refreshed map with the conserved high-water.
  let written = state.persist_high_water(reloaded, 13000)?
  assert written.map.high_water_ms == 13000
  let after = agentlib.load_map_for(fx.config)?
  if let final_map = after {
    assert final_map.generation == 2 and !("beta" in final_map.peers)
    assert final_map.high_water_ms == 13000
  } else {
    assert false
  }
  let _ = fx.root.close()
}

test relay_load_requires_matching_private_ca_pin {
  let fx = fixture(1000, 50000)?
  let ca_file = f"{fx.dir}/relay-ca.pem"
  let ca_path = fp"{ca_file}"
  let ca_raw = bytes.from_text("relay-ca-one\n")
  ca_path.write(ca_raw, mode: 0o600)?
  ca_path.chmod(0o600)?
  let digest = hash.sha256(ca_raw).base64()
  let grant_raw = bytes.from_text("relay-grant-bytes")
  let record = apply.RelayRecord(
    name: "relay-a", address: "127.0.0.1", port: 9443, ca_sha256: digest,
    grant: grant_raw.base64(), relay_ca_file: ca_file,
  )
  let relay_config = {...fx.config, relay_ca_file: ca_file}
  let record_text = json.encode(record, pretty: true)? + "\n"
  lib.write_atomic_private(apply.relay_path(fx.state_dir), bytes.from_text(record_text))?
  lib.write_atomic_private(apply.relay_grant_path(fx.state_dir), grant_raw)?
  let loaded = state.load_relay(relay_config)?
  if let relay = loaded {
    assert relay.name == "relay-a" and relay.ca_file == ca_file and relay.ca_sha256 == digest
    assert relay.grant == grant_raw
  } else {
    assert false
  }
  # Path mismatch between relay record and agent config is refused.
  let other_ca = f"{fx.dir}/other-ca.pem"
  let wrong_path = apply.RelayRecord(
    name: "relay-a", address: "127.0.0.1", port: 9443, ca_sha256: digest,
    grant: grant_raw.base64(), relay_ca_file: other_ca,
  )
  lib.write_atomic_private(apply.relay_path(fx.state_dir), bytes.from_text(json.encode(wrong_path, pretty: true)? + "\n"))?
  assert state.load_relay(relay_config) is Err(_)
  # Digest mismatch against the pinned CA file is refused.
  lib.write_atomic_private(apply.relay_path(fx.state_dir), bytes.from_text(record_text))?
  ca_path.write(bytes.from_text("relay-ca-two\n"), mode: 0o600)?
  ca_path.chmod(0o600)?
  assert state.load_relay(relay_config) is Err(_)
  # A group/world-readable CA file is refused even when its digest matches.
  ca_path.write(ca_raw, mode: 0o600)?
  ca_path.chmod(0o644)?
  assert state.load_relay(relay_config) is Err(_)
  ca_path.chmod(0o600)?
  assert state.load_relay(relay_config) is Ok(_)
  # A record without a configured relay_ca_file or with an empty grant is refused.
  let unconfigured = {...fx.config, relay_ca_file: null}
  assert state.load_relay(unconfigured) is Err(_)
  lib.write_atomic_private(apply.relay_grant_path(fx.state_dir), bytes.zero(0)?)?
  assert state.load_relay(relay_config) is Err(_)
  let _ = fx.root.close()
}
