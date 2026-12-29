##! Rootless SDK device state: load the controller-validated peer map, policy
##! and relay grant from the state directory, and refresh them over the
##! pinned control TLS channel without touching netlink, TUN or the adapter.
##!
##! `load_state` reads only inside `state_dir` (mode 0700, files 0600) and
##! verifies that the persisted map belongs to this device and its local keys.
##! `refresh` performs the same authenticated control sync the node agent
##! uses (fresh TLS session, pinned CA digest, signed challenge, continuity
##! verified map apply) and persists `map.bin`, `policy.json`, `relay.json`
##! and `relay.grant`; it installs no routes, links, firewall rules or
##! processes, so it runs without root or a virtual interface.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.wire as cwire
use control.client as client
use node.agentlib as agentlib
use node.apply as apply
use node.lib as lib
use json

## Largest persisted policy document accepted, in bytes.
export const MAX_POLICY_BYTES = 4194304

## Largest relay grant file accepted, in bytes.
export const MAX_GRANT_BYTES = 4096

## Relay endpoint and single-use grant from `state_dir/relay.json` and
## `state_dir/relay.grant`.
export type RelayState = {
  name: Str,
  address: Str,
  port: Int,
  ca_file: Str,
  grant: Bytes,
}

## Everything one SDK endpoint needs from its local node state.
export type DeviceState = {
  device: Str,
  config: node.AgentConfig,
  map: ctl.PeerMap,
  policy: pol.Policy,
  relay: RelayState?,
  self_public: Bytes,
  wg_public: Bytes,
}

## Outcome of one control-channel refresh.
export type RefreshSummary = {
  generation: Int,
  peers: Int,
  policy: Bool,
  relay: Bool,
  updated: Bool,
}

## Reads and validates the agent config with usable identity keys.
export proc load_config(agent_path: Str) -> Result[node.AgentConfig, Error] {
  agentlib.load_agent_config(agent_path, true)
}

## Reads and validates the persisted policy, or an empty default-deny policy
## when no policy has been delivered yet.
export proc load_policy(state_dir: Str) -> Result[pol.Policy, Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.policy_path(state_dir), "policy", MAX_POLICY_BYTES, true,
  )?
  guard let raw = raw_opt else {
    return Ok(pol.Policy(rules: []))
  }
  let policy = json.decode(raw.utf8()?)?.require(pol.Policy)?
  pol.validate_policy(policy)?
  Ok(policy)
}

## Reads the relay record and grant when present; a record without its grant
## file is refused because the relay grant is single-use and required to bind.
export proc load_relay(state_dir: Str) -> Result[RelayState?, Error] {
  let record_opt = agentlib.read_relay_record(state_dir)?
  guard let record = record_opt else {
    let absent: RelayState? = null
    return Ok(absent)
  }
  let grant = lib.read_regular_bytes(
    apply.relay_grant_path(state_dir), "relay grant", MAX_GRANT_BYTES, true,
  )?
  if grant.len() == 0 {
    return Err(xerr.XnetError.Invalid("relay grant file is empty"))
  }
  let found: RelayState? = RelayState(
    name: record.name, address: record.address, port: record.port,
    ca_file: record.relay_ca_file, grant: grant,
  )
  Ok(found)
}

## Loads the device's local SDK state: identity keys, peer map, policy and
## optional relay state. No network, netlink or adapter access happens here.
export proc load_state(agent_path: Str, now_ms: Int) -> Result[DeviceState, Error] {
  let _ = now_ms
  let config = load_config(agent_path)?
  let map_opt = agentlib.load_map_for(config)?
  guard let map = map_opt else {
    return Err(xerr.XnetError.Invalid("sdk requires a peer map; enroll the device first"))
  }
  let control_public = id.key_from_text(lib.derive_ed_public(config.control_seed)?)?
  let wg_public = id.key_from_text(lib.derive_wg_public(config.wg_private_key)?)?
  apply.self_keys_match(map.self, config.device, control_public, wg_public)?
  let policy = load_policy(config.state_dir)?
  let relay = load_relay(config.state_dir)?
  Ok(DeviceState(
    device: config.device, config: config, map: map, policy: policy, relay: relay,
    self_public: control_public, wg_public: wg_public,
  ))
}

proc persist_policy(config: node.AgentConfig, policy: pol.Policy) -> Result[Bool, Error] {
  pol.validate_policy(policy)?
  let text = json.encode(policy, pretty: true)? + "\n"
  let raw = bytes.from_text(text)
  if raw.len() > cwire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: cwire.CONTROL_BYTES, received: raw.len()))
  }
  lib.write_atomic_private(apply.policy_path(config.state_dir), raw)?
  Ok(true)
}

proc clear_relay_files(state_dir: Str) -> Result[Unit, Error] {
  lib.remove_state_file(state_dir, "relay.json")?
  lib.remove_state_file(state_dir, "relay.grant")?
  Ok(())
}

proc persist_relay(config: node.AgentConfig, offer: client.RelayOffer?) -> Result[Bool, Error] {
  guard let found = offer else {
    clear_relay_files(config.state_dir)?
    return Ok(false)
  }
  guard let ca_file = config.relay_ca_file else {
    clear_relay_files(config.state_dir)?
    return Ok(false)
  }
  let digest = lib.file_digest(ca_file, "relay ca_file", 1048576, true)?
  apply.verify_relay_ca(found.ca_sha256, digest)?
  let record = apply.RelayRecord(
    name: found.name, address: found.endpoint.address, port: found.endpoint.port,
    ca_sha256: found.ca_sha256.base64(), grant: found.grant.base64(), relay_ca_file: ca_file,
  )
  let checked = apply.relay_record_ok(record)?
  let text = json.encode(checked, pretty: true)? + "\n"
  let raw = bytes.from_text(text)
  if raw.len() > cwire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: cwire.CONTROL_BYTES, received: raw.len()))
  }
  lib.write_atomic_private(apply.relay_path(config.state_dir), raw)?
  lib.write_atomic_private(apply.relay_grant_path(config.state_dir), found.grant)?
  Ok(true)
}

proc fetch_map(
  anchor: ctl.TrustAnchor,
  ca_file: Path,
  seed: Bytes,
  device: Str,
  has_generation: Int,
) -> Result[client.MapResponse, Error] {
  match client.fetch(anchor, ca_file, seed, device, has_generation) {
    Ok(response) => Ok(response)
    Err(problem) => match problem {
      xerr.XnetError.Stale { .. } => client.fetch(anchor, ca_file, seed, device, 0)
      else => Err(problem)
    }
  }
}

## Refreshes the persisted peer map, policy and relay grant over the
## authenticated control TLS channel, with no privileged or dataplane work.
export proc refresh(agent_path: Str, now_ms: Int) -> Result[RefreshSummary, Error] {
  let config = load_config(agent_path)?
  lib.ensure_state_dir(config.state_dir)?
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_controller_ca(config.controller, digest)?
  let anchor = apply.controller_anchor(config.controller)?
  let seed = id.key_from_text(config.control_seed)?
  let control_public = id.key_from_text(lib.derive_ed_public(config.control_seed)?)?
  let wg_public = id.key_from_text(lib.derive_wg_public(config.wg_private_key)?)?
  let stored_opt = agentlib.load_map_for(config)?
  if let stored = stored_opt {
    apply.self_keys_match(stored.self, config.device, control_public, wg_public)?
  }
  let has_generation = if let stored = stored_opt { stored.generation } else { 0 }
  let ca_file = fp"{config.controller.ca_file}"
  let response = fetch_map(anchor, ca_file, seed, config.device, has_generation)?
  var resolved: ctl.PeerMap? = null
  if let update = response.update {
    resolved = ctl.apply(stored_opt, update, now_ms)?
  } else {
    guard let existing = stored_opt else {
      return Err(xerr.XnetError.Invalid("controller returned no map update for a device without a map"))
    }
    resolved = ctl.observe(existing, now_ms)
  }
  guard let next = resolved else {
    return Err(xerr.XnetError.Invalid("controller returned no map state"))
  }
  apply.self_keys_match(next.self, config.device, control_public, wg_public)?
  let encoded = codecx.encode_map(next)?
  lib.write_atomic_private(apply.map_path(config.state_dir), encoded)?
  var policy_written = false
  if let policy = response.payloads.policy {
    policy_written = persist_policy(config, policy)?
  } else {
    lib.remove_state_file(config.state_dir, "policy.json")?
  }
  let relay_written = persist_relay(config, response.relay)?
  Ok(RefreshSummary(
    generation: next.generation, peers: next.peers.len(), policy: policy_written,
    relay: relay_written, updated: response.update != null,
  ))
}

## Whether a state's map and self lease are live and `peer` is an active
## map peer; returns the peer record or a stable denial reason.
export pure active_peer(state: DeviceState, peer: Str, now_ms: Int) -> Result[ctl.Peer, Error] {
  if !ctl.map_live(state.map, now_ms) or !ctl.self_live(state.map, now_ms) {
    return Err(xerr.XnetError.Denied("xnet-sdk-denied:map-expired"))
  }
  for candidate in ctl.active_peers(state.map, now_ms) {
    if candidate.device == peer { return Ok(candidate) }
  }
  if peer in state.map.peers {
    return Err(xerr.XnetError.Denied("xnet-sdk-denied:map-expired"))
  }
  Err(xerr.XnetError.Denied("xnet-sdk-denied:unknown-peer"))
}
