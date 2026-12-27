##! Managed node agent CLI for N2/N3: enrollment, authenticated map sync,
##! key rotation and convergence status. Dataplane configuration uses only
##! platform netlink modules and the policy firewall; no ip/wg/nft shell-outs.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.routes as routes
use contracts.wire as wire
use control.client as client
use control.keys as keys
use json
use node.apply as apply
use node.lib as lib
use platform.linux.rtnetlink as rtnetlink
use platform.linux.wg as wg
use policy.firewall as firewall
use process
use time


pure describe_error(problem: Error) -> Str {
  match problem {
    xerr.XnetError.Invalid { message } => f"invalid: {message}"
    xerr.XnetError.Unsupported { message } => f"unsupported: {message}"
    xerr.XnetError.Denied { reason } => f"denied: {reason}"
    xerr.XnetError.Stale { generation: got, current } => f"stale: generation {got}, current {current}"
    xerr.XnetError.Expired { deadline_ms: deadline, now_ms: now } => f"expired: deadline {deadline}, now {now}"
    xerr.XnetError.Bounds { limit, received } => f"bounds: limit {limit}, received {received}"
    else => problem.message
  }
}

const MAX_AGENT_BYTES = 1048576
const MAX_RELAY_RECORD_BYTES = 65536
const RT_TABLE_MAIN = 254
const RTN_UNICAST = 1
const ADAPTER_STATE_SCHEMA = "xnet-agent-state-v1"

type AdapterRecord = {
  device: Str,
  pid: Int,
  state_file: Str,
  tokens: List[Str],
}

type AgentState = {
  schema: Str,
  device: Str,
  interface: Str,
  adapters: List[AdapterRecord],
}

type AdapterPlan = {device: Str, tokens: List[Str]}

type PreparedPayloads = {policy: pol.Policy?, routes: List[routes.Route]}

proc load_agent_config(path_text: Str, require_keys: Bool) -> Result[node.AgentConfig, Error] {
  let raw = lib.read_regular_bytes(path_text, "agent config", MAX_AGENT_BYTES, true)?
  let config = json.decode(raw.utf8()?)?.require(node.AgentConfig)?
  if require_keys { node.validate_agent_keys(config) } else { node.validate_agent(config) }
}

proc write_agent_config(path_text: Str, config: node.AgentConfig) -> Result[Unit, Error] {
  let checked = node.validate_agent_keys(config)?
  let text = json.encode(checked, pretty: true)? + "\n"
  lib.write_atomic_private(path_text, bytes.from_text(text))
}

proc load_map(state_dir: Str) -> Result[ctl.PeerMap?, Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.map_path(state_dir), "peer map", wire.CONTROL_BYTES, true,
  )?
  guard let raw = raw_opt else {
    let missing: ctl.PeerMap? = null
    return Ok(missing)
  }
  let decoded = codecx.decode_map(raw)?
  let found: ctl.PeerMap? = decoded
  Ok(found)
}

proc load_map_for(config: node.AgentConfig) -> Result[ctl.PeerMap?, Error] {
  let found = load_map(config.state_dir)?
  if let current = found {
    if current.self.device != config.device {
      return Err(xerr.XnetError.Denied(f"peer map belongs to device {current.self.device}"))
    }
  }
  Ok(found)
}

proc write_json_bounded(path_text: Str, value: Any) -> Result[Unit, Error] {
  let text = json.encode(value, pretty: true)? + "\n"
  let raw = bytes.from_text(text)
  if raw.len() > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: raw.len()))
  }
  lib.write_atomic_private(path_text, raw)
}

proc read_routes_payload(state_dir: Str) -> Result[List[routes.Route], Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.routes_path(state_dir), "routes payload", wire.CONTROL_BYTES, true,
  )?
  guard let raw = raw_opt else { return Ok([]) }
  let decoded = json.decode(raw.utf8()?)?.require(List[routes.Route])?
  Ok(decoded)
}

proc read_relay_record(state_dir: Str) -> Result[apply.RelayRecord?, Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.relay_path(state_dir), "relay record", MAX_RELAY_RECORD_BYTES, true,
  )?
  guard let raw = raw_opt else {
    let missing: apply.RelayRecord? = null
    return Ok(missing)
  }
  let record = json.decode(raw.utf8()?)?.require(apply.RelayRecord)?
  let checked = apply.relay_record_ok(record)?
  let found: apply.RelayRecord? = checked
  Ok(found)
}

proc load_adapters_state(state_dir: Str) -> Result[AgentState?, Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.adapters_state_path(state_dir), "adapters state", MAX_AGENT_BYTES, true,
  )?
  guard let raw = raw_opt else {
    let missing: AgentState? = null
    return Ok(missing)
  }
  let state = json.decode(raw.utf8()?)?.require(AgentState)?
  if state.schema != ADAPTER_STATE_SCHEMA {
    return Err(xerr.XnetError.Invalid(f"adapters state schema {state.schema} is not {ADAPTER_STATE_SCHEMA}"))
  }
  let found: AgentState? = state
  Ok(found)
}

proc is_stale_failure(failure: Error) -> Bool {
  match failure {
    xerr.XnetError.Stale { .. } => true
    else => false
  }
}

proc fetch_with_stale_retry(
  config: node.AgentConfig,
  anchor: ctl.TrustAnchor,
  seed: Bytes,
  has_generation: Int,
  keytool: Path,
  tmp_dir: Path,
) -> Result[client.MapResponse, Error] {
  let ca_file = fp"{config.controller.ca_file}"
  match client.fetch(anchor, ca_file, keytool, seed, config.device, has_generation, tmp_dir) {
    Ok(response) => Ok(response)
    Err(failure) => {
      if is_stale_failure(failure) {
        client.fetch(anchor, ca_file, keytool, seed, config.device, 0, tmp_dir)
      } else {
        Err(failure)
      }
    }
  }
}

proc apply_response(
  current: ctl.PeerMap?,
  response: client.MapResponse,
  now_ms: Int,
) -> Result[ctl.PeerMap, Error] {
  if let update = response.update {
    ctl.apply(current, update, now_ms)
  } else {
    guard let existing = current else {
      return Err(xerr.XnetError.Invalid("controller returned no map update for a node without a map"))
    }
    Ok(ctl.observe(existing, now_ms))
  }
}

proc write_payloads(
  config: node.AgentConfig,
  current: ctl.PeerMap,
  now_ms: Int,
  payloads: client.Payloads,
) -> Result[PreparedPayloads, Error] {
  var addresses: List[Str] = [current.self.v4, current.self.v6]
  var active_devices: List[Str] = [current.self.device]
  for peer in ctl.active_peers(current, now_ms) {
    addresses = [@addresses, peer.v4, peer.v6]
    active_devices = [@active_devices, peer.device]
  }
  if let policy = payloads.policy {
    let _ = pol.validate_policy(policy)?
    write_json_bounded(apply.policy_path(config.state_dir), policy)?
  } else {
    lib.remove_state_file(config.state_dir, "policy.json")?
  }
  if let zone = payloads.zone {
    let _ = dnsx.validate_zone(zone)?
    write_json_bounded(apply.zone_path(config.state_dir), zone)?
  } else {
    lib.remove_state_file(config.state_dir, "zone.json")?
  }
  if let split = payloads.split {
    guard let zone = payloads.zone else {
      return Err(xerr.XnetError.Invalid("split-DNS payload arrived without a zone"))
    }
    let _ = dnsx.validate_split(split, zone)?
    write_json_bounded(apply.split_path(config.state_dir), split)?
  } else {
    lib.remove_state_file(config.state_dir, "split.json")?
  }
  var route_payload: List[routes.Route] = []
  if let route_list = payloads.routes {
    let _ = routes.validate_routes(route_list, addresses, active_devices)?
    write_json_bounded(apply.routes_path(config.state_dir), route_list)?
    route_payload = route_list
  } else {
    lib.remove_state_file(config.state_dir, "routes.json")?
  }
  Ok(PreparedPayloads(policy: payloads.policy, routes: route_payload))
}

proc prepare_relay(config: node.AgentConfig, offer: client.RelayOffer?) -> Result[apply.RelayRecord?, Error] {
  guard let found = offer else {
    lib.remove_state_file(config.state_dir, "relay.json")?
    lib.remove_state_file(config.state_dir, "relay.grant")?
    let missing: apply.RelayRecord? = null
    return Ok(missing)
  }
  guard let ca_file = config.relay_ca_file else {
    lib.remove_state_file(config.state_dir, "relay.json")?
    lib.remove_state_file(config.state_dir, "relay.grant")?
    let missing: apply.RelayRecord? = null
    return Ok(missing)
  }
  let _ = lib.read_regular_bytes(ca_file, "relay ca_file", 1048576, false)?
  let record = apply.RelayRecord(
    name: found.name, address: found.endpoint.address, port: found.endpoint.port,
    ca_sha256: found.ca_sha256.base64(), grant: found.grant.base64(),
    relay_ca_file: ca_file,
  )
  let checked = apply.relay_record_ok(record)?
  write_json_bounded(apply.relay_path(config.state_dir), checked)?
  lib.write_atomic_private(apply.relay_grant_path(config.state_dir), found.grant)?
  let saved: apply.RelayRecord? = checked
  Ok(saved)
}

proc reconcile_identity(config: node.AgentConfig, current: ctl.PeerMap) -> Result[Unit, Error] {
  let _ = wg.ensure_interface(config.interface)?
  wg.configure_device(config.interface, config.wg_private_key, config.listen_port)?
  rtnetlink.address_add(config.interface, f"{current.self.v4}/32")?
  rtnetlink.address_add(config.interface, f"{current.self.v6}/128")?
  rtnetlink.link_up(config.interface)?
  Ok(())
}

proc reconcile_peers(config: node.AgentConfig, desired: List[apply.DesiredPeer]) -> Result[Unit, Error] {
  let specs = apply.wg_peer_specs(desired)
  var desired_keys: Map[Bool] = {}
  for spec in specs {
    wg.add_peer(config.interface, spec.public_key, spec.endpoint, spec.allowed_ips)?
    desired_keys[(id.key_from_text(spec.public_key)?).hex()] = true
  }
  let device = wg.get_device(config.interface)?
  for actual in device.peers {
    if !(actual.public_key.hex() in desired_keys) {
      wg.remove_peer(config.interface, id.key_text(actual.public_key)?)?
    }
  }
  Ok(())
}

proc reconcile_routes(
  config: node.AgentConfig,
  current: ctl.PeerMap,
  desired_routes: List[Str],
) -> Result[Unit, Error] {
  let found = rtnetlink.link_named(config.interface)?
  guard let link = found else {
    return Err(xerr.XnetError.Invalid(f"interface {config.interface} is missing"))
  }
  let self_v4 = apply.canonical_route_text(f"{current.self.v4}/32")?
  let self_v6 = apply.canonical_route_text(f"{current.self.v6}/128")?
  var current_routes: List[Str] = []
  for row in rtnetlink.routes()? {
    if row.ifindex == link.ifindex and row.table == RT_TABLE_MAIN and row.route_type == RTN_UNICAST {
      let key = f"{row.destination}/{row.prefix_length}"
      let canonical = apply.canonical_route_text(key)?
      if canonical != self_v4 and canonical != self_v6 {
        current_routes = [@current_routes, canonical]
      }
    }
  }
  let diff = apply.route_diff(current_routes, desired_routes)?
  for cidr in diff.removes { rtnetlink.route_delete(config.interface, cidr)? }
  for cidr in diff.adds { rtnetlink.route_add(config.interface, cidr)? }
  write_json_bounded(apply.routes_state_path(config.state_dir), desired_routes)
}

proc adapter_plans(
  config: node.AgentConfig,
  desired: List[apply.DesiredPeer],
  relay: apply.RelayRecord?,
) -> Result[List[AdapterPlan], Error] {
  var plans: List[AdapterPlan] = []
  for peer in desired {
    let tokens = apply.adapter_tokens(
      peer, config.listen_port, config.state_dir, config.device, relay, null,
    )?
    plans = [@plans, AdapterPlan(device: peer.device, tokens:)]
  }
  Ok(plans)
}

proc cleanup_spawned(state_dir: Str, records: List[AdapterRecord]) {
  for record in records {
    let _ = try { lib.stop_pid(record.pid)? }
    let _ = try { lib.remove_state_file(state_dir, apply.adapter_state_name(record.device))? }
  }
}

proc spawn_adapters(
  config: node.AgentConfig,
  plans: List[AdapterPlan],
  kept: List[lib.AdapterProcess],
) -> Result[List[AdapterRecord], Error] {
  var records: List[AdapterRecord] = []
  var spawned: List[AdapterRecord] = []
  let outcome = try {
    for plan in plans {
      var reused: Int? = null
      for running in kept {
        if running.device == plan.device and lib.same_tokens(running.tokens, plan.tokens) {
          reused = running.pid
        }
      }
      let state_text = apply.adapter_state_path(config.state_dir, plan.device)
      if let pid = reused {
        records = [@records, AdapterRecord(device: plan.device, pid:, state_file: state_text, tokens: plan.tokens)]
      } else {
        lib.remove_state_file(config.state_dir, apply.adapter_state_name(plan.device))?
        let log_text = apply.adapter_log_path(config.state_dir, plan.device)
        let command = process.command_argv(
          config.adapter_binary, plan.tokens,
          detach: true, new_session: true, ignore_hup: true,
          stdout: fp"{log_text}", stderr: fp"{log_text}", stdout_append: true, stderr_append: true,
        )
        let child = process.spawn(command)?
        let record = AdapterRecord(device: plan.device, pid: child.pid, state_file: state_text, tokens: plan.tokens)
        spawned = [@spawned, record]
        lib.wait_adapter_ready(config.state_dir, plan.device, child.pid, state_text)?
        records = [@records, record]
      }
    }
    Ok(records)
  }
  match outcome {
    Ok(inner) => match inner {
      Ok(values) => Ok(values)
      Err(problem) => {
        cleanup_spawned(config.state_dir, spawned)
        Err(problem)
      }
    }
    Err(problem) => {
      cleanup_spawned(config.state_dir, spawned)
      Err(problem)
    }
  }
}

proc reconcile_adapters(
  config: node.AgentConfig,
  desired: List[apply.DesiredPeer],
  relay: apply.RelayRecord?,
) -> Result[List[AdapterRecord], Error] {
  let plans = adapter_plans(config, desired, relay)?
  let running = lib.adapter_processes(config.state_dir)?
  var kept: List[lib.AdapterProcess] = []
  for active in running {
    var matched = false
    for plan in plans {
      if active.device == plan.device and lib.same_tokens(active.tokens, plan.tokens) {
        var duplicate = false
        for already in kept {
          if already.device == active.device { duplicate = true }
        }
        if !duplicate { matched = true }
      }
    }
    if matched {
      kept = [@kept, active]
    } else {
      lib.stop_pid(active.pid)?
      if id.name_ok(active.device) {
        lib.remove_state_file(config.state_dir, apply.adapter_state_name(active.device))?
      }
    }
  }
  spawn_adapters(config, plans, kept)
}

proc write_adapters_state(config: node.AgentConfig, records: List[AdapterRecord]) -> Result[Unit, Error] {
  let state = AgentState(
    schema: ADAPTER_STATE_SCHEMA, device: config.device, interface: config.interface,
    adapters: records,
  )
  write_json_bounded(apply.adapters_state_path(config.state_dir), state)
}

proc reconcile_dataplane(
  config: node.AgentConfig,
  current: ctl.PeerMap,
  desired: List[apply.DesiredPeer],
  desired_routes: List[Str],
  relay: apply.RelayRecord?,
  policy: pol.Policy?,
  now_ms: Int,
  live: Bool,
) -> Result[Unit, Error] {
  reconcile_identity(config, current)?
  reconcile_peers(config, desired)?
  reconcile_routes(config, current, desired_routes)?
  let records = reconcile_adapters(config, desired, relay)?
  write_adapters_state(config, records)?
  if live {
    if let policy_value = policy {
      let devices = apply.devices_from_map(current, now_ms)
      firewall.apply(config.interface, config.device, policy_value, devices)?
    }
  }
  Ok(())
}

proc enroll_command(agent_path: Str, invitation_path: Str, config: node.AgentConfig) -> Result[Unit, Error] {
  lib.validate_binary_file(config.keytool_binary, "keytool_binary")?
  lib.ensure_state_dir(config.state_dir)?
  let raw = lib.read_regular_bytes(invitation_path, "invitation", wire.CONTROL_BYTES, true)?
  let invitation = codecx.decode_invitation(raw)?
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_invitation_anchor(invitation, config.controller, digest)?
  if !ctl.invitation_live(invitation, time.now()) {
    return Err(xerr.XnetError.Denied("invitation is not live"))
  }
  let anchor = apply.controller_anchor(config.controller)?
  let keytool = fp"{config.keytool_binary}"
  let tmp_dir = fp"{config.state_dir}"
  let wg = keys.wg_keygen(keytool)?
  let ed = keys.ed_keygen(keytool)?
  let wg_public = id.key_from_text(wg.public)?
  let control_public = id.key_from_text(ed.public)?
  let control_seed = id.key_from_text(ed.seed)?
  let binding_message = ctl.binding_message(config.device, wg_public)?
  let binding = client.sign(keytool, control_seed, binding_message, tmp_dir)?
  let proof_message = ctl.enroll_proof_message(invitation.id, invitation.nonce, config.device, control_public)?
  let proof = client.sign(keytool, control_seed, proof_message, tmp_dir)?
  let snapshot = client.enroll(
    anchor, fp"{config.controller.ca_file}", keytool, invitation, config.device,
    control_seed, wg_public, binding, proof, tmp_dir,
  )?
  let now_ms = time.now()
  let map = ctl.apply(null, .Full(snapshot), now_ms)?
  let updated = node.AgentConfig(
    device: config.device, interface: config.interface, listen_port: config.listen_port,
    wg_private_key: wg.private, control_seed: ed.seed, controller: config.controller,
    adapter_binary: config.adapter_binary, keytool_binary: config.keytool_binary,
    state_dir: config.state_dir, wg_bind_base: config.wg_bind_base,
    underlay_bind_base: config.underlay_bind_base, lease_ms: config.lease_ms,
    underlay_peers: config.underlay_peers, relay_ca_file: config.relay_ca_file,
  )
  write_agent_config(agent_path, updated)?
  let encoded = codecx.encode_map(map)?
  lib.write_atomic_private(apply.map_path(config.state_dir), encoded)?
  print f"enrolled device={config.device} v4={map.self.v4} v6={map.self.v6}"
  Ok(())
}

proc rotate_command(agent_path: Str, config: node.AgentConfig) -> Result[Unit, Error] {
  lib.validate_binary_file(config.keytool_binary, "keytool_binary")?
  lib.ensure_state_dir(config.state_dir)?
  let keytool = fp"{config.keytool_binary}"
  let tmp_dir = fp"{config.state_dir}"
  let ca_file = fp"{config.controller.ca_file}"
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_controller_ca(config.controller, digest)?
  let anchor = apply.controller_anchor(config.controller)?
  let current_opt = load_map_for(config)?
  let old_seed = id.key_from_text(config.control_seed)?
  let old_control_public = id.key_from_text(keys.ed_public(keytool, config.control_seed)?)?
  let old_wg_public = id.key_from_text(keys.wg_public(keytool, config.wg_private_key)?)?
  let wg = keys.wg_keygen(keytool)?
  let ed = keys.ed_keygen(keytool)?
  let new_wg_public = id.key_from_text(wg.public)?
  let new_control_public = id.key_from_text(ed.public)?
  let new_control_seed = id.key_from_text(ed.seed)?
  let binding_message = ctl.binding_message(config.device, new_wg_public)?
  let new_binding = client.sign(keytool, new_control_seed, binding_message, tmp_dir)?
  let rotation_message = ctl.rotation_message(
    config.device, old_control_public, old_wg_public, new_control_public, new_wg_public,
  )?
  let proof = client.sign(keytool, old_seed, rotation_message, tmp_dir)?
  let snapshot = client.rotate(
    anchor, ca_file, keytool, old_seed, config.device,
    new_control_public, new_wg_public, new_binding, proof, tmp_dir,
  )?
  let map = ctl.apply(current_opt, .Full(snapshot), time.now())?
  let updated = node.AgentConfig(
    device: config.device, interface: config.interface, listen_port: config.listen_port,
    wg_private_key: wg.private, control_seed: ed.seed, controller: config.controller,
    adapter_binary: config.adapter_binary, keytool_binary: config.keytool_binary,
    state_dir: config.state_dir, wg_bind_base: config.wg_bind_base,
    underlay_bind_base: config.underlay_bind_base, lease_ms: config.lease_ms,
    underlay_peers: config.underlay_peers, relay_ca_file: config.relay_ca_file,
  )
  write_agent_config(agent_path, updated)?
  let encoded = codecx.encode_map(map)?
  lib.write_atomic_private(apply.map_path(config.state_dir), encoded)?
  print f"rotated device={config.device}"
  Ok(())
}

proc sync_command(config: node.AgentConfig, now_ms: Int, force_relay: Bool) -> Result[Unit, Error] {
  lib.validate_binary_file(config.keytool_binary, "keytool_binary")?
  lib.validate_binary_file(config.adapter_binary, "adapter_binary")?
  lib.ensure_state_dir(config.state_dir)?
  let keytool = fp"{config.keytool_binary}"
  let tmp_dir = fp"{config.state_dir}"
  let ca_file = fp"{config.controller.ca_file}"
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_controller_ca(config.controller, digest)?
  let anchor = apply.controller_anchor(config.controller)?
  let seed = id.key_from_text(config.control_seed)?
  var current_opt = load_map_for(config)?
  let has_generation = if let current = current_opt { current.generation } else { 0 }
  var payloads_opt: client.Payloads? = null
  var relay_offer_opt: client.RelayOffer? = null
  let fetched = fetch_with_stale_retry(config, anchor, seed, has_generation, keytool, tmp_dir)
  match fetched {
    Ok(response) => {
      let applied = apply_response(current_opt, response, now_ms)
      match applied {
        Ok(next) => {
          current_opt = next
          payloads_opt = response.payloads
          relay_offer_opt = response.relay
        }
        Err(failure) => {
          if is_stale_failure(failure) {
            let full_response = client.fetch(anchor, ca_file, keytool, seed, config.device, 0, tmp_dir)?
            let full_applied = apply_response(current_opt, full_response, now_ms)?
            current_opt = full_applied
            payloads_opt = full_response.payloads
            relay_offer_opt = full_response.relay
          } else {
            return Err(failure)
          }
        }
      }
    }
    Err(failure) => {
      var expired_fallback = false
      if let existing = current_opt {
        let observed = ctl.observe(existing, now_ms)
        current_opt = observed
        if apply.lease_state(observed, now_ms) == .Expired {
          expired_fallback = true
        } else {
          let encoded = codecx.encode_map(observed)?
          lib.write_atomic_private(apply.map_path(config.state_dir), encoded)?
        }
      }
      if !expired_fallback { return Err(failure) }
    }
  }
  guard let current_map = current_opt else {
    return Err(xerr.XnetError.Invalid("no peer map is available"))
  }
  let encoded_map = codecx.encode_map(current_map)?
  lib.write_atomic_private(apply.map_path(config.state_dir), encoded_map)?
  let live = apply.lease_state(current_map, now_ms) == .Live
  var prepared = PreparedPayloads(policy: null, routes: [])
  if live {
    if let payloads = payloads_opt {
      prepared = write_payloads(config, current_map, now_ms, payloads)?
    }
  }
  let effective_offer: client.RelayOffer? = if live { relay_offer_opt } else { null }
  let relay_record = prepare_relay(config, effective_offer)?
  let relay_available = relay_record != null
  let route_plan: List[routes.Route] = if live { prepared.routes } else { [] }
  let desired = apply.desired_peers(
    current_map, now_ms, route_plan, config.underlay_peers,
    config.wg_bind_base, config.underlay_bind_base, relay_available, force_relay,
  )?
  let desired_routes = apply.desired_routes(desired, route_plan, config.device)?
  reconcile_dataplane(
    config, current_map, desired, desired_routes, relay_record, prepared.policy, now_ms, live,
  )?
  if live {
    print f"sync device={config.device} generation={current_map.generation} peers={current_map.peers.len()} active={ctl.active_peers(current_map, now_ms).len()}"
  } else {
    print f"sync device={config.device} lease-expired"
  }
  Ok(())
}

proc address_matches(
  entries: List[rtnetlink.AddressState],
  ifindex: Int,
  cidr: Str,
) -> Result[Bool, Error] {
  let prefix = routes.parse_prefix(cidr)?
  if !routes.prefix_ok(prefix) {
    return Err(xerr.XnetError.Invalid(f"invalid address {cidr}"))
  }
  let expected = match prefix.family {
    id.V4 => id.ipv4_text(prefix.bytes)?
    id.V6 => id.canonical_ipv6(prefix.bytes)?
  }
  for entry in entries {
    if entry.ifindex == ifindex and entry.family == prefix.family
      and entry.prefix_length == prefix.bits and entry.address == expected {
      return Ok(true)
    }
  }
  Ok(false)
}

proc status_command(config: node.AgentConfig, now_ms: Int, force_relay: Bool) -> Result[Unit, Error] {
  var failures: List[Str] = []
  match lib.validate_binary_file(config.adapter_binary, "adapter_binary") {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  match lib.validate_binary_file(config.keytool_binary, "keytool_binary") {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  match lib.check_state_dir(config.state_dir) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  var map_opt: ctl.PeerMap? = null
  match load_map_for(config) {
    Ok(found) => { map_opt = found }
    Err(problem) => { failures = [@failures, f"peer map: {problem.message}"] }
  }
  var routes_payload: List[routes.Route] = []
  match read_routes_payload(config.state_dir) {
    Ok(found) => { routes_payload = found }
    Err(problem) => { failures = [@failures, f"routes payload: {problem.message}"] }
  }
  var relay_record_opt: apply.RelayRecord? = null
  match read_relay_record(config.state_dir) {
    Ok(found) => {
      relay_record_opt = found
      if let record = found {
        if let ca_file = config.relay_ca_file {
          if record.relay_ca_file != ca_file {
            failures = [@failures, "relay record relay_ca_file does not match agent config"]
          }
        } else {
          failures = [@failures, "relay record exists without relay_ca_file in agent config"]
        }
      }
    }
    Err(problem) => { failures = [@failures, f"relay record: {problem.message}"] }
  }
  var desired: List[apply.DesiredPeer] = []
  var desired_routes: List[Str] = []
  if let current = map_opt {
    if apply.lease_state(current, now_ms) != .Live {
      failures = [@failures, "lease expired"]
    }
    let relay_available = relay_record_opt != null
    match apply.desired_peers(
      current, now_ms, routes_payload, config.underlay_peers,
      config.wg_bind_base, config.underlay_bind_base, relay_available, force_relay,
    ) {
      Ok(planned) => {
        desired = planned
        match apply.desired_routes(desired, routes_payload, config.device) {
          Ok(found) => { desired_routes = found }
          Err(problem) => { failures = [@failures, f"desired routes: {problem.message}"] }
        }
      }
      Err(problem) => { failures = [@failures, f"desired peers: {problem.message}"] }
    }
  } else {
    failures = [@failures, "peer map is missing"]
  }
  var ifindex = -1
  match rtnetlink.link_named(config.interface) {
    Ok(found) => {
      if let link = found {
        ifindex = link.ifindex
        if link.kind != "wireguard" {
          failures = [@failures, f"interface {config.interface} has kind '{link.kind}', expected wireguard"]
        }
        if !rtnetlink.is_link_up(link.flags) {
          failures = [@failures, f"interface {config.interface} is not up"]
        }
      } else {
        failures = [@failures, f"interface {config.interface} is missing"]
      }
    }
    Err(problem) => { failures = [@failures, f"interface readback failed: {problem.message}"] }
  }
  if ifindex >= 0 {
    if let current = map_opt {
      match rtnetlink.addresses() {
        Ok(rows) => {
          for cidr in [f"{current.self.v4}/32", f"{current.self.v6}/128"] {
            match address_matches(rows, ifindex, cidr) {
              Ok(present) => {
                if !present { failures = [@failures, f"address {cidr} is missing on {config.interface}"] }
              }
              Err(problem) => { failures = [@failures, f"address check {cidr}: {problem.message}"] }
            }
          }
        }
        Err(problem) => { failures = [@failures, f"address readback failed: {problem.message}"] }
      }
    }
    match rtnetlink.routes() {
      Ok(rows) => {
        var self_v4 = ""
        var self_v6 = ""
        var have_self = false
        if let current = map_opt {
          match apply.canonical_route_text(f"{current.self.v4}/32") {
            Ok(value) => { self_v4 = value; have_self = true }
            Err(problem) => { failures = [@failures, f"self route v4: {problem.message}"] }
          }
          match apply.canonical_route_text(f"{current.self.v6}/128") {
            Ok(value) => { self_v6 = value }
            Err(problem) => { failures = [@failures, f"self route v6: {problem.message}"] }
          }
        }
        var current_routes: List[Str] = []
        for row in rows {
          if row.ifindex == ifindex and row.table == RT_TABLE_MAIN and row.route_type == RTN_UNICAST {
            let key = f"{row.destination}/{row.prefix_length}"
            match apply.canonical_route_text(key) {
              Ok(canonical) => {
                if !have_self or (canonical != self_v4 and canonical != self_v6) {
                  current_routes = [@current_routes, canonical]
                }
              }
              Err(problem) => { failures = [@failures, f"route readback {key}: {problem.message}"] }
            }
          }
        }
        match apply.route_diff(current_routes, desired_routes) {
          Ok(diff) => {
            for cidr in diff.adds {
              failures = [@failures, f"route {cidr} is missing on {config.interface}"]
            }
            for cidr in diff.removes {
              failures = [@failures, f"unexpected route {cidr} on {config.interface}"]
            }
          }
          Err(problem) => { failures = [@failures, f"route diff: {problem.message}"] }
        }
      }
      Err(problem) => { failures = [@failures, f"route readback failed: {problem.message}"] }
    }
  }
  match wg.get_device(config.interface) {
    Ok(device) => {
      if device.listen_port != config.listen_port {
        failures = [@failures, f"wireguard listen port is {device.listen_port}, expected {config.listen_port}"]
      }
      let expected_key = id.key_from_text(config.wg_private_key)?
      if let actual_key = device.private_key {
        if actual_key != expected_key {
          failures = [@failures, "wireguard private key does not match the agent config"]
        }
      } else {
        failures = [@failures, "wireguard private key is not configured"]
      }
      let specs = apply.wg_peer_specs(desired)
      if device.peers.len() != specs.len() {
        failures = [@failures, f"wireguard has {device.peers.len()} peers, expected {specs.len()}"]
      }
      for spec in specs {
        let peer_key = id.key_from_text(spec.public_key)?
        var matched = false
        for actual in device.peers {
          if actual.public_key == peer_key {
            matched = true
            if (actual.endpoint ?? "") != spec.endpoint {
              failures = [@failures, f"peer {spec.device} endpoint is {actual.endpoint ?? "unset"}, expected {spec.endpoint}"]
            }
            if (actual.allowed_ips |> sort()) != (spec.allowed_ips |> sort()) {
              failures = [@failures, f"peer {spec.device} allowed IPs do not match the map"]
            }
          }
        }
        if !matched { failures = [@failures, f"peer {spec.device} is missing from wireguard"] }
      }
      for actual in device.peers {
        var known = false
        for spec in specs {
          if id.key_from_text(spec.public_key)? == actual.public_key { known = true }
        }
        if !known {
          failures = [@failures, f"wireguard has an unexpected peer {actual.public_key.hex()}"]
        }
      }
    }
    Err(problem) => { failures = [@failures, f"wireguard readback failed: {problem.message}"] }
  }
  var plans: List[AdapterPlan] = []
  for peer in desired {
    match apply.adapter_tokens(
      peer, config.listen_port, config.state_dir, config.device, relay_record_opt, null,
    ) {
      Ok(tokens) => { plans = [@plans, AdapterPlan(device: peer.device, tokens:)] }
      Err(problem) => { failures = [@failures, f"adapter plan {peer.device}: {problem.message}"] }
    }
  }
  var running: List[lib.AdapterProcess] = []
  match lib.adapter_processes(config.state_dir) {
    Ok(found) => { running = found }
    Err(problem) => { failures = [@failures, f"adapter scan failed: {problem.message}"] }
  }
  for plan in plans {
    var matched = false
    var named = false
    for active in running {
      if active.device == plan.device { named = true }
      if active.device == plan.device and lib.same_tokens(active.tokens, plan.tokens) { matched = true }
    }
    if !matched {
      if named {
        failures = [@failures, f"adapter for {plan.device} is running with arguments that do not match the plan"]
      } else {
        failures = [@failures, f"adapter for {plan.device} is not running"]
      }
    }
    let state_text = apply.adapter_state_path(config.state_dir, plan.device)
    match lib.read_regular_bytes(state_text, "adapter state", 65536, true) {
      Ok(raw) => {
        let text = raw.utf8()?
        if text.find("from_wg_pkts=") == null or text.find("from_underlay_pkts=") == null {
          failures = [@failures, f"adapter state file {state_text} is malformed"]
        }
      }
      Err(problem) => { failures = [@failures, f"adapter state {state_text}: {problem.message}"] }
    }
  }
  for active in running {
    var expected = false
    for plan in plans {
      if active.device == plan.device and lib.same_tokens(active.tokens, plan.tokens) { expected = true }
    }
    if !expected {
      failures = [@failures, f"unexpected adapter process pid {active.pid} for device {active.device}"]
    }
  }
  match load_adapters_state(config.state_dir) {
    Ok(found) => {
      if let state = found {
        if state.device != config.device or state.interface != config.interface {
          failures = [@failures, "adapters state file does not match this device and interface"]
        }
        if state.adapters.len() != plans.len() {
          failures = [@failures, f"adapters state records {state.adapters.len()} adapters, expected {plans.len()}"]
        }
        for plan in plans {
          var found_record = false
          for record in state.adapters {
            if record.device == plan.device {
              found_record = true
              if record.state_file != apply.adapter_state_path(config.state_dir, plan.device) {
                failures = [@failures, f"adapters state {plan.device} has an unexpected state file path"]
              }
              if !lib.same_tokens(record.tokens, plan.tokens) {
                failures = [@failures, f"adapters state {plan.device} has stale arguments"]
              }
              match lib.pid_alive(record.pid) {
                Ok(alive) => { if !alive { failures = [@failures, f"adapters state {plan.device} pid {record.pid} is not running"] } }
                Err(problem) => { failures = [@failures, f"pid check {record.pid}: {problem.message}"] }
              }
            }
          }
          if !found_record { failures = [@failures, f"adapters state has no record for {plan.device}"] }
        }
        for record in state.adapters {
          var known = false
          for plan in plans {
            if plan.device == record.device { known = true }
          }
          if !known { failures = [@failures, f"adapters state records a stale adapter for {record.device}"] }
        }
      } else {
        failures = [@failures, "adapters state file is missing"]
      }
    }
    Err(problem) => { failures = [@failures, f"adapters state file is invalid: {problem.message}"] }
  }
  var generation = 0
  var expires_ms = 0
  var active_peers = 0
  if let current = map_opt {
    generation = current.generation
    expires_ms = current.expires_ms
    active_peers = ctl.active_peers(current, now_ms).len()
  }
  print f"status device={config.device} generation={generation} expires_ms={expires_ms} active_peers={active_peers} converged={failures.is_empty()}"
  if !failures.is_empty() {
    for line in failures { eprint f"status: {line}" }
    fail f"node {config.device} is not converged ({failures.len()} mismatches)"
  }
  Ok(())
}

proc usage() {
  eprint "usage: xsh src/node/agent.xsh enroll|sync|rotate|status --agent PATH [--invitation PATH] [--now-ms N] [--mode direct|relay]"
  exit 2
}

var command = ""
var agent_path = ""
var invitation_path = ""
var now_text = ""
var mode_text = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "enroll" or argument == "sync" or argument == "rotate" or argument == "status" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--agent" {
    if arg_index + 1 >= args.len() { usage() }
    agent_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--invitation" {
    if arg_index + 1 >= args.len() { usage() }
    invitation_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--now-ms" {
    if arg_index + 1 >= args.len() { usage() }
    now_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--mode" {
    if arg_index + 1 >= args.len() { usage() }
    mode_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/node/agent.xsh enroll|sync|rotate|status --agent PATH [--invitation PATH] [--now-ms N] [--mode direct|relay]"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() or agent_path.is_empty() { usage() }
if mode_text != "" and mode_text != "direct" and mode_text != "relay" {
  eprint f"invalid mode {mode_text}"
  usage()
}
if command == "enroll" and invitation_path.is_empty() { usage() }
if command != "enroll" and !invitation_path.is_empty() { usage() }
if (command == "enroll" or command == "rotate") and (now_text != "" or mode_text != "") { usage() }
var parsed_now = -1
if now_text != "" {
  parsed_now = now_text.parse_int() ?? -1
  if parsed_now < 0 {
    eprint f"invalid --now-ms {now_text}"
    usage()
  }
}
let force_relay = mode_text == "relay"
let require_keys = command != "enroll"
let loaded = load_agent_config(agent_path, require_keys)
let config = match loaded {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"config error: {problem.message}"
    exit 2
  }
}
match command {
  "enroll" => match enroll_command(agent_path, invitation_path, config) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"enroll failed: {describe_error(problem)}"
      exit 1
    }
  }
  "rotate" => match rotate_command(agent_path, config) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"rotate failed: {describe_error(problem)}"
      exit 1
    }
  }
  "sync" => {
    let now_ms = if parsed_now >= 0 { parsed_now } else { time.now() }
    match sync_command(config, now_ms, force_relay) {
      Ok(_) => ()
      Err(problem) => {
        eprint f"sync failed: {describe_error(problem)}"
        exit 1
      }
    }
  }
  "status" => {
    let now_ms = if parsed_now >= 0 { parsed_now } else { time.now() }
    match status_command(config, now_ms, force_relay) {
      Ok(_) => ()
      Err(problem) => {
        eprint f"status failed: {describe_error(problem)}"
        exit 1
      }
    }
  }
  else => usage()
}
