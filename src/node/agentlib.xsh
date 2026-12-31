##! Shared node-agent operations: enrollment, authenticated map sync, key
##! rotation, convergence checks and adapter reconciliation. The agent CLI and
##! the continuous node daemon both call these procedures; dataplane
##! configuration uses only platform netlink modules and the policy firewall.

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


## Describes an error in the bounded agent diagnostic form.
export pure describe_error(problem: Error) -> Str {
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

## One adapter process recorded in the adapters state file.
export type AdapterRecord = {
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

## One planned adapter invocation.
export type AdapterPlan = {device: Str, tokens: List[Str]}

## The actions needed to converge running adapters to the planned set.
export type AdapterAction = {
  keep: List[lib.AdapterProcess],
  stop: List[lib.AdapterProcess],
  start: List[AdapterPlan],
}

## Outcome of one successful controller sync.
export type SyncResult = {
  live: Bool,
  generation: Int,
  peers: Int,
  active: Int,
  dropped: Int,
  relay_available: Bool,
}

## Outcome of a convergence status check.
export type StatusReport = {
  generation: Int,
  expires_ms: Int,
  active_peers: Int,
  failures: List[Str],
}

## Outcome of enrolling a device.
export type EnrollResult = {device: Str, v4: Str, v6: Str}

type LocalKeys = {control_public: Bytes, wg_public: Bytes}

type PreparedPayloads = {
  policy: pol.Policy?,
  routes: List[routes.Route],
  dropped: Int,
  failures: List[Str],
}

type Acquired = {
  map: ctl.PeerMap,
  payloads: client.Payloads?,
  relay: client.RelayOffer?,
}

## Reads and validates an AgentConfig file; `require_keys` enforces identity material.
export proc load_agent_config(path_text: Str, require_keys: Bool) -> Result[node.AgentConfig, Error] {
  let raw = lib.read_regular_bytes(path_text, "agent config", MAX_AGENT_BYTES, true)?
  let config = json.decode(raw.utf8()?)?.require(node.AgentConfig)?
  let checked = if require_keys { node.validate_agent_keys(config)? } else { node.validate_agent(config)? }
  apply.port_ranges_ok(checked.wg_bind_base, checked.underlay_bind_base, checked.listen_port)?
  Ok(checked)
}

proc join_failures(failures: List[Str]) -> Str {
  var out = ""
  for line in failures {
    if !out.is_empty() { out = out + "; " }
    out = out + line
  }
  out
}

proc derive_local_keys(config: node.AgentConfig) -> Result[LocalKeys, Error] {
  let control_text = lib.derive_ed_public(config.control_seed)?
  let wg_text = lib.derive_wg_public(config.wg_private_key)?
  Ok(LocalKeys(
    control_public: id.key_from_text(control_text)?,
    wg_public: id.key_from_text(wg_text)?,
  ))
}

## Atomically writes a validated AgentConfig file mode 0600.
export proc write_agent_config(path_text: Str, config: node.AgentConfig) -> Result[Unit, Error] {
  let checked = node.validate_agent_keys(config)?
  let text = json.encode(checked, pretty: true)? + "\n"
  lib.write_atomic_private(path_text, bytes.from_text(text))
}

pure with_keys(config: node.AgentConfig, wg_private_key: Str, control_seed: Str) -> node.AgentConfig {
  node.AgentConfig(
    device: config.device, interface: config.interface, listen_port: config.listen_port,
    wg_private_key:, control_seed:, controller: config.controller,
    adapter_binary: config.adapter_binary, state_dir: config.state_dir,
    wg_bind_base: config.wg_bind_base, underlay_bind_base: config.underlay_bind_base,
    lease_ms: config.lease_ms, underlay_peers: config.underlay_peers,
    relay_ca_file: config.relay_ca_file, sync_interval_ms: config.sync_interval_ms,
    path_probe_bind: config.path_probe_bind, path_probe_interval_ms: config.path_probe_interval_ms,
    path_candidates: config.path_candidates, path_direct_peers: config.path_direct_peers,
    path_fallback_mode: config.path_fallback_mode, rotate_before_ms: config.rotate_before_ms,
    stun_server: config.stun_server, adapter_mode: config.adapter_mode,
  )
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

## Loads the persisted peer map when present and checks its self device.
export proc load_map_for(config: node.AgentConfig) -> Result[ctl.PeerMap?, Error] {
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

## Reads the persisted routes payload, empty when absent.
export proc read_routes_payload(state_dir: Str) -> Result[List[routes.Route], Error] {
  let raw_opt = lib.read_optional_regular_bytes(
    apply.routes_path(state_dir), "routes payload", wire.CONTROL_BYTES, true,
  )?
  guard let raw = raw_opt else { return Ok([]) }
  let decoded = json.decode(raw.utf8()?)?.require(List[routes.Route])?
  Ok(decoded)
}

## Reads the persisted relay record, null when absent.
export proc read_relay_record(state_dir: Str) -> Result[apply.RelayRecord?, Error] {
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
) -> Result[client.MapResponse, Error] {
  let ca_file = fp"{config.controller.ca_file}"
  match client.fetch(anchor, ca_file, seed, config.device, has_generation) {
    Ok(response) => Ok(response)
    Err(failure) => {
      if is_stale_failure(failure) {
        client.fetch(anchor, ca_file, seed, config.device, 0)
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

proc persist_map(config: node.AgentConfig, current: ctl.PeerMap) -> Result[Unit, Error] {
  let encoded = codecx.encode_map(current)?
  lib.write_atomic_private(apply.map_path(config.state_dir), encoded)
}

# Recovery contract: when a map update cannot bridge key continuity (a peer
# revoked and re-enrolled while this node was offline, or a chain longer than
# MAX_CONTINUITY_CHAIN) the controller refuses with a "map update requires
# re-enrollment" error; the operator recovers by revoking and re-enrolling this
# node, which installs fresh keys and applies an initial snapshot from null.
proc acquire_map(
  config: node.AgentConfig,
  anchor: ctl.TrustAnchor,
  seed: Bytes,
  current_opt: ctl.PeerMap?,
  now_ms: Int,
  local: LocalKeys,
) -> Result[Acquired, Error] {
  let has_generation = if let current = current_opt { current.generation } else { 0 }
  let ca_file = fp"{config.controller.ca_file}"
  var response_opt: client.MapResponse? = null
  match fetch_with_stale_retry(config, anchor, seed, has_generation) {
    Ok(response) => { response_opt = response }
    Err(failure) => {
      if let existing = current_opt {
        let observed = ctl.observe(existing, now_ms)
        if apply.lease_state(observed, now_ms) != .Live {
          return Ok(Acquired(map: observed, payloads: null, relay: null))
        }
        let _ = try { persist_map(config, observed)? }
      }
      return Err(failure)
    }
  }
  guard let response = response_opt else {
    return Err(xerr.XnetError.Invalid("controller returned no response"))
  }
  var applied = apply_response(current_opt, response, now_ms)
  if applied is Err(_) {
    match applied {
      Err(failure) => {
        if is_stale_failure(failure) {
          match client.fetch(anchor, ca_file, seed, config.device, 0) {
            Ok(full_response) => {
              applied = apply_response(current_opt, full_response, now_ms)
              if applied is Ok(_) {
                let next = match applied {
                  Ok(value) => value
                  Err(problem) => { return Err(problem) }
                }
                apply.self_keys_match(next.self, config.device, local.control_public, local.wg_public)?
                return Ok(Acquired(map: next, payloads: full_response.payloads, relay: full_response.relay))
              }
            }
            Err(fetch_problem) => {
              if let existing = current_opt {
                let observed = ctl.observe(existing, now_ms)
                if apply.lease_state(observed, now_ms) != .Live {
                  return Ok(Acquired(map: observed, payloads: null, relay: null))
                }
                let _ = try { persist_map(config, observed)? }
              }
              return Err(fetch_problem)
            }
          }
        }
      }
      Ok(_) => ()
    }
  }
  match applied {
    Ok(next) => {
      apply.self_keys_match(next.self, config.device, local.control_public, local.wg_public)?
      Ok(Acquired(map: next, payloads: response.payloads, relay: response.relay))
    }
    Err(failure) => {
      if let existing = current_opt {
        let observed = ctl.observe(existing, now_ms)
        if apply.lease_state(observed, now_ms) != .Live {
          return Ok(Acquired(map: observed, payloads: null, relay: null))
        }
      }
      Err(failure)
    }
  }
}

proc prepare_payloads(
  config: node.AgentConfig,
  current: ctl.PeerMap,
  now_ms: Int,
  payloads: client.Payloads,
) -> PreparedPayloads {
  var failures: List[Str] = []
  var addresses: List[Str] = [current.self.v4, current.self.v6]
  var active_devices: List[Str] = [current.self.device]
  for peer in ctl.active_peers(current, now_ms) {
    addresses = [@addresses, peer.v4, peer.v6]
    active_devices = [@active_devices, peer.device]
  }
  var policy_out: pol.Policy? = null
  if let policy = payloads.policy {
    match pol.validate_policy(policy) {
      Ok(_) => {
        policy_out = policy
        match write_json_bounded(apply.policy_path(config.state_dir), policy) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"policy payload: {describe_error(problem)}"] }
        }
      }
      Err(problem) => { failures = [@failures, f"policy payload: {describe_error(problem)}"] }
    }
  } else {
    match lib.remove_state_file(config.state_dir, "policy.json") {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"policy state: {describe_error(problem)}"] }
    }
  }
  var zone_valid = false
  if let zone = payloads.zone {
    match dnsx.validate_zone(zone) {
      Ok(_) => {
        zone_valid = true
        match write_json_bounded(apply.zone_path(config.state_dir), zone) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"zone payload: {describe_error(problem)}"] }
        }
      }
      Err(problem) => { failures = [@failures, f"zone payload: {describe_error(problem)}"] }
    }
  } else {
    match lib.remove_state_file(config.state_dir, "zone.json") {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"zone state: {describe_error(problem)}"] }
    }
  }
  if let split = payloads.split {
    if !zone_valid {
      failures = [@failures, "split payload arrived without a valid zone"]
    } else if let zone = payloads.zone {
      match dnsx.validate_split(split, zone) {
        Ok(_) => {
          match write_json_bounded(apply.split_path(config.state_dir), split) {
            Ok(_) => ()
            Err(problem) => { failures = [@failures, f"split payload: {describe_error(problem)}"] }
          }
        }
        Err(problem) => { failures = [@failures, f"split payload: {describe_error(problem)}"] }
      }
    }
  } else {
    match lib.remove_state_file(config.state_dir, "split.json") {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"split state: {describe_error(problem)}"] }
    }
  }
  var route_out: List[routes.Route] = []
  var dropped = 0
  if let route_list = payloads.routes {
    let selection = apply.filter_routes(route_list, addresses, active_devices)
    route_out = selection.routes
    dropped = selection.dropped
    match routes.validate_routes(route_out, addresses, active_devices) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"routes payload: {describe_error(problem)}"] }
    }
    match write_json_bounded(apply.routes_path(config.state_dir), route_out) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"routes payload file: {describe_error(problem)}"] }
    }
  } else {
    match lib.remove_state_file(config.state_dir, "routes.json") {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"routes state: {describe_error(problem)}"] }
    }
  }
  PreparedPayloads(policy: policy_out, routes: route_out, dropped:, failures:)
}

proc clear_relay_state(config: node.AgentConfig) -> Result[Unit, Error] {
  lib.remove_state_file(config.state_dir, "relay.json")?
  lib.remove_state_file(config.state_dir, "relay.grant")?
  Ok(())
}

proc record_sync_failure(config: node.AgentConfig, message: Str) {
  let _ = try {
    lib.write_atomic_private(apply.sync_error_path(config.state_dir), bytes.from_text(message + "\n"))?
  }
}

proc clear_sync_failure(config: node.AgentConfig) {
  let _ = try { lib.remove_state_file(config.state_dir, "sync.error")? }
}

proc prepare_relay(config: node.AgentConfig, offer: client.RelayOffer?) -> Result[apply.RelayRecord?, Error] {
  guard let found = offer else {
    clear_relay_state(config)?
    let missing: apply.RelayRecord? = null
    return Ok(missing)
  }
  guard let ca_file = config.relay_ca_file else {
    clear_relay_state(config)?
    let missing: apply.RelayRecord? = null
    return Ok(missing)
  }
  let digest = lib.file_digest(ca_file, "relay ca_file", 1048576, true)?
  apply.verify_relay_ca(found.ca_sha256, digest)?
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
  var failures: List[Str] = []
  match wg.ensure_interface(config.interface) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"interface {config.interface}: {describe_error(problem)}"] }
  }
  match wg.configure_device(config.interface, config.wg_private_key, config.listen_port) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"wireguard device: {describe_error(problem)}"] }
  }
  let desired_self = apply.desired_self_addresses(current.self)
  for cidr in desired_self {
    match rtnetlink.address_add(config.interface, cidr) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"address {cidr}: {describe_error(problem)}"] }
    }
  }
  match rtnetlink.link_up(config.interface) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"link up: {describe_error(problem)}"] }
  }
  match rtnetlink.link_named(config.interface) {
    Ok(found) => {
      if let link = found {
        match rtnetlink.addresses() {
          Ok(rows) => {
            var current_cidrs: List[Str] = []
            for entry in rows {
              if entry.ifindex == link.ifindex {
                current_cidrs = [@current_cidrs, f"{entry.address}/{entry.prefix_length}"]
              }
            }
            match apply.stale_self_addresses(current_cidrs, desired_self) {
              Ok(stale) => {
                for cidr in stale {
                  match rtnetlink.address_delete(config.interface, cidr) {
                    Ok(_) => ()
                    Err(problem) => { failures = [@failures, f"stale address {cidr}: {describe_error(problem)}"] }
                  }
                }
              }
              Err(problem) => { failures = [@failures, f"self address diff: {describe_error(problem)}"] }
            }
          }
          Err(problem) => { failures = [@failures, f"address readback: {describe_error(problem)}"] }
        }
      } else {
        failures = [@failures, f"interface {config.interface} is missing"]
      }
    }
    Err(problem) => { failures = [@failures, f"interface readback: {describe_error(problem)}"] }
  }
  if failures.is_empty() { Ok(()) } else { Err(xerr.XnetError.Denied(join_failures(failures))) }
}

proc reconcile_peers(config: node.AgentConfig, desired: List[apply.DesiredPeer]) -> Result[Unit, Error] {
  var failures: List[Str] = []
  let specs = apply.wg_peer_specs(desired)
  var desired_keys: Map[Bool] = {}
  for spec in specs {
    match id.key_from_text(spec.public_key) {
      Ok(key) => {
        desired_keys[key.hex()] = true
        match wg.add_peer(config.interface, spec.public_key, spec.endpoint, spec.allowed_ips) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"peer {spec.device}: {describe_error(problem)}"] }
        }
      }
      Err(problem) => { failures = [@failures, f"peer {spec.device}: {describe_error(problem)}"] }
    }
  }
  match wg.get_device(config.interface) {
    Ok(device) => {
      for actual in device.peers {
        if !(actual.public_key.hex() in desired_keys) {
          match id.key_text(actual.public_key) {
            Ok(text) => {
              match wg.remove_peer(config.interface, text) {
                Ok(_) => ()
                Err(problem) => { failures = [@failures, f"remove peer: {describe_error(problem)}"] }
              }
            }
            Err(problem) => { failures = [@failures, f"peer key: {describe_error(problem)}"] }
          }
        }
      }
    }
    Err(problem) => { failures = [@failures, f"wireguard readback: {describe_error(problem)}"] }
  }
  if failures.is_empty() { Ok(()) } else { Err(xerr.XnetError.Denied(join_failures(failures))) }
}

proc reconcile_routes(
  config: node.AgentConfig,
  current: ctl.PeerMap,
  desired_routes: List[Str],
) -> Result[Unit, Error] {
  var failures: List[Str] = []
  let found = rtnetlink.link_named(config.interface)?
  guard let link = found else {
    return Err(xerr.XnetError.Invalid(f"interface {config.interface} is missing"))
  }
  var current_routes: List[Str] = []
  let self_v4 = f"{current.self.v4}/32"
  let self_v6 = f"{current.self.v6}/128"
  match rtnetlink.routes() {
    Ok(rows) => {
      for row in rows {
        if row.ifindex == link.ifindex and row.table == RT_TABLE_MAIN and row.route_type == RTN_UNICAST {
          let key = f"{row.destination}/{row.prefix_length}"
          match apply.canonical_route_text(key) {
            Ok(canonical) => {
              let self4 = match apply.canonical_route_text(self_v4) {
                Ok(value) => value
                Err(_) => self_v4
              }
              let self6 = match apply.canonical_route_text(self_v6) {
                Ok(value) => value
                Err(_) => self_v6
              }
              if canonical != self4 and canonical != self6 {
                current_routes = [@current_routes, canonical]
              }
            }
            Err(problem) => { failures = [@failures, f"route readback {key}: {describe_error(problem)}"] }
          }
        }
      }
    }
    Err(problem) => { failures = [@failures, f"route readback: {describe_error(problem)}"] }
  }
  match apply.route_diff(current_routes, desired_routes) {
    Ok(diff) => {
      for cidr in diff.removes {
        match rtnetlink.route_delete(config.interface, cidr) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"remove route {cidr}: {describe_error(problem)}"] }
        }
      }
      for cidr in diff.adds {
        match rtnetlink.route_add(config.interface, cidr) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"add route {cidr}: {describe_error(problem)}"] }
        }
      }
    }
    Err(problem) => { failures = [@failures, f"route diff: {describe_error(problem)}"] }
  }
  match write_json_bounded(apply.routes_state_path(config.state_dir), desired_routes) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"routes state: {describe_error(problem)}"] }
  }
  if failures.is_empty() { Ok(()) } else { Err(xerr.XnetError.Denied(join_failures(failures))) }
}

## Atomically writes the adapters state file.
export proc write_adapters_state(config: node.AgentConfig, records: List[AdapterRecord]) -> Result[Unit, Error] {
  let state = AgentState(
    schema: ADAPTER_STATE_SCHEMA, device: config.device, interface: config.interface,
    adapters: records,
  )
  write_json_bounded(apply.adapters_state_path(config.state_dir), state)
}

## Builds the adapter invocation plans for desired peers, adding a path file
## for peers present in `path_files`.
export proc adapter_plans(
  config: node.AgentConfig,
  desired: List[apply.DesiredPeer],
  relay: apply.RelayRecord?,
  path_files: Map[Str],
) -> Result[List[AdapterPlan], Error] {
  var plans: List[AdapterPlan] = []
  for peer in desired {
    var path_file: Str? = null
    if peer.device in path_files {
      path_file = path_files.get(peer.device)?
    }
    let tokens = apply.adapter_tokens(
      peer, config.listen_port, config.state_dir, config.device, relay, path_file,
    )?
    plans = [@plans, AdapterPlan(device: peer.device, tokens:)]
  }
  Ok(plans)
}

## Executable for a hybrid-compiled XSH adapter from the optional
## `XNET_XSH_ADAPTER_BIN` environment variable; empty when unset. Refused when
## the path is not absolute or does not name a regular executable file.
export proc compiled_adapter_binary() -> Result[Str, Error] {
  let value = e"XNET_XSH_ADAPTER_BIN" ?? ""
  if value.is_empty() { return Ok("") }
  match lib.validate_mounted_executable(value, "XNET_XSH_ADAPTER_BIN") {
    Ok(_) => Ok(value)
    Err(problem) => Err(problem)
  }
}

# Extra environment for a compiled XSH adapter child: when
# `XNET_XSH_ADAPTER_PROFILE_DIR` names an absolute directory, the child writes
# its `xsht-native-profile/1` sampler document there as `<device>.json`.
proc compiled_adapter_env(device: Str, binary: Str) -> Result[Map[Bytes], Error] {
  var values: Map[Bytes] = {}
  if binary.is_empty() { return Ok(values) }
  let directory = e"XNET_XSH_ADAPTER_PROFILE_DIR" ?? ""
  if directory.is_empty() { return Ok(values) }
  if !directory.starts_with("/") {
    return Err(xerr.XnetError.Invalid(f"XNET_XSH_ADAPTER_PROFILE_DIR must be an absolute path: {directory}"))
  }
  if !id.name_ok(device) {
    return Err(xerr.XnetError.Invalid(f"adapter device {device} cannot name a profile file"))
  }
  values["XSH_NATIVE_PROFILE"] = bytes.from_text(f"{directory}/{device}.json")
  values["XSH_NATIVE_PROFILE_MODE"] = bytes.from_text("hybrid")
  let hz = e"XNET_XSH_ADAPTER_PROFILE_HZ" ?? ""
  if !hz.is_empty() { values["XSH_NATIVE_PROFILE_HZ"] = bytes.from_text(hz) }
  Ok(values)
}

## Builds the child command for one adapter plan: the native `adapter_binary`
## with the plan tokens, the XSH adapter loop under this runtime with the same
## tokens after the loop script (`adapter_mode: "xsh"`), or a built hybrid
## adapter executable from `XNET_XSH_ADAPTER_BIN` with the same plan tokens and
## `xnet-adapter` argv0 (`adapter_mode: "xsh"`).
export proc adapter_command(config: node.AgentConfig, plan: AdapterPlan, log_text: Str) -> Result[Command, Error] {
  let log_path = fp"{log_text}"
  if apply.adapter_is_xsh(config.adapter_mode) {
    let runtime = lib.current_runtime_path()?
    let script = lib.adapter_loop_path()?
    let compiled = compiled_adapter_binary()?
    let selected: Str? = if compiled.is_empty() { null } else { compiled }
    let launch = apply.adapter_launch(config.adapter_mode, runtime, script, plan.tokens, selected)
    let overrides = compiled_adapter_env(plan.device, compiled)?
    return Ok(process.command_argv(
      launch.program, launch.argv, env: overrides, detach: true, new_session: true, ignore_hup: true,
      stdout: log_path, stderr: log_path, stdout_append: true, stderr_append: true,
    ))
  }
  Ok(process.command_argv(
    config.adapter_binary, plan.tokens, detach: true, new_session: true, ignore_hup: true,
    stdout: log_path, stderr: log_path, stdout_append: true, stderr_append: true,
  ))
}

## Pure reconciliation decision: keep one running adapter per matching plan,
## start missing plans and stop everything else (stale or duplicate processes).
export pure plan_adapter_action(plans: List[AdapterPlan], running: List[lib.AdapterProcess]) -> AdapterAction {
  var kept: List[lib.AdapterProcess] = []
  var starts: List[AdapterPlan] = []
  var used: Map[Bool] = {}
  for plan in plans {
    var found: lib.AdapterProcess? = null
    for active in running {
      if found == null and active.device == plan.device
        and lib.same_tokens(active.tokens, plan.tokens) and !(f"{active.pid}" in used) {
        found = active
      }
    }
    if let active = found {
      kept = [@kept, active]
      used[f"{active.pid}"] = true
    } else {
      starts = [@starts, plan]
    }
  }
  var stops: List[lib.AdapterProcess] = []
  for active in running {
    if !(f"{active.pid}" in used) { stops = [@stops, active] }
  }
  AdapterAction(keep: kept, stop: stops, start: starts)
}

proc reconcile_adapters(
  config: node.AgentConfig,
  desired: List[apply.DesiredPeer],
  relay: apply.RelayRecord?,
  path_files: Map[Str],
) -> Result[Unit, Error] {
  var failures: List[Str] = []
  var plans: List[AdapterPlan] = []
  match adapter_plans(config, desired, relay, path_files) {
    Ok(found) => { plans = found }
    Err(problem) => { failures = [@failures, f"adapter plan: {describe_error(problem)}"] }
  }
  var running: List[lib.AdapterProcess] = []
  match lib.adapter_processes(config.state_dir) {
    Ok(found) => { running = found }
    Err(problem) => { failures = [@failures, f"adapter scan: {describe_error(problem)}"] }
  }
  let action = plan_adapter_action(plans, running)
  var kept = action.keep
  for active in action.stop {
    match lib.stop_pid(active.pid) {
      Ok(_) => {
        if id.name_ok(active.device) {
          match lib.remove_state_file(config.state_dir, apply.adapter_state_name(active.device)) {
            Ok(_) => ()
            Err(problem) => { failures = [@failures, f"adapter state {active.device}: {describe_error(problem)}"] }
          }
        }
      }
      Err(problem) => { failures = [@failures, f"stop adapter {active.device}: {describe_error(problem)}"] }
    }
  }
  var records: List[AdapterRecord] = []
  for plan in plans {
    var reused: Int? = null
    for running_kept in kept {
      if running_kept.device == plan.device and lib.same_tokens(running_kept.tokens, plan.tokens) {
        reused = running_kept.pid
      }
    }
    let state_text = apply.adapter_state_path(config.state_dir, plan.device)
    if let pid = reused {
      records = [@records, AdapterRecord(device: plan.device, pid:, state_file: state_text, tokens: plan.tokens)]
    } else {
      match lib.remove_state_file(config.state_dir, apply.adapter_state_name(plan.device)) {
        Ok(_) => ()
        Err(problem) => { failures = [@failures, f"adapter state {plan.device}: {describe_error(problem)}"] }
      }
      let log_text = apply.adapter_log_path(config.state_dir, plan.device)
      match adapter_command(config, plan, log_text) {
        Ok(command) => {
          match process.spawn(command) {
            Ok(child) => {
              match lib.wait_adapter_ready(config.state_dir, plan.device, child.pid, state_text) {
                Ok(_) => {
                  records = [@records, AdapterRecord(device: plan.device, pid: child.pid, state_file: state_text, tokens: plan.tokens)]
                }
                Err(problem) => {
                  failures = [@failures, f"adapter {plan.device}: {describe_error(problem)}"]
                  let _ = try { lib.stop_pid(child.pid)? }
                  let _ = try { lib.remove_state_file(config.state_dir, apply.adapter_state_name(plan.device))? }
                }
              }
            }
            Err(problem) => { failures = [@failures, f"adapter {plan.device}: {describe_error(problem)}"] }
          }
        }
        Err(problem) => { failures = [@failures, f"adapter {plan.device}: {describe_error(problem)}"] }
      }
    }
  }
  match write_adapters_state(config, records) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"adapters state: {describe_error(problem)}"] }
  }
  if failures.is_empty() { Ok(()) } else { Err(xerr.XnetError.Denied(join_failures(failures))) }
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
  path_files: Map[Str],
  manage_adapters: Bool,
) -> Result[Unit, Error] {
  var failures: List[Str] = []
  match reconcile_identity(config, current) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"identity: {describe_error(problem)}"] }
  }
  match reconcile_peers(config, desired) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"peers: {describe_error(problem)}"] }
  }
  match reconcile_routes(config, current, desired_routes) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"routes: {describe_error(problem)}"] }
  }
  if manage_adapters {
    match reconcile_adapters(config, desired, relay, path_files) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"adapters: {describe_error(problem)}"] }
    }
  }
  if live {
    if let policy_value = policy {
      let devices = apply.devices_from_map(current, now_ms)
      match firewall.apply_node(config.interface, config.device, policy_value, devices) {
        Ok(_) => ()
        Err(problem) => { failures = [@failures, f"firewall: {describe_error(problem)}"] }
      }
    }
  }
  if failures.is_empty() { Ok(()) } else { Err(xerr.XnetError.Denied(join_failures(failures))) }
}

## Enrolls a device with a live invitation, updating its config and map.
export proc enroll_device(agent_path: Str, invitation_path: Str, config: node.AgentConfig) -> Result[EnrollResult, Error] {
  lib.ensure_state_dir(config.state_dir)?
  let raw = lib.read_regular_bytes(invitation_path, "invitation", wire.CONTROL_BYTES, true)?
  let invitation = codecx.decode_invitation(raw)?
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_invitation_anchor(invitation, config.controller, digest)?
  if !ctl.invitation_live(invitation, time.now()) {
    return Err(xerr.XnetError.Denied("invitation is not live"))
  }
  let anchor = apply.controller_anchor(config.controller)?
  let wg = keys.wg_keygen()?
  let ed = keys.ed_keygen()?
  let derived_wg = lib.derive_wg_public(wg.private)?
  let derived_control = lib.derive_ed_public(ed.seed)?
  if derived_wg != wg.public or derived_control != ed.public {
    return Err(xerr.XnetError.Invalid("generated keys and derived public keys disagree"))
  }
  let wg_public = id.key_from_text(derived_wg)?
  let control_public = id.key_from_text(derived_control)?
  let control_seed = id.key_from_text(ed.seed)?
  let binding_message = ctl.binding_message(config.device, wg_public)?
  let binding = client.sign(ed.seed, binding_message)?
  let proof_message = ctl.enroll_proof_message(invitation.id, invitation.nonce, config.device, control_public)?
  let proof = client.sign(ed.seed, proof_message)?
  guard ctl.verify_binding(control_public, config.device, wg_public, binding)? else {
    return Err(xerr.XnetError.Denied("computed WireGuard-key binding does not verify"))
  }
  guard ctl.verify_enroll_proof(invitation, config.device, control_public, proof)? else {
    return Err(xerr.XnetError.Denied("computed enrollment proof does not verify"))
  }
  let snapshot = client.enroll(
    anchor, fp"{config.controller.ca_file}", invitation, config.device,
    control_seed, wg_public, binding, proof,
  )?
  apply.self_keys_match(snapshot.self, config.device, control_public, wg_public)?
  let now_ms = time.now()
  let map = ctl.apply(null, .Full(snapshot), now_ms)?
  let updated = with_keys(config, wg.private, ed.seed)
  write_agent_config(agent_path, updated)?
  persist_map(config, map)?
  Ok(EnrollResult(device: config.device, v4: map.self.v4, v6: map.self.v6))
}

## Rotates a device's control and WireGuard keys online, updating config and map.
export proc rotate_config(agent_path: Str, config: node.AgentConfig) -> Result[node.AgentConfig, Error] {
  lib.ensure_state_dir(config.state_dir)?
  let ca_file = fp"{config.controller.ca_file}"
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_controller_ca(config.controller, digest)?
  let anchor = apply.controller_anchor(config.controller)?
  let current_opt = load_map_for(config)?
  let old_seed = id.key_from_text(config.control_seed)?
  let old_keys = derive_local_keys(config)?
  if let current = current_opt {
    apply.self_keys_match(current.self, config.device, old_keys.control_public, old_keys.wg_public)?
  }
  let wg = keys.wg_keygen()?
  let ed = keys.ed_keygen()?
  let derived_wg = lib.derive_wg_public(wg.private)?
  let derived_control = lib.derive_ed_public(ed.seed)?
  if derived_wg != wg.public or derived_control != ed.public {
    return Err(xerr.XnetError.Invalid("generated keys and derived public keys disagree"))
  }
  let new_wg_public = id.key_from_text(derived_wg)?
  let new_control_public = id.key_from_text(derived_control)?
  let binding_message = ctl.binding_message(config.device, new_wg_public)?
  let new_binding = client.sign(ed.seed, binding_message)?
  let rotation_message = ctl.rotation_message(
    config.device, old_keys.control_public, old_keys.wg_public, new_control_public, new_wg_public,
  )?
  let proof = client.sign(config.control_seed, rotation_message)?
  guard ctl.verify_binding(new_control_public, config.device, new_wg_public, new_binding)? else {
    return Err(xerr.XnetError.Denied("computed rotated WireGuard-key binding does not verify"))
  }
  guard ctl.verify_rotation(
    old_keys.control_public, config.device, old_keys.wg_public,
    new_control_public, new_wg_public, proof,
  )? else {
    return Err(xerr.XnetError.Denied("computed rotation proof does not verify"))
  }
  let snapshot = client.rotate(
    anchor, ca_file, old_seed, config.device,
    new_control_public, new_wg_public, new_binding, proof,
  )?
  apply.self_keys_match(snapshot.self, config.device, new_control_public, new_wg_public)?
  let map = ctl.apply(current_opt, .Full(snapshot), time.now())?
  let updated = with_keys(config, wg.private, ed.seed)
  write_agent_config(agent_path, updated)?
  persist_map(config, map)?
  Ok(updated)
}

## Runs one authenticated map sync, persists state and reconciles the
## dataplane, returning the resulting generation and peer counts.
export proc sync_dataplane(
  config: node.AgentConfig,
  now_ms: Int,
  force_relay: Bool,
  path_files: Map[Str],
  manage_adapters: Bool,
) -> Result[SyncResult, Error] {
  if apply.adapter_is_xsh(config.adapter_mode) {
    let _ = compiled_adapter_binary()?
  } else {
    lib.validate_binary_file(config.adapter_binary, "adapter_binary")?
  }
  lib.ensure_state_dir(config.state_dir)?
  let digest = lib.ca_file_digest(config.controller.ca_file)?
  apply.verify_controller_ca(config.controller, digest)?
  let anchor = apply.controller_anchor(config.controller)?
  let seed = id.key_from_text(config.control_seed)?
  let local = derive_local_keys(config)?
  let stored_opt = load_map_for(config)?
  if let stored = stored_opt {
    apply.self_keys_match(stored.self, config.device, local.control_public, local.wg_public)?
  }
  let acquired = acquire_map(config, anchor, seed, stored_opt, now_ms, local)?
  let current_map = acquired.map
  apply.self_keys_match(current_map.self, config.device, local.control_public, local.wg_public)?
  persist_map(config, current_map)?
  let live = apply.lease_state(current_map, now_ms) == .Live
  var prepared = PreparedPayloads(policy: null, routes: [], dropped: 0, failures: [])
  if live {
    if let payloads = acquired.payloads {
      prepared = prepare_payloads(config, current_map, now_ms, payloads)
    }
  }
  let effective_offer: client.RelayOffer? = if live { acquired.relay } else { null }
  var failures = prepared.failures
  var relay_record: apply.RelayRecord? = null
  match prepare_relay(config, effective_offer) {
    Ok(found) => { relay_record = found }
    Err(problem) => {
      failures = [@failures, f"relay: {describe_error(problem)}"]
      let _ = try { clear_relay_state(config)? }
    }
  }
  let route_plan: List[routes.Route] = if live { prepared.routes } else { [] }
  let relay_available = relay_record != null
  var desired: List[apply.DesiredPeer] = []
  var desired_ok = true
  match apply.desired_peers(
    current_map, now_ms, route_plan, config.underlay_peers,
    config.wg_bind_base, config.underlay_bind_base, relay_available, force_relay,
  ) {
    Ok(planned) => { desired = planned }
    Err(problem) => {
      desired_ok = false
      failures = [@failures, f"peers: {describe_error(problem)}"]
    }
  }
  if desired_ok {
    let desired_routes = match apply.desired_routes(desired, route_plan, config.device) {
      Ok(found) => found
      Err(problem) => {
        failures = [@failures, f"desired routes: {describe_error(problem)}"]
        []
      }
    }
    match reconcile_dataplane(
      config, current_map, desired, desired_routes, relay_record, prepared.policy, now_ms, live,
      path_files, manage_adapters,
    ) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, f"dataplane: {describe_error(problem)}"] }
    }
  }
  if !failures.is_empty() {
    let message = f"sync incomplete: {join_failures(failures)}"
    record_sync_failure(config, message)
    return Err(xerr.XnetError.Invalid(message))
  }
  clear_sync_failure(config)
  Ok(SyncResult(
    live:, generation: current_map.generation, peers: current_map.peers.len(),
    active: ctl.active_peers(current_map, now_ms).len(), dropped: prepared.dropped,
    relay_available:,
  ))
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

## Checks dataplane convergence and returns counts plus mismatch diagnostics.
export proc status_report(config: node.AgentConfig, now_ms: Int, force_relay: Bool) -> Result[StatusReport, Error] {
  var failures: List[Str] = []
  if apply.adapter_is_xsh(config.adapter_mode) {
    match compiled_adapter_binary() {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, problem.message] }
    }
  } else {
    match lib.validate_binary_file(config.adapter_binary, "adapter_binary") {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, problem.message] }
    }
  }
  match lib.check_state_dir(config.state_dir) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  match lib.read_optional_regular_bytes(apply.sync_error_path(config.state_dir), "sync error state", 65536, true) {
    Ok(found) => {
      if let raw = found {
        match raw.utf8() {
          Ok(text) => {
            let trimmed = text.trim()
            if !trimmed.is_empty() { failures = [@failures, f"last sync failed: {trimmed}"] }
          }
          Err(problem) => { failures = [@failures, f"sync error state: {describe_error(problem)}"] }
        }
      }
    }
    Err(problem) => { failures = [@failures, f"sync error state: {describe_error(problem)}"] }
  }
  var local_keys_opt: LocalKeys? = null
  match derive_local_keys(config) {
    Ok(found) => { local_keys_opt = found }
    Err(problem) => { failures = [@failures, f"local keys: {describe_error(problem)}"] }
  }
  var map_opt: ctl.PeerMap? = null
  match load_map_for(config) {
    Ok(found) => { map_opt = found }
    Err(problem) => { failures = [@failures, f"peer map: {describe_error(problem)}"] }
  }
  if let current = map_opt {
    if let keys_local = local_keys_opt {
      match apply.self_keys_match(current.self, config.device, keys_local.control_public, keys_local.wg_public) {
        Ok(_) => ()
        Err(problem) => { failures = [@failures, f"peer map self: {describe_error(problem)}"] }
      }
    }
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
          match lib.file_digest(ca_file, "relay ca_file", 1048576, true) {
            Ok(digest) => {
              match id.key_from_text(record.ca_sha256) {
                Ok(offered) => {
                  match apply.verify_relay_ca(offered, digest) {
                    Ok(_) => ()
                    Err(problem) => { failures = [@failures, f"relay record CA: {describe_error(problem)}"] }
                  }
                }
                Err(problem) => { failures = [@failures, f"relay record CA: {describe_error(problem)}"] }
              }
            }
            Err(problem) => { failures = [@failures, f"relay ca_file: {describe_error(problem)}"] }
          }
        } else {
          failures = [@failures, "relay record exists without relay_ca_file in agent config"]
        }
      }
    }
    Err(problem) => { failures = [@failures, f"relay record: {describe_error(problem)}"] }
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
          let desired_self = apply.desired_self_addresses(current.self)
          for cidr in desired_self {
            match address_matches(rows, ifindex, cidr) {
              Ok(present) => {
                if !present { failures = [@failures, f"address {cidr} is missing on {config.interface}"] }
              }
              Err(problem) => { failures = [@failures, f"address check {cidr}: {problem.message}"] }
            }
          }
          var current_cidrs: List[Str] = []
          for entry in rows {
            if entry.ifindex == ifindex {
              current_cidrs = [@current_cidrs, f"{entry.address}/{entry.prefix_length}"]
            }
          }
          match apply.stale_self_addresses(current_cidrs, desired_self) {
            Ok(stale) => {
              for cidr in stale {
                failures = [@failures, f"unexpected mesh self address {cidr} on {config.interface}"]
              }
            }
            Err(problem) => { failures = [@failures, f"self address diff: {describe_error(problem)}"] }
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
  Ok(StatusReport(generation:, expires_ms:, active_peers:, failures:))
}

