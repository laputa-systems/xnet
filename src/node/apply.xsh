##! Pure node-agent planning: peer selection, route sets, WireGuard peer
##! specs, adapter arguments, firewall device lists, relay records and trust
##! anchor checks. No filesystem, process, network or clock effects live here.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.routes as routes

## Lease state of a node's persisted map at a given time.
export enum LeaseState: Str { Live = "live", Expired = "lease-expired" }

## How one peer's adapter reaches the underlay.
export enum AdapterMode: Str { Direct = "direct", Relay = "relay" }

## One active peer's planned dataplane configuration.
export type DesiredPeer = {
  device: Str,
  index: Int,
  public_key: Str,
  v4: Str,
  v6: Str,
  allowed_ips: List[Str],
  wg_bind: Str,
  wg_bind_port: Int,
  underlay_bind: Str,
  underlay_bind_port: Int,
  underlay_peer: Str?,
  mode: AdapterMode,
  expires_ms: Int,
}

## One kernel WireGuard peer specification.
export type WgPeerSpec = {
  device: Str,
  public_key: Str,
  endpoint: Str,
  allowed_ips: List[Str],
}

## Routes to install and remove when reconciling the mesh interface.
export type RouteDiff = {adds: List[Str], removes: List[Str]}

## The persisted relay offer record under state_dir/relay.json.
export type RelayRecord = {
  name: Str,
  address: Str,
  port: Int,
  ca_sha256: Str,
  grant: Str,
  relay_ca_file: Str,
}

## Routes that survived filtering, and how many were dropped.
export type RouteSelection = {routes: List[routes.Route], dropped: Int}

## Path of the persisted peer map.
export pure map_path(state_dir: Str) -> Str { f"{state_dir}/map.bin" }
## Path of the persisted DNS zone payload.
export pure zone_path(state_dir: Str) -> Str { f"{state_dir}/zone.json" }
## Path of the persisted split-DNS payload.
export pure split_path(state_dir: Str) -> Str { f"{state_dir}/split.json" }
## Path of the persisted subnet-route payload.
export pure routes_path(state_dir: Str) -> Str { f"{state_dir}/routes.json" }
## Path of the persisted policy payload.
export pure policy_path(state_dir: Str) -> Str { f"{state_dir}/policy.json" }
## Path of the persisted relay offer record.
export pure relay_path(state_dir: Str) -> Str { f"{state_dir}/relay.json" }
## Path of the raw relay grant token.
export pure relay_grant_path(state_dir: Str) -> Str { f"{state_dir}/relay.grant" }
## Path of the installed mesh-route state.
export pure routes_state_path(state_dir: Str) -> Str { f"{state_dir}/routes.state" }
## Path of the last sync failure diagnostic.
export pure sync_error_path(state_dir: Str) -> Str { f"{state_dir}/sync.error" }
## Path of the adapter process record state.
export pure adapters_state_path(state_dir: Str) -> Str { f"{state_dir}/adapters.json" }

## File name of one adapter's counter state.
export pure adapter_state_name(device: Str) -> Str { f"adapter-{device}.state" }
## Path of one adapter's counter state.
export pure adapter_state_path(state_dir: Str, device: Str) -> Str {
  f"{state_dir}/{adapter_state_name(device)}"
}
## Path of one adapter's log.
export pure adapter_log_path(state_dir: Str, device: Str) -> Str {
  f"{state_dir}/adapter-{device}.log"
}
## Path of one peer's adapter path file.
export pure path_file_path(state_dir: Str, device: Str) -> Str {
  f"{state_dir}/path-{device}.conf"
}

## Whether a map is absent, or its map or self lease has expired.
export pure lease_state(peer_map: ctl.PeerMap?, now_ms: Int) -> LeaseState {
  if let current = peer_map {
    if ctl.self_live(current, now_ms) and ctl.map_live(current, now_ms) { return .Live }
  }
  .Expired
}

## Requires a map's self record to name `device` with the local control and
## WireGuard public keys. A node never acts on a map it cannot bind to itself.
export pure self_keys_match(
  peer: ctl.Peer,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
) -> Result[Unit, Error] {
  let control = id.key_bytes(control_key)?
  let wire = id.key_bytes(wg_key)?
  guard id.ed25519_public_ok(control) else {
    return Err(xerr.XnetError.Denied("local control key is small-order or non-canonical"))
  }
  if peer.device != device {
    return Err(xerr.XnetError.Denied(f"peer map self is device {peer.device}, expected {device}"))
  }
  if peer.control_key != control {
    return Err(xerr.XnetError.Denied("peer map self control key does not match the local control key"))
  }
  if peer.wg_key != wire {
    return Err(xerr.XnetError.Denied("peer map self WireGuard key does not match the local WireGuard key"))
  }
  Ok(())
}

## Keeps routes whose owner is an active device and whose prefix is valid and
## does not overlap or shadow earlier kept routes. Invalid, absent-owner,
## default, overlapping and shadowing routes are dropped rather than aborting
## the node's convergence.
export pure filter_routes(
  route_list: List[routes.Route],
  addresses: List[Str],
  active_devices: List[Str],
) -> RouteSelection {
  var active_set: Map[Bool] = {}
  for name in active_devices { active_set[name] = true }
  var kept: List[routes.Route] = []
  var dropped = 0
  for route in route_list {
    if !(route.device in active_set) {
      dropped += 1
      continue
    }
    match routes.validate_routes([@kept, route], addresses, active_devices) {
      Ok(_) => { kept = [@kept, route] }
      Err(_) => { dropped += 1 }
    }
  }
  RouteSelection(routes: kept, dropped:)
}

## Whether the WireGuard and adapter port ranges are in bounds, disjoint from
## each other and do not contain the WireGuard listen port.
export pure port_ranges_ok(wg_bind_base: Int, underlay_bind_base: Int, listen_port: Int) -> Result[Unit, Error] {
  if wg_bind_base < 1024 or wg_bind_base + node.MAX_NODE_PEERS - 1 > 65535 {
    return Err(xerr.XnetError.Invalid(f"wg_bind_base {wg_bind_base} is out of range"))
  }
  if underlay_bind_base < 1024 or underlay_bind_base + node.MAX_NODE_PEERS - 1 > 65535 {
    return Err(xerr.XnetError.Invalid(f"underlay_bind_base {underlay_bind_base} is out of range"))
  }
  if wg_bind_base <= underlay_bind_base + node.MAX_NODE_PEERS - 1
    and underlay_bind_base <= wg_bind_base + node.MAX_NODE_PEERS - 1 {
    return Err(xerr.XnetError.Invalid("wg_bind_base and underlay_bind_base ranges overlap"))
  }
  if listen_port >= wg_bind_base and listen_port <= wg_bind_base + node.MAX_NODE_PEERS - 1 {
    return Err(xerr.XnetError.Invalid(f"listen_port {listen_port} falls inside the wg_bind_base range"))
  }
  if listen_port >= underlay_bind_base and listen_port <= underlay_bind_base + node.MAX_NODE_PEERS - 1 {
    return Err(xerr.XnetError.Invalid(f"listen_port {listen_port} falls inside the underlay_bind_base range"))
  }
  Ok(())
}

## The host addresses a node configures for its own map record.
export pure desired_self_addresses(peer: ctl.Peer) -> List[Str] {
  [f"{peer.v4}/32", f"{peer.v6}/128"]
}

## Mesh self addresses currently on the interface that are not desired. Only
## mesh host addresses are considered, so non-mesh and local addresses are left
## untouched.
export pure stale_self_addresses(current: List[Str], desired: List[Str]) -> Result[List[Str], Error] {
  var desired_set: Map[Bool] = {}
  for cidr in desired { desired_set[canonical_route_text(cidr)?] = true }
  var stale: List[Str] = []
  for cidr in current {
    match canonical_route_text(cidr) {
      Ok(canonical) => {
        if canonical in desired_set { continue }
        let prefix = routes.parse_prefix(canonical)?
        if !routes.prefix_ok(prefix) { continue }
        let is_mesh = match prefix.family {
          id.V4 => prefix.bits == 32 and id.mesh_address_ok(.V4, id.ipv4_text(prefix.bytes)?)
          id.V6 => prefix.bits == 128 and id.mesh_address_ok(.V6, id.canonical_ipv6(prefix.bytes)?)
        }
        if is_mesh and !(canonical in stale) { stale = [@stale, canonical] }
      }
      Err(_) => ()
    }
  }
  Ok(stale |> sort())
}

## Requires a relay offer's CA digest to match the configured relay CA bytes.
export pure verify_relay_ca(offered_ca: Bytes, digest: Bytes) -> Result[Unit, Error] {
  let offered = id.key_bytes(offered_ca)?
  let actual = id.key_bytes(digest)?
  if offered != actual {
    return Err(xerr.XnetError.Denied("relay offer CA digest does not match the configured relay CA file"))
  }
  Ok(())
}

pure masked_prefix_text(prefix: routes.Prefix) -> Result[Str, Error] {
  if !routes.prefix_ok(prefix) { return Err(xerr.XnetError.Invalid("invalid CIDR prefix")) }
  var values: List[Int] = []
  for index in range(prefix.bytes.len()) {
    let byte = prefix.bytes.byte_at(index) ?? 0
    let bit_start = index * 8
    var value = 0
    if bit_start + 8 <= prefix.bits {
      value = byte
    } else if bit_start < prefix.bits {
      let remaining = prefix.bits - bit_start
      var step = 256
      var count = 0
      while count < remaining {
        step = step / 2
        count += 1
      }
      value = byte / step * step
    }
    values = [@values, value]
  }
  let raw = bytes.from_ints(values)?
  match prefix.family {
    id.V4 => id.ipv4_text(raw)
    id.V6 => id.canonical_ipv6(raw)
  }
}

## Canonical masked CIDR text for a route prefix.
export pure canonical_route_text(text: Str) -> Result[Str, Error] {
  let prefix = routes.parse_prefix(text)?
  let destination = masked_prefix_text(prefix)?
  Ok(f"{destination}/{prefix.bits}")
}

pure host_route(address: Str, bits: Int) -> Str { f"{address}/{bits}" }

pure safe_file_path(path: Str) -> Bool {
  if !path.starts_with("/") or path == "/" or path.ends_with("/") { return false }
  if path.byte_len() > 200 or path.find("//") != null { return false }
  guard rx"^[A-Za-z0-9._/-]+$".matches(path) else { return false }
  for part in path.split("/") {
    if part == "." or part == ".." { return false }
  }
  true
}

## Plans the active peers for a map, sorted by device name with deterministic
## indices, ports, allowed IPs and direct or relay adapter mode. Expired maps
## and expired self leases authorize no peers.
export pure desired_peers(
  peer_map: ctl.PeerMap?,
  now_ms: Int,
  route_list: List[routes.Route],
  underlay_peers: Map[Str],
  wg_bind_base: Int,
  underlay_bind_base: Int,
  relay_available: Bool,
  force_relay: Bool = false,
) -> Result[List[DesiredPeer], Error] {
  guard let current = peer_map else { return Ok([]) }
  if lease_state(current, now_ms) != .Live { return Ok([]) }
  var active_by_name: Map[ctl.Peer] = {}
  var names: List[Str] = []
  for peer in ctl.active_peers(current, now_ms) {
    active_by_name[peer.device] = peer
    names = [@names, peer.device]
  }
  names = names |> sort()
  if names.len() > node.MAX_NODE_PEERS {
    return Err(xerr.XnetError.Bounds(limit: node.MAX_NODE_PEERS, received: names.len()))
  }
  var addresses: List[Str] = [current.self.v4, current.self.v6]
  var active_devices: List[Str] = [current.self.device]
  for name in names {
    let peer = active_by_name.get(name)?
    addresses = [@addresses, peer.v4, peer.v6]
    active_devices = [@active_devices, peer.device]
  }
  let selection = filter_routes(route_list, addresses, active_devices)
  let valid_routes = selection.routes
  routes.validate_routes(valid_routes, addresses, active_devices)?
  var desired: List[DesiredPeer] = []
  var index = 0
  for name in names {
    let peer = active_by_name.get(name)?
    let wg_port = wg_bind_base + index
    let underlay_port = underlay_bind_base + index
    if !id.port_ok(wg_port) or !id.port_ok(underlay_port) {
      return Err(xerr.XnetError.Bounds(limit: 65535, received: if wg_port > underlay_port { wg_port } else { underlay_port }))
    }
    if wg_port == underlay_port {
      return Err(xerr.XnetError.Invalid(f"adapter port bases collide at port {wg_port}"))
    }
    var direct: Str? = null
    if peer.device in underlay_peers {
      let endpoint = underlay_peers.get(peer.device)?
      let _ = node.parse_host_port(endpoint)?
      direct = endpoint
    }
    var mode = Direct
    var direct_peer: Str? = null
    if force_relay {
      if !relay_available {
        return Err(xerr.XnetError.Invalid(f"relay mode for peer {peer.device} needs a relay offer"))
      }
      mode = .Relay
    } else if let endpoint = direct {
      mode = .Direct
      direct_peer = endpoint
    } else if relay_available {
      mode = .Relay
    } else {
      return Err(xerr.XnetError.Invalid(f"peer {peer.device} has no underlay endpoint and relay is unavailable"))
    }
    var allowed_ips: List[Str] = [host_route(peer.v4, 32), host_route(peer.v6, 128)]
    var subnets: List[Str] = []
    for route in valid_routes {
      if route.device == peer.device {
        let prefix = canonical_route_text(route.prefix)?
        if !(prefix in subnets) { subnets = [@subnets, prefix] }
      }
    }
    subnets = subnets |> sort()
    for subnet in subnets { allowed_ips = [@allowed_ips, subnet] }
    let public_key = id.key_text(peer.wg_key)?
    desired = [@desired, DesiredPeer(
      device: peer.device, index:, public_key:, v4: peer.v4, v6: peer.v6, allowed_ips:,
      wg_bind: f"127.0.0.1:{wg_port}", wg_bind_port: wg_port,
      underlay_bind: f"0.0.0.0:{underlay_port}", underlay_bind_port: underlay_port,
      underlay_peer: direct_peer, mode:, expires_ms: peer.expires_ms,
    )]
    index += 1
  }
  Ok(desired)
}

## Computes the main-table route set for active peers: every host route plus
## every validated subnet route owned by a desired peer. Routes owned by
## `self_device` are ignored here because the node already has its own
## connected subnet routes.
export pure desired_routes(
  desired: List[DesiredPeer],
  route_list: List[routes.Route],
  self_device: Str,
) -> Result[List[Str], Error] {
  var known: Map[Bool] = {}
  var out: List[Str] = []
  for peer in desired {
    known[peer.device] = true
    let v4 = host_route(peer.v4, 32)
    let v6 = host_route(peer.v6, 128)
    if !(v4 in out) { out = [@out, v4] }
    if !(v6 in out) { out = [@out, v6] }
  }
  var addresses: List[Str] = []
  var active_devices: List[Str] = [self_device]
  for peer in desired {
    addresses = [@addresses, peer.v4, peer.v6]
    active_devices = [@active_devices, peer.device]
  }
  let selection = filter_routes(route_list, addresses, active_devices)
  for route in selection.routes {
    if route.device == self_device { continue }
    if !(route.device in known) { continue }
    match canonical_route_text(route.prefix) {
      Ok(prefix) => { if !(prefix in out) { out = [@out, prefix] } }
      Err(_) => ()
    }
  }
  Ok(out |> sort())
}

## Diffs current mesh-interface routes against desired routes by canonical
## CIDR text.
export pure route_diff(current: List[Str], desired: List[Str]) -> Result[RouteDiff, Error] {
  var current_set: Map[Bool] = {}
  for cidr in current {
    current_set[canonical_route_text(cidr)?] = true
  }
  var desired_set: Map[Bool] = {}
  for cidr in desired {
    desired_set[canonical_route_text(cidr)?] = true
  }
  var adds: List[Str] = []
  for {key: cidr, value} in desired_set {
    let _ = value
    if !(cidr in current_set) { adds = [@adds, cidr] }
  }
  var removes: List[Str] = []
  for {key: cidr, value} in current_set {
    let _ = value
    if !(cidr in desired_set) { removes = [@removes, cidr] }
  }
  Ok(RouteDiff(adds: adds |> sort(), removes: removes |> sort()))
}

## Converts desired peers into kernel WireGuard peer specs.
export pure wg_peer_specs(desired: List[DesiredPeer]) -> List[WgPeerSpec] {
  [WgPeerSpec(device: peer.device, public_key: peer.public_key, endpoint: peer.wg_bind, allowed_ips: peer.allowed_ips)
    for peer in desired]
}

## The attacker-visible device list for the firewall: self and active peers
## with canonical addresses flagged active. Expired authority yields an empty list.
export pure devices_from_map(peer_map: ctl.PeerMap?, now_ms: Int) -> List[pol.DeviceAddress] {
  guard let current = peer_map else { return [] }
  if lease_state(current, now_ms) != .Live { return [] }
  var devices: List[pol.DeviceAddress] = [pol.DeviceAddress(
    device: current.self.device, v4: current.self.v4, v6: current.self.v6, active: true,
  )]
  for peer in ctl.active_peers(current, now_ms) {
    devices = [@devices, pol.DeviceAddress(
      device: peer.device, v4: peer.v4, v6: peer.v6, active: true,
    )]
  }
  devices |> sort-by .device
}

## Builds the expected controller trust anchor from agent controller settings.
export pure controller_anchor(controller: node.ControllerConfig) -> Result[ctl.TrustAnchor, Error] {
  let digest = id.key_from_text(controller.ca_sha256)?
  let anchor = ctl.TrustAnchor(
    controller: controller.server_name, ca_sha256: digest,
    endpoint: ctl.Endpoint(address: controller.address, port: controller.port, family: .V4),
  )
  ctl.validate_trust_anchor(anchor)
}

## Requires the CA file digest to match the agent's pinned base64 digest.
export pure verify_controller_ca(controller: node.ControllerConfig, digest: Bytes) -> Result[Unit, Error] {
  let _ = id.key_bytes(digest)?
  let pinned = id.key_from_text(controller.ca_sha256)?
  if pinned != digest {
    return Err(xerr.XnetError.Denied("controller CA file digest does not match the agent config"))
  }
  Ok(())
}

## Verifies that an invitation's trust anchor matches the agent controller
## config: CA digest bytes, server name, endpoint address and port.
export pure verify_invitation_anchor(
  invitation: ctl.Invitation,
  controller: node.ControllerConfig,
  digest: Bytes,
) -> Result[Unit, Error] {
  let _ = verify_controller_ca(controller, digest)?
  let checked = ctl.validate_invitation(invitation)?
  let expected = controller_anchor(controller)?
  ctl.require_anchor(expected, checked.controller)
}

## Checks one relay record before persisting or passing it to the adapter.
export pure relay_record_ok(record: RelayRecord) -> Result[RelayRecord, Error] {
  guard id.name_ok(record.name) else {
    return Err(xerr.XnetError.Invalid(f"invalid relay name {record.name}"))
  }
  guard id.ipv4_ok(record.address) else {
    return Err(xerr.XnetError.Invalid(f"invalid relay address {record.address}"))
  }
  guard id.port_ok(record.port) else {
    return Err(xerr.XnetError.Invalid(f"invalid relay port {record.port}"))
  }
  let _ = id.key_from_text(record.ca_sha256)?
  let raw_grant = record.grant.base64_decode()?
  if raw_grant.len() == 0 or raw_grant.len() > 4096 {
    return Err(xerr.XnetError.Bounds(limit: 4096, received: raw_grant.len()))
  }
  guard safe_file_path(record.relay_ca_file) else {
    return Err(xerr.XnetError.Invalid("relay_ca_file must be an absolute safe path"))
  }
  Ok(record)
}

## Whether the agent runs the XSH adapter loop (`adapter_mode: "xsh"`) instead
## of the native `adapter_binary`.
export pure adapter_is_xsh(mode: Str?) -> Bool {
  if let value = mode { return value == "xsh" }
  false
}

## The program and child argv for one adapter plan.
export type AdapterLaunch = { program: Str, argv: List[Str] }

## The exact program and child argv for one adapter plan. The native adapter
## runs with `tokens` (whose first entry is its `xnet-adapter` argv0); the XSH
## adapter runs under `runtime` as `runtime script tokens...`, so the loop sees
## the same tokens as its script arguments, or, when `compiled_bin` names a
## built hybrid adapter executable, as `compiled_bin tokens...` with the same
## `xnet-adapter` argv0 so the daemon still matches the `xnet-adapter` argv
## tokens in the process list.
export pure adapter_launch(
  mode: Str?,
  runtime: Str,
  script: Str,
  tokens: List[Str],
  compiled_bin: Str? = null,
) -> AdapterLaunch {
  if !adapter_is_xsh(mode) { return AdapterLaunch(program: runtime, argv: tokens) }
  if let binary = compiled_bin {
    if !binary.is_empty() { return AdapterLaunch(program: binary, argv: tokens) }
  }
  var out: List[Str] = [runtime, script]
  for token in tokens { out = [@out, token] }
  AdapterLaunch(program: runtime, argv: out)
}

## Builds the exact adapter argv tokens for one desired peer. Direct mode keeps
## the N1 flag order; relay mode adds the frozen relay flags and grant file.
export pure adapter_tokens(
  peer: DesiredPeer,
  listen_port: Int,
  state_dir: Str,
  self_device: Str,
  relay: RelayRecord?,
  path_file: Str? = null,
) -> Result[List[Str], Error] {
  let state_text = adapter_state_path(state_dir, peer.device)
  let upstream = f"127.0.0.1:{listen_port}"
  var tokens: List[Str] = [
    "xnet-adapter", "--wg-bind", peer.wg_bind, "--wg-upstream", upstream,
    "--underlay-bind", peer.underlay_bind,
  ]
  if peer.mode == .Direct {
    guard let target = peer.underlay_peer else {
      return Err(xerr.XnetError.Invalid(f"direct peer {peer.device} has no underlay peer"))
    }
    tokens = [@tokens, "--underlay-peer", target]
  }
  tokens = [@tokens, "--state", state_text]
  if peer.mode == .Relay {
    guard let offer = relay else {
      return Err(xerr.XnetError.Invalid(f"relay peer {peer.device} has no relay record"))
    }
    let checked = relay_record_ok(offer)?
    tokens = [@tokens,
      "--peer-device", peer.device,
      "--relay", f"{checked.address}:{checked.port}",
      "--relay-ca", checked.relay_ca_file,
      "--relay-name", checked.name,
      "--relay-device", self_device,
      "--grant-file", relay_grant_path(state_dir),
      "--mode", "relay",
    ]
  }
  if let file = path_file { tokens = [@tokens, "--path-file", file] }
  Ok(tokens)
}
