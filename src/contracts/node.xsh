##! Static mesh node configuration for the N1 lab vertical slice.
##!
##! A node config names one device, its kernel WireGuard interface, static
##! addresses and routes, and one peer entry per remote WireGuard peer. Each
##! peer entry carries the adapter endpoint pair that maps the kernel's local
##! WireGuard peer endpoint to that peer's underlay UDP endpoint. The config is
##! validated as a whole before any host state changes.

use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.routes as routes

## Longest Linux interface name.
export const IFNAMSIZ = 15

## Most active peers one node adapter port range can serve.
export const MAX_NODE_PEERS = 64

## A validated `host:port` pair.
export type HostPort = {host: Str, port: Int}

## One adapter instance maps one kernel WireGuard peer endpoint to one underlay peer.
## `wg_bind` is the loopback endpoint the kernel WireGuard peer sends to;
## `underlay_bind` is the UDP endpoint the adapter listens on; `underlay_peer`
## is the remote adapter's underlay UDP endpoint.
export type AdapterConfig = {
  wg_bind: Str,
  underlay_bind: Str,
  underlay_peer: Str,
}

## One static WireGuard peer and its adapter instance.
export type NodePeer = {
  device: Str,
  public_key: Str,
  allowed_ips: List[Str],
  adapter: AdapterConfig,
}

## One node's static configuration.
export type NodeConfig = {
  device: Str,
  interface: Str,
  private_key: Str,
  listen_port: Int,
  addresses: List[Str],
  routes: List[Str],
  peers: List[NodePeer],
  adapter_binary: Str,
  state_dir: Str,
}

## Parses `host:port` for an IPv4 literal host.
export pure parse_host_port(text: Str) -> Result[HostPort, Error] {
  let marker = text.find(":") ?? -1
  if marker <= 0 { return Err(xerr.XnetError.Invalid(f"endpoint {text} has no host:port form")) }
  let host = text[0..marker]
  let port_text = text[marker + 1..text.byte_len()]
  guard id.ipv4_ok(host) else { return Err(xerr.XnetError.Invalid(f"endpoint host {host} is not IPv4")) }
  let port = port_text.parse_int() ?? -1
  if port < 1 or port > 65535 or port_text != f"{port}" {
    return Err(xerr.XnetError.Invalid(f"endpoint port {port_text} is invalid"))
  }
  Ok(HostPort(host: host, port: port))
}

pure interface_ok(name: Str) -> Bool {
  name.byte_len() >= 1 and name.byte_len() <= IFNAMSIZ and rx"^[a-zA-Z][a-zA-Z0-9-]*$".matches(name)
}

pure check_cidr(text: Str) -> Result[Unit, Error] {
  let prefix = routes.parse_prefix(text)?
  guard routes.prefix_ok(prefix) else { return Err(xerr.XnetError.Invalid(f"invalid CIDR {text}")) }
  Ok(())
}

pure check_address_cidr(text: Str) -> Result[Unit, Error] {
  let _ = check_cidr(text)?
  let parts = text.split("/")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"invalid address {text}")) }
  if ":" in parts[0] {
    guard id.mesh_address_ok(id.V6, parts[0]) else { return Err(xerr.XnetError.Invalid(f"address {text} is not a mesh IPv6 address")) }
    if parts[1] != "128" { return Err(xerr.XnetError.Invalid(f"host address {text} must use /128")) }
  } else {
    guard id.mesh_address_ok(id.V4, parts[0]) else { return Err(xerr.XnetError.Invalid(f"address {text} is not a mesh IPv4 address")) }
    if parts[1] != "32" { return Err(xerr.XnetError.Invalid(f"host address {text} must use /32")) }
  }
  Ok(())
}

## Checks one adapter endpoint set: loopback IPv4 for the WireGuard-facing
## endpoint, a local IPv4 bind (0.0.0.0 or a unicast host) for underlay
## traffic and a unicast IPv4 peer.
export pure validate_adapter(adapter: AdapterConfig) -> Result[AdapterConfig, Error] {
  let wg = parse_host_port(adapter.wg_bind)?
  if wg.host != "127.0.0.1" { return Err(xerr.XnetError.Invalid("wg_bind must be a 127.0.0.1 endpoint")) }
  let bind = parse_host_port(adapter.underlay_bind)?
  if bind.host != "0.0.0.0" {
    guard id.host_address_ok(id.V4, bind.host) else {
      return Err(xerr.XnetError.Invalid(f"underlay_bind {bind.host} is not a unicast host"))
    }
  }
  let peer = parse_host_port(adapter.underlay_peer)?
  guard id.host_address_ok(id.V4, peer.host) else { return Err(xerr.XnetError.Invalid(f"underlay_peer {peer.host} is not a unicast host")) }
  if wg.port == peer.port and bind.host == "0.0.0.0" {
    return Err(xerr.XnetError.Invalid("underlay_bind shares a port with the underlay peer"))
  }
  Ok(adapter)
}

## Checks one peer: device name, WireGuard public key, mesh host allowed-IPs
## (each `/32` in 100.64.0.0/10 or `/128` in fd00::/8) and adapter endpoints.
export pure validate_peer(peer: NodePeer) -> Result[NodePeer, Error] {
  guard id.name_ok(peer.device) else { return Err(xerr.XnetError.Invalid(f"invalid peer device name {peer.device}")) }
  let key = id.key_from_text(peer.public_key)?
  if peer.allowed_ips.is_empty() or peer.allowed_ips.len() > 16 {
    return Err(xerr.XnetError.Bounds(limit: 16, received: peer.allowed_ips.len()))
  }
  for cidr in peer.allowed_ips {
    let _ = check_address_cidr(cidr)?
  }
  let adapter = validate_adapter(peer.adapter)?
  Ok(NodePeer(device: peer.device, public_key: key.base64(), allowed_ips: peer.allowed_ips, adapter: adapter))
}

# Whether `path` is an absolute, normalized path of safe characters: no
# relative segments, no empty components, no control or whitespace bytes.
pure safe_absolute_path(path: Str, allow_trailing_slash: Bool) -> Bool {
  if !path.starts_with("/") or path == "/" { return false }
  if path.byte_len() > 200 { return false }
  if path.find("//") != null { return false }
  if path.ends_with("/") and !allow_trailing_slash { return false }
  guard rx"^[A-Za-z0-9._/-]+$".matches(path) else { return false }
  for part in path.split("/") {
    if part == "." or part == ".." { return false }
  }
  true
}

## Checks a node config: device, interface, key, port, bounded addresses,
## routes that are exactly the peers' mesh host allowed-IPs (no default,
## supernet, overlapping or shadowing route), distinct peers and adapter
## endpoints with no shared ports, and safe absolute adapter_binary/state_dir.
export pure validate_node(config: NodeConfig) -> Result[NodeConfig, Error] {
  guard id.name_ok(config.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {config.device}")) }
  guard interface_ok(config.interface) else { return Err(xerr.XnetError.Invalid(f"invalid interface name {config.interface}")) }
  let _ = id.key_from_text(config.private_key)?
  guard id.port_ok(config.listen_port) else { return Err(xerr.XnetError.Invalid(f"invalid listen port {config.listen_port}")) }
  if config.addresses.is_empty() or config.addresses.len() > 16 {
    return Err(xerr.XnetError.Bounds(limit: 16, received: config.addresses.len()))
  }
  for address in config.addresses {
    let _ = check_address_cidr(address)?
  }
  if config.peers.len() > MAX_NODE_PEERS {
    return Err(xerr.XnetError.Bounds(limit: MAX_NODE_PEERS, received: config.peers.len()))
  }
  if config.routes.len() > routes.MAX_ROUTES { return Err(xerr.XnetError.Bounds(limit: routes.MAX_ROUTES, received: config.routes.len())) }
  var devices: Map[Bool] = {}
  var keys: Map[Bool] = {}
  var wg_ports: Map[Bool] = {}
  var bind_ports: Map[Bool] = {}
  var peer_routes: Map[Bool] = {}
  var self_addresses: Map[Bool] = {}
  for address in config.addresses { self_addresses[address] = true }
  for peer in config.peers {
    let checked = validate_peer(peer)?
    if checked.device == config.device { return Err(xerr.XnetError.Invalid("a node cannot list itself as a peer")) }
    if checked.device in devices { return Err(xerr.XnetError.Invalid(f"duplicate peer {checked.device}")) }
    devices[checked.device] = true
    let key_hex = id.key_from_text(checked.public_key)?.hex()
    if key_hex in keys { return Err(xerr.XnetError.Invalid(f"duplicate peer key for {checked.device}")) }
    keys[key_hex] = true
    for cidr in checked.allowed_ips {
      if cidr in self_addresses { return Err(xerr.XnetError.Denied(f"peer {checked.device} claims the node's own address {cidr}")) }
      if cidr in peer_routes { return Err(xerr.XnetError.Denied(f"two peers claim allowed IP {cidr}")) }
      peer_routes[cidr] = true
    }
    let wg = parse_host_port(checked.adapter.wg_bind)?
    let bind = parse_host_port(checked.adapter.underlay_bind)?
    if wg.port == config.listen_port or (bind.host == "0.0.0.0" and bind.port == config.listen_port) {
      return Err(xerr.XnetError.Invalid(f"adapter port matches the WireGuard listen port {config.listen_port}"))
    }
    if f"{wg.port}" in wg_ports { return Err(xerr.XnetError.Invalid(f"two adapters share wg_bind port {wg.port}")) }
    if f"{bind.host}:{bind.port}" in bind_ports { return Err(xerr.XnetError.Invalid(f"two adapters share underlay_bind {bind.host}:{bind.port}")) }
    wg_ports[f"{wg.port}"] = true
    bind_ports[f"{bind.host}:{bind.port}"] = true
  }
  var routes_seen: Map[Bool] = {}
  for cidr in config.routes {
    let prefix = routes.parse_prefix(cidr)?
    guard routes.prefix_ok(prefix) else { return Err(xerr.XnetError.Invalid(f"invalid route {cidr}")) }
    if routes.default_route(prefix) { return Err(xerr.XnetError.Denied(f"route {cidr} is a default route")) }
    let _ = check_address_cidr(cidr)?
    if cidr in routes_seen { return Err(xerr.XnetError.Invalid(f"duplicate route {cidr}")) }
    routes_seen[cidr] = true
    if !(cidr in peer_routes) {
      return Err(xerr.XnetError.Denied(f"route {cidr} is not a peer allowed IP"))
    }
  }
  for {key: cidr, value} in peer_routes {
    let _ = value
    if !(cidr in routes_seen) {
      return Err(xerr.XnetError.Denied(f"peer allowed IP {cidr} has no matching route"))
    }
  }
  guard safe_absolute_path(config.adapter_binary, false) else {
    return Err(xerr.XnetError.Invalid(f"adapter_binary {config.adapter_binary} is not an absolute safe path"))
  }
  guard safe_absolute_path(config.state_dir, true) else {
    return Err(xerr.XnetError.Invalid(f"state_dir {config.state_dir} is not an absolute safe path"))
  }
  Ok(config)
}

## Controller connection settings for the node agent. `ca_sha256` is the
## base64 SHA-256 of the exact CA PEM bytes at `ca_file`, which must match the
## trust anchor the controller publishes.
export type ControllerConfig = {address: Str, port: Int, server_name: Str, ca_file: Str, ca_sha256: Str}

## Node agent configuration: identity material (filled by `enroll`), the
## controller it syncs with, deterministic adapter port bases, optional relay
## CA file and the direct underlay endpoint per peer device. Optional daemon
## fields configure the continuous node daemon; absent fields use the daemon's
## documented defaults (`sync_interval_ms`, `path_probe_bind`,
## `path_probe_interval_ms`, `path_candidates`, `path_direct_peers`,
## `path_fallback_mode`, `rotate_before_ms`, `stun_server`). `adapter_mode`
## selects the adapter implementation: absent or `c` runs the native
## `adapter_binary` (`xnet-adapter`), `xsh` runs `src/adapter/loop.xsh` under
## the same XSH runtime as the agent and leaves `adapter_binary` unused.
export type AgentConfig = {
  device: Str,
  interface: Str,
  listen_port: Int,
  wg_private_key: Str,
  control_seed: Str,
  controller: ControllerConfig,
  adapter_binary: Str,
  state_dir: Str,
  wg_bind_base: Int,
  underlay_bind_base: Int,
  lease_ms: Int,
  underlay_peers: Map[Str],
  relay_ca_file: Str?,
  sync_interval_ms: Int? = null,
  path_probe_bind: Str? = null,
  path_probe_interval_ms: Int? = null,
  path_candidates: Map[List[Str]]? = null,
  path_direct_peers: Map[Str]? = null,
  path_fallback_mode: Str? = null,
  rotate_before_ms: Int? = null,
  stun_server: Str? = null,
  adapter_mode: Str? = null,
}

pure port_base_ok(base: Int) -> Bool { base >= 1024 and base + MAX_NODE_PEERS - 1 <= 65535 }

pure candidate_endpoint(text: Str) -> Bool {
  let parts = text.split(":")
  if parts.len() != 2 { return false }
  let host = parts[0]
  let port_text = parts[1]
  if host.is_empty() or port_text.is_empty() or port_text.byte_len() > 5 { return false }
  for index in range(port_text.count_chars()) {
    let ch = port_text[index..index + 1]
    if "0123456789".find(ch) == null { return false }
  }
  let port = port_text.parse_int() ?? -1
  if !id.ipv4_ok(host) or !id.port_ok(port) { return false }
  if (id.canonical_ipv4(host)?) != host { return false }
  host.starts_with("127.") or id.host_address_ok(.V4, host)
}

pure bind_endpoint_ok(text: Str, config: AgentConfig) -> Bool {
  let parts = text.split(":")
  if parts.len() != 2 { return false }
  let host = parts[0]
  let port_text = parts[1]
  if host.is_empty() or port_text.is_empty() or port_text.byte_len() > 5 { return false }
  for index in range(port_text.count_chars()) {
    let ch = port_text[index..index + 1]
    if "0123456789".find(ch) == null { return false }
  }
  let port = port_text.parse_int() ?? -1
  if !id.ipv4_ok(host) or port < 0 or port > 65535 or port_text != f"{port}" { return false }
  if (id.canonical_ipv4(host)?) != host { return false }
  if host != "0.0.0.0" and !host.starts_with("127.") and !id.host_address_ok(.V4, host) { return false }
  if port == config.listen_port { return false }
  true
}

pure check_controller(controller: ControllerConfig) -> Result[Unit, Error] {
  guard id.ipv4_ok(controller.address) else { return Err(xerr.XnetError.Invalid(f"controller address {controller.address} is not IPv4")) }
  guard id.port_ok(controller.port) else { return Err(xerr.XnetError.Invalid(f"controller port {controller.port} is invalid")) }
  guard id.name_ok(controller.server_name) else { return Err(xerr.XnetError.Invalid(f"controller server name {controller.server_name} is invalid")) }
  guard safe_absolute_path(controller.ca_file, false) else { return Err(xerr.XnetError.Invalid(f"controller ca_file {controller.ca_file} is not an absolute safe path")) }
  let digest = id.key_from_text(controller.ca_sha256)?
  let _ = digest
  Ok(())
}

## Checks an agent configuration's structure, paths, ports, controller and
## underlay peers. Key material may still be empty before enrollment.
export pure validate_agent(config: AgentConfig) -> Result[AgentConfig, Error] {
  guard id.name_ok(config.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {config.device}")) }
  guard interface_ok(config.interface) else { return Err(xerr.XnetError.Invalid(f"invalid interface name {config.interface}")) }
  guard id.port_ok(config.listen_port) else { return Err(xerr.XnetError.Invalid(f"invalid listen port {config.listen_port}")) }
  let _ = check_controller(config.controller)?
  guard safe_absolute_path(config.adapter_binary, false) else { return Err(xerr.XnetError.Invalid("adapter_binary must be an absolute safe path")) }
  if let adapter_kind = config.adapter_mode {
    if adapter_kind != "c" and adapter_kind != "xsh" {
      return Err(xerr.XnetError.Invalid(f"adapter_mode {adapter_kind} is not c or xsh"))
    }
  }
  guard safe_absolute_path(config.state_dir, true) else { return Err(xerr.XnetError.Invalid("state_dir must be an absolute safe path")) }
  guard port_base_ok(config.wg_bind_base) else { return Err(xerr.XnetError.Invalid(f"wg_bind_base {config.wg_bind_base} is out of range")) }
  guard port_base_ok(config.underlay_bind_base) else { return Err(xerr.XnetError.Invalid(f"underlay_bind_base {config.underlay_bind_base} is out of range")) }
  if config.wg_bind_base <= config.underlay_bind_base + MAX_NODE_PEERS - 1
    and config.underlay_bind_base <= config.wg_bind_base + MAX_NODE_PEERS - 1 {
    return Err(xerr.XnetError.Invalid("wg_bind_base and underlay_bind_base port ranges overlap"))
  }
  if (config.listen_port >= config.wg_bind_base and config.listen_port <= config.wg_bind_base + MAX_NODE_PEERS - 1)
    or (config.listen_port >= config.underlay_bind_base and config.listen_port <= config.underlay_bind_base + MAX_NODE_PEERS - 1) {
    return Err(xerr.XnetError.Invalid("listen_port falls inside an adapter bind range"))
  }
  if config.lease_ms < 1000 or config.lease_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Invalid(f"lease_ms {config.lease_ms} is out of range"))
  }
  if config.underlay_peers.len() > MAX_NODE_PEERS {
    return Err(xerr.XnetError.Bounds(limit: MAX_NODE_PEERS, received: config.underlay_peers.len()))
  }
  for {key: peer, value: endpoint} in config.underlay_peers {
    guard id.name_ok(peer) else { return Err(xerr.XnetError.Invalid(f"invalid underlay peer name {peer}")) }
    if peer == config.device { return Err(xerr.XnetError.Invalid("an agent cannot list itself as an underlay peer")) }
    let _ = parse_host_port(endpoint)?
  }
  if let file = config.relay_ca_file {
    guard safe_absolute_path(file, false) else { return Err(xerr.XnetError.Invalid("relay_ca_file must be an absolute safe path")) }
  }
  if let interval = config.sync_interval_ms {
    if interval < 100 or interval > 3600000 {
      return Err(xerr.XnetError.Invalid(f"sync_interval_ms {interval} is out of range"))
    }
  }
  if let bind = config.path_probe_bind {
    if !bind_endpoint_ok(bind, config) {
      return Err(xerr.XnetError.Invalid(f"path_probe_bind {bind} is invalid"))
    }
  }
  if let interval = config.path_probe_interval_ms {
    if interval < 1 or interval > 600000 {
      return Err(xerr.XnetError.Bounds(limit: 600000, received: interval))
    }
  }
  if let mapping = config.path_candidates {
    if mapping.len() > MAX_NODE_PEERS {
      return Err(xerr.XnetError.Bounds(limit: MAX_NODE_PEERS, received: mapping.len()))
    }
    for {key: peer, value: endpoints} in mapping {
      guard id.name_ok(peer) else { return Err(xerr.XnetError.Invalid(f"invalid path candidate peer {peer}")) }
      if peer == config.device { return Err(xerr.XnetError.Invalid("path_candidates cannot name self")) }
      if endpoints.len() > 16 {
        return Err(xerr.XnetError.Bounds(limit: 16, received: endpoints.len()))
      }
      for endpoint in endpoints {
        guard candidate_endpoint(endpoint) else {
          return Err(xerr.XnetError.Invalid(f"invalid path candidate {endpoint} for {peer}"))
        }
      }
    }
  }
  if let mapping = config.path_direct_peers {
    if mapping.len() > MAX_NODE_PEERS {
      return Err(xerr.XnetError.Bounds(limit: MAX_NODE_PEERS, received: mapping.len()))
    }
    for {key: peer, value: endpoint} in mapping {
      guard id.name_ok(peer) else { return Err(xerr.XnetError.Invalid(f"invalid path direct peer {peer}")) }
      if peer == config.device { return Err(xerr.XnetError.Invalid("path_direct_peers cannot name self")) }
      guard candidate_endpoint(endpoint) else {
        return Err(xerr.XnetError.Invalid(f"invalid path direct peer endpoint {endpoint}"))
      }
    }
  }
  if let mode = config.path_fallback_mode {
    if mode != "none" and mode != "relay" {
      return Err(xerr.XnetError.Invalid(f"invalid path_fallback_mode {mode}"))
    }
  }
  if let horizon = config.rotate_before_ms {
    if horizon < 0 or horizon > ctl.MAX_LEASE_MS {
      return Err(xerr.XnetError.Invalid(f"rotate_before_ms {horizon} is out of range"))
    }
  }
  if let server = config.stun_server {
    guard candidate_endpoint(server) else {
      return Err(xerr.XnetError.Invalid(f"invalid stun_server {server}"))
    }
  }
  Ok(config)
}

## Checks that an agent configuration carries usable identity material.
export pure validate_agent_keys(config: AgentConfig) -> Result[AgentConfig, Error] {
  let checked = validate_agent(config)?
  let _ = id.key_from_text(checked.wg_private_key)?
  let _ = id.key_from_text(checked.control_seed)?
  Ok(checked)
}
