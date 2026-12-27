##! Static mesh node configuration for the N1 lab vertical slice.
##!
##! A node config names one device, its kernel WireGuard interface, static
##! addresses and routes, and one peer entry per remote WireGuard peer. Each
##! peer entry carries the adapter endpoint pair that maps the kernel's local
##! WireGuard peer endpoint to that peer's underlay UDP endpoint. The config is
##! validated as a whole before any host state changes.

use contracts.error as xerr
use contracts.identity as id
use contracts.routes as routes

## Longest Linux interface name.
export const IFNAMSIZ = 15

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

## Checks one adapter endpoint pair: loopback IPv4 for the WireGuard-facing
## endpoint, a local IPv4 bind for underlay traffic and a unicast IPv4 peer.
export pure validate_adapter(adapter: AdapterConfig) -> Result[AdapterConfig, Error] {
  let wg = parse_host_port(adapter.wg_bind)?
  if wg.host != "127.0.0.1" { return Err(xerr.XnetError.Invalid("wg_bind must be a 127.0.0.1 endpoint")) }
  let bind = parse_host_port(adapter.underlay_bind)?
  if bind.host != "0.0.0.0" and bind.host == "127.0.0.1" {
    return Err(xerr.XnetError.Invalid("underlay_bind cannot be the loopback address"))
  }
  let peer = parse_host_port(adapter.underlay_peer)?
  guard id.host_address_ok(id.V4, peer.host) else { return Err(xerr.XnetError.Invalid(f"underlay_peer {peer.host} is not a unicast host")) }
  if wg.port == bind.port and bind.host == "0.0.0.0" {
    return Err(xerr.XnetError.Invalid("adapter endpoints share a port on the same address"))
  }
  Ok(adapter)
}

## Checks one peer: device name, WireGuard public key, allowed-IP CIDRs and adapter.
export pure validate_peer(peer: NodePeer) -> Result[NodePeer, Error] {
  guard id.name_ok(peer.device) else { return Err(xerr.XnetError.Invalid(f"invalid peer device name {peer.device}")) }
  let key = id.key_from_text(peer.public_key)?
  if peer.allowed_ips.is_empty() or peer.allowed_ips.len() > 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: peer.allowed_ips.len()))
  }
  for cidr in peer.allowed_ips {
    let _ = check_cidr(cidr)?
  }
  let adapter = validate_adapter(peer.adapter)?
  Ok(NodePeer(device: peer.device, public_key: key.base64(), allowed_ips: peer.allowed_ips, adapter: adapter))
}

## Checks a node config: device, interface, key, port, addresses, routes,
## distinct peers and adapter endpoints with no shared ports.
export pure validate_node(config: NodeConfig) -> Result[NodeConfig, Error] {
  guard id.name_ok(config.device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {config.device}")) }
  guard interface_ok(config.interface) else { return Err(xerr.XnetError.Invalid(f"invalid interface name {config.interface}")) }
  let _ = id.key_from_text(config.private_key)?
  guard id.port_ok(config.listen_port) else { return Err(xerr.XnetError.Invalid(f"invalid listen port {config.listen_port}")) }
  if config.addresses.is_empty() { return Err(xerr.XnetError.Invalid("a node needs at least one mesh address")) }
  for address in config.addresses {
    let _ = check_address_cidr(address)?
  }
  for cidr in config.routes {
    let _ = check_cidr(cidr)?
    let prefix = routes.parse_prefix(cidr)?
    if routes.default_route(prefix) { return Err(xerr.XnetError.Denied(f"route {cidr} is a default route")) }
  }
  if config.peers.len() > 64 { return Err(xerr.XnetError.Bounds(limit: 64, received: config.peers.len())) }
  var devices: Map[Bool] = {}
  var keys: Map[Bool] = {}
  var wg_ports: Map[Bool] = {}
  var bind_ports: Map[Bool] = {}
  var routes_seen: Map[Bool] = {}
  for cidr in config.routes {
    if cidr in routes_seen { return Err(xerr.XnetError.Invalid(f"duplicate route {cidr}")) }
    routes_seen[cidr] = true
  }
  for peer in config.peers {
    let checked = validate_peer(peer)?
    if checked.device == config.device { return Err(xerr.XnetError.Invalid("a node cannot list itself as a peer")) }
    if checked.device in devices { return Err(xerr.XnetError.Invalid(f"duplicate peer {checked.device}")) }
    devices[checked.device] = true
    let key_hex = id.key_from_text(checked.public_key)?.hex()
    if key_hex in keys { return Err(xerr.XnetError.Invalid(f"duplicate peer key for {checked.device}")) }
    keys[key_hex] = true
    let wg = parse_host_port(checked.adapter.wg_bind)?
    let bind = parse_host_port(checked.adapter.underlay_bind)?
    if wg.port == config.listen_port {
      return Err(xerr.XnetError.Invalid(f"adapter wg_bind port {wg.port} equals the WireGuard listen port"))
    }
    if f"{wg.port}" in wg_ports { return Err(xerr.XnetError.Invalid(f"two adapters share wg_bind port {wg.port}")) }
    if f"{bind.port}" in bind_ports { return Err(xerr.XnetError.Invalid(f"two adapters share underlay_bind port {bind.port}")) }
    wg_ports[f"{wg.port}"] = true
    bind_ports[f"{bind.port}"] = true
  }
  if config.adapter_binary.is_empty() or config.state_dir.is_empty() {
    return Err(xerr.XnetError.Invalid("adapter_binary and state_dir are required"))
  }
  Ok(config)
}
