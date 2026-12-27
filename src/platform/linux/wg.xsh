##! Kernel WireGuard configuration through generic netlink.
##!
##! Interface creation uses `linux.netlink_route_request` with RTM_NEWLINK and
##! IFLA_LINKINFO kind `wireguard`. Device and peer configuration use
##! WG_CMD_SET_DEVICE and readback uses WG_CMD_GET_DEVICE through generic
##! netlink (`linux.genl_family_id`, `linux.netlink_open(NETLINK_GENERIC)` and
##! `linux.netlink_request`); constants are from wireguard-linux
##! 709286ab7896f0a0bd9b8b79fb9d9163ca27c5b1 include/uapi/linux/wireguard.h.
##! No shell-outs.

use bytes
use contracts.identity as id
use contracts.routes as routes
use linux
use platform.linux.rtnetlink as rtnetlink
use unix

const WG_GENL_NAME = "wireguard"
const WG_GENL_VERSION = 1
const WG_CMD_GET_DEVICE = 0
const WG_CMD_SET_DEVICE = 1
const WGDEVICE_A_IFINDEX = 1
const WGDEVICE_A_IFNAME = 2
const WGDEVICE_A_PRIVATE_KEY = 3
const WGDEVICE_A_PUBLIC_KEY = 4
const WGDEVICE_A_LISTEN_PORT = 6
const WGDEVICE_A_PEERS = 8
const WGPEER_A_PUBLIC_KEY = 1
const WGPEER_A_FLAGS = 3
const WGPEER_A_ENDPOINT = 4
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL = 5
const WGPEER_A_LAST_HANDSHAKE_TIME = 6
const WGPEER_A_RX_BYTES = 7
const WGPEER_A_TX_BYTES = 8
const WGPEER_A_ALLOWEDIPS = 9
const WGPEER_F_REPLACE_ALLOWEDIPS = 2
const WGPEER_F_REMOVE_ME = 1
const WGALLOWEDIP_A_FAMILY = 1
const WGALLOWEDIP_A_IPADDR = 2
const WGALLOWEDIP_A_CIDR_MASK = 3
const AF_INET = 2
const AF_INET6 = 10
const EEXIST = 17
const DEFAULT_TIMEOUT_MS = 5000

type HostPort = {host: Str, port: Int}

## One WireGuard peer read back from the kernel.
export type WgPeer = {
  public_key: Bytes,
  endpoint: Str?,
  allowed_ips: List[Str],
  persistent_keepalive: Int,
  last_handshake_sec: Int,
  rx_bytes: Int,
  tx_bytes: Int,
}

## One WireGuard interface read back from the kernel.
export type WgDevice = {
  ifname: Str,
  ifindex: Int,
  listen_port: Int,
  private_key: Bytes?,
  public_key: Bytes?,
  peers: List[WgPeer],
}

pure u16_le(data: Bytes, at: Int) -> Int {
  (data.byte_at(at) ?? 0) + (data.byte_at(at + 1) ?? 0) * 256
}

pure u16_be(data: Bytes, at: Int) -> Int {
  (data.byte_at(at) ?? 0) * 256 + (data.byte_at(at + 1) ?? 0)
}

pure u32_le(data: Bytes, at: Int) -> Int {
  u16_le(data, at) + u16_le(data, at + 2) * 65536
}

pure read_u64_le(data: Bytes, at: Int) -> Result[Int, Error] {
  if at < 0 or at + 8 > data.len() { fail "truncated u64 attribute" }
  let high = u32_le(data, at + 4)
  if high > 2147483647 { fail "u64 attribute exceeds the supported range" }
  Ok(u32_le(data, at) + high * 4294967296)
}

pure c_string(data: Bytes) -> Result[Str, Error] {
  for index in range(data.len()) {
    if (data.byte_at(index) ?? 0) == 0 { return data.slice(0, index).utf8() }
  }
  data.utf8()
}

pure split_endpoint(text: Str) -> Result[HostPort, Error] {
  let marker = text.find(":") ?? -1
  if marker <= 0 { fail f"endpoint {text} has no host:port form" }
  let host = text[0..marker]
  let port_text = text[marker + 1..text.byte_len()]
  guard id.ipv4_ok(host) else { fail f"endpoint host {host} is not IPv4" }
  let port = port_text.parse_int() ?? -1
  if port < 1 or port > 65535 or port_text != f"{port}" {
    fail f"endpoint port {port_text} is invalid"
  }
  Ok(HostPort(host: host, port: port))
}

## Encodes a `struct sockaddr_in` from an IPv4 host and port for WGPEER_A_ENDPOINT.
export pure encode_sockaddr_in(host: Str, port: Int) -> Result[Bytes, Error] {
  guard id.ipv4_ok(host) else { fail f"endpoint host {host} is not IPv4" }
  guard id.port_ok(port) else { fail f"endpoint port {port} is invalid" }
  Ok(bytes.concat([
    rtnetlink.pack_u16_le(AF_INET)?, bytes.pack_be(port, 2)?, id.ipv4_bytes(host)?,
    bytes.zero(8)?,
  ]))
}

pure encode_endpoint(text: Str) -> Result[Bytes, Error] {
  let parts = split_endpoint(text)?
  encode_sockaddr_in(parts.host, parts.port)
}

pure encode_allowed_ips(cidrs: List[Str]) -> Result[Bytes, Error] {
  var children: Bytes = bytes.zero(0)?
  for cidr in cidrs {
    let prefix = routes.parse_prefix(cidr)?
    guard routes.prefix_ok(prefix) else { fail f"invalid allowed-ip CIDR {cidr}" }
    let family = match prefix.family {
      id.V4 => AF_INET
      id.V6 => AF_INET6
    }
    let entry = bytes.concat([
      rtnetlink.encode_attr(WGALLOWEDIP_A_FAMILY, rtnetlink.pack_u16_le(family)?)?,
      rtnetlink.encode_attr(WGALLOWEDIP_A_IPADDR, prefix.bytes)?,
      rtnetlink.encode_attr(WGALLOWEDIP_A_CIDR_MASK, bytes.from_ints([prefix.bits])?)?,
    ])
    children = bytes.concat([children, rtnetlink.encode_nested_attr(0, entry)?])
  }
  rtnetlink.encode_nested_attr(WGPEER_A_ALLOWEDIPS, children)
}

## Encodes one WGPEER_A_PEERS child: a nested peer attribute list with public key,
## replacement allowed IPs, optional endpoint and allowed IP prefixes.
export pure encode_peer(
  public_key: Bytes,
  endpoint: Str?,
  allowed_ips: List[Str],
) -> Result[Bytes, Error] {
  let _ = id.key_bytes(public_key)?
  var chunks: List[Bytes] = [
    rtnetlink.encode_attr(WGPEER_A_PUBLIC_KEY, public_key)?,
    rtnetlink.encode_attr(WGPEER_A_FLAGS, rtnetlink.pack_u32_le(WGPEER_F_REPLACE_ALLOWEDIPS)?)?,
  ]
  if let target = endpoint {
    chunks = [@chunks, rtnetlink.encode_attr(WGPEER_A_ENDPOINT, encode_endpoint(target)?)?]
  }
  if !allowed_ips.is_empty() {
    chunks = [@chunks, encode_allowed_ips(allowed_ips)?]
  }
  let body = bytes.concat(chunks)
  rtnetlink.encode_nested_attr(0, body)
}

pure genl_header(command: Int) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    bytes.from_ints([command])?, bytes.from_ints([WG_GENL_VERSION])?, bytes.from_ints([0, 0])?,
  ]))
}

pure encode_ifname_attr(interface: Str) -> Result[Bytes, Error] {
  let length = interface.byte_len()
  if length == 0 or length >= 16 { fail f"interface name {interface} has an invalid length" }
  if (interface.find("\0") ?? -1) >= 0 { fail "interface name contains NUL" }
  let text = bytes.concat([bytes.from_text(interface), bytes.from_ints([0])?])
  rtnetlink.encode_attr(WGDEVICE_A_IFNAME, text)
}

## Encodes one WG_CMD_GET_DEVICE request payload after the netlink header.
export pure encode_get_device_payload(interface: Str) -> Result[Bytes, Error] {
  Ok(bytes.concat([genl_header(WG_CMD_GET_DEVICE)?, encode_ifname_attr(interface)?]))
}

## Encodes one WG_CMD_SET_DEVICE request that sets the private key and listen port.
export pure encode_set_device_payload(
  interface: Str,
  private_key: Bytes,
  listen_port: Int,
) -> Result[Bytes, Error] {
  let _ = id.key_bytes(private_key)?
  guard id.port_ok(listen_port) else { fail f"invalid listen port {listen_port}" }
  Ok(bytes.concat([
    genl_header(WG_CMD_SET_DEVICE)?, encode_ifname_attr(interface)?,
    rtnetlink.encode_attr(WGDEVICE_A_PRIVATE_KEY, private_key)?,
    rtnetlink.encode_attr(WGDEVICE_A_LISTEN_PORT, rtnetlink.pack_u16_le(listen_port)?)?,
  ]))
}

## Encodes one WG_CMD_SET_DEVICE request that adds or updates one peer.
export pure encode_add_peer_payload(
  interface: Str,
  public_key: Bytes,
  endpoint: Str?,
  allowed_ips: List[Str],
) -> Result[Bytes, Error] {
  let peer = encode_peer(public_key, endpoint, allowed_ips)?
  let peers = rtnetlink.encode_nested_attr(WGDEVICE_A_PEERS, peer)?
  Ok(bytes.concat([genl_header(WG_CMD_SET_DEVICE)?, encode_ifname_attr(interface)?, peers]))
}

## Encodes one WG_CMD_SET_DEVICE request that removes one peer by public key.
export pure encode_remove_peer_payload(interface: Str, public_key: Bytes) -> Result[Bytes, Error] {
  let _ = id.key_bytes(public_key)?
  let body = bytes.concat([
    rtnetlink.encode_attr(WGPEER_A_PUBLIC_KEY, public_key)?,
    rtnetlink.encode_attr(WGPEER_A_FLAGS, rtnetlink.pack_u32_le(WGPEER_F_REMOVE_ME)?)?,
  ])
  let peer = rtnetlink.encode_nested_attr(0, body)?
  let peers = rtnetlink.encode_nested_attr(WGDEVICE_A_PEERS, peer)?
  Ok(bytes.concat([genl_header(WG_CMD_SET_DEVICE)?, encode_ifname_attr(interface)?, peers]))
}

## Encodes an RTM_NEWLINK payload that creates a `wireguard` interface.
export pure encode_newlink_wireguard(interface: Str) -> Result[Bytes, Error] {
  rtnetlink.encode_newlink_kind(interface, WG_GENL_NAME)
}

pure get_attr(attrs: List[rtnetlink.NlAttr], kind: Int) -> rtnetlink.NlAttr? {
  for attr in attrs {
    if attr.kind == kind { return attr }
  }
  null
}

pure parse_endpoint(data: Bytes) -> Result[Str?, Error] {
  if data.len() < 2 { fail "endpoint attribute is truncated" }
  let family = u16_le(data, 0)
  if family == AF_INET {
    if data.len() != 16 { fail f"IPv4 endpoint attribute has {data.len()} bytes" }
    let port = u16_be(data, 2)
    let address = id.ipv4_text(data.slice(4, 4))?
    let endpoint: Str? = f"{address}:{port}"
    return Ok(endpoint)
  }
  if family == AF_INET6 {
    if data.len() != 28 { fail f"IPv6 endpoint attribute has {data.len()} bytes" }
    let port = u16_be(data, 2)
    let address = id.canonical_ipv6(data.slice(8, 16))?
    let endpoint: Str? = f"[{address}]:{port}"
    return Ok(endpoint)
  }
  let endpoint: Str? = null
  Ok(endpoint)
}

pure parse_allowed_ips(data: Bytes) -> Result[List[Str], Error] {
  let entries = rtnetlink.parse_attrs(data)?
  var out: List[Str] = []
  for entry in entries {
    let attrs = rtnetlink.parse_attrs(entry.data)?
    let found_family = get_attr(attrs, WGALLOWEDIP_A_FAMILY)
    let found_address = get_attr(attrs, WGALLOWEDIP_A_IPADDR)
    let found_mask = get_attr(attrs, WGALLOWEDIP_A_CIDR_MASK)
    guard let family_attr = found_family else { fail "allowed-ip family is missing" }
    guard let address_attr = found_address else { fail "allowed-ip address is missing" }
    guard let mask_attr = found_mask else { fail "allowed-ip mask is missing" }
    if family_attr.data.len() != 2 or mask_attr.data.len() != 1 {
      fail "allowed-ip family or mask has an invalid length"
    }
    let family = u16_le(family_attr.data, 0)
    let bits = mask_attr.data.byte_at(0) ?? -1
    if bits < 0 { fail "allowed-ip mask is missing" }
    if family == AF_INET {
      if address_attr.data.len() != 4 or bits > 32 { fail "allowed-ip IPv4 attribute is invalid" }
      out = [@out, f"{id.ipv4_text(address_attr.data)?}/{bits}"]
    } else if family == AF_INET6 {
      if address_attr.data.len() != 16 or bits > 128 { fail "allowed-ip IPv6 attribute is invalid" }
      out = [@out, f"{id.canonical_ipv6(address_attr.data)?}/{bits}"]
    } else {
      fail f"allowed-ip family {family} is unknown"
    }
  }
  Ok(out)
}

pure parse_peer(attrs: List[rtnetlink.NlAttr]) -> Result[WgPeer, Error] {
  guard let key_attr = get_attr(attrs, WGPEER_A_PUBLIC_KEY) else { fail "peer public key is missing" }
  let public_key = id.key_bytes(key_attr.data)?
  var endpoint: Str? = null
  if let endpoint_attr = get_attr(attrs, WGPEER_A_ENDPOINT) {
    endpoint = parse_endpoint(endpoint_attr.data)?
  }
  var allowed_ips: List[Str] = []
  if let allowed_attr = get_attr(attrs, WGPEER_A_ALLOWEDIPS) {
    allowed_ips = parse_allowed_ips(allowed_attr.data)?
  }
  var keepalive = 0
  if let keepalive_attr = get_attr(attrs, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL) {
    if keepalive_attr.data.len() != 2 { fail "keepalive attribute has an invalid length" }
    keepalive = u16_le(keepalive_attr.data, 0)
  }
  var handshake = 0
  if let handshake_attr = get_attr(attrs, WGPEER_A_LAST_HANDSHAKE_TIME) {
    if handshake_attr.data.len() != 16 { fail "handshake attribute has an invalid length" }
    handshake = read_u64_le(handshake_attr.data, 0)?
  }
  var rx_bytes = 0
  if let rx_attr = get_attr(attrs, WGPEER_A_RX_BYTES) {
    rx_bytes = read_u64_le(rx_attr.data, 0)?
  }
  var tx_bytes = 0
  if let tx_attr = get_attr(attrs, WGPEER_A_TX_BYTES) {
    tx_bytes = read_u64_le(tx_attr.data, 0)?
  }
  Ok(WgPeer(
    public_key: public_key, endpoint: endpoint, allowed_ips: allowed_ips,
    persistent_keepalive: keepalive, last_handshake_sec: handshake,
    rx_bytes: rx_bytes, tx_bytes: tx_bytes,
  ))
}

## Decodes one WG_CMD_GET_DEVICE reply payload (after the netlink header),
## requiring exactly one data message and rejecting extra or missing payloads.
export pure decode_device(payloads: List[Bytes], interface: Str) -> Result[WgDevice, Error] {
  if payloads.len() != 1 {
    fail f"wireguard get_device returned {payloads.len()} messages, expected exactly 1"
  }
  var ifname = ""
  var ifindex = 0
  var listen_port = 0
  var private_key: Bytes? = null
  var public_key: Bytes? = null
  var peers: List[WgPeer] = []
  var found = false
  for payload in payloads {
    if payload.len() < 4 { fail "wireguard reply is shorter than its generic netlink header" }
    let attrs = rtnetlink.parse_attrs(payload.slice(4, payload.len() - 4))?
    for attr in attrs {
      if attr.kind == WGDEVICE_A_IFINDEX {
        if attr.data.len() != 4 { fail "wireguard ifindex attribute has an invalid length" }
        ifindex = u32_le(attr.data, 0)
        found = true
      } else if attr.kind == WGDEVICE_A_IFNAME {
        ifname = c_string(attr.data)?
        found = true
      } else if attr.kind == WGDEVICE_A_PRIVATE_KEY {
        if attr.data.len() != id.KEY_BYTES { fail "wireguard private key has an invalid length" }
        private_key = attr.data
      } else if attr.kind == WGDEVICE_A_PUBLIC_KEY {
        if attr.data.len() != id.KEY_BYTES { fail "wireguard public key has an invalid length" }
        public_key = attr.data
      } else if attr.kind == WGDEVICE_A_LISTEN_PORT {
        if attr.data.len() != 2 { fail "wireguard listen port has an invalid length" }
        listen_port = u16_le(attr.data, 0)
      } else if attr.kind == WGDEVICE_A_PEERS {
        let containers = rtnetlink.parse_attrs(attr.data)?
        for container in containers {
          let peer_attrs = rtnetlink.parse_attrs(container.data)?
          peers = [@peers, parse_peer(peer_attrs)?]
        }
      }
    }
  }
  if !found or ifname != interface { fail f"wireguard device {interface} was not found" }
  Ok(WgDevice(
    ifname: ifname, ifindex: ifindex, listen_port: listen_port,
    private_key: private_key, public_key: public_key, peers: peers,
  ))
}

proc genl_set_device(payload: Bytes, timeout_ms: Int) -> Result[Unit, Error] {
  let constants = linux.net_constants()
  let family = linux.genl_family_id(WG_GENL_NAME)?
  let fd = linux.netlink_open(constants.NETLINK_GENERIC)?
  let reply = try {
    linux.netlink_request(
      fd, family, constants.NLM_F_REQUEST + constants.NLM_F_ACK, payload, 0, timeout_ms,
    )?
  }
  let _ = unix.close_fd(fd)
  let _ = reply?
  Ok(())
}

## Creates the WireGuard interface when absent and verifies an existing one has
## kind `wireguard`, returning its interface index.
export proc ensure_interface(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Int, Error] {
  let existing = rtnetlink.link_named(interface)?
  if let link = existing {
    if link.kind != WG_GENL_NAME {
      fail f"interface {interface} exists with kind '{link.kind}', expected {WG_GENL_NAME}"
    }
    return Ok(link.ifindex)
  }
  let payload = encode_newlink_wireguard(interface)?
  let constants = linux.net_constants()
  let ack = linux.netlink_route_request(
    constants.RTM_NEWLINK, constants.NLM_F_CREATE + constants.NLM_F_EXCL, payload, timeout_ms,
  )?
  if ack.errno != 0 and ack.errno != EEXIST {
    fail f"rtnetlink link create {interface} failed with errno {ack.errno}"
  }
  let created = rtnetlink.link_named(interface)?
  guard let link = created else { fail f"interface {interface} is missing after creation" }
  if link.kind != WG_GENL_NAME {
    fail f"interface {interface} has kind '{link.kind}', expected {WG_GENL_NAME}"
  }
  Ok(link.ifindex)
}

## Sets the device private key and listen port through WG_CMD_SET_DEVICE.
export proc configure_device(
  interface: Str,
  private_key: Str,
  listen_port: Int,
  timeout_ms: Int = DEFAULT_TIMEOUT_MS,
) -> Result[Unit, Error] {
  let key = id.key_from_text(private_key)?
  let payload = encode_set_device_payload(interface, key, listen_port)?
  genl_set_device(payload, timeout_ms)
}

## Adds or updates one peer through WG_CMD_SET_DEVICE, replacing its allowed IPs.
export proc add_peer(
  interface: Str,
  public_key: Str,
  endpoint: Str?,
  allowed_ips: List[Str],
  timeout_ms: Int = DEFAULT_TIMEOUT_MS,
) -> Result[Unit, Error] {
  let key = id.key_from_text(public_key)?
  let payload = encode_add_peer_payload(interface, key, endpoint, allowed_ips)?
  genl_set_device(payload, timeout_ms)
}

## Removes one peer through WG_CMD_SET_DEVICE; an absent peer succeeds.
export proc remove_peer(interface: Str, public_key: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let key = id.key_from_text(public_key)?
  let payload = encode_remove_peer_payload(interface, key)?
  genl_set_device(payload, timeout_ms)
}

## Reads the WireGuard device through WG_CMD_GET_DEVICE.
export proc get_device(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[WgDevice, Error] {
  let payload = encode_get_device_payload(interface)?
  let constants = linux.net_constants()
  let family = linux.genl_family_id(WG_GENL_NAME)?
  let fd = linux.netlink_open(constants.NETLINK_GENERIC)?
  let reply = try {
    linux.netlink_request(
      fd, family, constants.NLM_F_REQUEST + constants.NLM_F_DUMP, payload, 0, timeout_ms,
    )?
  }
  let _ = unix.close_fd(fd)
  let replies = reply?
  var payloads: List[Bytes] = []
  for message in replies {
    payloads = [@payloads, message.payload]
  }
  decode_device(payloads, interface)
}

## Lists the peers of one WireGuard interface through WG_CMD_GET_DEVICE.
export proc list_peers(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[List[WgPeer], Error] {
  let device = get_device(interface, timeout_ms)?
  Ok(device.peers)
}

## Deletes the WireGuard interface through rtnetlink; an absent interface succeeds.
export proc delete_interface(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  rtnetlink.link_delete(interface, timeout_ms)
}
