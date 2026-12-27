##! Linux rtnetlink link, address and route configuration and readback.
##!
##! Payloads are built from typed netlink structures and sent through
##! `linux.netlink_route_request` (NETLINK_ROUTE), which owns the message
##! header, sequence, port id and acknowledgement. No shell-outs.

use bytes
use contracts.identity as id
use contracts.routes as routes
use linux

## Attribute type bit that marks a nested attribute.
export const NLA_F_NESTED = 32768

## Network families as encoded in netlink messages.
## IPv4 family number as encoded in netlink messages.
export const AF_INET = 2
## IPv6 family number as encoded in netlink messages.
export const AF_INET6 = 10

## Interface flag bit tested by `is_link_up`.
export const IFF_UP = 1

const RTM_NEWLINK = 16
const RTM_DELLINK = 17
const RTM_NEWADDR = 20
const RTM_DELADDR = 21
const RTM_NEWROUTE = 24
const RTM_DELROUTE = 25
const NLM_F_REPLACE = 256
const NLM_F_EXCL = 512
const NLM_F_CREATE = 1024
const NLM_F_CREATE_REPLACE = 1280
const IFLA_IFNAME = 3
const IFLA_LINKINFO = 18
const IFLA_INFO_KIND = 1
const IFA_ADDRESS = 1
const IFA_LOCAL = 2
const RTA_DST = 1
const RTA_OIF = 4
const RT_TABLE_MAIN = 254
const RTPROT_STATIC = 4
const RT_SCOPE_LINK = 253
const RTN_UNICAST = 1
const ENOENT = 2
const ESRCH = 3
const EEXIST = 17
const ENODEV = 19
const EADDRNOTAVAIL = 99
const DEFAULT_TIMEOUT_MS = 5000

## One decoded netlink attribute; `kind` has the nested/byte-order flags stripped.
export type NlAttr = {kind: Int, data: Bytes}

type NetworkState = {links: List[LinkState], addresses: List[AddressState], routes: List[RouteState]}

type RouteAck = {errno: Int, port_id: Int, request_type: Int, sequence: Int}

## One link as read back through `linux.network_dump`.
export type LinkState = {ifindex: Int, name: Str, kind: Str, flags: Int, mtu: Int}

## One interface address as read back through `linux.network_dump`.
export type AddressState = {
  ifindex: Int,
  family: id.IpFamily,
  address: Str,
  prefix_length: Int,
}

## One main-table route as read back through `linux.network_dump`.
export type RouteState = {
  ifindex: Int,
  family: id.IpFamily,
  destination: Str,
  prefix_length: Int,
  table: Int,
  route_type: Int,
  protocol: Int,
}

pure pack_u8(value: Int) -> Result[Bytes, Error] {
  if value < 0 or value > 255 { fail f"byte value {value} is out of range" }
  bytes.from_ints([value])
}

## Encodes one unsigned 16-bit little-endian integer.
export pure pack_u16_le(value: Int) -> Result[Bytes, Error] {
  if value < 0 or value > 65535 { fail f"u16 value {value} is out of range" }
  bytes.pack_le(value, 2)
}

## Encodes one unsigned 32-bit little-endian integer.
export pure pack_u32_le(value: Int) -> Result[Bytes, Error] {
  if value < 0 or value > 4294967295 { fail f"u32 value {value} is out of range" }
  bytes.pack_le(value, 4)
}

pure align4(length: Int) -> Int {
  ((length + 3) / 4) * 4
}

pure u16_le(data: Bytes, at: Int) -> Int {
  (data.byte_at(at) ?? 0) + (data.byte_at(at + 1) ?? 0) * 256
}

pure u32_le(data: Bytes, at: Int) -> Int {
  u16_le(data, at) + u16_le(data, at + 2) * 65536
}

## Encodes one netlink attribute: length, type, data, zero padding to 4 bytes.
export pure encode_attr(kind: Int, data: Bytes) -> Result[Bytes, Error] {
  if kind < 0 or kind > 65535 { fail f"attribute type {kind} is out of range" }
  let length = 4 + data.len()
  if length > 65535 { fail f"attribute payload {data.len()} is too long" }
  let body = bytes.concat([pack_u16_le(length)?, pack_u16_le(kind)?, data])
  let pad = (4 - length % 4) % 4
  if pad == 0 { return Ok(body) }
  Ok(bytes.concat([body, bytes.zero(pad)?]))
}

## Encodes one nested attribute carrying the concatenated child attributes.
export pure encode_nested_attr(kind: Int, children: Bytes) -> Result[Bytes, Error] {
  if kind < 0 or kind > 16383 { fail f"nested attribute type {kind} is out of range" }
  encode_attr(kind + NLA_F_NESTED, children)
}

## Decodes an attribute stream; trailing zero padding is ignored.
export pure parse_attrs(data: Bytes) -> Result[List[NlAttr], Error] {
  var attrs: List[NlAttr] = []
  var offset = 0
  while offset < data.len() {
    let remaining = data.len() - offset
    if remaining < 4 {
      for index in range(offset, data.len()) {
        if (data.byte_at(index) ?? 1) != 0 { fail "netlink attribute header is truncated" }
      }
      break
    }
    let length = u16_le(data, offset)
    let raw_kind = u16_le(data, offset + 2)
    if length < 4 or length > remaining {
      fail f"netlink attribute length {length} is invalid for {remaining} remaining bytes"
    }
    attrs = [@attrs, NlAttr(kind: raw_kind % 16384, data: data.slice(offset + 4, length - 4))]
    let aligned = align4(length)
    if aligned > remaining {
      if length != remaining { fail "netlink attribute padding is truncated" }
      offset = data.len()
    } else {
      offset += aligned
    }
  }
  Ok(attrs)
}

## Encodes `struct ifinfomsg`.
export pure encode_ifinfomsg(
  family: Int,
  link_type: Int,
  index: Int,
  flags: Int,
  change: Int,
) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    pack_u8(family)?, pack_u8(0)?, pack_u16_le(link_type)?, pack_u32_le(index)?,
    pack_u32_le(flags)?, pack_u32_le(change)?,
  ]))
}

## Encodes `struct ifaddrmsg`.
export pure encode_ifaddrmsg(
  family: Int,
  prefix_length: Int,
  flags: Int,
  scope: Int,
  index: Int,
) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    pack_u8(family)?, pack_u8(prefix_length)?, pack_u8(flags)?, pack_u8(scope)?,
    pack_u32_le(index)?,
  ]))
}

## Encodes `struct rtmsg`.
export pure encode_rtmsg(
  family: Int,
  destination_length: Int,
  table: Int,
  protocol: Int,
  scope: Int,
  route_type: Int,
  flags: Int,
) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    pack_u8(family)?, pack_u8(destination_length)?, pack_u8(0)?, pack_u8(0)?,
    pack_u8(table)?, pack_u8(protocol)?, pack_u8(scope)?, pack_u8(route_type)?,
    pack_u32_le(flags)?,
  ]))
}

## Whether the link flags carry IFF_UP.
export pure is_link_up(flags: Int) -> Bool {
  flags % 2 == 1
}

pure family_code(family: id.IpFamily) -> Result[Int, Error] {
  match family {
    id.V4 => Ok(AF_INET)
    id.V6 => Ok(AF_INET6)
  }
}

pure cidr_text(prefix: routes.Prefix) -> Result[Str, Error] {
  guard routes.prefix_ok(prefix) else { fail "invalid CIDR prefix" }
  match prefix.family {
    id.V4 => Ok(f"{id.ipv4_text(prefix.bytes)?}/{prefix.bits}")
    id.V6 => Ok(f"{id.canonical_ipv6(prefix.bytes)?}/{prefix.bits}")
  }
}

## Encodes an RTM_NEWLINK payload that sets or clears IFF_UP on one interface.
export pure encode_link_flags(index: Int, up: Bool) -> Result[Bytes, Error] {
  let flags = if up { IFF_UP } else { 0 }
  encode_ifinfomsg(0, 0, index, flags, IFF_UP)
}

## Encodes an RTM_DELLINK payload for one interface index.
export pure encode_dellink(index: Int) -> Result[Bytes, Error] {
  encode_ifinfomsg(0, 0, index, 0, 0)
}

## Encodes an RTM_NEWLINK payload that creates an interface of `kind`.
export pure encode_newlink_kind(interface: Str, kind: Str) -> Result[Bytes, Error] {
  if interface.byte_len() == 0 or interface.byte_len() >= 16 {
    fail f"interface name {interface} has an invalid length"
  }
  if (interface.find("\0") ?? -1) >= 0 { fail "interface name contains NUL" }
  if kind.byte_len() == 0 { fail "link kind is empty" }
  if (kind.find("\0") ?? -1) >= 0 { fail "link kind contains NUL" }
  let name_text = bytes.concat([bytes.from_text(interface), bytes.from_ints([0])?])
  let name_attr = encode_attr(IFLA_IFNAME, name_text)?
  let kind_text = bytes.concat([bytes.from_text(kind), bytes.from_ints([0])?])
  let kind_attr = encode_attr(IFLA_INFO_KIND, kind_text)?
  let linkinfo = encode_nested_attr(IFLA_LINKINFO, kind_attr)?
  let header = encode_ifinfomsg(0, 0, 0, 0, 0)?
  Ok(bytes.concat([header, name_attr, linkinfo]))
}

## Encodes an RTM_NEWADDR or RTM_DELADDR payload for one address on an interface.
export pure encode_address(cidr: Str, index: Int) -> Result[Bytes, Error] {
  let prefix = routes.parse_prefix(cidr)?
  guard routes.prefix_ok(prefix) else { fail f"invalid CIDR {cidr}" }
  let family = family_code(prefix.family)?
  let header = encode_ifaddrmsg(family, prefix.bits, 0, 0, index)?
  let local = encode_attr(IFA_LOCAL, prefix.bytes)?
  let address = encode_attr(IFA_ADDRESS, prefix.bytes)?
  Ok(bytes.concat([header, local, address]))
}

## Encodes an RTM_NEWROUTE or RTM_DELROUTE payload for a main-table device route.
export pure encode_route(cidr: Str, index: Int) -> Result[Bytes, Error] {
  let prefix = routes.parse_prefix(cidr)?
  guard routes.prefix_ok(prefix) else { fail f"invalid CIDR {cidr}" }
  let family = family_code(prefix.family)?
  let header = encode_rtmsg(
    family, prefix.bits, RT_TABLE_MAIN, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST, 0,
  )?
  let destination = encode_attr(RTA_DST, prefix.bytes)?
  let oif = encode_attr(RTA_OIF, pack_u32_le(index)?)?
  Ok(bytes.concat([header, destination, oif]))
}

proc dump_state() -> Result[NetworkState, Error] {
  let dump = linux.network_dump()?
  if !dump.enumeration_succeeded {
    var reason = "network dump was incomplete"
    for issue in dump.issues {
      if reason == "network dump was incomplete" { reason = issue.message }
    }
    fail f"rtnetlink readback failed: {reason}"
  }
  var link_rows: List[LinkState] = []
  for link in dump.links {
    if let name = link.name {
      link_rows = [@link_rows, LinkState(
        ifindex: link.ifindex, name:, kind: link.kind ?? "",
        flags: link.flags, mtu: link.mtu ?? 0,
      )]
    }
  }
  var address_rows: List[AddressState] = []
  for entry in dump.addresses {
    if entry.family == "inet" or entry.family == "inet6" {
      var text: Str? = null
      if let local = entry.local { text = local } else if let address = entry.address { text = address }
      if let value = text {
        let family = if entry.family == "inet" { id.V4 } else { id.V6 }
        address_rows = [@address_rows, AddressState(
          ifindex: entry.ifindex, family:, address: value,
          prefix_length: entry.prefix_length,
        )]
      }
    }
  }
  var route_rows: List[RouteState] = []
  for route in dump.routes {
    if route.family == "inet" or route.family == "inet6" {
      if let destination = route.destination {
        let family = if route.family == "inet" { id.V4 } else { id.V6 }
        route_rows = [@route_rows, RouteState(
          ifindex: route.output_ifindex ?? -1, family:, destination:,
          prefix_length: route.destination_prefix_length, table: route.table,
          route_type: route.route_type, protocol: route.protocol,
        )]
      }
    }
  }
  Ok(NetworkState(links: link_rows, addresses: address_rows, routes: route_rows))
}

## Reads every link through `linux.network_dump`.
export proc links() -> Result[List[LinkState], Error] {
  let state = dump_state()?
  Ok(state.links)
}

## Reads every interface address through `linux.network_dump`.
export proc addresses() -> Result[List[AddressState], Error] {
  let state = dump_state()?
  Ok(state.addresses)
}

## Reads every route through `linux.network_dump`.
export proc routes() -> Result[List[RouteState], Error] {
  let state = dump_state()?
  Ok(state.routes)
}

## Reads one link by interface name, or null when it is absent.
export proc link_named(interface: Str) -> Result[LinkState?, Error] {
  let all = links()?
  for link in all {
    if link.name == interface { return Ok(link) }
  }
  let missing: LinkState? = null
  Ok(missing)
}

proc interface_index(interface: Str) -> Result[Int, Error] {
  let found = link_named(interface)?
  guard let link = found else { fail f"interface {interface} does not exist" }
  Ok(link.ifindex)
}

proc require_ack(operation: Str, interface: Str, ack: RouteAck) -> Result[Unit, Error] {
  if ack.errno != 0 {
    fail f"rtnetlink {operation} on {interface} failed with errno {ack.errno}"
  }
  Ok(())
}

## Creates an interface of `kind` with RTM_NEWLINK and NLM_F_CREATE|NLM_F_EXCL.
export proc link_create(interface: Str, kind: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let payload = encode_newlink_kind(interface, kind)?
  let ack = linux.netlink_route_request(RTM_NEWLINK, NLM_F_CREATE + NLM_F_EXCL, payload, timeout_ms)?
  if ack.errno == EEXIST { return Ok(()) }
  require_ack("link create", interface, ack)
}

## Sets one interface link up with RTM_NEWLINK.
export proc link_up(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let index = interface_index(interface)?
  let payload = encode_link_flags(index, true)?
  let ack = linux.netlink_route_request(RTM_NEWLINK, 0, payload, timeout_ms)?
  require_ack("link up", interface, ack)
}

## Sets one interface link down with RTM_NEWLINK.
export proc link_down(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let index = interface_index(interface)?
  let payload = encode_link_flags(index, false)?
  let ack = linux.netlink_route_request(RTM_NEWLINK, 0, payload, timeout_ms)?
  require_ack("link down", interface, ack)
}

## Deletes one interface with RTM_DELLINK; an absent interface succeeds.
export proc link_delete(interface: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let found = link_named(interface)?
  guard let link = found else { return Ok(()) }
  let payload = encode_dellink(link.ifindex)?
  let ack = linux.netlink_route_request(RTM_DELLINK, 0, payload, timeout_ms)?
  if ack.errno == ENODEV or ack.errno == ENOENT { return Ok(()) }
  require_ack("link delete", interface, ack)
}

## Ensures one IPv4 or IPv6 address is assigned to an interface (RTM_NEWADDR).
export proc address_add(interface: Str, cidr: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let index = interface_index(interface)?
  let payload = encode_address(cidr, index)?
  let ack = linux.netlink_route_request(RTM_NEWADDR, NLM_F_CREATE_REPLACE, payload, timeout_ms)?
  require_ack("address add", interface, ack)
}

## Removes one IPv4 or IPv6 address from an interface (RTM_DELADDR).
export proc address_delete(interface: Str, cidr: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let found = link_named(interface)?
  guard let link = found else { return Ok(()) }
  let payload = encode_address(cidr, link.ifindex)?
  let ack = linux.netlink_route_request(RTM_DELADDR, 0, payload, timeout_ms)?
  if ack.errno == EADDRNOTAVAIL or ack.errno == ENOENT or ack.errno == ENODEV { return Ok(()) }
  require_ack("address delete", interface, ack)
}

## Ensures one route through an interface exists (RTM_NEWROUTE).
export proc route_add(interface: Str, cidr: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let index = interface_index(interface)?
  let payload = encode_route(cidr, index)?
  let ack = linux.netlink_route_request(RTM_NEWROUTE, NLM_F_CREATE_REPLACE, payload, timeout_ms)?
  require_ack("route add", interface, ack)
}

## Removes one route through an interface (RTM_DELROUTE); an absent route succeeds.
export proc route_delete(interface: Str, cidr: Str, timeout_ms: Int = DEFAULT_TIMEOUT_MS) -> Result[Unit, Error] {
  let found = link_named(interface)?
  guard let link = found else { return Ok(()) }
  let payload = encode_route(cidr, link.ifindex)?
  let ack = linux.netlink_route_request(RTM_DELROUTE, 0, payload, timeout_ms)?
  if ack.errno == ESRCH or ack.errno == ENOENT or ack.errno == ENODEV { return Ok(()) }
  require_ack("route delete", interface, ack)
}
