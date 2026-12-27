##! Subnet route prefixes and overlap refusal.
##!
##! A subnet route is opt-in and names one owning device. Overlapping routes,
##! and routes that shadow a mesh device address, are refused at configuration
##! time so traffic can never be routed ambiguously or via a public interface.

use bytes
use contracts.error as xerr
use contracts.identity as id

## Most subnet routes one node may install.
export const MAX_ROUTES = 1024

## A canonical CIDR prefix as 4 or 16 bytes plus its prefix length.
export type Prefix = {family: id.IpFamily, bytes: Bytes, bits: Int}

## One subnet route owned by a device.
export type Route = {prefix: Str, device: Str}

## Parses one IPv4 CIDR such as `10.20.0.0/16`.
export pure parse_ipv4_prefix(text: Str) -> Result[Prefix, Error] {
  let parts = text.split("/")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  guard id.ipv4_ok(parts[0]) else { return Err(xerr.XnetError.Invalid(f"invalid IPv4 prefix address {parts[0]}")) }
  let bits = parts[1].parse_int() ?? -1
  if bits < 0 or bits > 32 or parts[1] != f"{bits}" {
    return Err(xerr.XnetError.Invalid(f"invalid IPv4 prefix length {parts[1]}"))
  }
  let raw = ipv4_bytes(parts[0])?
  Ok(Prefix(family: .V4, bytes: raw, bits: bits))
}

## Parses one IPv6 CIDR such as `fd00:1::/64`.
export pure parse_ipv6_prefix(text: Str) -> Result[Prefix, Error] {
  let parts = text.split("/")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  guard id.ipv6_ok(parts[0]) else { return Err(xerr.XnetError.Invalid(f"invalid IPv6 prefix address {parts[0]}")) }
  let bits = parts[1].parse_int() ?? -1
  if bits < 0 or bits > 128 or parts[1] != f"{bits}" {
    return Err(xerr.XnetError.Invalid(f"invalid IPv6 prefix length {parts[1]}"))
  }
  let raw = ipv6_bytes(parts[0])?
  Ok(Prefix(family: .V6, bytes: raw, bits: bits))
}

## Parses a prefix of either family.
export pure parse_prefix(text: Str) -> Result[Prefix, Error] {
  if "/" not in text { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  if ":" in text { parse_ipv6_prefix(text) } else { parse_ipv4_prefix(text) }
}

pure ipv4_bytes(text: Str) -> Result[Bytes, Error] {
  let octets = text.split(".") |> map { .parse_int() ?? -1 }
  bytes.from_ints(octets)
}

pure ipv6_bytes(text: Str) -> Result[Bytes, Error] {
  let halves = text.split("::")
  var groups: List[Int] = []
  if halves.len() == 1 {
    for group in halves[0].split(":") { groups = [@groups, hex_group(group)?] }
  } else {
    var left: List[Int] = []
    if !halves[0].is_empty() {
      for group in halves[0].split(":") { left = [@left, hex_group(group)?] }
    }
    var right: List[Int] = []
    if !halves[1].is_empty() {
      for group in halves[1].split(":") { right = [@right, hex_group(group)?] }
    }
    var zeros = 8 - left.len() - right.len()
    groups = left
    while zeros > 0 {
      groups = [@groups, 0]
      zeros -= 1
    }
    groups = [@groups, @right]
  }
  if groups.len() != 8 { return Err(xerr.XnetError.Invalid(f"IPv6 address {text} does not have 8 groups")) }
  let bytes_list = collect {
    for value in groups {
      yield value / 256
      yield value % 256
    }
  }
  bytes.from_ints(bytes_list)
}

pure masked(value: Int, rest: Int) -> Int {
  var step = 256
  for _ in range(rest) { step = step / 2 }
  (value / step) * step
}

pure hex_group(group: Str) -> Result[Int, Error] {
  var value = 0
  for index in range(group.count_chars()) {
    let ch = group[index..index + 1].lower()
    let digit = "0123456789abcdef".find(ch) ?? -1
    if digit < 0 { return Err(xerr.XnetError.Invalid(f"invalid hexadecimal group {group}")) }
    value = value * 16 + digit
  }
  Ok(value)
}

## Whether two prefixes are of one family and share every bit up to the shorter length.
export pure overlaps(left: Prefix, right: Prefix) -> Bool {
  if left.family != right.family { return false }
  let shared = if left.bits < right.bits { left.bits } else { right.bits }
  let whole = shared / 8
  let rest = shared % 8
  for index in range(whole) {
    if left.bytes.byte_at(index) != right.bytes.byte_at(index) { return false }
  }
  if rest > 0 {
    if masked(left.bytes.byte_at(whole) ?? 0, rest) != masked(right.bytes.byte_at(whole) ?? 0, rest) { return false }
  }
  true
}

## Parses a single address into the same 4 or 16 byte form as a prefix.
export pure parse_address(text: Str) -> Result[Prefix, Error] {
  if ":" in text {
    guard id.ipv6_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {text}")) }
    Ok(Prefix(family: .V6, bytes: ipv6_bytes(text)?, bits: 128))
  } else {
    guard id.ipv4_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {text}")) }
    Ok(Prefix(family: .V4, bytes: ipv4_bytes(text)?, bits: 32))
  }
}

## Whether `address` falls inside `prefix`.
export pure contains(prefix: Prefix, address: Prefix) -> Bool {
  if prefix.family != address.family { return false }
  let shared = prefix.bits
  let whole = shared / 8
  let rest = shared % 8
  for index in range(whole) {
    if prefix.bytes.byte_at(index) != address.bytes.byte_at(index) { return false }
  }
  if rest > 0 {
    if masked(prefix.bytes.byte_at(whole) ?? 0, rest) != masked(address.bytes.byte_at(whole) ?? 0, rest) { return false }
  }
  true
}

## Validates routes: valid device names and prefixes, no duplicate or overlapping
## prefixes, and no route that contains one of `addresses` (mesh device addresses).
export pure validate_routes(routes: List[Route], addresses: List[Str]) -> Result[Unit, Error] {
  if routes.len() > MAX_ROUTES { return Err(xerr.XnetError.Bounds(limit: MAX_ROUTES, received: routes.len())) }
  var parsed: List[Prefix] = []
  for route in routes {
    guard id.name_ok(route.device) else { return Err(xerr.XnetError.Invalid(f"invalid route device {route.device}")) }
    let prefix = parse_prefix(route.prefix)?
    for other in parsed {
      if overlaps(prefix, other) {
        return Err(xerr.XnetError.Denied(f"route {route.prefix} overlaps another subnet route"))
      }
    }
    for address in addresses {
      let single = parse_address(address)?
      if contains(prefix, single) {
        return Err(xerr.XnetError.Denied(f"route {route.prefix} shadows mesh address {address}"))
      }
    }
    parsed = [@parsed, prefix]
  }
  Ok(())
}
