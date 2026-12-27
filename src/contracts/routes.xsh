##! Subnet route prefixes and overlap refusal.
##!
##! A subnet route is opt-in and names one active owning device. Default routes
##! (prefix length 0), overlapping routes, routes of unknown devices and routes
##! that shadow a mesh device address are refused at configuration time, so
##! traffic can never be routed ambiguously, automatically exit the mesh, or go
##! via a public interface.

use bytes
use contracts.error as xerr
use contracts.identity as id

## Most subnet routes one node may install.
export const MAX_ROUTES = 1024

## A CIDR prefix as 4 or 16 bytes plus its prefix length.
export type Prefix = {family: id.IpFamily, bytes: Bytes, bits: Int}

## One subnet route owned by an active device.
export type Route = {prefix: Str, device: Str}

## Parses one IPv4 CIDR such as `10.20.0.0/16`; the length must be canonical.
export pure parse_ipv4_prefix(text: Str) -> Result[Prefix, Error] {
  let parts = text.split("/")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  let raw = id.ipv4_bytes(parts[0])?
  let bits = parts[1].parse_int() ?? -1
  if bits < 0 or bits > 32 or parts[1] != f"{bits}" {
    return Err(xerr.XnetError.Invalid(f"invalid IPv4 prefix length {parts[1]}"))
  }
  Ok(Prefix(family: id.V4, bytes: raw, bits: bits))
}

## Parses one IPv6 CIDR such as `fd00:1::/64`; the length must be canonical.
export pure parse_ipv6_prefix(text: Str) -> Result[Prefix, Error] {
  let parts = text.split("/")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  let raw = id.ipv6_bytes(parts[0])?
  let bits = parts[1].parse_int() ?? -1
  if bits < 0 or bits > 128 or parts[1] != f"{bits}" {
    return Err(xerr.XnetError.Invalid(f"invalid IPv6 prefix length {parts[1]}"))
  }
  Ok(Prefix(family: id.V6, bytes: raw, bits: bits))
}

## Parses a prefix of either family.
export pure parse_prefix(text: Str) -> Result[Prefix, Error] {
  if "/" not in text { return Err(xerr.XnetError.Invalid(f"prefix {text} has no /length")) }
  if ":" in text { parse_ipv6_prefix(text) } else { parse_ipv4_prefix(text) }
}

## Parses a single address into a host-length prefix: 32 bits for IPv4, 128 for IPv6.
export pure parse_address(text: Str) -> Result[Prefix, Error] {
  if ":" in text {
    Ok(Prefix(family: id.V6, bytes: id.ipv6_bytes(text)?, bits: 128))
  } else {
    Ok(Prefix(family: id.V4, bytes: id.ipv4_bytes(text)?, bits: 32))
  }
}

## Whether a prefix value has a byte length and bit length consistent with its family.
export pure prefix_ok(prefix: Prefix) -> Bool {
  match prefix.family {
    id.V4 => prefix.bytes.len() == 4 and prefix.bits >= 0 and prefix.bits <= 32
    id.V6 => prefix.bytes.len() == 16 and prefix.bits >= 0 and prefix.bits <= 128
  }
}

## Whether a prefix is a default route (`0.0.0.0/0` or `::/0`).
export pure default_route(prefix: Prefix) -> Bool {
  prefix_ok(prefix) and prefix.bits == 0
}

pure masked(value: Int, rest: Int) -> Int {
  var step = 256
  for _ in range(rest) { step = step / 2 }
  value / step * step
}

## Whether two well-formed prefixes are of one family and share every bit up to
## the shorter length. Malformed prefixes never overlap anything.
export pure overlaps(left: Prefix, right: Prefix) -> Bool {
  if !prefix_ok(left) or !prefix_ok(right) { return false }
  if left.family != right.family { return false }
  var shared = left.bits
  if right.bits < shared { shared = right.bits }
  let whole = shared / 8
  let rest = shared % 8
  for index in range(whole) {
    guard left.bytes.byte_at(index) == right.bytes.byte_at(index) else { return false }
  }
  if rest > 0 {
    guard masked(left.bytes.byte_at(whole) ?? 0, rest) == masked(right.bytes.byte_at(whole) ?? 0, rest) else { return false }
  }
  true
}

## Whether `address` falls inside `prefix`. Malformed prefixes contain nothing.
export pure contains(prefix: Prefix, address: Prefix) -> Bool {
  if !prefix_ok(prefix) or !prefix_ok(address) { return false }
  if prefix.family != address.family { return false }
  let whole = prefix.bits / 8
  let rest = prefix.bits % 8
  for index in range(whole) {
    guard prefix.bytes.byte_at(index) == address.bytes.byte_at(index) else { return false }
  }
  if rest > 0 {
    guard masked(prefix.bytes.byte_at(whole) ?? 0, rest) == masked(address.bytes.byte_at(whole) ?? 0, rest) else { return false }
  }
  true
}

## Validates routes: valid device names, known active devices, canonical
## prefixes, no default route, no duplicate or overlapping prefixes, and no
## route that contains one of `addresses` (mesh device addresses).
export pure validate_routes(routes: List[Route], addresses: List[Str], active_devices: List[Str]) -> Result[Unit, Error] {
  if routes.len() > MAX_ROUTES { return Err(xerr.XnetError.Bounds(limit: MAX_ROUTES, received: routes.len())) }
  var singles: List[Prefix] = []
  for address in addresses {
    singles = [@singles, parse_address(address)?]
  }
  var parsed: List[Prefix] = []
  for route in routes {
    guard id.name_ok(route.device) else { return Err(xerr.XnetError.Invalid(f"invalid route device {route.device}")) }
    if !(route.device in active_devices) {
      return Err(xerr.XnetError.Denied(f"route device {route.device} is not an active device"))
    }
    let prefix = parse_prefix(route.prefix)?
    guard prefix_ok(prefix) else { return Err(xerr.XnetError.Invalid(f"invalid prefix {route.prefix}")) }
    if default_route(prefix) {
      return Err(xerr.XnetError.Denied(f"route {route.prefix} is a default route"))
    }
    for other in parsed {
      if overlaps(prefix, other) {
        return Err(xerr.XnetError.Denied(f"route {route.prefix} overlaps another subnet route"))
      }
    }
    for single in singles {
      if contains(prefix, single) {
        return Err(xerr.XnetError.Denied(f"route {route.prefix} shadows a mesh device address"))
      }
    }
    parsed = [@parsed, prefix]
  }
  Ok(())
}
