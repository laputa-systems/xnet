##! Default-deny access control: identity-bound sources, destinations and ports.
##!
##! `Request.peer` is the transport-authenticated device identity of the sender
##! (established by the authenticated WireGuard session or the local rootless
##! API), never a value claimed inside the packet. `src_addr` and `dst_addr` are
##! the packet addresses; the source must be bound to the authenticated peer and
##! the destination must resolve to one active device. A packet is admitted only
##! when the first matching rule says accept; no match means deny, and any error
##! means deny.

use bytes
use contracts.error as xerr
use contracts.identity as id

## Most rules one policy may carry.
export const MAX_RULES = 1024

## Most port ranges one rule may carry.
export const MAX_RANGES = 64

## Most device names one rule may list per side.
export const MAX_NAMES = 256

## Outcome of evaluating a policy for a request.
export enum Action: Str { Accept = "accept", Deny = "deny" }

## Transport protocol a rule or request names. `All` matches every protocol.
export enum Protocol: Str { All = "any", Tcp = "tcp", Udp = "udp", Icmp = "icmp" }

## Inclusive destination service-port range.
export type PortRange = {first: Int, last: Int}

## One ordered rule. An empty `ports` list matches every destination port.
export type Rule = {
  id: Str,
  sources: List[Str],
  destinations: List[Str],
  protocol: Protocol,
  ports: List[PortRange],
  action: Action,
}

## An ordered rule set; first match wins and an unmatched request is denied.
export type Policy = {rules: List[Rule]}

## Addresses one device may legitimately use, in canonical form. `active` is
## false once the device is revoked or its lease has expired.
export type DeviceAddress = {device: Str, v4: Str, v6: Str, active: Bool}

## One evaluated request. `peer` is the authenticated sender identity; the
## addresses are the packet's addresses.
export type Request = {
  peer: Str,
  src_addr: Str,
  dst_addr: Str,
  protocol: Protocol,
  dst_port: Int,
}

## Resolution of one address to its owning active device.
export type Owner = {device: Str}

## Canonical key of a well-formed address, or an error when the text is malformed.
export pure canonical_key(address: Str) -> Result[Str, Error] {
  if ":" in address {
    guard id.ipv6_ok(address) else { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {address}")) }
    id.address_key(.V6, address)
  } else {
    guard id.ipv4_ok(address) else { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {address}")) }
    id.address_key(.V4, address)
  }
}

pure canonical_or_empty(address: Str) -> Str {
  match canonical_key(address) {
    Ok(key) => key
    Err(_) => ""
  }
}

pure address_equal(entry: DeviceAddress, address: Str) -> Bool {
  let key = canonical_or_empty(address)
  key != "" and (canonical_or_empty(entry.v4) == key or canonical_or_empty(entry.v6) == key)
}

## Checks one port range.
export pure validate_range(range: PortRange) -> Result[PortRange, Error] {
  if range.first < 1 or range.last > 65535 or range.first > range.last {
    return Err(xerr.XnetError.Invalid(f"invalid port range {range.first}-{range.last}"))
  }
  Ok(range)
}

## Checks one rule's id, names, protocols and ports.
export pure validate_rule(rule: Rule) -> Result[Rule, Error] {
  if rule.id.is_empty() or rule.id.byte_len() > 64 { return Err(xerr.XnetError.Invalid("a rule needs an id of at most 64 bytes")) }
  if rule.sources.is_empty() or rule.destinations.is_empty() { return Err(xerr.XnetError.Invalid(f"rule {rule.id} needs sources and destinations")) }
  if rule.sources.len() > MAX_NAMES or rule.destinations.len() > MAX_NAMES {
    var most = rule.sources.len()
    if rule.destinations.len() > most { most = rule.destinations.len() }
    return Err(xerr.XnetError.Bounds(limit: MAX_NAMES, received: most))
  }
  for entry in [@rule.sources, @rule.destinations] {
    for name in entry {
      if name != "*" and !id.name_ok(name) {
        return Err(xerr.XnetError.Invalid(f"rule {rule.id} names invalid device {name}"))
      }
    }
  }
  if rule.ports.len() > MAX_RANGES { return Err(xerr.XnetError.Bounds(limit: MAX_RANGES, received: rule.ports.len())) }
  for range in rule.ports {
    let _ = validate_range(range)?
  }
  Ok(rule)
}

## Checks a policy: bounded rules, distinct ids and valid rules.
export pure validate_policy(policy: Policy) -> Result[Unit, Error] {
  if policy.rules.len() > MAX_RULES { return Err(xerr.XnetError.Bounds(limit: MAX_RULES, received: policy.rules.len())) }
  var seen: Map[Bool] = {}
  for rule in policy.rules {
    let _ = validate_rule(rule)?
    if rule.id in seen { return Err(xerr.XnetError.Invalid(f"duplicate rule id {rule.id}")) }
    seen[rule.id] = true
  }
  Ok(())
}

## Checks that `address` is one of the canonical addresses bound to an active
## device named `device`.
export pure bound(devices: List[DeviceAddress], device: Str, address: Str) -> Bool {
  devices |> any { |entry| entry.active and entry.device == device and address_equal(entry, address) }
}

## Resolves a destination address to its single owning active device. An address
## owned by no active device, or by more than one, is refused.
export pure resolve(devices: List[DeviceAddress], address: Str) -> Result[Owner, Error] {
  var owners: List[Str] = []
  for entry in devices {
    if entry.active and address_equal(entry, address) { owners = [@owners, entry.device] }
  }
  if owners.len() == 0 { return Err(xerr.XnetError.Denied("destination address is not bound to an active device")) }
  if owners.len() > 1 { return Err(xerr.XnetError.Denied("destination address is bound to more than one device")) }
  Ok(Owner(device: owners[0]))
}

pure covers(names: List[Str], device: Str) -> Bool {
  "*" in names or device in names
}

pure port_match(rule: Rule, request: Request) -> Bool {
  return true when rule.protocol == Icmp or rule.ports.is_empty()
  return false when request.protocol == Icmp
  rule.ports |> any { |range| request.dst_port >= range.first and request.dst_port <= range.last }
}

pure rule_matches(rule: Rule, request: Request, source: Str, destination: Str) -> Bool {
  if !covers(rule.sources, source) or !covers(rule.destinations, destination) { return false }
  let protocol_ok = rule.protocol == All or rule.protocol == request.protocol
  protocol_ok and port_match(rule, request)
}

## Evaluates a policy. The source must be bound to the authenticated `peer` (a
## mismatch is a spoofing attempt and is refused); the destination must resolve
## to one active device. Any error means deny.
export pure evaluate(policy: Policy, request: Request, devices: List[DeviceAddress]) -> Result[Action, Error] {
  let _ = validate_policy(policy)?
  decide(policy, request, devices)
}

## Evaluates a policy that the caller already validated once with
## `validate_policy`. Applies the same authenticated-source and destination
## checks and refuses anything malformed; an unmatched request is `Deny`.
export pure decide(policy: Policy, request: Request, devices: List[DeviceAddress]) -> Result[Action, Error] {
  guard id.name_ok(request.peer) else { return Err(xerr.XnetError.Denied("invalid authenticated peer name")) }
  if request.protocol == All { return Err(xerr.XnetError.Invalid("a request names a concrete protocol")) }
  if request.protocol != Icmp and !id.port_ok(request.dst_port) {
    return Err(xerr.XnetError.Invalid(f"invalid destination port {request.dst_port}"))
  }
  let expected = [entry for entry in devices if entry.device == request.peer]
  if expected.len() != 1 { return Err(xerr.XnetError.Denied("authenticated peer is not one known device")) }
  if !expected[0].active { return Err(xerr.XnetError.Denied("authenticated peer is not active")) }
  if canonical_key(request.src_addr) is Err(_) { return Err(xerr.XnetError.Denied("source address is malformed")) }
  if !bound(devices, request.peer, request.src_addr) {
    return Err(xerr.XnetError.Denied("source address is not bound to the authenticated peer"))
  }
  let owner = resolve(devices, request.dst_addr)?
  for rule in policy.rules {
    if rule_matches(rule, request, request.peer, owner.device) { return Ok(rule.action) }
  }
  Ok(Deny)
}
