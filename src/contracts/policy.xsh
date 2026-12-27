##! Default-deny access control: identity-bound sources, destinations and ports.
##!
##! A packet is admitted only when its source and destination addresses both
##! belong to active devices and the first matching rule says accept. No rule
##! matching means deny. A packet claiming a source address that another device
##! owns is refused as a spoof rather than evaluated against rules.

use contracts.error as xerr
use contracts.identity as id

## Most rules one policy may carry.
export const MAX_RULES = 1024

## Most port ranges one rule may carry.
export const MAX_RANGES = 64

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

## Addresses one device may legitimately use. `active` is false once the device
## is revoked or its lease has expired.
export type DeviceAddress = {device: Str, v4: Str, v6: Str, active: Bool}

## One evaluated request. Addresses are the packet's claimed addresses.
export type Request = {
  src_device: Str,
  src_addr: Str,
  dst_device: Str,
  dst_addr: Str,
  protocol: Protocol,
  dst_port: Int,
}

## Checks one port range.
export pure validate_range(range: PortRange) -> Result[PortRange, Error] {
  if range.first < 1 or range.last > 65535 or range.first > range.last {
    return Err(xerr.XnetError.Invalid(f"invalid port range {range.first}-{range.last}"))
  }
  Ok(range)
}

## Checks one rule's names, protocols and ports.
export pure validate_rule(rule: Rule) -> Result[Rule, Error] {
  if rule.id.is_empty() or rule.id.byte_len() > 64 { return Err(xerr.XnetError.Invalid("a rule needs an id of at most 64 bytes")) }
  if rule.sources.is_empty() or rule.destinations.is_empty() { return Err(xerr.XnetError.Invalid(f"rule {rule.id} needs sources and destinations")) }
  for name in [@rule.sources, @rule.destinations] {
    for entry in name {
      if entry != "*" and !id.name_ok(entry) {
        return Err(xerr.XnetError.Invalid(f"rule {rule.id} names invalid device {entry}"))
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

## Checks that `address` is one of the addresses bound to an active device.
export pure bound(devices: List[DeviceAddress], device: Str, address: Str) -> Bool {
  devices |> any { |entry| entry.active and entry.device == device and (entry.v4 == address or entry.v6 == address) }
}

pure covers(names: List[Str], device: Str) -> Bool {
  "*" in names or device in names
}

pure port_match(rule: Rule, request: Request) -> Bool {
  return true when rule.protocol == Icmp or rule.ports.is_empty()
  return false when request.protocol == Icmp
  rule.ports |> any { |range| request.dst_port >= range.first and request.dst_port <= range.last }
}

pure rule_matches(rule: Rule, request: Request) -> Bool {
  if !covers(rule.sources, request.src_device) or !covers(rule.destinations, request.dst_device) { return false }
  let protocol_ok = rule.protocol == All or rule.protocol == request.protocol
  protocol_ok and port_match(rule, request)
}

## Evaluates a policy. Malformed policy or a request whose claimed addresses are
## not bound to the named active devices is refused with `Denied`; an unmatched
## request is `Deny` (default deny).
export pure evaluate(policy: Policy, request: Request, devices: List[DeviceAddress]) -> Result[Action, Error] {
  let _ = validate_policy(policy)?
  if request.dst_port < 0 or request.dst_port > 65535 {
    return Err(xerr.XnetError.Invalid(f"invalid destination port {request.dst_port}"))
  }
  if !bound(devices, request.src_device, request.src_addr) {
    return Err(xerr.XnetError.Denied("source address is not bound to an active device"))
  }
  if !bound(devices, request.dst_device, request.dst_addr) {
    return Err(xerr.XnetError.Denied("destination address is not bound to an active device"))
  }
  for rule in policy.rules {
    if rule_matches(rule, request) { return Ok(rule.action) }
  }
  Ok(Deny)
}
