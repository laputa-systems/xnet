##! JSON codecs for policy, DNS zone, split-DNS and subnet-route payloads.
##!
##! These records hold only strings, integers and closed enums, so they travel
##! as bounded JSON inside a control envelope. Decoding requires the exact
##! contract type and then runs the contract validator, so malformed or
##! oversized payloads fail closed.

use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.policy as pol
use contracts.routes as routes
use contracts.wire
use json

## Encodes a validated policy.
export pure encode_policy(policy: pol.Policy) -> Result[Bytes, Error] {
  let _ = pol.validate_policy(policy)?
  let text = json.encode(policy)?
  json_bytes(text)
}

## Decodes and validates a policy payload.
export pure decode_policy(data: Bytes) -> Result[pol.Policy, Error] {
  let policy = json.decode(bounded_text(data)?)?.require(pol.Policy)?
  let _ = pol.validate_policy(policy)?
  Ok(policy)
}

## Encodes a validated mesh DNS zone.
export pure encode_zone(zone: dnsx.Zone) -> Result[Bytes, Error] {
  let _ = dnsx.validate_zone(zone)?
  let text = json.encode(zone)?
  json_bytes(text)
}

## Decodes and validates a DNS zone payload.
export pure decode_zone(data: Bytes) -> Result[dnsx.Zone, Error] {
  let zone = json.decode(bounded_text(data)?)?.require(dnsx.Zone)?
  let _ = dnsx.validate_zone(zone)?
  Ok(zone)
}

## Encodes validated split-DNS rules against a zone.
export pure encode_split(rules: List[dnsx.SplitRule], zone: dnsx.Zone) -> Result[Bytes, Error] {
  let _ = dnsx.validate_split(rules, zone)?
  let text = json.encode(rules)?
  json_bytes(text)
}

## Decodes split-DNS rules and checks them against the node's zone.
export pure decode_split(data: Bytes, zone: dnsx.Zone) -> Result[List[dnsx.SplitRule], Error] {
  let rules = json.decode(bounded_text(data)?)?.require(List[dnsx.SplitRule])?
  let _ = dnsx.validate_split(rules, zone)?
  Ok(rules)
}

## Encodes validated subnet routes.
export pure encode_routes(routes_list: List[routes.Route], addresses: List[Str], active_devices: List[Str]) -> Result[Bytes, Error] {
  let _ = routes.validate_routes(routes_list, addresses, active_devices)?
  let text = json.encode(routes_list)?
  json_bytes(text)
}

## Decodes subnet routes and validates them against mesh addresses and active devices.
export pure decode_routes(data: Bytes, addresses: List[Str], active_devices: List[Str]) -> Result[List[routes.Route], Error] {
  let routes_list = json.decode(bounded_text(data)?)?.require(List[routes.Route])?
  let _ = routes.validate_routes(routes_list, addresses, active_devices)?
  Ok(routes_list)
}

pure json_bytes(text: Str) -> Result[Bytes, Error] {
  let raw = bytes.from_text(text)
  if raw.len() > wire.CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: raw.len())) }
  Ok(raw)
}

pure bounded_text(data: Bytes) -> Result[Str, Error] {
  if data.len() > wire.CONTROL_BYTES { return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: data.len())) }
  data.utf8()
}
