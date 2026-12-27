##! Subnet route prefix parsing, overlap, default routes, device existence and
##! mesh-address shadow refusal.

use contracts.identity as id
use contracts.routes as routes

test prefix_parsing_accepts_canonical_cidrs {
  let v4 = routes.parse_prefix("10.20.0.0/16")?
  assert v4.family == .V4 and v4.bits == 16 and v4.bytes.len() == 4
  let v6 = routes.parse_prefix("fd00:1::/64")?
  assert v6.family == .V6 and v6.bits == 64 and v6.bytes.len() == 16
  assert routes.parse_prefix("10.20.0.0") is Err(_)
  assert routes.parse_prefix("10.20.0.0/33") is Err(_)
  assert routes.parse_prefix("10.20.0.0/016") is Err(_)
  assert routes.parse_prefix("fd00::/129") is Err(_)
  assert routes.parse_prefix("300.1.1.0/24") is Err(_)
  assert routes.parse_prefix("10.20.0.0/+16") is Err(_)
}

test ipv6_prefix_bytes_expand_elision {
  let full = routes.parse_ipv6_prefix("2001:db8:0:0:0:0:0:1/128")?
  let short = routes.parse_ipv6_prefix("2001:db8::1/128")?
  assert full.bytes == short.bytes
  assert routes.contains(routes.parse_ipv6_prefix("2001:db8::/32")?, short)
  assert !routes.contains(routes.parse_ipv6_prefix("2001:db9::/32")?, short)
}

test overlaps_and_contains_with_malformed_prefixes {
  let a = routes.parse_prefix("10.20.0.0/16")?
  let inside = routes.parse_prefix("10.20.5.0/24")?
  let outside = routes.parse_prefix("10.21.0.0/16")?
  let v6 = routes.parse_prefix("fd00:1::/64")?
  assert routes.overlaps(a, inside) and routes.overlaps(inside, a)
  assert !routes.overlaps(a, outside)
  assert !routes.overlaps(a, v6)
  assert routes.contains(a, inside)
  assert !routes.contains(inside, a)
  assert routes.contains(a, routes.parse_address("10.20.0.2")?)
  assert !routes.contains(a, routes.parse_address("10.21.0.2")?)
  let malformed = routes.Prefix(family: .V4, bytes: id.ipv4_bytes("10.20.0.0")?, bits: 40)
  assert !routes.prefix_ok(malformed)
  assert !routes.overlaps(malformed, a)
  assert !routes.contains(malformed, inside)
  assert routes.default_route(routes.parse_prefix("0.0.0.0/0")?)
  assert routes.default_route(routes.parse_prefix("::/0")?)
  assert !routes.default_route(a)
}

test route_validation_refuses_overlap_defaults_unknown_devices_and_shadowing {
  let active = ["alpha", "beta"]
  let addresses = ["100.64.0.2", "fd00::2"]
  let ok = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "fd00:2::/64", device: "beta")]
  assert routes.validate_routes(ok, addresses, active) is Ok(_)
  let overlap = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.5.0/24", device: "beta")]
  assert routes.validate_routes(overlap, addresses, active) is Err(_)
  let duplicate = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.0.0/16", device: "alpha")]
  assert routes.validate_routes(duplicate, addresses, active) is Err(_)
  let shadow = [routes.Route(prefix: "100.64.0.0/16", device: "alpha")]
  assert routes.validate_routes(shadow, addresses, active) is Err(_)
  let shadow6 = [routes.Route(prefix: "fd00::/64", device: "alpha")]
  assert routes.validate_routes(shadow6, addresses, active) is Err(_)
  let default4 = [routes.Route(prefix: "0.0.0.0/0", device: "alpha")]
  assert routes.validate_routes(default4, [], active) is Err(_)
  let default6 = [routes.Route(prefix: "::/0", device: "alpha")]
  assert routes.validate_routes(default6, [], active) is Err(_)
  let unknown_device = [routes.Route(prefix: "10.20.0.0/16", device: "gamma")]
  assert routes.validate_routes(unknown_device, addresses, active) is Err(_)
  let bad_device = [routes.Route(prefix: "10.20.0.0/16", device: "Alpha")]
  assert routes.validate_routes(bad_device, addresses, active) is Err(_)
  let bad_prefix = [routes.Route(prefix: "10.20.0.0/33", device: "alpha")]
  assert routes.validate_routes(bad_prefix, addresses, active) is Err(_)
  let too_many: List[routes.Route] = collect { for index in range(routes.MAX_ROUTES + 1) { yield routes.Route(prefix: "10.20.0.0/16", device: "alpha") } }
  assert routes.validate_routes(too_many, addresses, active) is Err(_)
}
