##! Subnet route prefix parsing, overlap and mesh-address shadow refusal.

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
}

test ipv6_prefix_bytes_expand_elision {
  let full = routes.parse_ipv6_prefix("2001:db8:0:0:0:0:0:1/128")?
  let short = routes.parse_ipv6_prefix("2001:db8::1/128")?
  assert full.bytes == short.bytes
  assert routes.contains(routes.parse_ipv6_prefix("2001:db8::/32")?, short)
  assert !routes.contains(routes.parse_ipv6_prefix("2001:db9::/32")?, short)
}

test overlaps_and_contains {
  let a = routes.parse_prefix("10.20.0.0/16")?
  let inside = routes.parse_prefix("10.20.5.0/24")?
  let outside = routes.parse_prefix("10.21.0.0/16")?
  let v6 = routes.parse_prefix("fd00:1::/64")?
  assert routes.overlaps(a, inside) and routes.overlaps(inside, a)
  assert !routes.overlaps(a, outside)
  assert !routes.overlaps(a, v6)
  assert routes.contains(a, inside)
  assert !routes.contains(inside, a)
  assert routes.contains(routes.parse_address("10.20.0.2")?, routes.parse_address("10.20.0.2")?)
  assert routes.contains(a, routes.parse_address("10.20.0.2")?)
  assert !routes.contains(a, routes.parse_address("10.21.0.2")?)
}

test route_validation_refuses_overlap_and_shadowing {
  let ok = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "fd00:2::/64", device: "beta")]
  assert routes.validate_routes(ok, ["100.64.0.2", "fd00::2"]) is Ok(_)
  let overlap = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.5.0/24", device: "beta")]
  assert routes.validate_routes(overlap, []) is Err(_)
  let duplicate = [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.0.0/16", device: "alpha")]
  assert routes.validate_routes(duplicate, []) is Err(_)
  let shadow = [routes.Route(prefix: "100.64.0.0/16", device: "alpha")]
  assert routes.validate_routes(shadow, ["100.64.0.2"]) is Err(_)
  let shadow6 = [routes.Route(prefix: "fd00::/64", device: "alpha")]
  assert routes.validate_routes(shadow6, ["fd00::2"]) is Err(_)
  let bad_device = [routes.Route(prefix: "10.20.0.0/16", device: "Alpha")]
  assert routes.validate_routes(bad_device, []) is Err(_)
  let bad_prefix = [routes.Route(prefix: "10.20.0.0/33", device: "alpha")]
  assert routes.validate_routes(bad_prefix, []) is Err(_)
}
