##! Fixed-seed property and model tests for N2 ACL, DNS and subnet-route
##! semantics (N2-E-MODEL-002).
##!
##! Every randomized property runs the contract implementation against an
##! independent reference model on a deterministic generator; each deliberate
##! mutant evaluator or validator must produce violations or the property is
##! vacuous.

use contracts.dns as dnsx
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as routes
use acl_dns_routes_model as model

pure devices() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "gamma", v4: "100.64.0.4", v6: "fd00::4", active: true),
    pol.DeviceAddress(device: "gone", v4: "100.64.0.5", v6: "fd00::5", active: false),
  ]
}

pure rule(
  id_text: Str,
  sources: List[Str],
  destinations: List[Str],
  protocol: pol.Protocol,
  ports: List[pol.PortRange],
  action: pol.Action,
) -> pol.Rule {
  pol.Rule(id: id_text, sources:, destinations:, protocol:, ports:, action:)
}

pure request(
  peer: Str,
  src_addr: Str,
  dst_addr: Str,
  protocol: pol.Protocol,
  dst_port: Int,
) -> pol.Request {
  pol.Request(peer:, src_addr:, dst_addr:, protocol:, dst_port:)
}

pure mesh_zone() -> Result[dnsx.Zone] {
  dnsx.validate_zone(dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00::2", ttl_s: 30),
    dnsx.DnsRecord(name: "beta.mesh.xnet", kind: .A, value: "100.64.0.3", ttl_s: 30),
    dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "model", ttl_s: 60),
  ]))
}

pure dns_server(address: Str, port: Int, family: id.IpFamily) -> dnsx.Server {
  dnsx.Server(address:, port:, family:)
}

test acl_default_deny_and_first_match_order {
  let all_devices = devices()
  let valid = request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(pol.Policy(rules: []), valid, all_devices)? == .Deny
  assert pol.evaluate(pol.Policy(rules: []), request("beta", "fd00::3", "fd00::2", .Udp, 53), all_devices)? == .Deny

  let ordered = pol.Policy(rules: [
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
  ])
  pol.validate_policy(ordered)?
  assert pol.evaluate(ordered, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 5432), all_devices)? == .Deny
  assert pol.evaluate(ordered, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices)? == .Accept
  assert pol.evaluate(ordered, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 443), all_devices)? == .Accept
  assert pol.evaluate(ordered, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), all_devices)? == .Deny
  assert pol.evaluate(ordered, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 80), all_devices)? == .Deny
  assert pol.evaluate(ordered, request("beta", "100.64.0.3", "100.64.0.2", .Tcp, 80), all_devices)? == .Deny
  assert pol.evaluate(ordered, request("alpha", "fd00::2", "fd00::3", .Tcp, 80), all_devices)? == .Accept

  let allow_first = pol.Policy(rules: [
    rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
  ])
  assert pol.evaluate(allow_first, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 5432), all_devices)? == .Deny
  let allow_all_first = pol.Policy(rules: [
    rule("allow-all", ["alpha"], ["beta"], .All, [], .Accept),
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
  ])
  assert pol.evaluate(allow_all_first, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 5432), all_devices)? == .Accept
}

test acl_source_spoofing_and_inactive_devices_refused {
  let all_devices = devices()
  let allow_all = pol.Policy(rules: [rule("open", ["*"], ["*"], .All, [], .Accept)])
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices)? == .Accept
  assert pol.evaluate(allow_all, request("alpha", "fd00:0:0:0:0:0:0:2", "fd00:0:0:0:0:0:0:3", .Tcp, 80), all_devices)? == .Accept

  assert pol.evaluate(allow_all, request("alpha", "100.64.0.3", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "fd00::3", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.5", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("ghost", "100.64.0.9", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("gone", "100.64.0.5", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("Alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.01", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "fd00::gg", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "", "100.64.0.3", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "100.64.0.99", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "192.0.2.5", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "100.64.0.5", .Tcp, 80), all_devices) is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "100.64.0.2", .Tcp, 80), all_devices)? == .Accept

  let doubled = [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::3", active: true),
  ]
  assert pol.resolve(doubled, "100.64.0.2") is Err(_)
  assert pol.evaluate(allow_all, request("alpha", "100.64.0.2", "100.64.0.2", .Tcp, 80), doubled) is Err(_)
}

test acl_wildcard_port_range_and_icmp_semantics {
  let all_devices = devices()
  let ranged = pol.Policy(rules: [
    rule("web", ["alpha"], ["*"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
    rule("multi", ["alpha"], ["beta"], .Tcp, [
      pol.PortRange(first: 22, last: 22),
      pol.PortRange(first: 8080, last: 8081),
    ], .Accept),
  ])
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 79), all_devices)? == .Deny
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices)? == .Accept
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.4", .Tcp, 443), all_devices)? == .Accept
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 444), all_devices)? == .Deny
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), all_devices)? == .Accept
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 8080), all_devices)? == .Accept
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 8081), all_devices)? == .Accept
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 8082), all_devices)? == .Deny
  assert pol.evaluate(ranged, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 80), all_devices)? == .Deny
  assert pol.evaluate(ranged, request("beta", "100.64.0.3", "100.64.0.2", .Tcp, 80), all_devices)? == .Deny

  let any_port = pol.Policy(rules: [rule("udp-all", ["alpha"], ["beta"], .Udp, [], .Accept)])
  assert pol.evaluate(any_port, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 1), all_devices)? == .Accept
  assert pol.evaluate(any_port, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 65535), all_devices)? == .Accept

  let icmp_ports = pol.Policy(rules: [
    rule("ping", ["alpha"], ["beta"], .Icmp, [pol.PortRange(first: 80, last: 80)], .Accept),
  ])
  assert pol.evaluate(icmp_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 0), all_devices)? == .Accept
  assert pol.evaluate(icmp_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 12345), all_devices)? == .Accept
  assert pol.evaluate(icmp_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices)? == .Deny
  assert pol.evaluate(icmp_ports, request("beta", "100.64.0.3", "100.64.0.2", .Icmp, 0), all_devices)? == .Deny

  let all_ports = pol.Policy(rules: [
    rule("all-ranged", ["alpha"], ["beta"], .All, [pol.PortRange(first: 80, last: 80)], .Accept),
  ])
  assert pol.evaluate(all_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), all_devices)? == .Accept
  assert pol.evaluate(all_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 80), all_devices)? == .Accept
  assert pol.evaluate(all_ports, request("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 0), all_devices)? == .Deny

  let all_empty = pol.Policy(rules: [rule("all", ["*"], ["*"], .All, [], .Accept)])
  assert pol.evaluate(all_empty, request("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 0), all_devices)? == .Accept
  assert pol.evaluate(all_empty, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), all_devices)? == .Accept

  assert pol.evaluate(pol.Policy(rules: [rule("bad", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 30, last: 20)], .Accept)]),
    request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), all_devices) is Err(_)
}

test dns_scoping_canonicalization_and_no_leak {
  let zone = mesh_zone()?
  let split = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("192.0.2.53", 53, .V4)]),
    dnsx.SplitRule(suffix: "svc.internal", servers: [dns_server("2001:db8::53", 53, .V6)]),
  ]
  assert dnsx.canonical_name("Alpha.Mesh.Xnet.")? == "alpha.mesh.xnet"
  assert dnsx.canonical_name("a.b.")? == "a.b"
  assert dnsx.canonical_name("a..b") is Err(_)
  assert dnsx.canonical_name("") is Err(_)
  assert dnsx.canonical_name(".") is Err(_)
  assert dnsx.lookup(zone, "ALPHA.mesh.xnet.", .A)?.len() == 1
  assert dnsx.lookup(zone, "alpha.mesh.xnet", .A)?[0].value == "100.64.0.2"
  assert dnsx.lookup(zone, "alpha.mesh.xnet", .Aaaa)?[0].value == "fd00::2"
  assert dnsx.lookup(zone, "missing.mesh.xnet", .A)?.is_empty() == true
  assert dnsx.lookup(zone, "alpha..mesh.xnet", .A) is Err(_)

  let mesh_names = ["alpha.mesh.xnet", "ALPHA.mesh.xnet.", "mesh.xnet", "MESH.XNET.", "host.mesh.xnet"]
  for name in mesh_names {
    assert dnsx.scope(zone, split, name)? is .MeshZone
  }
  for name in ["corp.example", "DB.Corp.Example", "corp.example.", "service.svc.internal"] {
    let scope = dnsx.scope(zone, split, name)?
    assert scope is .SplitServers(_)
    if let .SplitServers(servers_list) = scope {
      guard !servers_list.is_empty() else { fail "split scope has no servers" }
    }
  }
  assert dnsx.scope(zone, split, "example.com")? is .System
  assert dnsx.scope(zone, split, "notmesh.xnet")? is .System
  assert dnsx.scope(zone, split, "corp.example.org")? is .System
  assert dnsx.scope(zone, split, "bad..name") is Err(_)
  assert dnsx.scope(zone, split, "alpha. mesh.xnet") is Err(_)

  let nested = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("192.0.2.53", 53, .V4)]),
    dnsx.SplitRule(suffix: "db.corp.example", servers: [dns_server("192.0.2.54", 53, .V4)]),
  ]
  let duplicate = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("192.0.2.53", 53, .V4)]),
    dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("192.0.2.54", 53, .V4)]),
  ]
  let overlaps = [
    nested,
    duplicate,
    [dnsx.SplitRule(suffix: "mesh.xnet", servers: [dns_server("192.0.2.53", 53, .V4)])],
    [dnsx.SplitRule(suffix: "xnet", servers: [dns_server("192.0.2.53", 53, .V4)])],
    [dnsx.SplitRule(suffix: "sub.mesh.xnet", servers: [dns_server("192.0.2.53", 53, .V4)])],
    [dnsx.SplitRule(suffix: "corp.example", servers: [])],
    [dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("127.0.0.1", 53, .V4)])],
    [dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("0.0.0.0", 53, .V4)])],
    [dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("224.0.0.1", 53, .V4)])],
    [dnsx.SplitRule(suffix: "corp.example", servers: [dns_server("192.0.2.53", 0, .V4)])],
  ]
  for bad_split in overlaps {
    assert dnsx.validate_split(bad_split, zone) is Err(_)
    assert dnsx.scope(zone, bad_split, "alpha.mesh.xnet") is Err(_)
    assert dnsx.scope(zone, bad_split, "db.corp.example") is Err(_)
    assert dnsx.scope(zone, bad_split, "example.com") is Err(_)
  }

  let public_record = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "1.2.3.4", ttl_s: 30),
  ])
  assert dnsx.validate_zone(public_record) is Err(_)
  let noncanonical_v6 = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00:0:0:0:0:0:0:2", ttl_s: 30),
  ])
  assert dnsx.validate_zone(noncanonical_v6) is Err(_)
  let outside = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "other.example", kind: .A, value: "100.64.0.2", ttl_s: 30),
  ])
  assert dnsx.validate_zone(outside) is Err(_)
  let bad_ttl = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: -1),
  ])
  assert dnsx.validate_zone(bad_ttl) is Err(_)
}

test route_overlap_default_shadow_unknown_refused {
  let active = ["alpha", "beta"]
  let addresses = ["100.64.0.2", "fd00::2"]
  let valid = [
    routes.Route(prefix: "10.20.0.0/16", device: "alpha"),
    routes.Route(prefix: "fd00:2::/64", device: "beta"),
  ]
  assert routes.validate_routes(valid, addresses, active) is Ok(_)
  assert routes.validate_routes([
    routes.Route(prefix: "10.20.0.0/24", device: "alpha"),
    routes.Route(prefix: "10.20.1.0/24", device: "beta"),
    routes.Route(prefix: "2001:db8:1::/64", device: "alpha"),
    routes.Route(prefix: "2001:db8:2::/64", device: "beta"),
  ], addresses, active) is Ok(_)

  let invalid = [
    [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.5.0/24", device: "beta")],
    [routes.Route(prefix: "10.20.0.0/16", device: "alpha"), routes.Route(prefix: "10.20.0.0/16", device: "alpha")],
    [routes.Route(prefix: "fd00:1::/64", device: "alpha"), routes.Route(prefix: "fd00:1::/80", device: "beta")],
    [routes.Route(prefix: "0.0.0.0/0", device: "alpha")],
    [routes.Route(prefix: "::/0", device: "alpha")],
    [routes.Route(prefix: "100.64.0.0/16", device: "alpha")],
    [routes.Route(prefix: "100.64.0.2/32", device: "alpha")],
    [routes.Route(prefix: "fd00::/64", device: "alpha")],
    [routes.Route(prefix: "fd00::2/128", device: "alpha")],
    [routes.Route(prefix: "10.20.0.0/24", device: "gamma")],
    [routes.Route(prefix: "10.20.0.0/24", device: "ghost")],
    [routes.Route(prefix: "10.20.0.0/24", device: "Alpha")],
    [routes.Route(prefix: "10.20.0.0/24", device: "")],
    [routes.Route(prefix: "10.20.0.0/33", device: "alpha")],
    [routes.Route(prefix: "10.20.0.0", device: "alpha")],
    [routes.Route(prefix: "10.20.0.0/024", device: "alpha")],
    [routes.Route(prefix: "10.20.0.0/+24", device: "alpha")],
    [routes.Route(prefix: "fd00:1::/129", device: "alpha")],
  ]
  for table in invalid {
    assert routes.validate_routes(table, addresses, active) is Err(_)
  }
  assert routes.validate_routes(valid, ["100.64.0.01"], active) is Err(_)
  let too_many = collect {
    for _ in range(routes.MAX_ROUTES + 1) {
      yield routes.Route(prefix: "10.20.0.0/24", device: "alpha")
    }
  }
  assert routes.validate_routes(too_many, addresses, active) is Err(_)

  let v4 = routes.parse_prefix("10.20.0.0/16")?
  let inside = routes.parse_prefix("10.20.5.0/24")?
  let outside = routes.parse_prefix("10.21.0.0/16")?
  assert routes.overlaps(v4, inside) and routes.overlaps(inside, v4)
  assert !routes.overlaps(v4, outside)
  assert routes.contains(v4, routes.parse_address("10.20.0.2")?)
  assert !routes.contains(inside, v4)
  assert routes.default_route(routes.parse_prefix("0.0.0.0/0")?)
}

test randomized_policy_properties_fixed_seeds {
  var first_digest = 0
  var first_seed = 0
  var total = 0
  for seed in model.SEEDS {
    let report = model.policy_property(seed, .PolicyContract)
    assert report.violations.is_empty(), f"seed={seed} first violation: {report.violations[0]}"
    assert report.cases == 16 * 4
    let again = model.policy_property(seed, .PolicyContract)
    assert again.digest == report.digest and again.violations.is_empty()
    if first_seed == 0 {
      first_seed = seed
      first_digest = report.digest
    } else if seed != first_seed {
      assert report.digest != first_digest, "different seeds produced the same property digest"
    }
    total += report.cases
  }
  print f"policy-property seeds={model.SEEDS.len()} cases={total}"
}

test randomized_dns_properties_fixed_seeds {
  var first_digest = 0
  var first_seed = 0
  var total = 0
  for seed in model.SEEDS {
    let report = model.dns_property(seed, .DnsContract)
    assert report.violations.is_empty(), f"seed={seed} first violation: {report.violations[0]}"
    assert report.cases == 12 * 5
    let again = model.dns_property(seed, .DnsContract)
    assert again.digest == report.digest and again.violations.is_empty()
    if first_seed == 0 {
      first_seed = seed
      first_digest = report.digest
    } else if seed != first_seed {
      assert report.digest != first_digest, "different seeds produced the same DNS property digest"
    }
    total += report.cases
  }
  print f"dns-property seeds={model.SEEDS.len()} cases={total}"
}

test randomized_route_properties_fixed_seeds {
  var first_digest = 0
  var first_seed = 0
  var total = 0
  for seed in model.SEEDS {
    let report = model.routes_property(seed, .RouteContract)
    assert report.violations.is_empty(), f"seed={seed} first violation: {report.violations[0]}"
    assert report.cases == 24
    let again = model.routes_property(seed, .RouteContract)
    assert again.digest == report.digest and again.violations.is_empty()
    if first_seed == 0 {
      first_seed = seed
      first_digest = report.digest
    } else if seed != first_seed {
      assert report.digest != first_digest, "different seeds produced the same route property digest"
    }
    total += report.cases
  }
  print f"route-property seeds={model.SEEDS.len()} cases={total}"
}

test negative_control_mutated_policy_evaluator_fails {
  let mutants: List[model.PolicyVariant] = [
    .PolicyDefaultAllow, .PolicyLastMatch, .PolicySpoofAllowed, .PolicyInactiveAllowed,
    .PolicyPortUpperIgnored, .PolicyIcmpPortRequired, .PolicyWildcardIgnored,
  ]
  let reference = model.policy_property(model.SEEDS[0], .PolicyReference)
  assert reference.violations.is_empty()
  var witnessed = 0
  for mutant in mutants {
    let report = model.policy_property(model.SEEDS[0], mutant)
    assert !report.violations.is_empty(), f"policy mutant {mutant} produced no violation"
    witnessed += 1
  }
  assert witnessed == 7
  print f"policy-mutants rejected={witnessed}"
}

test negative_control_mutated_dns_scope_and_validator_fails {
  let mutants: List[model.DnsVariant] = [
    .DnsMeshToSystem, .DnsSplitToSystem, .DnsNoCanonicalize, .DnsOverlapAllowed,
  ]
  let reference = model.dns_property(model.SEEDS[0], .DnsReference)
  assert reference.violations.is_empty()
  var witnessed = 0
  for mutant in mutants {
    let report = model.dns_property(model.SEEDS[0], mutant)
    assert !report.violations.is_empty(), f"DNS mutant {mutant} produced no violation"
    witnessed += 1
  }
  assert witnessed == 4
  print f"dns-mutants rejected={witnessed}"
}

test negative_control_mutated_route_validator_fails {
  let mutants: List[model.RouteVariant] = [
    .RouteAllowDefault, .RouteAllowOverlap, .RouteAllowShadow, .RouteAllowUnknownDevice,
  ]
  let reference = model.routes_property(model.SEEDS[0], .RouteContract)
  assert reference.violations.is_empty()
  var witnessed = 0
  for mutant in mutants {
    let report = model.routes_property(model.SEEDS[0], mutant)
    assert !report.violations.is_empty(), f"route mutant {mutant} produced no violation"
    witnessed += 1
  }
  assert witnessed == 4
  print f"route-mutants rejected={witnessed}"
}
