##! Mesh DNS zones, lookups and split-DNS scoping.

use contracts.dns as dnsx
use contracts.identity as id

proc sample_zone() -> Result[dnsx.Zone] {
  dnsx.validate_zone(dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00::2", ttl_s: 30),
    dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
  ]))
}

test zone_records_validate_and_lookup {
  let zone = sample_zone()?
  let v4 = dnsx.lookup(zone, "alpha.mesh.xnet", .A)?
  assert v4.len() == 1 and v4[0].value == "100.64.0.2"
  let v6 = dnsx.lookup(zone, "alpha.mesh.xnet", .Aaaa)?
  assert v6.len() == 1 and v6[0].value == "fd00::2"
  assert dnsx.lookup(zone, "missing.mesh.xnet", .A)?.len() == 0
  assert dnsx.lookup(zone, "Alpha.mesh.xnet", .A) is Err(_)
}

test zone_validation_refuses_bad_records {
  let outside = dnsx.Zone(name: "mesh.xnet", records: [dnsx.DnsRecord(name: "other.example", kind: .A, value: "100.64.0.2", ttl_s: 30)])
  assert dnsx.validate_zone(outside) is Err(_)
  let bad_address = dnsx.Zone(name: "mesh.xnet", records: [dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "fd00::2", ttl_s: 30)])
  assert dnsx.validate_zone(bad_address) is Err(_)
  let duplicate = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
  ])
  assert dnsx.validate_zone(duplicate) is Err(_)
  let negative = dnsx.Zone(name: "mesh.xnet", records: [dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: -1)])
  assert dnsx.validate_zone(negative) is Err(_)
  let bad_zone = dnsx.Zone(name: "Mesh.Xnet", records: [])
  assert dnsx.validate_zone(bad_zone) is Err(_)
}

test scope_separates_mesh_split_and_system {
  let zone = sample_zone()?
  let split = [dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
  assert dnsx.scope(zone, split, "alpha.mesh.xnet")? is .MeshZone
  assert dnsx.scope(zone, split, "db.corp.example")? is .SplitServers(_)
  assert dnsx.scope(zone, split, "example.com")? is .System
  assert dnsx.scope(zone, [], "alpha.mesh.xnet")? is .MeshZone
}

test overlapping_split_rules_and_zone_overlap_are_refused {
  let zone = sample_zone()?
  let nested = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    dnsx.SplitRule(suffix: "db.corp.example", servers: [dnsx.Server(address: "192.0.2.54", port: 53, family: .V4)]),
  ]
  assert dnsx.validate_split(nested, zone) is Err(_)
  let duplicate = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.54", port: 53, family: .V4)]),
  ]
  assert dnsx.validate_split(duplicate, zone) is Err(_)
  let zone_overlap = [dnsx.SplitRule(suffix: "mesh.xnet", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
  assert dnsx.validate_split(zone_overlap, zone) is Err(_)
  let parent_overlap = [dnsx.SplitRule(suffix: "xnet", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
  assert dnsx.validate_split(parent_overlap, zone) is Err(_)
  let no_servers = [dnsx.SplitRule(suffix: "corp.example", servers: [])]
  assert dnsx.validate_split(no_servers, zone) is Err(_)
  let bad_server = [dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 0, family: .V4)])]
  assert dnsx.validate_split(bad_server, zone) is Err(_)
  assert dnsx.scope(zone, nested, "db.corp.example") is Err(_)
}
