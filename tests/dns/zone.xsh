##! Mesh DNS zones, split-DNS scoping and subnet routes from the registry.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.routes as rtx
use dns.zone
use fixtures
use sqlite
use store.registry as reg

proc issue(db: SqliteDb, which: Str, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  let invitation = fixtures.invitation(which, issued_ms, expires_ms)
  reg.create_invitation(db, invitation)
}

proc enroll_using(
  db: SqliteDb,
  which: Str,
  now_ms: Int,
  lease_expires_ms: Int,
  v4: Str? = null,
  v6: Str? = null,
) -> Result[ctl.Enrollment, Error] {
  let entry = fixtures.invite(which)
  let m = fixtures.material(entry.vector)?
  reg.enroll_device(
    db, which, entry.device, m.control_key, m.wg_key, m.binding, fixtures.proof(which)?,
    now_ms, lease_expires_ms, v4, v6,
  )
}

proc must_zone(db: SqliteDb) -> Result[dnsx.Zone, Error] {
  let found = reg.get_zone(db)?
  guard let stored = found else { return Err(xerr.XnetError.Invalid("missing zone")) }
  Ok(stored)
}

proc server(address: Str, port: Int, family: id.IpFamily) -> dnsx.Server {
  dnsx.Server(address:, port:, family:)
}

proc split(suffix: Str, servers: List[dnsx.Server]) -> dnsx.SplitRule {
  dnsx.SplitRule(suffix:, servers:)
}

test build_mesh_zone_lookup_and_lease_visibility { |ctx| {
  let path = fp"{ctx.temp_root}/dns.db"
  with db = reg.open(path)? {
    assert zone.build_mesh_zone(db, 3000, 30) is Err(_)
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 20000)?
    let _ = enroll_using(db, "inv-2", 2000, 62000)?
    let mesh = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "100.64.0.10", ttl_s: 120),
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .Aaaa, value: "fd00::10", ttl_s: 120),
    ])
    reg.set_zone(db, mesh)?
    let built = zone.build_mesh_zone(db, 3000, 30)?
    assert dnsx.validate_zone(built) is Ok(_)
    assert built.records.len() == 7
    let alpha_v4 = zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 3000, 30)?
    assert alpha_v4.len() == 1 and alpha_v4[0].value == "100.64.0.1"
    let alpha_v6 = zone.lookup_mesh(db, "alpha.mesh.xnet", .Aaaa, 3000, 30)?
    assert alpha_v6.len() == 1 and alpha_v6[0].value == "fd00::1"
    let upper = zone.lookup_mesh(db, "ALPHA.Mesh.XNET.", .A, 3000, 30)?
    assert upper.len() == 1 and upper[0].value == "100.64.0.1"
    let beta_v4 = zone.lookup_mesh(db, "beta.mesh.xnet", .A, 3000, 30)?
    assert beta_v4.len() == 1 and beta_v4[0].value == "100.64.0.2"
    assert zone.lookup_mesh(db, "txt.mesh.xnet", .Txt, 3000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "host.mesh.xnet", .A, 3000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "missing.mesh.xnet", .A, 3000, 30)?.len() == 0
    assert zone.lookup_mesh(db, "alpha..mesh.xnet", .A, 3000, 30) is Err(_)
    assert zone.lookup_mesh(db, ".", .A, 3000, 30) is Err(_)
    assert zone.build_mesh_zone(db, 3000, -1) is Err(_)
    assert zone.build_mesh_zone(db, 3000, dnsx.MAX_TTL_S + 1) is Err(_)

    let renewed = reg.renew_lease(db, "alpha", 19000, 50000)?
    assert renewed.expires_ms == 50000
    let revoked = reg.revoke_device(db, "beta", 4000)?
    assert !revoked.active
    let at_mid = zone.build_mesh_zone(db, 20000, 30)?
    assert at_mid.records.len() == 5
    assert zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 20000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "beta.mesh.xnet", .A, 20000, 30)?.len() == 0
    assert zone.lookup_mesh(db, "txt.mesh.xnet", .Txt, 20000, 30)?.len() == 1
    let after_expiry = zone.build_mesh_zone(db, 50000, 30)?
    assert after_expiry.records.len() == 3
    assert zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 50000, 30)?.len() == 0

    let non_mesh = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "192.0.2.10", ttl_s: 30),
    ])
    assert reg.set_zone(db, non_mesh) is Err(_)
    let non_canonical = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .Aaaa, value: "fd00:0:0:0:0:0:0:10", ttl_s: 30),
    ])
    assert reg.set_zone(db, non_canonical) is Err(_)
    let duplicate = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ])
    assert reg.set_zone(db, duplicate) is Err(_)
    assert must_zone(db).name == "mesh.xnet"
    assert must_zone(db).records.len() == 3
  }
}}

test split_dns_overlap_refusal_and_scoping { |ctx| {
  let path = fp"{ctx.temp_root}/dns.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: []))?
    let rules = [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("labs.example", [server("192.0.2.54", 53, .V4), server("2001:db8::53", 53, .V6)]),
    ]
    zone.set_split_rules(db, rules)?
    let stored = zone.split_config(db)?
    assert stored.len() == 2 and stored[0].suffix == "corp.example"
    assert stored[1].servers.len() == 2
    assert zone.scope_for(db, "alpha.mesh.xnet")? is .MeshZone
    assert zone.scope_for(db, "mesh.xnet")? is .MeshZone
    assert zone.scope_for(db, "ALPHA.MESH.XNET.")? is .MeshZone
    assert zone.scope_for(db, "db.corp.example")? is .SplitServers(_)
    assert zone.scope_for(db, "db.corp.example.")? is .SplitServers(_)
    assert zone.scope_for(db, "node.labs.example")? is .SplitServers(_)
    assert zone.scope_for(db, "example.com")? is .System
    assert zone.scope_for(db, "bad..example") is Err(_)

    assert zone.set_split_rules(db, [split("mesh.xnet", [server("192.0.2.53", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("xnet", [server("192.0.2.53", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("foo.mesh.xnet", [server("192.0.2.53", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("db.corp.example", [server("192.0.2.54", 53, .V4)]),
    ]) is Err(_)
    assert zone.set_split_rules(db, [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("corp.example", [server("192.0.2.54", 53, .V4)]),
    ]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("192.0.2.53", 0, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("Corp.Example", [server("192.0.2.53", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("127.0.0.1", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("169.254.1.1", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("0.0.0.0", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("224.0.0.1", 53, .V4)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("::1", 53, .V6)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("fe80::1", 53, .V6)])]) is Err(_)
    assert zone.set_split_rules(db, [split("corp.example", [server("dns.example", 53, .V4)])]) is Err(_)
    let nine: List[dnsx.Server] = collect {
      for index in range(9) { yield server(f"192.0.2.{index + 1}", 53, .V4) }
    }
    assert zone.set_split_rules(db, [split("corp.example", nine)]) is Err(_)
    let too_many: List[dnsx.SplitRule] = collect {
      for index in range(dnsx.MAX_SPLIT + 1) {
        yield split(f"s{index}.example", [server("192.0.2.53", 53, .V4)])
      }
    }
    assert zone.set_split_rules(db, too_many) is Err(_)
    let kept = zone.split_config(db)?
    assert kept.len() == 2 and kept[1].suffix == "labs.example"
    assert reg.set_zone(db, dnsx.Zone(name: "corp.example", records: [])) is Err(_)
    assert must_zone(db).name == "mesh.xnet"
    assert zone.scope_for(db, "db.corp.example")? is .SplitServers(_)
  }
}}

test subnet_routes_overlap_and_shadow_refusal { |ctx| {
  let path = fp"{ctx.temp_root}/routes.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    let _ = enroll_using(db, "inv-2", 2000, 62000)?
    let routes = [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "fd00:2::/64", device: "beta"),
    ]
    zone.set_routes(db, routes)?
    let stored = zone.route_config(db)?
    assert stored.len() == 2 and stored[1].prefix == "fd00:2::/64"

    assert zone.set_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "10.20.5.0/24", device: "beta"),
    ]) is Err(_)
    assert zone.set_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
    ]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "100.64.0.0/16", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "fd00::/64", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "0.0.0.0/0", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "::/0", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/33", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "Alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "10.30.0.0/16", device: "ghost")]) is Err(_)
    assert zone.route_config(db)?.len() == 2

    let _ = reg.revoke_device(db, "beta", 3000)?
    assert zone.route_config(db) is Err(_)
    assert zone.set_routes(db, routes) is Err(_)
    zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "alpha")])?
    assert zone.route_config(db)?.len() == 1

    zone.set_routes(db, [rtx.Route(prefix: "100.64.9.0/24", device: "alpha")])?
    assert zone.route_config(db)?.len() == 1
    issue(db, "inv-3", 1000, 60000)?
    let _ = enroll_using(db, "inv-3", 4000, 62000, "100.64.9.9", "fd00::99")?
    assert zone.route_config(db) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "100.64.9.0/24", device: "alpha")]) is Err(_)
  }
}}

test zone_split_routes_persist_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/dns.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "100.64.0.10", ttl_s: 120),
    ]))?
    zone.set_split_rules(db, [split("corp.example", [server("192.0.2.53", 53, .V4)])])?
    zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "alpha")])?
  }
  with db = reg.open(path)? {
    let built = zone.build_mesh_zone(db, 3000, 30)?
    assert built.records.len() == 4
    let alpha = zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 3000, 30)?
    assert alpha.len() == 1 and alpha[0].value == "100.64.0.1"
    let rules = zone.split_config(db)?
    assert rules.len() == 1 and rules[0].suffix == "corp.example"
    assert zone.scope_for(db, "service.corp.example")? is .SplitServers(_)
    let routes = zone.route_config(db)?
    assert routes.len() == 1 and routes[0].prefix == "10.20.0.0/16"
    let bad_zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ])
    assert reg.set_zone(db, bad_zone) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "0.0.0.0/0", device: "alpha")]) is Err(_)
    assert must_zone(db).name == "mesh.xnet"
    assert zone.route_config(db)?.len() == 1
  }
}}
