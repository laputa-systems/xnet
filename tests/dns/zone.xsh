##! Mesh DNS zones, split-DNS scoping and subnet routes from the registry.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.routes as rtx
use dns.zone
use sqlite
use store.registry as reg

type Vector = {public: Str, wg: Str, sig: Str}
type Material = {control_key: Bytes, wg_key: Bytes, binding: Bytes}

pure vector(name: Str) -> Vector {
  match name {
    "alpha" => Vector(
      public: "3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=",
      wg: "wuSpXzXB22UWKfJp5lV6TcrfNx+gpYPWJGZO4Km8w8k=",
      sig: "XeACF9PBiL1YYHRlLi7CVnX9idlu1IitFc83Zmlh/nwFcJBFxgq/0IX7sEAkxU3Ri4445ICidf/lozmgxdfYBg==",
    )
    "beta" => Vector(
      public: "8CtHWs797FvQPddg2WUurUTNZixinI5D4cFHGgohM0Q=",
      wg: "GefVZ5A9324Esnj873cWI3oI+YGRuO+ek20U+HNwAbg=",
      sig: "zDSJ/hFHmj72AC3nrgp8T2OZ+AF7/SMCV5Udv3XzaIhSZx0KMyVHwCIjZT2FPQmIym4qy8/h8UMEAaZa2AeaBA==",
    )
    "gamma" => Vector(
      public: "m8OJECLdM2LcJizkCcDOGtpK1nOklVlBA9aCTLPUHLM=",
      wg: "9Wj1WCYIHWwA2K/iKCl8g6tSW5+ehFlfdb6wEit4yXc=",
      sig: "4AmKgghLRr79kwf+AqvexpirkcvcYtV2SdnTrRySyw835n39R4ZkgAieQWxxlkuUOUXWLMu3JSjkuqXviMK7CQ==",
    )
    else => Vector(public: "", wg: "", sig: "")
  }
}

proc material(label: Str) -> Result[Material, Error] {
  let v = vector(label)
  Ok(Material(
    control_key: id.key_from_text(v.public)?,
    wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?,
  ))
}

proc invite(db: SqliteDb, id: Str, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  reg.create_invitation(db, ctl.Invitation(id: id, issued_ms: issued_ms, expires_ms: expires_ms, used_by: null))
}

proc enroll_named(
  db: SqliteDb,
  invitation_id: Str,
  name: Str,
  label: Str,
  now_ms: Int,
  lease_expires_ms: Int,
  v4: Str?,
  v6: Str?,
) -> Result[ctl.Enrollment, Error] {
  let m = material(label)?
  reg.enroll_device(
    db, invitation_id, name, m.control_key, m.wg_key, m.binding,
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
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 20000, null, null)?
    let _ = enroll_named(db, "inv-b", "beta", "beta", 2000, 60000, null, null)?
    let mesh = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "192.0.2.10", ttl_s: 120),
    ])
    reg.set_zone(db, mesh)?
    let built = zone.build_mesh_zone(db, 3000, 30)?
    assert dnsx.validate_zone(built) is Ok(_)
    assert built.records.len() == 6
    let alpha_v4 = zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 3000, 30)?
    assert alpha_v4.len() == 1 and alpha_v4[0].value == "100.64.0.1"
    let alpha_v6 = zone.lookup_mesh(db, "alpha.mesh.xnet", .Aaaa, 3000, 30)?
    assert alpha_v6.len() == 1 and alpha_v6[0].value == "fd00::1"
    let beta_v4 = zone.lookup_mesh(db, "beta.mesh.xnet", .A, 3000, 30)?
    assert beta_v4.len() == 1 and beta_v4[0].value == "100.64.0.2"
    assert zone.lookup_mesh(db, "txt.mesh.xnet", .Txt, 3000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "host.mesh.xnet", .A, 3000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "missing.mesh.xnet", .A, 3000, 30)?.len() == 0
    assert zone.lookup_mesh(db, "Alpha.mesh.xnet", .A, 3000, 30) is Err(_)
    assert zone.build_mesh_zone(db, 3000, -1) is Err(_)
    assert zone.build_mesh_zone(db, 3000, dnsx.MAX_TTL_S + 1) is Err(_)

    let renewed = reg.renew_lease(db, "alpha", 19000, 50000)?
    assert renewed.expires_ms == 50000
    let revoked = reg.revoke_device(db, "beta", 4000)?
    assert !revoked.active
    let at_mid = zone.build_mesh_zone(db, 20000, 30)?
    assert zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 20000, 30)?.len() == 1
    assert zone.lookup_mesh(db, "beta.mesh.xnet", .A, 20000, 30)?.len() == 0
    assert zone.lookup_mesh(db, "txt.mesh.xnet", .Txt, 20000, 30)?.len() == 1
    let after_expiry = zone.build_mesh_zone(db, 50000, 30)?
    assert zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 50000, 30)?.len() == 0
    assert after_expiry.records.len() == 2
    assert at_mid.records.len() == 4
  }
}}

test split_dns_overlap_refusal_and_scoping { |ctx| {
  let path = fp"{ctx.temp_root}/dns.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000, null, null)?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: []))?
    let rules = [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("labs.example", [server("192.0.2.54", 53, .V4), server("2001:db8::53", 53, .V6)]),
    ]
    zone.set_split_rules(db, rules)?
    let stored = zone.split_config(db)?
    assert stored.len() == 2 and stored[0].suffix == "corp.example"
    assert zone.scope_for(db, "alpha.mesh.xnet")? is .MeshZone
    assert zone.scope_for(db, "mesh.xnet")? is .MeshZone
    assert zone.scope_for(db, "db.corp.example")? is .SplitServers(_)
    assert zone.scope_for(db, "node.labs.example")? is .SplitServers(_)
    assert zone.scope_for(db, "example.com")? is .System
    assert zone.scope_for(db, "Alpha.mesh.xnet") is Err(_)

    let zone_same = [split("mesh.xnet", [server("192.0.2.53", 53, .V4)])]
    assert zone.set_split_rules(db, zone_same) is Err(_)
    let zone_parent = [split("xnet", [server("192.0.2.53", 53, .V4)])]
    assert zone.set_split_rules(db, zone_parent) is Err(_)
    let zone_child = [split("foo.mesh.xnet", [server("192.0.2.53", 53, .V4)])]
    assert zone.set_split_rules(db, zone_child) is Err(_)
    let nested = [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("db.corp.example", [server("192.0.2.54", 53, .V4)]),
    ]
    assert zone.set_split_rules(db, nested) is Err(_)
    let duplicate = [
      split("corp.example", [server("192.0.2.53", 53, .V4)]),
      split("corp.example", [server("192.0.2.54", 53, .V4)]),
    ]
    assert zone.set_split_rules(db, duplicate) is Err(_)
    let empty_servers = [split("corp.example", [])]
    assert zone.set_split_rules(db, empty_servers) is Err(_)
    let bad_port = [split("corp.example", [server("192.0.2.53", 0, .V4)])]
    assert zone.set_split_rules(db, bad_port) is Err(_)
    let bad_suffix = [split("Corp.Example", [server("192.0.2.53", 53, .V4)])]
    assert zone.set_split_rules(db, bad_suffix) is Err(_)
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
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000, null, null)?
    let _ = enroll_named(db, "inv-b", "beta", "beta", 2000, 60000, null, null)?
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
    assert zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/33", device: "alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "Alpha")]) is Err(_)
    assert zone.set_routes(db, [rtx.Route(prefix: "10.30.0.0/16", device: "ghost")]) is Ok(_)
    let back = zone.route_config(db)?
    assert back.len() == 1 and back[0].prefix == "10.30.0.0/16"
    zone.set_routes(db, routes)?
    assert zone.route_config(db)?.len() == 2

    let later_shadow = [rtx.Route(prefix: "10.30.0.0/16", device: "alpha")]
    zone.set_routes(db, later_shadow)?
    invite(db, "inv-g", 1000, 60000)?
    let _ = enroll_named(db, "inv-g", "gamma", "gamma", 3000, 60000, "10.30.5.7", "fd00::77")?
    assert zone.route_config(db) is Err(_)
    assert zone.set_routes(db, later_shadow) is Err(_)
  }
}}

test zone_split_routes_persist_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/dns.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000, null, null)?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ]))?
    zone.set_split_rules(db, [split("corp.example", [server("192.0.2.53", 53, .V4)])])?
    zone.set_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "alpha")])?
  }
  with db = reg.open(path)? {
    let built = zone.build_mesh_zone(db, 3000, 30)?
    assert built.records.len() == 3
    let a = zone.lookup_mesh(db, "alpha.mesh.xnet", .A, 3000, 30)?
    assert a.len() == 1 and a[0].value == "100.64.0.1"
    let rules = zone.split_config(db)?
    assert rules.len() == 1 and rules[0].suffix == "corp.example"
    assert zone.scope_for(db, "service.corp.example")? is .SplitServers(_)
    let routes = zone.route_config(db)?
    assert routes.len() == 1 and routes[0].prefix == "10.20.0.0/16"
    let bad = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ])
    assert reg.set_zone(db, bad) is Err(_)
    assert must_zone(db).name == "mesh.xnet"
  }
}}
