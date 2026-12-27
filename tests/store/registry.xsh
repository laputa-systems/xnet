##! Durable registry: transactions, persistence, constraints and fixed-seed
##! invariant sequences.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as rtx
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
    "alpha-rotated" => Vector(
      public: "WjQoj2fd2Lfxolcjg//02LoHojUnZSD9EzPPUmk4t2Y=",
      wg: "7vUqOwbKOAp8Lv/MhGP2a23GSFoBdDjbsNfTgN0QkU4=",
      sig: "ibIv2qdHYMyxz2E5tziOqhYcQLhblUhA2Fi5EoNPi2PvNaOFol3+R6L78K8spodMphl3K2cKNTLAP7jNjiLbCQ==",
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
    "ghost" => Vector(
      public: "NKyEHtxnWXIZM5ivxq8OCdFpHSbLHLxmS8AyKl8Ow0Y=",
      wg: "fb6j1KaJxd580ZIN43lAUny9Ql5dS7mJeqxxlNPlSss=",
      sig: "kELRxx8yUjahiBIo+G8PQJCWn7hNhPLD8NCsWM4L3q+FSv0rWe0tPCW5QSb/BLAVPR4OuoM2VwXHo5GlHQ2zAA==",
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

proc must_invitation(db: SqliteDb, id: Str) -> Result[ctl.Invitation, Error] {
  let found = reg.get_invitation(db, id)?
  guard let invitation = found else { return Err(xerr.XnetError.Invalid(f"missing invitation {id}")) }
  Ok(invitation)
}

proc must_device(db: SqliteDb, name: Str) -> Result[ctl.Device, Error] {
  let found = reg.get_device(db, name)?
  guard let device = found else { return Err(xerr.XnetError.Invalid(f"missing device {name}")) }
  Ok(device)
}

proc must_lease(db: SqliteDb, name: Str) -> Result[reg.Lease, Error] {
  let found = reg.get_lease(db, name)?
  guard let lease = found else { return Err(xerr.XnetError.Invalid(f"missing lease {name}")) }
  Ok(lease)
}

proc must_zone(db: SqliteDb) -> Result[dnsx.Zone, Error] {
  let found = reg.get_zone(db)?
  guard let zone = found else { return Err(xerr.XnetError.Invalid("missing zone")) }
  Ok(zone)
}

proc enroll_named(
  db: SqliteDb,
  invitation_id: Str,
  name: Str,
  label: Str,
  now_ms: Int,
  lease_expires_ms: Int,
) -> Result[ctl.Enrollment, Error] {
  let m = material(label)?
  reg.enroll_device(db, invitation_id, name, m.control_key, m.wg_key, m.binding, now_ms, lease_expires_ms)
}

proc enroll_requested(
  db: SqliteDb,
  invitation_id: Str,
  name: Str,
  label: Str,
  v4: Str?,
  v6: Str?,
  now_ms: Int,
  lease_expires_ms: Int,
) -> Result[ctl.Enrollment, Error] {
  let m = material(label)?
  reg.enroll_device(
    db, invitation_id, name, m.control_key, m.wg_key, m.binding,
    now_ms, lease_expires_ms, v4, v6,
  )
}

test enrollment_persists_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    assert reg.generation(db)? == 0
    let policy = reg.get_policy(db)?
    assert policy.rules.len() == 0
    invite(db, "inv-1", 1000, 60000)?
    assert must_invitation(db, "inv-1").used_by == null
    let enrolled = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 50000)?
    assert enrolled.device.device == "alpha" and enrolled.device.active
    assert enrolled.device.v4 == "100.64.0.1" and enrolled.device.v6 == "fd00::1"
    assert enrolled.invitation.used_by == "alpha"
    assert reg.generation(db)? == 1
    assert must_invitation(db, "inv-1").used_by == "alpha"
    let lease = must_lease(db, "alpha")
    assert lease.issued_ms == 2000 and lease.expires_ms == 50000
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    assert alpha.active and alpha.v4 == "100.64.0.1" and alpha.v6 == "fd00::1"
    assert must_invitation(db, "inv-1").used_by == "alpha"
    assert reg.generation(db)? == 1
    assert must_lease(db, "alpha").expires_ms == 50000
    assert enroll_named(db, "inv-1", "beta", "beta", 2500, 50000) is Err(_)
    let devices = reg.list_devices(db)?
    assert devices.len() == 1
    assert reg.generation(db)? == 1
  }
}}

test invitation_one_use_expiry_and_bounds { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "expired", 1000, 2000)?
    assert enroll_named(db, "expired", "alpha", "alpha", 2000, 50000) is Err(_)
    assert must_invitation(db, "expired").used_by == null
    let devices = reg.list_devices(db)?
    assert devices.len() == 0 and reg.generation(db)? == 0

    let too_long = ctl.Invitation(id: "long", issued_ms: 0, expires_ms: ctl.MAX_LEASE_MS + 1, used_by: null)
    assert reg.create_invitation(db, too_long) is Err(_)
    let already_used = ctl.Invitation(id: "used", issued_ms: 0, expires_ms: 1000, used_by: "alpha")
    assert reg.create_invitation(db, already_used) is Err(_)
    let backwards = ctl.Invitation(id: "backwards", issued_ms: 1000, expires_ms: 1000, used_by: null)
    assert reg.create_invitation(db, backwards) is Err(_)
    invite(db, "live", 1000, 60000)?
    assert invite(db, "live", 1000, 60000) is Err(_)

    let future = ctl.Invitation(
      id: "future", issued_ms: 1000 + ctl.MAX_SKEW_MS + 1, expires_ms: 1000 + ctl.MAX_SKEW_MS + 50000,
      used_by: null,
    )
    reg.create_invitation(db, future)?
    assert enroll_named(db, "future", "alpha", "alpha", 1000, 60000) is Err(_)
    assert must_invitation(db, "future").used_by == null
    assert reg.generation(db)? == 0

    let first = enroll_named(db, "live", "alpha", "alpha", 2000, 50000)?
    assert first.invitation.used_by == "alpha"
    assert reg.generation(db)? == 1
    assert enroll_named(db, "live", "beta", "beta", 3000, 50000) is Err(_)
    let live_devices = reg.list_devices(db)?
    assert live_devices.len() == 1 and reg.generation(db)? == 1
  }
}}

test address_allocation_conflict_and_rollback { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "inv-1", 1000, 60000)?
    let alpha = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 50000)?
    assert alpha.device.v4 == "100.64.0.1" and alpha.device.v6 == "fd00::1"
    invite(db, "inv-2", 1000, 60000)?
    assert enroll_requested(db, "inv-2", "beta", "beta", "100.64.0.1", "fd00::2", 3000, 55000) is Err(_)
    assert must_invitation(db, "inv-2").used_by == null
    assert reg.generation(db)? == 1
    let after_conflict = reg.list_devices(db)?
    assert after_conflict.len() == 1
    let beta = enroll_named(db, "inv-2", "beta", "beta", 3000, 55000)?
    assert beta.device.v4 == "100.64.0.2" and beta.device.v6 == "fd00::2"
    assert reg.generation(db)? == 2

    invite(db, "inv-3", 1000, 60000)?
    assert enroll_requested(db, "inv-3", "gamma", "gamma", null, "fd00::2", 4000, 55000) is Err(_)
    assert enroll_requested(db, "inv-3", "gamma", "gamma", "not-an-address", null, 4000, 55000) is Err(_)
    assert enroll_requested(db, "inv-3", "gamma", "gamma", "100.64.0.3", "fdzz::3", 4000, 55000) is Err(_)
    assert must_invitation(db, "inv-3").used_by == null
    assert reg.generation(db)? == 2
    let custom = enroll_requested(db, "inv-3", "gamma", "gamma", "100.64.7.9", "fd00::99", 4000, 55000)?
    assert custom.device.v4 == "100.64.7.9" and custom.device.v6 == "fd00::99"
    assert reg.generation(db)? == 3

    invite(db, "inv-4", 1000, 60000)?
    assert enroll_named(db, "inv-4", "alpha", "alpha-rotated", 5000, 60000) is Err(_)
    assert must_invitation(db, "inv-4").used_by == null
    let devices = reg.list_devices(db)?
    assert devices.len() == 3 and reg.generation(db)? == 3
    invite(db, "inv-5", 1000, 60000)?
    assert enroll_named(db, "inv-5", "ghost", "alpha-rotated", 5000, 60000) is Err(_)
    assert must_invitation(db, "inv-5").used_by == null
    assert reg.generation(db)? == 3
    let ghost = enroll_named(db, "inv-5", "ghost", "ghost", 5000, 60000)?
    assert ghost.device.device == "ghost"
  }
}}

test database_constraints_refuse_duplicate_device_and_addresses { |ctx| {
  let path = fp"{ctx.temp_root}/constraints.db"
  with db = reg.open(path)? {
    invite(db, "inv-1", 1000, 60000)?
    let alpha = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 50000)?
    let control = bytes.from_text("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")?
    let wg = bytes.from_text("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")?
    let binding = bytes.zero(64)?
    assert db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      ["clone", control, wg, binding, alpha.device.v4, "fd00::250"],
    ) is Err(_)
    assert db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      ["clone", control, wg, binding, "100.64.0.250", alpha.device.v6],
    ) is Err(_)
    assert db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      ["alpha", control, wg, binding, "100.64.0.250", "fd00::250"],
    ) is Err(_)
    assert db.execute(
      "UPDATE lease SET expires_ms = issued_ms + ? WHERE device = ?",
      [ctl.MAX_LEASE_MS + 1, "alpha"],
    ) is Err(_)
    assert db.execute(
      "UPDATE device SET active = 0 WHERE device = ?", ["alpha"],
    ) is Err(_)
    let devices = reg.list_devices(db)?
    assert devices.len() == 1 and reg.generation(db)? == 1
  }
}}

test rotation_persists_retires_key_and_refuses_reuse { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "inv-1", 1000, 60000)?
    let enrolled = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 50000)?
    let original_wg = enrolled.device.wg_key
    let original_control = enrolled.device.control_key
    let rotated_material = material("alpha-rotated")?
    let rotation = reg.rotate_device(
      db, "alpha", rotated_material.control_key, rotated_material.wg_key, rotated_material.binding, 3000,
    )?
    assert rotation.retired_wg_key == original_wg
    assert rotation.device.wg_key == rotated_material.wg_key
    assert rotation.device.control_key == rotated_material.control_key
    assert rotation.device.control_key != original_control
    assert reg.generation(db)? == 2
    let alpha = must_device(db, "alpha")
    assert alpha.wg_key == rotated_material.wg_key and alpha.active

    let original = material("alpha")?
    assert reg.rotate_device(db, "alpha", original.control_key, original.wg_key, original.binding, 4000) is Err(_)
    assert reg.generation(db)? == 2
    assert must_device(db, "alpha").wg_key == rotated_material.wg_key
    assert reg.rotate_device(db, "ghost", original.control_key, original.wg_key, original.binding, 4000) is Err(_)
    assert reg.generation(db)? == 2
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    let rotated_material = material("alpha-rotated")?
    assert alpha.wg_key == rotated_material.wg_key and alpha.control_key == rotated_material.control_key
    let original = material("alpha")?
    assert reg.rotate_device(db, "alpha", original.control_key, original.wg_key, original.binding, 4500) is Err(_)
    assert reg.generation(db)? == 2
    let revoked = reg.revoke_device(db, "alpha", 5000)?
    assert !revoked.active and revoked.revoked_at_ms == 5000
    assert reg.generation(db)? == 3
    assert reg.rotate_device(db, "alpha", original.control_key, original.wg_key, original.binding, 5500) is Err(_)
    assert reg.generation(db)? == 3
  }
}}

test revocation_is_permanent_until_fresh_enrollment { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let alpha = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 50000)?
    let beta = enroll_named(db, "inv-b", "beta", "beta", 2000, 50000)?
    assert alpha.device.v4 == "100.64.0.1" and beta.device.v4 == "100.64.0.2"
    let revoked = reg.revoke_device(db, "alpha", 3000)?
    assert !revoked.active and revoked.revoked_at_ms == 3000
    assert reg.generation(db)? == 3
    let again = reg.revoke_device(db, "alpha", 4000)?
    assert again.revoked_at_ms == 3000
    assert reg.generation(db)? == 3
    assert reg.rotate_device(db, "alpha", alpha.device.control_key, alpha.device.wg_key, alpha.device.binding, 4500) is Err(_)
    assert reg.generation(db)? == 3

    invite(db, "inv-re", 1000, 60000)?
    assert enroll_named(db, "inv-re", "alpha", "alpha", 5000, 50000) is Err(_)
    assert must_invitation(db, "inv-re").used_by == null
    assert !must_device(db, "alpha").active
    assert reg.generation(db)? == 3

    assert enroll_named(db, "inv-a", "alpha", "alpha-rotated", 5000, 50000) is Err(_)
    assert !must_device(db, "alpha").active
    assert reg.generation(db)? == 3

    let reenrolled = enroll_named(db, "inv-re", "alpha", "alpha-rotated", 6000, 50000)?
    assert reenrolled.device.active and reenrolled.device.revoked_at_ms == null
    assert reenrolled.device.v4 == "100.64.0.3" and reenrolled.device.v6 == "fd00::3"
    assert must_invitation(db, "inv-re").used_by == "alpha"
    assert reg.generation(db)? == 4
    assert must_device(db, "beta").active
    let original = material("alpha")?
    assert reg.rotate_device(db, "alpha", original.control_key, original.wg_key, original.binding, 7000) is Err(_)
    assert reg.generation(db)? == 4
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    let rotated_material = material("alpha-rotated")?
    assert alpha.active and alpha.wg_key == rotated_material.wg_key
    assert must_device(db, "beta").active
    assert reg.generation(db)? == 4
  }
}}

test lease_renewal_requires_live_lease { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "inv-1", 1000, 60000)?
    let _ = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 20000)?
    let renewed = reg.renew_lease(db, "alpha", 10000, 40000)?
    assert renewed.issued_ms == 10000 and renewed.expires_ms == 40000
    assert reg.generation(db)? == 2
    assert reg.renew_lease(db, "alpha", 15000, 15000 + ctl.MAX_LEASE_MS + 1) is Err(_)
    assert reg.generation(db)? == 2
    assert reg.renew_lease(db, "alpha", 40000, 50000) is Err(_)
    assert reg.generation(db)? == 2
    let still = must_lease(db, "alpha")
    assert still.expires_ms == 40000
  }
}}

test policy_zone_split_routes_roundtrip_and_refusal { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    invite(db, "inv-1", 1000, 60000)?
    let _ = enroll_named(db, "inv-1", "alpha", "alpha", 2000, 50000)?
    let policy = pol.Policy(rules: [
      pol.Rule(
        id: "deny-db", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
        ports: [pol.PortRange(first: 5432, last: 5432)], action: .Deny,
      ),
      pol.Rule(
        id: "allow-all", sources: ["alpha", "beta"], destinations: ["*"], protocol: .Tcp,
        ports: [], action: .Accept,
      ),
    ])
    reg.set_policy(db, policy)?
    let duplicate = pol.Policy(rules: [
      pol.Rule(id: "same", sources: ["alpha"], destinations: ["beta"], protocol: .All, ports: [], action: .Accept),
      pol.Rule(id: "same", sources: ["beta"], destinations: ["alpha"], protocol: .All, ports: [], action: .Deny),
    ])
    assert reg.set_policy(db, duplicate) is Err(_)
    let stored_policy = reg.get_policy(db)?
    assert stored_policy.rules.len() == 2
    assert stored_policy.rules[0].id == "deny-db" and stored_policy.rules[0].action == .Deny
    assert stored_policy.rules[1].ports.len() == 0 and stored_policy.rules[1].sources.len() == 2

    let zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ])
    reg.set_zone(db, zone)?
    let bad_zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "outside.example", kind: .A, value: "100.64.0.9", ttl_s: 30),
    ])
    assert reg.set_zone(db, bad_zone) is Err(_)
    assert must_zone(db).name == "mesh.xnet"

    let split = [
      dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    ]
    reg.replace_split_rules(db, split)?
    let overlap = [
      dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
      dnsx.SplitRule(suffix: "db.corp.example", servers: [dnsx.Server(address: "192.0.2.54", port: 53, family: .V4)]),
    ]
    assert reg.replace_split_rules(db, overlap) is Err(_)
    let zone_clash = [
      dnsx.SplitRule(suffix: "mesh.xnet", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    ]
    assert reg.replace_split_rules(db, zone_clash) is Err(_)
    let kept_split = reg.list_split_rules(db)?
    assert kept_split.len() == 1 and kept_split[0].suffix == "corp.example"
    assert reg.set_zone(db, dnsx.Zone(name: "corp.example", records: [])) is Err(_)
    assert must_zone(db).name == "mesh.xnet"

    let routes = [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "fd00:2::/64", device: "alpha"),
    ]
    reg.replace_routes(db, routes)?
    assert reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"), rtx.Route(prefix: "10.20.5.0/24", device: "alpha"),
    ]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "100.64.0.0/16", device: "alpha")]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "fd00::/64", device: "alpha")]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "10.20.0.0/33", device: "alpha")]) is Err(_)
    let kept_routes = reg.list_routes(db)?
    assert kept_routes.len() == 2 and kept_routes[0].prefix == "10.20.0.0/16"
  }
  with db = reg.open(path)? {
    let stored_policy = reg.get_policy(db)?
    assert stored_policy.rules.len() == 2 and stored_policy.rules[0].id == "deny-db"
    assert must_zone(db).name == "mesh.xnet"
    let split = reg.list_split_rules(db)?
    assert split.len() == 1 and split[0].suffix == "corp.example"
    assert split[0].servers.len() == 1 and split[0].servers[0].address == "192.0.2.53"
    let routes = reg.list_routes(db)?
    assert routes.len() == 2 and routes[1].prefix == "fd00:2::/64"
    let devices = reg.list_devices(db)?
    assert devices.len() == 1
  }
}}

pure next_seed(state: Int) -> Int {
  (state * 1103515245 + 12345) % 2147483648
}

test fixed_seed_registry_invariants { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    for index in range(12) {
      invite(db, f"inv-{index}", 1000, 9000000)?
    }
    let names = ["alpha", "beta", "gamma", "ghost"]
    var seed = 20261227
    var expected_generation = 0
    var enrollments = 0
    var step = 0
    while step < 80 {
      seed = next_seed(seed)
      let choice = seed % 7
      let now_ms = 2000 + step * 100
      let lease_expires = now_ms + 50000
      if choice == 0 {
        let next_id = f"extra-{step}"
        let created = invite(db, next_id, 1000, 9000000)
        assert created is Ok(_)
      } else if choice == 1 or choice == 2 {
        seed = next_seed(seed)
        let target = names[seed % 4]
        seed = next_seed(seed)
        let invitation_id = f"inv-{seed % 12}"
        let before_used = must_invitation(db, invitation_id).used_by
        let label = if target == "alpha" and seed % 2 == 0 { "alpha-rotated" } else { target }
        let before_gen = reg.generation(db)?
        let result = enroll_named(db, invitation_id, target, label, now_ms, lease_expires)
        let after_gen = reg.generation(db)?
        if result is Ok(_) {
          let after_used = must_invitation(db, invitation_id).used_by
          assert before_used == null and after_used == target
          assert after_gen == before_gen + 1
          expected_generation += 1
          enrollments += 1
          let enrolled = must_device(db, target)
          assert enrolled.active and enrolled.revoked_at_ms == null
        } else {
          assert after_gen == before_gen, f"enroll failure bumped generation step={step} choice={choice} target={target}"
          assert must_invitation(db, invitation_id).used_by == before_used
        }
      } else if choice == 3 {
        seed = next_seed(seed)
        let target = names[seed % 4]
        let before = reg.get_device(db, target)?
        let before_gen = reg.generation(db)?
        let prior_active = if before == null { false } else { must_device(db, target)?.active }
        let prior_revoked = if before == null { 0 } else { must_device(db, target)?.revoked_at_ms ?? -1 }
        let result = reg.revoke_device(db, target, now_ms)
        let after_gen = reg.generation(db)?
        if before == null {
          assert result is Err(_) and after_gen == before_gen
        } else {
          assert result is Ok(_)
          if prior_active {
            assert after_gen == before_gen + 1
            expected_generation += 1
            let revoked = must_device(db, target)
            assert !revoked.active and revoked.revoked_at_ms == now_ms
          } else {
            assert after_gen == before_gen, f"idempotent revoke bumped generation step={step} choice={choice} target={target}"
            assert (must_device(db, target)?.revoked_at_ms ?? -2) == prior_revoked
          }
        }
      } else if choice == 4 {
        let before_gen = reg.generation(db)?
        let rotated = material("alpha-rotated")?
        let result = reg.rotate_device(
          db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, now_ms,
        )
        let after_gen = reg.generation(db)?
        if result is Ok(_) {
          assert after_gen == before_gen + 1
          expected_generation += 1
        } else {
          assert after_gen == before_gen, f"rotate failure bumped generation step={step} choice={choice}"
        }
      } else if choice == 5 {
        seed = next_seed(seed)
        let target = names[seed % 4]
        let before_gen = reg.generation(db)?
        let lease_opt = reg.get_lease(db, target)?
        let result = reg.renew_lease(db, target, now_ms, lease_expires)
        let after_gen = reg.generation(db)?
        if result is Ok(_) {
          assert after_gen == before_gen + 1
          expected_generation += 1
          assert must_lease(db, target).expires_ms == lease_expires
        } else {
          assert after_gen == before_gen, f"renew failure bumped generation step={step} choice={choice} target={target}"
        }
      } else {
        let before_gen = reg.generation(db)?
        let all = reg.device_leases(db)?
        let listed = reg.list_devices(db)?
        assert all.len() == listed.len()
        assert reg.generation(db)? == before_gen
      }
      let devices = reg.list_devices(db)?
      var seen_v4: Map[Bool] = {}
      var seen_v6: Map[Bool] = {}
      var seen_wg: Map[Bool] = {}
      var seen_control: Map[Bool] = {}
      for device in devices {
        let wg_text = device.wg_key.hex()
        let control_text = device.control_key.hex()
        assert !(device.v4 in seen_v4) and !(device.v6 in seen_v6)
        assert !(wg_text in seen_wg) and !(control_text in seen_control)
        seen_v4[device.v4] = true
        seen_v6[device.v6] = true
        seen_wg[wg_text] = true
        seen_control[control_text] = true
        assert device.active == (device.revoked_at_ms == null)
        let lease = must_lease(db, device.device)
        assert lease.expires_ms > lease.issued_ms
        assert lease.expires_ms - lease.issued_ms <= ctl.MAX_LEASE_MS
      }
      let invitations = reg.list_invitations(db)?
      var used_count = 0
      for invitation in invitations {
        if invitation.used_by != null {
          used_count += 1
          let _ = must_device(db, invitation.used_by)?
        }
      }
      assert used_count == enrollments
      assert reg.generation(db)? == expected_generation
      step += 1
    }
    assert expected_generation >= 1 and enrollments >= 1
  }
}}
