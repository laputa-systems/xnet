##! Durable registry: transactions, persistence, constraints and fixed-seed
##! invariant sequences.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as rtx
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
  let proof = fixtures.proof(which)?
  reg.enroll_device(
    db, which, entry.device, m.control_key, m.wg_key, m.binding, proof,
    now_ms, lease_expires_ms, v4, v6,
  )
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

test fixture_vectors_verify {
  let alpha = fixtures.material("alpha")?
  assert ctl.verify_binding(alpha.control_key, "alpha", alpha.wg_key, alpha.binding)?
  let invitation = fixtures.invitation("inv-1", 1000, 60000)
  assert ctl.validate_invitation(invitation) is Ok(_)
  assert ctl.verify_enroll_proof(invitation, "alpha", alpha.control_key, fixtures.proof("inv-1")?)?
  let rotated = fixtures.material("alpha-rotated")?
  assert ctl.verify_rotation(
    alpha.control_key, "alpha", alpha.wg_key, rotated.control_key, rotated.wg_key, fixtures.rotation("alpha-1")?,
  )?
}

test enrollment_persists_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    assert reg.generation(db)? == 0
    let policy = reg.get_policy(db)?
    assert policy.rules.len() == 0
    let created = fixtures.invitation("inv-1", 1000, 60000)
    reg.create_invitation(db, created)?
    assert created.id == "inv-1" and created.used_by == null
    assert created.controller.controller == "ctrl"
    assert created.controller.ca_sha256 == fixtures.ca_sha256()
    assert created.nonce == fixtures.invite("inv-1").nonce
    let found_invitation = must_invitation(db, "inv-1")
    assert found_invitation.used_by == null
    assert found_invitation.controller == created.controller
    assert found_invitation.nonce == created.nonce
    let enrolled = enroll_using(db, "inv-1", 2000, 50000)?
    assert enrolled.device.device == "alpha" and enrolled.device.active
    assert enrolled.device.v4 == "100.64.0.1" and enrolled.device.v6 == "fd00::1"
    assert ctl.validate_device(enrolled.device) is Ok(_)
    assert enrolled.invitation.used_by == "alpha"
    assert reg.generation(db)? == 1
    assert must_invitation(db, "inv-1").used_by == "alpha"
    let lease = must_lease(db, "alpha")
    assert lease.issued_ms == 2000 and lease.expires_ms == 50000
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")?
    assert alpha.active and alpha.v4 == "100.64.0.1" and alpha.v6 == "fd00::1"
    assert ctl.validate_device(alpha) is Ok(_)
    let stored_invitation = must_invitation(db, "inv-1")
    assert stored_invitation.used_by == "alpha"
    assert stored_invitation.controller.controller == "ctrl"
    assert stored_invitation.nonce == fixtures.invite("inv-1").nonce
    assert reg.generation(db)? == 1
    assert must_lease(db, "alpha").expires_ms == 50000
    assert enroll_using(db, "inv-1", 2500, 50000) is Err(_)
    let devices = reg.list_devices(db)?
    assert devices.len() == 1
    assert reg.generation(db)? == 1
  }
}}

test invitation_one_use_expiry_and_bounds { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    issue(db, "inv-2", 1000, 2000)?
    assert enroll_using(db, "inv-2", 2000, 50000) is Err(_)
    assert must_invitation(db, "inv-2").used_by == null
    let start_devices = reg.list_devices(db)?
    assert start_devices.len() == 0 and reg.generation(db)? == 0

    let too_long = ctl.Invitation(
      id: "long", issued_ms: 0, expires_ms: ctl.MAX_INVITE_MS + 1, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    assert reg.create_invitation(db, too_long) is Err(_)
    let already_used = ctl.Invitation(
      id: "used", issued_ms: 0, expires_ms: 1000, used_by: "alpha",
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    assert reg.create_invitation(db, already_used) is Err(_)
    let backwards = ctl.Invitation(
      id: "backwards", issued_ms: 1000, expires_ms: 1000, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    assert reg.create_invitation(db, backwards) is Err(_)
    let short_nonce = ctl.Invitation(
      id: "short", issued_ms: 0, expires_ms: 1000, used_by: null,
      controller: fixtures.anchor(), nonce: bytes.zero(8)?,
    )
    assert reg.create_invitation(db, short_nonce) is Err(_)
    let long_nonce = ctl.Invitation(
      id: "long-nonce", issued_ms: 0, expires_ms: 1000, used_by: null,
      controller: fixtures.anchor(), nonce: bytes.zero(33)?,
    )
    assert reg.create_invitation(db, long_nonce) is Err(_)
    let bad_anchor = ctl.Invitation(
      id: "bad-anchor", issued_ms: 0, expires_ms: 1000, used_by: null,
      controller: ctl.TrustAnchor(
        controller: "ctrl", ca_sha256: bytes.zero(31)?,
        endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
      ),
      nonce: fixtures.invite("inv-1").nonce,
    )
    assert reg.create_invitation(db, bad_anchor) is Err(_)
    let loopback_anchor = ctl.Invitation(
      id: "loopback-anchor", issued_ms: 0, expires_ms: 1000, used_by: null,
      controller: ctl.TrustAnchor(
        controller: "ctrl", ca_sha256: fixtures.ca_sha256(),
        endpoint: ctl.Endpoint(address: "127.0.0.1", port: 443, family: .V4),
      ),
      nonce: fixtures.invite("inv-1").nonce,
    )
    assert reg.create_invitation(db, loopback_anchor) is Err(_)

    let future = ctl.Invitation(
      id: "future", issued_ms: 1000 + ctl.MAX_SKEW_MS + 1, expires_ms: 1000 + ctl.MAX_SKEW_MS + 50000,
      used_by: null, controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    reg.create_invitation(db, future)?
    assert enroll_using(db, "future", 1000, 60000) is Err(_)
    assert must_invitation(db, "future").used_by == null
    assert reg.generation(db)? == 0

    let manual = ctl.Invitation(
      id: "manual-1", issued_ms: 1000, expires_ms: 60000, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    reg.create_invitation(db, manual)?
    let alpha_material = fixtures.material("alpha")?
    assert reg.enroll_device(
      db, "manual-1", "alpha", alpha_material.control_key, alpha_material.wg_key,
      alpha_material.binding, bytes.zero(64)?, 2000, 50000,
    ) is Err(_)
    assert must_invitation(db, "manual-1").used_by == null
    assert reg.get_device(db, "alpha")? == null
    assert reg.generation(db)? == 0

    issue(db, "inv-1", 1000, 60000)?
    let first = enroll_using(db, "inv-1", 2000, 50000)?
    assert first.invitation.used_by == "alpha"
    assert reg.generation(db)? == 1
    assert enroll_using(db, "inv-1", 3000, 50000) is Err(_)
    let live_devices = reg.list_devices(db)?
    assert live_devices.len() == 1 and reg.generation(db)? == 1
    assert must_invitation(db, "inv-1").used_by == "alpha"
  }
}}

test address_allocation_conflict_and_rollback { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let alpha = enroll_using(db, "inv-1", 2000, 50000)?
    assert alpha.device.v4 == "100.64.0.1" and alpha.device.v6 == "fd00::1"
    issue(db, "inv-2", 1000, 60000)?
    assert enroll_using(db, "inv-2", 3000, 55000, "100.64.0.1", "fd00::2") is Err(_)
    assert must_invitation(db, "inv-2").used_by == null
    assert reg.generation(db)? == 1
    let after_conflict = reg.list_devices(db)?
    assert after_conflict.len() == 1
    let beta = enroll_using(db, "inv-2", 3000, 55000)?
    assert beta.device.v4 == "100.64.0.2" and beta.device.v6 == "fd00::2"
    assert reg.generation(db)? == 2

    issue(db, "inv-3", 1000, 60000)?
    assert enroll_using(db, "inv-3", 4000, 55000, null, "fd00::2") is Err(_)
    assert enroll_using(db, "inv-3", 4000, 55000, "not-an-address", null) is Err(_)
    assert enroll_using(db, "inv-3", 4000, 55000, "192.0.2.5", "fd00::3") is Err(_)
    assert enroll_using(db, "inv-3", 4000, 55000, "100.64.0.3", "fd00:0:0:0:0:0:0:3") is Err(_)
    assert enroll_using(db, "inv-3", 4000, 55000, "100.64.003.3", null) is Err(_)
    assert enroll_using(db, "inv-3", 4000, 55000, "100.64.0.3", "fdzz::3") is Err(_)
    assert must_invitation(db, "inv-3").used_by == null
    assert reg.generation(db)? == 2
    let custom = enroll_using(db, "inv-3", 4000, 55000, "100.64.7.9", "fd00::99")?
    assert custom.device.v4 == "100.64.7.9" and custom.device.v6 == "fd00::99"
    assert reg.generation(db)? == 3

    issue(db, "inv-4", 1000, 60000)?
    let alpha_material = fixtures.material("alpha")?
    assert reg.enroll_device(
      db, "inv-4", "alpha", alpha_material.control_key, alpha_material.wg_key,
      alpha_material.binding, fixtures.proof("inv-4")?, 4500, 55000,
    ) is Err(_)
    assert must_invitation(db, "inv-4").used_by == null
    assert reg.generation(db)? == 3
    let ghost_enrollment = enroll_using(db, "inv-4", 5000, 60000)?
    assert ghost_enrollment.device.device == "ghost"
    assert ghost_enrollment.device.v4 == "100.64.0.3" and ghost_enrollment.device.v6 == "fd00::3"
    assert reg.generation(db)? == 4
    let all_devices = reg.list_devices(db)?
    assert all_devices.len() == 4
    assert must_lease(db, "alpha").expires_ms == 50000
  }
}}

test database_constraints_refuse_duplicate_device_and_addresses { |ctx| {
  let path = fp"{ctx.temp_root}/constraints.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let alpha = enroll_using(db, "inv-1", 2000, 50000)?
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
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      ["clone", alpha.device.control_key, wg, binding, "100.64.0.250", "fd00::250"],
    ) is Err(_)
    assert db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 0, NULL)",
      ["clone", control, wg, binding, "100.64.0.250", "fd00::250"],
    ) is Err(_)
    assert db.execute(
      "INSERT INTO invitation (id, issued_ms, expires_ms, used_by) VALUES (?, ?, ?, NULL)",
      ["bad-window", 2000, 1000],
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
    issue(db, "inv-1", 1000, 60000)?
    let enrolled = enroll_using(db, "inv-1", 2000, 50000)?
    let original_wg = enrolled.device.wg_key
    let original_control = enrolled.device.control_key
    assert reg.rotation_proof(db, "alpha", original_control, original_wg)? == null
    let rotated_material = fixtures.material("alpha-rotated")?
    let rotation = reg.rotate_device(
      db, "alpha", rotated_material.control_key, rotated_material.wg_key, rotated_material.binding,
      fixtures.rotation("alpha-1")?, 3000,
    )?
    assert rotation.retired_wg_key == original_wg
    assert rotation.device.wg_key == rotated_material.wg_key
    assert rotation.device.control_key == rotated_material.control_key
    assert rotation.device.control_key != original_control
    assert reg.generation(db)? == 2
    let alpha = must_device(db, "alpha")
    assert alpha.wg_key == rotated_material.wg_key and alpha.active
    assert reg.rotation_proof(db, "alpha", rotated_material.control_key, rotated_material.wg_key)? == fixtures.rotation("alpha-1")?

    let original = fixtures.material("alpha")?
    assert reg.rotate_device(
      db, "alpha", original.control_key, original.wg_key, original.binding,
      fixtures.rotation("alpha-1")?, 3500,
    ) is Err(_)
    assert reg.generation(db)? == 2
    assert must_device(db, "alpha").wg_key == rotated_material.wg_key
    assert reg.rotate_device(
      db, "alpha", rotated_material.control_key, rotated_material.wg_key, rotated_material.binding,
      bytes.zero(64)?, 3600,
    ) is Err(_)
    assert reg.generation(db)? == 2

    let next_material = fixtures.material("alpha-next")?
    let second = reg.rotate_device(
      db, "alpha", next_material.control_key, next_material.wg_key, next_material.binding,
      fixtures.rotation("alpha-2")?, 4000,
    )?
    assert second.retired_wg_key == rotated_material.wg_key
    assert reg.generation(db)? == 3
    assert reg.rotation_proof(db, "alpha", next_material.control_key, next_material.wg_key)? == fixtures.rotation("alpha-2")?
    assert reg.rotate_device(db, "ghost", next_material.control_key, next_material.wg_key, next_material.binding, bytes.zero(64)?, 4100) is Err(_)
    assert reg.generation(db)? == 3
  }
  with db = reg.open(path)? {
    let next_material = fixtures.material("alpha-next")?
    let alpha = must_device(db, "alpha")
    assert alpha.wg_key == next_material.wg_key and alpha.control_key == next_material.control_key
    assert reg.generation(db)? == 3
    assert reg.rotation_proof(db, "alpha", next_material.control_key, next_material.wg_key)? == fixtures.rotation("alpha-2")?
    let revoked = reg.revoke_device(db, "alpha", 5000)?
    assert !revoked.active and revoked.revoked_at_ms == 5000
    assert reg.generation(db)? == 4
    assert reg.rotate_device(db, "alpha", next_material.control_key, next_material.wg_key, next_material.binding, bytes.zero(64)?, 5500) is Err(_)
    assert reg.generation(db)? == 4
  }
}}

test revocation_is_permanent_until_fresh_enrollment { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let alpha = enroll_using(db, "inv-1", 2000, 50000)?
    let beta = enroll_using(db, "inv-2", 2000, 50000)?
    assert alpha.device.v4 == "100.64.0.1" and beta.device.v4 == "100.64.0.2"
    let revoked = reg.revoke_device(db, "alpha", 3000)?
    assert !revoked.active and revoked.revoked_at_ms == 3000
    assert reg.generation(db)? == 3
    let again = reg.revoke_device(db, "alpha", 4000)?
    assert again.revoked_at_ms == 3000
    assert reg.generation(db)? == 3
    assert reg.rotate_device(
      db, "alpha", alpha.device.control_key, alpha.device.wg_key, alpha.device.binding,
      bytes.zero(64)?, 4500,
    ) is Err(_)
    assert reg.generation(db)? == 3
    assert enroll_using(db, "inv-1", 4800, 50000) is Err(_)
    assert reg.generation(db)? == 3

    issue(db, "inv-5", 1000, 60000)?
    let reenrolled = enroll_using(db, "inv-5", 5000, 50000)?
    assert reenrolled.device.device == "alpha"
    assert reenrolled.device.active and reenrolled.device.revoked_at_ms == null
    let rotated_material = fixtures.material("alpha-rotated")?
    assert reenrolled.device.wg_key == rotated_material.wg_key
    assert reenrolled.device.v4 == "100.64.0.3" and reenrolled.device.v6 == "fd00::3"
    assert must_invitation(db, "inv-5").used_by == "alpha"
    assert reg.generation(db)? == 4

    let second_revoke = reg.revoke_device(db, "alpha", 5500)?
    assert !second_revoke.active and reg.generation(db)? == 5
    issue(db, "inv-6", 1000, 60000)?
    let final = enroll_using(db, "inv-6", 6000, 50000)?
    assert final.device.active and final.device.device == "alpha"
    assert final.device.v4 == "100.64.0.4"
    assert reg.generation(db)? == 6
    assert must_device(db, "beta").active
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    let next_material = fixtures.material("alpha-next")?
    assert alpha.active and alpha.wg_key == next_material.wg_key
    assert must_device(db, "beta").active
    assert reg.generation(db)? == 6
    assert enroll_using(db, "inv-6", 7000, 50000) is Err(_)
    assert reg.generation(db)? == 6
  }
}}

test lease_renewal_requires_live_lease { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 20000)?
    let renewed = reg.renew_lease(db, "alpha", 10000, 40000)?
    assert renewed.issued_ms == 10000 and renewed.expires_ms == 40000
    assert reg.generation(db)? == 2
    assert reg.renew_lease(db, "alpha", 15000, 15000 + ctl.MAX_LEASE_MS + 1) is Err(_)
    assert reg.generation(db)? == 2
    assert reg.renew_lease(db, "alpha", 40000, 50000) is Err(_)
    assert reg.generation(db)? == 2
    let still = must_lease(db, "alpha")
    assert still.expires_ms == 40000
    assert reg.renew_lease(db, "ghost", 11000, 40000) is Err(_)
    assert reg.generation(db)? == 2
  }
}}

test policy_zone_split_routes_roundtrip_and_refusal { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 50000)?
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
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "100.64.0.10", ttl_s: 120),
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .Aaaa, value: "fd00::10", ttl_s: 120),
    ])
    reg.set_zone(db, zone)?
    let bad_zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "outside.example", kind: .A, value: "100.64.0.9", ttl_s: 30),
    ])
    assert reg.set_zone(db, bad_zone) is Err(_)
    let non_mesh = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .A, value: "192.0.2.10", ttl_s: 30),
    ])
    assert reg.set_zone(db, non_mesh) is Err(_)
    let non_canonical = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "host.mesh.xnet", kind: .Aaaa, value: "fd00:0:0:0:0:0:0:10", ttl_s: 30),
    ])
    assert reg.set_zone(db, non_canonical) is Err(_)
    assert must_zone(db).name == "mesh.xnet"
    assert must_zone(db).records.len() == 3

    let split = [
      dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
      dnsx.SplitRule(suffix: "labs.example", servers: [
        dnsx.Server(address: "192.0.2.54", port: 53, family: .V4),
        dnsx.Server(address: "2001:db8::53", port: 53, family: .V6),
      ]),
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
    let loopback_server = [
      dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "127.0.0.1", port: 53, family: .V4)]),
    ]
    assert reg.replace_split_rules(db, loopback_server) is Err(_)
    let kept_split = reg.list_split_rules(db)?
    assert kept_split.len() == 2 and kept_split[0].suffix == "corp.example"
    assert kept_split[1].servers.len() == 2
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
    assert reg.replace_routes(db, [rtx.Route(prefix: "0.0.0.0/0", device: "alpha")]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "::/0", device: "alpha")]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "10.20.0.0/33", device: "alpha")]) is Err(_)
    assert reg.replace_routes(db, [rtx.Route(prefix: "10.30.0.0/16", device: "ghost")]) is Err(_)
    let kept_routes = reg.list_routes(db)?
    assert kept_routes.len() == 2 and kept_routes[0].prefix == "10.20.0.0/16"
    assert reg.route_config(db)?.len() == 2
  }
  with db = reg.open(path)? {
    let stored_policy = reg.get_policy(db)?
    assert stored_policy.rules.len() == 2 and stored_policy.rules[0].id == "deny-db"
    assert must_zone(db).name == "mesh.xnet"
    assert must_zone(db).records.len() == 3
    let split = reg.list_split_rules(db)?
    assert split.len() == 2 and split[0].suffix == "corp.example"
    assert split[0].servers.len() == 1 and split[0].servers[0].address == "192.0.2.53"
    let routes = reg.list_routes(db)?
    assert routes.len() == 2 and routes[1].prefix == "fd00:2::/64"
    let devices = reg.list_devices(db)?
    assert devices.len() == 1
    let revoked = reg.revoke_device(db, "alpha", 3000)?
    assert !revoked.active
    assert reg.route_config(db) is Err(_)
  }
}}

pure next_seed(state: Int) -> Int {
  (state * 1103515245 + 12345) % 2147483648
}

test fixed_seed_registry_invariants { |ctx| {
  let path = fp"{ctx.temp_root}/registry.db"
  with db = reg.open(path)? {
    let slots = ["inv-1", "inv-2", "inv-3", "inv-4", "inv-5", "inv-6", "inv-7", "inv-8"]
    for which in slots {
      issue(db, which, 1000, 9000000)
    }
    let names = ["alpha", "beta", "gamma", "ghost"]
    var seed = 20261227
    var expected_generation = 0
    var enrollments = 0
    var step = 0
    while step < 80 {
      seed = next_seed(seed)
      let choice = seed % 8
      let now_ms = 2000 + step * 100
      let lease_expires = now_ms + 50000
      if choice == 0 {
        let extra_id = f"extra-{step}"
        let extra = ctl.Invitation(
          id: extra_id, issued_ms: 1000, expires_ms: 9000000, used_by: null,
          controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
        )
        assert reg.create_invitation(db, extra) is Ok(_)
      } else if choice == 1 or choice == 2 {
        seed = next_seed(seed)
        let which = slots[seed % 8]
        let entry = fixtures.invite(which)
        let before_used = must_invitation(db, which).used_by
        let before_gen = reg.generation(db)?
        let result = enroll_using(db, which, now_ms, lease_expires)
        let after_gen = reg.generation(db)?
        if result is Ok(_) {
          assert before_used == null and must_invitation(db, which).used_by == entry.device
          assert after_gen == before_gen + 1
          expected_generation += 1
          enrollments += 1
          let device = must_device(db, entry.device)
          assert device.active and device.revoked_at_ms == null
        } else {
          assert after_gen == before_gen
          let after_used = must_invitation(db, which).used_by
          assert after_used == before_used
        }
      } else if choice == 3 {
        seed = next_seed(seed)
        let target = names[seed % 4]
        let before_gen = reg.generation(db)?
        let prior = reg.get_device(db, target)?
        let result = reg.revoke_device(db, target, now_ms)
        let after_gen = reg.generation(db)?
        if prior == null {
          assert result is Err(_) and after_gen == before_gen
        } else {
          let before_device = must_device(db, target)
          let was_active = before_device.active
          let prior_revoked = before_device.revoked_at_ms
          assert result is Ok(_)
          if was_active {
            assert after_gen == before_gen + 1
            expected_generation += 1
            let revoked = must_device(db, target)
            assert !revoked.active and revoked.revoked_at_ms == now_ms
          } else {
            assert after_gen == before_gen
            assert (must_device(db, target).revoked_at_ms ?? -2) == (prior_revoked ?? -3)
          }
        }
      } else if choice == 4 {
        let current = reg.get_device(db, "alpha")?
        let before_gen = reg.generation(db)?
        var rotated_ok = false
        if current != null {
          let alpha = must_device(db, "alpha")
          let initial = fixtures.material("alpha")?
          let rotated = fixtures.material("alpha-rotated")?
          let next = fixtures.material("alpha-next")?
          if alpha.control_key == initial.control_key {
            rotated_ok = reg.rotate_device(
              db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding,
              fixtures.rotation("alpha-1")?, now_ms,
            ) is Ok(_)
          } else if alpha.control_key == rotated.control_key {
            rotated_ok = reg.rotate_device(
              db, "alpha", next.control_key, next.wg_key, next.binding,
              fixtures.rotation("alpha-2")?, now_ms,
            ) is Ok(_)
          } else {
            rotated_ok = reg.rotate_device(
              db, "alpha", next.control_key, next.wg_key, next.binding,
              bytes.zero(64)?, now_ms,
            ) is Ok(_)
          }
        }
        let after_gen = reg.generation(db)?
        if rotated_ok {
          assert after_gen == before_gen + 1
          expected_generation += 1
        } else {
          assert after_gen == before_gen
        }
      } else if choice == 5 {
        seed = next_seed(seed)
        let target = names[seed % 4]
        let before_gen = reg.generation(db)?
        let lease_opt = reg.get_lease(db, target)?
        let result = reg.renew_lease(db, target, now_ms, lease_expires)
        let after_gen = reg.generation(db)?
        if result is Ok(_) {
          assert lease_opt != null and after_gen == before_gen + 1
          expected_generation += 1
          assert must_lease(db, target).expires_ms == lease_expires
        } else {
          assert after_gen == before_gen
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
        let v4_ok = id.mesh_address_ok(.V4, device.v4) and id.canonical_ipv4(device.v4)? == device.v4
        let v6_ok = id.mesh_address_ok(.V6, device.v6) and id.canonical_ipv6(id.ipv6_bytes(device.v6)?)? == device.v6
        assert v4_ok and v6_ok
        let wg_text = device.wg_key.hex()
        let control_text = device.control_key.hex()
        assert !(device.v4 in seen_v4) and !(device.v6 in seen_v6)
        assert !(wg_text in seen_wg) and !(control_text in seen_control)
        seen_v4[device.v4] = true
        seen_v6[device.v6] = true
        seen_wg[wg_text] = true
        seen_control[control_text] = true
        assert device.active == (device.revoked_at_ms == null)
        assert ctl.validate_device(device) is Ok(_)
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

test replace_dns_is_atomic_and_refuses_overlap { |ctx| {
  let path = fp"{ctx.temp_root}/dns-atomic.db"
  with db = reg.open(path)? {
    let zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "v1", ttl_s: 30),
    ])
    let split = [dnsx.SplitRule(suffix: "corp.example", servers: [
      dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    ])]
    reg.replace_dns(db, zone, split)?
    assert must_zone(db).records.len() == 1
    let stored_split = reg.list_split_rules(db)?
    assert stored_split.len() == 1 and stored_split[0].suffix == "corp.example"

    let updated = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "v2", ttl_s: 60),
    ])
    reg.replace_dns(db, updated, [])?
    assert must_zone(db).records.len() == 1 and must_zone(db).records[0].value == "v2"
    assert reg.list_split_rules(db)?.len() == 0

    let overlapping = [dnsx.SplitRule(suffix: "mesh.xnet", servers: [
      dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    ])]
    assert reg.replace_dns(db, updated, overlapping) is Err(_)
    assert must_zone(db).records[0].value == "v2"
    assert reg.list_split_rules(db)?.len() == 0
  }
}}

test enrollment_refuses_at_active_device_cap { |ctx| {
  let path = fp"{ctx.temp_root}/cap.db"
  with db = reg.open(path)? {
    issue(db, "inv-2", 1000, 9000000)?
    db.begin(.Immediate)?
    let _ = db.execute(
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 4096) INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) SELECT 'fake' || x, substr(printf('%032d', x), 1, 32), substr(printf('w%031d', x), 1, 32), substr(printf('%064d', x), 1, 64), '100.64.' || (x / 256) || '.' || (x % 256), 'fd00::' || printf('%x', x), 1, NULL FROM n",
      [],
    )?
    db.commit()?
    let before = reg.generation(db)?
    assert enroll_using(db, "inv-2", 2000, 50000) is Err(_)
    assert reg.generation(db)? == before
    assert must_invitation(db, "inv-2").used_by == null
  }
}}

test legacy_registry_migrates_rotation_proof_and_served_map { |ctx| {
  let path = fp"{ctx.temp_root}/legacy.db"
  let alpha = fixtures.material("alpha")?
  let rotated = fixtures.material("alpha-rotated")?
  let steps = reg.migration_steps()
  assert steps.len() == 4
  with db = sqlite.open(path)? {
    sqlite.migrate(db, [steps[0], steps[1]])?
    let _ = db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      ["alpha", rotated.control_key, rotated.wg_key, rotated.binding, "100.64.0.1", "fd00::1"],
    )?
    let _ = db.execute(
      "INSERT INTO retired_control (control_key, device, retired_at_ms) VALUES (?, ?, ?)",
      [alpha.control_key, "alpha", 3000],
    )?
    let _ = db.execute(
      "INSERT INTO retired_key (wg_key, device, retired_at_ms) VALUES (?, ?, ?)",
      [alpha.wg_key, "alpha", 3000],
    )?
    let _ = db.execute(
      "INSERT INTO rotation_proof (device, control_key, wg_key, proof, applied_at_ms) VALUES (?, ?, ?, ?, ?)",
      ["alpha", rotated.control_key, rotated.wg_key, fixtures.rotation("alpha-1")?, 3000],
    )?
  }
  with db = reg.open(path)? {
    assert reg.rotation_proof(db, "alpha", rotated.control_key, rotated.wg_key)? == fixtures.rotation("alpha-1")?
    let chain_opt = reg.rotation_chain(db, "alpha", alpha.control_key, alpha.wg_key, rotated.control_key, rotated.wg_key)?
    guard let chain = chain_opt else { fail "missing migrated rotation chain" }
    assert chain.len() == 1
    assert chain[0].old_control_key == alpha.control_key and chain[0].old_wg_key == alpha.wg_key
    assert chain[0].old_binding == bytes.zero(64)?
    assert chain[0].control_key == rotated.control_key and chain[0].wg_key == rotated.wg_key
    assert reg.load_served_map(db, "alpha", 1)? == null
  }
}}
