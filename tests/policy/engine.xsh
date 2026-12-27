##! Policy engine: default deny, first-match order, spoof refusal, expiry and
##! revocation against the durable registry.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use policy.engine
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

proc must_device(db: SqliteDb, name: Str) -> Result[ctl.Device, Error] {
  let found = reg.get_device(db, name)?
  guard let device = found else { return Err(xerr.XnetError.Invalid(f"missing device {name}")) }
  Ok(device)
}

proc rule(
  id: Str,
  sources: List[Str],
  destinations: List[Str],
  protocol: pol.Protocol,
  ports: List[pol.PortRange],
  action: pol.Action,
) -> pol.Rule {
  pol.Rule(id:, sources:, destinations:, protocol:, ports:, action:)
}

proc request(
  src_device: Str,
  src_addr: Str,
  dst_device: Str,
  dst_addr: Str,
  protocol: pol.Protocol,
  dst_port: Int,
) -> pol.Request {
  pol.Request(src_device:, src_addr:, dst_device:, dst_addr:, protocol:, dst_port:)
}

proc allow_all() -> pol.Policy {
  pol.Policy(rules: [rule("all", ["*"], ["*"], .All, [], .Accept)])
}

test default_deny_and_deterministic_first_match { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000)?
    let _ = enroll_named(db, "inv-b", "beta", "beta", 2000, 60000)?
    assert reg.set_policy(db, pol.Policy(rules: [])) is Ok(_)
    let any = request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 80)
    assert engine.evaluate(db, any, 3000)? == .Deny

    let ordered = pol.Policy(rules: [
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
      rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
    ])
    reg.set_policy(db, ordered)?
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 5432), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 443), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 22), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Udp, 80), 3000)? == .Deny
    assert engine.evaluate(db, request("beta", "100.64.0.2", "alpha", "100.64.0.1", .Tcp, 80), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", "fd00::1", "beta", "fd00::2", .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 70000), 3000) is Err(_)

    let reordered = pol.Policy(rules: [
      rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    ])
    assert engine.evaluate_policy(
      db, reordered, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 5432), 3000,
    )? == .Deny
    let allow_first = pol.Policy(rules: [
      rule("allow-all", ["alpha"], ["beta"], .All, [], .Accept),
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    ])
    assert engine.evaluate_policy(
      db, allow_first, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 5432), 3000,
    )? == .Accept
  }
}}

test source_spoof_and_unbound_addresses_refused { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000)?
    let _ = enroll_named(db, "inv-b", "beta", "beta", 2000, 60000)?
    reg.set_policy(db, allow_all())?
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", "fd00::1", "beta", "fd00::2", .Tcp, 80), 3000)? == .Accept

    assert engine.evaluate(db, request("alpha", "100.64.0.2", "beta", "100.64.0.2", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "fd00::2", "beta", "fd00::2", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "beta", "100.64.0.1", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "fd00::1", "beta", "fd00::1", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("ghost", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "100.64.0.1", "ghost", "100.64.0.2", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "100.64.0.9", "beta", "100.64.0.2", .Tcp, 80), 3000) is Err(_)
  }
}}

test revoked_and_lease_expired_devices_denied { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    invite(db, "inv-b", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 20000)?
    let _ = enroll_named(db, "inv-b", "beta", "beta", 2000, 60000)?
    reg.set_policy(db, allow_all())?
    let alpha_to_beta = request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 80)
    let beta_to_alpha = request("beta", "100.64.0.2", "alpha", "100.64.0.1", .Tcp, 80)
    assert engine.evaluate(db, alpha_to_beta, 5000)? == .Accept
    assert engine.evaluate(db, beta_to_alpha, 19999)? == .Accept
    assert engine.evaluate(db, beta_to_alpha, 20000) is Err(_)
    assert engine.evaluate(db, alpha_to_beta, 20000) is Err(_)

    let renewed = reg.renew_lease(db, "alpha", 19000, 50000)?
    assert renewed.expires_ms == 50000
    assert engine.evaluate(db, beta_to_alpha, 20000)? == .Accept
    assert engine.evaluate(db, alpha_to_beta, 49999)? == .Accept
    assert engine.evaluate(db, alpha_to_beta, 50000) is Err(_)

    let revoked = reg.revoke_device(db, "beta", 25000)?
    assert !revoked.active
    assert engine.evaluate(db, alpha_to_beta, 30000) is Err(_)
    assert engine.evaluate(db, beta_to_alpha, 30000) is Err(_)
    let addresses = engine.device_addresses(db, 30000)?
    assert addresses.len() == 2
    assert !addresses[0].active or !addresses[1].active
  }
  with db = reg.open(path)? {
    let alpha_to_beta = request("alpha", "100.64.0.1", "beta", "100.64.0.2", .Tcp, 100)
    assert engine.evaluate(db, alpha_to_beta, 25000) is Err(_)
    let stored = reg.get_policy(db)?
    assert stored.rules.len() == 1
  }
}}

test stored_policy_persists_and_validates { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    invite(db, "inv-a", 1000, 60000)?
    let _ = enroll_named(db, "inv-a", "alpha", "alpha", 2000, 60000)?
    let duplicate = pol.Policy(rules: [
      rule("same", ["alpha"], ["*"], .Tcp, [], .Accept),
      rule("same", ["*"], ["alpha"], .Tcp, [], .Deny),
    ])
    assert reg.set_policy(db, duplicate) is Err(_)
    let bad_range = pol.Policy(rules: [
      rule("bad", ["alpha"], ["*"], .Tcp, [pol.PortRange(first: 30, last: 20)], .Accept),
    ])
    assert reg.set_policy(db, bad_range) is Err(_)
    let stored_empty = reg.get_policy(db)?
    assert stored_empty.rules.len() == 0

    let policy = pol.Policy(rules: [
      rule("deny-db", ["alpha"], ["*"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
      rule("allow-udp", ["alpha", "beta"], ["*"], .Udp, [], .Accept),
    ])
    reg.set_policy(db, policy)?
  }
  with db = reg.open(path)? {
    let stored = reg.get_policy(db)?
    assert stored.rules.len() == 2
    assert stored.rules[0].id == "deny-db" and stored.rules[0].action == .Deny
    assert stored.rules[0].ports.len() == 1 and stored.rules[0].ports[0].first == 5432
    assert stored.rules[1].id == "allow-udp" and stored.rules[1].sources.len() == 2
    assert stored.rules[1].ports.len() == 0
    let alpha = must_device(db, "alpha")
    assert engine.evaluate(db, request("alpha", alpha.v4, "alpha", alpha.v4, .Tcp, 5432), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v4, "alpha", alpha.v4, .Udp, 53), 3000)? == .Accept
  }
}}
