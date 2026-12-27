##! Policy engine: default deny, first-match order, authenticated peer binding,
##! spoof refusal, expiry and revocation against the durable registry.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use fixtures
use policy.engine
use sqlite
use store.registry as reg

proc issue(db: SqliteDb, which: Str, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  let invitation = fixtures.invitation(which, issued_ms, expires_ms)
  reg.create_invitation(db, invitation)
}

proc enroll_using(db: SqliteDb, which: Str, now_ms: Int, lease_expires_ms: Int) -> Result[ctl.Enrollment, Error] {
  let entry = fixtures.invite(which)
  let m = fixtures.material(entry.vector)?
  reg.enroll_device(
    db, which, entry.device, m.control_key, m.wg_key, m.binding, fixtures.proof(which)?,
    now_ms, lease_expires_ms,
  )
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
  peer: Str,
  src_addr: Str,
  dst_addr: Str,
  protocol: pol.Protocol,
  dst_port: Int,
) -> pol.Request {
  pol.Request(peer:, src_addr:, dst_addr:, protocol:, dst_port:)
}

proc allow_all() -> pol.Policy {
  pol.Policy(rules: [rule("all", ["*"], ["*"], .All, [], .Accept)])
}

test default_deny_and_deterministic_first_match { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    let _ = enroll_using(db, "inv-2", 2000, 62000)?
    let alpha = must_device(db, "alpha")
    let beta = must_device(db, "beta")
    reg.set_policy(db, pol.Policy(rules: []))?
    let any = request("alpha", alpha.v4, beta.v4, .Tcp, 80)
    assert engine.evaluate(db, any, 3000)? == .Deny

    let ordered = pol.Policy(rules: [
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
      rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
    ])
    reg.set_policy(db, ordered)?
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 5432), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 443), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 22), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Udp, 80), 3000)? == .Deny
    assert engine.evaluate(db, request("beta", beta.v4, alpha.v4, .Tcp, 80), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v6, beta.v6, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v6, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 0), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 70000), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .All, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("Alpha", alpha.v4, beta.v4, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "100.64.0.01", beta.v4, .Tcp, 80), 3000) is Err(_)

    let reordered = pol.Policy(rules: [
      rule("allow-web", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 80, last: 443)], .Accept),
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    ])
    assert engine.evaluate_policy(
      db, reordered, request("alpha", alpha.v4, beta.v4, .Tcp, 5432), 3000,
    )? == .Deny
    let allow_first = pol.Policy(rules: [
      rule("allow-all", ["alpha"], ["beta"], .All, [], .Accept),
      rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    ])
    assert engine.evaluate_policy(
      db, allow_first, request("alpha", alpha.v4, beta.v4, .Tcp, 5432), 3000,
    )? == .Accept
    pol.validate_policy(ordered)?
    assert engine.decide(db, ordered, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.decide(db, ordered, request("alpha", alpha.v4, beta.v4, .Tcp, 5432), 3000)? == .Deny
  }
}}

test source_spoof_and_unbound_addresses_refused { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    let _ = enroll_using(db, "inv-2", 2000, 62000)?
    let alpha = must_device(db, "alpha")
    let beta = must_device(db, "beta")
    reg.set_policy(db, allow_all())?
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v6, beta.v6, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", "fd00:0:0:0:0:0:0:1", "fd00:0:0:0:0:0:0:2", .Tcp, 80), 3000)? == .Accept

    assert engine.evaluate(db, request("alpha", beta.v4, beta.v4, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", beta.v6, beta.v4, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v6, beta.v6, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("beta", alpha.v6, beta.v6, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, alpha.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("ghost", alpha.v4, beta.v4, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, "100.64.0.99", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, "192.0.2.5", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", "100.64.0.01", beta.v4, .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v4, "fd00::gg", .Tcp, 80), 3000) is Err(_)
    assert engine.evaluate(db, request("alpha", alpha.v6, beta.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v6, .Tcp, 80), 3000)? == .Accept
  }
}}

test revoked_and_lease_expired_devices_denied { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 20000)?
    let _ = enroll_using(db, "inv-2", 2000, 60000)?
    reg.set_policy(db, allow_all())?
    let alpha = must_device(db, "alpha")
    let beta = must_device(db, "beta")
    let alpha_to_beta = request("alpha", alpha.v4, beta.v4, .Tcp, 80)
    let beta_to_alpha = request("beta", beta.v4, alpha.v4, .Tcp, 80)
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
    assert addresses[0].device == "alpha" and addresses[0].active
    assert addresses[1].device == "beta" and !addresses[1].active
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    let beta = must_device(db, "beta")
    let alpha_to_beta = request("alpha", alpha.v4, beta.v4, .Tcp, 80)
    let beta_to_alpha = request("beta", beta.v4, alpha.v4, .Tcp, 80)
    assert engine.evaluate(db, alpha_to_beta, 25000) is Err(_)
    assert engine.evaluate(db, beta_to_alpha, 25000) is Err(_)
    assert engine.evaluate(db, alpha_to_beta, 30000) is Err(_)
    let stored = reg.get_policy(db)?
    assert stored.rules.len() == 1
    pol.validate_policy(stored)?
    assert engine.decide(db, stored, alpha_to_beta, 25000) is Err(_)
  }
}}

test stored_policy_persists_and_validates { |ctx| {
  let path = fp"{ctx.temp_root}/policy.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 62000)?
    let _ = enroll_using(db, "inv-2", 2000, 62000)?
    let alpha = must_device(db, "alpha")
    let duplicate = pol.Policy(rules: [
      rule("same", ["alpha"], ["*"], .Tcp, [], .Accept),
      rule("same", ["*"], ["alpha"], .Tcp, [], .Deny),
    ])
    assert reg.set_policy(db, duplicate) is Err(_)
    let bad_range = pol.Policy(rules: [
      rule("bad", ["alpha"], ["*"], .Tcp, [pol.PortRange(first: 30, last: 20)], .Accept),
    ])
    assert reg.set_policy(db, bad_range) is Err(_)
    let bad_name = pol.Policy(rules: [
      rule("bad", ["Alpha"], ["*"], .Tcp, [], .Accept),
    ])
    assert reg.set_policy(db, bad_name) is Err(_)
    let empty_sources = pol.Policy(rules: [
      rule("bad", [], ["*"], .Tcp, [], .Accept),
    ])
    assert reg.set_policy(db, empty_sources) is Err(_)
    let stored_empty = reg.get_policy(db)?
    assert stored_empty.rules.len() == 0

    let too_many: List[pol.Rule] = collect {
      for index in range(pol.MAX_RULES + 1) {
        yield rule(f"r{index}", ["alpha"], ["*"], .Tcp, [], .Accept)
      }
    }
    assert reg.set_policy(db, pol.Policy(rules: too_many)) is Err(_)
    let too_many_names: List[Str] = collect {
      for index in range(pol.MAX_NAMES + 1) { yield f"n{index}" }
    }
    assert reg.set_policy(db, pol.Policy(rules: [
      rule("wide", too_many_names, ["*"], .All, [], .Accept),
    ])) is Err(_)

    let policy = pol.Policy(rules: [
      rule("deny-db", ["alpha"], ["*"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
      rule("allow-udp", ["alpha", "beta"], ["*"], .Udp, [], .Accept),
    ])
    reg.set_policy(db, policy)?
    assert reg.get_policy(db)?.rules.len() == 2
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    let beta = must_device(db, "beta")
    let stored = reg.get_policy(db)?
    assert stored.rules.len() == 2
    assert stored.rules[0].id == "deny-db" and stored.rules[0].action == .Deny
    assert stored.rules[0].ports.len() == 1 and stored.rules[0].ports[0].first == 5432
    assert stored.rules[1].id == "allow-udp" and stored.rules[1].sources.len() == 2
    assert stored.rules[1].ports.len() == 0
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 5432), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Deny
    assert engine.evaluate(db, request("alpha", alpha.v4, beta.v4, .Udp, 53), 3000)? == .Accept
    assert engine.evaluate(db, request("beta", beta.v6, alpha.v6, .Udp, 53), 3000)? == .Accept
    let supplied = pol.Policy(rules: [
      rule("allow-tcp", ["alpha"], ["beta"], .Tcp, [], .Accept),
    ])
    assert engine.evaluate_policy(db, supplied, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Accept
    assert engine.evaluate_policy(db, supplied, request("beta", beta.v4, alpha.v4, .Tcp, 80), 3000)? == .Deny
    pol.validate_policy(supplied)?
    assert engine.decide(db, supplied, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000)? == .Accept
    let duplicate = pol.Policy(rules: [
      rule("same", ["alpha"], ["*"], .Tcp, [], .Accept),
      rule("same", ["*"], ["alpha"], .Tcp, [], .Deny),
    ])
    assert engine.evaluate_policy(db, duplicate, request("alpha", alpha.v4, beta.v4, .Tcp, 80), 3000) is Err(_)
  }
}}
