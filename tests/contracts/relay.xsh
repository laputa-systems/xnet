##! Relay grants, bindings, opaque routing and quota accounting.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay

proc key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

proc binding(device: Str, port: Int, now_ms = 1000, expires_ms = 60000) -> Result[relay.Binding] {
  Ok(relay.Binding(
    device: device, endpoint: ctl.Endpoint(address: "192.0.2.10", port: port, family: .V4),
    bound_ms: now_ms, last_rx_ms: now_ms, expires_ms: expires_ms,
  ))
}

test grants_verify_and_expire {
  let grant_key = key(1)?
  let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
  let grant = relay.admit_grant(grant_key, token, 2000)?
  assert grant.device == "alpha" and grant.expires_ms == 5000
  assert relay.admit_grant(key(2)?, token, 2000) is Err(_)
  assert relay.admit_grant(grant_key, token, 5000) is Err(_)
  let tampered = bytes.concat([token.slice(0, 10), bytes.from_ints([120])?, token.slice(11)])
  assert relay.admit_grant(grant_key, tampered, 2000) is Err(_)
  assert relay.issue_grant(grant_key, "Alpha", 1000, 5000) is Err(_)
  assert relay.issue_grant(grant_key, "alpha", 5000, 5000) is Err(_)
  assert relay.issue_grant(grant_key, "alpha", 1000, 1000 + relay.GRANT_MAX_MS + 1) is Err(_)
  assert relay.admit_grant(grant_key, token.slice(0, 20), 2000) is Err(_)
}

test bindings_rebind_and_expire {
  let table = relay.empty_table()
  let with_alpha = relay.bind(table, binding("alpha", 51820)?, 1000)?
  assert with_alpha.bindings.len() == 1
  let moved = relay.bind(with_alpha, binding("alpha", 51821)?, 2000)?
  assert moved.bindings.len() == 1
  assert moved.bindings.get("alpha")?.endpoint.port == 51821
  let long = relay.Binding(device: "beta", endpoint: ctl.Endpoint(address: "192.0.2.11", port: 1, family: .V4), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 1000 + relay.MAX_BINDING_MS + 1)
  assert relay.bind(table, long, 1000) is Err(_)
  let expired = relay.Binding(device: "beta", endpoint: ctl.Endpoint(address: "192.0.2.11", port: 1, family: .V4), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 500)
  assert relay.bind(table, expired, 1000) is Err(_)
  let bad = relay.Binding(device: "Beta", endpoint: ctl.Endpoint(address: "192.0.2.11", port: 1, family: .V4), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 5000)
  assert relay.bind(table, bad, 1000) is Err(_)
  let evict = relay.bind(moved, binding("beta", 51822, now_ms: 70000, expires_ms: 100000)?, 70000)?
  assert evict.bindings.len() == 1 and "beta" in evict.bindings
}

test routing_is_opaque_and_requires_both_bindings {
  let table = relay.bind(relay.bind(relay.empty_table(), binding("alpha", 51820)?, 1000)?, binding("beta", 51821)?, 1000)?
  let payload = bytes.from_ints([0, 255, 1, 254, 42])?
  let target = relay.route(table, "alpha", "beta", payload, 2000)?
  assert target.device == "beta"
  assert relay.route(table, "alpha", "gamma", payload, 2000) is Err(_)
  assert relay.route(table, "gamma", "beta", payload, 2000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(70000)?, 2000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(60000)?, 2000) is Ok(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(10)?, 60000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(10)?, 59999) is Ok(_)
  let unbound = relay.unbind(table, "beta")
  assert relay.route(unbound, "alpha", "beta", payload, 2000) is Err(_)
}

test quota_refills_and_refuses_overspend {
  let fresh = relay.quota(1000, 1000, 0)?
  let after = relay.charge(fresh, 400, 0)?
  assert after.available == 600
  assert relay.charge(after, 700, 0) is Err(_)
  let later = relay.charge(after, 700, 100)?
  assert later.available == 0
  let capped = relay.charge(later, 1, 100000)?
  assert capped.available == 999
  assert relay.charge(fresh, -1, 0) is Err(_)
  assert relay.quota(0, 1000, 0) is Err(_)
}
