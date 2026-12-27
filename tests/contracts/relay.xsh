##! Relay grants, admission, bindings, opaque routing and quota accounting.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire

proc key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure nonce(n: Int) -> Bytes {
  bytes.from_ints([n for _ in range(relay.NONCE_BYTES)]) ?? bytes.zero(0)?
}

pure endpoint(port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address: "192.0.2.10", port: port, family: id.V4)
}

test grants_verify_and_expire {
  let grant_key = key(1)?
  let token = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 1000, 5000)?
  let grant = relay.admit_grant(grant_key, "relay-a", token, 2000)?
  assert grant.device == "alpha" and grant.relay == "relay-a" and grant.expires_ms == 5000 and grant.issued_ms == 1000
  assert grant.nonce == nonce(1)
  assert relay.admit_grant(grant_key, "relay-b", token, 2000) is Err(_)
  assert relay.admit_grant(key(2)?, "relay-a", token, 2000) is Err(_)
  assert relay.admit_grant(grant_key, "relay-a", token, 5000) is Err(_)
  let future_only = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(4), 400000, 460000)?
  assert relay.admit_grant(grant_key, "relay-a", future_only, 0) is Err(_)
  assert relay.admit_grant(grant_key, "relay-a", token, 1000) is Ok(_)
  let tampered = bytes.concat([token.slice(0, 10), bytes.from_ints([120])?, token.slice(11)])
  assert relay.admit_grant(grant_key, "relay-a", tampered, 2000) is Err(_)
  assert relay.issue_grant(grant_key, "relay-a", "Alpha", nonce(1), 1000, 5000) is Err(_)
  assert relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 5000, 5000) is Err(_)
  assert relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 1000, 1000 + relay.GRANT_MAX_MS + 1) is Err(_)
  assert relay.issue_grant(grant_key, "relay-a", "alpha", bytes.zero(8)?, 1000, 5000) is Err(_)
  assert relay.admit_grant(grant_key, "relay-a", token.slice(0, 20), 2000) is Err(_)
  let future = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(2), 400000, 460000)?
  assert relay.admit_grant(grant_key, "relay-a", future, 0) is Err(_)
}

test bind_requires_a_fresh_grant_and_bounds_lifetime {
  let grant_key = key(1)?
  let token = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 1000, 5000)?
  let empty = relay.empty_table()
  let with_alpha = relay.bind(empty, grant_key, "relay-a", token, endpoint(51820), 60000, 2000)?
  assert with_alpha.bindings.len() == 1
  let bound = with_alpha.bindings.get("alpha")?
  assert bound.bound_ms == 2000 and bound.expires_ms == 62000 and bound.endpoint.port == 51820
  assert relay.bind(with_alpha, grant_key, "relay-a", token, endpoint(51821), 60000, 3000) is Err(_)
  assert relay.bind(empty, grant_key, "relay-a", token, endpoint(51820), relay.MAX_BINDING_MS + 1, 2000) is Err(_)
  assert relay.bind(empty, grant_key, "relay-a", token, endpoint(51820), 0, 2000) is Err(_)
  assert relay.bind(empty, grant_key, "relay-a", token, ctl.Endpoint(address: "127.0.0.1", port: 51820, family: id.V4), 60000, 2000) is Err(_)
  assert relay.bind(empty, grant_key, "relay-a", token, endpoint(51820), 60000, 5000) is Err(_)
  let second = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(2), 3000, 9000)?
  let rebind = relay.bind(with_alpha, grant_key, "relay-a", second, endpoint(51821), 60000, 4000)?
  assert rebind.bindings.len() == 1
  assert rebind.bindings.get("alpha")?.endpoint.port == 51821
  assert rebind.bindings.get("alpha")?.bound_ms == 4000
  let long = relay.Binding(device: "alpha", endpoint: endpoint(1), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 1000 + relay.MAX_BINDING_MS + 1)
  assert relay.validate_binding(long, 2000) is Err(_)
  let future_bound = relay.Binding(device: "alpha", endpoint: endpoint(1), bound_ms: 5000, last_rx_ms: 5000, expires_ms: 6000)
  assert relay.validate_binding(future_bound, 2000) is Err(_)
  let backwards = relay.Binding(device: "alpha", endpoint: endpoint(1), bound_ms: 2000, last_rx_ms: 2000, expires_ms: 2000)
  assert relay.validate_binding(backwards, 2000) is Err(_)
  let expired = relay.Binding(device: "alpha", endpoint: endpoint(1), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 1500)
  assert relay.validate_binding(expired, 2000) is Err(_)
  let bad = relay.Binding(device: "Alpha", endpoint: endpoint(1), bound_ms: 1000, last_rx_ms: 1000, expires_ms: 5000)
  assert relay.validate_binding(bad, 2000) is Err(_)
}

test routing_is_opaque_and_requires_both_bindings {
  let grant_key = key(1)?
  let alpha_token = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 1000, 60000)?
  let beta_token = relay.issue_grant(grant_key, "relay-a", "beta", nonce(2), 1000, 60000)?
  let table = relay.bind(relay.bind(relay.empty_table(), grant_key, "relay-a", alpha_token, endpoint(51820), 60000, 2000)?, grant_key, "relay-a", beta_token, endpoint(51821), 60000, 2000)?
  let payload = bytes.from_ints([0, 255, 1, 254, 42])?
  let target = relay.route(table, "alpha", "beta", payload, 3000)?
  assert target.device == "beta"
  assert relay.route(table, "alpha", "gamma", payload, 3000) is Err(_)
  assert relay.route(table, "gamma", "beta", payload, 3000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(70000)?, 3000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(60000)?, 3000) is Ok(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(wire.RELAY_BYTES)?, 3000) is Ok(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(10)?, 62000) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(10)?, 61999) is Ok(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(10)?, 1000) is Err(_)
  let unbound = relay.unbind(table, "beta")
  assert relay.route(unbound, "alpha", "beta", payload, 3000) is Err(_)
  let stale_grant = relay.issue_grant(grant_key, "relay-a", "gamma", nonce(3), 1000, 5000)?
  let with_gamma = relay.bind(table, grant_key, "relay-a", stale_grant, endpoint(51822), 60000, 4000)?
  assert relay.route(with_gamma, "alpha", "gamma", payload, 6000) is Ok(_)
  assert relay.route(with_gamma, "alpha", "gamma", payload, 64000) is Err(_)
}

test quota_refills_and_refuses_overspend {
  let fresh = relay.quota(1000, 1000, 0)?
  let after = relay.charge(fresh, 400, 0)?
  assert after.available == 600 and after.updated_ms == 0
  assert relay.charge(after, 700, 0) is Err(_)
  let later = relay.charge(after, 700, 100)?
  assert later.available == 0 and later.updated_ms == 100
  let capped = relay.charge(later, 1, 100000)?
  assert capped.available == 999
  assert relay.charge(fresh, -1, 0) is Err(_)
  assert relay.charge(later, 1, 50) is Err(_)
  let backwards = relay.charge(capped, 1, 50)
  assert backwards is Err(_)
  assert relay.quota(0, 1000, 0) is Err(_)
  assert relay.quota(1000, 0, 0) is Err(_)
  assert relay.quota(relay.MAX_QUOTA + 1, 1000, 0) is Err(_)
  assert relay.quota(1000, relay.MAX_QUOTA + 1, 0) is Err(_)
  assert relay.quota(1000, 1000, -1) is Err(_)
}

test used_nonce_cap_refuses_new_binds_and_prunes_expired {
  let grant_key = key(1)?
  var live_nonces: Map[Int] = {}
  var index = 0
  while index < relay.MAX_USED_NONCES {
    live_nonces[f"used-{index}"] = 1000000
    index += 1
  }
  let full = relay.RelayTable(bindings: {}, nonces: live_nonces)
  let token = relay.issue_grant(grant_key, "relay-a", "alpha", nonce(1), 1000, 5000)?
  assert relay.bind(full, grant_key, "relay-a", token, endpoint(51820), 60000, 2000) is Err(_)
  var expired_nonces: Map[Int] = {}
  index = 0
  while index < relay.MAX_USED_NONCES {
    expired_nonces[f"stale-{index}"] = 1500
    index += 1
  }
  let stale = relay.RelayTable(bindings: {}, nonces: expired_nonces)
  let bound = relay.bind(stale, grant_key, "relay-a", token, endpoint(51820), 60000, 2000)?
  assert bound.nonces.len() == 1
  assert "alpha" in bound.bindings
}
