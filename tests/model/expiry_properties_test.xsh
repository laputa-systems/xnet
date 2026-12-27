##! Virtual-time lease, revocation, relay binding and clock-skew tests.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use contracts.relay
use contracts.wire
use control_vectors as vectors
use properties as props
use sim

pure ctl_endpoint(port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address: "192.0.2.2", port:, family: id.V4)
}

pure gated_scenario(seed: Int, map: ctl.PeerMap, names: List[Str]) -> sim.Scenario {
  var cfg = sim.default_scenario(seed)
  cfg.initial_map = map
  cfg.peers = [sim.peer(name, sim.endpoint_v4("192.0.2.2", 51820)) for name in names]
  cfg.probe_interval_ms = 1000
  cfg.probe_timeout_ms = 50
  cfg
}

pure map_generation(state: sim.Sim) -> Int {
  if let map = state.map { map.generation } else { 0 }
}

pure sorted_authorized(state: sim.Sim) -> List[Str] {
  sim.authorized(state) |> sort()
}

test map_and_peer_lease_expiry_under_virtual_clock {
  let alpha = vectors.peer("alpha", "100.64.0.2", "fd00::2", 2000)?
  let map = ctl.apply(null, .Full(vectors.snapshot(1, [alpha], 0, 5000)?), 0)?
  let cfg = gated_scenario(101, map, ["alpha"])
  let before = sim.run_to(cfg, 1999)
  assert sorted_authorized(before) == ["alpha"]
  let at_expiry = sim.run_to(cfg, 2000)
  assert sorted_authorized(at_expiry).is_empty()
  assert props.expiry_violations(at_expiry).is_empty()
  assert sim.stat(at_expiry, "unauthorized_skips") > 0

  let alpha_long = vectors.peer("alpha", "100.64.0.2", "fd00::2", 5000)?
  let short_map = ctl.apply(null, .Full(vectors.snapshot(1, [alpha_long], 0, 5000)?), 0)?
  let short_cfg = gated_scenario(102, short_map, ["alpha"])
  assert sorted_authorized(sim.run_to(short_cfg, 4999)) == ["alpha"]
  let map_gone = sim.run_to(short_cfg, 5000)
  assert sorted_authorized(map_gone).is_empty()
  assert props.expiry_violations(map_gone).is_empty()
  assert sim.stat(map_gone, "unauthorized_skips") > 0

  var mutant_cfg = short_cfg
  mutant_cfg.mutant = .ExpiryDisabled
  let mutant = sim.run_to(mutant_cfg, 5000)
  assert "alpha" in sorted_authorized(mutant)
  assert ! props.expiry_violations(mutant).is_empty()
}

test controller_outage_drops_updates_and_bounds_revocation {
  let alpha = vectors.peer("alpha", "100.64.0.2", "fd00::2", 5000)?
  let beta = vectors.peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let base = ctl.apply(null, .Full(vectors.snapshot(1, [alpha, beta], 0, 60000)?), 0)?
  let delta = ctl.Delta(
    generation: 2, base: 1, issued_ms: 1000, expires_ms: 60000, added: [], removed: ["alpha"],
    changed: [],
  )

  var online_cfg = gated_scenario(103, base, ["alpha", "beta"])
  online_cfg.updates = [sim.ScheduledUpdate(at_ms: 1000, update: .Incremental(delta))]
  let online = sim.run_to(online_cfg, 1000)
  assert map_generation(online) == 2
  assert sorted_authorized(online) == ["beta"]
  assert sim.stat(online, "map_applied") == 1
  assert props.expiry_violations(online).is_empty()

  var outage_cfg = gated_scenario(104, base, ["alpha", "beta"])
  outage_cfg.controller_outages = [sim.window(500, 1500)]
  outage_cfg.updates = [
    sim.ScheduledUpdate(at_ms: 1000, update: .Incremental(delta)),
    sim.ScheduledUpdate(at_ms: 2000, update: .Incremental(delta)),
  ]
  let offline = sim.run_to(outage_cfg, 1000)
  assert map_generation(offline) == 1
  assert sorted_authorized(offline) == ["alpha", "beta"]
  assert sim.stat(offline, "controller_unavailable") == 1
  assert sim.stat(offline, "map_applied") == 0
  assert props.expiry_violations(offline).is_empty()
  let recovered = sim.run_to(outage_cfg, 2000)
  assert map_generation(recovered) == 2
  assert sorted_authorized(recovered) == ["beta"]
  assert sim.stat(recovered, "controller_unavailable") == 1
  assert sim.stat(recovered, "map_applied") == 1
  assert props.expiry_violations(recovered).is_empty()

  var partition_cfg = gated_scenario(105, base, ["alpha", "beta"])
  partition_cfg.controller_outages = [sim.window(500, 50000)]
  partition_cfg.updates = [sim.ScheduledUpdate(at_ms: 1000, update: .Incremental(delta))]
  assert sorted_authorized(sim.run_to(partition_cfg, 1000)) == ["alpha", "beta"]
  assert sorted_authorized(sim.run_to(partition_cfg, 4999)) == ["alpha", "beta"]
  assert sorted_authorized(sim.run_to(partition_cfg, 5000)) == ["beta"]
  let map_expired = sim.run_to(partition_cfg, 60000)
  assert sorted_authorized(map_expired).is_empty()
  assert props.expiry_violations(map_expired).is_empty()
}

test stale_map_update_is_refused_without_state_change {
  let alpha = vectors.peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let beta = vectors.peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let base = ctl.apply(null, .Full(vectors.snapshot(1, [alpha, beta], 0, 60000)?), 0)?
  let stale = vectors.snapshot(1, [alpha, beta], 3000, 60000)?
  var cfg = gated_scenario(106, base, ["alpha", "beta"])
  cfg.updates = [sim.ScheduledUpdate(at_ms: 3000, update: .Full(stale))]
  let state = sim.run_to(cfg, 3000)
  assert map_generation(state) == 1
  assert sim.stat(state, "map_refused") == 1
  assert sorted_authorized(state) == ["alpha", "beta"]
  assert props.expiry_violations(state).is_empty()
}

test clock_skew_and_expiry_boundaries_in_virtual_time {
  var clock_cfg = sim.default_scenario(107)
  let clock = sim.run_to(clock_cfg, 1000000)
  let now = clock.now_ms
  assert now == 1000000
  let lease = 60000
  let issue_ahead = now + ctl.MAX_SKEW_MS
  let peer_ahead = vectors.peer("alpha", "100.64.0.2", "fd00::2", issue_ahead + 30000)?
  let edge = vectors.snapshot(1, [peer_ahead], issue_ahead, issue_ahead + lease)?
  assert ctl.apply(null, .Full(edge), now) is Ok(_)
  let issue_beyond = now + ctl.MAX_SKEW_MS + 1
  let peer_beyond = vectors.peer("alpha", "100.64.0.2", "fd00::2", issue_beyond + 30000)?
  let beyond = vectors.snapshot(1, [peer_beyond], issue_beyond, issue_beyond + lease)?
  assert ctl.apply(null, .Full(beyond), now) is Err(_)

  let peer_expiring = vectors.peer("alpha", "100.64.0.2", "fd00::2", now)?
  let expiring = vectors.snapshot(1, [peer_expiring], now - 1000, now)?
  assert ctl.apply(null, .Full(expiring), now) is Err(_)
  let accepted = ctl.apply(null, .Full(expiring), now - 1)?
  assert ctl.active_peers(accepted, now - 1).len() == 1
  assert ctl.active_peers(accepted, now).is_empty()

  let peer_expiry = vectors.peer("alpha", "100.64.0.2", "fd00::2", now)?
  let long_map = ctl.apply(
    null, .Full(vectors.snapshot(1, [peer_expiry], now - 1000, now + 10000)?), now - 1,
  )?
  assert ctl.active_peers(long_map, now - 1).len() == 1
  assert ctl.active_peers(long_map, now).is_empty()

  let base_map = ctl.apply(
    null, .Full(vectors.snapshot(1, [], now - 1000, now + 60000)?), now,
  )?
  assert base_map.high_water_ms == now
  let observed = ctl.observe(base_map, now + 120000)
  assert observed.high_water_ms == now + 120000
  assert !ctl.map_live(observed, 0) and ctl.active_peers(observed, 0).is_empty()
  assert observed == ctl.observe(observed, 0)
  let added = vectors.peer("alpha", "100.64.0.2", "fd00::2", now + ctl.MAX_SKEW_MS + 10000)?
  let delta_edge = ctl.Delta(
    generation: 2, base: 1, issued_ms: now + ctl.MAX_SKEW_MS,
    expires_ms: now + ctl.MAX_SKEW_MS + 60000, added: [added], removed: [], changed: [],
  )
  assert ctl.apply(base_map, .Incremental(delta_edge), now) is Ok(_)
  let delta_beyond = ctl.Delta(
    generation: 2, base: 1, issued_ms: now + ctl.MAX_SKEW_MS + 1,
    expires_ms: now + ctl.MAX_SKEW_MS + 60001, added: [added], removed: [], changed: [],
  )
  assert ctl.apply(base_map, .Incremental(delta_beyond), now) is Err(_)

  let invitation = vectors.invitation("inv", now, now + 1000)
  assert ctl.validate_invitation(invitation) is Ok(_)
  assert ctl.invitation_live(invitation, now + 999)
  assert !ctl.invitation_live(invitation, now + 1000)
  assert ctl.invitation_live(invitation, now - ctl.MAX_SKEW_MS)
  assert !ctl.invitation_live(invitation, now - ctl.MAX_SKEW_MS - 1)

  let grant_key = bytes.from_ints([9 for _ in range(32)])?
  let grant_nonce = bytes.from_ints([1 for _ in range(relay.NONCE_BYTES)])?
  let token = relay.issue_grant(grant_key, "relay-a", "alpha", grant_nonce, now, now + relay.GRANT_MAX_MS)?
  assert relay.admit_grant(grant_key, "relay-a", token, now) is Ok(_)
  assert relay.admit_grant(grant_key, "relay-a", token, now + relay.GRANT_MAX_MS - 1) is Ok(_)
  assert relay.admit_grant(grant_key, "relay-a", token, now + relay.GRANT_MAX_MS) is Err(_)
  assert relay.admit_grant(grant_key, "relay-b", token, now) is Err(_)
  assert relay.issue_grant(grant_key, "relay-a", "alpha", grant_nonce, now, now + relay.GRANT_MAX_MS + 1) is Err(_)

  let fresh = relay.quota(1000, 1000, now)?
  let charged = relay.charge(fresh, 100, now + 10)?
  assert relay.charge(charged, 1, now + 5) is Err(_)
  assert relay.charge(charged, 1, now + 10) is Ok(_)
}

test relay_quota_refills_under_virtual_time {
  var cfg = sim.default_scenario(108)
  cfg.relay_capacity = 100
  cfg.relay_per_second = 1000
  var state = sim.run_to(cfg, 0)
  let self_bind = sim.bind_relay(state, "self", ctl_endpoint(51820), 600000)
  assert self_bind.ok
  state = self_bind.sim
  let peer_bind = sim.bind_relay(state, "beta", ctl_endpoint(51821), 600000)
  assert peer_bind.ok
  state = peer_bind.sim
  let first = sim.relay_send(state, "self", "beta", 80)
  assert first.outcome == .Delivered
  state = first.sim
  let over = sim.relay_send(state, "self", "beta", 30)
  assert over.outcome == .QuotaDenied
  state = over.sim
  state = sim.advance(state, 50)
  let refilled = sim.relay_send(state, "self", "beta", 70)
  assert refilled.outcome == .Delivered
  state = refilled.sim
  let empty = sim.relay_send(state, "self", "beta", 1)
  assert empty.outcome == .QuotaDenied
  state = empty.sim
  state = sim.advance(state, 150)
  let capped = sim.relay_send(state, "self", "beta", 100)
  assert capped.outcome == .Delivered
  state = capped.sim
  assert sim.stat(state, "relay_quota_denied") == 2
  assert sim.delivery_count(state, "self", "beta", "relay") == 3
}

test relay_binding_expiry_and_eviction_under_virtual_time {
  var cfg = sim.default_scenario(109)
  var state = sim.run_to(cfg, 1000)
  let self_bind = sim.bind_relay(state, "self", ctl_endpoint(51820), relay.MAX_BINDING_MS)
  assert self_bind.ok
  state = self_bind.sim
  let peer_bind = sim.bind_relay(state, "beta", ctl_endpoint(51821), relay.MAX_BINDING_MS)
  assert peer_bind.ok
  state = peer_bind.sim
  let early = sim.relay_send(state, "self", "beta", 64)
  assert early.outcome == .Delivered
  state = early.sim
  state = sim.advance(state, 1000 + relay.MAX_BINDING_MS - 1)
  let edge = sim.relay_send(state, "self", "beta", 64)
  assert edge.outcome == .Delivered
  state = edge.sim
  state = sim.advance(state, 1000 + relay.MAX_BINDING_MS)
  let expired = sim.relay_send(state, "self", "beta", 64)
  assert expired.outcome == .BindingDenied
  state = expired.sim
  assert sim.delivery_count(state, "self", "beta", "relay") == 2
  let too_long = sim.bind_relay(state, "self", ctl_endpoint(51820), relay.MAX_BINDING_MS + 1)
  assert !too_long.ok
  let zero = sim.bind_relay(state, "self", ctl_endpoint(51820), 0)
  assert !zero.ok

  var evict_cfg = sim.default_scenario(110)
  var evict = sim.run_to(evict_cfg, 0)
  let a = sim.bind_relay(evict, "alpha", ctl_endpoint(51830), 1000)
  assert a.ok
  evict = a.sim
  let b = sim.bind_relay(evict, "beta", ctl_endpoint(51831), 1000)
  assert b.ok
  evict = b.sim
  assert evict.relay_table.bindings.len() == 2
  evict = sim.advance(evict, 1000)
  let g = sim.bind_relay(evict, "gamma", ctl_endpoint(51832), 1000)
  assert g.ok
  evict = g.sim
  assert evict.relay_table.bindings.len() == 1
  assert !("alpha" in evict.relay_table.bindings)
  assert "gamma" in evict.relay_table.bindings

  var route_cfg = sim.default_scenario(111)
  var route_state = sim.run_to(route_cfg, 0)
  let only = sim.bind_relay(route_state, "self", ctl_endpoint(51840), 600000)
  assert only.ok
  route_state = only.sim
  let missing = sim.relay_send(route_state, "self", "beta", 64)
  assert missing.outcome == .BindingDenied
  let oversized = sim.relay_send(route_state, "self", "beta", wire.RELAY_BYTES + 1)
  assert oversized.outcome == .Invalid
  let largest = sim.relay_send(route_state, "self", "beta", wire.RELAY_BYTES)
  assert largest.outcome == .BindingDenied
}

test relay_grants_are_single_use_and_relay_bound {
  let key = bytes.from_ints([5 for _ in range(32)])?
  let nonce = bytes.from_ints([3 for _ in range(relay.NONCE_BYTES)])?
  let ep = ctl_endpoint(51850)
  let token = relay.issue_grant(key, "relay-a", "alpha", nonce, 0, 60000)?
  let table = relay.bind(relay.empty_table(), key, "relay-a", token, ep, 60000, 0)?
  assert table.bindings.len() == 1
  assert table.nonces.len() == 1
  assert relay.bind(table, key, "relay-a", token, ep, 60000, 10) is Err(_)
  assert relay.bind(relay.empty_table(), key, "relay-b", token, ep, 60000, 0) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(1)?, 0) is Err(_)
  let unbound = relay.unbind(table, "alpha")
  assert unbound.bindings.is_empty()
  assert unbound.nonces.len() == 1
}
