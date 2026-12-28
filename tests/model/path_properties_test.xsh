##! Path upgrade, fallback, endpoint migration and hysteresis properties.

use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use properties as props
use sim

pure beta_endpoint() -> ctl.Endpoint {
  sim.endpoint_v4("192.0.2.2", 51820)
}

pure ctl_endpoint(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: id.V4)
}

pure lossy_scenario(seed: Int) -> sim.Scenario {
  var cfg = sim.default_scenario(seed)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [
    sim.pair(
      cfg.local, "beta",
      sim.link(
        latency_ms: 20, jitter_ms: 4, loss_ppm: 150000, dup_ppm: 50000,
        reorder_ppm: 80000, reorder_extra_ms: 15, bandwidth_bps: 200000,
      ),
    ),
  ]
  cfg.probe_interval_ms = 40
  cfg.probe_timeout_ms = 120
  cfg
}

test path_properties_hold_across_fixed_seeds {
  let seeds = [3, 5, 9, 17, 29]
  var upgrades = 0
  for seed in seeds {
    let state = sim.run_to(lossy_scenario(seed), 1500)
    let violations = props.path_violations(state.transitions)
    assert violations.is_empty(), f"seed {seed} path violation: {violations[0]}"
    assert props.expiry_violations(state).is_empty()
    upgrades += sim.stat(state, "upgrades")
  }
  assert upgrades > 0
}

test upgrade_needs_consecutive_answered_probes {
  var cfg = sim.default_scenario(21)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  let state = sim.run_to(cfg, 300)
  assert sim.path_state(state, "beta").kind == .Direct
  let upgrades = state.transitions |> where {
    .trigger == "ProbeAnswered" and .before.kind != paths.Direct and .after.kind == paths.Direct
  }
  assert upgrades.len() == 1
  assert upgrades[0].before.answers == paths.UPGRADE_ANSWERS - 1
  assert upgrades[0].rtt_ms == 20
  assert upgrades[0].after.changed_ms == upgrades[0].at_ms
  assert paths.authorized(sim.path_state(state, "beta"), 300)
  assert props.path_violations(state.transitions).is_empty()
}

test probe_failures_fall_back_after_downgrade_threshold {
  var cfg = sim.default_scenario(22)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.blackhole_from_ms = 250
  let state = sim.run_to(cfg, 900)
  let fallbacks = state.transitions |> where {
    .trigger == "ProbeFailed" and .before.kind == paths.Direct and .after.kind == paths.Relay
  }
  assert fallbacks.len() == 1
  assert fallbacks[0].before.failures == paths.DOWNGRADE_FAILURES - 1
  assert fallbacks[0].at_ms == 550
  assert sim.path_state(state, "beta").kind == .Relay
  assert sim.path_state(state, "beta").relay_ok
  let early = state.transitions |> where {
    .trigger == "ProbeFailed" and .before.kind == paths.Direct and .after.kind == paths.Direct
  }
  assert early.len() == paths.DOWNGRADE_FAILURES - 1
  assert early |> all { .before.failures < paths.DOWNGRADE_FAILURES }
  let after_fallback_upgrades = state.transitions |> where {
    .at_ms > fallbacks[0].at_ms and .after.kind == paths.Direct
  }
  assert after_fallback_upgrades.is_empty()
  assert props.path_violations(state.transitions).is_empty()
}

test direct_without_relay_falls_back_to_none {
  var cfg = sim.default_scenario(28)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.blackhole_from_ms = 250
  cfg.relay_available = false
  let state = sim.run_to(cfg, 900)
  let fallbacks = state.transitions |> where {
    .trigger == "ProbeFailed" and .before.kind == paths.Direct and .after.kind == paths.None
  }
  assert fallbacks.len() == 1
  assert fallbacks[0].at_ms == 550
  assert sim.path_state(state, "beta").kind == .None
  assert !sim.path_state(state, "beta").relay_ok
  assert !paths.authorized(sim.path_state(state, "beta"), 900)
  assert props.path_violations(state.transitions).is_empty()
}

test silence_falls_back_at_exact_virtual_boundary {
  var cfg = sim.default_scenario(23)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.probe_stop_ms = 300
  let just_before = sim.run_to(cfg, 15220)
  assert sim.path_state(just_before, "beta").kind == .Direct
  let direct_state = sim.path_state(just_before, "beta")
  assert !paths.silent(direct_state, 15220)
  assert paths.silent(direct_state, 15221)
  let at_boundary = sim.run_to(cfg, 15221)
  assert sim.path_state(at_boundary, "beta").kind == .Relay
  let silences = at_boundary.transitions |> where { .trigger == "Silence" }
  assert silences.len() == 1
  assert silences[0].at_ms == 15221
  assert silences[0].before.last_rx_ms == 220
  assert silences[0].before.kind == .Direct and silences[0].after.kind == .Relay
  assert silences[0].after.changed_ms == 15221
  assert props.path_violations(at_boundary.transitions).is_empty()
}

test endpoint_migration_adopted_only_on_answered_probe_and_injection_ignored {
  var cfg = sim.default_scenario(24)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  let migrated = ctl_endpoint("198.51.100.9", 40000)
  let injected = ctl_endpoint("203.0.113.99", 12345)
  cfg.migrations = [sim.MigratePlan(at_ms: 200, peer: "beta", endpoint: migrated)]
  cfg.injections = [sim.InjectionPlan(at_ms: 150, endpoint: injected)]
  let state = sim.run_to(cfg, 500)
  assert sim.path_state(state, "beta").kind == .Direct
  assert sim.path_state(state, "beta").endpoint == migrated
  assert sim.stat(state, "injections_ignored") == 1
  let has_injection = state.trace |> any { .find("drop-unauthenticated") != null }
  assert has_injection
  let saw_injected = state.transitions |> any {
    .endpoint == injected or .after.endpoint == injected
  }
  assert !saw_injected
  let changes = state.transitions |> where { .before.endpoint != .after.endpoint }
  assert changes.len() >= 1
  assert changes |> all { .trigger == "ProbeAnswered" }
  assert changes[-1].endpoint == migrated
  assert changes[-1].at_ms == 220
  assert props.path_violations(state.transitions).is_empty()
}

test migration_on_relay_does_not_change_path {
  var cfg = sim.default_scenario(25)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Symmetric)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.migrations = [
    sim.MigratePlan(at_ms: 100, peer: "beta", endpoint: ctl_endpoint("198.51.100.9", 40000)),
  ]
  let state = sim.run_to(cfg, 200)
  assert sim.path_state(state, "beta").kind == .Relay
  assert sim.path_state(state, "beta").endpoint == null
  let answered = state.transitions |> where { .trigger == "ProbeAnswered" }
  assert answered.is_empty()
  assert state.trace |> any { .find("peer-endpoint peer=beta") != null }
  assert props.path_violations(state.transitions).is_empty()
}

test relay_loss_leaves_direct_path_authorized_until_fallback_needs_relay {
  var cfg = sim.default_scenario(26)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.relay_outage = sim.window(150, 300)
  let during = sim.run_to(cfg, 250)
  assert sim.path_state(during, "beta").kind == .Direct
  assert !sim.path_state(during, "beta").relay_ok
  assert paths.authorized(sim.path_state(during, "beta"), 250)
  assert props.path_violations(during.transitions).is_empty()
  let restored = sim.run_to(cfg, 400)
  assert sim.path_state(restored, "beta").kind == .Direct
  assert sim.path_state(restored, "beta").relay_ok
  assert props.path_violations(restored.transitions).is_empty()
}

test path_events_older_than_changed_ms_are_ignored {
  let remote = ctl_endpoint("192.0.2.1", 51820)
  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  let one = paths.transition(.ProbeAnswered(relay, remote, 100, 10))
  let direct = paths.transition(.ProbeAnswered(one, remote, 200, 10))
  assert direct.kind == .Direct and direct.changed_ms == 200 and direct.relay_ok
  let stale = paths.transition(.ProbeAnswered(direct, ctl_endpoint("192.0.2.9", 40000), 199, 10))
  assert stale.endpoint == direct.endpoint and stale.answers == direct.answers
  let backwards_nat = paths.transition(.NatObserved(direct, .Symmetric, 199))
  assert backwards_nat.nat == .Unknown
  let backwards_failure = paths.transition(.ProbeFailed(direct, 199))
  assert backwards_failure.failures == 0 and backwards_failure.kind == .Direct
  let backwards_loss = paths.transition(.RelayLost(direct, 199))
  assert backwards_loss.relay_ok and backwards_loss.kind == .Direct
  let negative_rtt = paths.transition(.ProbeAnswered(direct, ctl_endpoint("192.0.2.9", 40000), 300, -1))
  assert negative_rtt.endpoint == direct.endpoint
  let lost = paths.transition(.RelayLost(direct, 300))
  assert lost.kind == .Direct and !lost.relay_ok and paths.authorized(lost, 300)
  let recovered = paths.transition(.RelayReady(lost, 400))
  assert recovered.kind == .Direct and recovered.relay_ok and recovered.changed_ms == 200
  let relay_path = paths.transition(.RelayReady(paths.initial(0), 10))
  let lost_relay = paths.transition(.RelayLost(relay_path, 20))
  assert lost_relay.kind == .None and lost_relay.changed_ms == 20 and !paths.authorized(lost_relay, 20)
}

test mutant_direct_on_first_answer_fails_property {
  var cfg = sim.default_scenario(27)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  let normal = sim.run_to(cfg, 300)
  assert props.path_violations(normal.transitions).is_empty()
  cfg.mutant = .DirectOnFirstAnswer
  let mutant = sim.run_to(cfg, 300)
  let violations = props.path_violations(mutant.transitions)
  assert ! violations.is_empty()
  let premature = mutant.transitions |> any {
    .trigger == "ProbeAnswered" and .before.kind != paths.Direct and .after.kind == paths.Direct
      and .before.answers + 1 < paths.UPGRADE_ANSWERS
  }
  assert premature
}

test mutant_silence_never_falls_back_fails_property {
  var cfg = sim.default_scenario(29)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.probe_stop_ms = 300
  let normal = sim.run_to(cfg, 15221)
  assert sim.path_state(normal, "beta").kind == .Relay
  assert props.path_violations(normal.transitions).is_empty()
  cfg.mutant = .SilenceNeverFallsBack
  let mutant = sim.run_to(cfg, 15221)
  assert sim.path_state(mutant, "beta").kind == .Direct
  let violations = props.path_violations(mutant.transitions)
  assert ! violations.is_empty()
}

test relay_lost_from_answered_relay_resets_counters_per_contract {
  let start = paths.initial(0)
  let ready = paths.transition(.RelayReady(start, 10))
  assert ready.kind == .Relay and ready.relay_ok
  assert ready.answers == 0 and ready.failures == 0 and ready.changed_ms == 10
  let endpoint = ctl_endpoint("192.0.2.2", 51820)
  let answered = paths.transition(.ProbeAnswered(ready, endpoint, 50, 10))
  assert answered.kind == .Relay and answered.relay_ok
  assert answered.answers == 1 and answered.failures == 0 and answered.changed_ms == 10
  assert answered.endpoint == null
  assert answered.answers < paths.UPGRADE_ANSWERS
  let lost = paths.transition(.RelayLost(answered, 120))
  assert lost.kind == .None and !lost.relay_ok
  assert lost.answers == 0 and lost.failures == 0 and lost.changed_ms == 120
  assert lost.endpoint == null
  let ready_again = paths.transition(.RelayReady(lost, 200))
  assert ready_again.kind == .Relay and ready_again.relay_ok
  assert ready_again.answers == 0 and ready_again.failures == 0 and ready_again.changed_ms == 200
  let transitions = [
    sim.Transition(
      at_ms: 10, peer: "beta", trigger: "RelayReady", before: start, after: ready,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 50, peer: "beta", trigger: "ProbeAnswered", before: ready, after: answered,
      rtt_ms: 10, endpoint: endpoint, nat: null,
    ),
    sim.Transition(
      at_ms: 120, peer: "beta", trigger: "RelayLost", before: answered, after: lost,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 200, peer: "beta", trigger: "RelayReady", before: lost, after: ready_again,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
  ]
  let violations = props.path_violations(transitions)
  assert violations.is_empty(), f"relay kind-change regression: {violations[0]}"
}

test relay_ready_and_lost_without_kind_change_keep_counters {
  let endpoint = ctl_endpoint("192.0.2.2", 51820)
  let ready = paths.transition(.RelayReady(paths.initial(0), 10))
  let answered = paths.transition(.ProbeAnswered(ready, endpoint, 20, 10))
  assert answered.kind == .Relay and answered.answers == 1 and answered.changed_ms == 10
  let no_op_relay_ready = paths.transition(.RelayReady(answered, 25))
  assert no_op_relay_ready.kind == .Relay and no_op_relay_ready.answers == 1 and no_op_relay_ready.changed_ms == 10
  let upgraded = paths.transition(.ProbeAnswered(no_op_relay_ready, endpoint, 40, 10))
  assert upgraded.kind == .Direct and upgraded.answers == 0 and upgraded.changed_ms == 40
  let direct = paths.transition(.ProbeAnswered(upgraded, endpoint, 50, 10))
  assert direct.kind == .Direct and direct.answers == 1 and direct.changed_ms == 40
  let lost_direct = paths.transition(.RelayLost(direct, 60))
  assert lost_direct.kind == .Direct and !lost_direct.relay_ok
  assert lost_direct.answers == 1 and lost_direct.failures == 0 and lost_direct.changed_ms == 40
  let ready_direct = paths.transition(.RelayReady(lost_direct, 80))
  assert ready_direct.kind == .Direct and ready_direct.relay_ok
  assert ready_direct.answers == 1 and ready_direct.failures == 0 and ready_direct.changed_ms == 40
  let relay = paths.transition(.RelayReady(paths.initial(0), 100))
  let no_op_ready = paths.transition(.RelayReady(relay, 110))
  assert no_op_ready.kind == .Relay and no_op_ready.changed_ms == 100 and no_op_ready.answers == 0
  let none = paths.transition(.RelayLost(no_op_ready, 120))
  let no_op_lost = paths.transition(.RelayLost(none, 130))
  assert no_op_lost.kind == .None and no_op_lost.changed_ms == 120 and no_op_lost.answers == 0
  let transitions = [
    sim.Transition(
      at_ms: 25, peer: "beta", trigger: "RelayReady", before: answered, after: no_op_relay_ready,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 60, peer: "beta", trigger: "RelayLost", before: direct, after: lost_direct,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 80, peer: "beta", trigger: "RelayReady", before: lost_direct, after: ready_direct,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 110, peer: "beta", trigger: "RelayReady", before: relay, after: no_op_ready,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
    sim.Transition(
      at_ms: 130, peer: "beta", trigger: "RelayLost", before: none, after: no_op_lost,
      rtt_ms: -1, endpoint: null, nat: null,
    ),
  ]
  let violations = props.path_violations(transitions)
  assert violations.is_empty(), f"relay no-op regression: {violations[0]}"
}

test simulator_relay_outage_during_answered_relay_probes_has_no_violations {
  var cfg = sim.default_scenario(777)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg.relay_outage = sim.window(60, 300)
  let state = sim.run_to(cfg, 500)
  let violations = props.path_violations(state.transitions)
  assert violations.is_empty(), f"relay outage regression: {violations[0]}"
  let lost = state.transitions |> where { .trigger == "RelayLost" }
  assert lost.len() == 1
  assert lost[0].before.kind == .Relay and lost[0].before.answers > 0
  assert lost[0].after.kind == .None
  assert lost[0].after.answers == 0 and lost[0].after.failures == 0
  assert lost[0].after.changed_ms == lost[0].at_ms
  assert props.expiry_violations(state).is_empty()
}
