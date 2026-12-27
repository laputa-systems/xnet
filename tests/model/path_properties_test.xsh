##! Path upgrade, fallback, rebind and hysteresis properties with fixed seeds.

use contracts.path as paths
use properties as props
use sim

pure beta_endpoint() -> paths.Endpoint {
  sim.endpoint_v4("192.0.2.2", 51820)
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
  assert props.path_violations(at_boundary.transitions).is_empty()
}

test rebind_requires_authenticated_answer_and_ignores_injection {
  var cfg = sim.default_scenario(24)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  let rebound = sim.endpoint_v4("198.51.100.9", 40000)
  let injected = sim.endpoint_v4("203.0.113.99", 12345)
  cfg.rebinds = [sim.RebindPlan(at_ms: 200, peer: "beta", endpoint: rebound)]
  cfg.injections = [sim.InjectionPlan(at_ms: 150, endpoint: injected)]
  let state = sim.run_to(cfg, 500)
  assert sim.path_state(state, "beta").kind == .Direct
  let after_rebind = sim.path_state(state, "beta").endpoint
  assert after_rebind != null and after_rebind == rebound
  let rebinds = state.transitions |> where { .trigger == "Rebind" }
  assert rebinds.len() == 1 and rebinds[0].at_ms == 200
  let has_injection = state.trace |> any { .find("drop-unauthenticated") != null }
  assert has_injection
  let saw_injected = state.transitions |> any {
    .endpoint == injected or .after.endpoint == injected
  }
  assert !saw_injected
  assert sim.stat(state, "injections_ignored") == 1
  assert props.path_violations(state.transitions).is_empty()
}

test rebind_on_relay_does_not_change_path {
  var cfg = sim.default_scenario(25)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Symmetric)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.rebinds = [
    sim.RebindPlan(at_ms: 100, peer: "beta", endpoint: sim.endpoint_v4("198.51.100.9", 40000)),
  ]
  let state = sim.run_to(cfg, 200)
  assert sim.path_state(state, "beta").kind == .Relay
  assert sim.path_state(state, "beta").endpoint == null
  let rebinds = state.transitions |> where { .trigger == "Rebind" }
  assert rebinds.len() == 1
  assert rebinds[0].before.kind == .Relay and rebinds[0].after.kind == .Relay
  assert props.path_violations(state.transitions).is_empty()
}

test mutant_direct_on_first_answer_fails_property {
  var cfg = sim.default_scenario(26)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  let normal = sim.run_to(cfg, 300)
  assert props.path_violations(normal.transitions).is_empty()
  cfg.mutant = .DirectOnFirstAnswer
  let mutant = sim.run_to(cfg, 300)
  let violations = props.path_violations(mutant.transitions)
  assert !violations.is_empty()
  let premature = mutant.transitions |> any {
    .before.kind != paths.Direct and .after.kind == paths.Direct
      and .before.answers + 1 < paths.UPGRADE_ANSWERS
  }
  assert premature
}

test mutant_silence_never_falls_back_fails_property {
  var cfg = sim.default_scenario(27)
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
  assert !violations.is_empty()
}
