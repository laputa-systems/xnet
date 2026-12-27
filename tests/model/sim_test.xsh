##! Simulator determinism, link impairment, NAT and outage model tests.

use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use contracts.relay
use sim

pure beta_endpoint() -> ctl.Endpoint {
  sim.endpoint_v4("192.0.2.2", 51820)
}

pure ctl_endpoint(port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address: "192.0.2.2", port:, family: id.V4)
}

pure trace_has(state: sim.Sim, needle: Str) -> Bool {
  state.trace |> any { .find(needle) != null }
}

pure open_scenario(seed: Int) -> sim.Scenario {
  var cfg = sim.default_scenario(seed)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10))]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 50
  cfg
}

test same_seed_produces_identical_trace_and_state {
  var cfg = sim.default_scenario(424242)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Open)]
  cfg.links = [
    sim.pair(
      cfg.local, "beta",
      sim.link(
        latency_ms: 20, jitter_ms: 5, loss_ppm: 200000, dup_ppm: 100000,
        reorder_ppm: 100000, reorder_extra_ms: 30, bandwidth_bps: 10000,
      ),
    ),
  ]
  cfg.probe_interval_ms = 50
  cfg.probe_timeout_ms = 200
  let first = sim.run_to(cfg, 2000)
  let second = sim.run_to(cfg, 2000)
  assert first.trace == second.trace
  assert first.transitions.len() == second.transitions.len()
  assert first.transmissions.len() == second.transmissions.len()
  assert first.now_ms == 2000 and second.now_ms == 2000
  assert sim.path_state(first, "beta") == sim.path_state(second, "beta")
  assert sim.stat(first, "probe_answers") == sim.stat(second, "probe_answers")
  var other_cfg = cfg
  other_cfg.seed = 777
  let other = sim.run_to(other_cfg, 2000)
  assert first.trace != other.trace
}

test virtual_clock_is_virtual_milliseconds {
  let cfg = open_scenario(1)
  let state = sim.run_to(cfg, 1234)
  assert state.now_ms == 1234
  assert ! state.trace.is_empty()
  assert state.trace[0].starts_with("0 init seed=1")
}

test link_latency_and_rtt_are_modeled_in_virtual_time {
  var cfg = open_scenario(7)
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 25))]
  cfg.probe_interval_ms = 1000
  cfg.probe_timeout_ms = 500
  let state = sim.run_to(cfg, 100)
  let answers = state.transitions |> where { .trigger == "ProbeAnswered" }
  assert answers.len() == 1
  assert answers[0].at_ms == 50
  assert answers[0].rtt_ms == 50
  assert answers[0].after.answers == 1
  assert answers[0].after.kind == .Relay
}

test total_loss_drops_probes_without_upgrading {
  var cfg = open_scenario(8)
  cfg.links = [sim.pair(cfg.local, "beta", sim.link(latency_ms: 10, loss_ppm: 1000000))]
  cfg.probe_interval_ms = 1000
  cfg.probe_timeout_ms = 50
  let state = sim.run_to(cfg, 200)
  assert sim.stat(state, "dropped_loss") > 0
  assert sim.stat(state, "probe_answers") == 0
  assert sim.stat(state, "probe_timeouts") == 1
  assert sim.path_state(state, "beta").kind == .Relay
  assert state.transmissions[0].dropped
  assert state.transmissions[0].reason == "loss"
}

test duplicate_and_reorder_are_deterministic_and_deduped {
  var dup_cfg = open_scenario(9)
  dup_cfg.links = [
    sim.pair(
      dup_cfg.local, "beta",
      sim.link(latency_ms: 10, dup_ppm: 1000000, reorder_ppm: 1000000, reorder_extra_ms: 40),
    ),
  ]
  dup_cfg.probe_interval_ms = 1000
  dup_cfg.probe_timeout_ms = 500
  let state = sim.run_to(dup_cfg, 300)
  assert sim.stat(state, "duplicated") > 0
  assert sim.stat(state, "dropped_duplicate") > 0
  assert sim.stat(state, "reordered") > 0
  assert trace_has(state, "duplicate packet=")
  assert trace_has(state, "drop-duplicate")
  assert trace_has(state, "reorder packet=")
  let answers = state.transitions |> where { .trigger == "ProbeAnswered" }
  assert answers.len() == 1
  assert answers[0].rtt_ms == 100
}

test bandwidth_serializes_queued_packets {
  var cfg = open_scenario(10)
  cfg.links = [
    sim.pair(cfg.local, "beta", sim.link(latency_ms: 0, bandwidth_bps: 8000)),
  ]
  cfg.probe_interval_ms = 20
  cfg.probe_timeout_ms = 500
  let state = sim.run_to(cfg, 400)
  let probe_sends = state.transmissions |> where { .from == cfg.local }
  assert probe_sends.len() >= 2
  assert probe_sends[0].serialization_ms == 64
  assert probe_sends[0].arrival_ms == 64
  assert probe_sends[1].at_ms < probe_sends[1].start_ms
  assert probe_sends[1].start_ms >= probe_sends[0].arrival_ms
  assert sim.path_state(state, "beta").kind == .Direct
}

test nat_open_and_cone_upgrade_to_direct {
  let reachable: List[sim.NatKind] = [.Open, .Cone]
  for nat in reachable {
    var cfg = open_scenario(12)
    cfg.peers = [sim.peer("beta", beta_endpoint(), nat)]
    cfg.probe_interval_ms = 50
    let state = sim.run_to(cfg, 300)
    assert sim.path_state(state, "beta").kind == .Direct
    assert sim.path_state(state, "beta").relay_ok
    assert sim.stat(state, "upgrades") == 1
    assert sim.stat(state, "fallbacks") == 0
  }
}

test nat_symmetric_cgnat_and_blocked_stay_on_relay {
  let blocked_kinds: List[sim.NatKind] = [.Symmetric, .Cgnat, .Blocked]
  for nat in blocked_kinds {
    var cfg = open_scenario(13)
    cfg.peers = [sim.peer("beta", beta_endpoint(), nat)]
    cfg.probe_interval_ms = 50
    let state = sim.run_to(cfg, 400)
    assert sim.path_state(state, "beta").kind == .Relay
    assert sim.path_state(state, "beta").relay_ok
    assert sim.stat(state, "probe_answers") == 0
    assert sim.stat(state, "dropped_nat") > 0
    assert sim.stat(state, "probe_timeouts") > 0
    assert trace_has(state, "probe-blocked peer=beta")
  }
  var blocked = open_scenario(14)
  blocked.udp_blocked = true
  blocked.probe_interval_ms = 50
  let blocked_state = sim.run_to(blocked, 400)
  assert sim.path_state(blocked_state, "beta").kind == .Relay
  assert sim.stat(blocked_state, "probe_answers") == 0
  assert trace_has(blocked_state, "reason=udp-blocked")
}

test relay_outage_blocks_relay_only_traffic {
  var cfg = sim.default_scenario(15)
  cfg.peers = [sim.peer("beta", beta_endpoint(), .Symmetric)]
  cfg.relay_outage = sim.window(100, 300)
  var state = sim.run_to(cfg, 0)
  let self_bind = sim.bind_relay(state, "self", ctl_endpoint(51820), 600000)
  assert self_bind.ok
  state = self_bind.sim
  let peer_bind = sim.bind_relay(state, "beta", ctl_endpoint(51821), 600000)
  assert peer_bind.ok
  state = peer_bind.sim
  let before = sim.relay_send(state, "self", "beta", 64)
  assert before.outcome == .Delivered
  state = sim.advance(before.sim, 150)
  assert sim.path_state(state, "beta").kind == .None
  assert !sim.path_state(state, "beta").relay_ok
  let during = sim.relay_send(state, "self", "beta", 64)
  assert during.outcome == .Unavailable
  state = sim.advance(during.sim, 300)
  assert sim.path_state(state, "beta").kind == .Relay
  let after = sim.relay_send(state, "self", "beta", 64)
  assert after.outcome == .Delivered
  state = after.sim
  assert sim.delivery_count(state, "self", "beta", "relay") == 2
  assert trace_has(state, "relay-unavailable self>beta")
  let lost = state.transitions |> where { .trigger == "RelayLost" }
  assert lost.len() == 1 and lost[0].after.kind == .None
  let restored = state.transitions |> where { .trigger == "RelayReady" and .at_ms == 300 }
  assert restored.len() == 1 and restored[0].after.kind == .Relay
}

test relay_disabled_initially_allows_direct_but_not_relay_only {
  var direct_cfg = open_scenario(16)
  direct_cfg.relay_available = false
  direct_cfg.probe_interval_ms = 50
  let direct_state = sim.run_to(direct_cfg, 300)
  assert sim.path_state(direct_state, "beta").kind == .Direct
  assert !sim.path_state(direct_state, "beta").relay_ok
  assert direct_state.transitions |> all { .trigger != "RelayReady" }

  var relay_cfg = open_scenario(17)
  relay_cfg.relay_available = false
  relay_cfg.peers = [sim.peer("beta", beta_endpoint(), .Symmetric)]
  let relay_state = sim.run_to(relay_cfg, 300)
  assert sim.path_state(relay_state, "beta").kind == .None
  assert !paths.authorized(sim.path_state(relay_state, "beta"), 300)
  assert sim.stat(relay_state, "probe_answers") == 0
}
