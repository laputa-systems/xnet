##! Deterministic virtual-clock path selection, hysteresis, rebinding and NAT observation.

use contracts.identity as id
use contracts.path as paths
use path.machine as machine

pure endpoint(address: Str, port: Int) -> paths.Endpoint {
  paths.Endpoint(address:, port:, family: .V4)
}

pure kind_text(kind: paths.PathKind) -> Str {
  if kind == .None { "none" } else if kind == .Relay { "relay" } else { "direct" }
}

pure nat_text(nat: paths.NatType) -> Str {
  if nat == .Unknown { return "unknown" }
  if nat == .Open { return "open" }
  if nat == .Cone { return "cone" }
  if nat == .Symmetric { return "symmetric" }
  "blocked"
}

pure endpoint_text(observed: paths.Endpoint?) -> Str {
  if let ep = observed { f"{ep.address}:{ep.port}" } else { "none" }
}

pure state_text(current: machine.Machine) -> Str {
  let ps = current.path
  f"{kind_text(ps.kind)}|{endpoint_text(ps.endpoint)}|{ps.answers}|{ps.failures}|{ps.last_rx_ms ?? -1}|{nat_text(ps.nat)}|{current.probes_sent}|{current.next_probe_ms}"
}

pure direct_at(target: paths.Endpoint) -> Result[machine.Machine] {
  var current = machine.observe_endpoint(machine.start(0), target)
  current = machine.relay_ready(current, 0)
  current = machine.probe_answered(current, target, 100, 20)
  assert current.path.kind == .Relay
  current = machine.probe_answered(current, target, 200, 20)
  assert current.path.kind == .Direct
  Ok(current)
}

test relay_first_then_upgrades_after_good_answers {
  let target = endpoint("192.0.2.10", 51820)
  var current = machine.start(0)
  assert current.path.kind == .None
  current = machine.observe_endpoint(current, target)
  assert current.path.endpoint == null and current.candidate != null
  current = machine.relay_ready(current, 0)
  assert current.path.kind == .Relay and current.path.endpoint == null

  let tick0 = machine.tick(current, 0)
  assert tick0.probes.len() == 1 and tick0.probes[0] == target
  assert tick0.machine.probes_sent == 1
  assert tick0.machine.next_probe_ms == machine.PROBE_INTERVAL_MS
  let early = machine.tick(tick0.machine, machine.PROBE_INTERVAL_MS - 1)
  assert early.probes.is_empty() and early.machine.probes_sent == 1

  let slow = machine.probe_answered(tick0.machine, target, 100, paths.DIRECT_RTT_MS + 1)
  assert slow.path.kind == .Relay and slow.path.answers == 0 and slow.path.endpoint == null
  let first = machine.probe_answered(tick0.machine, target, 100, 20)
  assert first.path.kind == .Relay and first.path.answers == 1
  let due = machine.tick(first, 1100)
  assert due.probes.len() == 1 and due.probes[0] == target
  assert due.machine.probes_sent == 2
  let upgraded = machine.probe_answered(due.machine, target, 1200, 20)
  assert upgraded.path.kind == .Direct and upgraded.path.answers == 0
  assert upgraded.path.failures == 0 and upgraded.path.last_rx_ms == 1200
  if let ep = upgraded.path.endpoint {
    assert ep == target
  } else {
    fail "an upgraded direct path needs an endpoint"
  }
}

test slow_answers_reset_progress_and_failures_keep_hysteresis {
  let target = endpoint("192.0.2.11", 51820)
  let relayed = machine.relay_ready(machine.observe_endpoint(machine.start(0), target), 0)
  let one = machine.probe_answered(relayed, target, 100, 20)
  assert one.path.answers == 1
  let reset = machine.probe_answered(one, target, 200, paths.DIRECT_RTT_MS + 1)
  assert reset.path.kind == .Relay and reset.path.answers == 0
  let almost = machine.probe_answered(reset, target, 300, 20)
  assert almost.path.kind == .Relay and almost.path.answers == 1
  let direct = machine.probe_answered(almost, target, 400, 20)
  assert direct.path.kind == .Direct

  let miss1 = machine.probe_failed(direct, 500)
  let miss2 = machine.probe_failed(miss1, 600)
  assert miss1.path.kind == .Direct and miss1.path.failures == 1
  assert miss2.path.kind == .Direct and miss2.path.failures == 2
  let recovered = machine.probe_answered(miss2, target, 650, 30)
  assert recovered.path.kind == .Direct and recovered.path.failures == 0
  let fail1 = machine.probe_failed(recovered, 700)
  let fail2 = machine.probe_failed(fail1, 800)
  let fail3 = machine.probe_failed(fail2, 900)
  assert fail3.path.kind == .Relay and fail3.path.failures == 0
  if let ep = fail3.path.endpoint { assert ep == target } else { fail "fallback keeps the known endpoint" }
}

test silence_falls_back_after_silence_window {
  let target = endpoint("192.0.2.12", 51820)
  let direct = direct_at(target)?
  let almost = machine.tick(direct, 200 + paths.SILENCE_MS)
  assert almost.machine.path.kind == .Direct
  let silent = machine.tick(direct, 200 + paths.SILENCE_MS + 1)
  assert silent.machine.path.kind == .Relay
  assert silent.probes.len() == 1 and silent.probes[0] == target
  let relayed = machine.relay_ready(machine.observe_endpoint(machine.start(0), target), 0)
  let relayed_failed = machine.probe_failed(relayed, 100)
  assert relayed_failed.path.kind == .Relay
  let relayed_silent = machine.tick(relayed, paths.SILENCE_MS + 1)
  assert relayed_silent.machine.path.kind == .Relay
}

test endpoint_rebinds_only_on_answered_probe {
  let target = endpoint("192.0.2.20", 51820)
  let moved = endpoint("192.0.2.21", 40000)
  var current = direct_at(target)?
  current = machine.observe_endpoint(current, moved)
  if let ep = current.path.endpoint { assert ep == target } else { fail "direct path lost its endpoint" }
  if let candidate = current.candidate { assert candidate == moved } else { fail "observed endpoint was not recorded" }
  let due = machine.tick(current, 1200)
  assert due.probes.len() == 1 and due.probes[0] == moved
  if let ep = due.machine.path.endpoint { assert ep == target } else { fail "observation moved the path endpoint" }
  let adopted = machine.probe_answered(due.machine, moved, 1300, 25)
  assert adopted.path.kind == .Direct
  if let ep = adopted.path.endpoint { assert ep == moved } else { fail "answered probe did not adopt the endpoint" }

  let relayed = machine.relay_ready(machine.observe_endpoint(machine.start(0), moved), 0)
  assert relayed.path.endpoint == null
  let probe = machine.tick(relayed, 0)
  assert probe.probes.len() == 1 and probe.probes[0] == moved
  assert probe.machine.path.endpoint == null
}

test nat_observation_preserves_path {
  let target = endpoint("192.0.2.30", 51820)
  let direct = direct_at(target)?
  let symmetric = machine.observe_nat(direct, .Symmetric)
  assert symmetric.path.nat == .Symmetric and symmetric.path.kind == .Direct
  if let ep = symmetric.path.endpoint { assert ep == target } else { fail "NAT observation dropped the endpoint" }
  let relayed = machine.relay_ready(machine.start(0), 0)
  let cone = machine.observe_nat(relayed, .Cone)
  assert cone.path.nat == .Cone and cone.path.kind == .Relay and cone.path.endpoint == null
  let blocked = machine.observe_nat(cone, .Blocked)
  assert blocked.path.nat == .Blocked and blocked.path.kind == .Relay
}

pure scenario() -> Result[List[Str]] {
  let target = endpoint("192.0.2.40", 51820)
  let moved = endpoint("192.0.2.41", 41000)
  var current = machine.start(0)
  var trace: List[Str] = [state_text(current)]
  current = machine.observe_endpoint(current, target)
  current = machine.relay_ready(current, 0)
  trace += [state_text(current)]
  let first = machine.tick(current, 0)
  trace += [f"p{first.probes.len()}|{first.probes[0].address}"]
  current = machine.probe_answered(first.machine, target, 100, 15)
  trace += [state_text(current)]
  current = machine.probe_answered(current, target, 200, 15)
  trace += [state_text(current)]
  current = machine.probe_failed(current, 300)
  trace += [state_text(current)]
  current = machine.observe_endpoint(current, moved)
  trace += [state_text(current)]
  let second = machine.tick(current, 1300)
  trace += [f"p{second.probes.len()}|{second.probes[0].address}"]
  current = machine.probe_answered(second.machine, moved, 1300, 25)
  trace += [state_text(current)]
  current = machine.observe_nat(current, .Symmetric)
  trace += [state_text(current)]
  current = machine.probe_failed(current, 1400)
  current = machine.probe_failed(current, 1500)
  current = machine.probe_failed(current, 1600)
  trace += [state_text(current)]
  current = machine.tick(current, 20000).machine
  trace += [state_text(current)]
  Ok(trace)
}

test fixed_scenario_is_deterministic {
  let first = scenario()?
  let second = scenario()?
  assert first.len() == 12
  assert first == second
  assert first[0] == "none|none|0|0|-1|unknown|0|0"
  assert first[2] == "p1|192.0.2.40"
  assert first[3] == "relay|none|1|0|-1|unknown|1|1100"
  assert first[4] == "direct|192.0.2.40:51820|0|0|200|unknown|1|1200"
  assert first[8] == "direct|192.0.2.41:41000|1|0|1300|unknown|2|2300"
  assert first[10] == "relay|192.0.2.41:41000|0|0|1300|symmetric|2|2600"
}
