##! Deterministic virtual-clock path selection, hysteresis, rebinding and NAT observation.

use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use path.machine as machine

pure endpoint(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V4)
}

pure kind_text(kind: paths.PathKind) -> Str {
  if kind == .None { return "none" }
  if kind == .Relay { return "relay" }
  "direct"
}

pure nat_text(nat: paths.NatType) -> Str {
  if nat == .Unknown { return "unknown" }
  if nat == .Open { return "open" }
  if nat == .Cone { return "cone" }
  if nat == .Symmetric { return "symmetric" }
  "blocked"
}

pure flag_text(flag: Bool) -> Str {
  if flag { "true" } else { "false" }
}

pure endpoint_text(observed: ctl.Endpoint?) -> Str {
  if let ep = observed { f"{ep.address}:{ep.port}" } else { "none" }
}

pure state_text(current: machine.Machine) -> Str {
  let ps = current.path
  f"{kind_text(ps.kind)}|{endpoint_text(ps.endpoint)}|{ps.answers}|{ps.failures}|{ps.last_rx_ms ?? -1}|{nat_text(ps.nat)}|{flag_text(ps.relay_ok)}|{current.probes_sent}|{current.next_probe_ms}"
}

pure direct_at(target: ctl.Endpoint) -> Result[machine.Machine] {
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
  assert current.path.kind == .None and !current.path.relay_ok
  assert !paths.authorized(current.path, 0)
  current = machine.observe_endpoint(current, target)
  assert current.path.endpoint == null and current.candidate != null
  current = machine.relay_ready(current, 0)
  assert current.path.kind == .Relay and current.path.relay_ok and current.path.endpoint == null
  assert paths.authorized(current.path, 0)

  let tick0 = machine.tick(current, 0)
  assert tick0.probes.len() == 1 and tick0.probes[0] == target
  assert tick0.machine.probes_sent == 1
  assert tick0.machine.next_probe_ms == machine.PROBE_INTERVAL_MS
  let early = machine.tick(tick0.machine, machine.PROBE_INTERVAL_MS - 1)
  assert early.probes.is_empty() and early.machine.probes_sent == 1

  let slow = machine.probe_answered(tick0.machine, target, 100, paths.DIRECT_RTT_MS + 1)
  assert slow.path.kind == .Relay and slow.path.answers == 0 and slow.path.endpoint == null
  let first = machine.probe_answered(tick0.machine, target, 100, 20)
  assert first.path.kind == .Relay and first.path.answers == 1 and first.path.relay_ok
  let due = machine.tick(first, 1100)
  assert due.probes.len() == 1 and due.probes[0] == target
  assert due.machine.probes_sent == 2
  let upgraded = machine.probe_answered(due.machine, target, 1200, 20)
  assert upgraded.path.kind == .Direct and upgraded.path.answers == 0
  assert upgraded.path.failures == 0 and upgraded.path.last_rx_ms == 1200
  assert upgraded.path.changed_ms == 1200
  if let ep = upgraded.path.endpoint {
    assert ep == target
  } else {
    fail "an upgraded direct path needs an endpoint"
  }
  let lost = machine.relay_lost(upgraded, 1300)
  assert lost.path.kind == .Direct and !lost.path.relay_ok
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
  assert fail3.path.kind == .Relay and fail3.path.failures == 0 and fail3.path.relay_ok
  assert fail3.path.changed_ms == 900
  if let ep = fail3.path.endpoint { assert ep == target } else { fail "fallback keeps the known endpoint" }

  let relayed_failed = machine.probe_failed(fail3, 1000)
  assert relayed_failed.path.kind == .Relay

  var fresh = machine.observe_endpoint(machine.start(0), target)
  fresh = machine.probe_answered(fresh, target, 100, 20)
  fresh = machine.probe_answered(fresh, target, 200, 20)
  assert fresh.path.kind == .Direct and !fresh.path.relay_ok
  assert paths.authorized(fresh.path, 300)
  let nf1 = machine.probe_failed(fresh, 300)
  let nf2 = machine.probe_failed(nf1, 400)
  let nf3 = machine.probe_failed(nf2, 500)
  assert nf3.path.kind == .None and !nf3.path.relay_ok and nf3.path.changed_ms == 500
  assert !paths.authorized(nf3.path, 600)
}

test silence_falls_back_after_silence_window {
  let target = endpoint("192.0.2.12", 51820)
  let direct = direct_at(target)?
  let almost = machine.tick(direct, 200 + paths.SILENCE_MS)
  assert almost.machine.path.kind == .Direct
  let silent = machine.tick(direct, 200 + paths.SILENCE_MS + 1)
  assert silent.machine.path.kind == .Relay
  assert silent.machine.path.relay_ok and silent.machine.path.changed_ms == 200 + paths.SILENCE_MS + 1
  assert silent.probes.len() == 1 and silent.probes[0] == target

  let lost = machine.relay_lost(direct, 250)
  assert lost.path.kind == .Direct and !lost.path.relay_ok
  let without_relay = machine.tick(lost, 200 + paths.SILENCE_MS + 1)
  assert without_relay.machine.path.kind == .None and !without_relay.machine.path.relay_ok
  assert !paths.authorized(without_relay.machine.path, 200 + paths.SILENCE_MS + 1)

  let relayed = machine.relay_ready(machine.observe_endpoint(machine.start(0), target), 0)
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
  let stale = machine.probe_answered(current, moved, 100, 10)
  if let ep = stale.path.endpoint { assert ep == target } else { fail "stale probe moved the endpoint" }

  let relayed = machine.relay_ready(machine.observe_endpoint(machine.start(0), moved), 0)
  assert relayed.path.endpoint == null
  let probe = machine.tick(relayed, 0)
  assert probe.probes.len() == 1 and probe.probes[0] == moved
  assert probe.machine.path.endpoint == null
}

test nat_observation_preserves_path {
  let target = endpoint("192.0.2.30", 51820)
  let direct = direct_at(target)?
  let symmetric = machine.observe_nat(direct, .Symmetric, 300)
  assert symmetric.path.nat == .Symmetric and symmetric.path.kind == .Direct
  if let ep = symmetric.path.endpoint { assert ep == target } else { fail "NAT observation dropped the endpoint" }
  let stale = machine.observe_nat(direct, .Cone, 150)
  assert stale.path.nat == .Unknown
  let relayed = machine.relay_ready(machine.start(0), 0)
  let cone = machine.observe_nat(relayed, .Cone, 10)
  assert cone.path.nat == .Cone and cone.path.kind == .Relay and cone.path.endpoint == null
  let blocked = machine.observe_nat(cone, .Blocked, 20)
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
  current = machine.observe_nat(current, .Symmetric, 1400)
  trace += [state_text(current)]
  current = machine.probe_failed(current, 1500)
  current = machine.probe_failed(current, 1600)
  current = machine.probe_failed(current, 1700)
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
  assert first[0] == "none|none|0|0|-1|unknown|false|0|0"
  assert first[1] == "relay|none|0|0|-1|unknown|true|0|0"
  assert first[2] == "p1|192.0.2.40"
  assert first[3] == "relay|none|1|0|-1|unknown|true|1|1100"
  assert first[4] == "direct|192.0.2.40:51820|0|0|200|unknown|true|1|1200"
  assert first[5] == "direct|192.0.2.40:51820|0|1|200|unknown|true|1|1300"
  assert first[7] == "p1|192.0.2.41"
  assert first[8] == "direct|192.0.2.41:41000|1|0|1300|unknown|true|2|2300"
  assert first[10] == "relay|192.0.2.41:41000|0|0|1300|symmetric|true|2|2700"
  assert first[11] == "relay|192.0.2.41:41000|0|0|1300|symmetric|true|3|21000"
}
