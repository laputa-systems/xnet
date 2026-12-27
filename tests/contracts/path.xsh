##! Path selection: relay first, direct upgrade with hysteresis, fallback and rebinding.

use contracts.identity as id
use contracts.path as paths

pure endpoint(address: Str, port: Int) -> paths.Endpoint {
  paths.Endpoint(address:, port:, family: .V4)
}

test nothing_is_direct_before_a_proven_answer {
  let start = paths.initial(0)
  assert start.kind == .None
  let relay = paths.transition(.RelayReady(start))
  assert relay.kind == .Relay
  let one = paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.1", 51820), 100, 20))
  assert one.kind == .Relay and one.answers == 1
  let slow = paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.1", 51820), 100, paths.DIRECT_RTT_MS + 1))
  assert slow.kind == .Relay and slow.answers == 0
  let two = paths.transition(.ProbeAnswered(one, endpoint("192.0.2.1", 51820), 200, 20))
  assert two.kind == .Direct and two.endpoint != null
}

test direct_falls_back_after_repeated_failures_or_silence {
  let start = paths.initial(0)
  let relay = paths.transition(.RelayReady(start))
  let direct = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.1", 51820), 100, 10)), endpoint("192.0.2.1", 51820), 200, 10))
  assert direct.kind == .Direct
  let miss = paths.transition(.ProbeFailed(direct))
  assert miss.kind == .Direct and miss.failures == 1
  let miss2 = paths.transition(.ProbeFailed(miss))
  assert miss2.kind == .Direct and miss2.failures == 2
  let miss3 = paths.transition(.ProbeFailed(miss2))
  assert miss3.kind == .Relay and miss3.failures == 0
  let silent = paths.transition(.Silence(direct))
  assert silent.kind == .Relay
  let none_start = paths.transition(.RelayReady(start))
  assert paths.transition(.Silence(none_start)).kind == .Relay
}

test relay_is_never_downgraded_by_probe_failures_and_direct_answers_reset_failures {
  let relay = paths.transition(.RelayReady(paths.initial(0)))
  assert paths.transition(.ProbeFailed(relay)).kind == .Relay
  let direct = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.1", 51820), 100, 10)), endpoint("192.0.2.1", 51820), 200, 10))
  let miss = paths.transition(.ProbeFailed(direct))
  let answered = paths.transition(.ProbeAnswered(miss, endpoint("192.0.2.1", 51820), 300, 15))
  assert answered.kind == .Direct and answered.failures == 0
}

test only_answered_probes_rebind_direct_paths {
  let relay = paths.transition(.RelayReady(paths.initial(0)))
  let direct = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.1", 51820), 100, 10)), endpoint("192.0.2.1", 51820), 200, 10))
  let roaming = paths.transition(.Rebind(direct, endpoint("192.0.2.9", 40000), 300))
  assert roaming.kind == .Direct
  if let ep = roaming.endpoint { assert ep.address == "192.0.2.9" } else { fail "a rebound path needs an endpoint" }
  let relay_rebind = paths.transition(.Rebind(relay, endpoint("192.0.2.9", 40000), 300))
  assert relay_rebind.endpoint == null
}

test nat_observation_preserves_path {
  let state = paths.transition(.NatObserved(paths.initial(0), .Symmetric))
  assert state.kind == .None and state.nat == .Symmetric
}
