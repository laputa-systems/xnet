##! Path selection: relay first, direct upgrade with hysteresis, fallback and
##! answered-probe rebinding.

use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths

pure endpoint(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V4)
}

pure direct_state() -> paths.PathState {
  let remote = endpoint("192.0.2.1", 51820)
  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  let one = paths.transition(.ProbeAnswered(relay, remote, 100, 10))
  paths.transition(.ProbeAnswered(one, remote, 200, 10))
}

test nothing_is_direct_before_proven_answers_and_relay_ready {
  let start = paths.initial(0)
  assert start.kind == .None
  let remote = endpoint("192.0.2.1", 51820)
  let one = paths.transition(.ProbeAnswered(start, remote, 100, 10))
  assert one.kind == .None and one.answers == 1
  let two = paths.transition(.ProbeAnswered(one, remote, 200, 10))
  assert two.kind == .Direct
  let slow = paths.transition(.ProbeAnswered(start, remote, 100, paths.DIRECT_RTT_MS + 1))
  assert slow.kind == .None and slow.answers == 0
  let relay = paths.transition(.RelayReady(start, 10))
  assert relay.kind == .Relay and relay.relay_ok and paths.authorized(relay, 10)
  assert !paths.authorized(start, 10)
}

test direct_falls_back_to_relay_or_none {
  let start = paths.initial(0)
  let relay = paths.transition(.RelayReady(start, 10))
  let remote = endpoint("192.0.2.1", 51820)
  let direct_path = direct_state()
  assert direct_path.kind == .Direct and direct_path.relay_ok
  let miss = paths.transition(.ProbeFailed(direct_path, 300))
  assert miss.kind == .Direct and miss.failures == 1
  let miss2 = paths.transition(.ProbeFailed(miss, 400))
  assert miss2.kind == .Direct and miss2.failures == 2
  let miss3 = paths.transition(.ProbeFailed(miss2, 500))
  assert miss3.kind == .Relay and miss3.failures == 0
  let silenced = paths.transition(.Silence(direct_path, 200 + paths.SILENCE_MS + 1))
  assert silenced.kind == .Relay
  let early = paths.transition(.Silence(direct_path, 200 + paths.SILENCE_MS))
  assert early.kind == .Direct
  let without_relay = paths.transition(.ProbeAnswered(paths.transition(.ProbeAnswered(paths.initial(0), remote, 100, 10)), remote, 200, 10))
  assert without_relay.kind == .Direct and !without_relay.relay_ok
  let failed_once = paths.transition(.ProbeFailed(without_relay, 300))
  let failed_twice = paths.transition(.ProbeFailed(failed_once, 400))
  let lost = paths.transition(.ProbeFailed(failed_twice, 500))
  assert lost.kind == .None and lost.failures == 0
  assert !paths.authorized(lost, 600)
  let _ = relay
}

test relay_loss_stops_relay_traffic_and_leaves_direct_alone {
  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  let lost = paths.transition(.RelayLost(relay, 20))
  assert lost.kind == .None and !lost.relay_ok and !paths.authorized(lost, 30)
  let direct_path = direct_state()
  let lost_direct = paths.transition(.RelayLost(direct_path, 300))
  assert lost_direct.kind == .Direct and !lost_direct.relay_ok
  let fallback = paths.transition(.Silence(lost_direct, 300 + paths.SILENCE_MS + 1))
  assert fallback.kind == .None
  assert paths.transition(.ProbeFailed(relay, 30)).kind == .Relay
}

test relay_is_never_downgraded_by_probe_failures_and_answers_reset_failures {
  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  assert paths.transition(.ProbeFailed(relay, 20)).kind == .Relay
  let direct_path = direct_state()
  let miss = paths.transition(.ProbeFailed(direct_path, 300))
  let answered = paths.transition(.ProbeAnswered(miss, endpoint("192.0.2.1", 51820), 400, 15))
  assert answered.kind == .Direct and answered.failures == 0 and answered.last_rx_ms == 400
}

test only_answered_probes_rebind_direct_paths {
  let direct_path = direct_state()
  let roaming = paths.transition(.ProbeAnswered(direct_path, endpoint("192.0.2.9", 40000), 300, 20))
  assert roaming.kind == .Direct
  if let ep = roaming.endpoint { assert ep.address == "192.0.2.9" and ep.port == 40000 } else { fail "a rebound path needs an endpoint" }
  let relay = paths.transition(.RelayReady(paths.initial(0), 10))
  let relay_rebound = paths.transition(.ProbeAnswered(relay, endpoint("192.0.2.9", 40000), 100, 5))
  assert relay_rebound.endpoint == null
  assert relay_rebound.answers == 1
}

test timestamps_must_move_forward {
  let direct_path = direct_state()
  let stale = paths.transition(.ProbeAnswered(direct_path, endpoint("192.0.2.9", 40000), 50, 10))
  assert stale.endpoint == direct_path.endpoint
  let backwards_nat = paths.transition(.NatObserved(direct_path, .Symmetric, 50))
  assert backwards_nat.nat == .Unknown
  let current = paths.transition(.NatObserved(direct_path, .Symmetric, 300))
  assert current.nat == .Symmetric
  let future = paths.transition(.ProbeAnswered(direct_path, endpoint("192.0.2.9", 40000), 100, -1))
  assert future.endpoint == direct_path.endpoint
}

test nat_observation_preserves_path {
  let state = paths.transition(.NatObserved(paths.initial(0), .Symmetric, 0))
  assert state.kind == .None and state.nat == .Symmetric
  assert paths.silent(paths.initial(0), 100000) == false
  assert !paths.authorized(paths.initial(0), 0)
}
