##! Pure property checkers over simulator traces for xnet qualification.
##!
##! Violations are returned as strings so tests can prove a passing run has
##! none and a deliberate mutant run produces at least one.

use contracts.control as ctl
use contracts.path as paths
use sim

pure same_state(left: paths.PathState, right: paths.PathState) -> Bool {
  left.kind == right.kind
    and left.endpoint == right.endpoint
    and left.answers == right.answers
    and left.failures == right.failures
    and left.last_rx_ms == right.last_rx_ms
    and left.changed_ms == right.changed_ms
    and left.nat == right.nat
}

pure expect(ok: Bool, label: Str, peer: Str, trigger: Str, at_ms: Int, out: List[Str]) -> List[Str] {
  return out when ok
  [@out, f"at={at_ms} peer={peer} trigger={trigger} {label}"]
}

pure check_probe_answer(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if before.kind == .Direct {
    next = expect(after.kind == .Direct, "direct path dropped by an answered probe", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.failures == 0, "answered probe did not reset failures", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.answers == before.answers + 1, "answered probe counter did not advance", change.peer, change.trigger, change.at_ms, next)
    let adopted = before.endpoint == after.endpoint or (change.endpoint != null and after.endpoint == change.endpoint)
    next = expect(adopted, "answered probe adopted an unexpected endpoint", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  if change.rtt_ms > paths.DIRECT_RTT_MS {
    next = expect(after.kind == before.kind, "slow probe upgraded to direct", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.answers == 0, "slow probe did not reset consecutive answers", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.endpoint == before.endpoint, "slow probe changed endpoint", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.last_rx_ms == before.last_rx_ms, "slow probe refreshed last_rx", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  if before.answers + 1 >= paths.UPGRADE_ANSWERS {
    next = expect(after.kind == .Direct, "enough good answers did not upgrade", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.endpoint != null and after.endpoint == change.endpoint, "upgrade endpoint is not the answered endpoint", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.failures == 0 and after.answers == 0, "upgraded direct state did not reset counters", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.last_rx_ms == change.at_ms, "upgraded direct state lacks the answer time", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  next = expect(after.kind == before.kind, "premature direct upgrade", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.answers == before.answers + 1, "good probe answer was not counted", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.failures == 0, "good probe answer did not reset failures", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.endpoint == before.endpoint, "good probe changed endpoint before upgrade", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.last_rx_ms == before.last_rx_ms, "good probe refreshed last_rx before upgrade", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_probe_failed(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if before.kind != .Direct {
    next = expect(after.kind == before.kind, "probe failure moved a non-direct path", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.answers == 0 and after.failures == 0, "probe failure left counters on a non-direct path", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.endpoint == before.endpoint, "probe failure changed endpoint", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  let failures = before.failures + 1
  if failures >= paths.DOWNGRADE_FAILURES {
    next = expect(after.kind == .Relay, "direct path did not fall back after DOWNGRADE_FAILURES", change.peer, change.trigger, change.at_ms, next)
    next = expect(after.failures == 0 and after.answers == 0, "fallback did not reset counters", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  next = expect(after.kind == .Direct, "direct path fell back before DOWNGRADE_FAILURES", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.failures == failures, "direct failure count did not advance", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.answers == 0, "direct failure did not reset answers", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.endpoint == before.endpoint, "direct failure changed endpoint", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_silence(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if before.kind != .Direct {
    next = expect(same_state(after, before), "silence changed a non-direct path", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  next = expect(paths.silent(before, change.at_ms), "silence fired before SILENCE_MS elapsed", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.kind == .Relay, "silent direct path did not fall back to relay", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.failures == 0 and after.answers == 0, "silence fallback did not reset counters", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_rebind(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if before.kind != .Direct {
    next = expect(same_state(after, before), "rebind changed a non-direct path", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  next = expect(after.kind == .Direct, "rebind dropped a direct path", change.peer, change.trigger, change.at_ms, next)
  next = expect(change.endpoint != null and after.endpoint == change.endpoint, "rebind did not adopt the authenticated endpoint", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.answers == before.answers, "rebind changed the answer counter", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.failures == 0, "rebind did not reset failures", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.last_rx_ms == change.at_ms, "rebind did not record receive time", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_relay_ready(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if before.kind == .Direct {
    next = expect(same_state(after, before), "relay readiness downgraded direct", change.peer, change.trigger, change.at_ms, next)
    return next
  }
  next = expect(after.kind == .Relay, "relay readiness did not select relay", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.endpoint == before.endpoint, "relay readiness changed endpoint", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.answers == 0 and after.failures == 0, "relay readiness left counters set", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.nat == before.nat, "relay readiness changed NAT", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_nat_observed(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  next = expect(after.kind == before.kind, "nat observation changed path kind", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.endpoint == before.endpoint, "nat observation changed endpoint", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.answers == before.answers and after.failures == before.failures, "nat observation changed counters", change.peer, change.trigger, change.at_ms, next)
  next = expect(after.last_rx_ms == before.last_rx_ms, "nat observation changed receive time", change.peer, change.trigger, change.at_ms, next)
  next
}

pure check_change(change: sim.Transition, out: List[Str]) -> List[Str] {
  var next = out
  if change.trigger == "ProbeAnswered" {
    next = check_probe_answer(change, next)
  } else if change.trigger == "ProbeFailed" {
    next = check_probe_failed(change, next)
  } else if change.trigger == "Silence" {
    next = check_silence(change, next)
  } else if change.trigger == "Rebind" {
    next = check_rebind(change, next)
  } else if change.trigger == "RelayReady" {
    next = check_relay_ready(change, next)
  } else if change.trigger == "NatObserved" {
    next = check_nat_observed(change, next)
  } else {
    next = expect(false, f"unexpected transition trigger {change.trigger}", change.peer, change.trigger, change.at_ms, next)
  }
  if change.before.endpoint != change.after.endpoint {
    let authenticated = change.trigger == "ProbeAnswered" or change.trigger == "Rebind"
    next = expect(authenticated, "endpoint changed without an authenticated answer", change.peer, change.trigger, change.at_ms, next)
  }
  if change.after.kind == .Direct and change.before.kind != .Direct {
    let from_answer = change.trigger == "ProbeAnswered"
      and change.rtt_ms <= paths.DIRECT_RTT_MS
      and change.before.answers + 1 >= paths.UPGRADE_ANSWERS
    next = expect(from_answer, "direct path appeared without enough answered probes", change.peer, change.trigger, change.at_ms, next)
  }
  next
}

## Returns every path-machine invariant violation visible in the transitions.
export pure path_violations(transitions: List[sim.Transition]) -> List[Str] {
  var violations = []
  for change in transitions {
    violations = check_change(change, violations)
  }
  violations
}

## Returns every authorization violation: an expired or removed map peer must
## not remain authorized and must not receive probes from the local node.
export pure expiry_violations(state: sim.Sim) -> List[Str] {
  let violations = collect {
    if let map = state.map {
      let expected = [entry.device for entry in ctl.active_peers(map, state.now_ms)] |> sort()
      let actual = sim.authorized(state) |> sort()
      if actual != expected {
        let actual_text = actual |> join(",")
        let expected_text = expected |> join(",")
        yield f"at={state.now_ms} authorized peers [{actual_text}] differ from live peers [{expected_text}]"
      }
      for transmission in state.transmissions {
        if transmission.from == state.config.local {
          let live_at_send = [entry.device for entry in ctl.active_peers(map, transmission.at_ms)]
          if !(transmission.to in live_at_send) and transmission.to in map.peers {
            yield f"at={transmission.at_ms} probe sent to unauthorized peer={transmission.to} packet={transmission.packet_id}"
          }
        }
      }
    }
  }
  violations
}
