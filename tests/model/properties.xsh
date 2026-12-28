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
    and left.relay_ok == right.relay_ok
}

pure expect(ok: Bool, label: Str, change: sim.Transition, out: List[Str]) -> List[Str] {
  return out when ok
  [@out, f"at={change.at_ms} peer={change.peer} trigger={change.trigger} {label}"]
}

pure check_direct_answer(before: paths.PathState, after: paths.PathState, change: sim.Transition, out: List[Str]) -> List[Str] {
  var next = out
  next = expect(after.kind == .Direct, "direct path dropped by an answered probe", change, next)
  next = expect(change.endpoint != null and after.endpoint == change.endpoint, "direct answered probe did not adopt the answered endpoint", change, next)
  next = expect(after.answers == before.answers + 1, "direct probe answer counter did not advance", change, next)
  next = expect(after.failures == 0, "direct probe answer did not reset failures", change, next)
  next = expect(after.last_rx_ms == change.at_ms, "direct probe answer did not refresh receive time", change, next)
  next = expect(after.changed_ms == before.changed_ms and after.nat == before.nat and after.relay_ok == before.relay_ok, "direct probe answer changed unrelated state", change, next)
  next
}

pure check_slow_answer(before: paths.PathState, after: paths.PathState, change: sim.Transition, out: List[Str]) -> List[Str] {
  var next = out
  next = expect(after.kind == before.kind and after.endpoint == before.endpoint, "slow probe changed kind or endpoint", change, next)
  next = expect(after.answers == 0 and after.failures == 0, "slow probe did not reset counters", change, next)
  next = expect(after.last_rx_ms == before.last_rx_ms and after.changed_ms == before.changed_ms, "slow probe changed timestamps", change, next)
  next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "slow probe changed nat or relay state", change, next)
  next
}

pure check_probe_answer(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms or change.rtt_ms < 0 {
    return same_state(after, before) |> expect(_, "stale or negative-rtt probe answer changed state", change, next)
  }
  return check_direct_answer(before, after, change, next) when before.kind == .Direct
  if change.rtt_ms > paths.DIRECT_RTT_MS {
    return check_slow_answer(before, after, change, next)
  }
  let answers = before.answers + 1
  if answers >= paths.UPGRADE_ANSWERS {
    next = expect(after.kind == .Direct, "enough good answers did not upgrade", change, next)
    next = expect(change.endpoint != null and after.endpoint == change.endpoint, "upgrade endpoint is not the answered endpoint", change, next)
    next = expect(after.answers == 0 and after.failures == 0, "upgrade did not reset counters", change, next)
    next = expect(after.last_rx_ms == change.at_ms, "upgrade did not record receive time", change, next)
    next = expect(after.changed_ms == change.at_ms, "upgrade did not move changed_ms", change, next)
    next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "upgrade changed nat or relay state", change, next)
    return next
  }
  next = expect(after.kind == before.kind and after.endpoint == before.endpoint, "premature upgrade or endpoint change", change, next)
  next = expect(after.answers == answers and after.failures == 0, "good answer counter not updated", change, next)
  next = expect(after.last_rx_ms == before.last_rx_ms and after.changed_ms == before.changed_ms, "pre-upgrade answer changed timestamps", change, next)
  next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "pre-upgrade answer changed nat or relay state", change, next)
  next
}

pure check_probe_failed(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms {
    return same_state(after, before) |> expect(_, "stale probe failure changed state", change, next)
  }
  if before.kind != .Direct {
    next = expect(after.kind == before.kind and after.endpoint == before.endpoint, "probe failure moved a non-direct path", change, next)
    next = expect(after.answers == 0 and after.failures == 0, "probe failure left counters on a non-direct path", change, next)
    next = expect(after.last_rx_ms == before.last_rx_ms and after.changed_ms == before.changed_ms, "probe failure changed timestamps on a non-direct path", change, next)
    next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "probe failure changed nat or relay state", change, next)
    return next
  }
  let failures = before.failures + 1
  if failures >= paths.DOWNGRADE_FAILURES {
    let expected_kind = if before.relay_ok { paths.Relay } else { paths.None }
    next = expect(after.kind == expected_kind, "direct path fell back to the wrong kind", change, next)
    next = expect(after.answers == 0 and after.failures == 0, "fallback did not reset counters", change, next)
    next = expect(after.endpoint == before.endpoint and after.last_rx_ms == before.last_rx_ms, "fallback changed endpoint or receive time", change, next)
    next = expect(after.changed_ms == change.at_ms, "fallback did not move changed_ms", change, next)
    next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "fallback changed nat or relay state", change, next)
    return next
  }
  next = expect(after.kind == .Direct, "direct path fell back before DOWNGRADE_FAILURES", change, next)
  next = expect(after.failures == failures and after.answers == 0, "direct failure counters did not advance", change, next)
  next = expect(after.endpoint == before.endpoint and after.last_rx_ms == before.last_rx_ms, "direct failure changed endpoint or receive time", change, next)
  next = expect(after.changed_ms == before.changed_ms and after.nat == before.nat and after.relay_ok == before.relay_ok, "direct failure changed unrelated state", change, next)
  next
}

pure check_silence(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms or before.kind != .Direct {
    return same_state(after, before) |> expect(_, "silence changed an ineligible path", change, next)
  }
  if before.last_rx_ms == null {
    return same_state(after, before) |> expect(_, "silence changed a path with no receive time", change, next)
  }
  let seen = before.last_rx_ms
  if change.at_ms - seen <= paths.SILENCE_MS {
    return same_state(after, before) |> expect(_, "silence fired before SILENCE_MS elapsed", change, next)
  }
  let expected_kind = if before.relay_ok { paths.Relay } else { paths.None }
  next = expect(after.kind == expected_kind, "silent direct path fell back to the wrong kind", change, next)
  next = expect(after.answers == 0 and after.failures == 0, "silence fallback did not reset counters", change, next)
  next = expect(after.endpoint == before.endpoint and after.last_rx_ms == before.last_rx_ms, "silence fallback changed endpoint or receive time", change, next)
  next = expect(after.changed_ms == change.at_ms, "silence fallback did not move changed_ms", change, next)
  next = expect(after.nat == before.nat and after.relay_ok == before.relay_ok, "silence fallback changed nat or relay state", change, next)
  next
}

pure check_relay_ready(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms {
    return same_state(after, before) |> expect(_, "stale relay readiness changed state", change, next)
  }
  next = expect(after.relay_ok, "relay readiness did not set relay_ok", change, next)
  next = expect(after.endpoint == before.endpoint, "relay readiness changed endpoint", change, next)
  next = expect(after.last_rx_ms == before.last_rx_ms and after.nat == before.nat, "relay readiness changed last_rx or nat", change, next)
  if before.kind == .None {
    next = expect(after.kind == .Relay, "relay readiness did not move a none path to relay", change, next)
    next = expect(after.answers == 0 and after.failures == 0, "relay readiness did not reset counters on the kind change", change, next)
    next = expect(after.changed_ms == change.at_ms, "relay readiness did not move changed_ms", change, next)
    return next
  }
  next = expect(after.kind == before.kind, "relay readiness changed a non-none path kind", change, next)
  next = expect(after.answers == before.answers and after.failures == before.failures, "relay readiness changed counters without a kind change", change, next)
  next = expect(after.changed_ms == before.changed_ms, "relay readiness changed changed_ms", change, next)
  next
}

pure check_relay_lost(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms {
    return same_state(after, before) |> expect(_, "stale relay loss changed state", change, next)
  }
  next = expect(!after.relay_ok, "relay loss did not clear relay_ok", change, next)
  next = expect(after.endpoint == before.endpoint, "relay loss changed endpoint", change, next)
  next = expect(after.last_rx_ms == before.last_rx_ms and after.nat == before.nat, "relay loss changed last_rx or nat", change, next)
  if before.kind == .Relay {
    next = expect(after.kind == .None, "relay loss did not move a relay path to none", change, next)
    next = expect(after.answers == 0 and after.failures == 0, "relay loss did not reset counters on the kind change", change, next)
    next = expect(after.changed_ms == change.at_ms, "relay loss did not move changed_ms", change, next)
    return next
  }
  next = expect(after.kind == before.kind, "relay loss changed a non-relay path kind", change, next)
  next = expect(after.answers == before.answers and after.failures == before.failures, "relay loss changed counters without a kind change", change, next)
  next = expect(after.changed_ms == before.changed_ms, "relay loss changed changed_ms off relay", change, next)
  next
}

pure check_nat_observed(change: sim.Transition, out: List[Str]) -> List[Str] {
  let {before, after, ..} = change
  var next = out
  if change.at_ms < before.changed_ms {
    return same_state(after, before) |> expect(_, "stale nat observation changed state", change, next)
  }
  next = expect(after.kind == before.kind and after.endpoint == before.endpoint, "nat observation changed path or endpoint", change, next)
  next = expect(after.answers == before.answers and after.failures == before.failures, "nat observation changed counters", change, next)
  next = expect(after.last_rx_ms == before.last_rx_ms and after.changed_ms == before.changed_ms, "nat observation changed timestamps", change, next)
  next = expect(after.relay_ok == before.relay_ok, "nat observation changed relay state", change, next)
  if let observed = change.nat {
    next = expect(after.nat == observed, "nat observation did not record the observed type", change, next)
  }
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
  } else if change.trigger == "RelayReady" {
    next = check_relay_ready(change, next)
  } else if change.trigger == "RelayLost" {
    next = check_relay_lost(change, next)
  } else if change.trigger == "NatObserved" {
    next = check_nat_observed(change, next)
  } else {
    return expect(false, f"unexpected transition trigger {change.trigger}", change, next)
  }
  if change.before.endpoint != change.after.endpoint {
    next = expect(change.trigger == "ProbeAnswered", "endpoint changed without an answered probe", change, next)
  }
  if change.after.kind == .Direct {
    next = expect(change.after.endpoint != null, "direct path has no endpoint", change, next)
    next = expect(paths.authorized(change.after, change.at_ms), "direct path is not authorized at its timestamp", change, next)
  }
  if change.after.kind == .Relay {
    next = expect(change.after.relay_ok, "relay path exists without a ready relay", change, next)
    next = expect(paths.authorized(change.after, change.at_ms), "relay path is not authorized at its timestamp", change, next)
  }
  if change.after.kind == .None {
    next = expect(!paths.authorized(change.after, change.at_ms), "none path is authorized", change, next)
  }
  next
}

## Returns every path-machine invariant violation visible in the transitions.
export pure path_violations(transitions: List[sim.Transition]) -> List[Str] {
  let violations: List[Str] = collect {
    for change in transitions {
      let found = check_change(change, [])
      for item in found { yield item }
    }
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
