##! Deterministic direct-path probe scheduler over the path-selection contract.
##!
##! All times are virtual monotonic milliseconds supplied by the caller; these
##! functions never read a clock. The scheduler wraps `contracts.path` so relay
##! starts first, an answered good probe upgrades after `UPGRADE_ANSWERS`, an
##! endpoint rebind is adopted only through an answered probe, and failures or
##! silence fall back to the relay.

use contracts.path as paths

## Virtual milliseconds between direct probes.
export const PROBE_INTERVAL_MS = 1000

## One peer's path state plus the scheduler's pending probe target and cadence.
export type Machine = {
  path: paths.PathState,
  candidate: paths.Endpoint?,
  next_probe_ms: Int,
  probes_sent: Int,
}

## One scheduler step: the updated machine and the endpoints to probe now.
export type Tick = {machine: Machine, probes: List[paths.Endpoint]}

## Initial machine with no authorized path and an immediate probe slot.
export pure start(now_ms: Int) -> Machine {
  Machine(path: paths.initial(now_ms), candidate: null, next_probe_ms: now_ms, probes_sent: 0)
}

## Marks the relay ready; a direct path is kept unchanged.
export pure relay_ready(machine: Machine, now_ms: Int) -> Machine {
  let next = paths.transition(.RelayReady(machine.path))
  Machine(
    path: next,
    candidate: machine.candidate,
    next_probe_ms: if now_ms < machine.next_probe_ms { now_ms } else { machine.next_probe_ms },
    probes_sent: machine.probes_sent,
  )
}

## Records an observed endpoint as the next probe target without moving the path.
export pure observe_endpoint(machine: Machine, endpoint: paths.Endpoint) -> Machine {
  Machine(
    path: machine.path,
    candidate: endpoint,
    next_probe_ms: machine.next_probe_ms,
    probes_sent: machine.probes_sent,
  )
}

## Records an observed NAT behavior without changing the selected path.
export pure observe_nat(machine: Machine, nat: paths.NatType) -> Machine {
  Machine(
    path: paths.transition(.NatObserved(machine.path, nat)),
    candidate: machine.candidate,
    next_probe_ms: machine.next_probe_ms,
    probes_sent: machine.probes_sent,
  )
}

## Advances virtual time: silence falls back to the relay and a due probe is emitted.
export pure tick(machine: Machine, now_ms: Int) -> Tick {
  var current = machine.path
  var next_at = machine.next_probe_ms
  if paths.silent(current, now_ms) {
    current = paths.transition(.Silence(current))
    next_at = now_ms
  }
  var probes: List[paths.Endpoint] = []
  var sent = machine.probes_sent
  if now_ms >= next_at {
    if let endpoint = machine.candidate {
      probes = [endpoint]
      next_at = now_ms + PROBE_INTERVAL_MS
      sent += 1
    }
  }
  Tick(
    machine: Machine(path: current, candidate: machine.candidate, next_probe_ms: next_at, probes_sent: sent),
    probes: probes,
  )
}

## Applies an answered probe at `at_ms`; only this path adopts a new endpoint.
export pure probe_answered(machine: Machine, endpoint: paths.Endpoint, at_ms: Int, rtt_ms: Int) -> Machine {
  let next = paths.transition(.ProbeAnswered(machine.path, endpoint, at_ms, rtt_ms))
  Machine(
    path: next,
    candidate: endpoint,
    next_probe_ms: at_ms + PROBE_INTERVAL_MS,
    probes_sent: machine.probes_sent,
  )
}

## Applies a failed probe and schedules the next attempt.
export pure probe_failed(machine: Machine, at_ms: Int) -> Machine {
  let next = paths.transition(.ProbeFailed(machine.path))
  Machine(
    path: next,
    candidate: machine.candidate,
    next_probe_ms: at_ms + PROBE_INTERVAL_MS,
    probes_sent: machine.probes_sent,
  )
}
