##! Deterministic direct-path probe scheduler over the path-selection contract.
##!
##! All times are virtual monotonic milliseconds supplied by the caller; these
##! functions never read a clock. The scheduler wraps `contracts.path` so relay
##! starts first, an answered good probe upgrades after `UPGRADE_ANSWERS`, an
##! endpoint changes only through an answered probe, and failures or silence
##! fall back to the relay when one is ready or to no path otherwise.

use contracts.control as ctl
use contracts.path as paths

## Virtual milliseconds between direct probes.
export const PROBE_INTERVAL_MS = 1000

## One peer's path state plus the scheduler's pending probe target and cadence.
export type Machine = {
  path: paths.PathState,
  candidate: ctl.Endpoint?,
  next_probe_ms: Int,
  probes_sent: Int,
}

## One scheduler step: the updated machine and the endpoints to probe now.
export type Tick = {machine: Machine, probes: List[ctl.Endpoint]}

## Initial machine with no authorized path and an immediate probe slot.
export pure start(now_ms: Int) -> Machine {
  Machine(path: paths.initial(now_ms), candidate: null, next_probe_ms: now_ms, probes_sent: 0)
}

## Marks the relay ready at `now_ms`; a direct path is kept unchanged.
export pure relay_ready(machine: Machine, now_ms: Int) -> Machine {
  let next = paths.transition(.RelayReady(machine.path, now_ms))
  let applied = next.relay_ok and !machine.path.relay_ok
  Machine(
    path: next,
    candidate: machine.candidate,
    next_probe_ms: if applied and now_ms < machine.next_probe_ms { now_ms } else { machine.next_probe_ms },
    probes_sent: machine.probes_sent,
  )
}

## Marks the relay lost at `now_ms`; a working direct path is unaffected.
export pure relay_lost(machine: Machine, now_ms: Int) -> Machine {
  Machine(
    path: paths.transition(.RelayLost(machine.path, now_ms)),
    candidate: machine.candidate,
    next_probe_ms: machine.next_probe_ms,
    probes_sent: machine.probes_sent,
  )
}

## Records an observed endpoint as the next probe target without moving the path.
export pure observe_endpoint(machine: Machine, endpoint: ctl.Endpoint) -> Machine {
  Machine(
    path: machine.path,
    candidate: endpoint,
    next_probe_ms: machine.next_probe_ms,
    probes_sent: machine.probes_sent,
  )
}

## Records an observed NAT behavior at `at_ms` without changing the selected path.
export pure observe_nat(machine: Machine, nat: paths.NatType, at_ms: Int) -> Machine {
  Machine(
    path: paths.transition(.NatObserved(machine.path, nat, at_ms)),
    candidate: machine.candidate,
    next_probe_ms: machine.next_probe_ms,
    probes_sent: machine.probes_sent,
  )
}

## Advances virtual time: silence falls back and a due probe is emitted.
export pure tick(machine: Machine, now_ms: Int) -> Tick {
  var current = machine.path
  var next_at = machine.next_probe_ms
  if paths.silent(current, now_ms) {
    current = paths.transition(.Silence(current, now_ms))
    if now_ms < next_at { next_at = now_ms }
  }
  var probes: List[ctl.Endpoint] = []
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
## A probe older than the path's last change is ignored.
export pure probe_answered(machine: Machine, endpoint: ctl.Endpoint, at_ms: Int, rtt_ms: Int) -> Machine {
  if at_ms < machine.path.changed_ms { return machine }
  let next = paths.transition(.ProbeAnswered(machine.path, endpoint, at_ms, rtt_ms))
  Machine(
    path: next,
    candidate: endpoint,
    next_probe_ms: at_ms + PROBE_INTERVAL_MS,
    probes_sent: machine.probes_sent,
  )
}

## Applies a failed probe at `at_ms` and schedules the next attempt.
export pure probe_failed(machine: Machine, at_ms: Int) -> Machine {
  if at_ms < machine.path.changed_ms { return machine }
  let next = paths.transition(.ProbeFailed(machine.path, at_ms))
  Machine(
    path: next,
    candidate: machine.candidate,
    next_probe_ms: at_ms + PROBE_INTERVAL_MS,
    probes_sent: machine.probes_sent,
  )
}
