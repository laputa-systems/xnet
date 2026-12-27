##! Direct/relay path selection with hysteresis, rebinding and graceful fallback.
##!
##! The node prefers a direct UDP path when probes prove it works, keeps an
##! already working direct path while it answers, and falls back to the relay
##! when it stops answering. No transition ever makes a path up without a
##! received, authenticated answer; an unproven path is `None`.

use contracts.identity as id

## Consecutive answered probes needed before a relay path upgrades to direct.
export const UPGRADE_ANSWERS = 2

## Consecutive probe failures that drop a direct path.
export const DOWNGRADE_FAILURES = 3

## Longest direct path round-trip that still counts as a good upgrade, in milliseconds.
export const DIRECT_RTT_MS = 300

## A direct path with no received traffic for this long falls back, in milliseconds.
export const SILENCE_MS = 15000

## Which path currently carries traffic. `None` means nothing is authorized yet.
export enum PathKind: Str { None = "none", Relay = "relay", Direct = "direct" }

## Observed NAT behavior for one peer path.
export enum NatType: Str { Unknown = "unknown", Open = "open", Cone = "cone", Symmetric = "symmetric", Blocked = "blocked" }

## A peer's observed transport address.
export type Endpoint = {address: Str, port: Int, family: id.IpFamily}

## Everything the path machine remembers about one peer.
export type PathState = {
  kind: PathKind,
  endpoint: Endpoint?,
  answers: Int,
  failures: Int,
  last_rx_ms: Int?,
  changed_ms: Int,
  nat: NatType,
}

## Events that can change path selection. All times are monotonic milliseconds.
export enum PathEvent {
  RelayReady(PathState),
  ProbeAnswered(PathState, Endpoint, Int, Int),
  ProbeFailed(PathState),
  Silence(PathState),
  Rebind(PathState, Endpoint, Int),
  NatObserved(PathState, NatType),
}

## The initial state of a peer before any path exists.
export pure initial(now_ms: Int) -> PathState {
  PathState(kind: .None, endpoint: null, answers: 0, failures: 0, last_rx_ms: null, changed_ms: now_ms, nat: .Unknown)
}

pure state(kind: PathKind, endpoint: Endpoint?, answers: Int, failures: Int, last_rx_ms: Int?, changed_ms: Int, nat: NatType) -> PathState {
  PathState(kind:, endpoint:, answers:, failures:, last_rx_ms:, changed_ms:, nat:)
}

## Applies one event. Relay-first is preserved: a relay path upgrades to direct
## only after `UPGRADE_ANSWERS` good probes; a direct path keeps working while
## probes answer, tolerates up to `DOWNGRADE_FAILURES - 1` misses, and falls back
## to the relay on too many failures or silence. A rebound endpoint is adopted
## only on an answered probe, so an unauthenticated packet cannot redirect it.
export pure transition(event: PathEvent) -> PathState {
  match event {
    RelayReady(current) => {
      return current when current.kind == .Direct
      return state(.Relay, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat) when current.kind == .Relay
      state(.Relay, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat)
    }
    ProbeAnswered(current, endpoint, at_ms, rtt_ms) => {
      let answers = current.answers + 1
      let good = rtt_ms <= DIRECT_RTT_MS
      if current.kind == .Direct {
        let adopted = if endpoint == current.endpoint { current.endpoint } else { endpoint }
        return state(.Direct, adopted, answers, 0, at_ms, current.changed_ms, current.nat)
      }
      if !good {
        return state(current.kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat)
      }
      if answers >= UPGRADE_ANSWERS {
        return state(.Direct, endpoint, 0, 0, at_ms, current.changed_ms, current.nat)
      }
      state(current.kind, current.endpoint, answers, 0, current.last_rx_ms, current.changed_ms, current.nat)
    }
    ProbeFailed(current) => {
      if current.kind != .Direct {
        return state(current.kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat)
      }
      let failures = current.failures + 1
      if failures >= DOWNGRADE_FAILURES { return fallback(current) }
      state(.Direct, current.endpoint, 0, failures, current.last_rx_ms, current.changed_ms, current.nat)
    }
    Silence(current) => {
      if current.kind != .Direct { return current }
      fallback(current)
    }
    Rebind(current, endpoint, at_ms) => {
      if current.kind != .Direct { return current }
      state(.Direct, endpoint, current.answers, 0, at_ms, current.changed_ms, current.nat)
    }
    NatObserved(current, nat) => state(current.kind, current.endpoint, current.answers, current.failures, current.last_rx_ms, current.changed_ms, nat)
  }
}

pure fallback(current: PathState) -> PathState {
  let kind: PathKind = if current.endpoint != null { .Relay } else { .None }
  state(kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat)
}

## Whether a direct path has gone silent at `now_ms` and should fall back.
export pure silent(current: PathState, now_ms: Int) -> Bool {
  current.kind == .Direct and current.last_rx_ms != null and now_ms - current.last_rx_ms > SILENCE_MS
}
