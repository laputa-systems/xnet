##! Direct/relay path selection with hysteresis, rebinding and graceful fallback.
##!
##! A direct path is chosen only after authenticated answered probes; an endpoint
##! changes only through an answered probe (never from an unauthenticated packet);
##! a working direct path keeps answering while healthy and falls back to the
##! relay only when a relay is ready, otherwise to no path. Timestamps must move
##! forward, and unproven or failed paths never authorize traffic.

use contracts.control as ctl
use contracts.identity as id

## Consecutive answered probes needed before an upgrade to direct.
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

## Everything the path machine remembers about one peer.
export type PathState = {
  kind: PathKind,
  endpoint: ctl.Endpoint?,
  answers: Int,
  failures: Int,
  last_rx_ms: Int?,
  changed_ms: Int,
  nat: NatType,
  relay_ok: Bool,
}

## Events that can change path selection. Every event carries the monotonic
## time it occurred; events older than the last kind change are ignored.
export enum PathEvent {
  RelayReady(PathState, Int),
  RelayLost(PathState, Int),
  ProbeAnswered(PathState, ctl.Endpoint, Int, Int),
  ProbeFailed(PathState, Int),
  Silence(PathState, Int),
  NatObserved(PathState, NatType, Int),
}

## The initial state of a peer before any path exists.
export pure initial(now_ms: Int) -> PathState {
  PathState(kind: .None, endpoint: null, answers: 0, failures: 0, last_rx_ms: null, changed_ms: now_ms, nat: .Unknown, relay_ok: false)
}

pure state(kind: PathKind, endpoint: ctl.Endpoint?, answers: Int, failures: Int, last_rx_ms: Int?, changed_ms: Int, nat: NatType, relay_ok: Bool) -> PathState {
  PathState(kind:, endpoint:, answers:, failures:, last_rx_ms:, changed_ms:, nat:, relay_ok:)
}

pure moved(current: PathState, kind: PathKind, endpoint: ctl.Endpoint?, last_rx_ms: Int?, at_ms: Int) -> PathState {
  let changed = if kind == current.kind { current.changed_ms } else { at_ms }
  state(kind, endpoint, 0, 0, last_rx_ms, changed, current.nat, current.relay_ok)
}

pure fallback(current: PathState, at_ms: Int) -> PathState {
  if current.relay_ok {
    moved(current, .Relay, current.endpoint, current.last_rx_ms, at_ms)
  } else {
    moved(current, .None, current.endpoint, current.last_rx_ms, at_ms)
  }
}

## Applies one event at its timestamp. Direct is reached only after
## `UPGRADE_ANSWERS` answered probes with round-trip at most `DIRECT_RTT_MS`; a
## direct path adopts a new endpoint only on an answered probe, tolerates up to
## `DOWNGRADE_FAILURES - 1` consecutive failures, and falls back on too many
## failures or on silence. A relay path is reached only after `RelayReady`; when
## the relay is lost, relay traffic stops and direct traffic is unaffected.
export pure transition(event: PathEvent) -> PathState {
  match event {
    RelayReady(current, at_ms) => {
      if at_ms < current.changed_ms { return current }
      let with_relay = state(current.kind, current.endpoint, current.answers, current.failures, current.last_rx_ms, current.changed_ms, current.nat, true)
      if current.kind == .None { moved(with_relay, .Relay, current.endpoint, current.last_rx_ms, at_ms) } else { with_relay }
    }
    RelayLost(current, at_ms) => {
      if at_ms < current.changed_ms { return current }
      let lost = state(current.kind, current.endpoint, current.answers, current.failures, current.last_rx_ms, current.changed_ms, current.nat, false)
      if current.kind == .Relay { moved(lost, .None, current.endpoint, current.last_rx_ms, at_ms) } else { lost }
    }
    ProbeAnswered(current, endpoint, at_ms, rtt_ms) => {
      if at_ms < current.changed_ms or rtt_ms < 0 { return current }
      if current.kind == .Direct {
        return state(.Direct, endpoint, current.answers + 1, 0, at_ms, current.changed_ms, current.nat, current.relay_ok)
      }
      if rtt_ms > DIRECT_RTT_MS {
        return state(current.kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat, current.relay_ok)
      }
      let answers = current.answers + 1
      if answers >= UPGRADE_ANSWERS {
        return moved(state(current.kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat, current.relay_ok), .Direct, endpoint, at_ms, at_ms)
      }
      state(current.kind, current.endpoint, answers, 0, current.last_rx_ms, current.changed_ms, current.nat, current.relay_ok)
    }
    ProbeFailed(current, at_ms) => {
      if at_ms < current.changed_ms { return current }
      if current.kind != .Direct {
        return state(current.kind, current.endpoint, 0, 0, current.last_rx_ms, current.changed_ms, current.nat, current.relay_ok)
      }
      let failures = current.failures + 1
      if failures >= DOWNGRADE_FAILURES { return fallback(current, at_ms) }
      state(.Direct, current.endpoint, 0, failures, current.last_rx_ms, current.changed_ms, current.nat, current.relay_ok)
    }
    Silence(current, at_ms) => {
      if at_ms < current.changed_ms or current.kind != .Direct { return current }
      if let seen = current.last_rx_ms {
        if at_ms - seen > SILENCE_MS { fallback(current, at_ms) } else { current }
      } else {
        current
      }
    }
    NatObserved(current, nat, at_ms) => {
      if at_ms < current.changed_ms { return current }
      state(current.kind, current.endpoint, current.answers, current.failures, current.last_rx_ms, current.changed_ms, nat, current.relay_ok)
    }
  }
}

## Whether a direct path has gone silent at `now_ms` and should fall back.
export pure silent(current: PathState, now_ms: Int) -> Bool {
  if current.kind != .Direct { return false }
  if let seen = current.last_rx_ms { now_ms - seen > SILENCE_MS } else { false }
}

## Whether a path may carry traffic right now: direct only with an endpoint,
## relay only while a relay was ready and the current time is not behind.
export pure authorized(current: PathState, now_ms: Int) -> Bool {
  if now_ms < current.changed_ms { return false }
  match current.kind {
    None => false
    Relay => current.relay_ok
    Direct => current.endpoint != null
  }
}
