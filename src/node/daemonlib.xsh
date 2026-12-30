##! Pure scheduling, backoff, relay-health, path-probe and status helpers for
##! the continuous node daemon. No filesystem, process, network or clock effects
##! live here; `src/node/daemon.xsh` owns the event loop and effect calls.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.path as paths
use node.apply as apply
use path.agentlib as pathex
use path.machine as machine

## Schema string of `state_dir/daemon.status.json`.
export const DAEMON_STATUS_SCHEMA = "xnet-daemon-status-v1"

## Lifecycle state of the daemon process in the status document.
export enum DaemonRunState: Str { DaemonRunning = "running", DaemonStopped = "stopped" }

## Outcome of the latest controller sync attempt.
export enum SyncOutcome: Str { SyncPending = "pending", SyncOk = "ok", SyncExpired = "expired", SyncFailed = "error" }

## Effective path carrying one peer's traffic.
export enum PathMode: Str { PathNone = "none", PathRelay = "relay", PathDirect = "direct" }

## Relay availability and transport health summary.
export enum RelayState: Str { RelayUnavailable = "none", RelayReady = "ready", RelayDegraded = "degraded" }

## Path-file fallback directive when no direct path is authorized.
export enum FallbackMode: Str { FallbackNone = "none", FallbackRelay = "relay" }

## Default event-loop tick in milliseconds.
export const DEFAULT_TICK_MS = 500

## Lower bound of the default controller sync interval, in milliseconds.
export const SYNC_INTERVAL_MIN_MS = 1000

## Upper bound of the default controller sync interval, in milliseconds.
export const SYNC_INTERVAL_MAX_MS = 5000

## Sync failure backoff base, in milliseconds.
export const SYNC_BACKOFF_BASE_MS = 1000

## Sync failure backoff cap, in milliseconds.
export const SYNC_BACKOFF_MAX_MS = 30000

## Adapter restart backoff base, in milliseconds.
export const ADAPTER_BACKOFF_BASE_MS = 200

## Adapter restart backoff cap, in milliseconds.
export const ADAPTER_BACKOFF_MAX_MS = 10000

## Rotation failure backoff base, in milliseconds.
export const ROTATE_BACKOFF_BASE_MS = 1000

## Rotation failure backoff cap, in milliseconds.
export const ROTATE_BACKOFF_MAX_MS = 30000

## Consecutive unhealthy relay observations before an adapter is restarted.
export const RELAY_RESTART_TICKS = 3

## Longest age of a pending probe nonce, in probe intervals.
export const PENDING_AGE_INTERVALS = 4

## Longest time a learned probe target may go without answering before it is
## dropped from the target list, in milliseconds. A live target answers every
## probe round (1 s by default), so 60 s is ~60 missed rounds: far beyond the
## 3-round failure and 15 s silence fallbacks and the <=30 s injected soak
## faults, while a dead NAT identity frees its slot within a minute.
export const CANDIDATE_STALE_MS = 60000

## One timer's next deadline, consecutive failures and current backoff.
export type TimerPlan = {
  next_due_ms: Int,
  failures: Int,
  backoff_ms: Int,
}

## One outstanding probe nonce awaiting an authenticated answer.
export type PendingProbe = {
  endpoint: ctl.Endpoint,
  nonce_hex: Str,
  sent_ms: Int,
  payload: Bytes,
}

## Where a probe target came from in the current configuration or peer map:
## `Configured` from `path_candidates`, `Advertised` from map `peer.endpoints`,
## `Learned` from an answered probe.
export enum CandidateSource: Str { Configured = "configured", Advertised = "advertised", Learned = "learned" }

## One per-peer probe target with its current source kind and the monotonic
## millisecond timestamp of the last authenticated answer from it.
export type CandidateTarget = {
  endpoint: ctl.Endpoint,
  source: CandidateSource,
  last_answered_ms: Int?,
}

## Round-trip of one answered probe from its send timestamp to the monotonic
## timestamp captured when the answer datagram was received.
export pure probe_rtt_ms(sent_ms: Int, received_ms: Int) -> Int {
  if received_ms > sent_ms { received_ms - sent_ms } else { 0 }
}

## Per-peer in-process path discovery state carried across ticks.
export type PathRuntime = {
  peer: Str,
  probe_machine: machine.Machine,
  targets: List[CandidateTarget],
  pending: Map[PendingProbe],
  round_active: Bool,
  round_started_ms: Int,
  round_deadline_ms: Int,
  round_answered: Bool,
  round_attempted: Int,
  next_round_ms: Int,
  relay_known: Bool,
  direct_peer: ctl.Endpoint?,
  fallback_mode: FallbackMode,
  last_text: Str?,
  probes_sent: Int,
  answers_received: Int,
  answers_sent: Int,
  path_writes: Int,
  probe_failures: Int,
  last_answered_ms: Int?,
}

## Per-peer relay transport health counters derived from adapter state.
export type RelayTrack = {
  seen: Bool,
  connects: Int,
  errors: Int,
  unhealthy_ticks: Int,
  degraded: Bool,
  restarts: Int,
  recovered: Bool,
}

## One active peer's summary in the daemon status file.
export type DaemonPeerStatus = {
  device: Str,
  active: Bool,
  mode: PathMode,
  path: PathMode,
  path_endpoint: Str?,
  adapter_pid: Int?,
  adapter_running: Bool,
  probe_answers: Int,
  probe_failures: Int,
  candidates: List[Str],
}

## One adapter's summary in the daemon status file.
export type DaemonAdapterStatus = {
  device: Str,
  pid: Int?,
  running: Bool,
  mode: PathMode,
  relay_connects: Int,
  relay_errors: Int,
  restarts: Int,
}

## Controller sync summary in the daemon status file.
export type DaemonSyncStatus = {
  outcome: SyncOutcome,
  generation: Int,
  peers: Int,
  active: Int,
  last_attempt_ms: Int?,
  last_ok_ms: Int?,
  failures: Int,
  backoff_ms: Int,
  next_due_ms: Int,
  error: Str?,
}

## Relay summary in the daemon status file.
export type DaemonRelayStatus = {
  state: RelayState,
  name: Str?,
  address: Str?,
  port: Int?,
  connects: Int,
  errors: Int,
}

## The `state_dir/daemon.status.json` document.
export type DaemonStatusDocument = {
  schema: Str,
  state: DaemonRunState,
  pid: Int,
  ticks: Int,
  started_ms: Int,
  updated_ms: Int,
  device: Str,
  interface: Str,
  generation: Int,
  peers: Int,
  active: Int,
  live: Bool,
  sync: DaemonSyncStatus,
  relay: DaemonRelayStatus,
  path: PathMode,
  stun_observed: Str?,
  peers_list: List[DaemonPeerStatus],
  adapters: List[DaemonAdapterStatus],
}

## Effective controller sync interval: the explicit config value, otherwise a
## quarter of the lease clamped to `SYNC_INTERVAL_MIN_MS..SYNC_INTERVAL_MAX_MS`.
export pure effective_sync_interval_ms(config: node.AgentConfig) -> Int {
  if let interval = config.sync_interval_ms { return interval }
  let quarter = config.lease_ms / 4
  if quarter < SYNC_INTERVAL_MIN_MS { return SYNC_INTERVAL_MIN_MS }
  if quarter > SYNC_INTERVAL_MAX_MS { return SYNC_INTERVAL_MAX_MS }
  quarter
}

## Exponential backoff for the Nth consecutive failure (1-based), capped.
export pure backoff_delay(failures: Int, base_ms: Int, max_ms: Int) -> Int {
  let base = if base_ms < 0 { 0 } else { base_ms }
  let cap = if max_ms < base { base } else { max_ms }
  if failures <= 0 { return base }
  var value = base
  var index = 1
  while index < failures and value < cap {
    if value > cap / 2 { value = cap } else { value = value * 2 }
    index += 1
  }
  if value > cap { cap } else { value }
}

## A timer due at `now_ms` with no failures.
export pure timer_start(now_ms: Int) -> TimerPlan {
  TimerPlan(next_due_ms: now_ms, failures: 0, backoff_ms: 0)
}

## A timer due after `interval_ms` following success; failures reset.
export pure timer_success(plan: TimerPlan, now_ms: Int, interval_ms: Int) -> TimerPlan {
  let interval = if interval_ms < 0 { 0 } else { interval_ms }
  TimerPlan(next_due_ms: now_ms + interval, failures: 0, backoff_ms: 0)
}

## A timer rescheduled with exponential backoff after a failure.
export pure timer_failure(plan: TimerPlan, now_ms: Int, base_ms: Int, max_ms: Int) -> TimerPlan {
  let failures = plan.failures + 1
  let delay = backoff_delay(failures, base_ms, max_ms)
  TimerPlan(next_due_ms: now_ms + delay, failures:, backoff_ms: delay)
}

## Whether the timer is due at `now_ms`.
export pure timer_due(plan: TimerPlan, now_ms: Int) -> Bool {
  now_ms >= plan.next_due_ms
}

## Brings a timer forward to `now_ms` without changing its backoff state.
export pure timer_force(plan: TimerPlan, now_ms: Int) -> TimerPlan {
  let due = if now_ms < plan.next_due_ms { now_ms } else { plan.next_due_ms }
  TimerPlan(next_due_ms: due, failures: plan.failures, backoff_ms: plan.backoff_ms)
}

## Whether the persisted map's lease is within `rotate_before_ms` of expiry.
export pure rotation_due(config: node.AgentConfig, current: ctl.PeerMap?, now_ms: Int) -> Bool {
  guard let horizon = config.rotate_before_ms else { return false }
  if horizon <= 0 { return false }
  guard let peer_map = current else { return false }
  var deadline = peer_map.expires_ms
  if peer_map.self.expires_ms < deadline { deadline = peer_map.self.expires_ms }
  if deadline <= now_ms { return true }
  deadline - now_ms <= horizon
}

## Reads one `key=value` field from an adapter state file text.
export pure state_field(text: Str, key: Str) -> Str? {
  let prefix = f"{key}="
  for line in text.split("\n") {
    let trimmed = line.trim()
    if trimmed.starts_with(prefix) {
      let found: Str? = trimmed[prefix.byte_len()..trimmed.byte_len()].trim()
      return found
    }
  }
  let missing: Str? = null
  missing
}

## Reads one non-negative integer counter from adapter state text, 0 if absent.
export pure state_counter(text: Str, key: Str) -> Int {
  if let raw = state_field(text, key) {
    let value = raw.parse_int() ?? 0
    if value < 0 { return 0 }
    return value
  }
  0
}

## Whether an adapter invocation carries relay flags.
export pure tokens_use_relay(tokens: List[Str]) -> Bool {
  "--relay" in tokens
}

## Human name of a path state kind, for log and status rendering.
export pure path_kind_text(kind: paths.PathKind) -> Str {
  if kind == .Direct { return "direct" }
  if kind == .Relay { return "relay" }
  "none"
}

## Maps a path contract kind to the daemon's closed path mode.
export pure path_mode_for_kind(kind: paths.PathKind) -> PathMode {
  if kind == .Direct { return .PathDirect }
  if kind == .Relay { return .PathRelay }
  .PathNone
}

## Renders a typed path mode as text for logs and path-file directives.
export pure path_mode_text(mode: PathMode) -> Str {
  match mode {
    PathNone => "none"
    PathRelay => "relay"
    PathDirect => "direct"
  }
}

## Maps a path-file fallback mode to its text directive.
export pure fallback_mode_text(mode: FallbackMode) -> Str {
  match mode {
    FallbackNone => "none"
    FallbackRelay => "relay"
  }
}

## Parses a fallback mode text into its closed set, defaulting to none.
export pure parse_fallback_mode(text: Str) -> FallbackMode {
  if text == "relay" { .FallbackRelay } else { .FallbackNone }
}

## Parses an adapter state `mode` value into a path mode, falling back when
## the field is absent or unrecognized.
export pure parse_path_mode_state(text: Str, fallback: PathMode) -> PathMode {
  if text == "direct" { return .PathDirect }
  if text == "relay" { return .PathRelay }
  if text == "none" { return .PathNone }
  fallback
}

## Aggregates per-peer path modes into one daemon path summary.
export pure path_summary(modes: List[PathMode]) -> PathMode {
  var any_relay = false
  for mode in modes {
    if mode == .PathDirect { return .PathDirect }
    if mode == .PathRelay { any_relay = true }
  }
  if any_relay { return .PathRelay }
  .PathNone
}

## Aggregates relay availability and degradation into a status state.
export pure relay_state_for(available: Bool, degraded: Bool) -> RelayState {
  if !available { return .RelayUnavailable }
  if degraded { return .RelayDegraded }
  .RelayReady
}

## Renders a relay state as text for logs and status lines.
export pure relay_state_text(state: RelayState) -> Str {
  match state {
    RelayUnavailable => "none"
    RelayReady => "ready"
    RelayDegraded => "degraded"
  }
}

## Staleness horizon for learned probe targets at one probe interval: at least
## `CANDIDATE_STALE_MS` and at least `PENDING_AGE_INTERVALS` probe rounds, so a
## slower probe cadence never drops a live target between rounds.
export pure candidate_stale_horizon_ms(interval_ms: Int) -> Int {
  let rounds = if interval_ms < 0 { 0 } else { interval_ms * PENDING_AGE_INTERVALS }
  if rounds > CANDIDATE_STALE_MS { rounds } else { CANDIDATE_STALE_MS }
}

# Whether a learned target has not answered within `stale_ms` of `now_ms`. A
# target with no recorded answer is stale.
pure learned_target_stale(last_answered_ms: Int?, now_ms: Int, stale_ms: Int) -> Bool {
  guard let answered = last_answered_ms else { return true }
  if now_ms < answered { return false }
  now_ms - answered > stale_ms
}

# Index of the stalest learned target, or -1 when none is learned. A target
# that never answered is staler than any answered one; ties keep list order.
pure stalest_learned_index(targets: List[CandidateTarget]) -> Int {
  var best = -1
  var best_ms: Int? = null
  for index in range(targets.len()) {
    let target = targets[index]
    if target.source != .Learned { continue }
    if best < 0 {
      best = index
      best_ms = target.last_answered_ms
      continue
    }
    let candidate_ms = target.last_answered_ms
    if let prior_ms = best_ms {
      if let answered = candidate_ms {
        if answered < prior_ms { best = index; best_ms = answered }
      } else {
        best = index
        best_ms = null
      }
    }
  }
  best
}

# Answer recency already recorded for one endpoint key, if any.
pure prior_answered_ms(previous: Map[CandidateTarget], key: Str) -> Int? {
  var answered: Int? = null
  if key in previous {
    match previous.get(key) {
      Ok(found) => { answered = found.last_answered_ms }
      Err(_) => ()
    }
  }
  answered
}

## Reconciles one peer's probe targets with its current configured and
## map-advertised candidates at `now_ms`: deduplicated and bounded to
## `MAX_CANDIDATES`, ordered configured -> advertised -> learned. Configured
## and advertised candidates always win slots and keep the answer recency of an
## endpoint already present. Existing targets outside those sets become
## learned; learned targets that have not answered within `stale_ms` are
## dropped, and learned targets beyond the remaining slots lose the stalest
## first.
export pure reconcile_candidates(
  configured: List[ctl.Endpoint],
  advertised: List[ctl.Endpoint],
  existing: List[CandidateTarget],
  now_ms: Int,
  stale_ms: Int,
) -> List[CandidateTarget] {
  var previous: Map[CandidateTarget] = {}
  for target in existing {
    let key = f"{target.endpoint.address}:{target.endpoint.port}"
    if !(key in previous) { previous[key] = target }
  }
  var fixed: List[CandidateTarget] = []
  var used: Map[Bool] = {}
  for endpoint in configured {
    if fixed.len() >= pathex.MAX_CANDIDATES { break }
    let key = f"{endpoint.address}:{endpoint.port}"
    if key in used { continue }
    used[key] = true
    let answered = prior_answered_ms(previous, key)
    fixed = [
      @fixed,
      CandidateTarget(endpoint: endpoint, source: .Configured, last_answered_ms: answered),
    ]
  }
  for endpoint in advertised {
    if fixed.len() >= pathex.MAX_CANDIDATES { break }
    let key = f"{endpoint.address}:{endpoint.port}"
    if key in used { continue }
    used[key] = true
    let answered = prior_answered_ms(previous, key)
    fixed = [
      @fixed,
      CandidateTarget(endpoint: endpoint, source: .Advertised, last_answered_ms: answered),
    ]
  }
  var learned: List[CandidateTarget] = []
  for target in existing {
    let key = f"{target.endpoint.address}:{target.endpoint.port}"
    if key in used { continue }
    if learned_target_stale(target.last_answered_ms, now_ms, stale_ms) { continue }
    used[key] = true
    learned = [
      @learned,
      CandidateTarget(endpoint: target.endpoint, source: .Learned, last_answered_ms: target.last_answered_ms),
    ]
  }
  let slots = pathex.MAX_CANDIDATES - fixed.len()
  while learned.len() > slots {
    let stalest = stalest_learned_index(learned)
    if stalest < 0 { break }
    var kept: List[CandidateTarget] = []
    for index in range(learned.len()) {
      if index != stalest { kept = [@kept, learned[index]] }
    }
    learned = kept
  }
  [@fixed, @learned]
}

## Drops learned targets that have not answered within `stale_ms` of `now_ms`;
## configured and advertised targets are always kept.
export pure prune_candidates(runtime: PathRuntime, now_ms: Int, stale_ms: Int) -> PathRuntime {
  var kept: List[CandidateTarget] = []
  var dropped = false
  for target in runtime.targets {
    if target.source == .Learned and learned_target_stale(target.last_answered_ms, now_ms, stale_ms) {
      dropped = true
      continue
    }
    kept = [@kept, target]
  }
  if !dropped { return runtime }
  let updated: PathRuntime = {...runtime, targets: kept}
  updated
}

## Parses configured path candidates for one peer, skipping invalid entries.
export pure configured_candidates(config: node.AgentConfig, device: Str) -> List[ctl.Endpoint] {
  var out: List[ctl.Endpoint] = []
  guard let mapping = config.path_candidates else { return out }
  if !(device in mapping) { return out }
  let texts = mapping.get(device) ?? []
  for text in texts {
    match pathex.parse_endpoint_text(text) {
      Ok(endpoint) => { out = [@out, endpoint] }
      Err(_) => ()
    }
  }
  out
}

## IPv4 candidate endpoints advertised by a map peer record.
export pure peer_candidates(peer: ctl.Peer) -> List[ctl.Endpoint] {
  var out: List[ctl.Endpoint] = []
  for endpoint in peer.endpoints {
    if endpoint.family == .V4 {
      if endpoint.address.starts_with("127.") or id.host_address_ok(.V4, endpoint.address) {
        out = [@out, endpoint]
      }
    }
  }
  out
}

## Parses the direct-path adapter endpoint override for one peer, falling back
## to its configured underlay endpoint.
export pure direct_peer_for(config: node.AgentConfig, device: Str) -> ctl.Endpoint? {
  var text: Str? = null
  if let direct = config.path_direct_peers {
    if device in direct {
      text = direct.get(device) ?? null
    }
  }
  if text == null and device in config.underlay_peers {
    text = config.underlay_peers.get(device) ?? null
  }
  guard let candidate = text else { return null }
  match pathex.parse_endpoint_text(candidate) {
    Ok(endpoint) => {
      let found: ctl.Endpoint? = endpoint
      found
    }
    Err(_) => {
      let missing: ctl.Endpoint? = null
      missing
    }
  }
}

## Whether the daemon manages a path file for one peer: a probe bind is set and
## the peer has configured, advertised or direct-override path data.
export pure path_managed_for(
  config: node.AgentConfig,
  device: Str,
  advertised: Int,
  configured: Int,
) -> Bool {
  if config.path_probe_bind == null { return false }
  if configured > 0 or advertised > 0 { return true }
  if let direct = config.path_direct_peers {
    if device in direct { return true }
  }
  false
}

## Fallback path-file directive: explicit config value, else relay when a
## relay record exists, otherwise none.
export pure fallback_mode_for(config: node.AgentConfig, relay_available: Bool) -> FallbackMode {
  if let mode = config.path_fallback_mode { return parse_fallback_mode(mode) }
  if relay_available { return .FallbackRelay }
  .FallbackNone
}

## Initial per-peer path runtime with the candidate target list and probe cadence.
export pure path_runtime_init(
  peer: Str,
  path_file: Str,
  direct_peer: ctl.Endpoint?,
  fallback_mode: FallbackMode,
  candidates: List[CandidateTarget],
  now_ms: Int,
) -> PathRuntime {
  let _ = path_file
  var state = machine.start(now_ms)
  if candidates.len() > 0 {
    state = machine.observe_endpoint(state, candidates[0].endpoint)
  }
  PathRuntime(
    peer:, probe_machine: state, targets: candidates, pending: {}, round_active: false,
    round_started_ms: now_ms, round_deadline_ms: now_ms, round_answered: false,
    round_attempted: 0, next_round_ms: now_ms, relay_known: false, direct_peer:,
    fallback_mode:, last_text: null, probes_sent: 0, answers_received: 0, answers_sent: 0,
    path_writes: 0, probe_failures: 0, last_answered_ms: null,
  )
}

## Records an authenticated answer from `endpoint` at `now_ms`: refreshes the
## target's recency when it is already present, otherwise learns the endpoint as
## a target with fresh recency. A new learned target at capacity displaces the
## stalest learned target; configured and advertised targets are never evicted,
## so an answer cannot displace them. Non-IPv4 endpoints are ignored.
export pure learn_target(runtime: PathRuntime, endpoint: ctl.Endpoint, now_ms: Int) -> PathRuntime {
  if endpoint.family != .V4 { return runtime }
  var found = false
  var targets: List[CandidateTarget] = []
  for target in runtime.targets {
    if target.endpoint.address == endpoint.address and target.endpoint.port == endpoint.port {
      found = true
      targets = [
        @targets,
        CandidateTarget(endpoint: target.endpoint, source: target.source, last_answered_ms: now_ms),
      ]
    } else {
      targets = [@targets, target]
    }
  }
  if !found {
    let fresh = CandidateTarget(endpoint: endpoint, source: .Learned, last_answered_ms: now_ms)
    if targets.len() < pathex.MAX_CANDIDATES {
      targets = [@targets, fresh]
    } else {
      let stalest = stalest_learned_index(targets)
      if stalest < 0 { return runtime }
      var kept: List[CandidateTarget] = []
      for index in range(targets.len()) {
        if index != stalest { kept = [@kept, targets[index]] }
      }
      targets = [@kept, fresh]
    }
  }
  let updated: PathRuntime = {...runtime, targets: targets}
  updated
}

## Drops pending probe entries older than `max_age_ms`.
export pure prune_pending(pending: Map[PendingProbe], now_ms: Int, max_age_ms: Int) -> Map[PendingProbe] {
  var kept: Map[PendingProbe] = {}
  for {key: nonce, value: entry} in pending {
    if now_ms >= entry.sent_ms and now_ms - entry.sent_ms <= max_age_ms {
      kept[nonce] = entry
    }
  }
  kept
}

## Advances relay health tracking from adapter counters; flags recovery when a
## new relay connection was established and degradation when errors grow or a
## degraded adapter still has not reconnected.
export pure relay_health_step(track: RelayTrack, connects: Int, errors: Int) -> RelayTrack {
  if !track.seen {
    let degraded = errors > 0
    return RelayTrack(
      seen: true, connects:, errors:, unhealthy_ticks: if degraded { 1 } else { 0 },
      degraded:, restarts: track.restarts, recovered: connects > 0,
    )
  }
  if connects < track.connects or errors < track.errors {
    let degraded = errors > 0
    return RelayTrack(
      seen: true, connects:, errors:, unhealthy_ticks: if degraded { 1 } else { 0 },
      degraded:, restarts: track.restarts, recovered: connects > 0,
    )
  }
  let recovered = connects > track.connects
  let error_grew = errors > track.errors
  var degraded = track.degraded
  var unhealthy = track.unhealthy_ticks
  if error_grew {
    degraded = true
    unhealthy += 1
  } else if recovered {
    degraded = false
    unhealthy = 0
  } else if degraded {
    unhealthy += 1
  } else {
    unhealthy = 0
  }
  RelayTrack(
    seen: true, connects:, errors:, unhealthy_ticks: unhealthy, degraded:,
    restarts: track.restarts, recovered:,
  )
}

## Whether a degraded adapter has failed long enough to be recreated.
export pure should_restart_relay_adapter(track: RelayTrack) -> Bool {
  track.degraded and track.unhealthy_ticks >= RELAY_RESTART_TICKS
}

## Exponential backoff for repeated relay-unhealthy adapter recreations. The
## caller keeps the count across respawns so a long relay outage cannot reset
## the delay on every new adapter process; a healthy relay observation clears
## the count.
export pure relay_restart_delay(relay_failures: Int) -> Int {
  backoff_delay(relay_failures, ADAPTER_BACKOFF_BASE_MS, ADAPTER_BACKOFF_MAX_MS)
}

## Applies relay health counters from the adapter's reported mode. While the
## adapter forwards on the direct path its idle relay session (if any) is not
## carrying traffic, so a closed or expired relay binding is recorded in the
## counters but never marks the transport degraded or schedules a respawn that
## would interrupt the healthy direct path; a relay-mode adapter gets the
## unmodified step so degraded detection and restarts still apply.
export pure relay_health_step_mode(track: RelayTrack, connects: Int, errors: Int, mode: Str) -> RelayTrack {
  let step = relay_health_step(track, connects, errors)
  if mode != "direct" { return step }
  RelayTrack(
    seen: step.seen, connects: step.connects, errors: step.errors, unhealthy_ticks: 0,
    degraded: false, restarts: step.restarts, recovered: false,
  )
}

## Empty relay tracker for a peer with no relay adapter yet.
export pure relay_track_start() -> RelayTrack {
  RelayTrack(
    seen: false, connects: 0, errors: 0, unhealthy_ticks: 0, degraded: false,
    restarts: 0, recovered: false,
  )
}

## Exact single-line status printed by the daemon.
export pure status_line(
  device: Str,
  generation: Int,
  peers: Int,
  active: Int,
  relay_state: RelayState,
  path_mode: PathMode,
) -> Str {
  f"daemon device={device} generation={generation} peers={peers} active={active} relay={relay_state_text(relay_state)} path={path_mode_text(path_mode)}"
}

## Builds the persisted status document from the current daemon counters.
export pure status_document(
  state: DaemonRunState,
  pid: Int,
  ticks: Int,
  started_ms: Int,
  updated_ms: Int,
  device: Str,
  interface: Str,
  generation: Int,
  peers: Int,
  active: Int,
  live: Bool,
  sync_status: DaemonSyncStatus,
  relay: DaemonRelayStatus,
  path_mode: PathMode,
  stun_observed: Str?,
  peers_list: List[DaemonPeerStatus],
  adapters: List[DaemonAdapterStatus],
) -> DaemonStatusDocument {
  DaemonStatusDocument(
    schema: DAEMON_STATUS_SCHEMA, state:, pid:, ticks:, started_ms:, updated_ms:, device:,
    interface:, generation:, peers:, active:, live:, sync: sync_status, relay:, path: path_mode,
    stun_observed:, peers_list:, adapters:,
  )
}
