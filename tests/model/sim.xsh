##! Deterministic virtual-clock network simulator for xnet qualification.
##!
##! A pure discrete-event model measured in virtual milliseconds: no host
##! clocks, threads or sockets. It drives `contracts.path` transitions,
##! `contracts.relay` grant admission, binding, expiry and quota accounting, and
##! `contracts.control` map/lease expiry for fixed-seed scenarios.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use contracts.relay
use contracts.wire

## NAT behavior modeled for one peer path.
export enum NatKind: Str {
  Open = "open",
  Cone = "cone",
  Symmetric = "symmetric",
  Cgnat = "cgnat",
  Blocked = "blocked",
}

## Deliberate negative-control mutations; `None` is the real state machine.
export enum Mutant: Str {
  None = "none",
  DirectOnFirstAnswer = "direct-on-first-answer",
  SilenceNeverFallsBack = "silence-never-falls-back",
  ExpiryDisabled = "expiry-disabled",
}

## One link's impairment parameters. Bandwidth is bits per second; zero skips
## serialization delay.
export type Link = {
  latency_ms: Int,
  jitter_ms: Int,
  loss_ppm: Int,
  dup_ppm: Int,
  reorder_ppm: Int,
  reorder_extra_ms: Int,
  bandwidth_bps: Int,
}

## One named link between two simulator nodes.
export type LinkSpec = {a: Str, b: Str, link: Link}

## One remote peer, its NAT behavior and its advertised endpoint.
export type PeerSpec = {name: Str, nat: NatKind, endpoint: ctl.Endpoint}

## Half-open virtual time window `[start_ms, end_ms)`.
export type Window = {start_ms: Int, end_ms: Int}

## A peer endpoint migration scheduled at a virtual time: the peer starts
## answering probes from `endpoint`. The local path adopts it only through a
## subsequently answered probe.
export type MigratePlan = {at_ms: Int, peer: Str, endpoint: ctl.Endpoint}

## An unauthenticated packet injection scheduled at a virtual time.
export type InjectionPlan = {at_ms: Int, endpoint: ctl.Endpoint}

## A controller map update scheduled at a virtual time.
export type ScheduledUpdate = {at_ms: Int, update: ctl.Update}

## Full simulator scenario configuration.
export type Scenario = {
  seed: Int,
  local: Str,
  local_nat: NatKind,
  udp_blocked: Bool,
  peers: List[PeerSpec],
  links: List[LinkSpec],
  relay_available: Bool,
  relay_outage: Window?,
  controller_outages: List[Window],
  initial_map: ctl.PeerMap?,
  updates: List[ScheduledUpdate],
  migrations: List[MigratePlan],
  injections: List[InjectionPlan],
  probe_interval_ms: Int,
  probe_timeout_ms: Int,
  probe_start_ms: Int,
  probe_stop_ms: Int?,
  probe_size_bytes: Int,
  blackhole_from_ms: Int?,
  relay_bytes: Int,
  relay_capacity: Int,
  relay_per_second: Int,
  mutant: Mutant,
}

## The payload carried by a simulated packet.
export enum Body {
  Probe(Int, ctl.Endpoint, Int),
  ProbeAnswer(Int, ctl.Endpoint, Int),
  Injection(ctl.Endpoint),
}

## One simulated packet.
export type Packet = {id: Int, from: Str, to: Str, bytes: Int, body: Body}

## Scheduled simulator actions.
export enum Action {
  Arrive(Packet),
  Tick(Str),
  ProbeTimeout(Str, Int),
  SilenceCheck(Str),
  Migrate(Str, ctl.Endpoint),
  Inject(ctl.Endpoint),
  MapUpdate(ctl.Update),
  RelayUp,
  RelayDown,
}

## One queued event, ordered by virtual time then sequence.
export type Event = {at_ms: Int, seq: Int, action: Action}

## One recorded path transition.
export type Transition = {
  at_ms: Int,
  peer: Str,
  trigger: Str,
  before: paths.PathState,
  after: paths.PathState,
  rtt_ms: Int,
  endpoint: ctl.Endpoint?,
  nat: paths.NatType?,
}

## One recorded link transmission attempt.
export type Transmission = {
  at_ms: Int,
  packet_id: Int,
  from: Str,
  to: Str,
  bytes: Int,
  start_ms: Int,
  serialization_ms: Int,
  arrival_ms: Int,
  dropped: Bool,
  reason: Str,
}

## One accepted relay delivery.
export type Delivery = {at_ms: Int, from: Str, to: Str, kind: Str, bytes: Int}

## Relay delivery outcome.
export enum RelayOutcome: Str {
  Delivered = "delivered",
  BindingDenied = "binding-denied",
  QuotaDenied = "quota-denied",
  Unavailable = "unavailable",
  Invalid = "invalid",
}

## Result of a relay forwarding attempt.
export type RelayResult = {sim: Sim, outcome: RelayOutcome, reason: Str}

## Result of a relay binding attempt.
export type BindResult = {sim: Sim, ok: Bool, reason: Str}

## Full simulator state.
export type Sim = {
  config: Scenario,
  now_ms: Int,
  rng: Int,
  next_id: Int,
  next_seq: Int,
  next_nonce: Int,
  events: List[Event],
  link_busy: Map[Int],
  seen: Map[Bool],
  paths: Map[paths.PathState],
  endpoints: Map[ctl.Endpoint],
  pending: Map[Bool],
  relay_table: relay.RelayTable,
  relay_quota: relay.Quota,
  map: ctl.PeerMap?,
  stats: Map[Int],
  transitions: List[Transition],
  transmissions: List[Transmission],
  deliveries: List[Delivery],
  trace: List[Str],
}

## RNG step result.
export type RngStep = {state: Int, value: Int}

## Build one link with defaults.
export pure link(
  latency_ms = 0,
  jitter_ms = 0,
  loss_ppm = 0,
  dup_ppm = 0,
  reorder_ppm = 0,
  reorder_extra_ms = 0,
  bandwidth_bps = 0,
) -> Link {
  Link(
    latency_ms:, jitter_ms:, loss_ppm:, dup_ppm:,
    reorder_ppm:, reorder_extra_ms:, bandwidth_bps:,
  )
}

## Pair one link with two node names.
export pure pair(a: Str, b: Str, link_spec: Link) -> LinkSpec {
  LinkSpec(a:, b:, link: link_spec)
}

## Build one peer specification.
export pure peer(name: Str, endpoint: ctl.Endpoint, nat: NatKind = .Open) -> PeerSpec {
  PeerSpec(name:, nat:, endpoint:)
}

## Build one IPv4 endpoint.
export pure endpoint_v4(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: id.V4)
}

## Build one half-open outage window.
export pure window(start_ms: Int, end_ms: Int) -> Window {
  Window(start_ms:, end_ms:)
}

## A deterministic scenario with no peers and no impairments.
export pure default_scenario(seed: Int) -> Scenario {
  Scenario(
    seed:, local: "self", local_nat: .Open, udp_blocked: false, peers: [], links: [],
    relay_available: true, relay_outage: null, controller_outages: [], initial_map: null,
    updates: [], migrations: [], injections: [], probe_interval_ms: 100,
    probe_timeout_ms: 50, probe_start_ms: 0, probe_stop_ms: null, probe_size_bytes: 64,
    blackhole_from_ms: null, relay_bytes: 128, relay_capacity: 1000000,
    relay_per_second: 1000000, mutant: .None,
  )
}

pure seed_state(seed: Int) -> Int {
  let modulus = 2147483648
  let folded = seed % modulus
  if folded < 0 { folded + modulus } else { folded }
}

pure next_roll(state: Int) -> RngStep {
  let next = (state * 1103515245 + 12345) % 2147483648
  RngStep(state: next, value: next % 1000000)
}

pure kind_name(kind: paths.PathKind) -> Str {
  match kind {
    paths.None => "none"
    paths.Relay => "relay"
    paths.Direct => "direct"
  }
}

pure nat_kind_name(kind: NatKind) -> Str {
  match kind {
    Open => "open"
    Cone => "cone"
    Symmetric => "symmetric"
    Cgnat => "cgnat"
    Blocked => "blocked"
  }
}

pure path_nat(kind: NatKind) -> paths.NatType {
  match kind {
    Open => .Open
    Cone => .Cone
    Symmetric => .Symmetric
    Cgnat => .Symmetric
    Blocked => .Blocked
  }
}

pure nat_permits_direct(kind: NatKind) -> Bool {
  match kind {
    Open => true
    Cone => true
    Symmetric => false
    Cgnat => false
    Blocked => false
  }
}

pure direct_permitted(config: Scenario, peer_spec: PeerSpec) -> Bool {
  !config.udp_blocked and nat_permits_direct(config.local_nat) and nat_permits_direct(peer_spec.nat)
}

pure direct_block_reason(config: Scenario, peer_spec: PeerSpec) -> Str {
  return "udp-blocked" when config.udp_blocked
  if !nat_permits_direct(config.local_nat) { return f"local-nat-{nat_kind_name(config.local_nat)}" }
  return f"peer-nat-{nat_kind_name(peer_spec.nat)}" unless nat_permits_direct(peer_spec.nat)
  "permitted"
}

pure find_link(links: List[LinkSpec], a: Str, b: Str) -> Link? {
  var found: Link? = null
  for spec in links {
    if (spec.a == a and spec.b == b) or (spec.a == b and spec.b == a) {
      found = spec.link
    }
  }
  found
}

pure find_peer(peers: List[PeerSpec], name: Str) -> PeerSpec? {
  var found: PeerSpec? = null
  for entry in peers {
    if entry.name == name { found = entry }
  }
  found
}

pure insert_event(events: List[Event], item: Event) -> List[Event] {
  var placed = false
  let out: List[Event] = collect {
    for existing in events {
      if !placed and item.at_ms < existing.at_ms {
        yield item
        placed = true
      }
      yield existing
    }
    yield item unless placed
  }
  out
}

pure trace_add(sim: Sim, text: Str) -> Sim {
  var next = sim
  next.trace += [f"{sim.now_ms} {text}"]
  next
}

pure add_stat(sim: Sim, name: Str, count = 1) -> Sim {
  var next = sim
  next.stats[name] = (next.stats.get(name) ?? 0) + count
  next
}

pure enqueue(sim: Sim, at_ms: Int, action: Action) -> Sim {
  var next = sim
  let seq = next.next_seq
  next.next_seq = seq + 1
  let event = Event(at_ms:, seq:, action:)
  next.events = insert_event(next.events, event)
  next
}

pure relay_up_at(sim: Sim, at_ms: Int) -> Bool {
  guard sim.config.relay_available else { return false }
  if let outage = sim.config.relay_outage {
    return at_ms < outage.start_ms or at_ms >= outage.end_ms
  }
  true
}

pure controller_up_at(sim: Sim, at_ms: Int) -> Bool {
  for outage in sim.config.controller_outages {
    return false when at_ms >= outage.start_ms and at_ms < outage.end_ms
  }
  true
}

pure serialization_ms(bandwidth_bps: Int, bytes_count: Int) -> Int {
  return 0 when bandwidth_bps <= 0 or bytes_count <= 0
  let ns = bytes_count * 8 * 1000
  (ns + bandwidth_bps - 1) / bandwidth_bps
}

pure grant_key() -> Bytes {
  bytes.from_ints([7 for _ in range(32)]) ?? bytes.zero(32)?
}

pure relay_name() -> Str {
  "relay-a"
}

pure grant_nonce(serial: Int) -> Bytes {
  let values = collect {
    for index in range(relay.NONCE_BYTES) {
      if index == 0 { yield serial % 256 } else if index == 1 { yield serial / 256 % 256 } else { yield index }
    }
  }
  bytes.from_ints(values) ?? bytes.zero(relay.NONCE_BYTES)?
}

pure mutate_path(event: paths.PathEvent, mutant: Mutant) -> paths.PathState {
  match mutant {
    DirectOnFirstAnswer => {
      if let .ProbeAnswered(current, endpoint, at_ms, rtt_ms) = event {
        return paths.transition(event) when current.kind == .Direct or rtt_ms > paths.DIRECT_RTT_MS or rtt_ms < 0
        paths.PathState(
          kind: .Direct, endpoint:, answers: 0, failures: 0, last_rx_ms: at_ms,
          changed_ms: at_ms, nat: current.nat, relay_ok: current.relay_ok,
        )
      } else {
        paths.transition(event)
      }
    }
    SilenceNeverFallsBack => {
      if let .Silence(current, _) = event {
        current
      } else {
        paths.transition(event)
      }
    }
    else => paths.transition(event)
  }
}

pure apply_path_event(
  sim: Sim,
  peer_name: Str,
  event: paths.PathEvent,
  trigger: Str,
  rtt_ms: Int,
  endpoint: ctl.Endpoint?,
  nat_seen: paths.NatType? = null,
) -> Sim {
  var next = sim
  let before = next.paths.get(peer_name) ?? paths.initial(next.now_ms)
  let after = mutate_path(event, next.config.mutant)
  next.paths[peer_name] = after
  next.transitions += [
    Transition(
      at_ms: next.now_ms, peer: peer_name, trigger:, before:, after:,
      rtt_ms:, endpoint:, nat: nat_seen,
    ),
  ]
  let moved = before.kind != after.kind or before.endpoint != after.endpoint
    or before.relay_ok != after.relay_ok
  if moved {
    next = trace_add(
      next,
      f"path {peer_name} {kind_name(before.kind)}->{kind_name(after.kind)} relay={after.relay_ok} trigger={trigger} answers={after.answers} failures={after.failures}",
    )
  }
  if before.kind != .Direct and after.kind == .Direct {
    next = add_stat(next, "upgrades")
  }
  if before.kind == .Direct and after.kind != .Direct {
    next = add_stat(next, "fallbacks")
  }
  next
}

pure transmit(
  sim: Sim,
  from: Str,
  to: Str,
  body: Body,
  bytes_count: Int,
) -> Sim {
  var next = sim
  let packet_id = next.next_id
  next.next_id = packet_id + 1
  let packet = Packet(id: packet_id, from:, to:, bytes: bytes_count, body:)
  let link_result = find_link(next.config.links, from, to)
  if link_result == null {
    next.transmissions += [
      Transmission(
        at_ms: next.now_ms, packet_id:, from:, to:, bytes: bytes_count,
        start_ms: next.now_ms, serialization_ms: 0, arrival_ms: next.now_ms, dropped: false,
        reason: "no-link",
      ),
    ]
    next = enqueue(next, next.now_ms, .Arrive(packet))
    return next
  }
  let link_spec = link_result
  var mut_rng = next.rng
  var dropped = false
  var reason = ""
  if link_spec.loss_ppm > 0 {
    let step = next_roll(mut_rng)
    mut_rng = step.state
    if step.value < link_spec.loss_ppm {
      dropped = true
      reason = "loss"
    }
  }
  let key = f"{from}>{to}"
  let busy = next.link_busy.get(key) ?? next.now_ms
  let start_ms = if busy > next.now_ms { busy } else { next.now_ms }
  let serial = serialization_ms(link_spec.bandwidth_bps, bytes_count)
  if !dropped {
    next.link_busy[key] = if serial > 0 { start_ms + serial } else { start_ms }
  }
  var arrival = start_ms + serial + link_spec.latency_ms
  if link_spec.jitter_ms > 0 and !dropped {
    let step = next_roll(mut_rng)
    mut_rng = step.state
    let spread = link_spec.jitter_ms * 2 + 1
    arrival += step.value % spread - link_spec.jitter_ms
  }
  if arrival < next.now_ms { arrival = next.now_ms }
  if link_spec.reorder_ppm > 0 and !dropped {
    let step = next_roll(mut_rng)
    mut_rng = step.state
    if step.value < link_spec.reorder_ppm {
      arrival += link_spec.reorder_extra_ms
      next = add_stat(next, "reordered")
      next = trace_add(next, f"reorder packet={packet_id} delay={link_spec.reorder_extra_ms}ms")
    }
  }
  var duplicate = false
  var dup_delay = 0
  if link_spec.dup_ppm > 0 and !dropped {
    let step = next_roll(mut_rng)
    mut_rng = step.state
    if step.value < link_spec.dup_ppm {
      duplicate = true
      dup_delay = 1 + step.value % 7
      next = add_stat(next, "duplicated")
      next = trace_add(next, f"duplicate packet={packet_id} delay={dup_delay}ms")
    }
  }
  next.rng = mut_rng
  next.transmissions += [
    Transmission(
      at_ms: next.now_ms, packet_id:, from:, to:, bytes: bytes_count,
      start_ms:, serialization_ms: serial, arrival_ms: arrival, dropped:,
      reason:,
    ),
  ]
  if dropped {
    next = add_stat(next, "dropped_loss")
    next = trace_add(next, f"drop-loss packet={packet_id} {from}>{to}")
    return next
  }
  next = trace_add(next, f"send packet={packet_id} {from}>{to} bytes={bytes_count} arrive={arrival}")
  next = enqueue(next, arrival, .Arrive(packet))
  if duplicate {
    next = enqueue(next, arrival + dup_delay, .Arrive(packet))
  }
  next
}

pure apply_map_update(sim: Sim, update: ctl.Update) -> Sim {
  var next = sim
  let result = ctl.apply(next.map, update, next.now_ms)
  match result {
    Ok(map) => {
      next.map = map
      next = add_stat(next, "map_applied")
      next = trace_add(next, f"map-applied generation={map.generation}")
    }
    Err(failure) => {
      next = add_stat(next, "map_refused")
      next = trace_add(next, f"map-refused {failure.message}")
    }
  }
  next
}

pure relay_attempt(sim: Sim, from: Str, to: Str, bytes_count: Int) -> RelayResult {
  var next = sim
  if !relay_up_at(next, next.now_ms) {
    next = add_stat(next, "relay_unavailable")
    next = trace_add(next, f"relay-unavailable {from}>{to}")
    return RelayResult(sim: next, outcome: .Unavailable, reason: "relay unavailable")
  }
  if bytes_count < 0 or bytes_count > wire.RELAY_BYTES {
    next = add_stat(next, "relay_invalid")
    return RelayResult(sim: next, outcome: .Invalid, reason: "relay frame out of bounds")
  }
  let payload = bytes.zero(bytes_count) ?? bytes.from_text("")
  let routed = relay.route(next.relay_table, from, to, payload, next.now_ms)
  match routed {
    Ok(target) => {
      let charged = relay.charge(next.relay_quota, bytes_count, next.now_ms)
      match charged {
        Ok(quota) => {
          next.relay_quota = quota
          next = add_stat(next, "relay_allowed")
          next = trace_add(next, f"relay-allow {from}>{to} bytes={bytes_count} to={target.device}")
          RelayResult(sim: next, outcome: .Delivered, reason: "delivered")
        }
        Err(failure) => {
          next = add_stat(next, "relay_quota_denied")
          next = trace_add(next, f"relay-quota-denied {from}>{to} {failure.message}")
          RelayResult(sim: next, outcome: .QuotaDenied, reason: failure.message)
        }
      }
    }
    Err(failure) => {
      next = add_stat(next, "relay_binding_denied")
      next = trace_add(next, f"relay-binding-denied {from}>{to} {failure.message}")
      RelayResult(sim: next, outcome: .BindingDenied, reason: failure.message)
    }
  }
}

pure active_peer_names(sim: Sim) -> List[Str] {
  if let map = sim.map {
    return [key for {key, ..} in map.peers] when sim.config.mutant == .ExpiryDisabled
    return [entry.device for entry in ctl.active_peers(map, sim.now_ms)]
  }
  [entry.name for entry in sim.config.peers]
}

pure peer_authorized(sim: Sim, peer_name: Str) -> Bool {
  peer_name in active_peer_names(sim)
}

pure handle_probe_request(
  sim: Sim,
  peer_name: Str,
  probe_id: Int,
  endpoint: ctl.Endpoint,
  sent_ms: Int,
) -> Sim {
  var next = sim
  if let from = next.config.blackhole_from_ms {
    if next.now_ms >= from {
      next = add_stat(next, "blackhole_drops")
      next = trace_add(next, f"probe-dropped-blackhole peer={peer_name} probe={probe_id}")
      return next
    }
  }
  let local = next.config.local
  transmit(
    next, peer_name, local, .ProbeAnswer(probe_id, endpoint, sent_ms),
    next.config.probe_size_bytes,
  )
}

pure handle_probe_answer(
  sim: Sim,
  peer_name: Str,
  probe_id: Int,
  endpoint: ctl.Endpoint,
  sent_ms: Int,
) -> Sim {
  var next = sim
  let key = f"{probe_id}"
  let pending = next.pending.get(key) ?? false
  if !pending {
    next = add_stat(next, "late_answers")
    next = trace_add(next, f"late-answer peer={peer_name} probe={probe_id}")
    return next
  }
  next.pending = next.pending.remove(key)
  next = add_stat(next, "probe_answers")
  let current = next.paths.get(peer_name) ?? paths.initial(next.now_ms)
  let rtt = next.now_ms - sent_ms
  next = apply_path_event(
    next, peer_name, .ProbeAnswered(current, endpoint, next.now_ms, rtt), "ProbeAnswered", rtt,
    endpoint,
  )
  let after = next.paths.get(peer_name) ?? current
  if after.kind == .Direct {
    let silence_at = next.now_ms + paths.SILENCE_MS + 1
    next = enqueue(next, silence_at, .SilenceCheck(peer_name))
  }
  next
}

pure handle_arrive(sim: Sim, packet: Packet) -> Sim {
  var next = sim
  let key = f"{packet.id}"
  if next.seen.get(key) ?? false {
    next = add_stat(next, "dropped_duplicate")
    next = trace_add(next, f"drop-duplicate packet={packet.id} {packet.from}>{packet.to}")
    return next
  }
  next.seen[key] = true
  next = add_stat(next, "arrived")
  match packet.body {
    Probe(probe_id, endpoint, sent_ms) => {
      next = handle_probe_request(next, packet.to, probe_id, endpoint, sent_ms)
    }
    ProbeAnswer(probe_id, endpoint, sent_ms) => {
      next = handle_probe_answer(next, packet.from, probe_id, endpoint, sent_ms)
    }
    Injection(endpoint) => {
      next = add_stat(next, "injections_ignored")
      next = trace_add(next, f"drop-unauthenticated endpoint={endpoint.address}:{endpoint.port}")
    }
  }
  next
}

pure handle_tick(sim: Sim, peer_name: Str) -> Sim {
  var next = sim
  let stop = next.config.probe_stop_ms
  var probing = true
  if let stop_ms = stop {
    if next.now_ms >= stop_ms { probing = false }
  }
  if probing {
    if !peer_authorized(next, peer_name) {
      next = add_stat(next, "unauthorized_skips")
      next = trace_add(next, f"skip-unauthorized peer={peer_name}")
    } else {
      let probe_id = next.next_id
      next.next_id = probe_id + 1
      next.pending[f"{probe_id}"] = true
      let timeout_at = next.now_ms + next.config.probe_timeout_ms
      next = enqueue(next, timeout_at, .ProbeTimeout(peer_name, probe_id))
      let peer_spec = find_peer(next.config.peers, peer_name)
      if peer_spec == null {
        next = add_stat(next, "unknown_peer")
      } else {
        let spec = peer_spec
        let endpoint = next.endpoints.get(peer_name) ?? spec.endpoint
        if !direct_permitted(next.config, spec) {
          let reason = direct_block_reason(next.config, spec)
          next = add_stat(next, "dropped_nat")
          next = trace_add(next, f"probe-blocked peer={peer_name} reason={reason} probe={probe_id}")
        } else {
          let local = next.config.local
          next = transmit(
            next, local, peer_name, .Probe(probe_id, endpoint, next.now_ms),
            next.config.probe_size_bytes,
          )
        }
      }
    }
  }
  var more = true
  if let stop_ms = stop {
    let next_tick = next.now_ms + next.config.probe_interval_ms
    if next_tick > stop_ms { more = false }
  }
  if more and next.config.probe_interval_ms > 0 {
    next = enqueue(next, next.now_ms + next.config.probe_interval_ms, .Tick(peer_name))
  }
  next
}

pure handle_probe_timeout(sim: Sim, peer_name: Str, probe_id: Int) -> Sim {
  var next = sim
  let key = f"{probe_id}"
  let pending = next.pending.get(key) ?? false
  return next unless pending
  next.pending = next.pending.remove(key)
  next = add_stat(next, "probe_timeouts")
  let current = next.paths.get(peer_name) ?? paths.initial(next.now_ms)
  next = apply_path_event(next, peer_name, .ProbeFailed(current, next.now_ms), "ProbeFailed", -1, null)
  next
}

pure handle_silence(sim: Sim, peer_name: Str) -> Sim {
  var next = sim
  let current = next.paths.get(peer_name) ?? paths.initial(next.now_ms)
  return next unless paths.silent(current, next.now_ms)
  next = apply_path_event(next, peer_name, .Silence(current, next.now_ms), "Silence", -1, null)
  next
}

pure handle_migrate(sim: Sim, peer_name: Str, endpoint: ctl.Endpoint) -> Sim {
  var next = sim
  next.endpoints[peer_name] = endpoint
  next = trace_add(next, f"peer-endpoint peer={peer_name} now={endpoint.address}:{endpoint.port}")
  next
}

pure handle_inject(sim: Sim, endpoint: ctl.Endpoint) -> Sim {
  var next = sim
  let local = next.config.local
  transmit(next, "attacker", local, .Injection(endpoint), 64)
}

pure handle_map_update(sim: Sim, update: ctl.Update) -> Sim {
  var next = sim
  if !controller_up_at(next, next.now_ms) {
    next = add_stat(next, "controller_unavailable")
    next = trace_add(next, "controller-unavailable update-dropped")
    return next
  }
  apply_map_update(next, update)
}

pure handle_relay_change(sim: Sim, up: Bool) -> Sim {
  var next = sim
  let trigger = if up { "RelayReady" } else { "RelayLost" }
  for spec in next.config.peers {
    let current = next.paths.get(spec.name) ?? paths.initial(next.now_ms)
    let event: paths.PathEvent = if up {
      .RelayReady(current, next.now_ms)
    } else {
      .RelayLost(current, next.now_ms)
    }
    next = apply_path_event(next, spec.name, event, trigger, -1, null)
  }
  next
}

pure dispatch(sim: Sim, action: Action) -> Sim {
  match action {
    Arrive(packet) => handle_arrive(sim, packet)
    Tick(peer_name) => handle_tick(sim, peer_name)
    ProbeTimeout(peer_name, probe_id) => handle_probe_timeout(sim, peer_name, probe_id)
    SilenceCheck(peer_name) => handle_silence(sim, peer_name)
    Migrate(peer_name, endpoint) => handle_migrate(sim, peer_name, endpoint)
    Inject(endpoint) => handle_inject(sim, endpoint)
    MapUpdate(update) => handle_map_update(sim, update)
    RelayUp => handle_relay_change(sim, true)
    RelayDown => handle_relay_change(sim, false)
  }
}

pure initial_quota(config: Scenario) -> relay.Quota {
  if let Ok(quota) = relay.quota(config.relay_capacity, config.relay_per_second, 0) {
    quota
  } else {
    relay.Quota(capacity: 1, per_second: 1, available: 1, updated_ms: 0)
  }
}

pure init(config: Scenario) -> Sim {
  var state = Sim(
    config:, now_ms: 0, rng: seed_state(config.seed), next_id: 1, next_seq: 1,
    next_nonce: 1, events: [], link_busy: {}, seen: {}, paths: {}, endpoints: {}, pending: {},
    relay_table: relay.empty_table(), relay_quota: initial_quota(config), map: config.initial_map,
    stats: {}, transitions: [], transmissions: [], deliveries: [], trace: [],
  )
  let peer_names = config.peers |> map .name |> join(",")
  state = trace_add(state, f"init seed={config.seed} local={config.local} peers={peer_names}")
  for spec in config.peers {
    state.endpoints[spec.name] = spec.endpoint
    let path = paths.initial(0)
    state.paths[spec.name] = path
    state = apply_path_event(
      state, spec.name, .NatObserved(path, path_nat(spec.nat), 0), "NatObserved", -1, null,
      path_nat(spec.nat),
    )
  }
  if relay_up_at(state, 0) {
    for spec in config.peers {
      let current = state.paths.get(spec.name) ?? paths.initial(0)
      state = apply_path_event(state, spec.name, .RelayReady(current, 0), "RelayReady", -1, null)
    }
  }
  if config.relay_available {
    if let outage = config.relay_outage {
      if outage.start_ms > 0 {
        state = enqueue(state, outage.start_ms, .RelayDown)
      }
      if outage.end_ms > outage.start_ms {
        state = enqueue(state, outage.end_ms, .RelayUp)
      }
    }
  }
  for spec in config.peers {
    var schedule = true
    if let stop_ms = config.probe_stop_ms {
      if config.probe_start_ms > stop_ms { schedule = false }
    }
    if schedule {
      state = enqueue(state, config.probe_start_ms, .Tick(spec.name))
    }
  }
  for plan in config.migrations {
    state = enqueue(state, plan.at_ms, .Migrate(plan.peer, plan.endpoint))
  }
  for plan in config.injections {
    state = enqueue(state, plan.at_ms, .Inject(plan.endpoint))
  }
  for plan in config.updates {
    state = enqueue(state, plan.at_ms, .MapUpdate(plan.update))
  }
  state
}

## Runs a scenario up to `until_ms` inclusive and leaves the virtual clock at
## `until_ms`.
export pure run_to(config: Scenario, until_ms: Int) -> Sim {
  advance(init(config), until_ms)
}

## Advances an existing simulator state up to `until_ms` inclusive.
export pure advance(sim: Sim, until_ms: Int) -> Sim {
  var next = sim
  while true {
    break when next.events.is_empty()
    let event = next.events[0]
    break when event.at_ms > until_ms
    next.events = next.events[1..]
    next.now_ms = event.at_ms
    next = dispatch(next, event.action)
  }
  if next.now_ms < until_ms { next.now_ms = until_ms }
  next
}

## Binds one relay device endpoint at the current virtual time using a fresh
## controller-issued grant, consuming its nonce through `relay.bind`.
export pure bind_relay(
  sim: Sim,
  device: Str,
  endpoint: ctl.Endpoint,
  lifetime_ms: Int,
) -> BindResult {
  var next = sim
  let key = grant_key()
  let relay_id = relay_name()
  let serial = next.next_nonce
  next.next_nonce = serial + 1
  let issued = next.now_ms
  let issued_token = relay.issue_grant(
    key, relay_id, device, grant_nonce(serial), issued, issued + relay.GRANT_MAX_MS,
  )
  let token = issued_token ?? {
    next = add_stat(next, "relay_bind_denied")
    next = trace_add(next, f"relay-grant-denied {device} {.message}")
    return BindResult(sim: next, ok: false, reason: .message)
  }
  match relay.bind(next.relay_table, key, relay_id, token, endpoint, lifetime_ms, issued) {
    Ok(table) => {
      next.relay_table = table
      next = add_stat(next, "relay_bound")
      next = trace_add(next, f"relay-bind {device} port={endpoint.port} lifetime={lifetime_ms}")
      BindResult(sim: next, ok: true, reason: "bound")
    }
    Err(failure) => {
      next = add_stat(next, "relay_bind_denied")
      next = trace_add(next, f"relay-bind-denied {device} {failure.message}")
      BindResult(sim: next, ok: false, reason: failure.message)
    }
  }
}

## Forwards one opaque relay payload at the current virtual time.
export pure relay_send(sim: Sim, from: Str, to: Str, bytes_count: Int) -> RelayResult {
  var next = sim
  let attempt = relay_attempt(next, from, to, bytes_count)
  next = attempt.sim
  if attempt.outcome == .Delivered {
    next.deliveries += [
      Delivery(at_ms: next.now_ms, from:, to:, kind: "relay", bytes: bytes_count),
    ]
  }
  RelayResult(sim: next, outcome: attempt.outcome, reason: attempt.reason)
}

## Reads one simulator statistic, defaulting to zero.
export pure stat(sim: Sim, name: Str) -> Int {
  sim.stats.get(name) ?? 0
}

## Reads one peer's current path state.
export pure path_state(sim: Sim, peer_name: Str) -> paths.PathState {
  sim.paths.get(peer_name) ?? paths.initial(sim.now_ms)
}

## Counts accepted deliveries of one kind between two nodes.
export pure delivery_count(sim: Sim, from: Str, to: Str, kind: Str) -> Int {
  var count = 0
  for delivery in sim.deliveries {
    if delivery.from == from and delivery.to == to and delivery.kind == kind { count += 1 }
  }
  count
}

## Lists peers currently authorized by the held map or scenario.
export pure authorized(sim: Sim) -> List[Str] {
  active_peer_names(sim)
}
