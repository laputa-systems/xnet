##! Pure NAT router model: mappings, inbound filters, expiry, hairpin and double NAT.
##!
##! Adapted from the MVRouter and MVProfile models of anomalyco/blood-p2p at
##! 86eaf73502f3d351ded9b5ffea060f25c247b1b5,
##! `pkg/p2p_verify/patchbay_fabric_tests.blood`. MIT, notice in
##! `docs/third-party-notices.md`. Times are virtual milliseconds and the one
##! random choice (a strict router's port) comes from a caller-held seed.

use contracts.control as ctl
use contracts.identity as id

## How long an idle mapping lasts, in milliseconds.
export const MAPPING_MS = 60000

# First port a strict router may allocate, and how many it picks from.
const STRICT_PORT = 45000
const STRICT_PORTS = 15000

## Router behavior between one host and the internet. `Public`, `Lan`,
## `DualStack` and every IPv6 packet pass unchanged. `Open` reuses one port and
## admits any source, `Moderate` reuses one port and admits only the exact
## contacted endpoint, `Strict` and `SymmetricDelta` allocate one port for each
## destination (at random, or the next one). `Hairpin` puts both hosts behind
## one public address, and `DoubleNat` adds a carrier router that filters.
export enum Nat: Str {
    Public = "public",
    Open = "open",
    Moderate = "moderate",
    Strict = "strict",
    SymmetricDelta = "symmetric-delta",
    Hairpin = "hairpin",
    DoubleNat = "double-nat",
    UdpBlocked = "udp-blocked",
    Ipv6Only = "ipv6-only",
    DualStack = "dual-stack",
    Lan = "lan",
}

## Deliberate model faults for the negative controls.
export enum Fault { None, OpenFilter, NeverExpire }

## One mapping: packets from `inside` to `dest` leave as `outside`.
export type Mapping = {inside: ctl.Endpoint, outside: ctl.Endpoint, dest: ctl.Endpoint, expiry_ms: Int}

## One router, its next port, its random state and its mapping tables. `inner`
## is the home router behind a carrier router.
export type Router = {
  nat: Nat,
  address: Str,
  port: Int,
  roll: Int,
  table: List[Mapping],
  inner: List[Mapping],
  fault: Fault,
}

## A router after one outbound packet, and the source the internet sees.
export type Sent = {router: Router, source: ctl.Endpoint}

## One network profile: link rate, round trip, jitter, loss and mean loss burst.
export type Profile = {kbps: Int, rtt_ms: Int, jitter_ms: Int, loss_permille: Int, burst: Int}

## Nine network profiles, from a clean link to a failing one.
export const PROFILES = [
  Profile(kbps: 100000, rtt_ms: 16, jitter_ms: 0, loss_permille: 1, burst: 1),
  Profile(kbps: 25000, rtt_ms: 40, jitter_ms: 12, loss_permille: 10, burst: 6),
  Profile(kbps: 8000, rtt_ms: 90, jitter_ms: 15, loss_permille: 20, burst: 8),
  Profile(kbps: 3000, rtt_ms: 200, jitter_ms: 30, loss_permille: 30, burst: 10),
  Profile(kbps: 1500, rtt_ms: 300, jitter_ms: 40, loss_permille: 50, burst: 12),
  Profile(kbps: 800, rtt_ms: 450, jitter_ms: 60, loss_permille: 80, burst: 20),
  Profile(kbps: 25000, rtt_ms: 600, jitter_ms: 40, loss_permille: 15, burst: 6),
  Profile(kbps: 500, rtt_ms: 450, jitter_ms: 80, loss_permille: 120, burst: 25),
  Profile(kbps: 256, rtt_ms: 800, jitter_ms: 150, loss_permille: 250, burst: 40),
]

## Builds an IPv4 endpoint.
export pure v4(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: id.V4)
}

## The router in front of the left or the right host.
export pure router(nat: Nat, left: Bool, seed: Int, fault: Fault = .None) -> Router {
  Router(
    nat:,
    address: if left or nat == .Hairpin {
      "203.0.113.1"
    } else {
      "203.0.113.2"
    },
    port: if left {
      41000
    } else {
      42000
    },
    roll: seed,
    table: [],
    inner: [],
    fault:,
  )
}

## A random step: the next generator state and the value it gave.
export type Roll = {state: Int, value: Int}

## The next value below `limit` of a small linear congruential generator.
export pure roll(state: Int, limit: Int) -> Roll {
  let next = (state * 1103515245 + 12345) % 2147483648
  Roll(state: next, value: next / 65536 % limit)
}

pure passes_through(nat: Nat, endpoint: ctl.Endpoint) -> Bool {
  endpoint.family == id.V6 or nat in [Public, Lan, DualStack]
}

pure per_destination(nat: Nat) -> Bool {
  nat in [Strict, SymmetricDelta]
}

## Drops every mapping that has expired at `now_ms`.
export pure expire(router: Router, now_ms: Int) -> Router {
  if router.fault == .NeverExpire { return router }
  {
    ...router,
    table: router.table |> where .expiry_ms > now_ms |> collect(),
    inner: router.inner |> where .expiry_ms > now_ms |> collect(),
  }
}

## Sends one packet through the router: it refreshes or creates the mapping and
## returns the source that `dest` will see.
export pure outbound(router: Router, source: ctl.Endpoint, dest: ctl.Endpoint, now_ms: Int) -> Sent {
  if passes_through(router.nat, source) { return Sent(router:, source:) }
  var next = expire(router, now_ms)
  let expiry_ms = now_ms + MAPPING_MS
  var inside = source
  if next.nat == .DoubleNat {
    inside = v4("100.64.0.1", source.port + 1000)
    next.inner = [@next.inner |> where .dest != dest, Mapping(inside: source, outside: inside, dest:, expiry_ms:)]
  }

  let split = per_destination(next.nat)
  var port = next.port
  var held: ctl.Endpoint? = null
  var table: List[Mapping] = []
  for entry in next.table {
    if entry.inside != inside or (split and entry.dest != dest) {
      table = [@table, entry]
      continue
    }

    table = [@table, {...entry, expiry_ms: expiry_ms}]
    port = entry.outside.port
    if entry.dest == dest { held = entry.outside }
  }

  next.table = table
  if let outside = held { return Sent(router: next, source: outside) }
  if next.nat == .Strict {
    let picked = roll(next.roll, STRICT_PORTS)
    next.roll = picked.state
    let wanted = STRICT_PORT + picked.value
    let taken = wanted in [entry.outside.port for entry in next.table]
    port = if taken { next.port } else { wanted }
  }

  let outside = v4(next.address, port)
  next.port += 1
  next.table = [@next.table, Mapping(inside:, outside:, dest:, expiry_ms:)]
  Sent(router: next, source: outside)
}

## The host endpoint that a packet from `source` to `dest` reaches, or null when
## the router drops it.
export pure inbound(router: Router, source: ctl.Endpoint, dest: ctl.Endpoint, now_ms: Int) -> ctl.Endpoint? {
  if router.nat == .UdpBlocked { return null }
  if passes_through(router.nat, dest) { return dest }
  let live = expire(router, now_ms)
  let filters = router.fault != .OpenFilter
  for entry in live.table {
    if entry.outside != dest { continue }
    if filters and router.nat in [Moderate, Strict, SymmetricDelta] and entry.dest != source { continue }
    if router.nat == .Hairpin and source.address != dest.address { continue }
    if router.nat != .DoubleNat { return entry.inside }
    for behind in live.inner {
      if behind.outside == entry.inside and (! filters or behind.dest == source) { return behind.inside }
    }
  }

  null
}
