##! Two hosts behind NAT routers, each driving xnet's own path machine.
##!
##! The schedule mirrors `path.agentlib.run_agent`: one probe to every known
##! target each round, an answer to the source of each challenge, and a failed
##! round when nothing answers. Adapted from the fabric of anomalyco/blood-p2p
##! at 86eaf73502f3d351ded9b5ffea060f25c247b1b5,
##! `pkg/p2p_verify/patchbay_fabric_tests.blood` (MIT, notice in
##! `docs/third-party-notices.md`), without its DTLS, TURN and pairing layers.

use contracts.control as ctl
use contracts.identity as id
use contracts.path as paths
use nat_router as nat
use path.machine

# Size of a probe on the wire, in bytes.
const PROBE_BYTES = 128

# Rounds an unanswered probe stays valid, as in the path agent.
const PENDING_ROUNDS = 4

## One host: its path machine, router, local sockets, advertised candidates and
## the peer endpoints it probes.
export type Host = {
  machine: machine.Machine,
  router: nat.Router,
  sockets: List[ctl.Endpoint],
  candidates: List[ctl.Endpoint],
  targets: List[ctl.Endpoint],
  answered: Bool,
}

# One packet in flight. `sent_ms` is the time of the challenge it belongs to.
type Packet = {at_ms: Int, from_left: Bool, source: ctl.Endpoint, dest: ctl.Endpoint, answer: Bool, sent_ms: Int}

## The whole fabric. `hosts` holds the left host, then the right one; `bad` and
## `free_ms` are the loss state and the busy time of each sending direction.
export type Fabric = {
  hosts: List[Host],
  queue: List[Packet],
  profile: nat.Profile,
  roll: Int,
  now_ms: Int,
  free_ms: List[Int],
  bad: List[Bool],
  learns: Bool,
  delivered: Int,
  dropped: Int,
}

## A clean link with the round trip of the first profile.
export const CLEAN = nat.Profile(kbps: 100000, rtt_ms: 16, jitter_ms: 0, loss_permille: 0, burst: 1)

# The sockets a host opens: IPv6, IPv4 or both, private unless it has no NAT.
pure sockets(kind: nat.Nat, left: Bool) -> List[ctl.Endpoint] {
  let last = if left { 1 } else { 2 }
  let port = 44000 + last
  let v6 = ctl.Endpoint(address: f"2001:db8::{last}", port: port + 100, family: id.V6)
  let prefix = if kind in [nat.Public, nat.DualStack] { "192.0.2" } else { "10.0.0" }
  let v4 = nat.v4(f"{prefix}.{last}", port)
  if kind == .Ipv6Only { [v6] } else if kind == .DualStack { [v6, v4] } else { [v4] }
}

# A host that has asked a rendezvous server for its public endpoints.
pure host(kind: nat.Nat, left: Bool, seed: Int, fault: nat.Fault) -> Host {
  let server = nat.v4("198.51.100.10", 3478)
  var router = nat.router(kind, left, seed, fault:)
  let local = sockets(kind, left)
  var candidates: List[ctl.Endpoint] = []
  for socket in local {
    let sent = nat.outbound(router, socket, server, 0)
    router = sent.router
    candidates = [@candidates, sent.source]
  }

  Host(machine: machine.start(0), router:, sockets: local, candidates:, targets: [], answered: false)
}

# A host told of its peer's candidates, with the relay up.
pure introduce(one: Host, peer: Host) -> Host {
  let seen = machine.observe_endpoint(one.machine, peer.candidates[0])
  {...one, machine: machine.relay_ready(seen, 0), targets: peer.candidates}
}

## Two hosts that know each other's candidates, with the relay up. With
## `learns`, a host also probes the source of an authenticated challenge.
export pure start(
  left: nat.Nat,
  right: nat.Nat,
  seed: Int,
  profile = CLEAN,
  learns = true,
  fault: nat.Fault = .None,
) -> Fabric {
  let first = host(left, true, seed, fault)
  let second = host(right, false, seed + 1, fault)
  Fabric(
    hosts: [introduce(first, second), introduce(second, first)],
    queue: [],
    profile:,
    roll: seed,
    now_ms: 0,
    free_ms: [0, 0],
    bad: [false, false],
    learns:,
    delivered: 0,
    dropped: 0,
  )
}

pure index(left: Bool) -> Int { if left { 0 } else { 1 } }

pure with_host(fabric: Fabric, left: Bool, next: Host) -> Fabric {
  {...fabric, hosts: if left { [next, fabric.hosts[1]] } else { [fabric.hosts[0], next] }}
}

## The path state of one host.
export pure path_of(fabric: Fabric, left: Bool) -> paths.PathState {
  fabric.hosts[index(left)].machine.path
}

## Whether both hosts carry traffic directly.
export pure direct(fabric: Fabric) -> Bool {
  path_of(fabric, true).kind == .Direct and path_of(fabric, false).kind == .Direct
}

# Sends one packet through the sender's router and link. Loss follows a
# Gilbert-Elliott chain that loses nothing in its good state and everything in
# its bad one.
pure send(fabric: Fabric, packet: Packet) -> Fabric {
  let side = index(packet.from_left)
  let sender = fabric.hosts[side]
  let link = fabric.profile
  var next = fabric
  var lost = false
  if link.loss_permille > 0 {
    let limit = if fabric.bad[side] { link.burst } else { (1000 - link.loss_permille) * link.burst }
    let chance = nat.roll(next.roll, limit)
    next.roll = chance.state
    lost = if fabric.bad[side] { chance.value != 0 } else { chance.value < link.loss_permille }
    next.bad = [if at == side { lost } else { fabric.bad[at] } for at in range(2)]
  }

  if lost or sender.router.nat == .UdpBlocked {
    next.dropped += 1
    return next
  }

  let sent = nat.outbound(sender.router, packet.source, packet.dest, next.now_ms)
  next = with_host(next, packet.from_left, {...sender, router: sent.router})
  let cost = (PROBE_BYTES * 8 + link.kbps - 1) / link.kbps
  let free = (if next.free_ms[side] > next.now_ms { next.free_ms[side] } else { next.now_ms }) + cost
  next.free_ms = [if at == side { free } else { fabric.free_ms[at] } for at in range(2)]
  let spread = nat.roll(next.roll, 1 + 2 * link.jitter_ms)
  next.roll = spread.state
  let at_ms = free + link.rtt_ms / 2 - link.jitter_ms + spread.value
  next.queue = [@next.queue, {...packet, at_ms: at_ms, source: sent.source}]
  next
}

# Delivers one packet: a challenge is answered, and an answer to a probe that
# is still pending moves the path machine, once a round.
pure deliver(fabric: Fabric, packet: Packet, interval_ms: Int) -> Fabric {
  let to_left = ! packet.from_left
  var next = {...fabric, now_ms: packet.at_ms}
  var receiver = next.hosts[index(to_left)]
  let local = nat.inbound(receiver.router, packet.source, packet.dest, packet.at_ms)
  if local == null {
    next.dropped += 1
    return next
  }

  next.delivered += 1
  if packet.answer {
    let rtt_ms = packet.at_ms - packet.sent_ms
    return next when receiver.answered or rtt_ms > PENDING_ROUNDS * interval_ms
    receiver.machine = machine.probe_answered(receiver.machine, packet.source, packet.at_ms, rtt_ms)
    receiver.answered = true
    if packet.source not in receiver.targets { receiver.targets = [@receiver.targets, packet.source] }
    return with_host(next, to_left, receiver)
  }

  if next.learns and packet.source not in receiver.targets {
    receiver.targets = [@receiver.targets, packet.source]
    next = with_host(next, to_left, receiver)
  }

  send(
    next,
    Packet(at_ms: 0, from_left: to_left, source: local, dest: packet.source, answer: true, sent_ms: packet.sent_ms),
  )
}

## Runs whole probe rounds of `machine.PROBE_INTERVAL_MS`, stopping early once
## both paths are direct when `until_direct`.
export pure run_rounds(fabric: Fabric, rounds: Int, until_direct = false) -> Fabric {
  let interval_ms = machine.PROBE_INTERVAL_MS
  var next = fabric
  for _ in range(rounds) {
    break when until_direct and direct(next)
    let started_ms = next.now_ms
    let end_ms = started_ms + interval_ms
    for left in [true, false] {
      let prober = next.hosts[index(left)]
      let ticked = machine.tick(prober.machine, started_ms).machine
      next = with_host(next, left, {...prober, machine: ticked, answered: false})
      for target in prober.targets {
        for socket in prober.sockets {
          if socket.family == target.family {
            next = send(
              next,
              Packet(at_ms: 0, from_left: left, source: socket, dest: target, answer: false, sent_ms: started_ms),
            )
          }
        }
      }
    }

    while true {
      var first = -1
      for at in range(next.queue.len()) {
        let due_ms = next.queue[at].at_ms
        if due_ms < end_ms and (first < 0 or due_ms < next.queue[first].at_ms) { first = at }
      }

      break when first < 0
      let packet = next.queue[first]
      next.queue = [next.queue[at] for at in range(next.queue.len()) if at != first]
      next = deliver(next, packet, interval_ms)
    }

    next.now_ms = end_ms
    for left in [true, false] {
      let prober = next.hosts[index(left)]
      if ! prober.answered {
        next = with_host(next, left, {...prober, machine: machine.probe_failed(prober.machine, end_ms)})
      }
    }
  }

  next
}
