##! SDK named-service authorization: identical first-match default-deny
##! semantics to the packet-path policy, bound to authenticated map identities.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.policy as pol
use control.keys as keys
use sdk.authz as authz
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="
const GAMMA_SEED = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

proc make_peer(seed: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(seed)?)?
  let wg = keys.wg_keygen()?
  let wg_public = id.key_from_text(wg.public)?
  let binding = keys.sign(seed, ctl.binding_message(device, wg_public)?)?
  let peer = ctl.Peer(
    device: device, control_key: control, wg_key: wg_public, binding: binding,
    v4: v4, v6: v6, endpoints: [], expires_ms: expires_ms,
  )
  ctl.validate_peer(peer)
}

proc make_map() -> Result[ctl.PeerMap] {
  let alpha = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", 50000)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", 40000)?
  let gamma = make_peer(GAMMA_SEED, "gamma", "100.64.0.3", "fd00::3", 5000)?
  let snapshot = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 50000,
    self: alpha, peers: [beta, gamma], continuity: [],
  )
  ctl.apply(null, .Full(snapshot), 1000)
}

pure one_port(first: Int, last: Int) -> pol.PortRange {
  pol.PortRange(first: first, last: last)
}

pure sample_policy() -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(id: "beta-echo", sources: ["beta"], destinations: ["alpha"], protocol: .Tcp, ports: [one_port(7000, 7000)], action: .Accept),
    pol.Rule(id: "beta-deny", sources: ["beta"], destinations: ["alpha"], protocol: .Tcp, ports: [one_port(7001, 7001)], action: .Deny),
    pol.Rule(id: "wild-accept-7001", sources: ["*"], destinations: ["*"], protocol: .Tcp, ports: [one_port(7001, 7001)], action: .Accept),
    pol.Rule(id: "range-accept", sources: ["*"], destinations: ["alpha"], protocol: .Tcp, ports: [one_port(8000, 8009)], action: .Accept),
    pol.Rule(id: "gamma-udp-only", sources: ["gamma"], destinations: ["alpha"], protocol: .Udp, ports: [one_port(7000, 7000)], action: .Accept),
  ])
}

test authorize_matches_policy_semantics_and_reasons {
  let map = make_map()?
  let policy = sample_policy()
  assert pol.validate_policy(policy) is Ok(_)
  let echo = authz.ServiceSpec(name: "echo", port: 7000)
  let accepted = authz.authorize(map, policy, "alpha", "beta", echo, 2000)
  assert accepted.accept and accepted.reason == .Accept

  let denied_port = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "secret", port: 7001), 2000)
  assert !denied_port.accept and denied_port.reason == .DeniedPolicy
  assert wire.reason_token(denied_port.reason) == "policy"
  let unmatched = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "other", port: 7002), 2000)
  assert !unmatched.accept and unmatched.reason == .DeniedPolicy

  # A UDP rule does not authorize a TCP stream request.
  let udp_only = authz.authorize(map, policy, "alpha", "gamma", echo, 2000)
  assert !udp_only.accept and udp_only.reason == .DeniedPolicy

  let ranged = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "range", port: 8005), 2000)
  assert ranged.accept
  let range_edge = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "range", port: 8010), 2000)
  assert !range_edge.accept

  # The named service's declared port is what policy evaluates; the name does
  # not grant access on its own.
  let renamed = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "echo", port: 7002), 2000)
  assert !renamed.accept

  let unknown = authz.authorize(map, policy, "alpha", "delta", echo, 2000)
  assert !unknown.accept and unknown.reason == .UnknownPeer
  assert wire.reason_token(unknown.reason) == "unknown-peer"

  # Gamma is in the map but its lease expired at 5000.
  let leased = authz.authorize(map, policy, "alpha", "gamma", echo, 6000)
  assert !leased.accept and leased.reason == .LeaseExpired
  assert wire.reason_token(leased.reason) == "map-expired"
  let before_expiry = authz.authorize(map, policy, "alpha", "gamma", echo, 4999)
  assert before_expiry.reason == .DeniedPolicy

  # The enclosing map lease expired at 50000 even for an active peer.
  let expired = authz.authorize(map, policy, "alpha", "beta", echo, 50000)
  assert !expired.accept and expired.reason == .LeaseExpired

  let malformed = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "Bad Name", port: 7000), 2000)
  assert !malformed.accept and malformed.reason == .BadRequest
  let bad_port = authz.authorize(map, policy, "alpha", "beta", authz.ServiceSpec(name: "echo", port: 0), 2000)
  assert !bad_port.accept and bad_port.reason == .BadRequest
  let wrong_self = authz.authorize(map, policy, "beta", "alpha", echo, 2000)
  assert !wrong_self.accept and wrong_self.reason == .BadRequest
}

test map_and_peer_liveness_high_water_mark_blocks_rollback {
  let map = make_map()?
  let policy = sample_policy()
  let echo = authz.ServiceSpec(name: "echo", port: 7000)
  let live = authz.authorize(map, policy, "alpha", "beta", echo, 2000)
  assert live.accept and live.reason == .Accept
  let later = authz.authorize(map, policy, "alpha", "beta", echo, 39999)
  assert later.accept
  let peer_expired = authz.authorize(map, policy, "alpha", "beta", echo, 40000)
  assert !peer_expired.accept and peer_expired.reason == .LeaseExpired
  # Gamma's peer lease expired at 5000 and stays expired even when the wall
  # clock moves backwards after the high-water mark observed the later time.
  let observed = ctl.observe(map, 40000)
  let rewound = authz.authorize(observed, policy, "alpha", "gamma", echo, 2000)
  assert !rewound.accept and rewound.reason == .LeaseExpired
  assert ctl.effective_now(observed, 2000) == 40000
  let beta_rewound = authz.authorize(observed, policy, "alpha", "beta", echo, 2000)
  assert !beta_rewound.accept and beta_rewound.reason == .LeaseExpired
  let still_live = authz.authorize(map, policy, "alpha", "beta", echo, 39999)
  assert still_live.accept
}
