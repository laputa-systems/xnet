##! xnet's path machine behind every pair of NATs, and over nine network profiles.
##!
##! The matrix, the six extended cases and the profiles are those of
##! `mv_matrix` and `mv_degrade` in anomalyco/blood-p2p (see `nat_matrix`).

use contracts.path as paths
use nat_matrix as fabric
use nat_router as nat

const SEEDS = [987, 41, 20260917]

const ROUNDS = 12

pure settle(left: nat.Nat, right: nat.Nat, seed: Int, learns = true, fault: nat.Fault = .None) -> fabric.Fabric {
  fabric.run_rounds(fabric.start(left, right, seed, learns:, fault:), ROUNDS, until_direct: true)
}

pure kinds(state: fabric.Fabric) -> List[paths.PathKind] {
  [fabric.path_of(state, left).kind for left in [true, false]]
}

pure matrix() -> List[nat.Nat] { [nat.Public, nat.Open, nat.Moderate, nat.Strict] }

# A port chosen for each destination defeats a filter that checks the port.
pure blocked(left: nat.Nat, right: nat.Nat) -> Bool {
  let filtered = [nat.Moderate, nat.Strict]
  (left == nat.Strict and right in filtered) or (right == nat.Strict and left in filtered)
}

test every_matrix_cell_is_direct_or_stays_on_the_relay {
  for seed in SEEDS {
    var upgraded = 0
    for left in matrix() {
      for right in matrix() {
        let state = settle(left, right, seed)
        let expected = if blocked(left, right) { paths.Relay } else { paths.Direct }
        assert kinds(state) == [expected, expected], f"{left} to {right}, seed {seed}"
        if fabric.direct(state) { upgraded += 1 } else { assert state.dropped > 0 }
      }
    }

    assert upgraded == 13
  }
}

test the_extended_cases_settle_as_expected {
  for seed in SEEDS {
    for kind in [nat.Hairpin, nat.DoubleNat, nat.Ipv6Only, nat.DualStack, nat.Lan] {
      assert fabric.direct(settle(kind, kind, seed)), f"{kind}, seed {seed}"
    }

    assert fabric.direct(settle(nat.SymmetricDelta, nat.Open, seed))
    let udp_blocked = settle(nat.UdpBlocked, nat.UdpBlocked, seed)
    assert kinds(udp_blocked) == [paths.Relay, paths.Relay]
    assert udp_blocked.delivered == 0
  }
}

test a_direct_path_stays_up_past_the_mapping_lifetime {
  let rounds = 2 * nat.MAPPING_MS / 1000
  for kind in [nat.Moderate, nat.DoubleNat] {
    let state = fabric.run_rounds(fabric.start(kind, kind, 5), rounds)
    assert state.now_ms > nat.MAPPING_MS and fabric.direct(state) and state.dropped == 0, f"{kind}"
  }
}

# `path.agentlib` answers a challenge but does not probe the endpoint it came
# from. A router that picks a port for each destination then leaves its peer on
# the relay while its own side is direct.
test without_learning_from_challenges_some_cells_are_direct_on_one_side_only {
  var one_sided = 0
  for left in [@matrix(), nat.SymmetricDelta] {
    for right in matrix() {
      let state = settle(left, right, 987, learns: false)
      let changing = [nat.Strict, nat.SymmetricDelta]
      let reachable = [nat.Public, nat.Open]
      if left in changing and right in reachable {
        assert kinds(state) == [paths.Direct, paths.Relay], f"{left} to {right}"
        one_sided += 1
      } else if right in changing and left in reachable {
        assert kinds(state) == [paths.Relay, paths.Direct], f"{left} to {right}"
        one_sided += 1
      }
    }
  }

  assert one_sided == 6
}

# The donor upgrades on all nine profiles. xnet keeps the relay when the round
# trip is above `paths.DIRECT_RTT_MS`, so the last four stay there.
test profiles_upgrade_up_to_the_round_trip_limit {
  for at in range(nat.PROFILES.len()) {
    let profile = nat.PROFILES[at]
    let state = fabric.run_rounds(fabric.start(nat.Moderate, nat.Moderate, 191 + at, profile:), 40, until_direct: true)
    let expected = if profile.rtt_ms <= paths.DIRECT_RTT_MS { paths.Direct } else { paths.Relay }
    assert kinds(state) == [expected, expected], f"profile {at}"
  }
}

test a_broken_filter_lets_blocked_cells_through {
  let state = settle(nat.Strict, nat.Moderate, 987, fault: nat.OpenFilter)
  assert fabric.direct(state), "the matrix would fail on a filter that admits strangers"
}
