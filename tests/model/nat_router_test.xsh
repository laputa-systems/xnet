##! NAT router cases: mapping, filtering, expiry, hairpin and double NAT.
##!
##! The symmetric, expiry and double-NAT cases are those of
##! `mv_router_expiry_delay_and_filters` in anomalyco/blood-p2p (see
##! `nat_router`).

use contracts.control as ctl
use contracts.identity as id
use nat_router as nat

const INSIDE = ctl.Endpoint(address: "10.0.0.1", port: 3000, family: id.V4)
const FIRST = ctl.Endpoint(address: "192.0.2.1", port: 4000, family: id.V4)
const SECOND = ctl.Endpoint(address: "192.0.2.2", port: 4000, family: id.V4)
const OTHER_PORT = ctl.Endpoint(address: "192.0.2.1", port: 4001, family: id.V4)

test a_symmetric_router_maps_and_filters_each_destination {
  let one = nat.outbound(nat.router(nat.SymmetricDelta, true, 910), INSIDE, FIRST, 1)
  let two = nat.outbound(one.router, INSIDE, SECOND, 1)
  assert two.source == nat.v4(one.source.address, one.source.port + 1)
  assert nat.inbound(two.router, FIRST, two.source, 2) == null
  assert nat.inbound(two.router, SECOND, two.source, 2) == INSIDE
  let again = nat.outbound(two.router, INSIDE, SECOND, 3)
  assert again.source == two.source and again.router.table.len() == 2
}

test a_mapping_expires_and_is_replaced {
  let sent = nat.outbound(nat.router(nat.SymmetricDelta, true, 910), INSIDE, FIRST, 1)
  let expired_ms = nat.MAPPING_MS + 1
  assert nat.inbound(sent.router, FIRST, sent.source, expired_ms - 1) == INSIDE
  assert nat.inbound(sent.router, FIRST, sent.source, expired_ms) == null
  assert nat.expire(sent.router, expired_ms).table.is_empty()
  assert nat.outbound(sent.router, INSIDE, FIRST, expired_ms).source != sent.source
  let kept = nat.outbound(sent.router, INSIDE, FIRST, expired_ms - 1)
  assert kept.source == sent.source, "traffic refreshes the mapping"
  assert nat.inbound(kept.router, FIRST, sent.source, expired_ms) == INSIDE
}

test open_and_moderate_routers_reuse_one_port_but_filter_differently {
  for kind in [nat.Open, nat.Moderate] {
    let one = nat.outbound(nat.router(kind, true, 1), INSIDE, FIRST, 1)
    assert nat.outbound(one.router, INSIDE, SECOND, 1).source == one.source
    let stranger = nat.inbound(one.router, SECOND, one.source, 2)
    let same_host = nat.inbound(one.router, OTHER_PORT, one.source, 2)
    if kind == nat.Open {
      assert stranger == INSIDE and same_host == INSIDE
    } else {
      assert stranger == null and same_host == null
    }

    assert nat.inbound(one.router, FIRST, nat.v4(one.source.address, one.source.port + 1), 2) == null
  }
}

test a_strict_router_picks_an_unpredictable_port_for_each_destination {
  let one = nat.outbound(nat.router(nat.Strict, true, 77), INSIDE, FIRST, 1)
  let two = nat.outbound(one.router, INSIDE, SECOND, 1)
  assert one.source.port >= 45000 and one.source.port < 60000
  assert two.source.port >= 45000 and two.source.port != one.source.port
  assert nat.outbound(nat.router(nat.Strict, true, 77), INSIDE, FIRST, 1).source == one.source, "a seed repeats"
  assert nat.outbound(nat.router(nat.Strict, true, 78), INSIDE, FIRST, 1).source != one.source
}

test a_hairpin_router_admits_only_its_own_address {
  let sent = nat.outbound(nat.router(nat.Hairpin, false, 1), INSIDE, FIRST, 1)
  assert nat.router(nat.Hairpin, true, 1).address == sent.source.address
  assert nat.inbound(sent.router, nat.v4(sent.source.address, 41000), sent.source, 2) == INSIDE
  assert nat.inbound(sent.router, FIRST, sent.source, 2) == null
}

test a_double_nat_filters_at_the_inner_router {
  let one = nat.outbound(nat.router(nat.DoubleNat, true, 1), INSIDE, FIRST, 1)
  assert nat.inbound(one.router, FIRST, one.source, 2) == INSIDE
  assert nat.inbound(one.router, SECOND, one.source, 2) == null, "the outer mapping alone does not admit a stranger"
  let two = nat.outbound(one.router, INSIDE, SECOND, 3)
  assert nat.inbound(two.router, SECOND, two.source, 4) == INSIDE
}

test routers_without_translation_pass_packets_unchanged {
  for kind in [nat.Public, nat.Lan, nat.DualStack] {
    assert nat.outbound(nat.router(kind, true, 1), INSIDE, FIRST, 1).source == INSIDE
    assert nat.inbound(nat.router(kind, true, 1), FIRST, INSIDE, 1) == INSIDE
  }

  let v6 = ctl.Endpoint(address: "2001:db8::1", port: 4000, family: id.V6)
  assert nat.outbound(nat.router(nat.Strict, true, 1), v6, v6, 1).source == v6
  assert nat.inbound(nat.router(nat.UdpBlocked, true, 1), FIRST, INSIDE, 1) == null
}

test the_model_faults_break_the_cases_above {
  let open = nat.outbound(nat.router(nat.Moderate, true, 1, fault: nat.OpenFilter), INSIDE, FIRST, 1)
  assert nat.inbound(open.router, SECOND, open.source, 2) == INSIDE, "the broken filter admits a stranger"
  let double = nat.outbound(nat.router(nat.DoubleNat, true, 1, fault: nat.OpenFilter), INSIDE, FIRST, 1)
  assert nat.inbound(double.router, SECOND, double.source, 2) == INSIDE
  let stuck = nat.outbound(nat.router(nat.Moderate, true, 1, fault: nat.NeverExpire), INSIDE, FIRST, 1)
  assert nat.inbound(stuck.router, FIRST, stuck.source, nat.MAPPING_MS * 2) == INSIDE, "the mapping never expires"
  assert nat.outbound(stuck.router, INSIDE, FIRST, nat.MAPPING_MS * 2).source == stuck.source
}
