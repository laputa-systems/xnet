##! Default-deny policy evaluation, authenticated peer binding, spoof refusal
##! and rule ordering.

use contracts.policy as pol

pure devices() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "gone", v4: "100.64.0.4", v6: "fd00::4", active: false),
    pol.DeviceAddress(device: "other", v4: "100.64.0.5", v6: "fd00::5", active: true),
  ]
}

pure rule(id: Str, sources: List[Str], destinations: List[Str], protocol: pol.Protocol, ports: List[pol.PortRange], action: pol.Action) -> pol.Rule {
  pol.Rule(id:, sources:, destinations:, protocol:, ports:, action:)
}

pure request(peer: Str, src: Str, dst: Str, protocol: pol.Protocol, port: Int) -> pol.Request {
  pol.Request(peer:, src_addr: src, dst_addr: dst, protocol:, dst_port: port)
}

test unmatched_requests_are_denied_by_default {
  let policy = pol.Policy(rules: [rule("ssh", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 22, last: 22)], .Accept)])
  let allowed = request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22)
  assert pol.evaluate(policy, allowed, devices())? == .Accept
  let other_port = request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 23)
  assert pol.evaluate(policy, other_port, devices())? == .Deny
  let reverse = request("beta", "100.64.0.3", "100.64.0.2", .Tcp, 22)
  assert pol.evaluate(policy, reverse, devices())? == .Deny
  assert pol.evaluate(pol.Policy(rules: []), allowed, devices())? == .Deny
}

test source_spoofing_is_refused_not_evaluated {
  let policy = pol.Policy(rules: [rule("open", ["*"], ["*"], .All, [], .Accept)])
  let spoof = request("alpha", "100.64.0.3", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(policy, spoof, devices()) is Err(_)
  let cross_family = request("alpha", "fd00::3", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(policy, cross_family, devices()) is Err(_)
  let unknown_peer = request("ghost", "100.64.0.2", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(policy, unknown_peer, devices()) is Err(_)
  let revoked = request("gone", "100.64.0.4", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(policy, revoked, devices()) is Err(_)
  let unknown_dst = request("alpha", "100.64.0.2", "100.64.0.99", .Tcp, 80)
  assert pol.evaluate(policy, unknown_dst, devices()) is Err(_)
  let malformed_src = request("alpha", "100.64.0.02", "100.64.0.3", .Tcp, 80)
  assert pol.evaluate(policy, malformed_src, devices()) is Err(_)
}

test ipv6_addresses_bind_canonically {
  let policy = pol.Policy(rules: [rule("v6", ["alpha"], ["beta"], .Udp, [pol.PortRange(first: 41641, last: 41641)], .Accept)])
  assert pol.evaluate(policy, request("alpha", "fd00::2", "fd00::3", .Udp, 41641), devices())? == .Accept
  assert pol.evaluate(policy, request("alpha", "fd00:0:0:0:0:0:0:2", "fd00::3", .Udp, 41641), devices())? == .Accept
  assert pol.evaluate(policy, request("alpha", "fd00::5", "fd00::3", .Udp, 41641), devices()) is Err(_)
}

test first_matching_rule_wins {
  let rules = [
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    rule("allow-all", ["alpha"], ["beta"], .Tcp, [], .Accept),
  ]
  let policy = pol.Policy(rules: rules)
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 5432), devices())? == .Deny
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80), devices())? == .Accept
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Udp, 80), devices())? == .Deny
}

test icmp_and_wildcards {
  let policy = pol.Policy(rules: [rule("ping", ["alpha"], ["*"], .Icmp, [], .Accept)])
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 0), devices())? == .Accept
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.5", .Icmp, 0), devices())? == .Accept
  assert pol.evaluate(policy, request("beta", "100.64.0.3", "100.64.0.2", .Icmp, 0), devices())? == .Deny
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices())? == .Deny
}

test invalid_policies_and_requests_are_refused {
  let duplicate = pol.Policy(rules: [
    rule("same", ["alpha"], ["beta"], .Tcp, [], .Accept),
    rule("same", ["beta"], ["alpha"], .Tcp, [], .Accept),
  ])
  assert pol.evaluate(duplicate, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
  let bad_range = pol.Policy(rules: [rule("bad", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 30, last: 20)], .Accept)])
  assert pol.evaluate(bad_range, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
  let bad_name = pol.Policy(rules: [rule("bad", ["Alpha"], ["beta"], .Tcp, [], .Accept)])
  assert pol.evaluate(bad_name, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
  let empty = pol.Policy(rules: [rule("bad", [], ["beta"], .Tcp, [], .Accept)])
  assert pol.evaluate(empty, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
  assert pol.evaluate(pol.Policy(rules: []), request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 70000), devices()) is Err(_)
  assert pol.evaluate(pol.Policy(rules: []), request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 0), devices()) is Err(_)
  assert pol.evaluate(pol.Policy(rules: []), request("alpha", "100.64.0.2", "100.64.0.3", .All, 22), devices()) is Err(_)
  assert pol.evaluate(pol.Policy(rules: []), request("Alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
}

test decide_checks_the_same_rules_without_revalidating {
  let policy = pol.Policy(rules: [rule("allow", ["alpha"], ["beta"], .Tcp, [], .Accept)])
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices())? == .Accept
  assert pol.decide(policy, request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices())? == .Accept
  assert pol.decide(policy, request("alpha", "100.64.0.3", "100.64.0.3", .Tcp, 22), devices()) is Err(_)
  assert pol.decide(pol.Policy(rules: []), request("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22), devices())? == .Deny
}

test addresses_owned_by_two_devices_are_refused {
  let doubled = [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::3", active: true),
  ]
  let policy = pol.Policy(rules: [rule("open", ["*"], ["*"], .All, [], .Accept)])
  assert pol.evaluate(policy, request("alpha", "100.64.0.2", "100.64.0.2", .Tcp, 80), doubled) is Err(_)
  assert pol.resolve(doubled, "100.64.0.2") is Err(_)
}
