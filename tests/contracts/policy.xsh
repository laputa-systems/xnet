##! Default-deny policy evaluation, spoof refusal and rule ordering.

use contracts.policy as pol

pure devices() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "gone", v4: "100.64.0.4", v6: "fd00::4", active: false),
  ]
}

pure rule(id: Str, sources: List[Str], destinations: List[Str], protocol: pol.Protocol, ports: List[pol.PortRange], action: pol.Action) -> pol.Rule {
  pol.Rule(id:, sources:, destinations:, protocol:, ports:, action:)
}

test unmatched_requests_are_denied_by_default {
  let policy = pol.Policy(rules: [rule("ssh", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 22, last: 22)], .Accept)])
  let request = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 22)
  assert pol.evaluate(policy, request, devices())? == .Accept
  let other_port = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 23)
  assert pol.evaluate(policy, other_port, devices())? == .Deny
  let reverse = pol.Request(src_device: "beta", src_addr: "100.64.0.3", dst_device: "alpha", dst_addr: "100.64.0.2", protocol: .Tcp, dst_port: 22)
  assert pol.evaluate(policy, reverse, devices())? == .Deny
}

test source_spoofing_is_refused_not_evaluated {
  let policy = pol.Policy(rules: [rule("open", ["*"], ["*"], .All, [], .Accept)])
  let spoof = pol.Request(src_device: "alpha", src_addr: "100.64.0.3", dst_device: "beta", dst_addr: "100.64.0.9", protocol: .Tcp, dst_port: 80)
  assert pol.evaluate(policy, spoof, devices()) is Err(_)
  let wrong_family = pol.Request(src_device: "alpha", src_addr: "fd00::3", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 80)
  assert pol.evaluate(policy, wrong_family, devices()) is Err(_)
  let revoked = pol.Request(src_device: "gone", src_addr: "100.64.0.4", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 80)
  assert pol.evaluate(policy, revoked, devices()) is Err(_)
}

test ipv6_addresses_bind_like_ipv4 {
  let policy = pol.Policy(rules: [rule("v6", ["alpha"], ["beta"], .Udp, [pol.PortRange(first: 41641, last: 41641)], .Accept)])
  let request = pol.Request(src_device: "alpha", src_addr: "fd00::2", dst_device: "beta", dst_addr: "fd00::3", protocol: .Udp, dst_port: 41641)
  assert pol.evaluate(policy, request, devices())? == .Accept
}

test first_matching_rule_wins {
  let rules = [
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 5432, last: 5432)], .Deny),
    rule("allow-all", ["alpha"], ["beta"], .Tcp, [], .Accept),
  ]
  let policy = pol.Policy(rules: rules)
  let db = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 5432)
  assert pol.evaluate(policy, db, devices())? == .Deny
  let web = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 80)
  assert pol.evaluate(policy, web, devices())? == .Accept
  let udp = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Udp, dst_port: 80)
  assert pol.evaluate(policy, udp, devices())? == .Deny
}

test invalid_policies_are_refused {
  let duplicate = pol.Policy(rules: [
    rule("same", ["alpha"], ["beta"], .Tcp, [], .Accept),
    rule("same", ["beta"], ["alpha"], .Tcp, [], .Accept),
  ])
  let request = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 22)
  assert pol.evaluate(duplicate, request, devices()) is Err(_)
  let bad_range = pol.Policy(rules: [rule("bad", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first: 30, last: 20)], .Accept)])
  assert pol.evaluate(bad_range, request, devices()) is Err(_)
  let bad_name = pol.Policy(rules: [rule("bad", ["Alpha"], ["beta"], .Tcp, [], .Accept)])
  assert pol.evaluate(bad_name, request, devices()) is Err(_)
  let empty = pol.Policy(rules: [rule("bad", [], ["beta"], .Tcp, [], .Accept)])
  assert pol.evaluate(empty, request, devices()) is Err(_)
  let out_of_range = pol.Request(src_device: "alpha", src_addr: "100.64.0.2", dst_device: "beta", dst_addr: "100.64.0.3", protocol: .Tcp, dst_port: 70000)
  assert pol.evaluate(pol.Policy(rules: []), out_of_range, devices()) is Err(_)
}
