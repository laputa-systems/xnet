##! JSON payload codecs for policy, DNS, split-DNS and subnet routes.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.identity as id
use contracts.payloads as payloads
use contracts.policy as pol
use contracts.routes as routes
use contracts.wire

proc sample_policy() -> pol.Policy {
  pol.Policy(rules: [pol.Rule(id: "ssh", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp, ports: [pol.PortRange(first: 22, last: 22)], action: .Accept)])
}

proc sample_zone() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30)])
}

test policy_payload_round_trip_and_validation {
  let policy = sample_policy()
  let decoded = payloads.decode_policy(payloads.encode_policy(policy)?)?
  assert decoded.rules.len() == 1 and decoded.rules[0].protocol == .Tcp and decoded.rules[0].action == .Accept
  let bad = pol.Policy(rules: [pol.Rule(id: "bad", sources: ["Alpha"], destinations: ["beta"], protocol: .Tcp, ports: [], action: .Accept)])
  assert payloads.encode_policy(bad) is Err(_)
  assert payloads.decode_policy(bytes.from_text("{\"rules\": \"no\"}")) is Err(_)
  assert payloads.decode_policy(bytes.from_text("not json")) is Err(_)
  assert payloads.decode_policy(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
  let unknown = bytes.concat([bytes.from_text("{\"rules\": [], \"extra\": 1}")])
  assert payloads.decode_policy(unknown)?.rules.len() == 0
}

test dns_and_split_payload_round_trip {
  let zone = sample_zone()
  let decoded_zone = payloads.decode_zone(payloads.encode_zone(zone)?)?
  assert decoded_zone.records.len() == 1 and decoded_zone.name == "mesh.xnet"
  let rules = [dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
  let decoded_rules = payloads.decode_split(payloads.encode_split(rules, zone)?, zone)?
  assert decoded_rules.len() == 1 and decoded_rules[0].suffix == "corp.example"
  let overlap = [dnsx.SplitRule(suffix: "mesh.xnet", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
  assert payloads.encode_split(overlap, zone) is Err(_)
  assert payloads.decode_split(bytes.from_text("[]"), zone)?.len() == 0
  assert payloads.decode_zone(bytes.from_text("{}")) is Err(_)
}

test routes_payload_round_trip_and_validation {
  let ok = [routes.Route(prefix: "10.20.0.0/16", device: "alpha")]
  let active = ["alpha", "beta"]
  let addresses = ["100.64.0.2", "fd00::2"]
  let decoded = payloads.decode_routes(payloads.encode_routes(ok, addresses, active)?, addresses, active)?
  assert decoded.len() == 1 and decoded[0].prefix == "10.20.0.0/16"
  let shadow = [routes.Route(prefix: "100.64.0.0/16", device: "alpha")]
  assert payloads.encode_routes(shadow, addresses, active) is Err(_)
  assert payloads.decode_routes(bytes.from_text("[]"), addresses, active)?.len() == 0
  assert payloads.decode_routes(bytes.from_text("{}"), addresses, active) is Err(_)
  let _ = id.KEY_BYTES
}
