##! Deterministic fixed-seed models for ACL, DNS and subnet-route semantics.
##!
##! Each property runs the contract implementation and an independent reference
##! implementation over the same generated corpus. A deliberate mutation of the
##! evaluator or validator must produce violations, so a clean property run
##! cannot pass by simply accepting everything.

use contracts.dns as dnsx
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as routes

## Fixed seeds used by every randomized property test.
export const SEEDS = [20261227, 20261228, 101, 424242]

type Rng = {state: Int}

type NextInt = {value: Int, rest: Rng}

pure rng_seed(initial: Int) -> Rng {
  let modulus = 2147483647
  var folded = initial % modulus
  if folded < 0 { folded += modulus }
  Rng(state: folded + 1)
}

pure rng_next_state(state: Int) -> Int {
  (state * 1103515245 + 12345) % 2147483648
}

pure rint(rng: Rng, bound: Int) -> NextInt {
  let next_state = rng_next_state(rng.state)
  NextInt(value: (next_state / 65536) % bound, rest: Rng(state: next_state))
}

pure ascii_upper(text: Str) -> Str {
  let lower = "abcdefghijklmnopqrstuvwxyz"
  let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  var out = ""
  for index in range(text.byte_len()) {
    let ch = text[index..index + 1]
    let position = lower.find(ch) ?? -1
    if position >= 0 {
      out = out + upper[position..position + 1]
    } else {
      out = out + ch
    }
  }
  out
}

pure canonical_text(address: Str) -> Str {
  if ":" in address {
    match id.ipv6_bytes(address) {
      Ok(raw) => {
        match id.canonical_ipv6(raw) {
          Ok(text) => return text
          Err(_) => return ""
        }
      }
      Err(_) => return ""
    }
  }
  match id.canonical_ipv4(address) {
    Ok(text) => text
    Err(_) => ""
  }
}

# --- ACL model -------------------------------------------------------------

pure base_devices() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "gamma", v4: "100.64.0.4", v6: "fd00::4", active: true),
    pol.DeviceAddress(device: "gone", v4: "100.64.0.5", v6: "fd00::5", active: false),
  ]
}

enum Outcome: Str { Accept = "accept", Deny = "deny", Refused = "refused" }

## Policy implementation variant under test; all but `PolicyContract` are mutants.
export enum PolicyVariant: Str {
  PolicyContract = "contract",
  PolicyReference = "reference",
  PolicyDefaultAllow = "default-allow",
  PolicyLastMatch = "last-match",
  PolicySpoofAllowed = "spoof-allowed",
  PolicyInactiveAllowed = "inactive-allowed",
  PolicyPortUpperIgnored = "port-upper-ignored",
  PolicyIcmpPortRequired = "icmp-port-required",
  PolicyWildcardIgnored = "wildcard-ignored",
}

pure outcome_of(result: Result[pol.Action, Error]) -> Outcome {
  var value = Refused
  match result {
    Ok(action) => {
      value = if action == .Accept { Accept } else { Deny }
    }
    Err(_) => { value = Refused }
  }
  value
}

pure outcome_name(value: Outcome) -> Str {
  match value {
    Accept => "accept"
    Deny => "deny"
    Refused => "refused"
  }
}

pure outcome_code(value: Outcome) -> Int {
  match value {
    Accept => 1
    Deny => 2
    Refused => 3
  }
}

pure reference_bound(devices: List[pol.DeviceAddress], device: Str, address: Str, include_inactive: Bool) -> Bool {
  let key = canonical_text(address)
  if key == "" { return false }
  for entry in devices {
    if (include_inactive or entry.active) and entry.device == device {
      if canonical_text(entry.v4) == key or canonical_text(entry.v6) == key { return true }
    }
  }
  false
}

pure reference_resolve(devices: List[pol.DeviceAddress], address: Str) -> Str {
  let key = canonical_text(address)
  if key == "" { return "" }
  var owner = ""
  var count = 0
  for entry in devices {
    if entry.active and (canonical_text(entry.v4) == key or canonical_text(entry.v6) == key) {
      owner = entry.device
      count += 1
    }
  }
  if count == 1 { owner } else { "" }
}

pure covers_variant(variant: PolicyVariant, names: List[Str], device: Str) -> Bool {
  if variant == .PolicyWildcardIgnored { return device in names }
  "*" in names or device in names
}

pure ports_match_variant(variant: PolicyVariant, rule: pol.Rule, request: pol.Request) -> Bool {
  if rule.ports.is_empty() { return true }
  if variant == .PolicyIcmpPortRequired {
    return rule.ports |> any { |range| request.dst_port >= range.first and request.dst_port <= range.last }
  }
  if rule.protocol == .Icmp { return true }
  if request.protocol == .Icmp { return false }
  if variant == .PolicyPortUpperIgnored {
    return rule.ports |> any { |range| request.dst_port >= range.first }
  }
  rule.ports |> any { |range| request.dst_port >= range.first and request.dst_port <= range.last }
}

pure rule_matches_variant(variant: PolicyVariant, rule: pol.Rule, request: pol.Request, source: Str, destination: Str) -> Bool {
  if !covers_variant(variant, rule.sources, source) or !covers_variant(variant, rule.destinations, destination) {
    return false
  }
  let protocol_ok = rule.protocol == .All or rule.protocol == request.protocol
  protocol_ok and ports_match_variant(variant, rule, request)
}

pure reference_policy_decision(
  variant: PolicyVariant,
  policy: pol.Policy,
  request: pol.Request,
  devices: List[pol.DeviceAddress],
) -> Outcome {
  if !id.name_ok(request.peer) { return Refused }
  if request.protocol == .All { return Refused }
  if request.protocol != .Icmp and !id.port_ok(request.dst_port) { return Refused }
  var peer_count = 0
  var peer_active = false
  for entry in devices {
    if entry.device == request.peer {
      peer_count += 1
      if entry.active { peer_active = true }
    }
  }
  if peer_count != 1 { return Refused }
  if !peer_active and variant != .PolicyInactiveAllowed { return Refused }
  if canonical_text(request.src_addr) == "" { return Refused }
  let include_inactive = variant == .PolicyInactiveAllowed
  if variant != .PolicySpoofAllowed and !reference_bound(devices, request.peer, request.src_addr, include_inactive) {
    return Refused
  }
  let destination = reference_resolve(devices, request.dst_addr)
  if destination == "" { return Refused }
  if variant == .PolicyLastMatch {
    var found = false
    var action: pol.Action = .Deny
    for rule in policy.rules {
      if rule_matches_variant(variant, rule, request, request.peer, destination) {
        found = true
        action = rule.action
      }
    }
    if !found { return Deny }
    return if action == .Accept { Accept } else { Deny }
  }
  for rule in policy.rules {
    if rule_matches_variant(variant, rule, request, request.peer, destination) {
      return if rule.action == .Accept { Accept } else { Deny }
    }
  }
  if variant == .PolicyDefaultAllow { return Accept }
  Deny
}

pure evaluate_policy_subject(
  variant: PolicyVariant,
  policy: pol.Policy,
  request: pol.Request,
  devices: List[pol.DeviceAddress],
) -> Outcome {
  if variant == .PolicyContract { return outcome_of(pol.evaluate(policy, request, devices)) }
  reference_policy_decision(variant, policy, request, devices)
}

pure simple_rule(
  id_text: Str,
  sources: List[Str],
  destinations: List[Str],
  protocol: pol.Protocol,
  ports: List[pol.PortRange],
  action: pol.Action,
) -> pol.Rule {
  pol.Rule(id: id_text, sources:, destinations:, protocol:, ports:, action:)
}

pure protocol_at(index: Int) -> pol.Protocol {
  let value = index % 4
  if value == 0 { return .All }
  if value == 1 { return .Tcp }
  if value == 2 { return .Udp }
  .Icmp
}

pure device_name_at(index: Int) -> Str {
  let names = ["alpha", "beta", "gamma", "gone", "ghost"]
  names[index % 5]
}

type NamesGen = {names: List[Str], rest: Rng}

pure gen_names(rng: Rng) -> NamesGen {
  var state = rng
  let wildcard = rint(state, 5)
  state = wildcard.rest
  if wildcard.value == 0 { return NamesGen(names: ["*"], rest: state) }
  let count_step = rint(state, 3)
  state = count_step.rest
  var names: List[Str] = []
  for _ in range(count_step.value + 1) {
    let step = rint(state, 5)
    state = step.rest
    let name = device_name_at(step.value)
    if !(name in names) { names = [@names, name] }
  }
  if names.is_empty() { names = ["alpha"] }
  NamesGen(names:, rest: state)
}

type PortsGen = {ports: List[pol.PortRange], rest: Rng}

pure gen_ports(rng: Rng) -> PortsGen {
  var state = rng
  let count_step = rint(state, 4)
  state = count_step.rest
  var ports: List[pol.PortRange] = []
  for _ in range(count_step.value) {
    let first_step = rint(state, 65535)
    state = first_step.rest
    let first = first_step.value + 1
    let span_step = rint(state, 2000)
    state = span_step.rest
    var last = first + span_step.value
    if last > 65535 { last = 65535 }
    ports = [@ports, pol.PortRange(first:, last:)]
  }
  PortsGen(ports:, rest: state)
}

type RuleGen = {rule: pol.Rule, rest: Rng}

pure gen_rule(rng: Rng, id_text: Str) -> RuleGen {
  var state = rng
  let protocol_step = rint(state, 4)
  state = protocol_step.rest
  let action_step = rint(state, 2)
  state = action_step.rest
  let sources = gen_names(state)
  state = sources.rest
  let destinations = gen_names(state)
  state = destinations.rest
  let ports = gen_ports(state)
  state = ports.rest
  let rule = pol.Rule(
    id: id_text, sources: sources.names, destinations: destinations.names,
    protocol: protocol_at(protocol_step.value), ports: ports.ports,
    action: if action_step.value == 0 { .Accept } else { .Deny },
  )
  RuleGen(rule:, rest: state)
}

type PolicyGen = {policy: pol.Policy, rest: Rng, scenario: Str}

pure gen_policy(rng: Rng, round: Int) -> PolicyGen {
  var state = rng
  var rules: List[pol.Rule] = []
  var scenario = "random"
  let mode = round % 8
  if mode == 0 {
    scenario = "default-deny"
  } else if mode == 1 {
    scenario = "first-match"
    rules = [
      simple_rule("allow-first", ["*"], ["*"], .All, [], .Accept),
      simple_rule("deny-last", ["alpha"], ["beta"], .Tcp, [], .Deny),
    ]
  } else if mode == 2 {
    scenario = "allow-all"
    rules = [simple_rule("allow-all", ["*"], ["*"], .All, [], .Accept)]
    let extra_step = rint(state, 3)
    state = extra_step.rest
    for index in range(extra_step.value) {
      let generated = gen_rule(state, f"x{index}")
      state = generated.rest
      rules = [@rules, generated.rule]
    }
  } else if mode == 3 {
    scenario = "inactive-peer"
    rules = [simple_rule("allow-all", ["*"], ["*"], .All, [], .Accept)]
    let extra_step = rint(state, 3)
    state = extra_step.rest
    for index in range(extra_step.value) {
      let generated = gen_rule(state, f"x{index}")
      state = generated.rest
      rules = [@rules, generated.rule]
    }
  } else if mode == 4 {
    scenario = "port-upper"
    let first = 1000 + (round % 50) * 10
    rules = [
      simple_rule("range", ["alpha"], ["beta"], .Tcp, [pol.PortRange(first:, last: first + 50)], .Accept),
    ]
  } else if mode == 5 {
    scenario = "wildcard"
    rules = [simple_rule("wildcard-src", ["*"], ["beta"], .Tcp, [], .Accept)]
  } else if mode == 6 {
    scenario = "icmp-ports"
    rules = [
      simple_rule("icmp-range", ["alpha"], ["beta"], .Icmp, [pol.PortRange(first: 80, last: 80)], .Accept),
    ]
  } else {
    let count_step = rint(state, 5)
    state = count_step.rest
    for index in range(count_step.value + 1) {
      let generated = gen_rule(state, f"r{index}")
      state = generated.rest
      rules = [@rules, generated.rule]
    }
  }
  PolicyGen(policy: pol.Policy(rules:), rest: state, scenario:)
}

type RequestGen = {request: pol.Request, scenario: Str, rest: Rng}

pure request_of(
  peer: Str,
  src_addr: Str,
  dst_addr: Str,
  protocol: pol.Protocol,
  dst_port: Int,
) -> pol.Request {
  pol.Request(peer:, src_addr:, dst_addr:, protocol:, dst_port:)
}

pure active_peer_at(index: Int) -> Str {
  let names = ["alpha", "beta", "gamma"]
  names[index % 3]
}

pure active_v4_at(index: Int) -> Str {
  let addresses = ["100.64.0.2", "100.64.0.3", "100.64.0.4"]
  addresses[index % 3]
}

pure active_v6_at(index: Int) -> Str {
  let addresses = ["fd00::2", "fd00::3", "fd00::4"]
  addresses[index % 3]
}

pure active_v6_alt_at(index: Int) -> Str {
  let addresses = ["fd00:0:0:0:0:0:0:2", "fd00:0:0:0:0:0:0:3", "fd00:0:0:0:0:0:0:4"]
  addresses[index % 3]
}

type ProtocolPick = {protocol: pol.Protocol, rest: Rng}

pure random_protocol(rng: Rng) -> ProtocolPick {
  let step = rint(rng, 3)
  let protocol: pol.Protocol = if step.value == 0 { .Tcp } else if step.value == 1 { .Udp } else { .Icmp }
  ProtocolPick(protocol:, rest: step.rest)
}

type PortPick = {port: Int, rest: Rng}

pure random_port(rng: Rng, index: Int) -> PortPick {
  let step = rint(rng, 1000)
  var port = step.value + 1
  if index % 5 == 0 {
    port = if index % 2 == 0 { 1 } else { 65535 }
  }
  PortPick(port:, rest: step.rest)
}

pure gen_request(rng: Rng, round: Int, slot: Int) -> RequestGen {
  var state = rng
  let mode = round % 8
  if slot == 0 {
    if mode == 0 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80),
        scenario: "default-deny", rest: state,
      )
    }
    if mode == 1 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 80),
        scenario: "first-match", rest: state,
      )
    }
    if mode == 2 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.3", "100.64.0.4", .Tcp, 80),
        scenario: "spoof", rest: state,
      )
    }
    if mode == 3 {
      return RequestGen(
        request: request_of("gone", "100.64.0.5", "100.64.0.2", .Tcp, 80),
        scenario: "inactive-peer", rest: state,
      )
    }
    if mode == 4 {
      let first = 1000 + (round % 50) * 10
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Tcp, first + 51),
        scenario: "port-upper", rest: state,
      )
    }
    if mode == 5 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Tcp, 22),
        scenario: "wildcard", rest: state,
      )
    }
    if mode == 6 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Icmp, 0),
        scenario: "icmp-ports", rest: state,
      )
    }
  }
  let index = round * 4 + slot
  let kind = index % 12
  let protocol_step = random_protocol(state)
  state = protocol_step.rest
  let protocol = protocol_step.protocol
  let port_step = random_port(state, index)
  state = port_step.rest
  let port = port_step.port
  let peer_index = index % 3
  let peer = active_peer_at(peer_index)
  let other_index = (peer_index + 1) % 3
  if kind == 0 {
    return RequestGen(
      request: request_of(peer, active_v4_at(peer_index), active_v4_at(other_index), protocol, port),
      scenario: "valid-v4", rest: state,
    )
  }
  if kind == 1 {
    return RequestGen(
      request: request_of(peer, active_v6_alt_at(peer_index), active_v6_at(other_index), protocol, port),
      scenario: "valid-v6-canonical", rest: state,
    )
  }
  if kind == 2 {
    let src = if index % 2 == 0 { active_v4_at(other_index) } else { active_v6_alt_at(other_index) }
    return RequestGen(
      request: request_of(peer, src, active_v4_at(2), protocol, port),
      scenario: "spoof", rest: state,
    )
  }
  if kind == 3 {
    let src = if index % 2 == 0 { "100.64.0.5" } else { "fd00::5" }
    let dst = if index % 2 == 0 { "100.64.0.2" } else { "fd00::2" }
    return RequestGen(
      request: request_of("gone", src, dst, protocol, port),
      scenario: "inactive-peer", rest: state,
    )
  }
  if kind == 4 {
    return RequestGen(
      request: request_of("ghost", "100.64.0.9", "100.64.0.2", protocol, port),
      scenario: "unknown-peer", rest: state,
    )
  }
  if kind == 5 {
    let destinations = ["100.64.0.99", "192.0.2.5", "fd00::99"]
    return RequestGen(
      request: request_of("alpha", "100.64.0.2", destinations[index % 3], protocol, port),
      scenario: "unknown-destination", rest: state,
    )
  }
  if kind == 6 {
    let sources = ["100.64.0.01", "fd00::gg", ""]
    return RequestGen(
      request: request_of("alpha", sources[index % 3], "100.64.0.3", protocol, port),
      scenario: "malformed-source", rest: state,
    )
  }
  if kind == 7 {
    return RequestGen(
      request: request_of("alpha", "100.64.0.2", "100.64.0.5", protocol, port),
      scenario: "inactive-destination", rest: state,
    )
  }
  if kind == 8 {
    let address = if index % 2 == 0 { "100.64.0.2" } else { "fd00::2" }
    return RequestGen(
      request: request_of("alpha", address, address, protocol, port),
      scenario: "self-destination", rest: state,
    )
  }
  if kind == 9 {
    if index % 2 == 0 {
      return RequestGen(
        request: request_of("alpha", "100.64.0.2", "100.64.0.3", .All, port),
        scenario: "invalid-protocol", rest: state,
      )
    }
    let bad_port = if index % 4 == 1 { 0 } else { 65536 }
    return RequestGen(
      request: request_of("alpha", "100.64.0.2", "100.64.0.3", .Tcp, bad_port),
      scenario: "invalid-port", rest: state,
    )
  }
  if kind == 10 {
    return RequestGen(
      request: request_of("alpha", "fd00::2", "fd00::3", .Icmp, 0),
      scenario: "icmp-valid", rest: state,
    )
  }
  return RequestGen(
    request: request_of("alpha", "fd00:0:0:0:0:0:0:2", "100.64.0.3", .Udp, 53),
    scenario: "valid-v6-alt", rest: state,
  )
}

## Result of one fixed-seed policy property run.
export type PolicyReport = {cases: Int, digest: Int, violations: List[Str]}

## Runs the fixed-seed policy property against the chosen implementation.
export pure policy_property(seed: Int, variant: PolicyVariant) -> PolicyReport {
  let rounds = 16
  var rng = rng_seed(seed)
  var cases = 0
  var digest = 1
  var violations: List[Str] = []
  for round in range(rounds) {
    let generated = gen_policy(rng, round)
    rng = generated.rest
    if pol.validate_policy(generated.policy) is Err(_) {
      violations = [@violations, f"seed={seed} round={round} generated policy failed validation"]
    }
    for slot in range(4) {
      let requested = gen_request(rng, round, slot)
      rng = requested.rest
      cases += 1
      let expected = reference_policy_decision(.PolicyReference, generated.policy, requested.request, base_devices())
      let actual = evaluate_policy_subject(variant, generated.policy, requested.request, base_devices())
      digest = (digest * 131 + outcome_code(actual) * 17 + outcome_code(expected) * 3 + generated.policy.rules.len() * 7 + requested.request.dst_port % 251 + rng.state % 997 + round * 4 + slot) % 2147483647
      if actual != expected {
        violations = [@violations, f"seed={seed} round={round} slot={slot} scenario={requested.scenario} variant={variant} expected={outcome_name(expected)} actual={outcome_name(actual)}"]
      }
      if requested.scenario == "spoof" and actual != .Refused {
        violations = [@violations, f"seed={seed} round={round} slot={slot} source spoof was not refused"]
      }
      if requested.scenario == "inactive-peer" and actual != .Refused {
        violations = [@violations, f"seed={seed} round={round} slot={slot} inactive peer was not denied"]
      }
      if requested.scenario == "malformed-source" and actual != .Refused {
        violations = [@violations, f"seed={seed} round={round} slot={slot} malformed source was not refused"]
      }
      if requested.scenario == "default-deny" and generated.policy.rules.is_empty() and actual != .Deny {
        violations = [@violations, f"seed={seed} round={round} slot={slot} unmatched request was not denied by default"]
      }
    }
  }
  PolicyReport(cases:, digest:, violations:)
}

# --- DNS model -------------------------------------------------------------

enum ScopeTag: Str { Mesh = "mesh", Split = "split", System = "system", Invalid = "invalid" }

## DNS scoping implementation variant under test.
export enum DnsVariant: Str {
  DnsContract = "contract",
  DnsReference = "reference",
  DnsMeshToSystem = "mesh-to-system",
  DnsSplitToSystem = "split-to-system",
  DnsNoCanonicalize = "no-canonicalize",
  DnsOverlapAllowed = "overlap-allowed",
}

pure model_label_ok(label: Str) -> Bool {
  if label.byte_len() < 1 or label.byte_len() > 63 { return false }
  guard rx"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$".matches(label) else { return false }
  true
}

pure model_name_ok(name: Str) -> Bool {
  if name.is_empty() or name.byte_len() > 253 { return false }
  name.split(".") |> all(model_label_ok)
}

pure model_canonical(text: Str) -> Str {
  let trimmed = if text.ends_with(".") { text[0..text.byte_len() - 1] } else { text }
  let lowered = trimmed.lower()
  if !model_name_ok(lowered) { return "" }
  lowered
}

pure model_under(name: Str, zone: Str) -> Bool {
  name == zone or name.ends_with("." + zone)
}

pure model_split_valid(rules: List[dnsx.SplitRule], zone: dnsx.Zone, allow_overlap: Bool) -> Bool {
  if rules.len() > dnsx.MAX_SPLIT { return false }
  if !model_name_ok(zone.name) { return false }
  var previous: List[Str] = []
  for rule in rules {
    if !model_name_ok(rule.suffix) { return false }
    if rule.servers.is_empty() or rule.servers.len() > dnsx.MAX_SERVERS { return false }
    for server in rule.servers {
      if !id.endpoint_ok(server.address, server.port, server.family) { return false }
    }
    if !allow_overlap {
      if model_under(rule.suffix, zone.name) or model_under(zone.name, rule.suffix) { return false }
      for other in previous {
        if model_under(rule.suffix, other) or model_under(other, rule.suffix) { return false }
      }
    }
    previous = [@previous, rule.suffix]
  }
  true
}

pure reference_scope_tag(zone: dnsx.Zone, rules: List[dnsx.SplitRule], name: Str) -> ScopeTag {
  if dnsx.validate_zone(zone) is Err(_) { return Invalid }
  if !model_split_valid(rules, zone, false) { return Invalid }
  let wanted = model_canonical(name)
  if wanted == "" { return Invalid }
  if model_under(wanted, zone.name) { return Mesh }
  for rule in rules {
    if model_under(wanted, rule.suffix) { return Split }
  }
  System
}

pure scope_tag(result: Result[dnsx.Scope, Error]) -> ScopeTag {
  var value = Invalid
  match result {
    Ok(scope) => {
      match scope {
        dnsx.MeshZone => { value = .Mesh }
        dnsx.SplitServers(_) => { value = .Split }
        dnsx.System => { value = .System }
      }
    }
    Err(_) => { value = Invalid }
  }
  value
}

pure scope_tag_name(value: ScopeTag) -> Str {
  match value {
    Mesh => "mesh"
    Split => "split"
    System => "system"
    Invalid => "invalid"
  }
}

pure scope_tag_code(value: ScopeTag) -> Int {
  match value {
    Mesh => 1
    Split => 2
    System => 3
    Invalid => 4
  }
}

pure dns_scope_subject(
  variant: DnsVariant,
  zone: dnsx.Zone,
  rules: List[dnsx.SplitRule],
  name: Str,
) -> ScopeTag {
  if variant == .DnsContract { return scope_tag(dnsx.scope(zone, rules, name)) }
  if dnsx.validate_zone(zone) is Err(_) { return Invalid }
  let allow_overlap = variant == .DnsOverlapAllowed
  if !model_split_valid(rules, zone, allow_overlap) { return Invalid }
  if variant == .DnsNoCanonicalize {
    if model_under(name, zone.name) { return Mesh }
    for rule in rules {
      if model_under(name, rule.suffix) { return Split }
    }
    return System
  }
  let wanted = model_canonical(name)
  if wanted == "" { return Invalid }
  if model_under(wanted, zone.name) {
    return if variant == .DnsMeshToSystem { System } else { Mesh }
  }
  for rule in rules {
    if model_under(wanted, rule.suffix) {
      return if variant == .DnsSplitToSystem { System } else { Split }
    }
  }
  System
}

pure split_valid_subject(variant: DnsVariant, rules: List[dnsx.SplitRule], zone: dnsx.Zone) -> Bool {
  if variant == .DnsContract { return dnsx.validate_split(rules, zone) is Ok(_) }
  model_split_valid(rules, zone, variant == .DnsOverlapAllowed)
}

pure model_zone() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00::2", ttl_s: 30),
    dnsx.DnsRecord(name: "beta.mesh.xnet", kind: .A, value: "100.64.0.3", ttl_s: 30),
    dnsx.DnsRecord(name: "beta.mesh.xnet", kind: .Aaaa, value: "fd00::3", ttl_s: 30),
    dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "xnet-model", ttl_s: 60),
  ])
}

pure dns_server_pool() -> List[dnsx.Server] {
  [
    dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    dnsx.Server(address: "192.0.2.54", port: 5353, family: .V4),
    dnsx.Server(address: "2001:db8::53", port: 53, family: .V6),
  ]
}

pure split_suffix_pool() -> List[Str] {
  ["corp.example", "lab.example", "svc.internal", "ops.test"]
}

type ServersGen = {servers: List[dnsx.Server], rest: Rng}

pure gen_servers(rng: Rng) -> ServersGen {
  var state = rng
  let count_step = rint(state, 2)
  state = count_step.rest
  var servers: List[dnsx.Server] = []
  let pool = dns_server_pool()
  for _ in range(count_step.value + 1) {
    let step = rint(state, 3)
    state = step.rest
    servers = [@servers, pool[step.value]]
  }
  ServersGen(servers:, rest: state)
}

type SplitGen = {rules: List[dnsx.SplitRule], rest: Rng, valid: Bool, scenario: Str}

pure gen_split(rng: Rng, round: Int, valid: Bool) -> SplitGen {
  var state = rng
  let zone = model_zone()
  if valid {
    let count_step = rint(state, 5)
    state = count_step.rest
    let start_step = rint(state, 4)
    state = start_step.rest
    let suffixes = split_suffix_pool()
    var rules: List[dnsx.SplitRule] = []
    for index in range(count_step.value) {
      let suffix = suffixes[(start_step.value + index) % 4]
      let servers = gen_servers(state)
      state = servers.rest
      rules = [@rules, dnsx.SplitRule(suffix:, servers: servers.servers)]
    }
    return SplitGen(rules:, rest: state, valid: true, scenario: "valid")
  }
  let mode = round % 8
  let pool = split_suffix_pool()
  let default_servers = [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]
  var rules: List[dnsx.SplitRule] = []
  var scenario = "invalid"
  if mode == 0 {
    scenario = "overlap-zone-equal"
    rules = [dnsx.SplitRule(suffix: zone.name, servers: default_servers)]
  } else if mode == 1 {
    scenario = "overlap-zone-parent"
    rules = [dnsx.SplitRule(suffix: "xnet", servers: default_servers)]
  } else if mode == 2 {
    scenario = "overlap-zone-child"
    rules = [dnsx.SplitRule(suffix: "sub." + zone.name, servers: default_servers)]
  } else if mode == 3 {
    scenario = "overlap-split-nested"
    let base = pool[round % 4]
    rules = [
      dnsx.SplitRule(suffix: base, servers: default_servers),
      dnsx.SplitRule(suffix: "db." + base, servers: default_servers),
    ]
  } else if mode == 4 {
    scenario = "overlap-split-reversed"
    let base = pool[round % 4]
    rules = [
      dnsx.SplitRule(suffix: "db." + base, servers: default_servers),
      dnsx.SplitRule(suffix: base, servers: default_servers),
    ]
  } else if mode == 5 {
    scenario = "overlap-split-duplicate"
    let base = pool[round % 4]
    rules = [
      dnsx.SplitRule(suffix: base, servers: default_servers),
      dnsx.SplitRule(suffix: base, servers: default_servers),
    ]
  } else if mode == 6 {
    scenario = "empty-servers"
    rules = [dnsx.SplitRule(suffix: pool[round % 4], servers: [])]
  } else {
    scenario = "loopback-server"
    rules = [dnsx.SplitRule(suffix: pool[round % 4], servers: [
      dnsx.Server(address: "127.0.0.1", port: 53, family: .V4),
    ])]
  }
  SplitGen(rules:, rest: state, valid: false, scenario:)
}

type NameGen = {name: Str, rest: Rng, scenario: Str}

type NameDecorate = {name: Str, rest: Rng}

pure decorate_name(name: Str, rng: Rng) -> NameDecorate {
  let step = rint(rng, 3)
  var decorated = name
  if step.value == 1 { decorated = ascii_upper(name) }
  if step.value == 2 { decorated = ascii_upper(name) + "." }
  NameDecorate(name: decorated, rest: step.rest)
}

pure gen_name(rng: Rng, round: Int, slot: Int, rules: List[dnsx.SplitRule]) -> NameGen {
  var state = rng
  let index = round * 4 + slot
  let kind = index % 13
  let first_suffix = if rules.is_empty() { "lab.example" } else { rules[0].suffix }
  var raw = "example.com"
  var scenario = "system"
  if kind == 0 {
    raw = "alpha.mesh.xnet"
    scenario = "mesh-record"
  } else if kind == 1 {
    raw = f"host{round % 7}.mesh.xnet"
    scenario = "mesh-sub"
  } else if kind == 2 {
    raw = "mesh.xnet"
    scenario = "mesh-apex"
  } else if kind == 3 {
    raw = first_suffix
    scenario = "split-suffix"
  } else if kind == 4 {
    raw = "db." + first_suffix
    scenario = "split-sub"
  } else if kind == 5 {
    let outside = ["www.example.com", "mail.example.org", "static.example.net"]
    raw = outside[index % 3]
    scenario = "system"
  } else if kind == 6 {
    let lookalike = ["notmesh.xnet", "mesh.xnet.example", "notcorp.example"]
    raw = lookalike[index % 3]
    scenario = "system-lookalike"
  } else if kind == 7 {
    let malformed = ["bad..name", "", "a b.example", "-bad.example", "bad-.example", "bad_name.example"]
    raw = malformed[index % 6]
    return NameGen(name: raw, rest: state, scenario: "malformed")
  } else if kind == 8 {
    raw = "alpha.mesh.xnet.."
    scenario = "malformed-double-dot"
  } else if kind == 9 {
    raw = "ALPHA.Mesh.XNET."
    scenario = "mesh-mixed-case"
    return NameGen(name: raw, rest: state, scenario:)
  } else if kind == 10 {
    raw = "MESH.XNET."
    scenario = "mesh-apex-mixed-case"
    return NameGen(name: raw, rest: state, scenario:)
  } else if kind == 11 {
    raw = ascii_upper(first_suffix) + "."
    scenario = "split-mixed-case"
    return NameGen(name: raw, rest: state, scenario:)
  } else {
    raw = "beta.mesh.xnet"
    scenario = "mesh-record"
  }
  let decorated = decorate_name(raw, state)
  NameGen(name: decorated.name, rest: decorated.rest, scenario:)
}

pure same_servers(left: List[dnsx.Server], right: List[dnsx.Server]) -> Bool {
  if left.len() != right.len() { return false }
  for index in range(left.len()) {
    let a = left[index]
    let b = right[index]
    if a.address != b.address or a.port != b.port or a.family != b.family { return false }
  }
  true
}

pure reference_split_servers(rules: List[dnsx.SplitRule], name: Str) -> List[dnsx.Server] {
  let wanted = model_canonical(name)
  if wanted == "" { return [] }
  for rule in rules {
    if model_under(wanted, rule.suffix) { return rule.servers }
  }
  []
}

## Result of one fixed-seed DNS property run.
export type DnsReport = {cases: Int, digest: Int, violations: List[Str]}

## Runs the fixed-seed DNS property: canonicalization, mesh/split/system scoping,
## overlap refusal and fail-closed errors, with a split server-list check.
export pure dns_property(seed: Int, variant: DnsVariant) -> DnsReport {
  let rounds = 12
  let zone = model_zone()
  var rng = rng_seed(seed)
  var cases = 0
  var digest = 1
  var violations: List[Str] = []
  for round in range(rounds) {
    let split = gen_split(rng, round, true)
    rng = split.rest
    if dnsx.validate_split(split.rules, zone) is Err(_) {
      violations = [@violations, f"seed={seed} round={round} valid split configuration was refused"]
    }
    for slot in range(4) {
      let named = gen_name(rng, round, slot, split.rules)
      rng = named.rest
      cases += 1
      let expected = reference_scope_tag(zone, split.rules, named.name)
      let actual = dns_scope_subject(variant, zone, split.rules, named.name)
      digest = (digest * 131 + scope_tag_code(actual) * 13 + scope_tag_code(expected) * 5 + named.name.byte_len() * 3 + rng.state % 997 + round * 4 + slot) % 2147483647
      if actual != expected {
        violations = [@violations, f"seed={seed} round={round} slot={slot} scenario={named.scenario} variant={variant} name={named.name} expected={scope_tag_name(expected)} actual={scope_tag_name(actual)}"]
      }
      if named.scenario == "malformed" and actual != .Invalid {
        violations = [@violations, f"seed={seed} round={round} slot={slot} malformed DNS name was not refused"]
      }
      if variant == .DnsContract {
        let result = dnsx.scope(zone, split.rules, named.name)
        if let Ok(scope) = result {
          if let .SplitServers(servers) = scope {
            let wanted = reference_split_servers(split.rules, named.name)
            if !same_servers(servers, wanted) {
              violations = [@violations, f"seed={seed} round={round} slot={slot} split query returned the wrong servers"]
            }
          }
        }
      }
    }
    let invalid = gen_split(rng, round, false)
    rng = invalid.rest
    cases += 1
    let reference_ok = model_split_valid(invalid.rules, zone, false)
    let actual_ok = split_valid_subject(variant, invalid.rules, zone)
    digest = (digest * 131 + (if actual_ok { 7 } else { 11 }) + invalid.rules.len() * 5 + rng.state % 997 + round) % 2147483647
    if reference_ok or actual_ok {
      violations = [@violations, f"seed={seed} round={round} scenario={invalid.scenario} variant={variant} reference_ok={reference_ok} actual_ok={actual_ok}"]
    }
    if variant == .DnsContract {
      if dnsx.scope(zone, invalid.rules, "alpha.mesh.xnet") is Ok(_) {
        violations = [@violations, f"seed={seed} round={round} scenario={invalid.scenario} invalid split configuration was not refused by scope"]
      }
    }
  }
  DnsReport(cases:, digest:, violations:)
}

# --- Subnet route model ----------------------------------------------------

## Subnet-route validator variant under test.
export enum RouteVariant: Str {
  RouteContract = "contract",
  RouteAllowDefault = "allow-default",
  RouteAllowOverlap = "allow-overlap",
  RouteAllowShadow = "allow-shadow",
  RouteAllowUnknownDevice = "allow-unknown-device",
}

pure model_bit_at(raw: Bytes, index: Int) -> Int {
  let masks = [128, 64, 32, 16, 8, 4, 2, 1]
  let byte = raw.byte_at(index / 8) ?? 0
  if byte / masks[index % 8] % 2 == 1 { 1 } else { 0 }
}

pure model_prefix_ok(prefix: routes.Prefix) -> Bool {
  match prefix.family {
    id.V4 => prefix.bytes.len() == 4 and prefix.bits >= 0 and prefix.bits <= 32
    id.V6 => prefix.bytes.len() == 16 and prefix.bits >= 0 and prefix.bits <= 128
  }
}

pure model_overlaps(left: routes.Prefix, right: routes.Prefix) -> Bool {
  if !model_prefix_ok(left) or !model_prefix_ok(right) { return false }
  if left.family != right.family { return false }
  let shared = if left.bits < right.bits { left.bits } else { right.bits }
  for index in range(shared) {
    if model_bit_at(left.bytes, index) != model_bit_at(right.bytes, index) { return false }
  }
  true
}

pure model_contains(prefix: routes.Prefix, address: routes.Prefix) -> Bool {
  if !model_prefix_ok(prefix) or !model_prefix_ok(address) { return false }
  if prefix.family != address.family { return false }
  for index in range(prefix.bits) {
    if model_bit_at(prefix.bytes, index) != model_bit_at(address.bytes, index) { return false }
  }
  true
}

pure parse_prefix_ref(text: Str) -> routes.Prefix? {
  match routes.parse_prefix(text) {
    Ok(value) => value
    Err(_) => null
  }
}

pure parse_address_ref(text: Str) -> routes.Prefix? {
  match routes.parse_address(text) {
    Ok(value) => value
    Err(_) => null
  }
}

pure skip_check(variant: RouteVariant, check: RouteVariant) -> Bool {
  variant == check
}

pure routes_valid_variant(
  variant: RouteVariant,
  routes_list: List[routes.Route],
  addresses: List[Str],
  active_devices: List[Str],
) -> Bool {
  routes_valid_with(
    routes_list, addresses, active_devices,
    skip_check(variant, .RouteAllowDefault), skip_check(variant, .RouteAllowOverlap),
    skip_check(variant, .RouteAllowShadow), skip_check(variant, .RouteAllowUnknownDevice),
  )
}

pure reference_routes_valid(
  routes_list: List[routes.Route],
  addresses: List[Str],
  active_devices: List[Str],
) -> Bool {
  routes_valid_with(routes_list, addresses, active_devices, false, false, false, false)
}

pure routes_valid_with(
  routes_list: List[routes.Route],
  addresses: List[Str],
  active_devices: List[Str],
  allow_default: Bool,
  allow_overlap: Bool,
  allow_shadow: Bool,
  allow_unknown: Bool,
) -> Bool {
  if routes_list.len() > routes.MAX_ROUTES { return false }
  var singles: List[routes.Prefix] = []
  for address in addresses {
    guard let single = parse_address_ref(address) else { return false }
    if !model_prefix_ok(single) { return false }
    singles = [@singles, single]
  }
  var parsed: List[routes.Prefix] = []
  for route in routes_list {
    if !id.name_ok(route.device) { return false }
    if !allow_unknown and !(route.device in active_devices) { return false }
    guard let prefix = parse_prefix_ref(route.prefix) else { return false }
    if !model_prefix_ok(prefix) { return false }
    if !allow_default and prefix.bits == 0 { return false }
    if !allow_overlap {
      for other in parsed {
        if model_overlaps(prefix, other) { return false }
      }
    }
    if !allow_shadow and !(allow_default and prefix.bits == 0) {
      for single in singles {
        if model_contains(prefix, single) { return false }
      }
    }
    parsed = [@parsed, prefix]
  }
  true
}

pure routes_subject_valid(
  variant: RouteVariant,
  routes_list: List[routes.Route],
  addresses: List[Str],
  active_devices: List[Str],
) -> Bool {
  if variant == .RouteContract { return routes.validate_routes(routes_list, addresses, active_devices) is Ok(_) }
  routes_valid_variant(variant, routes_list, addresses, active_devices)
}

## Mesh addresses that no subnet route may shadow.
export pure route_addresses() -> List[Str] {
  ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2", "100.64.0.3", "fd00::3"]
}

## Devices allowed to own a subnet route in the model.
export pure route_active_devices() -> List[Str] {
  ["alpha", "beta", "gamma"]
}

pure route_pool() -> List[Str] {
  [
    "10.20.0.0/24", "10.21.0.0/24", "172.16.5.0/24", "192.168.10.0/24",
    "2001:db8:1::/64", "2001:db8:2::/64", "fd00:1::/64",
  ]
}

pure route_device_at(index: Int) -> Str {
  let names = ["alpha", "beta", "gamma"]
  names[index % 3]
}

type RoutesGen = {routes: List[routes.Route], rest: Rng, scenario: Str}

pure gen_routes(rng: Rng, round: Int) -> RoutesGen {
  var state = rng
  let mode = round % 8
  let pool = route_pool()
  var routes_list: List[routes.Route] = []
  var scenario = "mixed-random"
  if mode == 0 {
    scenario = "valid"
    let count_step = rint(state, 5)
    state = count_step.rest
    let start_step = rint(state, 6)
    state = start_step.rest
    for index in range(count_step.value) {
      let device_step = rint(state, 3)
      state = device_step.rest
      let prefix = pool[(start_step.value + index) % 6]
      routes_list = [@routes_list, routes.Route(prefix:, device: route_device_at(device_step.value))]
    }
  } else if mode == 1 {
    scenario = "overlap"
    let base = pool[round % 4]
    if round % 2 == 0 {
      routes_list = [
        routes.Route(prefix: base, device: "alpha"),
        routes.Route(prefix: base, device: "beta"),
      ]
    } else {
      routes_list = [
        routes.Route(prefix: "10.40.0.0/16", device: "alpha"),
        routes.Route(prefix: "10.40.5.0/24", device: "beta"),
      ]
    }
  } else if mode == 2 {
    scenario = "default"
    let prefix = if round % 2 == 0 { "0.0.0.0/0" } else { "::/0" }
    routes_list = [routes.Route(prefix:, device: "alpha")]
  } else if mode == 3 {
    scenario = "shadow"
    let prefix = if round % 2 == 0 { "100.64.0.0/16" } else { "fd00::/64" }
    routes_list = [routes.Route(prefix:, device: "alpha")]
  } else if mode == 4 {
    scenario = "unknown-device"
    routes_list = [routes.Route(prefix: "10.50.0.0/24", device: "ghost")]
  } else if mode == 5 {
    scenario = "bad-prefix"
    let prefixes = ["10.20.0.0/33", "10.20.0.0", "10.20.0.0/024", "fd00:1::/129", "10.20.0.0/+24"]
    routes_list = [routes.Route(prefix: prefixes[round % 5], device: "alpha")]
  } else if mode == 6 {
    scenario = "bad-device"
    let devices = ["Alpha", "", "1bad", "bad_name"]
    routes_list = [routes.Route(prefix: "10.60.0.0/24", device: devices[round % 4])]
  } else {
    let count_step = rint(state, 4)
    state = count_step.rest
    for _ in range(count_step.value + 1) {
      let prefix_step = rint(state, 7)
      state = prefix_step.rest
      let device_step = rint(state, 5)
      state = device_step.rest
      let device = if device_step.value == 4 { "ghost" } else { route_device_at(device_step.value) }
      routes_list = [@routes_list, routes.Route(prefix: pool[prefix_step.value], device:)]
    }
  }
  RoutesGen(routes: routes_list, rest: state, scenario:)
}

## Result of one fixed-seed route property run.
export type RoutesReport = {cases: Int, digest: Int, violations: List[Str]}

## Runs the fixed-seed route property against the chosen validator.
export pure routes_property(seed: Int, variant: RouteVariant) -> RoutesReport {
  let rounds = 24
  var rng = rng_seed(seed)
  var cases = 0
  var digest = 1
  var violations: List[Str] = []
  for round in range(rounds) {
    let generated = gen_routes(rng, round)
    rng = generated.rest
    cases += 1
    let expected = reference_routes_valid(generated.routes, route_addresses(), route_active_devices())
    let actual = routes_subject_valid(variant, generated.routes, route_addresses(), route_active_devices())
    digest = (digest * 131 + (if actual { 7 } else { 11 }) * 3 + (if expected { 5 } else { 13 }) + generated.routes.len() * 7 + rng.state % 997 + round) % 2147483647
    if actual != expected {
      violations = [@violations, f"seed={seed} round={round} scenario={generated.scenario} variant={variant} expected={expected} actual={actual}"]
    }
  }
  RoutesReport(cases:, digest:, violations:)
}
