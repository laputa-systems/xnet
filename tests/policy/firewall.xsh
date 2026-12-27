##! Firewall compiler, validation, netlink batch encoding and reply parsing.

use bytes
use contracts.error as xerr
use contracts.policy as pol
use policy.firewall as fw

const NLA_F_NESTED = 32768
const NLA_TYPE_MASK = 16383
const NFT_REG_VERDICT = 0
const NFT_REG_1 = 1
const NFT_META_IIFNAME = 6
const NFT_META_NFPROTO = 15
const NFT_META_L4PROTO = 16
const NFT_CMP_EQ = 0
const NFT_CMP_NEQ = 1
const NFT_CMP_LTE = 3
const NFT_CMP_GTE = 5
const NFT_PAYLOAD_NETWORK_HEADER = 1
const NFT_PAYLOAD_TRANSPORT_HEADER = 2
const NLMSG_ERROR_KIND = 2

type ParsedAttr = {kind: Int, nested: Bool, data: Bytes}
type ParsedMessage = {kind: Int, flags: Int, seq: Int, pid: Int, family: Int, res_id: Int, attrs: Bytes}
type ParsedExpr = {name: Str, data: Bytes}

pure devices() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "gamma", v4: "100.64.0.3", v6: "fd00::3", active: false),
  ]
}

pure rule(
  id: Str,
  sources: List[Str],
  destinations: List[Str],
  protocol: pol.Protocol,
  ports: List[pol.PortRange],
  action: pol.Action,
) -> pol.Rule {
  pol.Rule(id:, sources:, destinations:, protocol:, ports:, action:)
}

pure port(first: Int, last: Int) -> pol.PortRange {
  pol.PortRange(first:, last:)
}

proc parse_attrs(data: Bytes) -> Result[List[ParsedAttr], Error] {
  var offset = 0
  var out: List[ParsedAttr] = []
  while offset < data.len() {
    if offset + 4 > data.len() {
      return Err(xerr.XnetError.Invalid("short attribute header"))
    }
    let length = bytes.unpack_le(data, 2, offset)?
    let raw_kind = bytes.unpack_le(data, 2, offset + 2)?
    if length < 4 or offset + length > data.len() {
      return Err(xerr.XnetError.Invalid("bad attribute length"))
    }
    out = [@out, ParsedAttr(
      kind: raw_kind.bit_and(NLA_TYPE_MASK),
      nested: raw_kind.bit_and(NLA_F_NESTED) != 0,
      data: data[offset + 4..offset + length],
    )]
    offset += (length + 3) / 4 * 4
  }
  Ok(out)
}

proc parse_messages(data: Bytes) -> Result[List[ParsedMessage], Error] {
  var offset = 0
  var out: List[ParsedMessage] = []
  while offset < data.len() {
    if offset + 20 > data.len() {
      return Err(xerr.XnetError.Invalid("short netlink message"))
    }
    let length = bytes.unpack_le(data, 4, offset)?
    if length < 20 or offset + length > data.len() {
      return Err(xerr.XnetError.Invalid("bad netlink message length"))
    }
    let payload = data[offset + 16..offset + length]
    let version = payload.byte_at(1) ?? -1
    if version != 0 {
      return Err(xerr.XnetError.Invalid("bad nfgenmsg version"))
    }
    out = [@out, ParsedMessage(
      kind: bytes.unpack_le(data, 2, offset + 4)?,
      flags: bytes.unpack_le(data, 2, offset + 6)?,
      seq: bytes.unpack_le(data, 4, offset + 8)?,
      pid: bytes.unpack_le(data, 4, offset + 12)?,
      family: payload.byte_at(0) ?? -1,
      res_id: bytes.unpack_be(payload, 2, 2)?,
      attrs: payload[4..payload.len()],
    )]
    offset += (length + 3) / 4 * 4
  }
  Ok(out)
}

proc attr_by_kind(data: Bytes, kind: Int) -> Result[ParsedAttr, Error] {
  for attr in parse_attrs(data)? {
    if attr.kind == kind { return Ok(attr) }
  }
  Err(xerr.XnetError.Invalid(f"missing attribute {kind}"))
}

proc rule_expressions(message: ParsedMessage) -> Result[List[ParsedExpr], Error] {
  let attr = attr_by_kind(message.attrs, 4)?
  if !attr.nested {
    return Err(xerr.XnetError.Invalid("rule expressions are not nested"))
  }
  var exprs: List[ParsedExpr] = []
  for elem in parse_attrs(attr.data)? {
    if elem.kind != 1 or !elem.nested {
      return Err(xerr.XnetError.Invalid("bad expression list element"))
    }
    var name = ""
    var data = bytes.zero(0)?
    var found_data = false
    for field in parse_attrs(elem.data)? {
      if field.kind == 1 {
        let raw = field.data
        if raw.len() < 1 or (raw.byte_at(raw.len() - 1) ?? 1) != 0 {
          return Err(xerr.XnetError.Invalid("expression name is not NUL-terminated"))
        }
        name = raw.slice(0, raw.len() - 1) as Str
      }
      if field.kind == 2 {
        if !field.nested {
          return Err(xerr.XnetError.Invalid("expression data is not nested"))
        }
        data = field.data
        found_data = true
      }
    }
    if name == "" or !found_data {
      return Err(xerr.XnetError.Invalid("incomplete expression"))
    }
    exprs = [@exprs, ParsedExpr(name:, data:)]
  }
  Ok(exprs)
}

proc expr_u32(expr: ParsedExpr, kind: Int) -> Result[Int, Error] {
  let attr = attr_by_kind(expr.data, kind)?
  bytes.unpack_be(attr.data, 4, 0)
}

proc cmp_value(expr: ParsedExpr) -> Result[Bytes, Error] {
  let data_attr = attr_by_kind(expr.data, 3)?
  let value_attr = attr_by_kind(data_attr.data, 1)?
  Ok(value_attr.data)
}

proc immediate_verdict(expr: ParsedExpr) -> Result[Int, Error] {
  let data_attr = attr_by_kind(expr.data, 2)?
  let verdict_attr = attr_by_kind(data_attr.data, 2)?
  let code_attr = attr_by_kind(verdict_attr.data, 1)?
  let dreg = expr_u32(expr, 1)?
  assert dreg == NFT_REG_VERDICT
  bytes.unpack_be(code_attr.data, 4, 0)
}

proc wire_msg(kind: Int, flags: Int, seq: Int, pid: Int, payload: Bytes) -> Result[Bytes, Error] {
  let header = bytes.concat([
    bytes.pack_le(16 + payload.len(), 4)?,
    bytes.pack_le(kind, 2)?,
    bytes.pack_le(flags, 2)?,
    bytes.pack_le(seq, 4)?,
    bytes.pack_le(pid, 4)?,
  ])
  Ok(bytes.concat([header, payload]))
}

test destinations_filter_rules_and_preserve_order {
  let policy = pol.Policy(rules: [
    rule("r0", ["alpha"], ["gamma"], .Tcp, [port(22, 22)], .Accept),
    rule("r1", ["alpha"], ["beta"], .Tcp, [port(22, 22)], .Accept),
    rule("r2", ["alpha"], ["*"], .Udp, [port(9999, 9999)], .Accept),
    rule("r3", ["alpha"], ["beta"], .Tcp, [port(3306, 3306)], .Deny),
    rule("r4", ["alpha"], ["alpha"], .Tcp, [port(8080, 8080)], .Accept),
  ])
  let beta = fw.ingress_rules(policy, "beta", devices())?
  assert beta.len() == 3
  assert beta[0].id == "r1" and beta[1].id == "r2" and beta[2].id == "r3"
  let alpha = fw.ingress_rules(policy, "alpha", devices())?
  assert alpha.len() == 2
  assert alpha[0].id == "r2" and alpha[1].id == "r4"
  assert fw.ingress_rules(pol.Policy(rules: []), "beta", devices())?.len() == 0
  assert fw.ingress_rules(policy, "missing", devices()) is Err(_)
}

test invalid_policies_devices_and_interfaces_are_refused {
  let ok = rule("ok", ["alpha"], ["beta"], .Tcp, [port(22, 22)], .Accept)
  let duplicate = pol.Policy(rules: [ok, rule("ok", ["beta"], ["alpha"], .Tcp, [], .Deny)])
  assert fw.ingress_rules(duplicate, "beta", devices()) is Err(_)
  let bad_range = pol.Policy(rules: [rule("bad", ["alpha"], ["beta"], .Tcp, [port(30, 20)], .Accept)])
  assert fw.ingress_rules(bad_range, "beta", devices()) is Err(_)
  let bad_name = pol.Policy(rules: [rule("bad", ["Alpha"], ["beta"], .Tcp, [], .Accept)])
  assert fw.ingress_rules(bad_name, "beta", devices()) is Err(_)
  let empty_sources = pol.Policy(rules: [rule("bad", [], ["beta"], .Tcp, [], .Accept)])
  assert fw.ingress_rules(empty_sources, "beta", devices()) is Err(_)
  let valid = pol.Policy(rules: [ok])
  assert fw.ingress_rules(valid, "Beta", devices()) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.01", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "alpha", v4: "10.0.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.1", v6: "fd00:0:0:0:0:0:0:1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.ingress_rules(valid, "beta", [
    pol.DeviceAddress(device: "Alpha", v4: "100.64.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
  ]) is Err(_)
  assert fw.encode_apply_batch("wg.0", "beta", valid, devices(), false) is Err(_)
  assert fw.encode_apply_batch("", "beta", valid, devices(), false) is Err(_)
  assert fw.encode_apply_batch("a-very-long-interface-name", "beta", valid, devices(), false) is Err(_)
  let too_many: List[pol.DeviceAddress] = collect {
    for index in range(pol.MAX_NAMES + 1) {
      yield pol.DeviceAddress(
        device: f"d{index}",
        v4: f"100.64.{index / 256}.{index % 256}",
        v6: f"fd00::{index + 1}",
        active: true,
      )
    }
  }
  assert fw.ingress_rules(valid, "d0", too_many) is Err(_)
}

test batch_encoding_structure_and_rule_semantics {
  let policy = pol.Policy(rules: [
    rule("allow-ssh", ["alpha"], ["beta"], .Tcp, [port(22, 22)], .Accept),
    rule("allow-udp-range", ["alpha"], ["beta"], .Udp, [port(9990, 9999)], .Accept),
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [port(3306, 3306)], .Deny),
    rule("allow-ipv6", ["alpha"], ["*"], .Tcp, [port(80, 80)], .Accept),
  ])
  let encoded = fw.encode_apply_batch("wg0", "beta", policy, devices(), true)?
  let messages = parse_messages(encoded.batch)?
  assert encoded.first_op_seq == 2
  assert encoded.sentinel_seq == encoded.last_op_seq + 2
  assert messages.len() == encoded.last_op_seq + 1
  assert messages[0].kind == 16 and messages[0].flags == 1 and messages[0].seq == 1
  assert messages[0].family == 0 and messages[0].res_id == 10 and messages[0].pid == 0
  assert messages[1].kind == 2560 + 2 and messages[1].flags == 1 and messages[1].seq == 2
  assert messages[1].family == 1
  let deleted = attr_by_kind(messages[1].attrs, 1)?
  assert deleted.data == bytes.concat([bytes.from_text("xnet"), bytes.from_ints([0])?])
  assert messages[2].kind == 2560 + 0 and messages[2].flags == 1025 and messages[2].seq == 3
  assert messages[2].family == 1 and messages[2].res_id == 0
  assert messages[3].kind == 2560 + 3 and messages[3].flags == 1025 and messages[3].seq == 4
  let chain_table = attr_by_kind(messages[3].attrs, 1)?
  let chain_name = attr_by_kind(messages[3].attrs, 3)?
  let chain_policy = attr_by_kind(messages[3].attrs, 5)?
  let chain_type = attr_by_kind(messages[3].attrs, 7)?
  let chain_hook = attr_by_kind(messages[3].attrs, 4)?
  assert chain_table.data == bytes.concat([bytes.from_text("xnet"), bytes.from_ints([0])?])
  assert chain_name.data == bytes.concat([bytes.from_text("input"), bytes.from_ints([0])?])
  assert bytes.unpack_be(chain_policy.data, 4, 0)? == 0
  assert chain_type.data == bytes.concat([bytes.from_text("filter"), bytes.from_ints([0])?])
  assert chain_hook.nested
  let hook_num = attr_by_kind(chain_hook.data, 1)?
  let hook_priority = attr_by_kind(chain_hook.data, 2)?
  assert bytes.unpack_be(hook_num.data, 4, 0)? == 1
  assert bytes.unpack_be(hook_priority.data, 4, 0)? == 0
  let last = messages[messages.len() - 1]
  assert last.kind == 17 and last.flags == 1 and last.seq == encoded.sentinel_seq - 1
  assert last.family == 0 and last.res_id == 10

  let guard_exprs = rule_expressions(messages[4])?
  assert guard_exprs.len() == 3
  assert guard_exprs[0].name == "meta" and expr_u32(guard_exprs[0], 2)? == NFT_META_IIFNAME
  assert expr_u32(guard_exprs[0], 1)? == NFT_REG_1
  assert guard_exprs[1].name == "cmp" and expr_u32(guard_exprs[1], 2)? == NFT_CMP_NEQ
  assert cmp_value(guard_exprs[1])? == bytes.concat([bytes.from_text("wg0"), bytes.zero(13)?])
  assert guard_exprs[2].name == "immediate" and immediate_verdict(guard_exprs[2])? == 1

  let rule_messages = [m for m in messages if m.kind == 2560 + 6]
  assert rule_messages.len() == 1 + 8
  assert rule_messages[0].seq == 5
  assert rule_messages[rule_messages.len() - 1].seq == encoded.last_op_seq

  let ssh_v4 = rule_expressions(rule_messages[1])?
  assert ssh_v4.len() == 11
  assert ssh_v4[0].name == "meta" and expr_u32(ssh_v4[0], 2)? == NFT_META_IIFNAME
  assert ssh_v4[1].name == "cmp" and expr_u32(ssh_v4[1], 2)? == NFT_CMP_EQ
  assert cmp_value(ssh_v4[1])? == bytes.concat([bytes.from_text("wg0"), bytes.zero(13)?])
  assert expr_u32(ssh_v4[2], 2)? == NFT_META_NFPROTO
  assert cmp_value(ssh_v4[3])? == bytes.from_ints([2])?
  assert ssh_v4[4].name == "payload"
  assert expr_u32(ssh_v4[4], 2)? == NFT_PAYLOAD_NETWORK_HEADER
  assert expr_u32(ssh_v4[4], 3)? == 12 and expr_u32(ssh_v4[4], 4)? == 4
  assert cmp_value(ssh_v4[5])? == bytes.from_ints([100, 64, 0, 1])?
  assert expr_u32(ssh_v4[6], 2)? == NFT_META_L4PROTO
  assert cmp_value(ssh_v4[7])? == bytes.from_ints([6])?
  assert ssh_v4[8].name == "payload"
  assert expr_u32(ssh_v4[8], 2)? == NFT_PAYLOAD_TRANSPORT_HEADER
  assert expr_u32(ssh_v4[8], 3)? == 2 and expr_u32(ssh_v4[8], 4)? == 2
  assert cmp_value(ssh_v4[9])? == bytes.pack_be(22, 2)?
  assert immediate_verdict(ssh_v4[10])? == 1

  let ssh_v6 = rule_expressions(rule_messages[2])?
  assert cmp_value(ssh_v6[3])? == bytes.from_ints([10])?
  assert expr_u32(ssh_v6[4], 2)? == NFT_PAYLOAD_NETWORK_HEADER
  assert expr_u32(ssh_v6[4], 3)? == 8 and expr_u32(ssh_v6[4], 4)? == 16
  let v6_address = bytes.concat([
    bytes.from_ints([253, 0, 0, 0, 0, 0, 0, 0])?,
    bytes.zero(7)?,
    bytes.from_ints([1])?,
  ])
  assert cmp_value(ssh_v6[5])? == v6_address

  let udp_range = rule_expressions(rule_messages[3])?
  assert cmp_value(udp_range[7])? == bytes.from_ints([17])?
  assert udp_range[8].name == "payload" and expr_u32(udp_range[8], 3)? == 2
  assert udp_range[9].name == "cmp" and expr_u32(udp_range[9], 2)? == NFT_CMP_GTE
  assert cmp_value(udp_range[9])? == bytes.pack_be(9990, 2)?
  assert udp_range[10].name == "cmp" and expr_u32(udp_range[10], 2)? == NFT_CMP_LTE
  assert cmp_value(udp_range[10])? == bytes.pack_be(9999, 2)?
  assert udp_range[11].name == "immediate" and immediate_verdict(udp_range[11])? == 1

  let deny_v4 = rule_expressions(rule_messages[5])?
  assert immediate_verdict(deny_v4[deny_v4.len() - 1])? == 0
  let deny_v6 = rule_expressions(rule_messages[6])?
  assert immediate_verdict(deny_v6[deny_v6.len() - 1])? == 0
  let ipv6_port80_v4 = rule_expressions(rule_messages[7])?
  assert immediate_verdict(ipv6_port80_v4[ipv6_port80_v4.len() - 1])? == 1
  assert cmp_value(ipv6_port80_v4[9])? == bytes.pack_be(80, 2)?

  let no_delete = fw.encode_apply_batch("wg0", "beta", policy, devices(), false)?
  let no_delete_messages = parse_messages(no_delete.batch)?
  assert no_delete_messages[0].kind == 16
  assert no_delete_messages[1].kind == 2560 + 0
  assert no_delete.first_op_seq == 2
}

test first_match_order_wildcard_and_inactive_self {
  let policy = pol.Policy(rules: [
    rule("deny-db", ["alpha"], ["beta"], .Tcp, [port(3306, 3306)], .Deny),
    rule("allow-db", ["alpha"], ["beta"], .Tcp, [port(3306, 3306)], .Accept),
    rule("allow-all-wildcard", ["*"], ["beta"], .All, [], .Accept),
  ])
  let encoded = fw.encode_apply_batch("wg0", "beta", policy, devices(), false)?
  let messages = parse_messages(encoded.batch)?
  let rules = [m for m in messages if m.kind == 2560 + 6]
  assert rules.len() == 1 + 2 + 2 + 2
  let deny = rule_expressions(rules[1])?
  let allow = rule_expressions(rules[3])?
  assert immediate_verdict(deny[deny.len() - 1])? == 0
  assert immediate_verdict(allow[allow.len() - 1])? == 1
  assert deny.len() == allow.len()
  assert cmp_value(deny[7])? == bytes.from_ints([6])?
  let wildcard_v4 = rule_expressions(rules[5])?
  assert wildcard_v4.len() == 5
  assert wildcard_v4[0].name == "meta" and wildcard_v4[1].name == "cmp"
  assert wildcard_v4[2].name == "meta" and expr_u32(wildcard_v4[2], 2)? == NFT_META_NFPROTO
  assert cmp_value(wildcard_v4[3])? == bytes.from_ints([2])?
  assert wildcard_v4[4].name == "immediate" and immediate_verdict(wildcard_v4[4])? == 1
  let wildcard_v6 = rule_expressions(rules[6])?
  assert cmp_value(wildcard_v6[3])? == bytes.from_ints([10])?
  assert rules.len() == 7

  let inactive_self = fw.encode_apply_batch("wg0", "gamma", policy, devices(), false)?
  let inactive_messages = parse_messages(inactive_self.batch)?
  assert [m for m in inactive_messages if m.kind == 2560 + 6].len() == 1
}

test icmp_and_all_protocol_expansion_and_inactive_sources {
  let policy = pol.Policy(rules: [
    rule("ping", ["alpha"], ["beta"], .Icmp, [port(80, 80)], .Accept),
    rule("all-ports", ["alpha"], ["beta"], .All, [port(8080, 8081)], .Accept),
    rule("inactive-source", ["gamma"], ["beta"], .Tcp, [], .Accept),
  ])
  let encoded = fw.encode_apply_batch("wg0", "beta", policy, devices(), false)?
  let messages = parse_messages(encoded.batch)?
  let rules = [m for m in messages if m.kind == 2560 + 6]
  assert rules.len() == 1 + 2 + 4
  let ping_v4 = rule_expressions(rules[1])?
  assert ping_v4.len() == 9
  assert expr_u32(ping_v4[6], 2)? == NFT_META_L4PROTO
  assert cmp_value(ping_v4[7])? == bytes.from_ints([1])?
  assert immediate_verdict(ping_v4[8])? == 1
  let ping_v6 = rule_expressions(rules[2])?
  assert cmp_value(ping_v6[7])? == bytes.from_ints([58])?
  let all_v4_tcp = rule_expressions(rules[3])?
  assert all_v4_tcp.len() == 12
  assert cmp_value(all_v4_tcp[7])? == bytes.from_ints([6])?
  assert all_v4_tcp[9].name == "cmp" and expr_u32(all_v4_tcp[9], 2)? == NFT_CMP_GTE
  assert cmp_value(all_v4_tcp[9])? == bytes.pack_be(8080, 2)?
  assert all_v4_tcp[10].name == "cmp" and expr_u32(all_v4_tcp[10], 2)? == NFT_CMP_LTE
  assert cmp_value(all_v4_tcp[10])? == bytes.pack_be(8081, 2)?
  assert immediate_verdict(all_v4_tcp[11])? == 1
  let all_v4_udp = rule_expressions(rules[4])?
  assert cmp_value(all_v4_udp[7])? == bytes.from_ints([17])?
  let all_v6_tcp = rule_expressions(rules[5])?
  assert cmp_value(all_v6_tcp[3])? == bytes.from_ints([10])?
  assert cmp_value(all_v6_tcp[7])? == bytes.from_ints([6])?
  let all_v6_udp = rule_expressions(rules[6])?
  assert cmp_value(all_v6_udp[3])? == bytes.from_ints([10])?
  assert cmp_value(all_v6_udp[7])? == bytes.from_ints([17])?
}

test clear_batch_and_reply_parser {
  let encoded = fw.encode_clear_batch()?
  let messages = parse_messages(encoded.batch)?
  assert messages.len() == 3
  assert encoded.first_op_seq == 2 and encoded.last_op_seq == 2 and encoded.sentinel_seq == 4
  assert messages[0].kind == 16 and messages[0].seq == 1
  assert messages[1].kind == 2560 + 2 and messages[1].seq == 2 and messages[1].flags == 1
  assert messages[2].kind == 17 and messages[2].seq == 3
  let sentinel_messages = parse_messages(encoded.sentinel)?
  assert sentinel_messages.len() == 1
  assert sentinel_messages[0].kind == 2560 + 16
  assert sentinel_messages[0].seq == 4 and sentinel_messages[0].family == 0
  assert sentinel_messages[0].flags == 1

  let initial = fw.ReplyState(first_errno: 0, sentinel_done: false, sentinel_errno: 0)
  let sentinel_wire = wire_msg(2560 + 15, 0, 4, 4242, bytes.zero(0)?)?
  let done = fw.parse_replies(sentinel_wire, 4242, encoded, initial)?
  assert done.sentinel_done and done.first_errno == 0 and done.sentinel_errno == 0

  let error_payload = bytes.pack_le(4294967294, 4)?
  let error_wire = wire_msg(NLMSG_ERROR_KIND, 0, 2, 4242, error_payload)?
  let failed = fw.parse_replies(error_wire, 4242, encoded, initial)?
  assert failed.first_errno == 2 and !failed.sentinel_done
  let completed = fw.parse_replies(sentinel_wire, 4242, encoded, failed)?
  assert completed.sentinel_done and completed.first_errno == 2

  let sentinel_error_payload = bytes.pack_le(4294967283, 4)?
  let sentinel_error = wire_msg(NLMSG_ERROR_KIND, 0, 4, 4242, sentinel_error_payload)?
  let sentinel_failed = fw.parse_replies(sentinel_error, 4242, encoded, initial)?
  assert sentinel_failed.sentinel_errno == 13

  let ack_wire = wire_msg(NLMSG_ERROR_KIND, 0, 2, 4242, bytes.pack_le(0, 4)?)?
  let acked = fw.parse_replies(ack_wire, 4242, encoded, initial)?
  assert acked.first_errno == 0

  let wrong_pid = wire_msg(2560 + 15, 0, 4, 1111, bytes.zero(0)?)?
  assert fw.parse_replies(wrong_pid, 4242, encoded, initial) is Err(_)
  let wrong_seq = wire_msg(NLMSG_ERROR_KIND, 0, 99, 4242, error_payload)?
  assert fw.parse_replies(wrong_seq, 4242, encoded, initial) is Err(_)
  let positive_code = wire_msg(NLMSG_ERROR_KIND, 0, 2, 4242, bytes.pack_le(5, 4)?)?
  assert fw.parse_replies(positive_code, 4242, encoded, initial) is Err(_)
  let truncated = bytes.from_ints([8, 0, 0, 0])?
  assert fw.parse_replies(truncated, 4242, encoded, initial) is Err(_)
  let oversize = bytes.concat([bytes.pack_le(100, 4)?, bytes.zero(16)?])
  assert fw.parse_replies(oversize, 4242, encoded, initial) is Err(_)
}

test unknown_device_names_are_refused {
  let sources = pol.Policy(rules: [rule("ghost-src", ["ghost"], ["beta"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(sources, "beta", devices()) is Err(_)
  assert fw.encode_apply_batch("wg0", "beta", sources, devices(), false) is Err(_)
  let destinations = pol.Policy(rules: [rule("ghost-dst", ["alpha"], ["beta", "ghost"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(destinations, "beta", devices()) is Err(_)
  assert fw.encode_apply_batch("wg0", "beta", destinations, devices(), false) is Err(_)
  let elsewhere = pol.Policy(rules: [rule("ghost-other", ["alpha"], ["gamma", "ghost"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(elsewhere, "alpha", devices()) is Err(_)
  let wildcard_mixed = pol.Policy(rules: [rule("ghost-mixed", ["*", "ghost"], ["beta"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(wildcard_mixed, "beta", devices()) is Err(_)
  let wildcard = pol.Policy(rules: [rule("wild", ["*"], ["*"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(wildcard, "beta", devices())?.len() == 1
  let known_inactive = pol.Policy(rules: [rule("inactive", ["gamma"], ["beta"], .Tcp, [port(22, 22)], .Accept)])
  assert fw.ingress_rules(known_inactive, "beta", devices())?.len() == 1
  let encoded = fw.encode_apply_batch("wg0", "beta", known_inactive, devices(), false)?
  let messages = parse_messages(encoded.batch)?
  assert [m for m in messages if m.kind == 2560 + 6].len() == 1
}

test large_policy_encodes_within_contract_limits {
  let rules: List[pol.Rule] = collect {
    for index in range(pol.MAX_RULES) {
      let port_number = 1 + index % 60000
      yield rule(f"r{index}", ["alpha"], ["beta"], .Tcp, [port(port_number, port_number)], .Accept)
    }
  }
  let encoded = fw.encode_apply_batch("wg0", "beta", pol.Policy(rules: rules), devices(), false)?
  assert encoded.batch.len() > 65536
  assert encoded.first_op_seq == 2
  assert encoded.last_op_seq == 4 + pol.MAX_RULES * 2
  assert encoded.sentinel_seq == encoded.last_op_seq + 2
  let messages = parse_messages(encoded.batch)?
  assert messages.len() == encoded.last_op_seq + 1
  assert messages[0].kind == 16 and messages[0].seq == 1
  assert messages[1].kind == 2560 + 0 and messages[2].kind == 2560 + 3
  assert messages[3].kind == 2560 + 6 and messages[3].seq == 4
  let rule_messages = [m for m in messages if m.kind == 2560 + 6]
  assert rule_messages.len() == 1 + pol.MAX_RULES * 2
  assert rule_messages[0].seq == 4
  assert rule_messages[1].seq == 5
  assert rule_messages[rule_messages.len() - 1].seq == encoded.last_op_seq
  let last = rule_messages[rule_messages.len() - 1]
  let exprs = rule_expressions(last)?
  assert cmp_value(exprs[3])? == bytes.from_ints([10])?
  assert immediate_verdict(exprs[exprs.len() - 1])? == 1
  let sentinel_messages = parse_messages(encoded.sentinel)?
  assert sentinel_messages[0].seq == encoded.sentinel_seq
}

test oversized_policy_splits_into_ordered_batches {
  let ranges: List[pol.PortRange] = [port(1 + j * 10, 5 + j * 10) for j in range(pol.MAX_RANGES)]
  let rules: List[pol.Rule] = collect {
    for index in range(32) {
      yield rule(f"big{index}", ["alpha"], ["beta"], .All, ranges, .Accept)
    }
  }
  let batches = fw.encode_apply_batches("wg0", "beta", pol.Policy(rules: rules), devices(), true)?
  assert batches.len() >= 2
  var total_rule_messages = 0
  var index = 0
  for batch in batches {
    assert batch.batch.len() <= 4194304
    assert batch.first_op_seq == 2
    assert batch.sentinel_seq == batch.last_op_seq + 2
    let messages = parse_messages(batch.batch)?
    assert messages.len() == batch.last_op_seq + 1
    assert messages[0].kind == 16 and messages[0].seq == 1
    let end = messages[messages.len() - 1]
    assert end.kind == 17 and end.seq == batch.last_op_seq + 1
    if index == 0 {
      assert messages[1].kind == 2560 + 2
      assert messages[2].kind == 2560 + 0
      assert messages[3].kind == 2560 + 3
      assert messages[4].kind == 2560 + 6
    } else {
      assert messages[1].kind == 2560 + 6 and messages[1].seq == 2
    }
    let rule_messages = [m for m in messages if m.kind == 2560 + 6]
    total_rule_messages += rule_messages.len()
    if index == 0 {
      assert rule_messages.len() > 1
      let first_rule = rule_expressions(rule_messages[1])?
      assert cmp_value(first_rule[3])? == bytes.from_ints([2])?
      assert immediate_verdict(first_rule[first_rule.len() - 1])? == 1
    }
    if index == batches.len() - 1 {
      let last_rule = rule_expressions(rule_messages[rule_messages.len() - 1])?
      assert immediate_verdict(last_rule[last_rule.len() - 1])? == 1
    }
    index += 1
  }
  assert total_rule_messages == 1 + 32 * 2 * 2 * pol.MAX_RANGES
}

test node_ingress_allows_absent_devices_and_drops_absent_only_rules {
  let policy = pol.Policy(rules: [
    rule("mixed", ["alpha", "ghost"], ["beta"], .Tcp, [port(22, 22)], .Accept),
    rule("absent-only", ["ghost"], ["beta"], .Tcp, [port(23, 23)], .Accept),
    rule("dest-absent", ["alpha"], ["ghost"], .Tcp, [port(24, 24)], .Accept),
    rule("dest-self-and-absent", ["alpha"], ["beta", "ghost"], .Tcp, [port(25, 25)], .Accept),
    rule("wildcard", ["*"], ["*"], .Tcp, [port(26, 26)], .Accept),
  ])
  assert fw.ingress_rules(policy, "beta", devices()) is Err(_)
  let rules = fw.ingress_rules_node(policy, "beta", devices())?
  assert rules.len() == 4
  let encoded = fw.encode_apply_batch_node("wg0", "beta", policy, devices(), false)?
  let messages = parse_messages(encoded.batch)?
  let rule_messages = [m for m in messages if m.kind == 2560 + 6]
  assert rule_messages.len() == 7
  var port_22 = false
  var port_23 = false
  var port_24 = false
  var port_25 = false
  var port_26 = false
  for message in rule_messages {
    for expr in rule_expressions(message)? {
      if expr.name == "cmp" {
        let value = cmp_value(expr)?
        if value == bytes.pack_be(22, 2)? { port_22 = true }
        if value == bytes.pack_be(23, 2)? { port_23 = true }
        if value == bytes.pack_be(24, 2)? { port_24 = true }
        if value == bytes.pack_be(25, 2)? { port_25 = true }
        if value == bytes.pack_be(26, 2)? { port_26 = true }
      }
    }
  }
  assert port_22 and port_25 and port_26
  assert !port_23 and !port_24

  let absent_only = pol.Policy(rules: [
    rule("absent-only", ["ghost"], ["beta"], .Tcp, [port(23, 23)], .Accept),
  ])
  let empty_batch = fw.encode_apply_batch_node("wg0", "beta", absent_only, devices(), false)?
  let empty_messages = parse_messages(empty_batch.batch)?
  assert [m for m in empty_messages if m.kind == 2560 + 6].len() == 1
  assert empty_messages.len() == 5
  assert fw.ingress_rules_node(absent_only, "missing", devices()) is Err(_)
  assert fw.encode_apply_batch("wg0", "beta", absent_only, devices(), false) is Err(_)
}
