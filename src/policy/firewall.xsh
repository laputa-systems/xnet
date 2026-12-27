##! Compiles contracts.policy into nftables ingress enforcement for one mesh
##! interface and applies or clears the xnet table over NETLINK_NETFILTER in
##! the current network namespace.
##!
##! The table is inet family, the base input chain hooks NF_INET_LOCAL_IN at
##! priority 0 and its policy is drop. Non-mesh interfaces are accepted by a
##! leading guard so the underlay WireGuard socket and local traffic keep
##! working; every policy rule matches the mesh interface and unmatched mesh
##! traffic falls through to the drop policy.
##!
##! Rules with an unknown device name are refused by the compiler. The
##! encoded rules are applied as one atomic nftables transaction when they fit
##! within MAX_BATCH_BYTES (4 MiB); larger valid policies are split into
##! ordered batches appended to the default-drop chain, so a failure after the
##! first batch leaves a more restrictive table rather than an open one.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use linux
use unix

const TABLE_NAME = "xnet"
const CHAIN_NAME = "input"

const NFPROTO_UNSPEC = 0
const NFPROTO_INET = 1
const NFPROTO_IPV4 = 2
const NFPROTO_IPV6 = 10

const NF_INET_LOCAL_IN = 1
const NF_DROP = 0
const NF_ACCEPT = 1

const NFNL_SUBSYS_NFTABLES = 10
const NFNL_MSG_BATCH_BEGIN = 16
const NFNL_MSG_BATCH_END = 17
const NFT_MSG_NEWTABLE = 0
const NFT_MSG_DELTABLE = 2
const NFT_MSG_NEWCHAIN = 3
const NFT_MSG_NEWRULE = 6
const NFT_MSG_NEWGEN = 15
const NFT_MSG_GETGEN = 16

const NLM_F_REQUEST = 1
const NLM_F_CREATE = 1024
const NLM_F_APPEND = 2048
const FLAGS_BATCH = NLM_F_REQUEST
const FLAGS_DELTABLE = NLM_F_REQUEST
const FLAGS_NEWTABLE = NLM_F_REQUEST + NLM_F_CREATE
const FLAGS_NEWCHAIN = NLM_F_REQUEST + NLM_F_CREATE
const FLAGS_NEWRULE = NLM_F_REQUEST + NLM_F_CREATE + NLM_F_APPEND
const FLAGS_GETGEN = NLM_F_REQUEST

const NLMSG_HDRLEN = 16
const NLMSG_ERROR_KIND = 2
const NLA_F_NESTED = 32768
const NLA_HDRLEN = 4
const NFGENMSG_LEN = 4
const NFNETLINK_V0 = 0

const NFTA_LIST_ELEM = 1
const NFTA_TABLE_NAME = 1

const NFTA_CHAIN_TABLE = 1
const NFTA_CHAIN_NAME = 3
const NFTA_CHAIN_HOOK = 4
const NFTA_CHAIN_POLICY = 5
const NFTA_CHAIN_TYPE = 7
const NFTA_HOOK_HOOKNUM = 1
const NFTA_HOOK_PRIORITY = 2

const NFTA_RULE_TABLE = 1
const NFTA_RULE_CHAIN = 2
const NFTA_RULE_EXPRESSIONS = 4

const NFTA_EXPR_NAME = 1
const NFTA_EXPR_DATA = 2

const NFTA_DATA_VALUE = 1
const NFTA_DATA_VERDICT = 2
const NFTA_VERDICT_CODE = 1

const NFTA_IMMEDIATE_DREG = 1
const NFTA_IMMEDIATE_DATA = 2

const NFTA_CMP_SREG = 1
const NFTA_CMP_OP = 2
const NFTA_CMP_DATA = 3

const NFTA_PAYLOAD_DREG = 1
const NFTA_PAYLOAD_BASE = 2
const NFTA_PAYLOAD_OFFSET = 3
const NFTA_PAYLOAD_LEN = 4

const NFTA_META_DREG = 1
const NFTA_META_KEY = 2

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

const IPPROTO_ICMP = 1
const IPPROTO_TCP = 6
const IPPROTO_UDP = 17
const IPPROTO_ICMPV6 = 58

const IFNAMSIZ = 15
const FIRST_SEQ = 1
const MAX_BATCH_BYTES = 4194304
const BATCH_MARKER_BYTES = 20
const MAX_REPLY_BYTES = 262144
const REPLY_TIMEOUT_MS = 5000

## One encoded nftables batch and its generation sentinel request.
export type NetlinkBatch = {
  batch: Bytes,
  sentinel: Bytes,
  first_op_seq: Int,
  last_op_seq: Int,
  sentinel_seq: Int,
}

## Accumulator state for one reply datagram.
export type ReplyState = {
  first_errno: Int,
  sentinel_done: Bool,
  sentinel_errno: Int,
}

type SourceSelector = {family: Int, address: Bytes}
type EncodedBatch = {chunks: List[Bytes], total: Int}

pure interface_ok(name: Str) -> Bool {
  name.byte_len() >= 1 and name.byte_len() <= IFNAMSIZ and rx"^[a-zA-Z][a-zA-Z0-9-]*$".matches(name)
}

pure validate_devices(self_device: Str, devices: List[pol.DeviceAddress]) -> Result[Unit, Error] {
  guard id.name_ok(self_device) else {
    return Err(xerr.XnetError.Invalid(f"invalid self device name {self_device}"))
  }
  if devices.len() > pol.MAX_NAMES {
    return Err(xerr.XnetError.Bounds(limit: pol.MAX_NAMES, received: devices.len()))
  }
  var names: Map[Bool] = {}
  var addresses: Map[Bool] = {}
  var found_self = false
  for entry in devices {
    guard id.name_ok(entry.device) else {
      return Err(xerr.XnetError.Invalid(f"invalid device name {entry.device}"))
    }
    if entry.device in names {
      return Err(xerr.XnetError.Invalid(f"duplicate device {entry.device}"))
    }
    names[entry.device] = true
    if entry.device == self_device { found_self = true }
    let v4 = id.canonical_ipv4(entry.v4)?
    if v4 != entry.v4 or !id.mesh_address_ok(.V4, entry.v4) {
      return Err(xerr.XnetError.Invalid(f"invalid mesh IPv4 address {entry.v4} for device {entry.device}"))
    }
    let v6 = id.canonical_ipv6(id.ipv6_bytes(entry.v6)?)?
    if v6 != entry.v6 or !id.mesh_address_ok(.V6, entry.v6) {
      return Err(xerr.XnetError.Invalid(f"invalid mesh IPv6 address {entry.v6} for device {entry.device}"))
    }
    if v4 in addresses {
      return Err(xerr.XnetError.Invalid(f"duplicate mesh address {entry.v4}"))
    }
    if v6 in addresses {
      return Err(xerr.XnetError.Invalid(f"duplicate mesh address {entry.v6}"))
    }
    addresses[v4] = true
    addresses[v6] = true
  }
  guard found_self else {
    return Err(xerr.XnetError.Invalid(f"self device {self_device} is not listed in devices"))
  }
  Ok(())
}

pure covers_destination(destinations: List[Str], self_device: Str) -> Bool {
  "*" in destinations or self_device in destinations
}

pure validate_rule_references(
  policy: pol.Policy,
  self_device: Str,
  devices: List[pol.DeviceAddress],
) -> Result[Unit, Error] {
  var known: Map[Bool] = {}
  known[self_device] = true
  for entry in devices { known[entry.device] = true }
  for rule in policy.rules {
    for name in rule.sources {
      if name != "*" and !(name in known) {
        return Err(xerr.XnetError.Invalid(f"rule {rule.id} names unknown source device {name}"))
      }
    }
    for name in rule.destinations {
      if name != "*" and !(name in known) {
        return Err(xerr.XnetError.Invalid(f"rule {rule.id} names unknown destination device {name}"))
      }
    }
  }
  Ok(())
}

pure ingress_rules_inner(
  policy: pol.Policy,
  self_device: Str,
  devices: List[pol.DeviceAddress],
  strict_references: Bool,
) -> Result[List[pol.Rule], Error] {
  let _ = pol.validate_policy(policy)?
  let _ = validate_devices(self_device, devices)?
  if strict_references {
    let _ = validate_rule_references(policy, self_device, devices)?
  }
  Ok([rule for rule in policy.rules if covers_destination(rule.destinations, self_device)])
}

## Returns the ordered policy rules whose destinations cover `self_device` or
## `*`. Every concrete device name in a rule must be listed in `devices` or
## be `self_device`; an unknown name is refused instead of compiling to no
## selectors. Callers enforce default deny for unmatched traffic.
export pure ingress_rules(
  policy: pol.Policy,
  self_device: Str,
  devices: List[pol.DeviceAddress],
) -> Result[List[pol.Rule], Error] {
  ingress_rules_inner(policy, self_device, devices, true)
}

## Returns the ordered policy rules for node-side application. Concrete device
## names absent from `devices` are allowed: absent or inactive sources compile
## to no selectors, mixed lists keep only the known active selectors, and a
## rule with no selectors emits no nftables rules. Unmatched traffic still hits
## the default-drop chain policy.
export pure ingress_rules_node(
  policy: pol.Policy,
  self_device: Str,
  devices: List[pol.DeviceAddress],
) -> Result[List[pol.Rule], Error] {
  ingress_rules_inner(policy, self_device, devices, false)
}

pure nft_message_type(subtype: Int) -> Int {
  NFNL_SUBSYS_NFTABLES * 256 + subtype
}

pure signed_i32(raw: Int) -> Int {
  if raw >= 2147483648 { raw - 4294967296 } else { raw }
}

pure align4(length: Int) -> Int {
  (length + 3) / 4 * 4
}

pure join(chunks: List[Bytes]) -> Result[Bytes, Error] {
  if chunks.is_empty() { return bytes.zero(0) }
  Ok(bytes.concat(chunks))
}

pure padded(raw: Bytes) -> Result[Bytes, Error] {
  let pad = (4 - raw.len() % 4) % 4
  if pad == 0 { return Ok(raw) }
  Ok(bytes.concat([raw, bytes.zero(pad)?]))
}

pure attr(kind: Int, data: Bytes) -> Result[Bytes, Error] {
  if NLA_HDRLEN + data.len() > 65535 {
    return Err(xerr.XnetError.Bounds(limit: 65531, received: data.len()))
  }
  let length = bytes.pack_le(NLA_HDRLEN + data.len(), 2)?
  let tag = bytes.pack_le(kind, 2)?
  padded(bytes.concat([length, tag, data]))
}

pure nest(kind: Int, inner: Bytes) -> Result[Bytes, Error] {
  attr(kind.bit_or(NLA_F_NESTED), inner)
}

pure str_attr(kind: Int, text: Str) -> Result[Bytes, Error] {
  let raw = bytes.from_text(text)
  let terminated = bytes.concat([raw, bytes.from_ints([0])?])
  attr(kind, terminated)
}

pure u32_attr(kind: Int, value: Int) -> Result[Bytes, Error] {
  attr(kind, bytes.pack_be(value, 4)?)
}

pure nl_message(
  message_type: Int,
  flags: Int,
  seq: Int,
  family: Int,
  res_id: Int,
  attributes: Bytes,
) -> Result[Bytes, Error] {
  let nfgen = bytes.concat([
    bytes.from_ints([family, NFNETLINK_V0])?,
    bytes.pack_be(res_id, 2)?,
  ])
  let payload = bytes.concat([nfgen, attributes])
  let length = NLMSG_HDRLEN + payload.len()
  if length > MAX_BATCH_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: length))
  }
  let header = bytes.concat([
    bytes.pack_le(length, 4)?,
    bytes.pack_le(message_type, 2)?,
    bytes.pack_le(flags, 2)?,
    bytes.pack_le(seq, 4)?,
    bytes.pack_le(0, 4)?,
  ])
  padded(bytes.concat([header, payload]))
}

pure expr(name: Str, data: Bytes) -> Result[Bytes, Error] {
  let name_attr = str_attr(NFTA_EXPR_NAME, name)?
  let data_attr = nest(NFTA_EXPR_DATA, data)?
  let body = bytes.concat([name_attr, data_attr])
  nest(NFTA_LIST_ELEM, body)
}

pure expr_meta(key: Int, dreg: Int) -> Result[Bytes, Error] {
  let key_attr = u32_attr(NFTA_META_KEY, key)?
  let dreg_attr = u32_attr(NFTA_META_DREG, dreg)?
  expr("meta", bytes.concat([key_attr, dreg_attr]))
}

pure expr_payload(dreg: Int, base: Int, offset: Int, length: Int) -> Result[Bytes, Error] {
  let dreg_attr = u32_attr(NFTA_PAYLOAD_DREG, dreg)?
  let base_attr = u32_attr(NFTA_PAYLOAD_BASE, base)?
  let offset_attr = u32_attr(NFTA_PAYLOAD_OFFSET, offset)?
  let len_attr = u32_attr(NFTA_PAYLOAD_LEN, length)?
  expr("payload", bytes.concat([dreg_attr, base_attr, offset_attr, len_attr]))
}

pure expr_cmp(sreg: Int, op: Int, value: Bytes) -> Result[Bytes, Error] {
  let sreg_attr = u32_attr(NFTA_CMP_SREG, sreg)?
  let op_attr = u32_attr(NFTA_CMP_OP, op)?
  let value_attr = attr(NFTA_DATA_VALUE, value)?
  let data_attr = nest(NFTA_CMP_DATA, value_attr)?
  expr("cmp", bytes.concat([sreg_attr, op_attr, data_attr]))
}

pure expr_immediate_verdict(verdict: Int) -> Result[Bytes, Error] {
  let dreg_attr = u32_attr(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)?
  let code_attr = u32_attr(NFTA_VERDICT_CODE, verdict)?
  let verdict_attr = nest(NFTA_DATA_VERDICT, code_attr)?
  let data_attr = nest(NFTA_IMMEDIATE_DATA, verdict_attr)?
  expr("immediate", bytes.concat([dreg_attr, data_attr]))
}

pure iifname_value(interface: Str) -> Result[Bytes, Error] {
  let raw = bytes.from_text(interface)
  if raw.len() > IFNAMSIZ {
    return Err(xerr.XnetError.Invalid(f"interface name {interface} is too long"))
  }
  Ok(bytes.concat([raw, bytes.zero(16 - raw.len())?]))
}

pure iifname_expressions(interface: Str, op: Int) -> Result[List[Bytes], Error] {
  let load = expr_meta(NFT_META_IIFNAME, NFT_REG_1)?
  let compare = expr_cmp(NFT_REG_1, op, iifname_value(interface)?)?
  Ok([load, compare])
}

pure nfproto_expressions(family: Int) -> Result[List[Bytes], Error] {
  let load = expr_meta(NFT_META_NFPROTO, NFT_REG_1)?
  let compare = expr_cmp(NFT_REG_1, NFT_CMP_EQ, bytes.from_ints([family])?)?
  Ok([load, compare])
}

pure l4proto_expressions(protocol: Int) -> Result[List[Bytes], Error] {
  let load = expr_meta(NFT_META_L4PROTO, NFT_REG_1)?
  let compare = expr_cmp(NFT_REG_1, NFT_CMP_EQ, bytes.from_ints([protocol])?)?
  Ok([load, compare])
}

pure source_expressions(selector: SourceSelector) -> Result[List[Bytes], Error] {
  if selector.address.len() == 0 { return Ok([]) }
  if selector.family == NFPROTO_IPV4 {
    let load = expr_payload(NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, 12, 4)?
    let compare = expr_cmp(NFT_REG_1, NFT_CMP_EQ, selector.address)?
    Ok([load, compare])
  } else {
    let load = expr_payload(NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, 8, 16)?
    let compare = expr_cmp(NFT_REG_1, NFT_CMP_EQ, selector.address)?
    Ok([load, compare])
  }
}

pure port_expressions(range: pol.PortRange) -> Result[List[Bytes], Error] {
  let load = expr_payload(NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2)?
  if range.first == range.last {
    let compare = expr_cmp(NFT_REG_1, NFT_CMP_EQ, bytes.pack_be(range.first, 2)?)?
    Ok([load, compare])
  } else {
    let low = expr_cmp(NFT_REG_1, NFT_CMP_GTE, bytes.pack_be(range.first, 2)?)?
    let high = expr_cmp(NFT_REG_1, NFT_CMP_LTE, bytes.pack_be(range.last, 2)?)?
    Ok([load, low, high])
  }
}

pure verdict_expression(action: pol.Action) -> Result[Bytes, Error] {
  if action == .Accept { return expr_immediate_verdict(NF_ACCEPT) }
  expr_immediate_verdict(NF_DROP)
}

pure wildcard_selector(family: Int) -> SourceSelector {
  SourceSelector(family: family, address: bytes.zero(0) ?? bytes.from_text(""))
}

pure source_selectors(sources: List[Str], devices: List[pol.DeviceAddress]) -> Result[List[SourceSelector], Error] {
  if "*" in sources {
    return Ok([wildcard_selector(NFPROTO_IPV4), wildcard_selector(NFPROTO_IPV6)])
  }
  var selectors: List[SourceSelector] = []
  var seen: Map[Bool] = {}
  for name in sources {
    for entry in devices {
      if entry.device == name and entry.active {
        let key4 = f"4:{entry.v4}"
        if !(key4 in seen) {
          seen[key4] = true
          selectors = [@selectors, SourceSelector(family: NFPROTO_IPV4, address: id.ipv4_bytes(entry.v4)?)]
        }
        let key6 = f"6:{entry.v6}"
        if !(key6 in seen) {
          seen[key6] = true
          selectors = [@selectors, SourceSelector(family: NFPROTO_IPV6, address: id.ipv6_bytes(entry.v6)?)]
        }
      }
    }
  }
  Ok(selectors)
}

pure protocol_port_variants(ports: List[pol.PortRange], protocol: Int) -> Result[List[List[Bytes]], Error] {
  if ports.is_empty() {
    return Ok([l4proto_expressions(protocol)?])
  }
  var variants: List[List[Bytes]] = []
  for range in ports {
    var combined = l4proto_expressions(protocol)?
    for expression in port_expressions(range)? {
      combined = [@combined, expression]
    }
    variants = [@variants, combined]
  }
  Ok(variants)
}

pure protocol_variants(rule: pol.Rule, family: Int) -> Result[List[List[Bytes]], Error] {
  if rule.protocol == .Icmp {
    let protocol = if family == NFPROTO_IPV4 { IPPROTO_ICMP } else { IPPROTO_ICMPV6 }
    return Ok([l4proto_expressions(protocol)?])
  }
  if rule.protocol == .Tcp { return protocol_port_variants(rule.ports, IPPROTO_TCP) }
  if rule.protocol == .Udp { return protocol_port_variants(rule.ports, IPPROTO_UDP) }
  if rule.ports.is_empty() { return Ok([[]]) }
  var variants: List[List[Bytes]] = []
  for protocol in [IPPROTO_TCP, IPPROTO_UDP] {
    for variant in protocol_port_variants(rule.ports, protocol)? {
      variants = [@variants, variant]
    }
  }
  Ok(variants)
}

pure rule_base_expressions(interface: Str, selector: SourceSelector) -> Result[List[Bytes], Error] {
  var expressions: List[Bytes] = []
  for expression in iifname_expressions(interface, NFT_CMP_EQ)? {
    expressions = [@expressions, expression]
  }
  for expression in nfproto_expressions(selector.family)? {
    expressions = [@expressions, expression]
  }
  for expression in source_expressions(selector)? {
    expressions = [@expressions, expression]
  }
  Ok(expressions)
}

pure rule_message(expressions: List[Bytes], seq: Int) -> Result[Bytes, Error] {
  let table_attr = str_attr(NFTA_RULE_TABLE, TABLE_NAME)?
  let chain_attr = str_attr(NFTA_RULE_CHAIN, CHAIN_NAME)?
  let expr_list = nest(NFTA_RULE_EXPRESSIONS, join(expressions)?)?
  let attrs = bytes.concat([table_attr, chain_attr, expr_list])
  nl_message(nft_message_type(NFT_MSG_NEWRULE), FLAGS_NEWRULE, seq, NFPROTO_INET, 0, attrs)
}

pure compile_rule_expression_sets(
  interface: Str,
  rule: pol.Rule,
  devices: List[pol.DeviceAddress],
) -> Result[List[List[Bytes]], Error] {
  let selectors = source_selectors(rule.sources, devices)?
  var sets: List[List[Bytes]] = []
  for selector in selectors {
    let base = rule_base_expressions(interface, selector)?
    for variant in protocol_variants(rule, selector.family)? {
      var expressions = base
      for expression in variant {
        expressions = [@expressions, expression]
      }
      expressions = [@expressions, verdict_expression(rule.action)?]
      sets = [@sets, expressions]
    }
  }
  Ok(sets)
}

pure guard_rule_message(interface: Str, seq: Int) -> Result[Bytes, Error] {
  var expressions: List[Bytes] = []
  for expression in iifname_expressions(interface, NFT_CMP_NEQ)? {
    expressions = [@expressions, expression]
  }
  expressions = [@expressions, expr_immediate_verdict(NF_ACCEPT)?]
  rule_message(expressions, seq)
}

pure table_message(subtype: Int, flags: Int, seq: Int) -> Result[Bytes, Error] {
  let attrs = str_attr(NFTA_TABLE_NAME, TABLE_NAME)?
  nl_message(nft_message_type(subtype), flags, seq, NFPROTO_INET, 0, attrs)
}

pure chain_message(seq: Int) -> Result[Bytes, Error] {
  let table_attr = str_attr(NFTA_CHAIN_TABLE, TABLE_NAME)?
  let name_attr = str_attr(NFTA_CHAIN_NAME, CHAIN_NAME)?
  let policy_attr = u32_attr(NFTA_CHAIN_POLICY, NF_DROP)?
  let type_attr = str_attr(NFTA_CHAIN_TYPE, "filter")?
  let hook_num = u32_attr(NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN)?
  let hook_priority = u32_attr(NFTA_HOOK_PRIORITY, 0)?
  let hook_attr = nest(NFTA_CHAIN_HOOK, bytes.concat([hook_num, hook_priority]))?
  let attrs = bytes.concat([table_attr, name_attr, policy_attr, type_attr, hook_attr])
  nl_message(nft_message_type(NFT_MSG_NEWCHAIN), FLAGS_NEWCHAIN, seq, NFPROTO_INET, 0, attrs)
}

pure batch_marker(subtype: Int, seq: Int) -> Result[Bytes, Error] {
  let empty = bytes.zero(0)?
  nl_message(subtype, FLAGS_BATCH, seq, NFPROTO_UNSPEC, NFNL_SUBSYS_NFTABLES, empty)
}

pure sentinel_message(seq: Int) -> Result[Bytes, Error] {
  let empty = bytes.zero(0)?
  nl_message(nft_message_type(NFT_MSG_GETGEN), FLAGS_GETGEN, seq, NFPROTO_UNSPEC, 0, empty)
}

pure append_chunk(state: EncodedBatch, chunk: Bytes) -> Result[EncodedBatch, Error] {
  let total = state.total + chunk.len()
  if total + BATCH_MARKER_BYTES > MAX_BATCH_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: total + BATCH_MARKER_BYTES))
  }
  var chunks = state.chunks
  chunks = [@chunks, chunk]
  Ok(EncodedBatch(chunks: chunks, total: total))
}

pure chunk_fits(state: EncodedBatch, chunk: Bytes) -> Bool {
  state.total + chunk.len() + BATCH_MARKER_BYTES <= MAX_BATCH_BYTES
}

pure finish_batch(state: EncodedBatch, seq: Int) -> Result[NetlinkBatch, Error] {
  let end = batch_marker(NFNL_MSG_BATCH_END, seq)?
  let total = state.total + end.len()
  if total > MAX_BATCH_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: total))
  }
  var chunks = state.chunks
  chunks = [@chunks, end]
  let sentinel_seq = seq + 1
  let sentinel = sentinel_message(sentinel_seq)?
  Ok(NetlinkBatch(
    batch: join(chunks)?,
    sentinel: sentinel,
    first_op_seq: FIRST_SEQ + 1,
    last_op_seq: seq - 1,
    sentinel_seq: sentinel_seq,
  ))
}

pure encode_rules_batches(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  delete_existing: Bool,
  strict_references: Bool,
) -> Result[List[NetlinkBatch], Error] {
  guard interface_ok(interface) else {
    return Err(xerr.XnetError.Invalid(f"invalid interface name {interface}"))
  }
  let rules = if strict_references {
    ingress_rules(policy, self_device, devices)?
  } else {
    ingress_rules_node(policy, self_device, devices)?
  }
  var self_active = false
  for entry in devices {
    if entry.device == self_device { self_active = entry.active }
  }
  let begin = batch_marker(NFNL_MSG_BATCH_BEGIN, FIRST_SEQ)?
  var state = EncodedBatch(chunks: [begin], total: begin.len())
  var seq = FIRST_SEQ + 1
  if delete_existing {
    state = append_chunk(state, table_message(NFT_MSG_DELTABLE, FLAGS_DELTABLE, seq)?)?
    seq += 1
  }
  state = append_chunk(state, table_message(NFT_MSG_NEWTABLE, FLAGS_NEWTABLE, seq)?)?
  seq += 1
  state = append_chunk(state, chain_message(seq)?)?
  seq += 1
  state = append_chunk(state, guard_rule_message(interface, seq)?)?
  seq += 1
  var batches: List[NetlinkBatch] = []
  if self_active {
    for rule in rules {
      for expressions in compile_rule_expression_sets(interface, rule, devices)? {
        let message = rule_message(expressions, seq)?
        if chunk_fits(state, message) {
          state = append_chunk(state, message)?
          seq += 1
        } else {
          batches = [@batches, finish_batch(state, seq)?]
          let next_begin = batch_marker(NFNL_MSG_BATCH_BEGIN, FIRST_SEQ)?
          seq = FIRST_SEQ + 1
          state = EncodedBatch(chunks: [next_begin], total: next_begin.len())
          let retried = rule_message(expressions, seq)?
          if !chunk_fits(state, retried) {
            return Err(xerr.XnetError.Bounds(
              limit: MAX_BATCH_BYTES,
              received: state.total + retried.len() + BATCH_MARKER_BYTES,
            ))
          }
          state = append_chunk(state, retried)?
          seq += 1
        }
      }
    }
  }
  batches = [@batches, finish_batch(state, seq)?]
  Ok(batches)
}

## Encodes the nftables operations that install the xnet table, refusing rule
## references to unknown devices.
export pure encode_apply_batches(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  delete_existing: Bool,
) -> Result[List[NetlinkBatch], Error] {
  encode_rules_batches(interface, self_device, policy, devices, delete_existing, true)
}

## Encodes the nftables operations for node-side application, where rules may
## name devices absent from the active set.
export pure encode_apply_batches_node(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  delete_existing: Bool,
) -> Result[List[NetlinkBatch], Error] {
  encode_rules_batches(interface, self_device, policy, devices, delete_existing, false)
}

pure single_batch(batches: List[NetlinkBatch]) -> Result[NetlinkBatch, Error] {
  if batches.len() == 1 { return Ok(batches[0]) }
  var total = 0
  for batch in batches { total += batch.batch.len() }
  Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: total))
}

## Encodes one nftables batch that installs the xnet table. Policies that
## fit in one atomic batch (up to MAX_BATCH_BYTES) are supported; use
## `encode_apply_batches` for larger policies, which segments them into
## ordered transactions.
export pure encode_apply_batch(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  delete_existing: Bool,
) -> Result[NetlinkBatch, Error] {
  single_batch(encode_apply_batches(interface, self_device, policy, devices, delete_existing)?)
}

## Encodes one node-side nftables batch; rules may name absent devices.
export pure encode_apply_batch_node(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  delete_existing: Bool,
) -> Result[NetlinkBatch, Error] {
  single_batch(encode_apply_batches_node(interface, self_device, policy, devices, delete_existing)?)
}

## Encodes the nftables batch that deletes the xnet table.
export pure encode_clear_batch() -> Result[NetlinkBatch, Error] {
  let begin = batch_marker(NFNL_MSG_BATCH_BEGIN, FIRST_SEQ)?
  let delete_seq = FIRST_SEQ + 1
  let delete = table_message(NFT_MSG_DELTABLE, FLAGS_DELTABLE, delete_seq)?
  let end_seq = FIRST_SEQ + 2
  let end = batch_marker(NFNL_MSG_BATCH_END, end_seq)?
  let sentinel_seq = FIRST_SEQ + 3
  let sentinel = sentinel_message(sentinel_seq)?
  let chunks = [begin, delete, end]
  Ok(NetlinkBatch(
    batch: join(chunks)?,
    sentinel: sentinel,
    first_op_seq: delete_seq,
    last_op_seq: delete_seq,
    sentinel_seq: sentinel_seq,
  ))
}

## Parses one netlink reply datagram against the batch's sequence range and
## socket port id, recording the first batch error and the generation sentinel.
export pure parse_replies(
  data: Bytes,
  port_id: Int,
  encoded: NetlinkBatch,
  initial: ReplyState,
) -> Result[ReplyState, Error] {
  var offset = 0
  var first_errno = initial.first_errno
  var sentinel_done = initial.sentinel_done
  var sentinel_errno = initial.sentinel_errno
  while offset < data.len() {
    if offset + NLMSG_HDRLEN > data.len() {
      if data.len() - offset <= 3 { break }
      return Err(xerr.XnetError.Unsupported("truncated netlink reply header"))
    }
    let length = bytes.unpack_le(data, 4, offset)?
    if length < NLMSG_HDRLEN {
      return Err(xerr.XnetError.Unsupported(f"invalid netlink reply length {length}"))
    }
    if offset + length > data.len() {
      return Err(xerr.XnetError.Unsupported("netlink reply message exceeds datagram"))
    }
    let kind = bytes.unpack_le(data, 2, offset + 4)?
    let seq = bytes.unpack_le(data, 4, offset + 8)?
    let pid = bytes.unpack_le(data, 4, offset + 12)?
    if pid != port_id {
      return Err(xerr.XnetError.Unsupported(f"netlink reply port id {pid} does not match socket {port_id}"))
    }
    if kind == NLMSG_ERROR_KIND {
      if length < NLMSG_HDRLEN + 4 {
        return Err(xerr.XnetError.Unsupported("short netlink error reply"))
      }
      let code = signed_i32(bytes.unpack_le(data, 4, offset + 16)?)
      if code > 0 {
        return Err(xerr.XnetError.Unsupported(f"invalid netlink error code {code}"))
      }
      if code < 0 {
        let errno = -code
        if seq == encoded.sentinel_seq {
          sentinel_errno = errno
        } else if seq >= encoded.first_op_seq - 1 and seq <= encoded.last_op_seq + 1 {
          if first_errno == 0 { first_errno = errno }
        } else {
          return Err(xerr.XnetError.Unsupported(f"unexpected netlink error sequence {seq}"))
        }
      }
    } else if seq == encoded.sentinel_seq and kind == nft_message_type(NFT_MSG_NEWGEN) {
      sentinel_done = true
    }
    offset += align4(length)
  }
  Ok(ReplyState(
    first_errno: first_errno,
    sentinel_done: sentinel_done,
    sentinel_errno: sentinel_errno,
  ))
}

proc exchange_batch(encoded: NetlinkBatch) -> Result[Int, Error] {
  let constants = linux.net_constants()
  let fd = linux.netlink_open(constants.NETLINK_NETFILTER)?
  defer unix.close_fd(fd)
  let port_id = linux.getsockname(fd)?.port
  linux.set_socket_timeout(fd, constants.SO_RCVTIMEO, REPLY_TIMEOUT_MS)?
  let wanted = encoded.batch.len() + 65536
  match linux.setsockopt_int(fd, constants.SOL_SOCKET, constants.SO_SNDBUFFORCE, wanted) {
    Ok(_) => {}
    Err(_) => { let _ = linux.setsockopt_int(fd, constants.SOL_SOCKET, constants.SO_SNDBUF, wanted)? }
  }
  match linux.setsockopt_int(fd, constants.SOL_SOCKET, constants.SO_RCVBUFFORCE, 1048576) {
    Ok(_) => {}
    Err(_) => { let _ = linux.setsockopt_int(fd, constants.SOL_SOCKET, constants.SO_RCVBUF, 1048576)? }
  }
  let kernel = {family: "netlink", address: "", port: 0, scope_id: 0}
  let sent = linux.sendto(fd, encoded.batch, kernel)?
  if sent != encoded.batch.len() {
    return Err(xerr.XnetError.Unsupported("short netlink batch send"))
  }
  let sent_control = linux.sendto(fd, encoded.sentinel, kernel)?
  if sent_control != encoded.sentinel.len() {
    return Err(xerr.XnetError.Unsupported("short netlink sentinel send"))
  }
  var state = ReplyState(first_errno: 0, sentinel_done: false, sentinel_errno: 0)
  while !state.sentinel_done {
    let reply = linux.recvfrom(fd, MAX_REPLY_BYTES)?
    if reply.flags.bit_and(constants.MSG_TRUNC) != 0 {
      return Err(xerr.XnetError.Unsupported("netlink reply was truncated"))
    }
    state = parse_replies(reply.data, port_id, encoded, state)?
  }
  if state.sentinel_errno != 0 {
    return Err(xerr.XnetError.Unsupported(f"nftables generation request failed with errno {state.sentinel_errno}"))
  }
  Ok(state.first_errno)
}

proc apply_batch_list(batches: List[NetlinkBatch]) -> Result[Int, Error] {
  for batch in batches {
    let errno = exchange_batch(batch)?
    if errno != 0 { return Ok(errno) }
  }
  Ok(0)
}

proc apply_mode(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
  strict_references: Bool,
) -> Result[Unit, Error] {
  let replace = if strict_references {
    encode_apply_batches(interface, self_device, policy, devices, true)?
  } else {
    encode_apply_batches_node(interface, self_device, policy, devices, true)?
  }
  match apply_batch_list(replace) {
    Ok(0) => Ok(())
    Ok(2) => {
      let create = if strict_references {
        encode_apply_batches(interface, self_device, policy, devices, false)?
      } else {
        encode_apply_batches_node(interface, self_device, policy, devices, false)?
      }
      match apply_batch_list(create) {
        Ok(0) => Ok(())
        Ok(errno) => Err(xerr.XnetError.Unsupported(f"nftables rejected the firewall batch with errno {errno}")),
        Err(failure) => Err(failure),
      }
    }
    Ok(errno) => Err(xerr.XnetError.Unsupported(f"nftables rejected the firewall batch with errno {errno}")),
    Err(failure) => Err(failure),
  }
}

## Installs the xnet ingress firewall on `interface` for `self_device`.
## Replaces an existing table atomically when the encoded rules fit one batch;
## larger policies apply ordered batches to a default-drop table, so a failure
## after the first batch leaves a more restrictive table. A missing table is
## created. Rule references to unknown devices are refused.
export proc apply(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
) -> Result[Unit, Error] {
  apply_mode(interface, self_device, policy, devices, true)
}

## Installs the xnet ingress firewall for a node agent: rules naming devices
## absent from the active set compile only their known active selectors, and
## absent-only rules emit no nftables rules while the default-drop policy is
## unchanged.
export proc apply_node(
  interface: Str,
  self_device: Str,
  policy: pol.Policy,
  devices: List[pol.DeviceAddress],
) -> Result[Unit, Error] {
  apply_mode(interface, self_device, policy, devices, false)
}

## Removes the xnet table if present; a missing table is success.
export proc clear() -> Result[Unit, Error] {
  let batch = encode_clear_batch()?
  match exchange_batch(batch) {
    Ok(0) => Ok(())
    Ok(2) => Ok(())
    Ok(errno) => Err(xerr.XnetError.Unsupported(f"nftables clear failed with errno {errno}")),
    Err(failure) => Err(failure),
  }
}
