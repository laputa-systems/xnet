##! DNS wire parsing, mesh resolution, split scoping and refusal behavior.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use dns.resolver as resolver

pure u16(data: Bytes, at: Int) -> Int {
  bytes.unpack_be(data, 2, at) ?? -1
}

pure query(id: Int, name: Str, qtype: Int, qclass: Int = 1, flags: Int = 256) -> Result[Bytes, Error] {
  var chunks: List[Bytes] = [
    bytes.pack_be(id, 2)?, bytes.pack_be(flags, 2)?, bytes.pack_be(1, 2)?, bytes.pack_be(0, 2)?,
    bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
  ]
  for label in name.split(".") {
    if label.is_empty() { continue }
    let raw = bytes.from_text(label)
    if raw.len() > 63 { return Err(xerr.XnetError.Invalid("label too long")) }
    chunks = [@chunks, bytes.from_ints([raw.len()])?, raw]
  }
  chunks = [@chunks, bytes.from_ints([0])?, bytes.pack_be(qtype, 2)?, bytes.pack_be(qclass, 2)?]
  bytes.concat(chunks)
}

pure question_end(data: Bytes) -> Int {
  var position = 12
  var done = false
  while !done {
    let length = data.byte_at(position) ?? 0
    if length == 0 {
      position += 1
      done = true
    } else {
      position += 1 + length
    }
  }
  position + 4
}

pure rcode(reply: Bytes) -> Int {
  u16(reply, 2).bit_and(15)
}

pure sample_zone() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.1", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00::1", ttl_s: 30),
    dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
  ])
}

pure sample_split() -> List[dnsx.SplitRule] {
  [dnsx.SplitRule(suffix: "corp.example", servers: [
    dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    dnsx.Server(address: "192.0.2.54", port: 5353, family: .V4),
  ])]
}

pure canonical_dns_refused(zone: dnsx.Zone, split: List[dnsx.SplitRule], answer: resolver.Answer) -> Bool {
  let _ = zone
  let _ = split
  guard let reply = answer.reply else { return false }
  answer.forward_to == null and rcode(reply) == resolver.RCODE_REFUSED
}

test parse_query_accepts_standard_wire_and_refuses_malformed {
  let built = query(4660, "Alpha.Mesh.Xnet", 1, 1)?
  let parsed = resolver.parse_query(built)?
  assert parsed.id == 4660 and parsed.flags == 256
  assert parsed.qdcount == 1 and parsed.name == "Alpha.Mesh.Xnet"
  assert parsed.qtype == 1 and parsed.qclass == 1
  assert parsed.question.len() == built.len() - 12
  assert resolver.parse_query(bytes.zero(0)?) is Err(_)
  assert resolver.parse_query(built.slice(0, built.len() - 1)) is Err(_)
  assert resolver.parse_query(bytes.concat([built, bytes.from_ints([0])?])) is Err(_)
  assert resolver.parse_query(bytes.zero(513)?) is Err(_)
  let response_flags = query(4660, "alpha.mesh.xnet", 1, 1, 32768)?
  assert resolver.parse_query(response_flags) is Err(_)
  let opcode = query(4660, "alpha.mesh.xnet", 1, 1, 8192)?
  assert resolver.parse_query(opcode) is Err(_)
  var two_questions = built.slice(0, 4)
  two_questions = bytes.concat([
    two_questions, bytes.pack_be(2, 2)?, built.slice(6),
  ])
  assert resolver.parse_query(two_questions) is Err(_)
  var extra_section = built.slice(0, 10)
  extra_section = bytes.concat([
    extra_section, bytes.pack_be(1, 2)?, built.slice(12),
  ])
  assert resolver.parse_query(extra_section) is Err(_)
  let pointer = bytes.concat([
    built.slice(0, 12), bytes.from_ints([192, 12])?, bytes.pack_be(1, 2)?, bytes.pack_be(1, 2)?,
  ])
  assert resolver.parse_query(pointer) is Err(_)
  let empty_name = bytes.concat([
    bytes.pack_be(0, 2)?, bytes.pack_be(256, 2)?, bytes.pack_be(1, 2)?, bytes.zero(6)?,
    bytes.from_ints([0])?, bytes.pack_be(1, 2)?, bytes.pack_be(1, 2)?,
  ])
  assert resolver.parse_query(empty_name) is Err(_)
}

test mesh_answers_nxdomain_nodata_and_mixed_case {
  let zone = sample_zone()
  let split = sample_split()
  let a_query = query(4660, "alpha.mesh.xnet", resolver.TYPE_A)?
  let a_answer = resolver.answer(a_query, zone, split, null)?
  guard let a_reply = a_answer.reply else { fail "missing A reply" }
  assert a_answer.forward_to == null
  assert u16(a_reply, 0) == 4660
  assert u16(a_reply, 2).bit_and(32768) != 0
  assert u16(a_reply, 2).bit_and(1024) != 0
  assert rcode(a_reply) == 0
  assert u16(a_reply, 6) == 1
  let qend = question_end(a_reply)
  assert u16(a_reply, qend + 2) == resolver.TYPE_A
  assert u16(a_reply, qend + 4) == resolver.CLASS_IN
  assert (bytes.unpack_be(a_reply, 4, qend + 6) ?? -1) == 30
  assert u16(a_reply, qend + 10) == 4
  assert a_reply.slice(qend + 12, 4) == id.ipv4_bytes("100.64.0.1")?
  assert a_reply.len() <= resolver.MAX_RESPONSE_BYTES

  let mixed = query(4661, "ALPHA.Mesh.XNET", resolver.TYPE_A)?
  let mixed_answer = resolver.answer(mixed, zone, split, null)?
  guard let mixed_reply = mixed_answer.reply else { fail "missing mixed reply" }
  assert rcode(mixed_reply) == 0 and u16(mixed_reply, 6) == 1
  let mixed_qend = question_end(mixed_reply)
  assert mixed_reply.slice(mixed_qend + 12, 4) == id.ipv4_bytes("100.64.0.1")?

  let aaaa_query = query(4662, "alpha.mesh.xnet", resolver.TYPE_AAAA)?
  let aaaa_answer = resolver.answer(aaaa_query, zone, split, null)?
  guard let aaaa_reply = aaaa_answer.reply else { fail "missing AAAA reply" }
  assert rcode(aaaa_reply) == 0 and u16(aaaa_reply, 6) == 1
  let aaaa_end = question_end(aaaa_reply)
  assert u16(aaaa_reply, aaaa_end + 2) == resolver.TYPE_AAAA
  assert u16(aaaa_reply, aaaa_end + 10) == 16
  assert aaaa_reply.slice(aaaa_end + 12, 16) == id.ipv6_bytes("fd00::1")?

  let txt_query = query(4663, "txt.mesh.xnet", resolver.TYPE_TXT)?
  let txt_answer = resolver.answer(txt_query, zone, split, null)?
  guard let txt_reply = txt_answer.reply else { fail "missing TXT reply" }
  assert rcode(txt_reply) == 0
  let txt_end = question_end(txt_reply)
  assert u16(txt_reply, txt_end + 2) == resolver.TYPE_TXT
  let txt_len = u16(txt_reply, txt_end + 10)
  assert txt_len == 6
  assert txt_reply.slice(txt_end + 12, 6).hex() == "0568656c6c6f"

  let missing = query(4664, "missing.mesh.xnet", resolver.TYPE_A)?
  let missing_answer = resolver.answer(missing, zone, split, null)?
  guard let missing_reply = missing_answer.reply else { fail "missing NXDOMAIN reply" }
  assert rcode(missing_reply) == resolver.RCODE_NXDOMAIN
  assert u16(missing_reply, 2).bit_and(1024) != 0
  assert u16(missing_reply, 6) == 0

  let nodata = query(4665, "txt.mesh.xnet", resolver.TYPE_A)?
  let nodata_answer = resolver.answer(nodata, zone, split, null)?
  guard let nodata_reply = nodata_answer.reply else { fail "missing NODATA reply" }
  assert rcode(nodata_reply) == 0 and u16(nodata_reply, 6) == 0
  assert u16(nodata_reply, 2).bit_and(1024) != 0

  let other_type = query(4666, "alpha.mesh.xnet", 15)?
  let other_answer = resolver.answer(other_type, zone, split, null)?
  guard let other_reply = other_answer.reply else { fail "missing other-type reply" }
  assert rcode(other_reply) == 0 and u16(other_reply, 6) == 0

  let bad_class = query(4667, "alpha.mesh.xnet", resolver.TYPE_A, 3)?
  let bad_class_answer = resolver.answer(bad_class, zone, split, null)?
  guard let class_reply = bad_class_answer.reply else { fail "missing class reply" }
  assert rcode(class_reply) == resolver.RCODE_REFUSED
  assert bad_class_answer.forward_to == null

  let malformed = bytes.concat([bytes.pack_be(77, 2)?, bytes.pack_be(256, 2)?, bytes.pack_be(1, 2)?, bytes.zero(6)?, bytes.from_ints([5, 97])?])
  let malformed_answer = resolver.answer(malformed, zone, split, null)?
  guard let formerr = malformed_answer.reply else { fail "missing FORMERR reply" }
  assert u16(formerr, 0) == 77 and rcode(formerr) == resolver.RCODE_FORMERR
  assert u16(formerr, 2).bit_and(32768) != 0
  assert malformed_answer.forward_to == null

  assert resolver.answer(bytes.zero(513)?, zone, split, null) is Err(_)
  assert resolver.answer(query(1, "alpha.mesh.xnet", 1)?, zone, split, null) is Ok(_)
}

test split_system_forwarding_and_overlap_refusal {
  let zone = sample_zone()
  let split = sample_split()
  let upstream = ctl.Endpoint(address: "192.0.2.99", port: 53, family: .V4)
  let split_query = query(5001, "db.corp.example", resolver.TYPE_A)?
  let split_answer = resolver.answer(split_query, zone, split, null)?
  assert split_answer.reply == null
  guard let target = split_answer.forward_to else { fail "missing split forward target" }
  assert target.address == "192.0.2.53" and target.port == 53 and target.family == .V4

  let boundary = query(5002, "notcorp.example", resolver.TYPE_A)?
  let system_answer = resolver.answer(boundary, zone, split, upstream)?
  assert system_answer.reply == null
  guard let system_target = system_answer.forward_to else { fail "missing system forward target" }
  assert system_target.address == "192.0.2.99" and system_target.port == 53

  let no_upstream = resolver.answer(boundary, zone, split, null)?
  guard let refused = no_upstream.reply else { fail "missing system REFUSED reply" }
  assert no_upstream.forward_to == null and rcode(refused) == resolver.RCODE_REFUSED

  let overlapping = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    dnsx.SplitRule(suffix: "sub.corp.example", servers: [dnsx.Server(address: "192.0.2.54", port: 53, family: .V4)]),
  ]
  let overlap_answer = resolver.answer(split_query, zone, overlapping, upstream)?
  guard let overlap_reply = overlap_answer.reply else { fail "missing overlap refusal" }
  assert overlap_answer.forward_to == null and rcode(overlap_reply) == resolver.RCODE_REFUSED

  let zone_overlap = [
    dnsx.SplitRule(suffix: "mesh.xnet", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
  ]
  let zone_overlap_answer = resolver.answer(query(5003, "alpha.mesh.xnet", 1)?, zone, zone_overlap, null)?
  guard let zone_reply = zone_overlap_answer.reply else { fail "missing zone overlap refusal" }
  assert rcode(zone_reply) == resolver.RCODE_REFUSED

  let bad_name = query(5004, "bad_name.mesh.xnet", resolver.TYPE_A)?
  let bad_name_answer = resolver.answer(bad_name, zone, split, upstream)?
  guard let bad_reply = bad_name_answer.reply else { fail "missing bad-name refusal" }
  assert bad_name_answer.forward_to == null and rcode(bad_reply) == resolver.RCODE_REFUSED
  assert canonical_dns_refused(zone, split, bad_name_answer)
}

test response_bounds_and_truncation {
  var records: List[dnsx.DnsRecord] = []
  for index in range(6) {
    let value = f"record-{index}-" + "x".repeat(180)?
    records = [@records, dnsx.DnsRecord(name: "big.mesh.xnet", kind: .Txt, value:, ttl_s: 30)]
  }
  let zone = dnsx.Zone(name: "mesh.xnet", records:)
  let query_bytes = query(6001, "big.mesh.xnet", resolver.TYPE_TXT)?
  let answer = resolver.answer(query_bytes, zone, [], null)?
  guard let reply = answer.reply else { fail "missing truncated reply" }
  assert reply.len() <= resolver.MAX_RESPONSE_BYTES
  assert u16(reply, 2).bit_and(512) != 0
  assert u16(reply, 6) < 6 and u16(reply, 6) > 0
}
