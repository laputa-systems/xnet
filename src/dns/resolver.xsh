##! Bounded DNS wire codec and mesh/split resolver.
##!
##! Queries are parsed from at most 512 bytes with standard single-question
##! wire shape and no compression pointers in the question. Names resolve from
##! the mesh zone (A, AAAA, TXT) with authoritative answers, NXDOMAIN and
##! NODATA; split suffixes and system lookups return a forwarding directive,
##! and configuration or malformed-name errors are refused instead of leaking
##! to the system resolver.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id

## Largest UDP DNS query accepted.
export const MAX_QUERY_BYTES = 512

## Largest UDP DNS response produced.
export const MAX_RESPONSE_BYTES = 512

## DNS query type code for A records.
export const TYPE_A = 1

## DNS query type code for TXT records.
export const TYPE_TXT = 16

## DNS query type code for AAAA records.
export const TYPE_AAAA = 28

## DNS internet class.
export const CLASS_IN = 1

## DNS NOERROR response code.
export const RCODE_NOERROR = 0

## DNS FORMERR response code.
export const RCODE_FORMERR = 1

## DNS NXDOMAIN response code.
export const RCODE_NXDOMAIN = 3

## DNS REFUSED response code.
export const RCODE_REFUSED = 5

## One parsed DNS query.
export type Query = {
  id: Int,
  flags: Int,
  qdcount: Int,
  name: Str,
  qtype: Int,
  qclass: Int,
  question: Bytes,
}

## Resolver outcome: either a direct reply or an upstream forward target.
export type Answer = {reply: Bytes?, forward_to: ctl.Endpoint?}

type NamePart = {name: Str, next: Int}

## Parses one bounded DNS query. Compression pointers, extended labels, wrong
## question counts, trailing sections and oversized input are refused.
export pure parse_query(data: Bytes) -> Result[Query, Error] {
  if data.len() > MAX_QUERY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_QUERY_BYTES, received: data.len()))
  }
  if data.len() < 12 { return Err(xerr.XnetError.Invalid("DNS query is shorter than its header")) }
  let id = bytes.unpack_be(data, 2, 0)?
  let flags = bytes.unpack_be(data, 2, 2)?
  if flags.bit_and(32768) != 0 { return Err(xerr.XnetError.Invalid("DNS message is a response, not a query")) }
  if (flags / 2048).bit_and(15) != 0 { return Err(xerr.XnetError.Unsupported("DNS opcode is not a standard query")) }
  let qdcount = bytes.unpack_be(data, 2, 4)?
  if qdcount != 1 { return Err(xerr.XnetError.Invalid(f"DNS query has {qdcount} questions")) }
  if qdcount < 0 or qdcount > 1 { return Err(xerr.XnetError.Bounds(limit: 1, received: qdcount)) }
  let ancount = bytes.unpack_be(data, 2, 6)?
  let nscount = bytes.unpack_be(data, 2, 8)?
  let arcount = bytes.unpack_be(data, 2, 10)?
  if ancount != 0 or nscount != 0 or arcount != 0 {
    return Err(xerr.XnetError.Invalid("DNS query carries extra sections"))
  }
  let name_part = parse_name(data, 12)?
  let question_at = name_part.next
  if question_at + 4 > data.len() {
    return Err(xerr.XnetError.Invalid("DNS question is truncated"))
  }
  let qtype = bytes.unpack_be(data, 2, question_at)?
  let qclass = bytes.unpack_be(data, 2, question_at + 2)?
  let question_end = question_at + 4
  if question_end != data.len() {
    return Err(xerr.XnetError.Invalid("DNS query carries trailing bytes"))
  }
  Ok(Query(
    id:, flags:, qdcount:, name: name_part.name, qtype:, qclass:,
    question: data.slice(12, question_end - 12),
  ))
}

pure parse_name(data: Bytes, at: Int) -> Result[NamePart, Error] {
  var position = at
  var labels: List[Str] = []
  var total = 0
  var done = false
  while !done {
    if position >= data.len() { return Err(xerr.XnetError.Invalid("DNS name is truncated")) }
    let length = data.byte_at(position) ?? 0
    if length == 0 {
      position += 1
      done = true
    } else if length.bit_and(192) != 0 {
      return Err(xerr.XnetError.Invalid("DNS compression pointers are not allowed in questions"))
    } else {
      if length > 63 { return Err(xerr.XnetError.Bounds(limit: 63, received: length)) }
      let start = position + 1
      if start + length > data.len() { return Err(xerr.XnetError.Invalid("DNS label is truncated")) }
      let label = data.slice(start, length).utf8()?
      if label.is_empty() or "." in label {
        return Err(xerr.XnetError.Invalid("DNS label is malformed"))
      }
      if total > 0 { total += 1 }
      total += length
      if total > 253 { return Err(xerr.XnetError.Bounds(limit: 253, received: total)) }
      labels = [@labels, label]
      if labels.len() > 127 { return Err(xerr.XnetError.Bounds(limit: 127, received: labels.len())) }
      position = start + length
    }
  }
  if labels.is_empty() { return Err(xerr.XnetError.Invalid("DNS name is empty")) }
  var name = ""
  for label in labels {
    if !name.is_empty() { name = name + "." }
    name = name + label
  }
  Ok(NamePart(name:, next: position))
}

## Builds a minimal FORMERR response for `id`.
export pure formerr_response(id: Int) -> Result[Bytes, Error] {
  header(id, 32768.bit_or(RCODE_FORMERR), 0, 0, 0, 0)
}

pure header(
  id: Int,
  flags: Int,
  qdcount: Int,
  ancount: Int,
  nscount: Int,
  arcount: Int,
) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    bytes.pack_be(id, 2)?, bytes.pack_be(flags, 2)?, bytes.pack_be(qdcount, 2)?,
    bytes.pack_be(ancount, 2)?, bytes.pack_be(nscount, 2)?, bytes.pack_be(arcount, 2)?,
  ]))
}

pure rd_bit(query: Query) -> Int {
  query.flags.bit_and(256)
}

pure refused_response(query: Query) -> Result[Bytes, Error] {
  let flags = 32768.bit_or(rd_bit(query)).bit_or(RCODE_REFUSED)
  let head = header(query.id, flags, 1, 0, 0, 0)?
  Ok(bytes.concat([head, query.question]))
}

pure negative_response(query: Query, rcode: Int) -> Result[Bytes, Error] {
  let flags = 32768.bit_or(1024).bit_or(rd_bit(query)).bit_or(rcode)
  let head = header(query.id, flags, 1, 0, 0, 0)?
  Ok(bytes.concat([head, query.question]))
}

pure type_code(kind: dnsx.RecordKind) -> Int {
  match kind {
    dnsx.A => TYPE_A
    dnsx.Aaaa => TYPE_AAAA
    dnsx.Txt => TYPE_TXT
  }
}

pure record_rdata(record: dnsx.DnsRecord) -> Result[Bytes, Error] {
  match record.kind {
    dnsx.A => id.ipv4_bytes(record.value)
    dnsx.Aaaa => id.ipv6_bytes(record.value)
    dnsx.Txt => {
      let raw = bytes.from_text(record.value)
      if raw.len() > 255 { return Err(xerr.XnetError.Bounds(limit: 255, received: raw.len())) }
      Ok(bytes.concat([bytes.from_ints([raw.len()])?, raw]))
    }
  }
}

pure answer_records(
  query: Query,
  records: List[dnsx.DnsRecord],
  kind: dnsx.RecordKind,
) -> Result[Bytes, Error] {
  let base = 12 + query.question.len()
  var used = base
  var count = 0
  var truncated = false
  var chunks: List[Bytes] = []
  let code = type_code(kind)
  for record in records {
    let rdata = record_rdata(record)?
    let rr = bytes.concat([
      bytes.from_ints([192, 12])?, bytes.pack_be(code, 2)?, bytes.pack_be(CLASS_IN, 2)?,
      bytes.pack_be(record.ttl_s, 4)?, bytes.pack_be(rdata.len(), 2)?, rdata,
    ])
    if used + rr.len() > MAX_RESPONSE_BYTES {
      truncated = true
      break
    }
    chunks = [@chunks, rr]
    used += rr.len()
    count += 1
  }
  var flags = 32768.bit_or(1024).bit_or(rd_bit(query)).bit_or(RCODE_NOERROR)
  if truncated { flags = flags.bit_or(512) }
  let head = header(query.id, flags, 1, count, 0, 0)?
  Ok(bytes.concat([head, query.question] + chunks))
}

pure name_exists(zone: dnsx.Zone, canonical: Str) -> Result[Bool, Error] {
  if !(dnsx.lookup(zone, canonical, .A)?).is_empty() { return Ok(true) }
  if !(dnsx.lookup(zone, canonical, .Aaaa)?).is_empty() { return Ok(true) }
  if !(dnsx.lookup(zone, canonical, .Txt)?).is_empty() { return Ok(true) }
  Ok(false)
}

pure kind_for_type(qtype: Int) -> dnsx.RecordKind? {
  if qtype == TYPE_A { return .A }
  if qtype == TYPE_AAAA { return .Aaaa }
  if qtype == TYPE_TXT { return .Txt }
  null
}

## Resolves one DNS query against the mesh zone and split rules. Mesh names
## answer locally with authoritative records or negative responses; split
## suffixes and system lookups yield a forwarding endpoint, with a missing
## system upstream producing REFUSED. Malformed queries get FORMERR, wrong
## classes get REFUSED and configuration errors are denied.
export pure answer(
  query_bytes: Bytes,
  zone: dnsx.Zone,
  split: List[dnsx.SplitRule],
  upstream: ctl.Endpoint? = null,
) -> Result[Answer, Error] {
  if query_bytes.len() > MAX_QUERY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_QUERY_BYTES, received: query_bytes.len()))
  }
  let parsed = parse_query(query_bytes)
  let query = match parsed {
    Ok(found) => found
    Err(_) => {
      let id = if query_bytes.len() >= 2 { bytes.unpack_be(query_bytes, 2, 0) ?? 0 } else { 0 }
      let reply = formerr_response(id)?
      return Ok(Answer(reply: reply, forward_to: null))
    }
  }
  if query.qclass != CLASS_IN {
    let reply = refused_response(query)?
    return Ok(Answer(reply: reply, forward_to: null))
  }
  let scoped = dnsx.scope(zone, split, query.name)
  let scope = match scoped {
    Ok(found) => found
    Err(_) => {
      let reply = refused_response(query)?
      return Ok(Answer(reply: reply, forward_to: null))
    }
  }
  match scope {
    dnsx.MeshZone => {
      let canonical = dnsx.canonical_name(query.name)?
      let kind_opt = kind_for_type(query.qtype)
      if let kind = kind_opt {
        let records = dnsx.lookup(zone, canonical, kind)?
        if !records.is_empty() {
          let reply = answer_records(query, records, kind)?
          return Ok(Answer(reply: reply, forward_to: null))
        }
      }
      let exists = name_exists(zone, canonical)?
      let reply = if exists {
        negative_response(query, RCODE_NOERROR)?
      } else {
        negative_response(query, RCODE_NXDOMAIN)?
      }
      Ok(Answer(reply: reply, forward_to: null))
    }
    dnsx.SplitServers(servers) => {
      if servers.is_empty() { return Err(xerr.XnetError.Invalid("split rule has no servers")) }
      let first = servers[0]
      Ok(Answer(
        reply: null,
        forward_to: ctl.Endpoint(address: first.address, port: first.port, family: first.family),
      ))
    }
    dnsx.System => {
      if let target = upstream {
        Ok(Answer(reply: null, forward_to: target))
      } else {
        let reply = refused_response(query)?
        Ok(Answer(reply: reply, forward_to: null))
      }
    }
  }
}
