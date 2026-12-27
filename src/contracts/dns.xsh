##! Mesh-scoped private DNS records and split-DNS scoping.
##!
##! Names are compared case-insensitively and canonicalized before scoping, so a
##! mixed-case or trailing-dot query for a mesh name still resolves in the mesh
##! zone. Mesh names resolve only from the mesh zone; split-DNS suffixes route
##! to explicit servers; every other well-formed name is left to the system
##! resolver. Malformed queries and overlapping suffixes are refused with an
##! error, which callers must treat as deny, never as "use the system resolver".
##! Mesh records point only at mesh addresses; overlapping or conflicting
##! suffixes are refused at configuration time.

use contracts.error as xerr
use contracts.identity as id

## Most records one mesh zone may hold.
export const MAX_RECORDS = 4096

## Longest DNS TTL accepted in a mesh zone, in seconds.
export const MAX_TTL_S = 86400

## Most split-DNS servers one suffix may list.
export const MAX_SERVERS = 8

## Most split-DNS rules one node may configure.
export const MAX_SPLIT = 64

## Record kinds served by the mesh zone.
export enum RecordKind: Str { A = "A", Aaaa = "AAAA", Txt = "TXT" }

## One resource record in the mesh zone. A and AAAA values are mesh addresses.
export type DnsRecord = {name: Str, kind: RecordKind, value: Str, ttl_s: Int}

## The private mesh zone.
export type Zone = {name: Str, records: List[DnsRecord]}

## One upstream DNS server for a split-DNS suffix.
export type Server = {address: Str, port: Int, family: id.IpFamily}

## A split-DNS suffix and the servers that answer for it.
export type SplitRule = {suffix: Str, servers: List[Server]}

## Where a name resolves: the mesh zone, one split-DNS server list, or the system resolver.
export enum Scope { MeshZone, SplitServers(List[Server]), System }

## Whether one DNS label is canonical lowercase.
export pure label_ok(label: Str) -> Bool {
  label.byte_len() >= 1 and label.byte_len() <= 63 and rx"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$".matches(label)
}

## Whether `name` is a canonical lowercase DNS name of at most 253 bytes.
export pure name_ok(name: Str) -> Bool {
  if name.is_empty() or name.byte_len() > 253 { return false }
  name.split(".") |> all(label_ok)
}

## Canonicalizes a query name: drops one trailing dot and lowercases, then
## requires canonical labels. A malformed name fails closed with an error.
export pure canonical_name(text: Str) -> Result[Str, Error] {
  var trimmed = text
  if text.ends_with(".") { trimmed = text[0..text.byte_len() - 1] }
  let lowered = trimmed.lower()
  guard name_ok(lowered) else { return Err(xerr.XnetError.Denied(f"invalid DNS name {text}")) }
  Ok(lowered)
}

## Whether canonical `name` equals canonical `zone` or lies beneath it.
export pure under(name: Str, zone: Str) -> Bool {
  name == zone or name.ends_with("." + zone)
}

## Checks one zone for canonical names, mesh record values and bounded size.
export pure validate_zone(zone: Zone) -> Result[Zone, Error] {
  guard name_ok(zone.name) else { return Err(xerr.XnetError.Invalid(f"invalid zone name {zone.name}")) }
  if zone.records.len() > MAX_RECORDS { return Err(xerr.XnetError.Bounds(limit: MAX_RECORDS, received: zone.records.len())) }
  var seen: Map[Bool] = {}
  for record in zone.records {
    guard name_ok(record.name) else { return Err(xerr.XnetError.Invalid(f"invalid record name {record.name}")) }
    if !under(record.name, zone.name) {
      return Err(xerr.XnetError.Denied(f"record {record.name} is outside zone {zone.name}"))
    }
    if record.ttl_s < 0 or record.ttl_s > MAX_TTL_S {
      return Err(xerr.XnetError.Bounds(limit: MAX_TTL_S, received: record.ttl_s))
    }
    match record.kind {
      A => {
        guard id.mesh_address_ok(.V4, record.value) and id.canonical_ipv4(record.value)? == record.value else {
          return Err(xerr.XnetError.Invalid(f"A value {record.value} is not a canonical mesh IPv4 address"))
        }
      }
      Aaaa => {
        guard id.mesh_address_ok(.V6, record.value) and id.canonical_ipv6(id.ipv6_bytes(record.value)?)? == record.value else {
          return Err(xerr.XnetError.Invalid(f"AAAA value {record.value} is not a canonical mesh IPv6 address"))
        }
      }
      Txt => { if record.value.byte_len() > 255 { return Err(xerr.XnetError.Bounds(limit: 255, received: record.value.byte_len())) } }
    }
    let key = f"{record.name}|{record_kind_text(record.kind)}|{record.value}"
    if key in seen { return Err(xerr.XnetError.Invalid(f"duplicate record {key}")) }
    seen[key] = true
  }
  Ok(zone)
}

pure record_kind_text(kind: RecordKind) -> Str {
  match kind {
    A => "A"
    Aaaa => "AAAA"
    Txt => "TXT"
  }
}

## Looks up one canonicalized name and kind in the mesh zone.
export pure lookup(zone: Zone, name: Str, kind: RecordKind) -> Result[List[DnsRecord], Error] {
  let _ = validate_zone(zone)?
  let wanted = canonical_name(name)?
  Ok([record for record in zone.records if record.name == wanted and record.kind == kind])
}

## Checks one split-DNS rule.
export pure validate_split_rule(rule: SplitRule) -> Result[SplitRule, Error] {
  guard name_ok(rule.suffix) else { return Err(xerr.XnetError.Invalid(f"invalid split suffix {rule.suffix}")) }
  if rule.servers.is_empty() or rule.servers.len() > MAX_SERVERS {
    return Err(xerr.XnetError.Bounds(limit: MAX_SERVERS, received: rule.servers.len()))
  }
  for server in rule.servers {
    if !id.endpoint_ok(server.address, server.port, server.family) {
      return Err(xerr.XnetError.Invalid(f"invalid DNS server {server.address}:{server.port}"))
    }
  }
  Ok(rule)
}

## Checks split-DNS rules: bounded count, no suffix overlaps the mesh zone and
## no two suffixes contain one another.
export pure validate_split(rules: List[SplitRule], zone: Zone) -> Result[Unit, Error] {
  let _ = validate_zone(zone)?
  if rules.len() > MAX_SPLIT { return Err(xerr.XnetError.Bounds(limit: MAX_SPLIT, received: rules.len())) }
  var seen: List[Str] = []
  for rule in rules {
    let _ = validate_split_rule(rule)?
    if under(rule.suffix, zone.name) or under(zone.name, rule.suffix) {
      return Err(xerr.XnetError.Denied(f"split suffix {rule.suffix} overlaps mesh zone {zone.name}"))
    }
    for other in seen {
      if under(rule.suffix, other) or under(other, rule.suffix) {
        return Err(xerr.XnetError.Denied(f"split suffixes {other} and {rule.suffix} overlap"))
      }
    }
    seen = [@seen, rule.suffix]
  }
  Ok(())
}

## Decides where a lookup for `name` goes: the mesh zone, a split server list,
## or the system resolver. The query is canonicalized first (case-insensitive,
## optional trailing dot). Configuration errors, malformed names and overlapping
## rules are returned as errors and must be treated as deny: nothing in the mesh
## zone or a split suffix is ever sent to the system resolver.
export pure scope(zone: Zone, rules: List[SplitRule], name: Str) -> Result[Scope, Error] {
  let _ = validate_split(rules, zone)?
  let wanted = canonical_name(name)?
  if under(wanted, zone.name) { return Ok(.MeshZone) }
  for rule in rules {
    if under(wanted, rule.suffix) { return Ok(.SplitServers(rule.servers)) }
  }
  Ok(.System)
}
