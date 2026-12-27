##! Mesh DNS zones, split-DNS configuration and subnet routes derived from the
##! durable registry.
##!
##! Device records are derived from active, unrevoked devices whose leases are
##! live at `now_ms`; static records configured in the stored zone remain.
##! Names are canonicalized and scoped by `contracts/dns`; malformed or
##! overlapping configuration fails closed and is never sent to the system
##! resolver. Subnet routes are validated by `contracts/routes`, which refuses
##! overlaps, default routes, unknown owners and any route shadowing a mesh
##! device address.

use contracts.dns as dnsx
use contracts.error as xerr
use contracts.routes as rtx
use sqlite
use store.registry as reg

## Builds the mesh zone from the stored zone configuration and the devices that
## are active and leased at `now_ms`. Device names become `A` and `AAAA` records
## under the mesh zone with `ttl_s`.
export proc build_mesh_zone(db: SqliteDb, now_ms: Int, ttl_s: Int) -> Result[dnsx.Zone, Error] {
  guard now_ms >= 0 else { return Err(xerr.XnetError.Invalid("snapshot time is not negative")) }
  let stored = reg.get_zone(db)?
  guard let base = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let entries = reg.active_devices(db, now_ms)?
  var records: List[dnsx.DnsRecord] = base.records
  for entry in entries {
    let name = f"{entry.device.device}.{base.name}"
    records = [@records, dnsx.DnsRecord(name: name, kind: .A, value: entry.device.v4, ttl_s: ttl_s)]
    records = [@records, dnsx.DnsRecord(name: name, kind: .Aaaa, value: entry.device.v6, ttl_s: ttl_s)]
  }
  Ok(dnsx.validate_zone(dnsx.Zone(name: base.name, records: records))?)
}

## Looks up one mesh name in the built zone. The name is canonicalized by the
## contract; malformed names fail closed.
export proc lookup_mesh(
  db: SqliteDb,
  name: Str,
  kind: dnsx.RecordKind,
  now_ms: Int,
  ttl_s: Int,
) -> Result[List[dnsx.DnsRecord], Error] {
  let zone = build_mesh_zone(db, now_ms, ttl_s)?
  dnsx.lookup(zone, name, kind)
}

## Stores split-DNS rules after refusing overlaps with the mesh zone and
## between suffixes, and refusing servers that are not unicast hosts.
export proc set_split_rules(db: SqliteDb, rules: List[dnsx.SplitRule]) -> Result[Unit, Error] {
  let stored = reg.get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let _ = dnsx.validate_split(rules, zone)?
  reg.replace_split_rules(db, rules)
}

## Reads and revalidates the stored split-DNS configuration.
export proc split_config(db: SqliteDb) -> Result[List[dnsx.SplitRule], Error] {
  let stored = reg.get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let rules = reg.list_split_rules(db)?
  let _ = dnsx.validate_split(rules, zone)?
  Ok(rules)
}

## Resolves where a canonicalized name is sent: the mesh zone, the matching
## split server list, or the system resolver. Errors mean deny.
export proc scope_for(db: SqliteDb, name: Str) -> Result[dnsx.Scope, Error] {
  let stored = reg.get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let rules = split_config(db)?
  dnsx.scope(zone, rules, name)
}

## Stores subnet routes after refusing overlaps, default routes, unknown or
## revoked owners and any route that contains a registered mesh address.
export proc set_routes(db: SqliteDb, routes: List[rtx.Route]) -> Result[Unit, Error] {
  reg.replace_routes(db, routes)
}

## Reads and revalidates the stored subnet routes against current mesh
## addresses and active devices.
export proc route_config(db: SqliteDb) -> Result[List[rtx.Route], Error] {
  reg.route_config(db)
}
