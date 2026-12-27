##! Mesh DNS zones, split-DNS configuration and subnet routes derived from the
##! durable registry.
##!
##! Device records are derived from active, unrevoked devices whose leases are
##! live at `now_ms`; static records configured in the stored zone remain.
##! Split-DNS suffixes are validated against the mesh zone and each other with
##! `contracts/dns`, and subnet routes with `contracts/routes`: overlap and any
##! route shadowing a registered mesh address are refused.

use contracts.dns as dnsx
use contracts.error as xerr
use contracts.routes as rtx
use sqlite
use store.registry as reg

## Builds the mesh zone from the stored zone configuration and the devices that
## are active and leased at `now_ms`. Device names become `A` and `AAAA` records
## under the mesh zone with `ttl_s`.
export proc build_mesh_zone(db: SqliteDb, now_ms: Int, ttl_s: Int) -> Result[dnsx.Zone, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("snapshot time is not negative")) }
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

## Looks up one mesh name in the built zone.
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
## between suffixes.
export proc set_split_rules(db: SqliteDb, rules: List[dnsx.SplitRule]) -> Result[Unit, Error] {
  let stored = reg.get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let _ = dnsx.validate_split(rules, zone)?
  reg.replace_split_rules(db, rules)?
  Ok(())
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

## Resolves where a canonical name is sent: the mesh zone, the matching split
## server list, or the system resolver.
export proc scope_for(db: SqliteDb, name: Str) -> Result[dnsx.Scope, Error] {
  let stored = reg.get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("mesh DNS zone is not configured"))
  }
  let rules = split_config(db)?
  dnsx.scope(zone, rules, name)
}

## Stores subnet routes after refusing overlaps and any route that contains a
## registered mesh device address.
export proc set_routes(db: SqliteDb, routes: List[rtx.Route]) -> Result[Unit, Error] {
  let devices = reg.list_devices(db)?
  var addresses: List[Str] = []
  for device in devices { addresses = [@addresses, device.v4, device.v6] }
  let _ = rtx.validate_routes(routes, addresses)?
  reg.replace_routes(db, routes)?
  Ok(())
}

## Reads and revalidates the stored subnet routes against current mesh
## addresses.
export proc route_config(db: SqliteDb) -> Result[List[rtx.Route], Error] {
  let devices = reg.list_devices(db)?
  var addresses: List[Str] = []
  for device in devices { addresses = [@addresses, device.v4, device.v6] }
  let routes = reg.list_routes(db)?
  let _ = rtx.validate_routes(routes, addresses)?
  Ok(routes)
}
