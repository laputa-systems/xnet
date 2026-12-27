##! Durable SQLite device registry for the xnet controller.
##!
##! Every state change runs in one immediate transaction, bumps the monotonic
##! map generation, and either commits completely or rolls back. The database
##! enforces unique device names, unique mesh addresses, unique invitation ids,
##! bounded lease windows, one-use invitations and key uniqueness; reopening a
##! database restores the exact registry state.
##!
##! Device private keys never enter this store: only public keys, verified
##! WireGuard-key bindings, leases, policy and DNS/routing configuration.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as rtx
use sqlite

## Number of automatic mesh address pairs available to the controller.
export const ADDRESS_POOL_SIZE = 65534

## A device's bounded authority window, in milliseconds.
export type Lease = {device: Str, issued_ms: Int, expires_ms: Int}

## A registered device joined with its current lease record.
export type DeviceLease = {device: ctl.Device, lease: Lease}

type DeviceRow = {
  device: Str, control_key: Bytes, wg_key: Bytes, binding: Bytes,
  v4: Str, v6: Str, active: Int, revoked_at_ms: Int?,
}

type InvitationRow = {id: Str, issued_ms: Int, expires_ms: Int, used_by: Str?}

type JoinedRow = {
  device: Str, control_key: Bytes, wg_key: Bytes, binding: Bytes,
  v4: Str, v6: Str, active: Int, revoked_at_ms: Int?,
  lease_issued_ms: Int, lease_expires_ms: Int,
}

type AddressRow = {v4: Str, v6: Str}
type DeviceNameRow = {device: Str}
type WgKeyRow = {wg_key: Bytes}
type ClaimedRow = {id: Str}
type GenerationRow = {generation: Int, next_index: Int}
type PolicyRow = {ord: Int, rule_id: Str, protocol: Str, action: Str}
type NameRow = {name: Str}
type PortRow = {port_first: Int, port_last: Int}
type ZoneMetaRow = {name: Str}
type ZoneRecordRow = {name: Str, kind: Str, value: Str, ttl_s: Int}
type SplitRow = {ord: Int, suffix: Str}
type ServerRow = {address: Str, port: Int, family: Str}
type RouteRow = {prefix: Str, device: Str}

## Schema migrations for a registry database.
export proc migration_steps() -> List[List[Str]] {
  let lease = ctl.MAX_LEASE_MS
  let ttl = dnsx.MAX_TTL_S
  [[
    "CREATE TABLE epoch (id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL CHECK (generation >= 0), next_index INTEGER NOT NULL CHECK (next_index >= 1))",
    "INSERT INTO epoch (id, generation, next_index) VALUES (1, 0, 1)",
    "CREATE TABLE device (device TEXT PRIMARY KEY, control_key BLOB NOT NULL UNIQUE CHECK (length(control_key) = 32), wg_key BLOB NOT NULL UNIQUE CHECK (length(wg_key) = 32), binding BLOB NOT NULL CHECK (length(binding) = 64), v4 TEXT NOT NULL UNIQUE, v6 TEXT NOT NULL UNIQUE, active INTEGER NOT NULL CHECK (active IN (0, 1)), revoked_at_ms INTEGER, CHECK (control_key != wg_key), CHECK ((active = 0) = (revoked_at_ms IS NOT NULL)), CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= 0))",
    f"CREATE TABLE lease (device TEXT PRIMARY KEY REFERENCES device(device) ON DELETE CASCADE, issued_ms INTEGER NOT NULL CHECK (issued_ms >= 0), expires_ms INTEGER NOT NULL, CHECK (expires_ms > issued_ms), CHECK (expires_ms - issued_ms <= {lease}))",
    f"CREATE TABLE invitation (id TEXT PRIMARY KEY, issued_ms INTEGER NOT NULL CHECK (issued_ms >= 0), expires_ms INTEGER NOT NULL, used_by TEXT REFERENCES device(device), CHECK (expires_ms > issued_ms), CHECK (expires_ms - issued_ms <= {lease}))",
    "CREATE TABLE retired_key (wg_key BLOB PRIMARY KEY CHECK (length(wg_key) = 32), device TEXT NOT NULL REFERENCES device(device), retired_at_ms INTEGER NOT NULL CHECK (retired_at_ms >= 0))",
    "CREATE TABLE policy_rule (ord INTEGER PRIMARY KEY, rule_id TEXT NOT NULL UNIQUE, protocol TEXT NOT NULL CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp')), action TEXT NOT NULL CHECK (action IN ('accept', 'deny')))",
    "CREATE TABLE policy_source (ord INTEGER NOT NULL REFERENCES policy_rule(ord) ON DELETE CASCADE, position INTEGER NOT NULL, name TEXT NOT NULL, PRIMARY KEY (ord, position))",
    "CREATE TABLE policy_destination (ord INTEGER NOT NULL REFERENCES policy_rule(ord) ON DELETE CASCADE, position INTEGER NOT NULL, name TEXT NOT NULL, PRIMARY KEY (ord, position))",
    "CREATE TABLE policy_port (ord INTEGER NOT NULL REFERENCES policy_rule(ord) ON DELETE CASCADE, position INTEGER NOT NULL, port_first INTEGER NOT NULL CHECK (port_first >= 1), port_last INTEGER NOT NULL CHECK (port_last <= 65535), PRIMARY KEY (ord, position), CHECK (port_first <= port_last))",
    "CREATE TABLE dns_zone (id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL)",
    f"CREATE TABLE dns_record (position INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('A', 'AAAA', 'TXT')), value TEXT NOT NULL, ttl_s INTEGER NOT NULL CHECK (ttl_s >= 0 AND ttl_s <= {ttl}), UNIQUE (name, kind, value))",
    "CREATE TABLE split_rule (ord INTEGER PRIMARY KEY, suffix TEXT NOT NULL UNIQUE)",
    "CREATE TABLE split_server (rule_ord INTEGER NOT NULL REFERENCES split_rule(ord) ON DELETE CASCADE, position INTEGER NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535), family TEXT NOT NULL CHECK (family IN ('v4', 'v6')), PRIMARY KEY (rule_ord, position))",
    "CREATE TABLE subnet_route (ord INTEGER PRIMARY KEY, prefix TEXT NOT NULL UNIQUE, device TEXT NOT NULL)",
  ]]
}

## Applies pending registry migrations to `db`.
export proc migrate(db: SqliteDb) -> Result[Unit, Error] {
  sqlite.migrate(db, migration_steps())?
  Ok(())
}

## Opens a registry database at `path` and applies pending migrations.
export proc open(path: Path) -> Result[SqliteDb, Error] {
  let db = sqlite.open(path)?
  sqlite.migrate(db, migration_steps())?
  Ok(db)
}

pure to_device(row: DeviceRow) -> ctl.Device {
  ctl.Device(
    device: row.device, control_key: row.control_key, wg_key: row.wg_key,
    binding: row.binding, v4: row.v4, v6: row.v6, active: row.active != 0,
    revoked_at_ms: row.revoked_at_ms,
  )
}

pure joined_to_device_lease(row: JoinedRow) -> DeviceLease {
  DeviceLease(
    device: ctl.Device(
      device: row.device, control_key: row.control_key, wg_key: row.wg_key,
      binding: row.binding, v4: row.v4, v6: row.v6, active: row.active != 0,
      revoked_at_ms: row.revoked_at_ms,
    ),
    lease: Lease(device: row.device, issued_ms: row.lease_issued_ms, expires_ms: row.lease_expires_ms),
  )
}

pure to_invitation(row: InvitationRow) -> ctl.Invitation {
  ctl.Invitation(id: row.id, issued_ms: row.issued_ms, expires_ms: row.expires_ms, used_by: row.used_by)
}

pure v4_at(index: Int) -> Str {
  f"100.64.{index / 256}.{index % 256}"
}

pure hex_text(value: Int) -> Str {
  if value == 0 { return "0" }
  var rest = value
  var out = ""
  while rest > 0 {
    let digit = rest % 16
    out = "0123456789abcdef"[digit..digit + 1] + out
    rest = rest / 16
  }
  out
}

pure v6_at(index: Int) -> Str {
  f"fd00::{hex_text(index)}"
}

## The automatic IPv4 address for a pool index.
export pure address_v4(index: Int) -> Result[Str, Error] {
  if index < 1 or index > ADDRESS_POOL_SIZE {
    return Err(xerr.XnetError.Bounds(limit: ADDRESS_POOL_SIZE, received: index))
  }
  Ok(v4_at(index))
}

## The automatic IPv6 address for a pool index.
export pure address_v6(index: Int) -> Result[Str, Error] {
  if index < 1 or index > ADDRESS_POOL_SIZE {
    return Err(xerr.XnetError.Bounds(limit: ADDRESS_POOL_SIZE, received: index))
  }
  Ok(v6_at(index))
}

proc bump_generation(db: SqliteDb) -> Result[Unit, Error] {
  let changed = db.execute("UPDATE epoch SET generation = generation + 1 WHERE id = 1")?
  if changed != 1 { return Err(xerr.XnetError.Invalid("registry epoch row is missing")) }
  Ok(())
}

proc load_device(db: SqliteDb, name: Str) -> Result[ctl.Device?, Error] {
  let rows = sqlite.rows(
    db,
    "SELECT device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms FROM device WHERE device = ?",
    [name],
  )?.require(List[DeviceRow])?
  if rows.len() == 0 { return Ok(null) }
  Ok(to_device(rows[0]))
}

proc load_lease(db: SqliteDb, name: Str) -> Result[Lease?, Error] {
  let rows = sqlite.rows(
    db, "SELECT device, issued_ms, expires_ms FROM lease WHERE device = ?", [name],
  )?.require(List[Lease])?
  if rows.len() == 0 { return Ok(null) }
  Ok(rows[0])
}

proc protocol_text(protocol: pol.Protocol) -> Str {
  if protocol == .All { return "any" }
  if protocol == .Tcp { return "tcp" }
  if protocol == .Udp { return "udp" }
  "icmp"
}

proc protocol_from_text(text: Str) -> Result[pol.Protocol, Error] {
  if text == "any" { return Ok(.All) }
  if text == "tcp" { return Ok(.Tcp) }
  if text == "udp" { return Ok(.Udp) }
  if text == "icmp" { return Ok(.Icmp) }
  Err(xerr.XnetError.Invalid(f"invalid protocol {text}"))
}

proc action_text(action: pol.Action) -> Str {
  if action == .Accept { return "accept" }
  "deny"
}

proc action_from_text(text: Str) -> Result[pol.Action, Error] {
  if text == "accept" { return Ok(.Accept) }
  if text == "deny" { return Ok(.Deny) }
  Err(xerr.XnetError.Invalid(f"invalid action {text}"))
}

proc kind_text(kind: dnsx.RecordKind) -> Str {
  if kind == .A { return "A" }
  if kind == .Aaaa { return "AAAA" }
  "TXT"
}

proc kind_from_text(text: Str) -> Result[dnsx.RecordKind, Error] {
  if text == "A" { return Ok(.A) }
  if text == "AAAA" { return Ok(.Aaaa) }
  if text == "TXT" { return Ok(.Txt) }
  Err(xerr.XnetError.Invalid(f"invalid record kind {text}"))
}

proc family_text(family: id.IpFamily) -> Str {
  if family == .V4 { return "v4" }
  "v6"
}

proc family_from_text(text: Str) -> Result[id.IpFamily, Error] {
  if text == "v4" { return Ok(.V4) }
  if text == "v6" { return Ok(.V6) }
  Err(xerr.XnetError.Invalid(f"invalid address family {text}"))
}

## Stores a new one-use invitation. The id must be fresh and the lifetime
## bounded by `MAX_LEASE_MS`.
export proc create_invitation(db: SqliteDb, invitation: ctl.Invitation) -> Result[Unit, Error] {
  if invitation.id.is_empty() or invitation.id.byte_len() > 64 {
    return Err(xerr.XnetError.Invalid("an invitation id has 1 through 64 bytes"))
  }
  if invitation.issued_ms < 0 {
    return Err(xerr.XnetError.Invalid("an invitation issue time is not negative"))
  }
  if invitation.expires_ms <= invitation.issued_ms {
    return Err(xerr.XnetError.Invalid("an invitation must expire after it is issued"))
  }
  if invitation.expires_ms - invitation.issued_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: invitation.expires_ms - invitation.issued_ms))
  }
  if invitation.used_by != null {
    return Err(xerr.XnetError.Invalid("a new invitation cannot be used"))
  }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let existing = sqlite.rows(db, "SELECT id FROM invitation WHERE id = ?", [invitation.id])?.require(List[ClaimedRow])?
  if existing.len() > 0 { return Err(xerr.XnetError.Denied(f"invitation {invitation.id} already exists")) }
  let _ = db.execute(
    "INSERT INTO invitation (id, issued_ms, expires_ms, used_by) VALUES (?, ?, ?, NULL)",
    [invitation.id, invitation.issued_ms, invitation.expires_ms],
  )?
  db.commit()?
  Ok(())
}

## Reads one invitation, or `null` when it does not exist.
export proc get_invitation(db: SqliteDb, id: Str) -> Result[ctl.Invitation?, Error] {
  let rows = sqlite.rows(
    db, "SELECT id, issued_ms, expires_ms, used_by FROM invitation WHERE id = ?", [id],
  )?.require(List[InvitationRow])?
  if rows.len() == 0 { return Ok(null) }
  Ok(to_invitation(rows[0]))
}

## Lists every invitation in id order.
export proc list_invitations(db: SqliteDb) -> Result[List[ctl.Invitation], Error] {
  let rows = sqlite.rows(
    db, "SELECT id, issued_ms, expires_ms, used_by FROM invitation ORDER BY id",
  )?.require(List[InvitationRow])?
  Ok([to_invitation(row) for row in rows])
}

## Consumes a live one-use invitation, allocates free mesh addresses when none
## are requested, records the device with its verified binding and lease, and
## bumps the map generation. Any refusal rolls the whole transaction back.
export proc enroll_device(
  db: SqliteDb,
  invitation_id: Str,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  now_ms: Int,
  lease_expires_ms: Int,
  requested_v4: Str? = null,
  requested_v6: Str? = null,
) -> Result[ctl.Enrollment, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("enrollment time is not negative")) }
  if lease_expires_ms <= now_ms {
    return Err(xerr.XnetError.Invalid("a lease must expire after it is issued"))
  }
  if lease_expires_ms - now_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: lease_expires_ms - now_ms))
  }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let inv_rows = sqlite.rows(
    db, "SELECT id, issued_ms, expires_ms, used_by FROM invitation WHERE id = ?", [invitation_id],
  )?.require(List[InvitationRow])?
  if inv_rows.len() == 0 { return Err(xerr.XnetError.Invalid(f"unknown invitation {invitation_id}")) }
  let invitation = to_invitation(inv_rows[0])
  if invitation.used_by != null { return Err(xerr.XnetError.Denied("invitation was already used")) }
  if now_ms >= invitation.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: invitation.expires_ms, now_ms: now_ms))
  }
  if !ctl.invitation_live(invitation, now_ms) {
    return Err(xerr.XnetError.Invalid("invitation issue time is too far in the future"))
  }

  let existing_rows = sqlite.rows(
    db,
    "SELECT device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms FROM device WHERE device = ?",
    [device],
  )?.require(List[DeviceRow])?
  if existing_rows.len() > 0 and existing_rows[0].active != 0 {
    return Err(xerr.XnetError.Denied(f"device {device} is already enrolled"))
  }
  if existing_rows.len() > 0 {
    let old = to_device(existing_rows[0])
    if wg_key == old.wg_key {
      return Err(xerr.XnetError.Invalid("re-enrollment reuses the revoked WireGuard key"))
    }
  }
  let retired = sqlite.rows(db, "SELECT wg_key FROM retired_key WHERE wg_key = ?", [wg_key])?.require(List[WgKeyRow])?
  if retired.len() > 0 {
    return Err(xerr.XnetError.Invalid("WireGuard key was retired by key rotation"))
  }
  let key_owner = sqlite.rows(
    db, "SELECT device FROM device WHERE device != ? AND (control_key = ? OR wg_key = ?)",
    [device, control_key, wg_key],
  )?.require(List[DeviceNameRow])?
  if key_owner.len() > 0 {
    return Err(xerr.XnetError.Denied(f"key is already registered to device {key_owner[0].device}"))
  }

  let address_rows = sqlite.rows(
    db, "SELECT v4, v6 FROM device WHERE device != ?", [device],
  )?.require(List[AddressRow])?
  var used_v4: Map[Bool] = {}
  var used_v6: Map[Bool] = {}
  for row in address_rows {
    used_v4[row.v4] = true
    used_v6[row.v6] = true
  }
  if requested_v4 != null {
    if !id.ipv4_ok(requested_v4) { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {requested_v4}")) }
    if requested_v4 in used_v4 {
      return Err(xerr.XnetError.Denied(f"IPv4 address {requested_v4} is already allocated"))
    }
  }
  if requested_v6 != null {
    if !id.ipv6_ok(requested_v6) { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {requested_v6}")) }
    if requested_v6 in used_v6 {
      return Err(xerr.XnetError.Denied(f"IPv6 address {requested_v6} is already allocated"))
    }
  }
  let epoch_rows = sqlite.rows(
    db, "SELECT generation, next_index FROM epoch WHERE id = 1",
  )?.require(List[GenerationRow])?
  if epoch_rows.len() != 1 { return Err(xerr.XnetError.Invalid("registry epoch row is missing")) }
  var next_index = epoch_rows[0].next_index
  var chosen_index = next_index
  let need_auto = requested_v4 == null or requested_v6 == null
  if need_auto {
    while chosen_index <= ADDRESS_POOL_SIZE {
      let candidate_v4 = v4_at(chosen_index)
      let candidate_v6 = v6_at(chosen_index)
      let v4_free = requested_v4 != null or candidate_v4 not in used_v4
      let v6_free = requested_v6 != null or candidate_v6 not in used_v6
      if v4_free and v6_free { break }
      chosen_index += 1
    }
    if chosen_index > ADDRESS_POOL_SIZE {
      return Err(xerr.XnetError.Bounds(limit: ADDRESS_POOL_SIZE, received: chosen_index))
    }
    next_index = chosen_index + 1
  }
  var chosen_v4 = ""
  var chosen_v6 = ""
  if requested_v4 != null { chosen_v4 = requested_v4 } else { chosen_v4 = v4_at(chosen_index) }
  if requested_v6 != null { chosen_v6 = requested_v6 } else { chosen_v6 = v6_at(chosen_index) }

  let candidate = ctl.Device(
    device: device, control_key: control_key, wg_key: wg_key, binding: binding,
    v4: chosen_v4, v6: chosen_v6, active: true, revoked_at_ms: null,
  )
  let enrollment = ctl.enroll(invitation, candidate, now_ms)?
  let enrolled = enrollment.device
  if existing_rows.len() > 0 {
    let old = to_device(existing_rows[0])
    let _ = db.execute(
      "INSERT INTO retired_key (wg_key, device, retired_at_ms) VALUES (?, ?, ?)",
      [old.wg_key, device, now_ms],
    )?
    let changed = db.execute(
      "UPDATE device SET control_key = ?, wg_key = ?, binding = ?, v4 = ?, v6 = ?, active = 1, revoked_at_ms = NULL WHERE device = ?",
      [enrolled.control_key, enrolled.wg_key, enrolled.binding, enrolled.v4, enrolled.v6, device],
    )?
    if changed != 1 { return Err(xerr.XnetError.Invalid(f"device {device} update failed")) }
  } else {
    let _ = db.execute(
      "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, 1, NULL)",
      [enrolled.device, enrolled.control_key, enrolled.wg_key, enrolled.binding, enrolled.v4, enrolled.v6],
    )?
  }
  let _ = db.execute("DELETE FROM lease WHERE device = ?", [device])?
  let _ = db.execute(
    "INSERT INTO lease (device, issued_ms, expires_ms) VALUES (?, ?, ?)",
    [device, now_ms, lease_expires_ms],
  )?
  let claimed = db.execute(
    "UPDATE invitation SET used_by = ? WHERE id = ? AND used_by IS NULL",
    [enrolled.device, invitation.id],
  )?
  if claimed != 1 { return Err(xerr.XnetError.Denied("invitation was already used")) }
  if need_auto {
    let _ = db.execute("UPDATE epoch SET next_index = ? WHERE id = 1", [next_index])?
  }
  bump_generation(db)?
  db.commit()?
  Ok(enrollment)
}

## Reads one device, active or revoked, or `null`.
export proc get_device(db: SqliteDb, name: Str) -> Result[ctl.Device?, Error] {
  let device = load_device(db, name)?
  Ok(device)
}

## Lists every device in name order, including revoked devices.
export proc list_devices(db: SqliteDb) -> Result[List[ctl.Device], Error] {
  let rows = sqlite.rows(
    db,
    "SELECT device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms FROM device ORDER BY device",
  )?.require(List[DeviceRow])?
  var devices: List[ctl.Device] = []
  for row in rows { devices = [@devices, to_device(row)] }
  Ok(devices)
}

## Reads one device's lease, or `null` when it has none.
export proc get_lease(db: SqliteDb, name: Str) -> Result[Lease?, Error] {
  let lease = load_lease(db, name)?
  Ok(lease)
}

## Lists every stored lease in device order.
export proc list_leases(db: SqliteDb) -> Result[List[Lease], Error] {
  sqlite.rows(
    db, "SELECT device, issued_ms, expires_ms FROM lease ORDER BY device",
  )?.require(List[Lease])
}

## Joins every device with its lease in device order.
export proc device_leases(db: SqliteDb) -> Result[List[DeviceLease], Error] {
  let rows = sqlite.rows(
    db,
    "SELECT d.device, d.control_key, d.wg_key, d.binding, d.v4, d.v6, d.active, d.revoked_at_ms, l.issued_ms AS lease_issued_ms, l.expires_ms AS lease_expires_ms FROM device d JOIN lease l ON l.device = d.device ORDER BY d.device",
  )?.require(List[JoinedRow])?
  var entries: List[DeviceLease] = []
  for row in rows { entries = [@entries, joined_to_device_lease(row)] }
  Ok(entries)
}

## Devices that are not revoked and whose lease is live at `now_ms`.
export proc active_devices(db: SqliteDb, now_ms: Int) -> Result[List[DeviceLease], Error] {
  let entries = device_leases(db)?
  var live: List[DeviceLease] = []
  for entry in entries {
    if entry.device.active and entry.device.revoked_at_ms == null and now_ms < entry.lease.expires_ms {
      live = [@live, entry]
    }
  }
  Ok(live)
}

## The current map generation/epoch.
export proc generation(db: SqliteDb) -> Result[Int, Error] {
  let rows = sqlite.rows(db, "SELECT generation, next_index FROM epoch WHERE id = 1")?.require(List[GenerationRow])?
  if rows.len() != 1 { return Err(xerr.XnetError.Invalid("registry epoch row is missing")) }
  Ok(rows[0].generation)
}

## Permanently revokes a device and bumps the map generation. Revoking an
## already revoked device keeps the first revocation time and generation.
export proc revoke_device(db: SqliteDb, name: Str, now_ms: Int) -> Result[ctl.Device, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("revocation time is not negative")) }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let existing = load_device(db, name)?
  guard let device = existing else { return Err(xerr.XnetError.Invalid(f"unknown device {name}")) }
  if !device.active or device.revoked_at_ms != null {
    db.commit()?
    return Ok(device)
  }
  let revoked = ctl.revoke(device, now_ms)
  let changed = db.execute(
    "UPDATE device SET active = 0, revoked_at_ms = ? WHERE device = ?",
    [now_ms, name],
  )?
  if changed != 1 { return Err(xerr.XnetError.Invalid(f"device {name} update failed")) }
  bump_generation(db)?
  db.commit()?
  Ok(revoked)
}

## Rotates both keys of an active device, refuses previously retired WireGuard
## keys and keys owned by another device, and bumps the map generation.
export proc rotate_device(
  db: SqliteDb,
  name: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  now_ms: Int,
) -> Result[ctl.Rotation, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("rotation time is not negative")) }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let existing = load_device(db, name)?
  guard let device = existing else { return Err(xerr.XnetError.Invalid(f"unknown device {name}")) }
  let rotation = ctl.rotate(device, control_key, wg_key, binding, now_ms)?
  let fresh = rotation.device
  let retired = sqlite.rows(db, "SELECT wg_key FROM retired_key WHERE wg_key = ?", [fresh.wg_key])?.require(List[WgKeyRow])?
  if retired.len() > 0 {
    return Err(xerr.XnetError.Invalid("rotated WireGuard key equals a retired key"))
  }
  let owner = sqlite.rows(
    db, "SELECT device FROM device WHERE device != ? AND (control_key = ? OR wg_key = ?)",
    [name, fresh.control_key, fresh.wg_key],
  )?.require(List[DeviceNameRow])?
  if owner.len() > 0 {
    return Err(xerr.XnetError.Denied(f"key is already registered to device {owner[0].device}"))
  }
  let _ = db.execute(
    "INSERT INTO retired_key (wg_key, device, retired_at_ms) VALUES (?, ?, ?)",
    [rotation.retired_wg_key, name, now_ms],
  )?
  let changed = db.execute(
    "UPDATE device SET control_key = ?, wg_key = ?, binding = ? WHERE device = ?",
    [fresh.control_key, fresh.wg_key, fresh.binding, name],
  )?
  if changed != 1 { return Err(xerr.XnetError.Invalid(f"device {name} update failed")) }
  bump_generation(db)?
  db.commit()?
  Ok(rotation)
}

## Renews an active device's lease before it expires and bumps the map
## generation. An expired lease cannot be renewed without new enrollment.
export proc renew_lease(db: SqliteDb, name: Str, now_ms: Int, expires_ms: Int) -> Result[Lease, Error] {
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("renewal time is not negative")) }
  if expires_ms <= now_ms {
    return Err(xerr.XnetError.Invalid("a lease must expire after it is issued"))
  }
  if expires_ms - now_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: expires_ms - now_ms))
  }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let existing = load_device(db, name)?
  guard let device = existing else { return Err(xerr.XnetError.Invalid(f"unknown device {name}")) }
  if !device.active or device.revoked_at_ms != null {
    return Err(xerr.XnetError.Denied("revoked device cannot renew its lease"))
  }
  let current = load_lease(db, name)?
  guard let lease = current else { return Err(xerr.XnetError.Invalid(f"device {name} has no lease")) }
  if now_ms >= lease.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: lease.expires_ms, now_ms: now_ms))
  }
  let _ = db.execute(
    "UPDATE lease SET issued_ms = ?, expires_ms = ? WHERE device = ?",
    [now_ms, expires_ms, name],
  )?
  bump_generation(db)?
  db.commit()?
  Ok(Lease(device: name, issued_ms: now_ms, expires_ms: expires_ms))
}

## Replaces the stored access policy in one transaction. The policy validates
## through `contracts/policy` before any row changes.
export proc set_policy(db: SqliteDb, policy: pol.Policy) -> Result[Unit, Error] {
  let _ = pol.validate_policy(policy)?
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let _ = db.execute("DELETE FROM policy_port")?
  let _ = db.execute("DELETE FROM policy_source")?
  let _ = db.execute("DELETE FROM policy_destination")?
  let _ = db.execute("DELETE FROM policy_rule")?
  var ord = 0
  for rule in policy.rules {
    let _ = db.execute(
      "INSERT INTO policy_rule (ord, rule_id, protocol, action) VALUES (?, ?, ?, ?)",
      [ord, rule.id, protocol_text(rule.protocol), action_text(rule.action)],
    )?
    var position = 0
    for name in rule.sources {
      let _ = db.execute(
        "INSERT INTO policy_source (ord, position, name) VALUES (?, ?, ?)", [ord, position, name],
      )?
      position += 1
    }
    position = 0
    for name in rule.destinations {
      let _ = db.execute(
        "INSERT INTO policy_destination (ord, position, name) VALUES (?, ?, ?)", [ord, position, name],
      )?
      position += 1
    }
    position = 0
    for port in rule.ports {
      let _ = db.execute(
        "INSERT INTO policy_port (ord, position, port_first, port_last) VALUES (?, ?, ?, ?)",
        [ord, position, port.first, port.last],
      )?
      position += 1
    }
    ord += 1
  }
  db.commit()?
  Ok(())
}

## Reads the stored access policy, preserving rule order and lists. Without a
## stored policy the result is an empty default-deny policy.
export proc get_policy(db: SqliteDb) -> Result[pol.Policy, Error] {
  let rule_rows = sqlite.rows(
    db, "SELECT ord, rule_id, protocol, action FROM policy_rule ORDER BY ord",
  )?.require(List[PolicyRow])?
  var rules: List[pol.Rule] = []
  for row in rule_rows {
    let source_rows = sqlite.rows(
      db, "SELECT name FROM policy_source WHERE ord = ? ORDER BY position", [row.ord],
    )?.require(List[NameRow])?
    let destination_rows = sqlite.rows(
      db, "SELECT name FROM policy_destination WHERE ord = ? ORDER BY position", [row.ord],
    )?.require(List[NameRow])?
    let port_rows = sqlite.rows(
      db, "SELECT port_first, port_last FROM policy_port WHERE ord = ? ORDER BY position", [row.ord],
    )?.require(List[PortRow])?
    var sources: List[Str] = []
    for source in source_rows { sources = [@sources, source.name] }
    var destinations: List[Str] = []
    for destination in destination_rows { destinations = [@destinations, destination.name] }
    var ports: List[pol.PortRange] = []
    for port in port_rows { ports = [@ports, pol.PortRange(first: port.port_first, last: port.port_last)] }
    rules = [@rules, pol.Rule(
      id: row.rule_id, sources: sources, destinations: destinations,
      protocol: protocol_from_text(row.protocol)?, ports: ports, action: action_from_text(row.action)?,
    )]
  }
  Ok(pol.Policy(rules: rules))
}

## Replaces the stored mesh DNS zone in one transaction, refusing any overlap
## with already stored split-DNS suffixes.
export proc set_zone(db: SqliteDb, zone: dnsx.Zone) -> Result[Unit, Error] {
  let checked = dnsx.validate_zone(zone)?
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let split = list_split_rules(db)?
  let _ = dnsx.validate_split(split, checked)?
  let _ = db.execute("DELETE FROM dns_record")?
  let _ = db.execute(
    "INSERT INTO dns_zone (id, name) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name",
    [checked.name],
  )?
  var position = 0
  for record in checked.records {
    let _ = db.execute(
      "INSERT INTO dns_record (position, name, kind, value, ttl_s) VALUES (?, ?, ?, ?, ?)",
      [position, record.name, kind_text(record.kind), record.value, record.ttl_s],
    )?
    position += 1
  }
  db.commit()?
  Ok(())
}

## Reads the stored mesh DNS zone, or `null` when none is configured.
export proc get_zone(db: SqliteDb) -> Result[dnsx.Zone?, Error] {
  let meta = sqlite.rows(db, "SELECT name FROM dns_zone WHERE id = 1")?.require(List[ZoneMetaRow])?
  if meta.len() == 0 { return Ok(null) }
  let rows = sqlite.rows(
    db, "SELECT name, kind, value, ttl_s FROM dns_record ORDER BY position",
  )?.require(List[ZoneRecordRow])?
  var records: List[dnsx.DnsRecord] = []
  for row in rows {
    let kind = kind_from_text(row.kind)?
    records = [@records, dnsx.DnsRecord(name: row.name, kind: kind, value: row.value, ttl_s: row.ttl_s)]
  }
  Ok(dnsx.validate_zone(dnsx.Zone(name: meta[0].name, records: records))?)
}

## Replaces stored split-DNS rules in one transaction. Rules must be valid and
## disjoint from each other and from the configured mesh zone.
export proc replace_split_rules(db: SqliteDb, rules: List[dnsx.SplitRule]) -> Result[Unit, Error] {
  for rule in rules { let _ = dnsx.validate_split_rule(rule)? }
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let stored = get_zone(db)?
  guard let zone = stored else {
    return Err(xerr.XnetError.Invalid("configure the mesh DNS zone before split-DNS rules"))
  }
  let _ = dnsx.validate_split(rules, zone)?
  let _ = db.execute("DELETE FROM split_server")?
  let _ = db.execute("DELETE FROM split_rule")?
  var ord = 0
  for rule in rules {
    let _ = db.execute("INSERT INTO split_rule (ord, suffix) VALUES (?, ?)", [ord, rule.suffix])?
    var position = 0
    for server in rule.servers {
      let _ = db.execute(
        "INSERT INTO split_server (rule_ord, position, address, port, family) VALUES (?, ?, ?, ?, ?)",
        [ord, position, server.address, server.port, family_text(server.family)],
      )?
      position += 1
    }
    ord += 1
  }
  db.commit()?
  Ok(())
}

## Lists stored split-DNS rules in their configured order.
export proc list_split_rules(db: SqliteDb) -> Result[List[dnsx.SplitRule], Error] {
  let rule_rows = sqlite.rows(db, "SELECT ord, suffix FROM split_rule ORDER BY ord")?.require(List[SplitRow])?
  var rules: List[dnsx.SplitRule] = []
  for row in rule_rows {
    let server_rows = sqlite.rows(
      db, "SELECT address, port, family FROM split_server WHERE rule_ord = ? ORDER BY position", [row.ord],
    )?.require(List[ServerRow])?
    var servers: List[dnsx.Server] = []
    for server in server_rows {
      let family = family_from_text(server.family)?
      servers = [@servers, dnsx.Server(address: server.address, port: server.port, family: family)]
    }
    rules = [@rules, dnsx.SplitRule(suffix: row.suffix, servers: servers)]
  }
  Ok(rules)
}

## Replaces stored subnet routes in one transaction, refusing overlap and any
## route containing a registered mesh device address.
export proc replace_routes(db: SqliteDb, routes: List[rtx.Route]) -> Result[Unit, Error] {
  db.begin(.Immediate)?
  defer {
    if db.in_transaction() ?? false { let _ = db.rollback() }
  }
  let devices = list_devices(db)?
  var addresses: List[Str] = []
  for device in devices { addresses = [@addresses, device.v4, device.v6] }
  let _ = rtx.validate_routes(routes, addresses)?
  let _ = db.execute("DELETE FROM subnet_route")?
  var ord = 0
  for route in routes {
    let _ = db.execute(
      "INSERT INTO subnet_route (ord, prefix, device) VALUES (?, ?, ?)",
      [ord, route.prefix, route.device],
    )?
    ord += 1
  }
  db.commit()?
  Ok(())
}

## Lists stored subnet routes in their configured order.
export proc list_routes(db: SqliteDb) -> Result[List[rtx.Route], Error] {
  let rows = sqlite.rows(
    db, "SELECT prefix, device FROM subnet_route ORDER BY ord",
  )?.require(List[RouteRow])?
  var out: List[rtx.Route] = []
  for row in rows { out = [@out, rtx.Route(prefix: row.prefix, device: row.device)] }
  Ok(out)
}
