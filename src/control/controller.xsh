##! Controller admin CLI: invitations, serve, revocation, status, policy,
##! DNS/split and subnet routes.
##!
##! Every subcommand loads and validates the controller config, opens the
##! durable registry and prints concise results without device secrets.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as rtx
use control.config as configx
use control.enroll as ctrl
use control.protocol as proto
use control.server as server
use fs
use json
use random
use sqlite
use store.registry as reg
use time

const MAX_JSON_BYTES = 4194304
const DEFAULT_INVITE_TTL_MS = 600000

proc error_text(failure: Error) -> Str {
  match failure {
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Bounds { limit, received } => f"bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"stale generation {generation}, current {current}"
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"expired at {deadline_ms} before {now_ms}"
    else => failure.message
  }
}

proc usage() {
  eprint "usage: xsh src/control/controller.xsh invite|serve|revoke|status|policy-set|dns-set|routes-set --config PATH ..."
  exit 2
}

proc parse_int_flag(text: Str, label: Str) -> Result[Int, Error] {
  let value = text.parse_int() ?? -1
  if value < 0 { return Err(xerr.XnetError.Invalid(f"invalid {label} {text}")) }
  Ok(value)
}

proc load_config_text(path_text: Str) -> Result[configx.ControllerConfig, Error] {
  if path_text.is_empty() { return Err(xerr.XnetError.Invalid("--config is required")) }
  configx.read_config(fp"{path_text}")
}

proc open_registry(config: configx.ControllerConfig) -> Result[SqliteDb, Error] {
  reg.open(fp"{config.state_db}")
}

proc read_json(path_text: Str, label: Str) -> Result[Any, Error] {
  if path_text.is_empty() { return Err(xerr.XnetError.Invalid(f"--{label} is required")) }
  let path = fp"{path_text}"
  let meta = path.metadata()?
  if meta.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"{label} {path_text} is a {meta.kind}, not a regular file"))
  }
  if meta.size < 0 or meta.size > MAX_JSON_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_JSON_BYTES, received: meta.size))
  }
  json.read(path)
}

proc write_private_file(path_text: Str, data: Bytes) -> Result[Unit, Error] {
  let out = fp"{path_text}"
  let temp = fs.temp_sibling(out)?
  defer { let _ = temp.remove() }
  fs.mknod(temp, "file", 0o600)?
  let file = fs.open_file(temp, writable: true, create: false)?
  defer { let _ = file.close() }
  file.write_at(0, data)?
  file.sync()?
  temp.rename(to: out, overwrite: true)?
  Ok(())
}

proc invite_command(
  config: configx.ControllerConfig,
  device: Str,
  ttl_ms: Int,
  name: Str,
  out_path: Str,
) -> Result[Unit, Error] {
  guard id.name_ok(device) else {
    return Err(xerr.XnetError.Invalid(f"invalid device name {device}"))
  }
  if out_path.is_empty() { return Err(xerr.XnetError.Invalid("--out is required")) }
  if ttl_ms <= 0 or ttl_ms > ctl.MAX_INVITE_MS {
    return Err(xerr.XnetError.Bounds(limit: ctl.MAX_INVITE_MS, received: ttl_ms))
  }
  let anchor = configx.anchor(config)?
  let db = open_registry(config)?
  var invitation_id = name
  if invitation_id.is_empty() {
    let token = random.secure_bytes(4)?.hex()
    invitation_id = f"inv-{token}"
  }
  let nonce = random.secure_bytes(16)?
  let now_ms = time.now()
  let invitation = ctrl.issue_invitation(db, invitation_id, now_ms, ttl_ms, nonce, anchor)?
  let encoded = codecx.encode_invitation(invitation)?
  write_private_file(out_path, encoded)?
  print f"invitation id={invitation.id} expires_ms={invitation.expires_ms}"
  Ok(())
}

proc serve_command(
  config: configx.ControllerConfig,
  stop_file: Str,
  ready_file: Str,
) -> Result[Unit, Error] {
  let stop: Str? = if stop_file.is_empty() { null } else { stop_file }
  let ready: Str? = if ready_file.is_empty() { null } else { ready_file }
  let options = server.ServeOptions(
    stop_file: stop, ready_file: ready, max_sessions: 0, max_lifetime_ms: 0, handle_signals: true,
  )
  server.serve_with(config, options)
}

proc revoke_command(
  config: configx.ControllerConfig,
  device: Str,
  now_ms: Int?,
) -> Result[Unit, Error] {
  let db = open_registry(config)?
  let at = if let given = now_ms { given } else { time.now() }
  let revoked = ctrl.revoke(db, device, at)?
  let generation = reg.generation(db)?
  print f"revoked device={revoked.device} revoked_at_ms={revoked.revoked_at_ms ?? 0} generation={generation}"
  Ok(())
}

proc status_command(config: configx.ControllerConfig) -> Result[Unit, Error] {
  let db = open_registry(config)?
  let generation = reg.generation(db)?
  print f"generation={generation}"
  let devices = reg.list_devices(db)?
  for entry in devices {
    let lease = reg.get_lease(db, entry.device)?
    let active_text = if entry.active { "true" } else { "false" }
    let lease_text = if let lease_row = lease {
      f"lease_issued_ms={lease_row.issued_ms} lease_expires_ms={lease_row.expires_ms}"
    } else {
      "lease_issued_ms=-1 lease_expires_ms=-1"
    }
    print f"device={entry.device} active={active_text} v4={entry.v4} v6={entry.v6} revoked_at_ms={entry.revoked_at_ms ?? -1} {lease_text}"
  }
  let invitations = reg.list_invitations(db)?
  print f"invitations={invitations.len()}"
  let policy = reg.get_policy(db)?
  print f"policy_rules={policy.rules.len()}"
  let zone = reg.get_zone(db)?
  if let stored = zone {
    let split = reg.list_split_rules(db)?
    print f"dns_zone={stored.name} dns_records={stored.records.len()} split_rules={split.len()}"
  } else {
    print "dns_zone=none split_rules=0"
  }
  let routes = reg.list_routes(db)?
  print f"routes={routes.len()}"
  Ok(())
}

proc policy_set_command(config: configx.ControllerConfig, path_text: Str) -> Result[Unit, Error] {
  let document = read_json(path_text, "policy")?
  let policy = document.require(pol.Policy)?
  let _ = pol.validate_policy(policy)?
  let db = open_registry(config)?
  let at = time.now()
  let context = server.payload_context(db, at)?
  let base = server.stored_payloads(db, context)?
  let _ = proto.check_payload_budget(
    policy, base.zone, base.split, base.routes, context.addresses, context.active_devices,
  )?
  reg.set_policy(db, policy)?
  print f"policy rules={policy.rules.len()} stored=true"
  Ok(())
}

proc dns_set_command(
  config: configx.ControllerConfig,
  zone_path: Str,
  split_path: Str,
) -> Result[Unit, Error] {
  let zone_doc = read_json(zone_path, "zone")?
  let zone = zone_doc.require(dnsx.Zone)?
  let _ = dnsx.validate_zone(zone)?
  let split_doc = read_json(split_path, "split")?
  let split = split_doc.require(List[dnsx.SplitRule])?
  let _ = dnsx.validate_split(split, zone)?
  let db = open_registry(config)?
  let at = time.now()
  let context = server.payload_context(db, at)?
  let base = server.stored_payloads(db, context)?
  let _ = proto.check_payload_budget(
    base.policy, zone, split, base.routes, context.addresses, context.active_devices,
  )?
  reg.replace_dns(db, zone, split)?
  print f"dns zone={zone.name} records={zone.records.len()} split_rules={split.len()}"
  Ok(())
}

proc routes_set_command(
  config: configx.ControllerConfig,
  path_text: Str,
  now_ms: Int?,
) -> Result[Unit, Error] {
  let document = read_json(path_text, "routes")?
  let routes = document.require(List[rtx.Route])?
  let db = open_registry(config)?
  let at = if let given = now_ms { given } else { time.now() }
  let context = server.payload_context(db, at)?
  let _ = rtx.validate_routes(routes, context.addresses, context.active_devices)?
  let base = server.stored_payloads(db, context)?
  let _ = proto.check_payload_budget(
    base.policy, base.zone, base.split, routes, context.addresses, context.active_devices,
  )?
  reg.replace_routes(db, routes)?
  print f"routes count={routes.len()} stored=true"
  Ok(())
}

var command = ""
var config_path = ""
var device = ""
var ttl_ms = DEFAULT_INVITE_TTL_MS
var name = ""
var out_path = ""
var now_ms: Int? = null
var policy_path = ""
var zone_path = ""
var split_path = ""
var routes_path = ""
var stop_file = ""
var ready_file = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--config" or argument == "--device" or argument == "--ttl-ms" or argument == "--name"
    or argument == "--out" or argument == "--now-ms" or argument == "--policy" or argument == "--zone"
    or argument == "--split" or argument == "--routes" or argument == "--stop-file"
    or argument == "--ready-file" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--config" { config_path = value }
    if argument == "--device" { device = value }
    if argument == "--ttl-ms" {
      let parsed = parse_int_flag(value, "ttl-ms")
      match parsed {
        Ok(number) => { ttl_ms = number }
        Err(failure) => {
          eprint f"{failure.message}"
          exit 2
        }
      }
    }
    if argument == "--name" { name = value }
    if argument == "--out" { out_path = value }
    if argument == "--now-ms" {
      let parsed = parse_int_flag(value, "now-ms")
      match parsed {
        Ok(number) => { now_ms = number }
        Err(failure) => {
          eprint f"{failure.message}"
          exit 2
        }
      }
    }
    if argument == "--policy" { policy_path = value }
    if argument == "--zone" { zone_path = value }
    if argument == "--split" { split_path = value }
    if argument == "--routes" { routes_path = value }
    if argument == "--stop-file" { stop_file = value }
    if argument == "--ready-file" { ready_file = value }
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else if command.is_empty() {
    command = argument
    arg_index += 1
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() or config_path.is_empty() { usage() }

let loaded = try { load_config_text(config_path)? }
let config = match loaded {
  Ok(checked) => checked
  Err(failure) => {
    eprint f"config error: {error_text(failure)}"
    exit 2
  }
}

let result = match command {
  "invite" => invite_command(config, device, ttl_ms, name, out_path)
  "serve" => serve_command(config, stop_file, ready_file)
  "revoke" => revoke_command(config, device, now_ms)
  "status" => status_command(config)
  "policy-set" => policy_set_command(config, policy_path)
  "dns-set" => dns_set_command(config, zone_path, split_path)
  "routes-set" => routes_set_command(config, routes_path, now_ms)
  else => {
    usage()
    Ok(())
  }
}
match result {
  Ok(_) => ()
  Err(failure) => {
    eprint f"{command} failed: {error_text(failure)}"
    exit 1
  }
}
