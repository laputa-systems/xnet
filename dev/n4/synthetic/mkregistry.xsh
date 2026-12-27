##! Dev-only N4 synthetic registry fixture builder.
##!
##! Creates a controller registry with enrolled host and subject devices using
##! runtime-generated keytool key material, and provides revoke/show helpers
##! for the N4 receipts.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.enroll as ctrl
use control.keys as keys
use fs
use random
use store.registry as reg
use time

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
  eprint "usage: xsh mkregistry.xsh setup --registry PATH --state DIR --keytool PATH [--devices LIST] [--leases LIST] [--now-ms N]"
  eprint "       xsh mkregistry.xsh revoke --registry PATH --device NAME [--now-ms N]"
  eprint "       xsh mkregistry.xsh show --registry PATH --device NAME"
  exit 2
}

proc parse_leases(text: Str) -> Result[Map[Int], Error] {
  var leases: Map[Int] = {}
  for part in text.split(",") {
    let trimmed = part.trim()
    if trimmed.is_empty() { continue }
    let eq = trimmed.find("=") ?? -1
    if eq <= 0 { return Err(xerr.XnetError.Invalid(f"invalid --leases entry {trimmed}")) }
    let name = trimmed[0..eq]
    let amount = trimmed[eq + 1..trimmed.byte_len()].parse_int() ?? -1
    if amount <= 0 { return Err(xerr.XnetError.Invalid(f"invalid lease for {name}")) }
    leases[name] = amount
  }
  Ok(leases)
}

proc parse_names(text: Str) -> Result[List[Str], Error] {
  var names: List[Str] = []
  for part in text.split(",") {
    let trimmed = part.trim()
    if trimmed.is_empty() { continue }
    guard id.name_ok(trimmed) else { return Err(xerr.XnetError.Invalid(f"invalid device name {trimmed}")) }
    names = [@names, trimmed]
  }
  guard !names.is_empty() else { return Err(xerr.XnetError.Invalid("no devices requested")) }
  Ok(names)
}

proc write_secret(path: Path, text: Str) -> Result[Unit, Error] {
  path.write_atomic(f"{text}\n")?
  path.chmod(0o600)?
  Ok(())
}

proc ensure_dir(path: Path) -> Result[Path, Error] {
  if path.kind()? == null { path.mkdir()? }
  path.chmod(0o700)?
  Ok(path)
}

proc setup_command(
  registry_text: Str,
  state_text: Str,
  keytool_text: Str,
  devices_text: Str,
  leases_text: Str,
  now_text: Str,
) -> Result[Unit, Error] {
  if registry_text.is_empty() { return Err(xerr.XnetError.Invalid("--registry is required")) }
  if state_text.is_empty() { return Err(xerr.XnetError.Invalid("--state is required")) }
  if keytool_text.is_empty() { return Err(xerr.XnetError.Invalid("--keytool is required")) }
  let now_ms = if now_text.is_empty() { time.now() } else { now_text.parse_int() ?? -1 }
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("invalid --now-ms")) }
  let devices = parse_names(if devices_text.is_empty() { "svc,alpha,beta" } else { devices_text })?
  let leases = parse_leases(leases_text)?
  let state_path = ensure_dir(fp"{state_text}")?
  let keys_path = ensure_dir(state_path / "keys")?
  let tmp_path = ensure_dir(state_path / "tmp")?
  let keytool = fp"{keytool_text}"
  let anchor = ctl.TrustAnchor(
    controller: "ctrl", ca_sha256: bytes.zero(32)?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
  )
  let db = reg.open(fp"{registry_text}")?
  for name in devices {
    let lease_ms = leases.get(name) ?? 600000
    let ed = keys.ed_keygen(keytool)?
    let wg = keys.wg_keygen(keytool)?
    let control_public = id.key_from_text(ed.public)?
    let wg_public = id.key_from_text(wg.public)?
    let binding = keys.sign(keytool, ed.seed, ctl.binding_message(name, wg_public)?, tmp_path)?
    let invitation_id = f"inv-{name}"
    let nonce = random.secure_bytes(16)?
    let invitation = ctrl.issue_invitation(db, invitation_id, now_ms, 60000, nonce, anchor)?
    let proof = keys.sign(
      keytool, ed.seed,
      ctl.enroll_proof_message(invitation.id, invitation.nonce, name, control_public)?,
      tmp_path,
    )?
    let enrolled = ctrl.enroll(
      db, invitation_id, name, control_public, wg_public, binding, proof,
      now_ms, now_ms + lease_ms,
    )?
    let seed_path = keys_path / f"{name}.ed_seed"
    write_secret(seed_path, ed.seed)?
    write_secret(keys_path / f"{name}.wg_private", wg.private)?
    write_secret(keys_path / f"{name}.wg_public", wg.public)?
    write_secret(keys_path / f"{name}.control_public", ed.public)?
    print f"device={name} seed={seed_path.display()} lease_expires_ms={now_ms + lease_ms} v4={enrolled.enrollment.device.v4} v6={enrolled.enrollment.device.v6}"
  }
  print f"setup ok devices={devices.len()} registry={registry_text} state={state_text}"
  Ok(())
}

proc revoke_command(registry_text: Str, device: Str, now_text: Str) -> Result[Unit, Error] {
  if registry_text.is_empty() { return Err(xerr.XnetError.Invalid("--registry is required")) }
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let now_ms = if now_text.is_empty() { time.now() } else { now_text.parse_int() ?? -1 }
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("invalid --now-ms")) }
  let db = reg.open(fp"{registry_text}")?
  let revoked = reg.revoke_device(db, device, now_ms)?
  let active_text = if revoked.active { "true" } else { "false" }
  print f"revoked device={revoked.device} revoked_at_ms={revoked.revoked_at_ms ?? -1} active={active_text} generation={reg.generation(db)?}"
  Ok(())
}

proc show_command(registry_text: Str, device: Str) -> Result[Unit, Error] {
  if registry_text.is_empty() { return Err(xerr.XnetError.Invalid("--registry is required")) }
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let db = reg.open(fp"{registry_text}")?
  let found = reg.get_device(db, device)?
  guard let entry = found else { return Err(xerr.XnetError.Invalid(f"unknown device {device}")) }
  let lease_found = reg.get_lease(db, device)?
  let active_text = if entry.active { "true" } else { "false" }
  let lease_text = if let lease = lease_found {
    f"lease_issued_ms={lease.issued_ms} lease_expires_ms={lease.expires_ms}"
  } else {
    "lease_issued_ms=-1 lease_expires_ms=-1"
  }
  print f"device={entry.device} active={active_text} revoked_at_ms={entry.revoked_at_ms ?? -1} {lease_text} generation={reg.generation(db)?} now_ms={time.now()}"
  Ok(())
}

var command = ""
var registry_text = ""
var state_text = ""
var keytool_text = ""
var devices_text = ""
var leases_text = ""
var now_text = ""
var device = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "setup" or argument == "revoke" or argument == "show" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--registry" or argument == "--state" or argument == "--keytool"
    or argument == "--devices" or argument == "--leases" or argument == "--now-ms"
    or argument == "--device" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--registry" { registry_text = value }
    if argument == "--state" { state_text = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--devices" { devices_text = value }
    if argument == "--leases" { leases_text = value }
    if argument == "--now-ms" { now_text = value }
    if argument == "--device" { device = value }
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() { usage() }

let outcome = match command {
  "setup" => setup_command(registry_text, state_text, keytool_text, devices_text, leases_text, now_text)
  "revoke" => revoke_command(registry_text, device, now_text)
  "show" => show_command(registry_text, device)
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => ()
  Err(failure) => {
    eprint f"mkregistry {command} failed: {error_text(failure)}"
    exit 1
  }
}
