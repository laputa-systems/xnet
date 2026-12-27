##! Dev-only controller protocol client for N2 receipts.
##!
##! Uses src/control/client.xsh plus xnet-keytool to enroll, sync, rotate and
##! check node-side map application over real TLS sessions.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as wire
use control.client as client
use control.config as configx
use control.keys as keys
use fs
use json
use time

type DeviceState = {
  device: Str,
  control_seed: Str,
  control_public: Str,
  wg_private: Str,
  wg_public: Str,
}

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
  eprint "usage: xsh devclient.xsh enroll|sync|rotate|check-apply ..."
  exit 2
}

proc load_state(path_text: Str) -> Result[DeviceState, Error] {
  if path_text.is_empty() { return Err(xerr.XnetError.Invalid("--state is required")) }
  let raw = json.read(fp"{path_text}")?
  Ok(raw.require(DeviceState)?)
}

proc save_state(path_text: Str, state: DeviceState) -> Result[Unit, Error] {
  let path = fp"{path_text}"
  path.write_atomic(json.encode(state)?)?
  path.chmod(0o600)
}

proc read_bounded(path_text: Str, limit: Int) -> Result[Bytes, Error] {
  let path = fp"{path_text}"
  let meta = path.metadata()?
  if meta.kind != "file" { return Err(xerr.XnetError.Invalid(f"{path_text} is not a regular file")) }
  if meta.size < 0 or meta.size > limit { return Err(xerr.XnetError.Bounds(limit:, received: meta.size)) }
  path.read_bytes()
}

type LoadedController = {anchor: ctl.TrustAnchor, ca_file: Path}

proc load_controller(config_text: Str) -> Result[LoadedController, Error] {
  let config = configx.read_config(fp"{config_text}")?
  let anchor = configx.anchor(config)?
  Ok(LoadedController(anchor:, ca_file: fp"{config.ca_file}"))
}

proc load_map(map_text: Str) -> Result[ctl.PeerMap?, Error] {
  if map_text.is_empty() {
    let empty: ctl.PeerMap? = null
    return Ok(empty)
  }
  let path = fp"{map_text}"
  let kind = path.kind()?
  if kind == null {
    let empty: ctl.PeerMap? = null
    return Ok(empty)
  }
  let raw = read_bounded(map_text, wire.CONTROL_BYTES)?
  Ok(codecx.decode_map(raw)?)
}

proc save_map(map_text: Str, map: ctl.PeerMap) -> Result[Unit, Error] {
  if map_text.is_empty() { return Ok(()) }
  let path = fp"{map_text}"
  path.write_atomic(codecx.encode_map(map)?)?
  path.chmod(0o600)
}

proc apply_response(
  current: ctl.PeerMap?,
  response: client.MapResponse,
  now_ms: Int,
) -> Result[ctl.PeerMap?, Error] {
  if let update = response.update {
    Ok(ctl.apply(current, update, now_ms)?)
  } else {
    Ok(current)
  }
}

proc enroll_command(
  config_text: Str,
  invitation_path: Str,
  device: Str,
  state_path: Str,
  keytool_text: Str,
  tmp_text: Str,
  map_path: Str,
  snapshot_path: Str,
) -> Result[Unit, Error] {
  let loaded = load_controller(config_text)?
  let raw_invitation = read_bounded(invitation_path, wire.CONTROL_BYTES)?
  let invitation = codecx.decode_invitation(raw_invitation)?
  ctl.require_anchor(loaded.anchor, invitation.controller)?
  let keytool = fp"{keytool_text}"
  let tmp_dir = fp"{tmp_text}"
  let ed = keys.ed_keygen(keytool)?
  let wg = keys.wg_keygen(keytool)?
  let seed = id.key_from_text(ed.seed)?
  let control_public = id.key_from_text(ed.public)?
  let wg_public = id.key_from_text(wg.public)?
  let binding = client.sign(
    keytool, seed, ctl.binding_message(device, wg_public)?, tmp_dir,
  )?
  let proof = client.sign(
    keytool, seed,
    ctl.enroll_proof_message(invitation.id, invitation.nonce, device, control_public)?,
    tmp_dir,
  )?
  let snapshot = client.enroll(
    loaded.anchor, loaded.ca_file, keytool, invitation, device, seed, wg_public,
    binding, proof, tmp_dir,
  )?
  let state = DeviceState(
    device:, control_seed: ed.seed, control_public: ed.public,
    wg_private: wg.private, wg_public: wg.public,
  )
  save_state(state_path, state)?
  let now_ms = time.now()
  let map = ctl.apply(null, .Full(snapshot), now_ms)?
  save_map(map_path, map)?
  if !snapshot_path.is_empty() {
    let path = fp"{snapshot_path}"
    path.write_atomic(codecx.encode_snapshot(snapshot)?)?
    path.chmod(0o600)?
  }
  print f"enrolled device={device} generation={snapshot.generation} v4={snapshot.self.v4} v6={snapshot.self.v6} expires_ms={snapshot.expires_ms}"
  Ok(())
}

proc dump_payloads(out_dir: Str, payloads: client.Payloads) -> Result[Unit, Error] {
  let dir = fp"{out_dir}"
  dir.mkdir()?
  if let policy = payloads.policy {
    fp"{out_dir}/policy.json".write_atomic(json.encode(policy)?)?
  }
  if let zone = payloads.zone {
    fp"{out_dir}/zone.json".write_atomic(json.encode(zone)?)?
  }
  if let split = payloads.split {
    fp"{out_dir}/split.json".write_atomic(json.encode(split)?)?
  }
  if let routes = payloads.routes {
    fp"{out_dir}/routes.json".write_atomic(json.encode(routes)?)?
  }
  Ok(())
}

proc sync_command(
  config_text: Str,
  state_path: Str,
  keytool_text: Str,
  tmp_text: Str,
  map_path: Str,
  out_dir: Str,
  snapshot_path: Str,
  update_path: Str,
  has_generation_override: Int?,
  now_override: Int?,
) -> Result[Unit, Error] {
  let loaded = load_controller(config_text)?
  let state = load_state(state_path)?
  let keytool = fp"{keytool_text}"
  let tmp_dir = fp"{tmp_text}"
  let current = load_map(map_path)?
  let base_generation = if let map = current { map.generation } else { 0 }
  let requested_generation = if let given = has_generation_override { given } else { base_generation }
  let now_ms = if let given = now_override { given } else { time.now() }
  let seed = id.key_from_text(state.control_seed)?
  var response = client.fetch(
    loaded.anchor, loaded.ca_file, keytool, seed, state.device, requested_generation, tmp_dir,
  )?
  var retried = false
  var applied = apply_response(current, response, now_ms)
  if applied is Err(_) and requested_generation != 0 {
    match applied {
      Err(xerr.XnetError.Stale {..}) => {
        response = client.fetch(
          loaded.anchor, loaded.ca_file, keytool, seed, state.device, 0, tmp_dir,
        )?
        applied = apply_response(current, response, now_ms)
        retried = true
      }
      else => ()
    }
  }
  let next_map = applied?
  if let map = next_map { save_map(map_path, map)? }
  if !update_path.is_empty() {
    if let update = response.update {
      let path = fp"{update_path}"
      path.write_atomic(codecx.encode_map_update(update)?)?
      path.chmod(0o600)?
    }
  }
  let update_kind = if let update = response.update {
    match update {
      ctl.Full(snapshot) => {
        if !snapshot_path.is_empty() {
          let path = fp"{snapshot_path}"
          path.write_atomic(codecx.encode_snapshot(snapshot)?)?
          path.chmod(0o600)?
        }
        "snapshot"
      }
      ctl.Incremental(delta) => {
        let _ = delta
        "delta"
      }
    }
  } else {
    "up-to-date"
  }
  let generation = if let update = response.update {
    match update {
      ctl.Full(snapshot) => snapshot.generation
      ctl.Incremental(delta) => delta.generation
    }
  } else {
    if let map = next_map { map.generation } else { 0 }
  }
  var policy_rules = 0
  if let policy = response.payloads.policy { policy_rules = policy.rules.len() }
  var zone_name = "none"
  if let zone = response.payloads.zone { zone_name = zone.name }
  var split_rules = 0
  if let split = response.payloads.split { split_rules = split.len() }
  var route_count = 0
  if let routes = response.payloads.routes { route_count = routes.len() }
  var relay_name = "none"
  if let relay = response.relay { relay_name = relay.name }
  if !out_dir.is_empty() { dump_payloads(out_dir, response.payloads)? }
  let retried_text = if retried { "true" } else { "false" }
  var peers_count = -1
  var expires_ms = 0
  if let map = next_map {
    peers_count = map.peers.len()
    expires_ms = map.expires_ms
  }
  print f"sync device={state.device} update={update_kind} generation={generation} peers={peers_count} expires_ms={expires_ms} retried={retried_text} policy_rules={policy_rules} zone={zone_name} split_rules={split_rules} routes={route_count} relay={relay_name}"
  Ok(())
}

proc rotate_command(
  config_text: Str,
  state_path: Str,
  keytool_text: Str,
  tmp_text: Str,
  map_path: Str,
) -> Result[Unit, Error] {
  let loaded = load_controller(config_text)?
  let state = load_state(state_path)?
  let keytool = fp"{keytool_text}"
  let tmp_dir = fp"{tmp_text}"
  let old_seed = id.key_from_text(state.control_seed)?
  let old_control = id.key_from_text(state.control_public)?
  let old_wg = id.key_from_text(state.wg_public)?
  let fresh_ed = keys.ed_keygen(keytool)?
  let fresh_wg = keys.wg_keygen(keytool)?
  let new_seed = id.key_from_text(fresh_ed.seed)?
  let new_control = id.key_from_text(fresh_ed.public)?
  let new_wg = id.key_from_text(fresh_wg.public)?
  let new_binding = client.sign(
    keytool, new_seed, ctl.binding_message(state.device, new_wg)?, tmp_dir,
  )?
  let proof = client.sign(
    keytool, old_seed,
    ctl.rotation_message(state.device, old_control, old_wg, new_control, new_wg)?,
    tmp_dir,
  )?
  let snapshot = client.rotate(
    loaded.anchor, loaded.ca_file, keytool, old_seed, state.device,
    new_control, new_wg, new_binding, proof, tmp_dir,
  )?
  let fresh = DeviceState(
    device: state.device, control_seed: fresh_ed.seed, control_public: fresh_ed.public,
    wg_private: fresh_wg.private, wg_public: fresh_wg.public,
  )
  let current = load_map(map_path)?
  let map = ctl.apply(current, .Full(snapshot), time.now())?
  save_state(state_path, fresh)?
  save_map(map_path, map)?
  print f"rotated device={state.device} generation={snapshot.generation} v4={snapshot.self.v4} v6={snapshot.self.v6}"
  Ok(())
}

proc check_update_command(
  map_path: Str,
  update_path: Str,
  now_ms_text: Str,
) -> Result[Unit, Error] {
  let now_ms = now_ms_text.parse_int() ?? -1
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("--now-ms is required")) }
  let map_raw = read_bounded(map_path, wire.CONTROL_BYTES)?
  let map = codecx.decode_map(map_raw)?
  let update_raw = read_bounded(update_path, wire.CONTROL_BYTES)?
  let update = codecx.decode_map_update(update_raw)?
  match ctl.apply(map, update, now_ms) {
    Ok(next) => print f"apply ok generation={next.generation}"
    Err(failure) => {
      match failure {
        xerr.XnetError.Expired {..} => print "apply refused expired"
        xerr.XnetError.Stale {..} => print "apply refused stale"
        xerr.XnetError.Bounds {..} => print "apply refused bounds"
        xerr.XnetError.Invalid {..} => print "apply refused invalid"
        xerr.XnetError.Denied {..} => print "apply refused denied"
        else => print f"apply refused other {failure.message}"
      }
    }
  }
  Ok(())
}

proc check_apply_command(snapshot_path: Str, now_ms_text: Str) -> Result[Unit, Error] {
  let now_ms = now_ms_text.parse_int() ?? -1
  if now_ms < 0 { return Err(xerr.XnetError.Invalid("--now-ms is required")) }
  let raw = read_bounded(snapshot_path, wire.CONTROL_BYTES)?
  let snapshot = codecx.decode_snapshot(raw)?
  let outcome = ctl.apply(null, .Full(snapshot), now_ms)
  match outcome {
    Ok(map) => print f"apply ok generation={map.generation} expires_ms={map.expires_ms}"
    Err(failure) => {
      match failure {
        xerr.XnetError.Expired {..} => print "apply refused expired"
        xerr.XnetError.Stale {..} => print "apply refused stale"
        xerr.XnetError.Bounds {..} => print "apply refused bounds"
        xerr.XnetError.Invalid {..} => print "apply refused invalid"
        xerr.XnetError.Denied {..} => print "apply refused denied"
        else => print f"apply refused other {failure.message}"
      }
    }
  }
  Ok(())
}

var command = ""
var config_text = ""
var invitation_path = ""
var device = ""
var state_path = ""
var keytool_text = ""
var tmp_text = ""
var map_path = ""
var out_dir = ""
var snapshot_path = ""
var update_path = ""
var has_generation: Int? = null
var now_override: Int? = null
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "enroll" or argument == "sync" or argument == "rotate" or argument == "check-apply"
    or argument == "check-update" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--config" or argument == "--invitation" or argument == "--device"
    or argument == "--state" or argument == "--keytool" or argument == "--tmp-dir" or argument == "--map"
    or argument == "--out-dir" or argument == "--snapshot" or argument == "--update"
    or argument == "--has-generation" or argument == "--now-ms" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--config" { config_text = value }
    if argument == "--invitation" { invitation_path = value }
    if argument == "--device" { device = value }
    if argument == "--state" { state_path = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--tmp-dir" { tmp_text = value }
    if argument == "--map" { map_path = value }
    if argument == "--out-dir" { out_dir = value }
    if argument == "--snapshot" { snapshot_path = value }
    if argument == "--update" { update_path = value }
    if argument == "--has-generation" {
      let parsed = value.parse_int() ?? -1
      if parsed < 0 { usage() }
      has_generation = parsed
    }
    if argument == "--now-ms" {
      let parsed = value.parse_int() ?? -1
      if parsed < 0 { usage() }
      now_override = parsed
    }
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
  "enroll" => enroll_command(
    config_text, invitation_path, device, state_path, keytool_text, tmp_text, map_path, snapshot_path,
  )
  "sync" => sync_command(
    config_text, state_path, keytool_text, tmp_text, map_path, out_dir, snapshot_path,
    update_path, has_generation, now_override,
  )
  "rotate" => rotate_command(config_text, state_path, keytool_text, tmp_text, map_path)
  "check-apply" => check_apply_command(snapshot_path, f"{now_override ?? -1}")
  "check-update" => check_update_command(map_path, update_path, f"{now_override ?? -1}")
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => ()
  Err(failure) => {
    eprint f"devclient {command} failed: {error_text(failure)}"
    exit 1
  }
}
