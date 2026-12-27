##! Crash-test writer: runs durable registry transactions in a tight loop
##! until the test harness kills it with SIGKILL.
##!
##! Fixture invitations, enrollment proofs and the rotation proof come from a
##! JSON file the test writes from tests/store/fixtures.xsh, so this dev script
##! carries no duplicated fixture data.

use contracts.control as ctl
use contracts.identity as id
use json
use sqlite
use store.registry as reg
use time

type InviteEntry = {
  id: Str,
  issued_ms: Int,
  expires_ms: Int,
  nonce_b64: Str,
}

type EnrollEntry = {
  invitation_id: Str,
  device: Str,
  control_key_b64: Str,
  wg_key_b64: Str,
  binding_b64: Str,
  proof_b64: Str,
}

type RotationEntry = {
  old_control_key_b64: Str,
  new_control_key_b64: Str,
  new_wg_key_b64: Str,
  new_binding_b64: Str,
  proof_b64: Str,
}

type FixtureData = {
  controller: Str,
  ca_sha256_b64: Str,
  endpoint_address: Str,
  endpoint_port: Int,
  invitations: List[InviteEntry],
  enrollments: List[EnrollEntry],
  rotation: RotationEntry,
}

proc load_data(path_text: Str) -> Result[FixtureData, Error] {
  let raw = json.read(fp"{path_text}")?
  Ok(raw.require(FixtureData)?)
}

proc anchor_of(data: FixtureData) -> Result[ctl.TrustAnchor, Error] {
  let ca = id.key_from_text(data.ca_sha256_b64)?
  Ok(ctl.TrustAnchor(
    controller: data.controller, ca_sha256: ca,
    endpoint: ctl.Endpoint(address: data.endpoint_address, port: data.endpoint_port, family: .V4),
  ))
}

proc try_enroll(db: SqliteDb, entry: EnrollEntry, now_ms: Int) -> Result[Unit, Error] {
  let control_key = id.key_from_text(entry.control_key_b64)?
  let wg_key = id.key_from_text(entry.wg_key_b64)?
  let binding = entry.binding_b64.base64_decode()?
  let proof = entry.proof_b64.base64_decode()?
  let _ = reg.enroll_device(
    db, entry.invitation_id, entry.device, control_key, wg_key, binding, proof,
    now_ms, now_ms + 60000,
  )?
  Ok(())
}

proc try_rotate(db: SqliteDb, data: FixtureData, now_ms: Int) -> Result[Unit, Error] {
  let current = reg.get_device(db, "alpha")?
  guard let alpha = current else { return Ok(()) }
  let old_control = id.key_from_text(data.rotation.old_control_key_b64)?
  if alpha.control_key != old_control { return Ok(()) }
  let new_control = id.key_from_text(data.rotation.new_control_key_b64)?
  let new_wg = id.key_from_text(data.rotation.new_wg_key_b64)?
  let new_binding = data.rotation.new_binding_b64.base64_decode()?
  let proof = data.rotation.proof_b64.base64_decode()?
  let _ = reg.rotate_device(db, "alpha", new_control, new_wg, new_binding, proof, now_ms)?
  Ok(())
}

if args.len() < 3 {
  eprint "usage: xsh crash_writer.xsh DB_PATH FIXTURES_JSON READY_PATH"
  exit 2
}
let db = reg.open(fp"{args[0]}")?
let data = load_data(args[1])?
let anchor = anchor_of(data)?
fp"{args[2]}".write("ready\n")?
let names = ["alpha", "beta", "gamma"]
let initial_nonce = data.invitations[0].nonce_b64.base64_decode()?
var counter = 0
while true {
  counter += 1
  let now_ms = 5000 + counter
  let lease_expires = now_ms + 60000
  let extra = ctl.Invitation(
    id: f"extra-{counter}", issued_ms: 1000, expires_ms: 9000000, used_by: null,
    controller: anchor, nonce: initial_nonce,
  )
  let _ = try { reg.create_invitation(db, extra)? }
  let step = counter % 7
  if step == 0 or step == 1 or step == 5 {
    let target = names[counter % 3]
    let _ = try { reg.renew_lease(db, target, now_ms, lease_expires)? }
  }
  if step == 2 or step == 6 {
    let target = names[counter % 3]
    let _ = try { reg.revoke_device(db, target, now_ms)? }
  }
  if step == 3 {
    let entry = data.enrollments[counter % data.enrollments.len()]
    let _ = try { try_enroll(db, entry, now_ms)? }
  }
  if step == 4 {
    let target = names[counter % 3]
    let _ = try { reg.renew_lease(db, target, now_ms, lease_expires)? }
    if target == "alpha" {
      let _ = try { try_rotate(db, data, now_ms)? }
    }
  }
  let _ = try { time.sleep(1ms)? }
}
