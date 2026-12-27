##! Registry crash safety: kill a child writer mid-transaction, reopen the
##! database, check SQLite integrity and registry invariants.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use fixtures
use fs
use json
use path
use process
use sqlite
use store.registry as reg
use time

type IntegrityRow = {integrity_check: Str}

type InviteJson = {id: Str, issued_ms: Int, expires_ms: Int, nonce_b64: Str}
type EnrollJson = {
  invitation_id: Str, device: Str, control_key_b64: Str, wg_key_b64: Str,
  binding_b64: Str, proof_b64: Str,
}
type RotationJson = {
  old_control_key_b64: Str, new_control_key_b64: Str, new_wg_key_b64: Str,
  new_binding_b64: Str, proof_b64: Str,
}
type FixtureJson = {
  controller: Str, ca_sha256_b64: Str, endpoint_address: Str, endpoint_port: Int,
  invitations: List[InviteJson], enrollments: List[EnrollJson], rotation: RotationJson,
}

proc write_fixtures(path: Path) -> Result[Unit, Error] {
  let slots = ["inv-1", "inv-2", "inv-3", "inv-4"]
  var invitations: List[InviteJson] = []
  var enrollments: List[EnrollJson] = []
  for which in slots {
    let entry = fixtures.invite(which)
    let invitation = fixtures.invitation(which, 1000, 9000000)
    invitations = [@invitations, InviteJson(
      id: invitation.id, issued_ms: invitation.issued_ms, expires_ms: invitation.expires_ms,
      nonce_b64: invitation.nonce.base64(),
    )]
    let material = fixtures.material(entry.vector)?
    enrollments = [@enrollments, EnrollJson(
      invitation_id: which, device: entry.device,
      control_key_b64: material.control_key.base64(),
      wg_key_b64: material.wg_key.base64(),
      binding_b64: material.binding.base64(),
      proof_b64: fixtures.proof(which)?.base64(),
    )]
  }
  let initial = fixtures.material("alpha")?
  let rotated = fixtures.material("alpha-rotated")?
  let anchor = fixtures.anchor()
  let data = FixtureJson(
    controller: anchor.controller, ca_sha256_b64: anchor.ca_sha256.base64(),
    endpoint_address: anchor.endpoint.address, endpoint_port: anchor.endpoint.port,
    invitations:, enrollments:,
    rotation: RotationJson(
      old_control_key_b64: initial.control_key.base64(),
      new_control_key_b64: rotated.control_key.base64(),
      new_wg_key_b64: rotated.wg_key.base64(),
      new_binding_b64: rotated.binding.base64(),
      proof_b64: fixtures.rotation("alpha-1")?.base64(),
    ),
  )
  path.write(json.encode(data)?)?
  Ok(())
}

proc seed_invitations(path: Path) -> Result[Unit, Error] {
  let db = reg.open(path)?
  let slots = ["inv-1", "inv-2", "inv-3", "inv-4"]
  for which in slots {
    let invitation = fixtures.invitation(which, 1000, 9000000)
    let _ = try { reg.create_invitation(db, invitation)? }
  }
  Ok(())
}

proc wait_gone(pid: Int) -> Result[Unit, Error] {
  var attempts = 0
  while attempts < 200 {
    let listed = process.list()?
    var alive = false
    for entry in listed {
      if entry.pid == pid and entry.status != "Z" and entry.status != "X" {
        alive = true
      }
    }
    if !alive { return Ok(()) }
    let _ = time.sleep(5ms)?
    attempts += 1
  }
  Err(xerr.XnetError.Denied(f"writer process {pid} did not exit"))
}

proc verify_database(path: Path) -> Result[Int, Error] {
  let db = reg.open(path)?
  let integrity = sqlite.rows(db, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
  if integrity.len() != 1 or integrity[0].integrity_check != "ok" {
    return Err(xerr.XnetError.Denied("registry integrity_check did not return ok"))
  }
  let foreign = sqlite.rows(db, "PRAGMA foreign_key_check")?
  if foreign.len() != 0 {
    return Err(xerr.XnetError.Denied("registry has foreign key violations"))
  }
  let devices = reg.list_devices(db)?
  let leases = reg.list_leases(db)?
  if leases.len() != devices.len() {
    return Err(xerr.XnetError.Denied("registry device and lease counts differ"))
  }
  var device_names: List[Str] = []
  for device in devices {
    let _ = ctl.validate_device(device)?
    device_names = [@device_names, device.device]
    let lease_opt = reg.get_lease(db, device.device)?
    guard let lease = lease_opt else {
      return Err(xerr.XnetError.Denied(f"device {device.device} has no lease"))
    }
    if lease.expires_ms <= lease.issued_ms or lease.expires_ms - lease.issued_ms > ctl.MAX_LEASE_MS {
      return Err(xerr.XnetError.Denied(f"device {device.device} lease bounds are invalid"))
    }
  }
  if device_names.len() != devices.len() {
    return Err(xerr.XnetError.Denied("duplicate device rows"))
  }
  let invitations = reg.list_invitations(db)?
  var used = 0
  for invitation in invitations {
    if let name = invitation.used_by {
      used += 1
      let owner = reg.get_device(db, name)?
      guard let device = owner else {
        return Err(xerr.XnetError.Denied(f"used invitation {invitation.id} names unknown device {name}"))
      }
      if device.device != name {
        return Err(xerr.XnetError.Denied("invitation device mismatch"))
      }
    }
  }
  let generation = reg.generation(db)?
  if generation < used {
    return Err(xerr.XnetError.Denied("generation is below the enrollment count"))
  }
  Ok(generation)
}

proc delay_for(round: Int) -> Duration {
  if round % 6 == 0 { return 20ms }
  if round % 6 == 1 { return 35ms }
  if round % 6 == 2 { return 50ms }
  if round % 6 == 3 { return 65ms }
  if round % 6 == 4 { return 80ms }
  95ms
}

proc wait_ready(path: Path) -> Result[Unit, Error] {
  var attempts = 0
  while attempts < 400 {
    let kind = path.kind()?
    if kind != null { return Ok(()) }
    let _ = time.sleep(5ms)?
    attempts += 1
  }
  Err(xerr.XnetError.Denied("writer did not become ready"))
}

test kill_child_writer_and_reopen_integrity { |ctx| {
  let writer = path.absolute(p"dev/n2/controller/crash_writer.xsh")?
  let src_abs = path.absolute(p"src")?
  let module_path = src_abs.display()
  let fixtures_path = fp"{ctx.temp_root}/fixtures.json"
  write_fixtures(fixtures_path)?
  var saw_progress = false
  var max_generation = 0
  var round = 0
  while round < 12 {
    let db_path = fp"{ctx.temp_root}/crash-{round}.db"
    seed_invitations(db_path)?
    let ready = fp"{ctx.temp_root}/ready-{round}"
    let log = fp"{ctx.temp_root}/writer-{round}.log"
    let command = process.command_argv(
      ctx.xsh_bin, [
        "xsh", writer.display(), db_path.display(), fixtures_path.display(), ready.display(),
      ],
      env: {XSH_MODULE_PATH: module_path}, stdout: log, stderr: log, stdout_append: true,
      stderr_append: true,
    )
    let child = process.spawn(command)?
    wait_ready(ready)?
    let _ = time.sleep(delay_for(round))?
    process.kill(child.pid, signal: "SIGKILL")?
    wait_gone(child.pid)?
    let generation = verify_database(db_path)?
    if generation > 0 { saw_progress = true }
    if generation > max_generation { max_generation = generation }
    round += 1
  }
  assert saw_progress and max_generation >= 1
  let final_path = fp"{ctx.temp_root}/crash-0.db"
  let generation = verify_database(final_path)?
  assert generation >= 0
  print f"crash rounds=12 max_generation={max_generation} final_generation={generation} integrity=ok"
}}
