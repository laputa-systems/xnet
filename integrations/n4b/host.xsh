##! N4-B opt-in session host over the N4-A pairing/framing layer and the real
##! pinned usr `agent-admit` / xd owner interfaces. Default-off: without
##! `--enable-n4b` it prints `N4-B disabled (default-off)` to stderr and exits
##! 2 without changing anything.
##!
##!   xsh integrations/n4b/host.xsh --enable-n4b --state DIR --registry DB
##!     --host-device NAME --host-seed-file FILE --keytool PATH
##!     --admit-script PATH --xd-root DIR --xsh-runtime PATH
##!     --listen 127.0.0.1:0 --ready-file FILE [--memory-max SIZE]
##!     [--crash-once] [--stop-file PATH] [--idle-ms N]
##!
##! Sessions live in `<state>/n4b/sessions/<id>.json` (0600, dirs 0700) with no
##! continuation ledger; the xd store is `<state>/n4b/xd/fleet.sqlite`, pairing
##! ticket state is `<state>/n4b/pairing/ticket-state.json`, the host-only
##! marker directory is `<state>/n4b/host/<id>/markers` (0700), and rollback
##! removes `<state>/n4b`. One session per state directory is supported: the
##! xd store holds one fixed root task, so a second PairRequest kind 1 is
##! refused with Error 8 `state already has a session` without consuming the
##! ticket. PairRequest kind 1 redeems one ticket and creates the session
##! record; SessionAttach authorizes the token and, while the session is not
##! Done, runs `owner.xsh drive` synchronously through usr `agent-admit`.
##! `owner.xsh init` also runs through `agent-admit` once with `--class bench
##! --name xnet-n4b-init-<hash>` (its identity is cached under
##! `<state>/n4b/xd/store-identity.json`). The `--ready` file
##! written by `agent-admit` before the command starts attributes failures:
##! refusals 2/69/75/78 map to Error 9 (`admission refused: <code> <text>`)
##! leaving the session Ready; exit 70 after the ready marker maps to Error 11
##! (`owner crashed (70); reconcile required`) leaving the session Ready for a
##! reconciling re-attach; exit 70 without a ready marker maps to Error 11
##! `admission wrapper failed (70)`; other owner failures map to Error 11.
##! Admitted children run with USR_ADMISSION=on and TMPDIR under
##! `<state>/n4b/tmp`; a Done session whose report verdict is not completed
##! keeps returning Error 11 rather than ok.

use admit as admitmod
use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use fs
use framing as strm
use hash
use host_model as hm
use io
use json
use net
use owner_parse as op
use pairing
use path
use process
use random
use session as sess
use store.registry as reg
use time

const MAX_SESSION_RECORD_BYTES = 65536
const MAX_REPORT_BYTES = 65536
const DEFAULT_IDLE_MS = 120000
const DEFAULT_MEMORY_MAX = "64M"

type HostConfig = {
  state_dir: Path,
  registry: Path,
  host_device: Str,
  host_control_key: Bytes,
  keytool: Path,
  admit_script: Str,
  xd_root: Str,
  xsh_runtime: Str,
  owner_script: Str,
  store_path: Path,
  store_identity: Str,
  listen_host: Str,
  listen_port: Int,
  ready_file: Str?,
  stop_file: Str?,
  memory_max: Str,
  idle_ms: Int,
  crash_once: Bool,
}

type Binding = {
  token: pairing.SessionToken,
  session_id: Str,
  device: Str,
  ops: List[Int],
}

type Addr = {host: Str, port: Int}

type Cli = {
  state_text: Str,
  registry_text: Str,
  host_device: Str,
  host_seed_text: Str,
  keytool_text: Str,
  admit_script_text: Str,
  xd_root_text: Str,
  xsh_runtime_text: Str,
  ready_text: Str,
  stop_text: Str,
  memory_max_text: Str,
  crash_once: Bool,
  listen_host: Str,
  listen_port: Int,
  idle_ms: Int,
}

type StoreInit = {
  state_dir: Path,
  admit_script: Str,
  memory_max: Str,
  xd_root: Str,
  xsh_runtime: Str,
  owner_script: Str,
  store_path: Path,
}

proc usage() {
  eprint "usage: xsh integrations/n4b/host.xsh --enable-n4b --state DIR --registry DB --host-device NAME --host-seed-file FILE --keytool PATH --admit-script PATH --xd-root DIR --xsh-runtime PATH --listen 127.0.0.1:0 --ready-file FILE [--memory-max SIZE] [--crash-once] [--stop-file PATH] [--idle-ms N]"
  exit 2
}

proc ensure_dir(path: Path, private: Bool) -> Result[Path, Error] {
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  } else if kind != "dir" {
    fail f"{path.display()} is not a directory"
  } else if private {
    path.chmod(0o700)?
  }
  Ok(path)
}

proc load_seed(text: Str) -> Result[Str, Error] {
  if text.is_empty() { fail "seed file is required" }
  let path = fp"{text}"
  let kind = path.kind()?
  if kind != "file" { fail "seed file is not a regular 0600 file" }
  let meta = path.metadata()?
  if meta.mode % 4096 != 384 { fail "seed file must have mode 0600" }
  if meta.size > 1024 { fail "seed file exceeds 1024 bytes" }
  var seed_text = ""
  for line in path.read_text()?.split("\n") {
    let trimmed = line.trim()
    if trimmed.is_empty() { continue }
    if trimmed.starts_with("ed_seed=") {
      seed_text = trimmed[8..]
    } else if seed_text.is_empty() {
      seed_text = trimmed
    }
  }
  if seed_text.is_empty() { fail "seed file is empty" }
  let raw = id.key_from_text(seed_text)?
  Ok(raw.base64())
}

proc host_control_key(db: SqliteDb, device: Str) -> Result[Bytes, Error] {
  guard let found = reg.get_device(db, device)? else {
    fail f"unknown host device {device}"
  }
  if !found.active or found.revoked_at_ms != null {
    fail f"host device {device} is revoked"
  }
  Ok(found.control_key)
}

proc check_seed_matches(keytool: Path, seed: Str, expected: Bytes) -> Result[Unit, Error] {
  let public_text = keys.ed_public(keytool, seed)?
  let public = id.key_from_text(public_text)?
  if public != expected {
    fail "host seed does not match the registered control key"
  }
  Ok(())
}

proc parse_addr(text: Str, what: Str) -> Result[Addr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or parts[0].is_empty() or parts[1].is_empty() {
    fail f"invalid {what} address {text}"
  }
  guard let port = parts[1].parse_int() else {
    fail f"invalid {what} port"
  }
  if port < 0 or port > 65535 {
    fail f"invalid {what} port {port}"
  }
  Ok(Addr(host: parts[0], port:))
}

proc remove_if_present(path: Path) -> Result[Unit, Error] {
  let kind = path.kind()?
  if kind == null { return Ok(()) }
  if kind != "file" { fail f"{path.display()} is not a regular file" }
  path.remove()?
  Ok(())
}

proc load_session_record(state_dir: Path, session_id: Str) -> Result[hm.SessionRecord?, Error] {
  guard op.valid_session_id(session_id) else {
    fail f"invalid session id {session_id}"
  }
  let target = hm.session_record_path(state_dir, session_id)
  let kind = target.kind()?
  if kind == null { return Ok(null) }
  if kind != "file" { fail f"session record {target.display()} is not a regular file" }
  let meta = target.metadata()?
  if meta.size > MAX_SESSION_RECORD_BYTES { fail "session record exceeds bound" }
  let record = hm.parse_session_record(target.read_text()?)?
  if record.id != session_id { fail "session record id does not match its path" }
  Ok(record)
}

proc load_all_session_records(state_dir: Path) -> Result[List[hm.SessionRecord], Error] {
  let dir = hm.sessions_dir(state_dir)
  let kind = dir.kind()?
  if kind == null { return Ok([]) }
  if kind != "dir" { fail "sessions path is not a directory" }
  var records: List[hm.SessionRecord] = []
  for entry in fs.children(dir, ordered: true)? {
    if entry.kind != "file" or !entry.name.ends_with(".json") { continue }
    let target = dir / entry.name
    let meta = target.metadata()?
    if meta.size > MAX_SESSION_RECORD_BYTES { fail "session record exceeds bound" }
    let record = hm.parse_session_record(target.read_text()?)?
    if f"{record.id}.json" != entry.name {
      fail f"session record {entry.name} does not match its id"
    }
    records += [record]
  }
  Ok(records)
}

proc save_session_record(state_dir: Path, record: hm.SessionRecord) -> Result[Unit, Error] {
  let _ = ensure_dir(hm.sessions_dir(state_dir), true)?
  let line = hm.session_record_line(record)?
  let target = hm.session_record_path(state_dir, record.id)
  pairing.write_private_atomic(target, bytes.from_text(line))?
  Ok(())
}

proc read_report(target: Path) -> Result[op.Report, Error] {
  let kind = target.kind()?
  if kind == null { fail "owner report file is missing" }
  if kind != "file" { fail "owner report path is not a regular file" }
  let meta = target.metadata()?
  if meta.size > MAX_REPORT_BYTES { fail "owner report exceeds bound" }
  op.parse_report(target.read_text()?)
}

proc cached_store_identity(state_dir: Path) -> Result[Str?, Error] {
  let store = hm.xd_store_path(state_dir)
  let store_kind = store.kind()?
  if store_kind == null or store_kind != "file" { return Ok(null) }
  let cache = hm.store_identity_path(state_dir)
  let cache_kind = cache.kind()?
  if cache_kind == null or cache_kind != "file" { return Ok(null) }
  let meta = cache.metadata()?
  if meta.size > 1024 { return Ok(null) }
  match op.parse_store_identity(cache.read_text()?.trim()) {
    Ok(found) => Ok(found.identity)
    Err(_) => Ok(null)
  }
}

proc write_store_identity(state_dir: Path, found: op.StoreIdentity) -> Result[Unit, Error] {
  let text = json.encode(found)? + "\n"
  pairing.write_private_atomic(hm.store_identity_path(state_dir), bytes.from_text(text))?
  Ok(())
}

proc child_overlay_env(
  config_args: StoreInit,
) -> Map[Str, Bytes] {
  var child_env: Map[Str, Bytes] = {}
  child_env["XSH_MODULE_PATH"] = bytes.from_text(config_args.xd_root)
  child_env["XD_STATE_HOME"] = bytes.from_text(hm.xd_state_home(config_args.state_dir).display())
  child_env["USR_ADMISSION"] = bytes.from_text("on")
  child_env["TMPDIR"] = bytes.from_text(hm.tmp_dir(config_args.state_dir).display())
  child_env
}

proc ensure_store_identity(config_args: StoreInit) -> Result[Str, Error] {
  let _ = xd_check_root(config_args.xd_root)?
  let cached = cached_store_identity(config_args.state_dir)?
  if let found = cached { return Ok(found) }
  let init_ready = hm.init_ready_path(config_args.state_dir)
  remove_if_present(init_ready)?
  let digest = hash.sha256(bytes.from_text(config_args.state_dir.display())).hex()
  let leaf = f"xnet-n4b-init-{digest[0..12]}"
  let owner_command: List[Str] = [
    config_args.xsh_runtime,
    config_args.owner_script,
    "init",
    "--store", config_args.store_path.display(),
  ]
  let admit_argv = admitmod.argv(
    config_args.admit_script,
    "bench",
    leaf,
    config_args.memory_max,
    null,
    null,
    init_ready.display(),
    owner_command,
  )
  let ran = admitmod.run_admit(admit_argv, overlay_env: child_overlay_env(config_args))?
  let started = ready_exists(init_ready)
  let attribution = admitmod.attribute_run(ran.outcome, started)
  let detail = admitmod.stderr_detail(ran)
  let result = match attribution {
    admitmod.AdmissionRefused(code) => {
      let _ = code
      Err(xerr.XnetError.Denied(reason: admitmod.admission_refused_text(ran.exit, detail)))
    }
    admitmod.WrapperFailure(code) => {
      Err(xerr.XnetError.Denied(reason: admitmod.wrapper_failure_text(code, detail)))
    }
    admitmod.AdmittedSuccess(_) => {
      let identity = op.parse_store_identity(ran.stdout.trim())?
      write_store_identity(config_args.state_dir, identity)?
      Ok(identity.identity)
    }
    admitmod.OwnerCrash(code) => {
      Err(xerr.XnetError.Denied(reason: f"owner init failed with exit {code}"))
    }
    admitmod.OwnerExit(code) => {
      if detail.is_empty() {
        Err(xerr.XnetError.Denied(reason: f"owner init failed with exit {code}"))
      } else {
        Err(xerr.XnetError.Denied(reason: f"owner init failed with exit {code}: {detail}"))
      }
    }
  }
  let _ = remove_if_present(init_ready)
  result
}

proc ready_exists(target: Path) -> Bool {
  match target.kind() {
    Ok(kind) => kind != null
    Err(_) => false
  }
}

proc xd_check_root(text: Str) -> Result[Unit, Error] {
  let root = fp"{text}"
  let kind = root.kind()?
  if kind == null or kind != "dir" { fail f"--xd-root {text} is not a directory" }
  Ok(())
}

proc attach_session(
  config: HostConfig,
  record: hm.SessionRecord,
  crash: Bool,
) -> Result[hm.SessionRecord, Error] {
  let session_dir = hm.host_session_dir(config.state_dir, record.id)
  let _ = ensure_dir(session_dir, true)?
  let markers = hm.marker_dir_path(config.state_dir, record.id)
  let _ = ensure_dir(markers, true)?
  let ready = hm.ready_path(config.state_dir, record.id)
  let report_target = hm.report_path(config.state_dir, record.id)
  remove_if_present(ready)?
  remove_if_present(report_target)?
  let owner_command: List[Str] = [
    config.xsh_runtime,
    config.owner_script,
    "drive",
    "--store", config.store_path.display(),
    "--marker-dir", markers.display(),
    "--out", report_target.display(),
    "--session", record.id,
  ]
  let admit_argv = admitmod.argv(
    config.admit_script,
    "qualification",
    f"xnet-n4b-{record.id}",
    config.memory_max,
    null,
    null,
    ready.display(),
    owner_command,
  )
  var child_env: Map[Str, Bytes] = {}
  child_env["XSH_MODULE_PATH"] = bytes.from_text(config.xd_root)
  child_env["XD_STATE_HOME"] = bytes.from_text(hm.xd_state_home(config.state_dir).display())
  child_env["USR_ADMISSION"] = bytes.from_text("on")
  child_env["TMPDIR"] = bytes.from_text(hm.tmp_dir(config.state_dir).display())
  child_env["XNET_N4B_EXPECTED_DIGEST"] = bytes.from_text(record.expected_digest)
  child_env["XNET_N4B_CRASH_AFTER_MARKER"] = bytes.from_text(if crash { "1" } else { "0" })
  let ran = admitmod.run_admit(admit_argv, overlay_env: child_env)?
  var updated = record
  let detail = admitmod.stderr_detail(ran)
  let attribution = admitmod.attribute_run(ran.outcome, ready_exists(ready))
  match attribution {
    admitmod.AdmissionRefused(code) => {
      let _ = code
      return Err(admitmod.map_to_error(ran.outcome, detail))
    }
    admitmod.WrapperFailure(code) => {
      return Err(xerr.XnetError.Denied(reason: admitmod.wrapper_failure_text(code, detail)))
    }
    admitmod.OwnerCrash(code) => {
      let _ = code
      updated.admitted = true
      updated.phase = .Ready
      save_session_record(config.state_dir, updated)?
      return Err(xerr.XnetError.Denied(reason: "owner crashed (70); reconcile required"))
    }
    admitmod.OwnerExit(code) => {
      updated.admitted = true
      updated.phase = .Ready
      save_session_record(config.state_dir, updated)?
      if detail.is_empty() {
        return Err(xerr.XnetError.Denied(reason: f"owner failed with exit {code}"))
      }
      return Err(xerr.XnetError.Denied(reason: f"owner failed with exit {code}: {detail}"))
    }
    admitmod.AdmittedSuccess(_) => {
      updated.admitted = true
      let report = match read_report(report_target) {
        Ok(value) => value
        Err(failure) => {
          save_session_record(config.state_dir, updated)?
          return Err(xerr.XnetError.Denied(reason: f"owner report invalid: {failure.message}"))
        }
      }
      updated.phase = hm.phase_after_report(report)
      save_session_record(config.state_dir, updated)?
      if let refusal = hm.done_report_refusal(report) {
        return Err(xerr.XnetError.Denied(reason: refusal))
      }
      return Ok(updated)
    }
  }
}

proc send_attach_ok(conn: TcpConnection, state_dir: Path, record: hm.SessionRecord, request_id: Int) -> Result[Unit, Error] {
  let payload = strm.encode_session_attach_response(strm.SessionAttachResponse(
    id: record.id, phase: hm.phase_code(record.phase), last_seq: 0,
  ))?
  sess.send_response(conn, state_dir, null, .SessionAttach, request_id, payload, 5s)
}

proc attach_reply(
  conn: TcpConnection,
  config: HostConfig,
  record: hm.SessionRecord,
  request_id: Int,
  crash: Bool,
) -> Result[Unit, Error] {
  if record.phase == .Done {
    let report_target = hm.report_path(config.state_dir, record.id)
    let report = match read_report(report_target) {
      Ok(value) => value
      Err(failure) => {
        let _ = sess.send_error(conn, request_id, 11, f"owner report unavailable: {failure.message}", 5s)
        return Ok(())
      }
    }
    if let refusal = hm.done_report_refusal(report) {
      let _ = sess.send_error(conn, request_id, 11, refusal, 5s)
      return Ok(())
    }
    return send_attach_ok(conn, config.state_dir, record, request_id)
  }
  match attach_session(config, record, crash) {
    Ok(updated) => send_attach_ok(conn, config.state_dir, updated, request_id)
    Err(failure) => {
      let code = sess.session_error_code(failure)
      let _ = sess.send_error(conn, request_id, code, admitmod.error_text(failure), 5s)
      Ok(())
    }
  }
}

proc list_reply(
  conn: TcpConnection,
  state_dir: Path,
  device: Str,
  request_id: Int,
) -> Result[Unit, Error] {
  let records = load_all_session_records(state_dir)?
  var summaries: List[strm.SessionSummary] = []
  for record in records {
    if record.device != device { continue }
    if summaries.len() >= strm.MAX_SESSIONS { break }
    summaries += [strm.SessionSummary(
      id: record.id, phase: hm.phase_code(record.phase), command: record.operation,
    )]
  }
  let payload = strm.encode_session_list_response(strm.SessionListResponse(sessions: summaries))?
  sess.send_response(conn, state_dir, null, .SessionList, request_id, payload, 5s)
}

proc resume_reply(
  conn: TcpConnection,
  state_dir: Path,
  record: hm.SessionRecord,
  request_id: Int,
) -> Result[Unit, Error] {
  let response = strm.SessionResumeResponse(
    id: record.id, phase: hm.phase_code(record.phase), next_seq: 0, pending: [],
  )
  let payload = strm.encode_session_resume_response(response)?
  sess.send_response(conn, state_dir, null, .SessionResume, request_id, payload, 5s)
}

proc handle_connection(
  conn: TcpConnection,
  config: HostConfig,
  db: SqliteDb,
  crash_once: Bool,
) -> Result[Bool, Error] {
  let state_dir = config.state_dir
  let pairing_dir = hm.pairing_state_dir(state_dir)
  let challenge = random.secure_bytes(strm.CHALLENGE_BYTES)?
  let challenge_payload = strm.encode_server_challenge(challenge)?
  let challenge_frame = strm.encode_frame(.ServerChallenge, 0, challenge_payload)?
  match sess.send_tcp_frame(conn, challenge_frame, 5s) {
    Ok(_) => {}
    Err(_) => return Ok(crash_once)
  }
  var binding: Binding? = null
  var ticket_state = pairing.empty_state()
  var high_water_ms = 0
  let idle_ms = if config.idle_ms > 0 { config.idle_ms } else { DEFAULT_IDLE_MS }
  var idle_deadline_ms = time.now() + idle_ms
  var crash_left = crash_once
  var running = true
  while running {
    let stop_requested = if let stop_path = config.stop_file {
      if stop_path.is_empty() { false } else {
        match fp"{stop_path}".kind() {
          Ok(kind) => kind != null
          Err(_) => false
        }
      }
    } else { false }
    if stop_requested { return Ok(crash_left) }
    let raw = match sess.recv_tcp_frame(conn, 100ms) {
      Ok(value) => value
      Err(sess.TransportError.Timeout {..}) => {
        if sess.idle_expired(idle_deadline_ms, time.now()) {
          let bye_payload = strm.encode_bye_request(strm.ByeRequest(reason: 1))?
          let bye_frame = strm.encode_frame(.Bye, 0, bye_payload)?
          let _ = sess.send_tcp_frame(conn, bye_frame, 1s)
          return Ok(crash_left)
        }
        continue
      }
      Err(sess.TransportError.Closed {..}) => { return Ok(crash_left) }
      Err(failure) => { fail failure.message }
    }
    idle_deadline_ms = time.now() + idle_ms
    let frame = match strm.decode_frame(raw) {
      Ok(value) => value
      Err(failure) => {
        let _ = sess.send_error(conn, 0, sess.stream_error_code(failure), failure.message, 5s)
        return Ok(crash_left)
      }
    }
    if frame.op == .Failure or frame.op == .ServerChallenge {
      let _ = sess.send_error(conn, frame.request_id, 5, "unexpected error or challenge frame", 5s)
      return Ok(crash_left)
    }
    if frame.op == .PairRequest {
      let request = match strm.decode_pair_request(frame.payload) {
        Ok(value) => value
        Err(failure) => {
          let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
          return Ok(crash_left)
        }
      }
      let now_ms = time.now()
      let loaded_state = match pairing.load_state(pairing_dir) {
        Ok(value) => value
        Err(failure) => {
          let _ = sess.send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
          return Ok(crash_left)
        }
      }
      ticket_state = loaded_state
      if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
      if request.kind == 1 {
        let session_id = match pairing.new_session_id() {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let redemption = match pairing.redeem_ticket(
          db, ticket_state, request.blob, request.signature, request.now_ms,
          now_ms, config.host_control_key, session_id, challenge,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let token_bytes = pairing.encode_token(redemption.token)?
        let records = match load_all_session_records(state_dir) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        if hm.session_exists(records) {
          let _ = sess.send_error(conn, frame.request_id, 8, hm.SESSION_CONFLICT_MESSAGE, 5s)
          return Ok(crash_left)
        }
        let expected_digest = match op.expected_digest_for(
          config.store_identity, session_id, op.OPERATION,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let created = match hm.make_session_record(
          session_id, redemption.token.device, redemption.token.ops,
          redemption.token.issued_ms, redemption.token.expires_ms,
          state_dir, expected_digest, false,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.session_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let record_target = hm.session_record_path(state_dir, created.id)
        let existing_kind = match record_target.kind() {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        if existing_kind != null {
          let _ = sess.send_error(conn, frame.request_id, 8, "session record already exists", 5s)
          return Ok(crash_left)
        }
        match save_session_record(state_dir, created) {
          Ok(_) => {}
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        match pairing.save_state(pairing_dir, redemption.state) {
          Ok(_) => {}
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        ticket_state = redemption.state
        if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
        let response = strm.PairResponsePayload(token: token_bytes, expires_ms: redemption.token.expires_ms)
        let payload = match strm.encode_pair_response(response) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        match sess.send_response(conn, state_dir, null, .PairRequest, frame.request_id, payload, 5s) {
          Ok(_) => {
            binding = Binding(
              token: redemption.token, session_id:, device: redemption.token.device,
              ops: redemption.token.ops,
            )
          }
          Err(_) => { return Ok(crash_left) }
        }
      } else {
        let authorized = match pairing.authorize_token(
          db, ticket_state, request.blob, request.signature, request.now_ms, now_ms, challenge,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let token_bytes = pairing.encode_token(authorized.token)?
        let session_id = authorized.token.session_id
        let loaded = match load_session_record(state_dir, session_id) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        guard let existing = loaded else {
          let _ = sess.send_error(conn, frame.request_id, 6, "session token names no session", 5s)
          return Ok(crash_left)
        }
        if existing.device != authorized.token.device {
          let _ = sess.send_error(conn, frame.request_id, 1, "session token device mismatch", 5s)
          return Ok(crash_left)
        }
        if existing.ops != authorized.token.ops {
          let _ = sess.send_error(conn, frame.request_id, 1, "session token ops mismatch", 5s)
          return Ok(crash_left)
        }
        if existing.expires_ms != authorized.token.expires_ms {
          let _ = sess.send_error(conn, frame.request_id, 1, "session token expiry mismatch", 5s)
          return Ok(crash_left)
        }
        match pairing.save_state(pairing_dir, authorized.state) {
          Ok(_) => {}
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(crash_left)
          }
        }
        ticket_state = authorized.state
        if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
        let response = strm.PairResponsePayload(token: token_bytes, expires_ms: authorized.token.expires_ms)
        let payload = match strm.encode_pair_response(response) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        match sess.send_response(conn, state_dir, null, .PairRequest, frame.request_id, payload, 5s) {
          Ok(_) => {
            binding = Binding(
              token: authorized.token, session_id:, device: authorized.token.device,
              ops: authorized.token.ops,
            )
          }
          Err(_) => { return Ok(crash_left) }
        }
      }
      continue
    }
    guard let bound = binding else {
      let _ = sess.send_error(conn, frame.request_id, 1, "unauthenticated session request", 5s)
      return Ok(crash_left)
    }
    let op_state = match pairing.load_state(pairing_dir) {
      Ok(value) => value
      Err(failure) => {
        let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
        continue
      }
    }
    if bound.session_id in op_state.revoked_sessions {
      let _ = sess.send_error(conn, frame.request_id, 4, "session is revoked", 5s)
      return Ok(crash_left)
    }
    ticket_state = op_state
    if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
    let raw_now = time.now()
    if raw_now > high_water_ms { high_water_ms = raw_now }
    if high_water_ms > ticket_state.high_water_ms {
      ticket_state.high_water_ms = high_water_ms
      let _ = try { pairing.save_state(pairing_dir, ticket_state)? }
    }
    if !strm.op_authorized(bound.ops, frame.op) {
      let _ = sess.send_error(conn, frame.request_id, 2, "op is outside the ticket scope", 5s)
      continue
    }
    match pairing.check_device_lease(db, bound.device, high_water_ms) {
      Ok(_) => {}
      Err(failure) => {
        let code = pairing.pair_error_code(failure)
        let _ = sess.send_error(conn, frame.request_id, code, failure.message, 5s)
        if code == 3 or code == 4 or code == 6 { return Ok(crash_left) }
        continue
      }
    }
    if high_water_ms >= bound.token.expires_ms {
      let _ = sess.send_error(conn, frame.request_id, 3, "session token expired", 5s)
      return Ok(crash_left)
    }
    let loaded_record = match load_session_record(state_dir, bound.session_id) {
      Ok(value) => value
      Err(failure) => {
        let _ = sess.send_error(conn, frame.request_id, 11, failure.message, 5s)
        continue
      }
    }
    guard let record = loaded_record else {
      let _ = sess.send_error(conn, frame.request_id, 1, "session no longer exists", 5s)
      return Ok(crash_left)
    }
    if record.device != bound.device {
      let _ = sess.send_error(conn, frame.request_id, 2, "session belongs to another device", 5s)
      continue
    }
    match frame.op {
      strm.SessionList => {
        match list_reply(conn, state_dir, bound.device, frame.request_id) {
          Ok(_) => {}
          Err(_) => { return Ok(crash_left) }
        }
      }
      strm.SessionAttach => {
        let request = match strm.decode_session_attach_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = sess.send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        var use_crash = false
        if record.phase != .Done {
          use_crash = crash_left
          crash_left = false
        }
        match attach_reply(conn, config, record, frame.request_id, use_crash) {
          Ok(_) => {}
          Err(_) => { return Ok(crash_left) }
        }
      }
      strm.SessionResume => {
        let request = match strm.decode_session_resume_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = sess.send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        match resume_reply(conn, state_dir, record, frame.request_id) {
          Ok(_) => {}
          Err(_) => { return Ok(crash_left) }
        }
      }
      strm.Ping => {
        let ping = match strm.decode_ping(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        match strm.encode_ping(ping) {
          Ok(payload) => {
            match sess.send_response(conn, state_dir, null, .Ping, frame.request_id, payload, 5s) {
              Ok(_) => {}
              Err(_) => { return Ok(crash_left) }
            }
          }
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
          }
        }
      }
      strm.Bye => {
        let request = match strm.decode_bye_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = sess.send_error(conn, frame.request_id, sess.stream_error_code(failure), failure.message, 5s)
            return Ok(crash_left)
          }
        }
        let _ = request
        match strm.encode_bye_response() {
          Ok(payload) => {
            let _ = sess.send_response(conn, state_dir, null, .Bye, frame.request_id, payload, 5s)
          }
          Err(_) => {}
        }
        return Ok(crash_left)
      }
      else => {
        let _ = sess.send_error(conn, frame.request_id, 5, "op is not supported by the N4-B fixture", 5s)
      }
    }
  }
  Ok(crash_left)
}

proc host_run(config: HostConfig, db: SqliteDb) -> Result[Unit, Error] {
  if config.listen_host != "127.0.0.1" {
    fail "host listens on loopback 127.0.0.1 only"
  }
  let listener = match net.listen(config.listen_host, config.listen_port) {
    Ok(value) => value
    Err(failure) => {
      fail failure.message
    }
  }
  var closed = false
  defer { if !closed { let _ = listener.close() } }
  let port = listener.port
  print f"host listening={config.listen_host} port={port}"
  let _ = io.flush_stdout()
  if let ready_path_text = config.ready_file {
    if !ready_path_text.is_empty() {
      let target = fp"{ready_path_text}"
      target.write_atomic(f"{config.listen_host}:{port}\n")?
      target.chmod(0o600)?
    }
  }
  var running = true
  var crash_left = config.crash_once
  while running {
    if let stop_path = config.stop_file {
      if !stop_path.is_empty() {
        let stop_kind = fp"{stop_path}".kind()?
        if stop_kind != null { running = false; break }
      }
    }
    match listener.accept(timeout: 100ms) {
      Ok(conn) => {
        let result = handle_connection(conn, config, db, crash_left)
        let _ = conn.close()
        match result {
          Ok(next) => { crash_left = next }
          Err(failure) => {
            eprint f"host connection error: {failure.message}"
          }
        }
      }
      Err(NetError.Timeout {..}) => {}
      Err(failure) => {
        if running { fail failure.message }
      }
    }
  }
  listener.close()?
  closed = true
  Ok(())
}

var enabled = false
for argument in args {
  if argument == "--enable-n4b" { enabled = true }
}
if !enabled {
  eprint "N4-B disabled (default-off)"
  exit 2
}

var state_text = ""
var registry_text = ""
var host_device = ""
var host_seed_text = ""
var keytool_text = ""
var admit_script_text = ""
var xd_root_text = ""
var xsh_runtime_text = ""
var listen_text = ""
var ready_text = ""
var stop_text = ""
var memory_max_text = ""
var idle_ms_text = ""
var crash_once = false
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--enable-n4b" {
    arg_index += 1
  } else if argument == "--crash-once" {
    crash_once = true
    arg_index += 1
  } else if argument == "--state" or argument == "--registry" or argument == "--host-device"
    or argument == "--host-seed-file" or argument == "--keytool" or argument == "--admit-script"
    or argument == "--xd-root" or argument == "--xsh-runtime" or argument == "--listen"
    or argument == "--ready-file" or argument == "--stop-file" or argument == "--memory-max"
    or argument == "--idle-ms" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--state" { state_text = value }
    if argument == "--registry" { registry_text = value }
    if argument == "--host-device" { host_device = value }
    if argument == "--host-seed-file" { host_seed_text = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--admit-script" { admit_script_text = value }
    if argument == "--xd-root" { xd_root_text = value }
    if argument == "--xsh-runtime" { xsh_runtime_text = value }
    if argument == "--listen" { listen_text = value }
    if argument == "--ready-file" { ready_text = value }
    if argument == "--stop-file" { stop_text = value }
    if argument == "--memory-max" { memory_max_text = value }
    if argument == "--idle-ms" { idle_ms_text = value }
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
proc run_host(cli: Cli) -> Result[Unit, Error] {
  let memory_max = if cli.memory_max_text.is_empty() { DEFAULT_MEMORY_MAX } else { cli.memory_max_text }
  let state_dir = fp"{cli.state_text}"
  let _ = ensure_dir(state_dir, false)?
  let n4b_dir = state_dir / "n4b"
  let _ = ensure_dir(n4b_dir, true)?
  let _ = ensure_dir(hm.sessions_dir(state_dir), true)?
  let _ = ensure_dir(hm.xd_state_home(state_dir), true)?
  let _ = ensure_dir(hm.pairing_state_dir(state_dir), true)?
  let _ = ensure_dir(hm.tmp_dir(state_dir), true)?
  let _ = ensure_dir(state_dir / "n4b" / "host", true)?
  let keytool = fp"{cli.keytool_text}"
  let seed = load_seed(cli.host_seed_text)?
  let db = reg.open(fp"{cli.registry_text}")?
  let control_key = host_control_key(db, cli.host_device)?
  check_seed_matches(keytool, seed, control_key)?
  let self_path = path.absolute(process.script_path()?)?
  let owner_script = self_path.parent() / "owner.xsh"
  let owner_kind = owner_script.kind()?
  if owner_kind != "file" { fail f"owner script {owner_script.display()} is missing" }
  let store_path = hm.xd_store_path(state_dir)
  let store_identity = ensure_store_identity(StoreInit(
    state_dir:,
    admit_script: cli.admit_script_text,
    memory_max:,
    xd_root: cli.xd_root_text,
    xsh_runtime: cli.xsh_runtime_text,
    owner_script: owner_script.display(),
    store_path:,
  ))?
  let ready_file: Str? = if cli.ready_text.is_empty() { null } else { cli.ready_text }
  let stop_file: Str? = if cli.stop_text.is_empty() { null } else { cli.stop_text }
  let config = HostConfig(
    state_dir:,
    registry: fp"{cli.registry_text}",
    host_device: cli.host_device,
    host_control_key: control_key,
    keytool:,
    admit_script: cli.admit_script_text,
    xd_root: cli.xd_root_text,
    xsh_runtime: cli.xsh_runtime_text,
    owner_script: owner_script.display(),
    store_path:,
    store_identity:,
    listen_host: cli.listen_host,
    listen_port: cli.listen_port,
    ready_file:,
    stop_file:,
    memory_max:,
    idle_ms: cli.idle_ms,
    crash_once: cli.crash_once,
  )
  host_run(config, db)
}

if state_text.is_empty() or registry_text.is_empty() or host_device.is_empty()
  or host_seed_text.is_empty() or keytool_text.is_empty() or admit_script_text.is_empty()
  or xd_root_text.is_empty() or xsh_runtime_text.is_empty() {
  eprint "host missing required arguments"
  exit 2
}
let listen_value = if listen_text.is_empty() { "127.0.0.1:0" } else { listen_text }
let addr = match parse_addr(listen_value, "listen") {
  Ok(value) => value
  Err(failure) => {
    eprint f"{failure.message}"
    exit 2
  }
}
if addr.host != "127.0.0.1" {
  eprint "host refused: --listen host must be 127.0.0.1"
  exit 2
}
var idle_ms = DEFAULT_IDLE_MS
if !idle_ms_text.is_empty() {
  let parsed_idle = match idle_ms_text.parse_int() {
    Ok(value) => value
    Err(_) => {
      eprint "host refused: invalid --idle-ms"
      exit 2
    }
  }
  if parsed_idle < 0 {
    eprint "host refused: invalid --idle-ms"
    exit 2
  }
  idle_ms = parsed_idle
}
match run_host(Cli(
  state_text:, registry_text:, host_device:, host_seed_text:, keytool_text:,
  admit_script_text:, xd_root_text:, xsh_runtime_text:, ready_text:, stop_text:,
  memory_max_text:, crash_once:, listen_host: addr.host, listen_port: addr.port,
  idle_ms:,
)) {
  Ok(_) => {}
  Err(failure) => {
    eprint f"n4b host failed: {admitmod.error_text(failure)}"
    exit 1
  }
}
