##! Pure N4-B session host model: phase wire codes, the `<state>/n4b` layout
##! paths, the durable session record shape and its validation, and the
##! mapping from owner reports to session phases.
##!
##! The session record at `<state>/n4b/sessions/<id>.json` (0600, dirs 0700)
##! holds `{id, device, ops, issued_ms, expires_ms, phase, xd_store,
##! marker_dir, marker_name, expected_digest, operation, admitted}` and no
##! continuation ledger. Phase wire codes reuse the N4-A framing codes:
##! ready 1, running 2, done 4. One session per state directory is the
##! supported shape: the xd store has one fixed root task, so a second
##! `PairRequest` kind 1 is refused with Error 8 `state already has a session`.

use contracts.error as xerr
use contracts.identity as id
use json
use owner_parse as op
use pairing

## N4-B session lifecycle phase.
export enum Phase {
  Ready,
  Running,
  Done,
}

## Wire code for a session phase.
export pure phase_code(phase: Phase) -> Int {
  match phase {
    Ready => 1
    Running => 2
    Done => 4
  }
}

## Text value of a session phase.
export pure phase_text(phase: Phase) -> Str {
  match phase {
    Ready => "ready"
    Running => "running"
    Done => "done"
  }
}

## Session phase for a wire code, or null when unknown.
export pure phase_of(code: Int) -> Phase? {
  match code {
    1 => .Ready
    2 => .Running
    4 => .Done
    else => null
  }
}

## Durable N4-B session record; no continuation ledger and no secrets.
export type SessionRecord = {
  id: Str,
  device: Str,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  phase: Phase,
  xd_store: Str,
  marker_dir: Str,
  marker_name: Str,
  expected_digest: Str,
  operation: Str,
  admitted: Bool,
}

type SessionRecordJson = {
  id: Str,
  device: Str,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  phase: Str,
  xd_store: Str,
  marker_dir: Str,
  marker_name: Str,
  expected_digest: Str,
  operation: Str,
  admitted: Bool,
}

pure phase_for_text(text: Str) -> Result[Phase, Error] {
  match text {
    "ready" => Ok(.Ready)
    "running" => Ok(.Running)
    "done" => Ok(.Done)
    else => Err(xerr.XnetError.Invalid(message: f"invalid session phase {text}"))
  }
}

## xd store path under the host state directory.
export pure xd_store_path(state_dir: Path) -> Path {
  state_dir / "n4b" / "xd" / "fleet.sqlite"
}

## `XD_STATE_HOME` directory for the xd owner.
export pure xd_state_home(state_dir: Path) -> Path {
  state_dir / "n4b" / "xd"
}

## Cached xd store identity written after `owner.xsh init`.
export pure store_identity_path(state_dir: Path) -> Path {
  state_dir / "n4b" / "xd" / "store-identity.json"
}

## Pairing ticket-state directory under the N4-B state tree.
export pure pairing_state_dir(state_dir: Path) -> Path {
  state_dir / "n4b" / "pairing"
}

## Host scratch temporary directory for admitted children.
export pure tmp_dir(state_dir: Path) -> Path {
  state_dir / "n4b" / "tmp"
}

## Ready marker of the startup `owner.xsh init` admission run.
export pure init_ready_path(state_dir: Path) -> Path {
  state_dir / "n4b" / "host" / "init.ready"
}

## One session per state directory; a second session is refused.
export const SESSION_CONFLICT_MESSAGE = "state already has a session"

## Whether a state directory already holds a session record.
export pure session_exists(records: List[SessionRecord]) -> Bool {
  !records.is_empty()
}

## Directory holding durable session records.
export pure sessions_dir(state_dir: Path) -> Path {
  state_dir / "n4b" / "sessions"
}

## Session record path for one session id.
export pure session_record_path(state_dir: Path, session_id: Str) -> Path {
  state_dir / "n4b" / "sessions" / f"{session_id}.json"
}

## Host-only per-session directory.
export pure host_session_dir(state_dir: Path, session_id: Str) -> Path {
  state_dir / "n4b" / "host" / session_id
}

## Host-only marker directory for one session.
export pure marker_dir_path(state_dir: Path, session_id: Str) -> Path {
  host_session_dir(state_dir, session_id) / "markers"
}

## Admission ready file passed to `agent-admit --ready`.
export pure ready_path(state_dir: Path, session_id: Str) -> Path {
  host_session_dir(state_dir, session_id) / "admit.ready"
}

## Owner report file written by `owner.xsh drive --out`.
export pure report_path(state_dir: Path, session_id: Str) -> Path {
  host_session_dir(state_dir, session_id) / "report.json"
}

## Validates one session record's bounded fields and invariants.
export pure validate_session_record(record: SessionRecord) -> Result[SessionRecord, Error] {
  guard op.valid_session_id(record.id) else {
    return Err(xerr.XnetError.Invalid(message: f"invalid session id {record.id}"))
  }
  guard id.name_ok(record.device) else {
    return Err(xerr.XnetError.Invalid(message: f"invalid session device {record.device}"))
  }
  if !pairing.ops_ok(record.ops) {
    return Err(xerr.XnetError.Invalid(message: "invalid session ops"))
  }
  if record.issued_ms < 0 {
    return Err(xerr.XnetError.Invalid(message: "session issue time is negative"))
  }
  if record.expires_ms <= record.issued_ms {
    return Err(xerr.XnetError.Invalid(message: "session expiry must follow its issue time"))
  }
  guard record.operation == op.OPERATION else {
    return Err(xerr.XnetError.Invalid(message: f"invalid session operation {record.operation}"))
  }
  guard op.valid_hex64(record.expected_digest) else {
    return Err(xerr.XnetError.Invalid(message: "invalid session expected digest"))
  }
  let wanted_name = op.marker_name_for(record.id, record.operation)?
  if record.marker_name != wanted_name {
    return Err(xerr.XnetError.Invalid(message: "session marker name does not match the session"))
  }
  if record.xd_store.is_empty() or record.xd_store.byte_len() > 1024 {
    return Err(xerr.XnetError.Invalid(message: "invalid session xd store path"))
  }
  if record.marker_dir.is_empty() or record.marker_dir.byte_len() > 1024 {
    return Err(xerr.XnetError.Invalid(message: "invalid session marker directory"))
  }
  Ok(record)
}

## Builds and validates one fresh Ready session record.
export pure make_session_record(
  session_id: Str,
  device: Str,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  state_dir: Path,
  expected_digest: Str,
  admitted: Bool,
) -> Result[SessionRecord, Error] {
  let marker_name = op.marker_name_for(session_id, op.OPERATION)?
  let record = SessionRecord(
    id: session_id,
    device:,
    ops:,
    issued_ms:,
    expires_ms:,
    phase: .Ready,
    xd_store: xd_store_path(state_dir).display(),
    marker_dir: marker_dir_path(state_dir, session_id).display(),
    marker_name:,
    expected_digest:,
    operation: op.OPERATION,
    admitted:,
  )
  validate_session_record(record)
}

## Parses and validates one session record JSON document.
export pure parse_session_record(text: Str) -> Result[SessionRecord, Error] {
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Invalid(message: f"session record JSON is invalid: {failure.message}"))
    }
  }
  let raw = match decoded.require(SessionRecordJson) {
    Ok(value) => value
    Err(_) => { return Err(xerr.XnetError.Invalid(message: "session record has the wrong shape")) }
  }
  let phase = phase_for_text(raw.phase)?
  let record = SessionRecord(
    id: raw.id, device: raw.device, ops: raw.ops, issued_ms: raw.issued_ms,
    expires_ms: raw.expires_ms, phase:, xd_store: raw.xd_store, marker_dir: raw.marker_dir,
    marker_name: raw.marker_name, expected_digest: raw.expected_digest,
    operation: raw.operation, admitted: raw.admitted,
  )
  validate_session_record(record)
}

## Encodes one session record as a JSON line.
export pure session_record_line(record: SessionRecord) -> Result[Str, Error] {
  let checked = validate_session_record(record)?
  let line = SessionRecordJson(
    id: checked.id, device: checked.device, ops: checked.ops, issued_ms: checked.issued_ms,
    expires_ms: checked.expires_ms, phase: phase_text(checked.phase), xd_store: checked.xd_store,
    marker_dir: checked.marker_dir, marker_name: checked.marker_name,
    expected_digest: checked.expected_digest, operation: checked.operation,
    admitted: checked.admitted,
  )
  Ok(json.encode(line)? + "\n")
}

## Phase a session record moves to after an owner report.
export pure phase_after_report(report: op.Report) -> Phase {
  if report.status == "done" { .Done } else { .Running }
}

## Whether an owner report completed the session task.
export pure report_completed(report: op.Report) -> Bool {
  report.status == "done" and report.verdict == "completed"
}

## Refusal text for a terminal report that did not complete, null when complete.
export pure done_report_refusal(report: op.Report) -> Str? {
  if report_completed(report) { return null }
  let verdict = if let decided = report.verdict { decided } else { "null" }
  f"owner did not complete: status={report.status} verdict={verdict}"
}
