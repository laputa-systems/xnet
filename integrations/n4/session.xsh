##! Session host and client state machines for the N4-A synthetic consumer.
##!
##! Sessions live under `<state_dir>/sessions/<id>` (mode 0700) with their
##! durable record beside them at `<state_dir>/sessions/<id>.json` (mode 0600).
##! The record holds the Session, its SessionToken, bounded terminal output
##! history, pending response frames (op, request id, payload), processed
##! mutating-request responses for idempotent retries, a wall-clock high-water
##! mark and the optional execution lease. Every connection starts with a host
##! ServerChallenge frame (op 17) whose 16-byte nonce the client signs as the
##! auth nonce; every frame after PairRequest re-checks the registry
##! device/lease state, the token expiry, the session owner and the ticket op
##! scope at `effective_now = max(time.now(), high_water_ms)`. File operations
##! stay in the session work directory, refuse symlinks and escape segments,
##! and bound payloads to `MAX_FILE_BYTES` (60000). Oversize responses become
##! Error 7 instead of closing the connection. TCP loopback transport frames
##! are a u32 big-endian length prefix followed by one stream frame, with
##! bounded reads and an idle read timeout.

use admission as adm
use bytes
use continuation as cont
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use fs
use hash
use json
use net
use pairing
use random
use store.registry as reg
use framing as strm
use time

## Most sessions a single device may own.
export const MAX_SESSIONS_PER_DEVICE = 8

## Most sessions the host may hold.
export const MAX_SESSIONS_TOTAL = 32

## Most terminal output chunks retained per session.
export const MAX_TERMINAL_HISTORY_CHUNKS = 256

## Most terminal output bytes retained per session.
export const MAX_TERMINAL_HISTORY_BYTES = 65536

## Largest buffered terminal input line in bytes.
export const MAX_TERMINAL_LINE_BYTES = 4096

## Largest session record file in bytes.
export const MAX_SESSION_FILE_BYTES = 4194304

## Default scripted session command.
export const SESSION_COMMAND = "script"

## Memory requested by one synthetic session execution.
export const DEFAULT_SESSION_MEMORY_BYTES = 16777216

## Pids requested by one synthetic session execution.
export const DEFAULT_SESSION_PIDS = 16

## Largest TCP transport frame, including its 4-byte length prefix.
export const MAX_TCP_FRAME_BYTES = strm.MAX_FRAME_BYTES + 4

## Default per-read idle timeout for host connections, in milliseconds.
export const IDLE_TIMEOUT_MS = 120000

## Most processed mutating-request responses retained per session.
export const MAX_PROCESSED_RECORDS = 64

## Session lifecycle phase.
export enum Phase: Str {
  Ready = "ready",
  Running = "running",
  Detached = "detached",
  Ended = "ended",
}

## Durable session record fields.
export type Session = {
  id: Str,
  device: Str,
  ops: List[Int],
  phase: Phase,
  command: Str,
  workdir: Str,
  created_ms: Int,
  expires_ms: Int,
  task_id: Str,
  seq: Int,
}

## One retained terminal output chunk.
export type TerminalChunk = {seq: Int, data_b64: Str}

## Durable terminal emulator state for one session.
export type TerminalRecord = {
  term: Str,
  rows: Int,
  cols: Int,
  output: List[TerminalChunk],
  last_seq: Int,
  input_seq: Int,
  line_buffer: Str,
}

## One pending response frame persisted for SessionResume.
export type PendingRecord = {seq: Int, op: Int, request_id: Int, payload_b64: Str}

## One processed mutating-request response kept for idempotent duplicate
## request ids.
export type ProcessedRecord = {request_id: Int, op: Int, payload_b64: Str}

## Complete durable per-session file.
export type SessionFile = {
  session: Session,
  token_b64: Str,
  terminal: TerminalRecord,
  pending: List[PendingRecord],
  processed: List[ProcessedRecord],
  high_water_ms: Int,
  lease: adm.ExecLease?,
}

## Host admission and timing limits configured by the `host` CLI.
export type HostLimits = {
  budget: adm.HostBudget,
  committed_memory_bytes: Int,
  committed_pids: Int,
  lease_ms: Int,
  idle_ms: Int,
}

## Host configuration for one listener.
export type HostConfig = {
  state_dir: Path,
  registry: Path,
  host_device: Str,
  host_control_key: Bytes,
  keytool: Path,
  listen_host: Str,
  listen_port: Int,
  stop_file: Str?,
  ready_file: Str?,
  limits: HostLimits,
}

## Client-side persisted session token.
export type ClientState = {device: Str, session_id: Str, token_b64: Str, ticket_id: Str}

## Session-layer failure family.
export error SessionError = Unauthenticated(message: Str) | Forbidden(message: Str) | Expired(message: Str) | Revoked(message: Str) | Malformed(message: Str) | NotFound(message: Str) | Bounds(message: Str) | Conflict(message: Str) | Admission(message: Str) | Doubt(message: Str)

## Transport failure family for bounded loopback frames.
export error TransportError = Timeout(message: Str) | Closed(message: Str) | Malformed(message: Str) | Bounds(message: Str)

## RPC failure family for client calls.
export error RpcError = Remote(code: Int, text: Str) | Transport(message: Str)

## Wire code for a session-layer failure.
export pure session_error_code(failure: Error) -> Int {
  match failure {
    SessionError.Unauthenticated {..} => 1
    SessionError.Forbidden {..} => 2
    SessionError.Expired {..} => 3
    SessionError.Revoked {..} => 4
    SessionError.Malformed {..} => 5
    SessionError.NotFound {..} => 6
    SessionError.Bounds {..} => 7
    SessionError.Conflict {..} => 8
    SessionError.Admission {..} => 9
    SessionError.Doubt {..} => 10
    TransportError.Malformed {..} => 5
    TransportError.Bounds {..} => 7
    else => 11
  }
}

## Wire code for a session phase.
export pure phase_code(phase: Phase) -> Int {
  match phase {
    Ready => 1
    Running => 2
    Detached => 3
    Ended => 4
  }
}

## Session phase for a wire code, or null when unknown.
export pure phase_of(code: Int) -> Phase? {
  match code {
    1 => .Ready
    2 => .Running
    3 => .Detached
    4 => .Ended
    else => null
  }
}

## Default host limits: 1 GiB / 4096 pids host budget, no pre-existing
## committed leaves, lease bounded by the session expiry, default idle timeout.
export pure default_limits() -> HostLimits {
  HostLimits(
    budget: adm.default_budget(.Agent),
    committed_memory_bytes: 0,
    committed_pids: 0,
    lease_ms: 0,
    idle_ms: IDLE_TIMEOUT_MS,
  )
}

## Whether a listen host is the loopback address only.
export pure listen_host_ok(host: Str) -> Bool {
  host == "127.0.0.1"
}

## Clips text to at most `limit` bytes without splitting a UTF-8 scalar.
export pure truncate_utf8(text: Str, limit: Int) -> Str {
  if limit <= 0 { return "" }
  if text.byte_len() <= limit { return text }
  var cut = text.count_chars()
  while cut > 0 and text[0..cut].byte_len() > limit {
    cut -= 1
  }
  text[0..cut]
}

## Deterministic terminal name for a session.
export pure terminal_name(session_id: Str) -> Str {
  f"term-{session_id}"
}

## Deterministic continuation task id for a session.
export pure session_task_id(session_id: Str) -> Str {
  f"task-{session_id}"
}

## Deterministic effect key for a session's scripted marker.
export pure session_effect_key(session_id: Str) -> Str {
  f"{session_id}-effect"
}

## Deterministic payload written by the session's scripted task.
export pure session_task_payload(session_id: Str) -> Bytes {
  bytes.from_text(f"xnet-n4-session-marker:{session_id}\n")
}

## Input hash of the session's scripted task payload.
export pure session_task_sha256(session_id: Str) -> Result[Str, Error] {
  Ok(hash.sha256(session_task_payload(session_id)).hex())
}

## Session workdir path under the state directory.
export pure session_workdir(state_dir: Path, session_id: Str) -> Path {
  state_dir / "sessions" / session_id
}

## Session record file path under the state directory.
export pure session_record_path(state_dir: Path, session_id: Str) -> Path {
  state_dir / "sessions" / f"{session_id}.json"
}

pure hex_to_bytes(text: Str) -> Result[Bytes, Error] {
  if text.byte_len() % 2 != 0 {
    return Err(SessionError.Malformed(message: "hex string has odd length"))
  }
  var values: List[Int] = []
  var index = 0
  while index < text.byte_len() {
    let high = "0123456789abcdef".find(text[index..index + 1]) ?? -1
    let low = "0123456789abcdef".find(text[index + 1..index + 2]) ?? -1
    if high < 0 or low < 0 {
      return Err(SessionError.Malformed(message: "hex string is invalid"))
    }
    values += [high * 16 + low]
    index += 2
  }
  bytes.from_ints(values)
}

## Raw 32-byte SHA-256 digest of `data`.
export pure sha256_bytes(data: Bytes) -> Result[Bytes, Error] {
  hex_to_bytes(hash.sha256(data).hex())
}

## Encodes one TCP loopback length-prefixed frame.
export pure encode_tcp_frame(frame: Bytes) -> Result[Bytes, Error] {
  if frame.len() < strm.HEADER_BYTES {
    return Err(TransportError.Malformed(message: "frame is shorter than its header"))
  }
  if frame.len() > strm.MAX_FRAME_BYTES {
    return Err(TransportError.Bounds(message: f"frame has {frame.len()} bytes"))
  }
  Ok(bytes.concat([bytes.pack_be(frame.len(), 4)?, frame]))
}

## Validates a TCP length prefix and returns the declared frame length.
export pure tcp_frame_length(prefix: Bytes) -> Result[Int, Error] {
  if prefix.len() != 4 {
    return Err(TransportError.Malformed(message: "TCP length prefix must be 4 bytes"))
  }
  let length = bytes.unpack_be(prefix, 4, 0)?
  if length < strm.HEADER_BYTES {
    return Err(TransportError.Malformed(message: f"TCP frame length {length} is too short"))
  }
  if length > strm.MAX_FRAME_BYTES {
    return Err(TransportError.Bounds(message: f"TCP frame length {length} exceeds bound"))
  }
  Ok(length)
}

## Sends one bounded TCP loopback frame.
export proc send_tcp_frame(conn: TcpConnection, frame: Bytes, timeout: Duration) -> Result[Unit, Error] {
  let wire = encode_tcp_frame(frame)?
  match conn.send(wire, timeout: timeout) {
    Ok(_) => Ok(())
    Err(NetError.Timeout {..}) => Err(TransportError.Timeout(message: "send timed out"))
    Err(failure) => Err(TransportError.Closed(message: failure.message), cause: failure)
  }
}

## Reads exactly `count` bytes from a connection with bounded reads.
export proc recv_exact(conn: TcpConnection, count: Int, timeout: Duration) -> Result[Bytes, Error] {
  if count < 0 or count > strm.MAX_FRAME_BYTES + 4 {
    return Err(TransportError.Bounds(message: f"read length {count} is out of range"))
  }
  if count == 0 { return bytes.zero(0) }
  var parts: List[Bytes] = []
  var have = 0
  while have < count {
    let received = conn.recv(max_bytes: count - have, timeout: timeout)
    match received {
      Ok(data) => {
        if data.len() == 0 {
          return Err(TransportError.Closed(message: "connection closed"))
        }
        parts += [data]
        have += data.len()
      }
      Err(NetError.Timeout {..}) => {
        return Err(TransportError.Timeout(message: "read timed out"))
      }
      Err(failure) => {
        return Err(TransportError.Closed(message: failure.message), cause: failure)
      }
    }
  }
  Ok(bytes.concat(parts))
}

## Reads one bounded TCP loopback frame.
export proc recv_tcp_frame(conn: TcpConnection, timeout: Duration) -> Result[Bytes, Error] {
  let prefix = recv_exact(conn, 4, timeout)?
  let length = tcp_frame_length(prefix)?
  recv_exact(conn, length, timeout)
}

pure utf8_b64(data: Bytes) -> Str {
  data.base64()
}

pure b64_bytes(text: Str) -> Result[Bytes, Error] {
  text.base64_decode()
}

pure empty_terminal(session_id: Str) -> TerminalRecord {
  TerminalRecord(
    term: terminal_name(session_id), rows: 24, cols: 80,
    output: [], last_seq: 0, input_seq: 0, line_buffer: "",
  )
}

## Builds a fresh durable session file.
export pure new_session_file(
  session_id: Str,
  device: Str,
  ops: List[Int],
  command: Str,
  workdir: Str,
  created_ms: Int,
  expires_ms: Int,
  token_bytes: Bytes,
) -> SessionFile {
  SessionFile(
    session: Session(
      id: session_id, device:, ops:, phase: .Ready, command:, workdir:,
      created_ms:, expires_ms:, task_id: session_task_id(session_id), seq: 0,
    ),
    token_b64: token_bytes.base64(),
    terminal: empty_terminal(session_id),
    pending: [],
    processed: [],
    high_water_ms: created_ms,
    lease: null,
  )
}

## Validates one durable session file.
export pure validate_session_file(sfile: SessionFile) -> Result[SessionFile, Error] {
  let session = sfile.session
  guard pairing.session_id_ok(session.id) else {
    return Err(SessionError.Malformed(message: f"invalid session id {session.id}"))
  }
  guard id.name_ok(session.device) else {
    return Err(SessionError.Malformed(message: f"invalid session device {session.device}"))
  }
  if !pairing.ops_ok(session.ops) {
    return Err(SessionError.Malformed(message: "invalid session ops"))
  }
  let command_bytes = bytes.from_text(session.command)
  if command_bytes.len() == 0 or command_bytes.len() > strm.MAX_COMMAND_BYTES {
    return Err(SessionError.Malformed(message: "invalid session command"))
  }
  if session.workdir.is_empty() {
    return Err(SessionError.Malformed(message: "session workdir is empty"))
  }
  if session.created_ms < 0 or session.expires_ms <= session.created_ms {
    return Err(SessionError.Malformed(message: "invalid session window"))
  }
  if session.seq < 0 {
    return Err(SessionError.Malformed(message: "session seq is negative"))
  }
  let session_id = session.id
  guard session.task_id == session_task_id(session_id) else {
    return Err(SessionError.Malformed(message: "session task id does not match the session"))
  }
  let token_bytes = b64_bytes(sfile.token_b64)?
  let token = pairing.decode_token(token_bytes)?
  if token.session_id != session.id or token.device != session.device {
    return Err(SessionError.Malformed(message: "session token does not belong to the session"))
  }
  if token.expires_ms != session.expires_ms {
    return Err(SessionError.Malformed(message: "session token expiry does not match"))
  }
  if token.ops != session.ops {
    return Err(SessionError.Malformed(message: "session token ops do not match"))
  }
  let terminal = sfile.terminal
  if terminal.term != terminal_name(session_id) {
    return Err(SessionError.Malformed(message: "terminal name does not match the session"))
  }
  if terminal.rows < 1 or terminal.rows > 65535 or terminal.cols < 1 or terminal.cols > 65535 {
    return Err(SessionError.Malformed(message: "invalid terminal size"))
  }
  if terminal.last_seq < 0 or terminal.input_seq < 0 {
    return Err(SessionError.Malformed(message: "invalid terminal sequence"))
  }
  if terminal.output.len() > MAX_TERMINAL_HISTORY_CHUNKS {
    return Err(SessionError.Bounds(message: "terminal history exceeds chunk bound"))
  }
  var total_bytes = 0
  var previous = 0
  for chunk in terminal.output {
    if chunk.seq <= previous or chunk.seq > terminal.last_seq {
      return Err(SessionError.Malformed(message: "terminal output sequence is not increasing"))
    }
    previous = chunk.seq
    let raw = b64_bytes(chunk.data_b64)?
    total_bytes += raw.len()
  }
  if total_bytes > MAX_TERMINAL_HISTORY_BYTES {
    return Err(SessionError.Bounds(message: "terminal history exceeds byte bound"))
  }
  if terminal.line_buffer.byte_len() > MAX_TERMINAL_LINE_BYTES {
    return Err(SessionError.Bounds(message: "terminal line buffer exceeds bound"))
  }
  if sfile.pending.len() > strm.MAX_PENDING_FRAMES {
    return Err(SessionError.Bounds(message: "pending frame queue exceeds bound"))
  }
  var previous_pending = 0
  for frame in sfile.pending {
    if frame.seq <= previous_pending or frame.seq < 0 {
      return Err(SessionError.Malformed(message: "pending frame sequence is not increasing"))
    }
    previous_pending = frame.seq
    if frame.op < 1 or frame.op > 17 {
      return Err(SessionError.Malformed(message: "pending frame op is out of range"))
    }
    if frame.request_id < 0 {
      return Err(SessionError.Malformed(message: "pending frame request id is negative"))
    }
    let raw = b64_bytes(frame.payload_b64)?
    if raw.len() > strm.MAX_PAYLOAD_BYTES {
      return Err(SessionError.Bounds(message: "pending frame payload exceeds bound"))
    }
  }
  if sfile.processed.len() > MAX_PROCESSED_RECORDS {
    return Err(SessionError.Bounds(message: "processed request table exceeds bound"))
  }
  for record in sfile.processed {
    if record.request_id < 0 or record.op < 1 or record.op > 17 {
      return Err(SessionError.Malformed(message: "processed request record is malformed"))
    }
    let raw = b64_bytes(record.payload_b64)?
    if raw.len() > strm.MAX_PAYLOAD_BYTES {
      return Err(SessionError.Bounds(message: "processed response exceeds bound"))
    }
  }
  if sfile.high_water_ms < 0 {
    return Err(SessionError.Malformed(message: "session high-water mark is negative"))
  }
  if let lease = sfile.lease {
    if lease.session_id != session_id {
      return Err(SessionError.Malformed(message: "session lease belongs to another session"))
    }
    if lease.expires_ms > session.expires_ms {
      return Err(SessionError.Malformed(message: "session lease outlives the session"))
    }
  }
  Ok(sfile)
}

## Loads one session file, or null when it does not exist.
export proc load_session_file(state_dir: Path, session_id: Str) -> Result[SessionFile?, Error] {
  guard pairing.session_id_ok(session_id) else {
    return Err(SessionError.Malformed(message: f"invalid session id {session_id}"))
  }
  let path = session_record_path(state_dir, session_id)
  let kind = path.kind()?
  if kind == null { return Ok(null) }
  if kind != "file" {
    return Err(SessionError.Malformed(message: "session record is not a regular file"))
  }
  let meta = path.metadata()?
  if meta.size > MAX_SESSION_FILE_BYTES {
    return Err(SessionError.Bounds(message: f"session record is {meta.size} bytes"))
  }
  let decoded = match json.decode(path.read_text()?) {
    Ok(value) => value
    Err(failure) => {
      return Err(SessionError.Malformed(message: failure.message), cause: failure)
    }
  }
  let parsed = match decoded.require(SessionFile) {
    Ok(value) => value
    Err(failure) => {
      return Err(SessionError.Malformed(message: failure.message), cause: failure)
    }
  }
  let checked = validate_session_file(parsed)?
  let expected_workdir = session_workdir(state_dir, session_id).display()
  if checked.session.workdir != expected_workdir {
    return Err(SessionError.Malformed(message: "session workdir is outside the state directory"))
  }
  Ok(checked)
}

## Loads every session file on the host.
export proc load_all_sessions(state_dir: Path) -> Result[List[SessionFile], Error] {
  let dir = state_dir / "sessions"
  let kind = dir.kind()?
  if kind == null { return Ok([]) }
  if kind != "dir" {
    return Err(SessionError.Malformed(message: "sessions path is not a directory"))
  }
  var ids: List[Str] = []
  for entry in fs.children(dir, ordered: true)? {
    if entry.kind != "file" { continue }
    if !entry.name.ends_with(".json") { continue }
    let id_text = entry.name[0..entry.name.byte_len() - 5]
    guard pairing.session_id_ok(id_text) else {
      return Err(SessionError.Malformed(message: f"invalid session record {entry.name}"))
    }
    ids += [id_text]
  }
  var out: List[SessionFile] = []
  for session_id in ids {
    guard let loaded = load_session_file(state_dir, session_id)? else {
      return Err(SessionError.NotFound(message: f"session {session_id} disappeared"))
    }
    out += [loaded]
  }
  if out.len() > 256 {
    return Err(SessionError.Bounds(message: "host session table exceeds bound"))
  }
  out
}

## Saves one session file atomically with mode 0600.
export proc save_session_file(state_dir: Path, sfile: SessionFile) -> Result[Unit, Error] {
  let checked = validate_session_file(sfile)?
  let expected_workdir = session_workdir(state_dir, checked.session.id).display()
  if checked.session.workdir != expected_workdir {
    return Err(SessionError.Malformed(message: "session workdir is outside the state directory"))
  }
  let dir = state_dir / "sessions"
  let kind = dir.kind()?
  if kind == null {
    dir.mkdir()?
    dir.chmod(0o700)?
  } else if kind != "dir" {
    return Err(SessionError.Malformed(message: "sessions path is not a directory"))
  }
  let target = session_record_path(state_dir, checked.session.id)
  let text = json.encode(checked)?
  write_private_atomic(target, bytes.from_text(text + "\n"))
}

pure count_device_sessions(sessions: List[SessionFile], device: Str) -> Int {
  var count = 0
  for existing in sessions {
    if existing.session.device == device { count += 1 }
  }
  count
}

## Removes one session's durable record, workdir and host markers.
export proc remove_session(state_dir: Path, sfile: SessionFile) -> Result[Unit, Error] {
  let session_id = sfile.session.id
  session_record_path(state_dir, session_id).remove()?
  let workdir = session_workdir(state_dir, session_id)
  if workdir.kind()? != null { workdir.remove()? }
  cont.remove_markers(state_dir, session_id)?
  let goal = fp"{sfile.session.workdir}"
  let _ = goal
  Ok(())
}

## Prunes Ended and expired sessions (oldest first) until the host and device
## session limits have room; returns the number removed.
export proc prune_sessions(state_dir: Path, now_ms: Int) -> Result[Int, Error] {
  let sessions = load_all_sessions(state_dir)?
  var candidates: List[SessionFile] = []
  for existing in sessions {
    let expired = effective_time(existing, now_ms) >= existing.session.expires_ms
    if existing.session.phase == .Ended or expired {
      candidates += [existing]
    }
  }
  let ordered = candidates |> sort-by .session.created_ms
  var removed = 0
  for candidate in ordered {
    let _ = candidate
    let current = load_all_sessions(state_dir)?
    var device_count = count_device_sessions(current, candidate.session.device)
    if current.len() < MAX_SESSIONS_TOTAL and device_count < MAX_SESSIONS_PER_DEVICE {
      break
    }
    let _ = device_count
    remove_session(state_dir, candidate)?
    removed += 1
  }
  Ok(removed)
}

## Effective session time: never earlier than the session high-water mark.
export pure session_effective_time(sfile: SessionFile, now_ms: Int) -> Int {
  if now_ms > sfile.high_water_ms { now_ms } else { sfile.high_water_ms }
}

## Alias used by pruning checks.
export pure effective_time(sfile: SessionFile, now_ms: Int) -> Int {
  session_effective_time(sfile, now_ms)
}

## Creates a new durable session with its 0700 workdir.
export proc create_session(
  state_dir: Path,
  token: pairing.SessionToken,
  token_bytes: Bytes,
  now_ms: Int,
  command: Str,
) -> Result[SessionFile, Error] {
  let checked = pairing.validate_token(token)?
  var sessions = load_all_sessions(state_dir)?
  for existing in sessions {
    if existing.session.id == checked.session_id {
      return Err(SessionError.Conflict(message: f"session {checked.session_id} already exists"))
    }
  }
  var device_count = count_device_sessions(sessions, checked.device)
  if sessions.len() >= MAX_SESSIONS_TOTAL or device_count >= MAX_SESSIONS_PER_DEVICE {
    let _ = prune_sessions(state_dir, now_ms)?
    sessions = load_all_sessions(state_dir)?
    device_count = count_device_sessions(sessions, checked.device)
  }
  if sessions.len() >= MAX_SESSIONS_TOTAL {
    return Err(SessionError.Bounds(message: "host session table is full"))
  }
  if device_count >= MAX_SESSIONS_PER_DEVICE {
    return Err(SessionError.Bounds(message: "device session limit reached"))
  }
  let sessions_dir = state_dir / "sessions"
  let kind = sessions_dir.kind()?
  if kind == null {
    sessions_dir.mkdir()?
    sessions_dir.chmod(0o700)?
  } else if kind != "dir" {
    return Err(SessionError.Malformed(message: "sessions path is not a directory"))
  }
  let workdir = session_workdir(state_dir, checked.session_id)
  let workdir_kind = workdir.kind()?
  if workdir_kind == null {
    workdir.mkdir(parents: false)?
    workdir.chmod(0o700)?
  } else if workdir_kind != "dir" {
    return Err(SessionError.Conflict(message: "session workdir already exists"))
  }
  let sfile = new_session_file(
    checked.session_id, checked.device, checked.ops, command, workdir.display(),
    now_ms, checked.expires_ms, token_bytes,
  )
  save_session_file(state_dir, sfile)?
  Ok(sfile)
}

## Lists sessions owned by one device, sorted by id.
export proc list_sessions(state_dir: Path, device: Str) -> Result[List[Session], Error] {
  let sessions = load_all_sessions(state_dir)?
  var out: List[Session] = []
  for sfile in sessions {
    if sfile.session.device == device { out += [sfile.session] }
  }
  Ok(out)
}

## Appends one terminal output chunk and trims history to its bounds.
export pure append_terminal_output(
  terminal: TerminalRecord,
  data: Bytes,
) -> TerminalRecord {
  let seq = terminal.last_seq + 1
  var output = [@terminal.output, TerminalChunk(seq:, data_b64: utf8_b64(data))]
  var total = 0
  for chunk in output {
    total += b64_bytes(chunk.data_b64)?.len()
  }
  while output.len() > MAX_TERMINAL_HISTORY_CHUNKS or total > MAX_TERMINAL_HISTORY_BYTES {
    if output.len() == 0 { break }
    let removed = output[0]
    total -= b64_bytes(removed.data_b64)?.len()
    var rest: List[TerminalChunk] = []
    var position = 0
    for chunk in output {
      if position > 0 { rest += [chunk] }
      position += 1
    }
    output = rest
  }
  TerminalRecord(
    term: terminal.term, rows: terminal.rows, cols: terminal.cols,
    output:, last_seq: seq, input_seq: terminal.input_seq,
    line_buffer: terminal.line_buffer,
  )
}

## Result of processing one terminal input frame.
export type TerminalInputResult = {file: SessionFile, acked_seq: Int, run_task: Bool}

## Processes one terminal input frame, echoing complete lines and detecting `script`.
export pure terminal_input_state(
  sfile: SessionFile,
  term: Str,
  input: Bytes,
) -> Result[TerminalInputResult, Error] {
  if term != sfile.terminal.term {
    return Err(SessionError.NotFound(message: f"unknown terminal {term}"))
  }
  if input.len() > strm.MAX_TERMINAL_INPUT_BYTES {
    return Err(SessionError.Bounds(message: f"terminal input is {input.len()} bytes"))
  }
  let text = match input.utf8() {
    Ok(value) => value
    Err(_) => {
      return Err(SessionError.Malformed(message: "terminal input is not valid UTF-8"))
    }
  }
  var terminal = sfile.terminal
  var buffer = terminal.line_buffer + text
  var run_task = false
  let pieces = buffer.split("\n")
  var complete: List[Str] = []
  var last_index = pieces.len() - 1
  var position = 0
  for piece in pieces {
    if position < last_index {
      var line = piece
      if line.ends_with("\r") { line = line[0..line.byte_len() - 1] }
      complete += [line]
    }
    position += 1
  }
  buffer = pieces[last_index]
  if buffer.byte_len() > MAX_TERMINAL_LINE_BYTES {
    return Err(SessionError.Bounds(message: "terminal line buffer exceeds bound"))
  }
  for line in complete {
    let echo = bytes.from_text(f"OUT: {line}\n")
    terminal = append_terminal_output(terminal, echo)
    if line == SESSION_COMMAND { run_task = true }
  }
  terminal.line_buffer = buffer
  let acked = terminal.input_seq + 1
  terminal.input_seq = acked
  var file = sfile
  file.terminal = terminal
  Ok(TerminalInputResult(file: file, acked_seq: acked, run_task: run_task))
}

## Selects terminal output chunks after `from_seq` within response bounds.
export pure terminal_output_state(
  sfile: SessionFile,
  term: Str,
  from_seq: Int,
) -> Result[strm.TerminalOutputResponse, Error> {
  if term != sfile.terminal.term {
    return Err(SessionError.NotFound(message: f"unknown terminal {term}"))
  }
  if from_seq < 0 {
    return Err(SessionError.Malformed(message: "from_seq is negative"))
  }
  var chunks: List[Bytes] = []
  var total = 0
  var last_returned = from_seq
  var stopped = false
  for chunk in sfile.terminal.output {
    if chunk.seq <= from_seq { continue }
    let data = b64_bytes(chunk.data_b64)?
    if chunks.len() >= strm.MAX_OUTPUT_CHUNKS or total + data.len() > strm.MAX_TERMINAL_OUTPUT_BYTES {
      stopped = true
      break
    }
    chunks += [data]
    total += data.len()
    last_returned = chunk.seq
  }
  let cursor = if stopped { last_returned } else { sfile.terminal.last_seq }
  Ok(strm.TerminalOutputResponse(next_seq: cursor, chunks:))
}

## Resizes the session terminal within valid bounds.
export pure terminal_resize_state(
  sfile: SessionFile,
  term: Str,
  rows: Int,
  cols: Int,
) -> Result[SessionFile, Error] {
  if term != sfile.terminal.term {
    return Err(SessionError.NotFound(message: f"unknown terminal {term}"))
  }
  if rows < 1 or rows > 65535 or cols < 1 or cols > 65535 {
    return Err(SessionError.Bounds(message: "terminal size is out of range"))
  }
  var file = sfile
  file.terminal.rows = rows
  file.terminal.cols = cols
  Ok(file)
}

## Whether a relative path is safe for a session workdir.
export pure path_safe(path: Str) -> Bool {
  if path.is_empty() { return false }
  if path.byte_len() > strm.MAX_PATH_BYTES { return false }
  if path.starts_with("/") { return false }
  let raw = bytes.from_text(path)
  for value in raw {
    if value == 0 { return false }
  }
  for segment in path.split("/") {
    if segment.is_empty() or segment == "." or segment == ".." { return false }
  }
  true
}

pure segments_of(path: Str) -> List[Str] {
  var out: List[Str] = []
  for segment in path.split("/") { out += [segment] }
  out
}

## Resolves a relative path inside the workdir, refusing symlinks and escapes.
export proc resolve_workdir_path(workdir: Path, rel_path: Str) -> Result[Path, Error] {
  guard path_safe(rel_path) else {
    return Err(SessionError.Malformed(message: f"unsafe file path {rel_path}"))
  }
  var current = workdir
  for segment in segments_of(rel_path) {
    current = current / segment
    let kind = current.kind()?
    if kind != null and kind == "symlink" {
      return Err(SessionError.Malformed(message: "symlinks are refused"))
    }
  }
  Ok(current)
}

## Lists regular files below a workdir path, bounded to 256 entries.
export proc file_list(workdir: Path, rel_path: Str) -> Result[List[strm.FileEntry], Error] {
  var dir = workdir
  if !rel_path.is_empty() {
    dir = resolve_workdir_path(workdir, rel_path)?
  }
  let kind = dir.kind()?
  guard kind != null else {
    return Err(SessionError.NotFound(message: "directory not found"))
  }
  if kind == "symlink" { return Err(SessionError.Malformed(message: "symlinks are refused")) }
  if kind != "dir" { return Err(SessionError.NotFound(message: "not a directory")) }
  var entries: List[strm.FileEntry] = []
  for entry in fs.children(dir, ordered: true)? {
    if entry.kind != "file" { continue }
    if entries.len() >= strm.MAX_LIST_ENTRIES {
      return Err(SessionError.Bounds(message: "file list exceeds entry bound"))
    }
    entries += [strm.FileEntry(name: entry.name, size: entry.size)]
  }
  Ok(entries)
}

## Reads one bounded regular file from the session workdir.
export proc file_get(workdir: Path, rel_path: Str) -> Result[strm.FileGetResponse, Error] {
  let target = resolve_workdir_path(workdir, rel_path)?
  let kind = target.kind()?
  if kind == null { return Err(SessionError.NotFound(message: f"file {rel_path} not found")) }
  if kind == "symlink" { return Err(SessionError.Malformed(message: "symlinks are refused")) }
  if kind != "file" { return Err(SessionError.Malformed(message: "file path is not a regular file")) }
  let handle = match fs.open_file(target, writable: false) {
    Ok(file) => file
    Err(_) => {
      return Err(SessionError.Malformed(message: "file cannot be opened safely"))
    }
  }
  var closed = false
  defer { if !closed { let _ = handle.close() } }
  let size = handle.size()?
  if size > strm.MAX_FILE_BYTES {
    return Err(SessionError.Bounds(message: f"file is {size} bytes"))
  }
  let data = handle.read_at(0, size)?
  handle.close()?
  closed = true
  let sha = sha256_bytes(data)?
  Ok(strm.FileGetResponse(sha256: sha, data:))
}

## Atomically writes one bounded file into the session workdir.
export proc file_put(
  workdir: Path,
  rel_path: Str,
  expected_sha: Bytes,
  data: Bytes,
) -> Result[strm.FilePutResponse, Error] {
  let target = resolve_workdir_path(workdir, rel_path)?
  if expected_sha.len() != 32 {
    return Err(SessionError.Bounds(message: "expected sha256 must be 32 bytes"))
  }
  if data.len() > strm.MAX_FILE_BYTES {
    return Err(SessionError.Bounds(message: f"file payload is {data.len()} bytes"))
  }
  let sha = sha256_bytes(data)?
  if sha != expected_sha {
    return Err(SessionError.Conflict(message: "sha256 mismatch"))
  }
  let segments = segments_of(rel_path)
  var parent = workdir
  var index = 0
  while index < segments.len() - 1 {
    parent = parent / segments[index]
    let kind = parent.kind()?
    if kind == null {
      parent.mkdir(parents: false)?
      parent.chmod(0o700)?
    } else if kind == "symlink" {
      return Err(SessionError.Malformed(message: "symlinks are refused"))
    } else if kind != "dir" {
      return Err(SessionError.Malformed(message: "parent path is not a directory"))
    }
    index += 1
  }
  let target_kind = target.kind()?
  if target_kind != null {
    if target_kind == "symlink" {
      return Err(SessionError.Malformed(message: "symlinks are refused"))
    }
    if target_kind != "file" {
      return Err(SessionError.Malformed(message: "target is not a regular file"))
    }
  }
  let token = random.secure_bytes(8)?.hex()
  let temp = fp"{parent}/.{target.basename()}.{token}.tmp"
  var keep = false
  defer { if !keep { let _ = temp.remove() } }
  let handle = fs.open_file(temp, writable: true, create: true, exclusive: true)?
  var closed = false
  defer { if !closed { let _ = handle.close() } }
  temp.chmod(0o600)?
  handle.write_at(0, data)?
  handle.sync()?
  handle.close()?
  closed = true
  temp.rename(to: target, overwrite: true)?
  keep = true
  fs.fsync(parent)?
  Ok(strm.FilePutResponse(sha256: sha))
}

pure committable_sessions(sessions: List[SessionFile], except_id: Str) -> List[adm.ExecLease] {
  var leases: List[adm.ExecLease] = []
  for sfile in sessions {
    if sfile.session.id == except_id { continue }
    if let lease = sfile.lease {
      leases += [lease]
    }
  }
  leases
}

proc build_committed(
  sessions: List[SessionFile],
  except_id: Str,
  session: Session,
  now_ms: Int,
  lease_expires_ms: Int,
  limits: HostLimits,
) -> adm.Committed {
  var committed = adm.empty_committed(session.device, lease_expires_ms, now_ms)
  committed.memory_bytes = limits.committed_memory_bytes
  committed.pids = limits.committed_pids
  for lease in committable_sessions(sessions, except_id) {
    if adm.lease_live(lease, now_ms) {
      committed.memory_bytes += lease.memory_bytes
      committed.pids += lease.pids
      committed.leases = committed.leases.set(lease.lease_id, lease)
    }
  }
  committed
}

pure admission_error(refusal: Error) -> Error {
  SessionError.Admission(
    message: f"admission refused: {adm.refusal_code(refusal)} {adm.refusal_text(refusal)}",
  )
}

pure lease_expiry(session_expires_ms: Int, now_ms: Int, lease_ms: Int) -> Int {
  if lease_ms <= 0 { return session_expires_ms }
  let candidate = now_ms + lease_ms
  if candidate < session_expires_ms { candidate } else { session_expires_ms }
}

proc ensure_session_lease(
  state_dir: Path,
  sfile: SessionFile,
  now_ms: Int,
  limits: HostLimits,
) -> Result[SessionFile, Error] {
  if let existing = sfile.lease {
    if !adm.lease_live(existing, now_ms) or existing.session_id != sfile.session.id {
      return Err(SessionError.Admission(
        message: "admission refused: 78 execution lease expired",
      ))
    }
    return Ok(sfile)
  }
  let sessions = load_all_sessions(state_dir)?
  let expires = lease_expiry(sfile.session.expires_ms, now_ms, limits.lease_ms)
  let committed = build_committed(sessions, sfile.session.id, sfile.session, now_ms, expires, limits)
  let request = adm.AdmissionRequest(
    session_id: sfile.session.id, class: limits.budget.class,
    name: f"sess-{sfile.session.id}", memory_bytes: DEFAULT_SESSION_MEMORY_BYTES,
    pids: DEFAULT_SESSION_PIDS, command: sfile.session.command,
  )
  let lease = match adm.admit(limits.budget, committed, request) {
    Ok(value) => value
    Err(refusal) => {
      return Err(admission_error(refusal))
    }
  }
  let committed_with = match adm.commit_lease(limits.budget, committed, lease) {
    Ok(value) => value
    Err(refusal) => {
      return Err(admission_error(refusal))
    }
  }
  let _ = committed_with
  var updated = sfile
  updated.lease = lease
  save_session_file(state_dir, updated)?
  Ok(updated)
}

pure wrap_continuation(failure: Error) -> Error {
  let code = cont.continuation_error_code(failure)
  if code == 10 { return SessionError.Doubt(message: failure.message) }
  if code == 8 { return SessionError.Conflict(message: failure.message) }
  if code == 7 { return SessionError.Bounds(message: failure.message) }
  SessionError.Malformed(message: failure.message)
}

pure find_task(tasks: List[cont.Task], task_id: Str) -> cont.Task? {
  for task in tasks {
    if task.id == task_id { return task }
  }
  null
}

proc ensure_session_task(
  store: cont.Continuation,
  session: Session,
) -> Result[cont.Continuation, Error] {
  if let existing = find_task(store.state.tasks, session.task_id) {
    let _ = existing
    return Ok(store)
  }
  let sha = session_task_sha256(session.id)?
  let key = session_effect_key(session.id)
  let task = cont.Task(
    id: session.task_id, kind: "session", phase: .Ready,
    input_sha256: sha, steps_completed: 0,
    effects: [cont.TaskEffect(key:, replay: .Once, input_sha256: sha)],
  )
  let updated = match cont.submit(store, task) {
    Ok(value) => value
    Err(failure) => {
      return Err(wrap_continuation(failure))
    }
  }
  Ok(updated)
}

## Submits the session task when it is not yet recorded.
export proc prepare_session_task(state_dir: Path, session: Session) -> Result[Unit, Error] {
  let store = match cont.open(state_dir) {
    Ok(value) => value
    Err(failure) => {
      return Err(wrap_continuation(failure))
    }
  }
  let updated = ensure_session_task(store, session)?
  let _ = updated
  Ok(())
}

proc commit_effect_step(
  store: cont.Continuation,
  session: Session,
  effect: cont.TaskEffect,
  index: Int,
  outcome: cont.EffectState,
  result_sha256: Str,
) -> Result[cont.Continuation, Error] {
  var current_store = match cont.settle(store, effect.key, outcome, result_sha256) {
    Ok(value) => value
    Err(failure) => {
      return Err(wrap_continuation(failure))
    }
  }
  if outcome != .Applied { return Ok(current_store) }
  guard let current = find_task(current_store.state.tasks, session.task_id) else {
    return Ok(current_store)
  }
  if current.steps_completed == index and current.phase != .Done {
    let action = cont.Action(
      task_id: current.id, task_kind: current.kind, effect_index: index,
      effect_key: effect.key, replay: effect.replay, input_sha256: effect.input_sha256,
    )
    current_store = match cont.commit(current_store, action) {
      Ok(value) => value
      Err(failure) => {
        return Err(wrap_continuation(failure))
      }
    }
  }
  Ok(current_store)
}

proc reconcile_continuation(
  state_dir: Path,
  session: Session,
) -> Result[cont.Continuation, Error] {
  var store = match cont.open(state_dir) {
    Ok(value) => value
    Err(failure) => {
      return Err(wrap_continuation(failure))
    }
  }
  guard let task = find_task(store.state.tasks, session.task_id) else {
    return Ok(store)
  }
  var index = 0
  for effect in task.effects {
    if effect.key in store.state.effects {
      let status = store.state.effects.get(effect.key)?
      if status.state == .Doubt {
        let marker_sha = match cont.marker_sha256(state_dir, session.id, effect.key) {
          Ok(value) => value
          Err(failure) => {
            return Err(wrap_continuation(failure))
          }
        }
        if let sha = marker_sha {
          let expected = status.result_sha256
          let matches = match cont.marker_matches(
            state_dir, session.id, effect.key, effect.input_sha256, expected,
          ) {
            Ok(value) => value
            Err(failure) => {
              return Err(wrap_continuation(failure))
            }
          }
          if matches and sha == expected {
            store = commit_effect_step(store, session, effect, index, .Applied, expected)?
          }
        } else {
          store = commit_effect_step(store, session, effect, index, .NotApplied, "")?
        }
      }
    }
    index += 1
  }
  Ok(store)
}

# Executes the session's own continuation task only: reconcile its doubt, then
# start and commit at most one effect for `updated.session.task_id`. Other
# sessions' pending or doubtful tasks never affect this session.
proc execute_session_task(
  state_dir: Path,
  sfile: SessionFile,
  now_ms: Int,
  limits: HostLimits,
) -> Result[SessionFile, Error] {
  var updated = ensure_session_lease(state_dir, sfile, now_ms, limits)?
  var store = reconcile_continuation(state_dir, updated.session)?
  store = ensure_session_task(store, updated.session)?
  let step = match cont.next_step_for_task(store, updated.session.task_id) {
    Ok(value) => value
    Err(failure) => {
      return Err(wrap_continuation(failure))
    }
  }
  store = step.store
  if let action = step.action {
    if action.task_id != updated.session.task_id {
      return Err(SessionError.Conflict(message: "continuation returned another session's action"))
    }
    let live = if let lease = updated.lease {
      adm.lease_live(lease, now_ms) and lease.session_id == updated.session.id
    } else {
      false
    }
    if !live {
      return Err(SessionError.Admission(message: "admission refused: 78 execution lease expired"))
    }
    let expected = match cont.scripted_task(
      state_dir, updated.session.id, action.effect_key, action.input_sha256,
    ) {
      Ok(value) => value
      Err(failure) => {
        return Err(wrap_continuation(failure))
      }
    }
    store = commit_effect_step(store, updated.session, cont.TaskEffect(
      key: action.effect_key, replay: action.replay, input_sha256: action.input_sha256,
    ), action.effect_index, .Applied, expected)?
    updated.session.seq += 1
    updated.session.phase = .Running
    save_session_file(state_dir, updated)?
  } else {
    if updated.session.phase == .Ready or updated.session.phase == .Detached {
      updated.session.phase = .Running
    }
    save_session_file(state_dir, updated)?
  }
  let _ = store
  Ok(updated)
}

proc require_live_session(sfile: SessionFile, now_ms: Int) -> Result[Int, Error] {
  let effective = session_effective_time(sfile, now_ms)
  if effective >= sfile.session.expires_ms {
    return Err(SessionError.Expired(message: "session token expired"))
  }
  if sfile.session.phase == .Ended {
    return Err(SessionError.Conflict(message: "session already ended"))
  }
  Ok(effective)
}

## Attaches a session, starting or reconciling its scripted task.
export proc session_attach(
  state_dir: Path,
  sfile: SessionFile,
  now_ms: Int,
  limits: HostLimits,
) -> Result[SessionFile, Error] {
  let effective = require_live_session(sfile, now_ms)?
  var current = sfile
  current.high_water_ms = effective
  execute_session_task(state_dir, current, effective, limits)
}

## Detaches a session while keeping its terminal and task state.
export proc session_detach(state_dir: Path, sfile: SessionFile) -> Result[SessionFile, Error] {
  if sfile.session.phase == .Ended {
    return Err(SessionError.Conflict(message: "session already ended"))
  }
  var updated = sfile
  updated.session.phase = .Detached
  save_session_file(state_dir, updated)?
  Ok(updated)
}

## Result of resuming one session.
export type SessionResumeResult = {
  file: SessionFile,
  pending: List[strm.PendingFrame],
  delivered_count: Int,
}

pure pending_frame_size(record: PendingRecord) -> Result[Int, Error] {
  let raw = b64_bytes(record.payload_b64)?
  Ok(4 + 1 + 4 + 4 + raw.len())
}

## Resumes a session, reconciling continuation doubt and returning pending
## frames after `from_seq` that fit in one response frame; the rest stay
## queued for a later resume.
export proc session_resume(
  state_dir: Path,
  sfile: SessionFile,
  from_seq: Int,
  now_ms: Int,
  limits: HostLimits,
) -> Result[SessionResumeResult, Error] {
  let effective = require_live_session(sfile, now_ms)?
  if from_seq < 0 { return Err(SessionError.Malformed(message: "from_seq is negative")) }
  var current = sfile
  current.high_water_ms = effective
  current = match execute_session_task(state_dir, current, effective, limits) {
    Ok(value) => value
    Err(failure) => {
      return Err(failure)
    }
  }
  let id_len = current.session.id.byte_len()
  let base = 2 + id_len + 1 + 4 + 2
  let budget = strm.MAX_PAYLOAD_BYTES - base
  var pending: List[strm.PendingFrame] = []
  var used = 0
  var consumed = 0
  var delivered: List[Int] = []
  var position = 0
  for record in current.pending {
    if record.seq <= from_seq {
      consumed += 1
      position += 1
      continue
    }
    if pending.len() >= strm.MAX_PENDING_FRAMES { break }
    let size = pending_frame_size(record)?
    if used + size > budget { break }
    let raw = b64_bytes(record.payload_b64)?
    pending += [strm.PendingFrame(seq: record.seq, op: record.op, request_id: record.request_id, payload: raw)]
    used += size
    consumed += 1
    delivered += [position]
    position += 1
  }
  let _ = delivered
  Ok(SessionResumeResult(file: current, pending:, delivered_count: consumed))
}

## Clears the first `count` pending records after a successful resume response.
export proc clear_pending_count(
  state_dir: Path,
  sfile: SessionFile,
  count: Int,
) -> Result[SessionFile, Error] {
  if count <= 0 { return Ok(sfile) }
  var remaining: List[PendingRecord] = []
  var position = 0
  for record in sfile.pending {
    if position >= count { remaining += [record] }
    position += 1
  }
  var updated = sfile
  updated.pending = remaining
  save_session_file(state_dir, updated)?
  Ok(updated)
}

## Clears the pending response queue after a successful resume response.
export proc clear_pending(state_dir: Path, sfile: SessionFile) -> Result[SessionFile, Error] {
  var updated = sfile
  updated.pending = []
  save_session_file(state_dir, updated)?
  Ok(updated)
}

## Appends one pending response frame (op, request id, payload) for later
## SessionResume delivery.
export proc queue_pending(
  state_dir: Path,
  session_id: Str,
  op_code: Int,
  request_id: Int,
  payload: Bytes,
) -> Result[Unit, Error] {
  guard let loaded = load_session_file(state_dir, session_id)? else {
    return Err(SessionError.NotFound(message: f"unknown session {session_id}"))
  }
  if loaded.pending.len() >= strm.MAX_PENDING_FRAMES {
    return Err(SessionError.Bounds(message: "pending frame queue is full"))
  }
  if op_code < 1 or op_code > 17 {
    return Err(SessionError.Malformed(message: "pending op code is out of range"))
  }
  var updated = loaded
  let seq = updated.session.seq + 1
  updated.session.seq = seq
  updated.pending = [@updated.pending, PendingRecord(
    seq:, op: op_code, request_id:, payload_b64: payload.base64(),
  )]
  save_session_file(state_dir, updated)?
  Ok(())
}

## Whether an op is a mutating op whose duplicate request ids are answered
## from the processed-response cache instead of re-applying.
export pure mutating_op(op_code: Int) -> Bool {
  op_code == 3 or op_code == 8 or op_code == 10 or op_code == 11
}

## Cached response for a processed mutating request id, or null.
export pure cached_response(
  sfile: SessionFile,
  op_code: Int,
  request_id: Int,
) -> Result[Bytes?, Error] {
  for record in sfile.processed {
    if record.op == op_code and record.request_id == request_id {
      let value: Bytes? = b64_bytes(record.payload_b64)?
      return Ok(value)
    }
  }
  let missing: Bytes? = null
  Ok(missing)
}

## Remembers the response of a processed mutating request id, bounded to the
## most recent `MAX_PROCESSED_RECORDS` entries.
export proc remember_response(
  state_dir: Path,
  sfile: SessionFile,
  op_code: Int,
  request_id: Int,
  payload: Bytes,
) -> Result[SessionFile, Error] {
  var records: List[ProcessedRecord] = []
  for record in sfile.processed {
    if record.op == op_code and record.request_id == request_id { continue }
    records += [record]
  }
  records += [ProcessedRecord(request_id:, op: op_code, payload_b64: payload.base64())]
  while records.len() > MAX_PROCESSED_RECORDS {
    var rest: List[ProcessedRecord] = []
    var position = 0
    for record in records {
      if position > 0 { rest += [record] }
      position += 1
    }
    records = rest
  }
  var updated = sfile
  updated.processed = records
  save_session_file(state_dir, updated)?
  Ok(updated)
}

## Loads the client-side persisted session token.
export proc load_client_state(state_dir: Path) -> Result[ClientState?, Error] {
  let path = state_dir / "client-state.json"
  let kind = path.kind()?
  if kind == null { return Ok(null) }
  if kind != "file" {
    return Err(SessionError.Malformed(message: "client state is not a regular file"))
  }
  let size = path.metadata()?.size
  if size > 65536 { return Err(SessionError.Bounds(message: "client state exceeds bound")) }
  let decoded = json.decode(path.read_text()?)?.require(ClientState)?
  let token = pairing.decode_token(b64_bytes(decoded.token_b64)?)?
  if token.session_id != decoded.session_id or token.device != decoded.device {
    return Err(SessionError.Malformed(message: "client state token does not match"))
  }
  Ok(decoded)
}

## Saves the client-side persisted session token with mode 0600.
export proc save_client_state(state_dir: Path, state: ClientState) -> Result[Unit, Error] {
  let token = pairing.decode_token(b64_bytes(state.token_b64)?)?
  if token.session_id != state.session_id or token.device != state.device {
    return Err(SessionError.Malformed(message: "client state token does not match"))
  }
  let text = json.encode(state)?
  write_private_atomic(state_dir / "client-state.json", bytes.from_text(text + "\n"))
}

## Atomically writes a private file: temp 0600, fsync, rename, directory fsync.
export proc write_private_atomic(target: Path, data: Bytes) -> Result[Unit, Error] {
  let parent = target.parent()
  let token = random.secure_bytes(8)?.hex()
  let temp = fp"{parent}/.{target.basename()}.{token}.tmp"
  var keep = false
  defer { if !keep { let _ = temp.remove() } }
  let file = fs.open_file(temp, writable: true, create: true, exclusive: true)?
  var closed = false
  defer { if !closed { let _ = file.close() } }
  temp.chmod(0o600)?
  file.write_at(0, data)?
  file.sync()?
  file.close()?
  closed = true
  temp.rename(to: target, overwrite: true)?
  keep = true
  fs.fsync(parent)?
  Ok(())
}

## Performs one request/response exchange over a loopback connection.
export proc rpc(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  timeout: Duration,
) -> Result[strm.Frame, RpcError] {
  let frame = match strm.encode_frame(op, request_id, payload) {
    Ok(value) => value
    Err(failure) => {
      return Err(RpcError.Transport(message: failure.message), cause: failure)
    }
  }
  match send_tcp_frame(conn, frame, timeout) {
    Ok(_) => {}
    Err(failure) => {
      return Err(RpcError.Transport(message: failure.message), cause: failure)
    }
  }
  let raw = match recv_tcp_frame(conn, timeout) {
    Ok(value) => value
    Err(failure) => {
      return Err(RpcError.Transport(message: failure.message), cause: failure)
    }
  }
  let decoded = match strm.decode_frame(raw) {
    Ok(value) => value
    Err(failure) => {
      return Err(RpcError.Transport(message: failure.message), cause: failure)
    }
  }
  if decoded.op == .Failure {
    let error_payload = match strm.decode_error(decoded.payload) {
      Ok(value) => value
      Err(failure) => {
        return Err(RpcError.Transport(message: failure.message), cause: failure)
      }
    }
    return Err(RpcError.Remote(code: error_payload.code, text: error_payload.text))
  }
  if decoded.request_id != request_id {
    return Err(RpcError.Transport(message: "response request id does not match"))
  }
  Ok(decoded)
}

## Wire code and text of a remote RPC failure.
export type ErrorFields = {code: Int, text: Str}

## Translates a session-layer or remote failure to a wire code and text.
export pure rpc_error_fields(failure: RpcError) -> ErrorFields {
  match failure {
    RpcError.Remote { code, text } => ErrorFields(code: code, text: text)
    RpcError.Transport { message } => ErrorFields(code: 11, text: message)
  }
}

## Wire code for a stream-layer failure (encode/decode of frames or payloads).
export pure stream_error_code(failure: Error) -> Int {
  match failure {
    xerr.XnetError.Bounds {..} => 7
    xerr.XnetError.Unsupported {..} => 5
    xerr.XnetError.Invalid {..} => 5
    else => 11
  }
}

## Duration for a host read idle timeout from milliseconds, defaulting when
## zero or negative.
export pure idle_timeout(idle_ms: Int) -> Duration {
  if idle_ms <= 0 { return time.millis(IDLE_TIMEOUT_MS) }
  time.millis(idle_ms)
}

## Whether the read idle deadline has passed.
export pure idle_expired(deadline_ms: Int, now_ms: Int) -> Bool {
  now_ms >= deadline_ms
}

## Opens a loopback TCP connection labelled direct or relay.
export proc open_channel(
  host: Str,
  port: Int,
  path_label: Str,
  timeout: Duration,
) -> Result[TcpConnection, Error] {
  if path_label != "direct" and path_label != "relay" {
    return Err(SessionError.Malformed(message: f"invalid transport path {path_label}"))
  }
  match net.connect(host, port, timeout: timeout) {
    Ok(conn) => Ok(conn)
    Err(failure) => Err(TransportError.Closed(message: failure.message), cause: failure)
  }
}

## A connected channel with its per-connection server challenge.
export type Channel = {conn: TcpConnection, challenge: Bytes, path: Str}

## Reads the host's ServerChallenge frame that opens every connection.
export proc read_server_challenge(conn: TcpConnection, timeout: Duration) -> Result[Bytes, Error] {
  let raw = recv_tcp_frame(conn, timeout)?
  let frame = strm.decode_frame(raw)?
  if frame.op != .ServerChallenge {
    return Err(SessionError.Unauthenticated(message: "expected a server challenge frame"))
  }
  if frame.request_id != 0 {
    return Err(SessionError.Unauthenticated(message: "server challenge request id is not zero"))
  }
  let payload = strm.decode_server_challenge(frame.payload)?
  Ok(payload.challenge)
}

## Opens a channel and reads its server challenge.
export proc connect_session(
  host: Str,
  port: Int,
  path_label: Str,
  timeout: Duration,
) -> Result[Channel, Error] {
  let conn = open_channel(host, port, path_label, timeout)?
  let challenge = match read_server_challenge(conn, timeout) {
    Ok(value) => value
    Err(failure) => {
      let _ = conn.close()
      return Err(failure)
    }
  }
  Ok(Channel(conn:, challenge:, path: path_label))
}

## Sends one encoded response frame; an oversize payload becomes Error 7
## instead of closing the connection, and a transport failure queues the
## pending frame for SessionResume.
export proc send_response(
  conn: TcpConnection,
  state_dir: Path,
  session_id: Str?,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  timeout: Duration,
) -> Result[Unit, Error] {
  if payload.len() > strm.MAX_PAYLOAD_BYTES {
    return send_error(conn, request_id, 7, "response exceeds frame bound", timeout)
  }
  let frame = match strm.encode_frame(op, request_id, payload) {
    Ok(value) => value
    Err(failure) => {
      return send_error(conn, request_id, stream_error_code(failure), failure.message, timeout)
    }
  }
  if frame.len() > strm.MAX_FRAME_BYTES {
    return send_error(conn, request_id, 7, "response exceeds frame bound", timeout)
  }
  match send_tcp_frame(conn, frame, timeout) {
    Ok(_) => Ok(())
    Err(failure) => {
      if let id_text = session_id {
        let _ = try { queue_pending(state_dir, id_text, strm.op_code(op), request_id, payload)? }
      }
      Err(failure)
    }
  }
}

## Sends an Error response frame with text clipped on a UTF-8 boundary.
export proc send_error(
  conn: TcpConnection,
  request_id: Int,
  code: Int,
  text: Str,
  timeout: Duration,
) -> Result[Unit, Error] {
  let trimmed = truncate_utf8(text, strm.MAX_ERROR_TEXT_BYTES)
  let payload = strm.encode_error(strm.ErrorPayload(code:, text: trimmed))?
  let frame = strm.encode_frame(.Failure, request_id, payload)?
  send_tcp_frame(conn, frame, timeout)
}

## Starts the session host accept loop until its stop file appears.
export proc host_run(config: HostConfig, db: SqliteDb) -> Result[Unit, Error] {
  if !listen_host_ok(config.listen_host) {
    return Err(SessionError.Malformed(message: "host listens on loopback 127.0.0.1 only"))
  }
  let kind = config.state_dir.kind()?
  if kind == null {
    config.state_dir.mkdir()?
    config.state_dir.chmod(0o700)?
  } else if kind != "dir" {
    return Err(SessionError.Malformed(message: "state directory is missing"))
  }
  let listener = match net.listen(config.listen_host, config.listen_port) {
    Ok(value) => value
    Err(failure) => {
      return Err(SessionError.Malformed(message: failure.message), cause: failure)
    }
  }
  var closed = false
  defer { if !closed { let _ = listener.close() } }
  let port = listener.port
  print f"host listening={config.listen_host} port={port}"
  if let ready_path = config.ready_file {
    if !ready_path.is_empty() {
      let path = fp"{ready_path}"
      path.write_atomic(f"{config.listen_host}:{port}\n")?
      path.chmod(0o600)?
    }
  }
  var running = true
  while running {
    if let stop_path = config.stop_file {
      if !stop_path.is_empty() {
        let stop_kind = fp"{stop_path}".kind()?
        if stop_kind != null { running = false; break }
      }
    }
    match listener.accept(timeout: 100ms) {
      Ok(conn) => {
        let result = handle_connection(conn, config, db)
        let _ = conn.close()
        match result {
          Ok(_) => {}
          Err(failure) => {
            eprint f"host connection error: {failure.message}"
          }
        }
      }
      Err(NetError.Timeout {..}) => {}
      Err(failure) => {
        if running {
          return Err(SessionError.Malformed(message: failure.message), cause: failure)
        }
      }
    }
  }
  listener.close()?
  closed = true
  Ok(())
}

type Binding = {token: pairing.SessionToken, token_bytes: Bytes, session_id: Str, device: Str, ops: List[Int]}

proc send_frame_reply(
  conn: TcpConnection,
  state_dir: Path,
  session_id: Str?,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
) -> Result[Unit, Error] {
  send_response(conn, state_dir, session_id, op, request_id, payload, 5s)
}

proc reply_encoded(
  conn: TcpConnection,
  state_dir: Path,
  session_id: Str?,
  op: strm.Op,
  request_id: Int,
  encoded: Result[Bytes, Error],
) -> Result[Unit, Error] {
  match encoded {
    Ok(payload) => send_frame_reply(conn, state_dir, session_id, op, request_id, payload)
    Err(failure) => {
      let _ = send_error(conn, request_id, stream_error_code(failure), failure.message, 5s)
      Ok(())
    }
  }
}

proc decode_error_code(failure: Error) -> Int {
  stream_error_code(failure)
}

## Handles one host connection: sends the server challenge, then serves frames
## until idle timeout, stop request, peer close, or an unrecoverable refusal.
export proc handle_connection(
  conn: TcpConnection,
  config: HostConfig,
  db: SqliteDb,
) -> Result[Unit, Error] {
  let state_dir = config.state_dir
  let challenge = random.secure_bytes(strm.CHALLENGE_BYTES)?
  let challenge_payload = strm.encode_server_challenge(challenge)?
  let challenge_frame = match strm.encode_frame(.ServerChallenge, 0, challenge_payload) {
    Ok(value) => value
    Err(failure) => {
      return Err(SessionError.Malformed(message: failure.message), cause: failure)
    }
  }
  match send_tcp_frame(conn, challenge_frame, 5s) {
    Ok(_) => {}
    Err(_) => {
      return Ok(())
    }
  }
  var binding: Binding? = null
  var ticket_state = pairing.empty_state()
  var high_water_ms = 0
  let idle = idle_timeout(config.limits.idle_ms)
  let idle_ms = if config.limits.idle_ms > 0 { config.limits.idle_ms } else { IDLE_TIMEOUT_MS }
  var idle_deadline_ms = time.now() + idle_ms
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
    if stop_requested { return Ok(()) }
    let raw_result = recv_tcp_frame(conn, 100ms)
    let raw = match raw_result {
      Ok(value) => value
      Err(TransportError.Timeout {..}) => {
        if idle_expired(idle_deadline_ms, time.now()) {
          let bye_payload = strm.encode_bye_request(strm.ByeRequest(reason: 1))?
          let bye_frame = strm.encode_frame(.Bye, 0, bye_payload)?
          let _ = send_tcp_frame(conn, bye_frame, 1s)
          return Ok(())
        }
        continue
      }
      Err(TransportError.Closed {..}) => {
        return Ok(())
      }
      Err(failure) => {
        return Err(SessionError.Malformed(message: failure.message), cause: failure)
      }
    }
    idle_deadline_ms = time.now() + idle_ms
    let frame = match strm.decode_frame(raw) {
      Ok(value) => value
      Err(failure) => {
        let _ = send_error(conn, 0, stream_error_code(failure), failure.message, 5s)
        return Ok(())
      }
    }
    if frame.op == .Failure or frame.op == .ServerChallenge {
      let _ = send_error(conn, frame.request_id, 5, "unexpected error or challenge frame", 5s)
      return Ok(())
    }
    if frame.op == .PairRequest {
      let request = match strm.decode_pair_request(frame.payload) {
        Ok(value) => value
        Err(failure) => {
          let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
          return Ok(())
        }
      }
      let now_ms = time.now()
      let loaded_state = match pairing.load_state(state_dir) {
        Ok(value) => value
        Err(failure) => {
          let _ = send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
          return Ok(())
        }
      }
      ticket_state = loaded_state
      if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
      if request.kind == 1 {
        let session_id = match pairing.new_session_id() {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(())
          }
        }
        let redemption = match pairing.redeem_ticket(
          db, ticket_state, request.blob, request.signature, request.now_ms,
          now_ms, config.host_control_key, session_id, challenge,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        let token_bytes = pairing.encode_token(redemption.token)?
        let created = match create_session(
          state_dir, redemption.token, token_bytes, redemption.token.issued_ms, SESSION_COMMAND
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        match prepare_session_task(state_dir, created.session) {
          Ok(_) => {}
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        match pairing.save_state(state_dir, redemption.state) {
          Ok(_) => {}
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(())
          }
        }
        ticket_state = redemption.state
        if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
        let response = strm.PairResponsePayload(token: token_bytes, expires_ms: redemption.token.expires_ms)
        let payload = match strm.encode_pair_response(response) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        let send_result = send_frame_reply(conn, state_dir, session_id, .PairRequest, frame.request_id, payload)
        match send_result {
          Ok(_) => {
            binding = Binding(
              token: redemption.token, token_bytes:, session_id:, device: redemption.token.device,
              ops: redemption.token.ops,
            )
          }
          Err(_) => {
            return Ok(())
          }
        }
      } else {
        let authorized = match pairing.authorize_token(
          db, ticket_state, request.blob, request.signature, request.now_ms, now_ms, challenge,
        ) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, pairing.pair_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        let token_bytes = pairing.encode_token(authorized.token)?
        let session_id = authorized.token.session_id
        let loaded = match load_session_file(state_dir, session_id) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        guard let existing = loaded else {
          let _ = send_error(conn, frame.request_id, 6, "session token names no session", 5s)
          return Ok(())
        }
        if existing.session.device != authorized.token.device {
          let _ = send_error(conn, frame.request_id, 1, "session token device mismatch", 5s)
          return Ok(())
        }
        if b64_bytes(existing.token_b64)? != request.blob {
          let _ = send_error(conn, frame.request_id, 1, "session token does not match the stored token", 5s)
          return Ok(())
        }
        match pairing.save_state(state_dir, authorized.state) {
          Ok(_) => {}
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, 11, failure.message, 5s)
            return Ok(())
          }
        }
        ticket_state = authorized.state
        if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
        let response = strm.PairResponsePayload(token: token_bytes, expires_ms: authorized.token.expires_ms)
        let payload = strm.encode_pair_response(response)?
        match send_frame_reply(conn, state_dir, session_id, .PairRequest, frame.request_id, payload) {
          Ok(_) => {
            binding = Binding(
              token: authorized.token, token_bytes:, session_id:, device: authorized.token.device,
              ops: authorized.token.ops,
            )
          }
          Err(_) => {
            return Ok(())
          }
        }
      }
      continue
    }
    guard let bound = binding else {
      let _ = send_error(conn, frame.request_id, 1, "unauthenticated session request", 5s)
      return Ok(())
    }
    let op_state = match pairing.load_state(state_dir) {
      Ok(value) => value
      Err(failure) => {
        let _ = send_error(conn, frame.request_id, 11, failure.message, 5s)
        continue
      }
    }
    if bound.session_id in op_state.revoked_sessions {
      let _ = send_error(conn, frame.request_id, 4, "session is revoked", 5s)
      return Ok(())
    }
    ticket_state = op_state
    if ticket_state.high_water_ms > high_water_ms { high_water_ms = ticket_state.high_water_ms }
    let raw_now = time.now()
    if raw_now > high_water_ms { high_water_ms = raw_now }
    if high_water_ms > ticket_state.high_water_ms {
      ticket_state.high_water_ms = high_water_ms
      let _ = try { pairing.save_state(state_dir, ticket_state)? }
    }
    if !strm.op_authorized(bound.ops, frame.op) {
      let _ = send_error(conn, frame.request_id, 2, "op is outside the ticket scope", 5s)
      continue
    }
    match pairing.check_device_lease(db, bound.device, high_water_ms) {
      Ok(_) => {}
      Err(failure) => {
        let code = pairing.pair_error_code(failure)
        let _ = send_error(conn, frame.request_id, code, failure.message, 5s)
        if code == 3 or code == 4 or code == 6 { return Ok(()) }
        continue
      }
    }
    if high_water_ms >= bound.token.expires_ms {
      let _ = send_error(conn, frame.request_id, 3, "session token expired", 5s)
      return Ok(())
    }
    let loaded = match load_session_file(state_dir, bound.session_id) {
      Ok(value) => value
      Err(failure) => {
        let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
        continue
      }
    }
    guard let current = loaded else {
      let _ = send_error(conn, frame.request_id, 1, "session no longer exists", 5s)
      return Ok(())
    }
    var sfile = current
    if high_water_ms > sfile.high_water_ms {
      sfile.high_water_ms = high_water_ms
      save_session_file(state_dir, sfile)?
    }
    if sfile.session.device != bound.device {
      let _ = send_error(conn, frame.request_id, 2, "session belongs to another device", 5s)
      continue
    }
    if sfile.session.phase == .Ended {
      let _ = send_error(conn, frame.request_id, 8, "session ended", 5s)
      continue
    }
    let op_number = strm.op_code(frame.op)
    if mutating_op(op_number) {
      let cached = match cached_response(sfile, op_number, frame.request_id) {
        Ok(value) => value
        Err(failure) => {
          let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
          continue
        }
      }
      if let cached_payload = cached {
        let sent = send_frame_reply(conn, state_dir, bound.session_id, frame.op, frame.request_id, cached_payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
        continue
      }
    }
    match frame.op {
      strm.PairRequest => {
        return Ok(())
      }
      strm.ServerChallenge => {
        return Ok(())
      }
      strm.SessionList => {
        let sessions = match list_sessions(state_dir, bound.device) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        var summaries: List[strm.SessionSummary] = []
        for session in sessions {
          if summaries.len() >= strm.MAX_SESSIONS { break }
          summaries += [strm.SessionSummary(
            id: session.id, phase: phase_code(session.phase), command: session.command,
          )]
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .SessionList, frame.request_id,
          strm.encode_session_list_response(strm.SessionListResponse(sessions: summaries)),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.SessionAttach => {
        let request = match strm.decode_session_attach_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        let updated = match session_attach(state_dir, sfile, high_water_ms, config.limits) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let payload = match strm.encode_session_attach_response(strm.SessionAttachResponse(
          id: updated.session.id, phase: phase_code(updated.session.phase),
          last_seq: updated.terminal.last_seq,
        )) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let remembered = match remember_response(state_dir, updated, op_number, frame.request_id, payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        sfile = remembered
        let sent = send_frame_reply(conn, state_dir, bound.session_id, .SessionAttach, frame.request_id, payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.SessionDetach => {
        let request = match strm.decode_session_detach_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        let updated = match session_detach(state_dir, sfile) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let payload = match strm.encode_session_detach_response(strm.SessionDetachResponse(
          id: updated.session.id, phase: phase_code(updated.session.phase),
        )) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        sfile = updated
        let sent = send_frame_reply(conn, state_dir, bound.session_id, .SessionDetach, frame.request_id, payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.SessionResume => {
        let request = match strm.decode_session_resume_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        let resumed = match session_resume(state_dir, sfile, request.from_seq, high_water_ms, config.limits) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let response = strm.SessionResumeResponse(
          id: resumed.file.session.id, phase: phase_code(resumed.file.session.phase),
          next_seq: resumed.file.terminal.last_seq, pending: resumed.pending,
        )
        let payload = match strm.encode_session_resume_response(response) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        match send_frame_reply(conn, state_dir, bound.session_id, .SessionResume, frame.request_id, payload) {
          Ok(_) => {
            sfile = match clear_pending_count(state_dir, resumed.file, resumed.delivered_count) {
              Ok(value) => value
              Err(_) => resumed.file
            }
          }
          Err(_) => return Ok(())
        }
      }
      strm.FileList => {
        let request = match strm.decode_file_list_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let entries = match file_list(fp"{sfile.session.workdir}", request.path) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .FileList, frame.request_id,
          strm.encode_file_list_response(strm.FileListResponse(entries: entries)),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.FileGet => {
        let request = match strm.decode_file_get_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let response = match file_get(fp"{sfile.session.workdir}", request.path) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .FileGet, frame.request_id,
          strm.encode_file_get_response(response),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.FilePut => {
        let request = match strm.decode_file_put_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let response = match file_put(fp"{sfile.session.workdir}", request.path, request.sha256, request.data) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let payload = match strm.encode_file_put_response(response) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        sfile = match remember_response(state_dir, sfile, op_number, frame.request_id, payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = send_frame_reply(conn, state_dir, bound.session_id, .FilePut, frame.request_id, payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.TerminalAttach => {
        let request = match strm.decode_terminal_attach_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.id != bound.session_id {
          let _ = send_error(conn, frame.request_id, 2, "session is not bound to this token", 5s)
          continue
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .TerminalAttach, frame.request_id,
          strm.encode_terminal_attach_response(strm.TerminalAttachResponse(
            term: sfile.terminal.term, next_seq: sfile.terminal.last_seq,
          )),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.TerminalInput => {
        let request = match strm.decode_terminal_input_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let processed = match terminal_input_state(sfile, request.term, request.input) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        var updated = processed.file
        if processed.run_task {
          updated = match execute_session_task(state_dir, updated, high_water_ms, config.limits) {
            Ok(value) => value
            Err(failure) => {
              let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
              continue
            }
          }
        }
        save_session_file(state_dir, updated)?
        let payload = match strm.encode_terminal_input_response(strm.TerminalInputResponse(
          acked_seq: processed.acked_seq,
        )) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        sfile = match remember_response(state_dir, updated, op_number, frame.request_id, payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = send_frame_reply(conn, state_dir, bound.session_id, .TerminalInput, frame.request_id, payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.TerminalResize => {
        let request = match strm.decode_terminal_resize(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let updated = match terminal_resize_state(sfile, request.term, request.rows, request.cols) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let payload = match strm.encode_terminal_resize(request) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, stream_error_code(failure), failure.message, 5s)
            continue
          }
        }
        sfile = match remember_response(state_dir, updated, op_number, frame.request_id, payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        save_session_file(state_dir, sfile)?
        let sent = send_frame_reply(conn, state_dir, bound.session_id, .TerminalResize, frame.request_id, payload)
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.TerminalOutput => {
        let request = match strm.decode_terminal_output_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let response = match terminal_output_state(sfile, request.term, request.from_seq) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, session_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .TerminalOutput, frame.request_id,
          strm.encode_terminal_output_response(response),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.TerminalDetach => {
        let request = match strm.decode_terminal_detach_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        if request.term != sfile.terminal.term {
          let _ = send_error(conn, frame.request_id, 6, "unknown terminal", 5s)
          continue
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .TerminalDetach, frame.request_id,
          strm.encode_terminal_detach_response(strm.TerminalDetachResponse(
            term: sfile.terminal.term, next_seq: sfile.terminal.last_seq,
          )),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.Ping => {
        let ping = match strm.decode_ping(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            continue
          }
        }
        let sent = reply_encoded(
          conn, state_dir, bound.session_id, .Ping, frame.request_id, strm.encode_ping(ping),
        )
        match sent { Ok(_) => {}, Err(_) => return Ok(()) }
      }
      strm.Bye => {
        let request = match strm.decode_bye_request(frame.payload) {
          Ok(value) => value
          Err(failure) => {
            let _ = send_error(conn, frame.request_id, decode_error_code(failure), failure.message, 5s)
            return Ok(())
          }
        }
        let _ = request
        let updated = match session_detach(state_dir, sfile) {
          Ok(value) => value
          Err(_) => sfile
        }
        let _ = updated
        let _ = reply_encoded(
          conn, state_dir, bound.session_id, .Bye, frame.request_id, strm.encode_bye_response(),
        )
        return Ok(())
      }
      strm.Failure => return Ok(())
    }
  }
  Ok(())
}
