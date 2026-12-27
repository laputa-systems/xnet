##! Session stream framing and typed payload codecs for the N4-A synthetic consumer.
##!
##! Every session message is one frame with a 10-byte header:
##! `[u8 version=1][u8 op][u32 request_id][u32 payload_len][payload]`.
##! Payloads are at most 65536 bytes (`MAX_FRAME_BYTES = 10 + 65536`), all
##! multi-byte integers are big-endian, and decoders refuse wrong versions,
##! unknown op codes, trailing bytes, truncated fields and oversize payloads.
##!
##! Exact payload field layouts (u16/u32 lengths are byte lengths of UTF-8 text):
##! - 1 PairRequest: `[u8 kind][u16 blob_len][blob][u64 now_ms][64 signature]`;
##!   kind 1 = ticket bytes, kind 2 = encoded SessionToken bytes; blob <= 4096.
##!   Response PairResponse: `[u16 token_len][token][u64 expires_ms]`.
##! - 2 SessionList: request empty; response `[u16 count]` then per session
##!   `[u16 id_len][id][u8 phase][u16 cmd_len][cmd]`, count <= 64, sorted by id.
##! - 3 SessionAttach: request `[u16 id_len][id]`; response
##!   `[u16 id_len][id][u8 phase][u32 last_seq]`.
##! - 4 SessionDetach: request `[u16 id_len][id]`; response
##!   `[u16 id_len][id][u8 phase]`.
##! - 5 SessionResume: request `[u16 id_len][id][u32 from_seq]`; response
##!   `[u16 id_len][id][u8 phase][u32 next_seq][u16 pending_count]` then per
##!   pending frame `[u32 seq][u8 op][u32 request_id][u32 payload_len][payload]`,
##!   including only pending frames whose seq is greater than `from_seq` and
##!   as many as fit inside one frame.
##! - 6 FileList: request `[u16 path_len][path]` (empty = workdir root);
##!   response `[u16 count]` then per entry `[u16 name_len][name][u64 size]`,
##!   count <= 64, sorted by name.
##! - 7 FileGet: request `[u16 path_len][path]`; response
##!   `[32 sha256][u32 data_len][data]`, data <= 60000 bytes.
##! - 8 FilePut: request `[u16 path_len][path][32 sha256][u32 data_len][data]`,
##!   data <= 60000 bytes; response `[32 sha256]`.
##! - 9 TerminalAttach: request `[u16 id_len][id]`; response
##!   `[u16 term_len][term][u32 next_seq]`.
##! - 10 TerminalInput: request `[u16 term_len][term][input bytes]` (input
##!   <= 4096); response `[u32 acked_seq]`.
##! - 11 TerminalResize: request and response
##!   `[u16 term_len][term][u16 rows][u16 cols]`.
##! - 12 TerminalOutput: request `[u16 term_len][term][u32 from_seq]`; response
##!   `[u32 next_seq][u16 chunk_count][u32 len][chunk]...`, chunks total <= 8192.
##! - 13 TerminalDetach: request `[u16 term_len][term]`; response
##!   `[u16 term_len][term][u32 next_seq]`.
##! - 14 Ping: request and response `[32 nonce]`.
##! - 15 Bye: request `[u8 reason]`; response empty.
##! - 16 Error: `[u8 code][u16 text_len][text]`, code 1..11, text <= 255.
##! - 17 ServerChallenge: unsolicited host frame sent on TCP accept before any
##!   PairRequest: `[16 challenge]`; the client signs this connection's
##!   challenge as the auth nonce in its PairRequest.
##!
##! Phase codes are 1 ready, 2 running, 3 detached, 4 ended.

use bytes
use contracts.error as xerr

## Frame protocol version.
export const VERSION = 1

## Frame header size in bytes.
export const HEADER_BYTES = 10

## Largest payload carried by one frame.
export const MAX_PAYLOAD_BYTES = 65536

## Largest complete frame, header included.
export const MAX_FRAME_BYTES = 10 + 65536

## Largest pairing blob (ticket bytes or encoded SessionToken).
export const MAX_BLOB_BYTES = 4096

## Largest session id in bytes.
export const MAX_SESSION_ID_BYTES = 64

## Largest scripted command in bytes.
export const MAX_COMMAND_BYTES = 256

## Largest relative file path in bytes.
export const MAX_PATH_BYTES = 255

## Largest terminal name in bytes.
export const MAX_TERM_BYTES = 64

## Largest file payload carried by FileGet or FilePut; chosen so a full
## FileGet response fits one frame (10 header + 2 + 32 + 4 + 60000 <= 65546).
export const MAX_FILE_BYTES = 60000

## Largest FileList entry count.
export const MAX_LIST_ENTRIES = 64

## Size of the server challenge in bytes.
export const CHALLENGE_BYTES = 16

## Largest SessionList entry count.
export const MAX_SESSIONS = 64

## Largest SessionResume pending frame count.
export const MAX_PENDING_FRAMES = 32

## Largest terminal input frame in bytes.
export const MAX_TERMINAL_INPUT_BYTES = 4096

## Largest total chunk bytes in one TerminalOutput response.
export const MAX_TERMINAL_OUTPUT_BYTES = 8192

## Largest chunk count in one TerminalOutput response.
export const MAX_OUTPUT_CHUNKS = 64

## Largest Error text in bytes.
export const MAX_ERROR_TEXT_BYTES = 255

## Session stream op codes.
export enum Op: Str {
  PairRequest = "pair-request",
  SessionList = "session-list",
  SessionAttach = "session-attach",
  SessionDetach = "session-detach",
  SessionResume = "session-resume",
  FileList = "file-list",
  FileGet = "file-get",
  FilePut = "file-put",
  TerminalAttach = "terminal-attach",
  TerminalInput = "terminal-input",
  TerminalResize = "terminal-resize",
  TerminalOutput = "terminal-output",
  TerminalDetach = "terminal-detach",
  Ping = "ping",
  Bye = "bye",
  Failure = "error",
  ServerChallenge = "server-challenge",
}

## Error codes carried by the Error op.
export enum ErrorCode: Str {
  Unauthenticated = "unauthenticated",
  Forbidden = "forbidden",
  Expired = "expired",
  Revoked = "revoked",
  Malformed = "malformed",
  NotFound = "not-found",
  Bounds = "bounds",
  Conflict = "conflict",
  AdmissionRefused = "admission-refused",
  ContinuationDoubt = "continuation-doubt",
  Internal = "internal",
}

## Wire code for an op.
export pure op_code(op: Op) -> Int {
  match op {
    PairRequest => 1
    SessionList => 2
    SessionAttach => 3
    SessionDetach => 4
    SessionResume => 5
    FileList => 6
    FileGet => 7
    FilePut => 8
    TerminalAttach => 9
    TerminalInput => 10
    TerminalResize => 11
    TerminalOutput => 12
    TerminalDetach => 13
    Ping => 14
    Bye => 15
    Failure => 16
    ServerChallenge => 17
  }
}

## Op for a wire code, or null when the code is unknown.
export pure op_of(code: Int) -> Op? {
  match code {
    1 => .PairRequest
    2 => .SessionList
    3 => .SessionAttach
    4 => .SessionDetach
    5 => .SessionResume
    6 => .FileList
    7 => .FileGet
    8 => .FilePut
    9 => .TerminalAttach
    10 => .TerminalInput
    11 => .TerminalResize
    12 => .TerminalOutput
    13 => .TerminalDetach
    14 => .Ping
    15 => .Bye
    16 => .Failure
    17 => .ServerChallenge
    else => null
  }
}

## Wire code for an error code.
export pure error_code(code: ErrorCode) -> Int {
  match code {
    Unauthenticated => 1
    Forbidden => 2
    Expired => 3
    Revoked => 4
    Malformed => 5
    NotFound => 6
    Bounds => 7
    Conflict => 8
    AdmissionRefused => 9
    ContinuationDoubt => 10
    Internal => 11
  }
}

## Error code for a wire code, or null when unknown.
export pure error_of(code: Int) -> ErrorCode? {
  match code {
    1 => .Unauthenticated
    2 => .Forbidden
    3 => .Expired
    4 => .Revoked
    5 => .Malformed
    6 => .NotFound
    7 => .Bounds
    8 => .Conflict
    9 => .AdmissionRefused
    10 => .ContinuationDoubt
    11 => .Internal
    else => null
  }
}

## Whether a phase code names a known session phase.
export pure phase_ok(code: Int) -> Bool { code >= 1 and code <= 4 }

## Whether an op code 1..16 is authorized by an ops list. The pre-auth ops
## PairRequest (1) and ServerChallenge (17) are not ticket-scoped.
export pure op_authorized(ops: List[Int], op: Op) -> Bool {
  op_code(op) in ops
}

## One decoded stream frame.
export type Frame = {op: Op, request_id: Int, payload: Bytes}

## Encodes one frame header and payload.
export pure encode_frame(op: Op, request_id: Int, payload: Bytes) -> Result[Bytes, Error] {
  if request_id < 0 or request_id > 4294967295 {
    return Err(xerr.XnetError.Invalid("request_id is out of range"))
  }
  if payload.len() > MAX_PAYLOAD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: payload.len()))
  }
  Ok(bytes.concat([
    bytes.from_ints([VERSION, op_code(op)])?,
    bytes.pack_be(request_id, 4)?,
    bytes.pack_be(payload.len(), 4)?,
    payload,
  ]))
}

## Decodes one complete frame; extra bytes, unknown ops and bad lengths fail.
export pure decode_frame(data: Bytes) -> Result[Frame, Error] {
  if data.len() < HEADER_BYTES {
    return Err(xerr.XnetError.Invalid("frame is shorter than its header"))
  }
  let version = byte_at(data, 0)?
  if version != VERSION { return Err(xerr.XnetError.Unsupported(f"frame version {version}")) }
  let code = byte_at(data, 1)?
  guard let op = op_of(code) else { return Err(xerr.XnetError.Invalid(f"unknown op code {code}")) }
  let request_id = u32_at(data, 2)?
  let length = u32_at(data, 6)?
  if length > MAX_PAYLOAD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: length))
  }
  if data.len() != HEADER_BYTES + length {
    return Err(xerr.XnetError.Invalid(f"frame declares {length} payload bytes, carries {data.len() - HEADER_BYTES}"))
  }
  Ok(Frame(op: op, request_id: request_id, payload: data.slice(HEADER_BYTES, length)))
}

## PairRequest payload: kind (1 ticket, 2 session token), blob, signed timestamp and signature.
export type PairRequestPayload = {kind: Int, blob: Bytes, now_ms: Int, signature: Bytes}

## PairResponse payload: encoded SessionToken and its expiry.
export type PairResponsePayload = {token: Bytes, expires_ms: Int}

## Encodes one PairRequest payload.
export pure encode_pair_request(request: PairRequestPayload) -> Result[Bytes, Error] {
  if request.kind != 1 and request.kind != 2 {
    return Err(xerr.XnetError.Invalid(f"invalid pair request kind {request.kind}"))
  }
  if request.blob.len() == 0 {
    return Err(xerr.XnetError.Invalid("pair request blob is empty"))
  }
  if request.blob.len() > MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BLOB_BYTES, received: request.blob.len()))
  }
  if request.now_ms < 0 {
    return Err(xerr.XnetError.Invalid("pair request time is negative"))
  }
  if request.signature.len() != 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: request.signature.len()))
  }
  Ok(bytes.concat([
    bytes.from_ints([request.kind])?,
    put_u16(request.blob.len())?,
    request.blob,
    put_u64(request.now_ms)?,
    request.signature,
  ]))
}

## Decodes one PairRequest payload with exact length.
export pure decode_pair_request(payload: Bytes) -> Result[PairRequestPayload, Error] {
  var at = 0
  let kind = byte_at(payload, at)?
  at += 1
  if kind != 1 and kind != 2 { return Err(xerr.XnetError.Invalid(f"invalid pair request kind {kind}")) }
  let blob_len = u16_at(payload, at)?
  at += 2
  if blob_len == 0 { return Err(xerr.XnetError.Invalid("pair request blob is empty")) }
  if blob_len > MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BLOB_BYTES, received: blob_len))
  }
  let blob = fixed_at(payload, at, blob_len)?
  at += blob_len
  let now_ms = u64_at(payload, at)?
  at += 8
  let signature = fixed_at(payload, at, 64)?
  at += 64
  finish(payload, at)?
  Ok(PairRequestPayload(kind:, blob:, now_ms:, signature:))
}

## Encodes one PairResponse payload.
export pure encode_pair_response(response: PairResponsePayload) -> Result[Bytes, Error] {
  if response.token.len() == 0 {
    return Err(xerr.XnetError.Invalid("pair response token is empty"))
  }
  if response.token.len() > MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BLOB_BYTES, received: response.token.len()))
  }
  if response.expires_ms < 0 {
    return Err(xerr.XnetError.Invalid("pair response expiry is negative"))
  }
  Ok(bytes.concat([
    put_u16(response.token.len())?, response.token, put_u64(response.expires_ms)?,
  ]))
}

## Decodes one PairResponse payload with exact length.
export pure decode_pair_response(payload: Bytes) -> Result[PairResponsePayload, Error] {
  var at = 0
  let token_len = u16_at(payload, at)?
  at += 2
  if token_len == 0 { return Err(xerr.XnetError.Invalid("pair response token is empty")) }
  if token_len > MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_BLOB_BYTES, received: token_len))
  }
  let token = fixed_at(payload, at, token_len)?
  at += token_len
  let expires_ms = u64_at(payload, at)?
  at += 8
  finish(payload, at)?
  Ok(PairResponsePayload(token:, expires_ms:))
}

## One SessionList entry.
export type SessionSummary = {id: Str, phase: Int, command: Str}

## SessionList response payload.
export type SessionListResponse = {sessions: List[SessionSummary]}

## Encodes one SessionList response, sorting by id.
export pure encode_session_list_response(response: SessionListResponse) -> Result[Bytes, Error] {
  if response.sessions.len() > MAX_SESSIONS {
    return Err(xerr.XnetError.Bounds(limit: MAX_SESSIONS, received: response.sessions.len()))
  }
  let ordered = sorted_sessions(response.sessions)
  var parts: List[Bytes] = [put_u16(ordered.len())?]
  for session in ordered {
    guard let id_bytes = text_field(session.id, MAX_SESSION_ID_BYTES)? else {
      return Err(xerr.XnetError.Invalid(f"invalid session id {session.id}"))
    }
    if !phase_ok(session.phase) {
      return Err(xerr.XnetError.Invalid(f"invalid session phase {session.phase}"))
    }
    let cmd_bytes = bytes.from_text(session.command)
    if cmd_bytes.len() > MAX_COMMAND_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_COMMAND_BYTES, received: cmd_bytes.len()))
    }
    parts += [put_u16(id_bytes.len())?, id_bytes, bytes.from_ints([session.phase])?, put_u16(cmd_bytes.len())?, cmd_bytes]
  }
  Ok(bytes.concat(parts))
}

## Decodes one SessionList response with exact length and sorted ids.
export pure decode_session_list_response(payload: Bytes) -> Result[SessionListResponse, Error] {
  var at = 0
  let count = u16_at(payload, at)?
  at += 2
  if count > MAX_SESSIONS { return Err(xerr.XnetError.Bounds(limit: MAX_SESSIONS, received: count)) }
  var sessions: List[SessionSummary] = []
  var previous: Str? = null
  for _ in range(count) {
    let id_part = read_text_u16(payload, at, MAX_SESSION_ID_BYTES)?
    at = id_part.next
    let phase = byte_at(payload, at)?
    at += 1
    if !phase_ok(phase) { return Err(xerr.XnetError.Invalid(f"invalid session phase {phase}")) }
    let cmd_part = read_text_u16(payload, at, MAX_COMMAND_BYTES)?
    at = cmd_part.next
    if let prev = previous {
      if id_part.value <= prev {
        return Err(xerr.XnetError.Invalid("session list is not sorted by id"))
      }
    }
    previous = id_part.value
    sessions += [SessionSummary(id: id_part.value, phase:, command: cmd_part.value)]
  }
  finish(payload, at)?
  Ok(SessionListResponse(sessions: sessions))
}

## SessionAttach request payload.
export type SessionAttachRequest = {id: Str}

## SessionAttach response payload.
export type SessionAttachResponse = {id: Str, phase: Int, last_seq: Int}

## Encodes a SessionAttach request.
export pure encode_session_attach_request(request: SessionAttachRequest) -> Result[Bytes, Error] {
  encode_id_field(request.id)
}

## Decodes a SessionAttach request.
export pure decode_session_attach_request(payload: Bytes) -> Result[SessionAttachRequest, Error] {
  let part = read_id_only(payload)?
  Ok(SessionAttachRequest(id: part))
}

## Encodes a SessionAttach response.
export pure encode_session_attach_response(response: SessionAttachResponse) -> Result[Bytes, Error] {
  let id_bytes = id_bytes_of(response.id)?
  if !phase_ok(response.phase) {
    return Err(xerr.XnetError.Invalid(f"invalid session phase {response.phase}"))
  }
  if response.last_seq < 0 or response.last_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("last_seq is out of range"))
  }
  Ok(bytes.concat([
    put_u16(id_bytes.len())?, id_bytes, bytes.from_ints([response.phase])?,
    bytes.pack_be(response.last_seq, 4)?,
  ]))
}

## Decodes a SessionAttach response.
export pure decode_session_attach_response(payload: Bytes) -> Result[SessionAttachResponse, Error] {
  var at = 0
  let id_part = read_text_u16(payload, at, MAX_SESSION_ID_BYTES)?
  at = id_part.next
  let phase = byte_at(payload, at)?
  at += 1
  if !phase_ok(phase) { return Err(xerr.XnetError.Invalid(f"invalid session phase {phase}")) }
  let last_seq = u32_at(payload, at)?
  at += 4
  finish(payload, at)?
  Ok(SessionAttachResponse(id: id_part.value, phase:, last_seq:))
}

## SessionDetach request payload.
export type SessionDetachRequest = {id: Str}

## SessionDetach response payload.
export type SessionDetachResponse = {id: Str, phase: Int}

## Encodes a SessionDetach request.
export pure encode_session_detach_request(request: SessionDetachRequest) -> Result[Bytes, Error] {
  encode_id_field(request.id)
}

## Decodes a SessionDetach request.
export pure decode_session_detach_request(payload: Bytes) -> Result[SessionDetachRequest, Error] {
  Ok(SessionDetachRequest(id: read_id_only(payload)?))
}

## Encodes a SessionDetach response.
export pure encode_session_detach_response(response: SessionDetachResponse) -> Result[Bytes, Error] {
  let id_bytes = id_bytes_of(response.id)?
  if !phase_ok(response.phase) {
    return Err(xerr.XnetError.Invalid(f"invalid session phase {response.phase}"))
  }
  Ok(bytes.concat([put_u16(id_bytes.len())?, id_bytes, bytes.from_ints([response.phase])?]))
}

## Decodes a SessionDetach response.
export pure decode_session_detach_response(payload: Bytes) -> Result[SessionDetachResponse, Error] {
  var at = 0
  let id_part = read_text_u16(payload, at, MAX_SESSION_ID_BYTES)?
  at = id_part.next
  let phase = byte_at(payload, at)?
  at += 1
  if !phase_ok(phase) { return Err(xerr.XnetError.Invalid(f"invalid session phase {phase}")) }
  finish(payload, at)?
  Ok(SessionDetachResponse(id: id_part.value, phase:))
}

## One pending server frame returned by SessionResume: the original op,
## request id and response payload.
export type PendingFrame = {seq: Int, op: Int, request_id: Int, payload: Bytes}

## SessionResume request payload.
export type SessionResumeRequest = {id: Str, from_seq: Int}

## SessionResume response payload.
export type SessionResumeResponse = {
  id: Str, phase: Int, next_seq: Int, pending: List[PendingFrame],
}

## Encodes a SessionResume request.
export pure encode_session_resume_request(request: SessionResumeRequest) -> Result[Bytes, Error] {
  let id_bytes = id_bytes_of(request.id)?
  if request.from_seq < 0 or request.from_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("from_seq is out of range"))
  }
  Ok(bytes.concat([
    put_u16(id_bytes.len())?, id_bytes, bytes.pack_be(request.from_seq, 4)?,
  ]))
}

## Decodes a SessionResume request.
export pure decode_session_resume_request(payload: Bytes) -> Result[SessionResumeRequest, Error] {
  var at = 0
  let id_part = read_text_u16(payload, at, MAX_SESSION_ID_BYTES)?
  at = id_part.next
  let from_seq = u32_at(payload, at)?
  at += 4
  finish(payload, at)?
  Ok(SessionResumeRequest(id: id_part.value, from_seq:))
}

## Encodes a SessionResume response.
export pure encode_session_resume_response(response: SessionResumeResponse) -> Result[Bytes, Error] {
  let id_bytes = id_bytes_of(response.id)?
  if !phase_ok(response.phase) {
    return Err(xerr.XnetError.Invalid(f"invalid session phase {response.phase}"))
  }
  if response.next_seq < 0 or response.next_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("next_seq is out of range"))
  }
  if response.pending.len() > MAX_PENDING_FRAMES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PENDING_FRAMES, received: response.pending.len()))
  }
  var parts: List[Bytes] = [
    put_u16(id_bytes.len())?, id_bytes, bytes.from_ints([response.phase])?,
    bytes.pack_be(response.next_seq, 4)?, put_u16(response.pending.len())?,
  ]
  for frame in response.pending {
    if frame.seq < 0 or frame.seq > 4294967295 {
      return Err(xerr.XnetError.Invalid("pending frame sequence is out of range"))
    }
    if frame.op < 1 or frame.op > 17 {
      return Err(xerr.XnetError.Invalid(f"pending frame op {frame.op} is out of range"))
    }
    if frame.request_id < 0 or frame.request_id > 4294967295 {
      return Err(xerr.XnetError.Invalid("pending frame request id is out of range"))
    }
    if frame.payload.len() > MAX_PAYLOAD_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: frame.payload.len()))
    }
    parts += [
      bytes.pack_be(frame.seq, 4)?, bytes.from_ints([frame.op])?,
      bytes.pack_be(frame.request_id, 4)?,
      bytes.pack_be(frame.payload.len(), 4)?, frame.payload,
    ]
  }
  Ok(bytes.concat(parts))
}

## Decodes a SessionResume response.
export pure decode_session_resume_response(payload: Bytes) -> Result[SessionResumeResponse, Error] {
  var at = 0
  let id_part = read_text_u16(payload, at, MAX_SESSION_ID_BYTES)?
  at = id_part.next
  let phase = byte_at(payload, at)?
  at += 1
  if !phase_ok(phase) { return Err(xerr.XnetError.Invalid(f"invalid session phase {phase}")) }
  let next_seq = u32_at(payload, at)?
  at += 4
  let count = u16_at(payload, at)?
  at += 2
  if count > MAX_PENDING_FRAMES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PENDING_FRAMES, received: count))
  }
  var pending: List[PendingFrame] = []
  for _ in range(count) {
    let seq = u32_at(payload, at)?
    at += 4
    let op = byte_at(payload, at)?
    at += 1
    if op < 1 or op > 17 {
      return Err(xerr.XnetError.Invalid(f"pending frame op {op} is out of range"))
    }
    let request_id = u32_at(payload, at)?
    at += 4
    let length = u32_at(payload, at)?
    at += 4
    if length > MAX_PAYLOAD_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_PAYLOAD_BYTES, received: length))
    }
    let body = fixed_at(payload, at, length)?
    at += length
    pending += [PendingFrame(seq:, op:, request_id:, payload: body)]
  }
  finish(payload, at)?
  Ok(SessionResumeResponse(id: id_part.value, phase:, next_seq:, pending:))
}

## One FileList entry.
export type FileEntry = {name: Str, size: Int}

## FileList request payload; an empty path names the workdir root.
export type FileListRequest = {path: Str}

## FileList response payload.
export type FileListResponse = {entries: List[FileEntry]}

## Encodes a FileList request.
export pure encode_file_list_request(request: FileListRequest) -> Result[Bytes, Error] {
  encode_path_field(request.path, true)
}

## Decodes a FileList request.
export pure decode_file_list_request(payload: Bytes) -> Result[FileListRequest, Error] {
  Ok(FileListRequest(path: read_path_field(payload, true)?))
}

## Encodes a FileList response, sorting entries by name.
export pure encode_file_list_response(response: FileListResponse) -> Result[Bytes, Error] {
  if response.entries.len() > MAX_LIST_ENTRIES {
    return Err(xerr.XnetError.Bounds(limit: MAX_LIST_ENTRIES, received: response.entries.len()))
  }
  let ordered = sorted_entries(response.entries)
  var parts: List[Bytes] = [put_u16(ordered.len())?]
  for entry in ordered {
    if entry.name.is_empty() or entry.name.byte_len() > MAX_PATH_BYTES {
      return Err(xerr.XnetError.Invalid("invalid file entry name"))
    }
    let raw = bytes.from_text(entry.name)
    if raw.len() > MAX_PATH_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_PATH_BYTES, received: raw.len()))
    }
    if entry.size < 0 {
      return Err(xerr.XnetError.Invalid("file entry size is negative"))
    }
    parts += [put_u16(raw.len())?, raw, put_u64(entry.size)?]
  }
  Ok(bytes.concat(parts))
}

## Decodes a FileList response with exact length and sorted names.
export pure decode_file_list_response(payload: Bytes) -> Result[FileListResponse, Error] {
  var at = 0
  let count = u16_at(payload, at)?
  at += 2
  if count > MAX_LIST_ENTRIES { return Err(xerr.XnetError.Bounds(limit: MAX_LIST_ENTRIES, received: count)) }
  var entries: List[FileEntry] = []
  var previous: Str? = null
  for _ in range(count) {
    let raw_len = u16_at(payload, at)?
    at += 2
    if raw_len == 0 or raw_len > MAX_PATH_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_PATH_BYTES, received: raw_len))
    }
    let raw = fixed_at(payload, at, raw_len)?
    at += raw_len
    let name = raw.utf8()?
    let size = u64_at(payload, at)?
    at += 8
    if let prev = previous {
      if name <= prev { return Err(xerr.XnetError.Invalid("file list is not sorted by name")) }
    }
    previous = name
    entries += [FileEntry(name:, size:)]
  }
  finish(payload, at)?
  Ok(FileListResponse(entries:))
}

## FileGet request payload.
export type FileGetRequest = {path: Str}

## FileGet response payload.
export type FileGetResponse = {sha256: Bytes, data: Bytes}

## Encodes a FileGet request.
export pure encode_file_get_request(request: FileGetRequest) -> Result[Bytes, Error] {
  encode_path_field(request.path, false)
}

## Decodes a FileGet request.
export pure decode_file_get_request(payload: Bytes) -> Result[FileGetRequest, Error] {
  Ok(FileGetRequest(path: read_path_field(payload, false)?))
}

## Encodes a FileGet response.
export pure encode_file_get_response(response: FileGetResponse) -> Result[Bytes, Error] {
  if response.sha256.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: response.sha256.len()))
  }
  if response.data.len() > MAX_FILE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_FILE_BYTES, received: response.data.len()))
  }
  Ok(bytes.concat([
    response.sha256, bytes.pack_be(response.data.len(), 4)?, response.data,
  ]))
}

## Decodes a FileGet response.
export pure decode_file_get_response(payload: Bytes) -> Result[FileGetResponse, Error] {
  let sha = fixed_at(payload, 0, 32)?
  let length = u32_at(payload, 32)?
  if length > MAX_FILE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_FILE_BYTES, received: length))
  }
  let data = fixed_at(payload, 36, length)?
  finish(payload, 36 + length)?
  Ok(FileGetResponse(sha256: sha, data:))
}

## FilePut request payload.
export type FilePutRequest = {path: Str, sha256: Bytes, data: Bytes}

## FilePut response payload.
export type FilePutResponse = {sha256: Bytes}

## Encodes a FilePut request.
export pure encode_file_put_request(request: FilePutRequest) -> Result[Bytes, Error] {
  let path_bytes = path_bytes_of(request.path, false)?
  if request.sha256.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: request.sha256.len()))
  }
  if request.data.len() > MAX_FILE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_FILE_BYTES, received: request.data.len()))
  }
  Ok(bytes.concat([
    put_u16(path_bytes.len())?, path_bytes, request.sha256,
    bytes.pack_be(request.data.len(), 4)?, request.data,
  ]))
}

## Decodes a FilePut request.
export pure decode_file_put_request(payload: Bytes) -> Result[FilePutRequest, Error] {
  var at = 0
  let path_part = read_text_u16(payload, at, MAX_PATH_BYTES)?
  at = path_part.next
  if path_part.value.is_empty() {
    return Err(xerr.XnetError.Invalid("file path is empty"))
  }
  let sha = fixed_at(payload, at, 32)?
  at += 32
  let length = u32_at(payload, at)?
  at += 4
  if length > MAX_FILE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_FILE_BYTES, received: length))
  }
  let data = fixed_at(payload, at, length)?
  at += length
  finish(payload, at)?
  Ok(FilePutRequest(path: path_part.value, sha256: sha, data:))
}

## Encodes a FilePut response.
export pure encode_file_put_response(response: FilePutResponse) -> Result[Bytes, Error] {
  if response.sha256.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: response.sha256.len()))
  }
  Ok(response.sha256)
}

## Decodes a FilePut response.
export pure decode_file_put_response(payload: Bytes) -> Result[FilePutResponse, Error] {
  if payload.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: payload.len()))
  }
  Ok(FilePutResponse(sha256: payload))
}

## TerminalAttach request payload.
export type TerminalAttachRequest = {id: Str}

## TerminalAttach response payload.
export type TerminalAttachResponse = {term: Str, next_seq: Int}

## Encodes a TerminalAttach request.
export pure encode_terminal_attach_request(request: TerminalAttachRequest) -> Result[Bytes, Error] {
  encode_id_field(request.id)
}

## Decodes a TerminalAttach request.
export pure decode_terminal_attach_request(payload: Bytes) -> Result[TerminalAttachRequest, Error] {
  Ok(TerminalAttachRequest(id: read_id_only(payload)?))
}

## Encodes a TerminalAttach response.
export pure encode_terminal_attach_response(response: TerminalAttachResponse) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(response.term)?
  if response.next_seq < 0 or response.next_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("next_seq is out of range"))
  }
  Ok(bytes.concat([
    put_u16(term_bytes.len())?, term_bytes, bytes.pack_be(response.next_seq, 4)?,
  ]))
}

## Decodes a TerminalAttach response.
export pure decode_terminal_attach_response(payload: Bytes) -> Result[TerminalAttachResponse, Error] {
  var at = 0
  let term_part = read_text_u16(payload, at, MAX_TERM_BYTES)?
  at = term_part.next
  let next_seq = u32_at(payload, at)?
  at += 4
  finish(payload, at)?
  Ok(TerminalAttachResponse(term: term_part.value, next_seq:))
}

## TerminalInput request payload.
export type TerminalInputRequest = {term: Str, input: Bytes}

## TerminalInput response payload.
export type TerminalInputResponse = {acked_seq: Int}

## Encodes a TerminalInput request.
export pure encode_terminal_input_request(request: TerminalInputRequest) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(request.term)?
  if request.input.len() > MAX_TERMINAL_INPUT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_TERMINAL_INPUT_BYTES, received: request.input.len()))
  }
  Ok(bytes.concat([put_u16(term_bytes.len())?, term_bytes, request.input]))
}

## Decodes a TerminalInput request.
export pure decode_terminal_input_request(payload: Bytes) -> Result[TerminalInputRequest, Error] {
  var at = 0
  let term_part = read_text_u16(payload, at, MAX_TERM_BYTES)?
  at = term_part.next
  let input = payload.slice(at, payload.len() - at)
  if input.len() > MAX_TERMINAL_INPUT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_TERMINAL_INPUT_BYTES, received: input.len()))
  }
  Ok(TerminalInputRequest(term: term_part.value, input:))
}

## Encodes a TerminalInput response.
export pure encode_terminal_input_response(response: TerminalInputResponse) -> Result[Bytes, Error] {
  if response.acked_seq < 0 or response.acked_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("acked_seq is out of range"))
  }
  Ok(bytes.pack_be(response.acked_seq, 4)?)
}

## Decodes a TerminalInput response.
export pure decode_terminal_input_response(payload: Bytes) -> Result[TerminalInputResponse, Error] {
  if payload.len() != 4 { return Err(xerr.XnetError.Bounds(limit: 4, received: payload.len())) }
  Ok(TerminalInputResponse(acked_seq: u32_at(payload, 0)?))
}

## TerminalResize request and response payload.
export type TerminalResizePayload = {term: Str, rows: Int, cols: Int}

## Encodes a TerminalResize payload.
export pure encode_terminal_resize(request: TerminalResizePayload) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(request.term)?
  if request.rows < 1 or request.rows > 65535 or request.cols < 1 or request.cols > 65535 {
    return Err(xerr.XnetError.Invalid("terminal size is out of range"))
  }
  Ok(bytes.concat([
    put_u16(term_bytes.len())?, term_bytes, put_u16(request.rows)?, put_u16(request.cols)?,
  ]))
}

## Decodes a TerminalResize payload.
export pure decode_terminal_resize(payload: Bytes) -> Result[TerminalResizePayload, Error] {
  var at = 0
  let term_part = read_text_u16(payload, at, MAX_TERM_BYTES)?
  at = term_part.next
  let rows = u16_at(payload, at)?
  at += 2
  let cols = u16_at(payload, at)?
  at += 2
  if rows < 1 or cols < 1 { return Err(xerr.XnetError.Invalid("terminal size must be positive")) }
  finish(payload, at)?
  Ok(TerminalResizePayload(term: term_part.value, rows:, cols:))
}

## TerminalOutput request payload.
export type TerminalOutputRequest = {term: Str, from_seq: Int}

## TerminalOutput response payload.
export type TerminalOutputResponse = {next_seq: Int, chunks: List[Bytes]}

## Encodes a TerminalOutput request.
export pure encode_terminal_output_request(request: TerminalOutputRequest) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(request.term)?
  if request.from_seq < 0 or request.from_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("from_seq is out of range"))
  }
  Ok(bytes.concat([
    put_u16(term_bytes.len())?, term_bytes, bytes.pack_be(request.from_seq, 4)?,
  ]))
}

## Decodes a TerminalOutput request.
export pure decode_terminal_output_request(payload: Bytes) -> Result[TerminalOutputRequest, Error] {
  var at = 0
  let term_part = read_text_u16(payload, at, MAX_TERM_BYTES)?
  at = term_part.next
  let from_seq = u32_at(payload, at)?
  at += 4
  finish(payload, at)?
  Ok(TerminalOutputRequest(term: term_part.value, from_seq:))
}

## Encodes a TerminalOutput response, bounded by chunk count and total bytes.
export pure encode_terminal_output_response(response: TerminalOutputResponse) -> Result[Bytes, Error] {
  if response.next_seq < 0 or response.next_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("next_seq is out of range"))
  }
  if response.chunks.len() > MAX_OUTPUT_CHUNKS {
    return Err(xerr.XnetError.Bounds(limit: MAX_OUTPUT_CHUNKS, received: response.chunks.len()))
  }
  var total = 0
  var parts: List[Bytes] = [bytes.pack_be(response.next_seq, 4)?, put_u16(response.chunks.len())?]
  for chunk in response.chunks {
    total += chunk.len()
    if total > MAX_TERMINAL_OUTPUT_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_TERMINAL_OUTPUT_BYTES, received: total))
    }
    parts += [bytes.pack_be(chunk.len(), 4)?, chunk]
  }
  Ok(bytes.concat(parts))
}

## Decodes a TerminalOutput response.
export pure decode_terminal_output_response(payload: Bytes) -> Result[TerminalOutputResponse, Error] {
  var at = 0
  let next_seq = u32_at(payload, at)?
  at += 4
  let count = u16_at(payload, at)?
  at += 2
  if count > MAX_OUTPUT_CHUNKS {
    return Err(xerr.XnetError.Bounds(limit: MAX_OUTPUT_CHUNKS, received: count))
  }
  var chunks: List[Bytes] = []
  var total = 0
  for _ in range(count) {
    let length = u32_at(payload, at)?
    at += 4
    total += length
    if total > MAX_TERMINAL_OUTPUT_BYTES {
      return Err(xerr.XnetError.Bounds(limit: MAX_TERMINAL_OUTPUT_BYTES, received: total))
    }
    chunks += [fixed_at(payload, at, length)?]
    at += length
  }
  finish(payload, at)?
  Ok(TerminalOutputResponse(next_seq:, chunks:))
}

## TerminalDetach request payload.
export type TerminalDetachRequest = {term: Str}

## TerminalDetach response payload.
export type TerminalDetachResponse = {term: Str, next_seq: Int}

## Encodes a TerminalDetach request.
export pure encode_terminal_detach_request(request: TerminalDetachRequest) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(request.term)?
  Ok(bytes.concat([put_u16(term_bytes.len())?, term_bytes]))
}

## Decodes a TerminalDetach request.
export pure decode_terminal_detach_request(payload: Bytes) -> Result[TerminalDetachRequest, Error] {
  Ok(TerminalDetachRequest(term: read_term_only(payload)?))
}

## Encodes a TerminalDetach response.
export pure encode_terminal_detach_response(response: TerminalDetachResponse) -> Result[Bytes, Error] {
  let term_bytes = term_bytes_of(response.term)?
  if response.next_seq < 0 or response.next_seq > 4294967295 {
    return Err(xerr.XnetError.Invalid("next_seq is out of range"))
  }
  Ok(bytes.concat([
    put_u16(term_bytes.len())?, term_bytes, bytes.pack_be(response.next_seq, 4)?,
  ]))
}

## Decodes a TerminalDetach response.
export pure decode_terminal_detach_response(payload: Bytes) -> Result[TerminalDetachResponse, Error] {
  var at = 0
  let term_part = read_text_u16(payload, at, MAX_TERM_BYTES)?
  at = term_part.next
  let next_seq = u32_at(payload, at)?
  at += 4
  finish(payload, at)?
  Ok(TerminalDetachResponse(term: term_part.value, next_seq:))
}

## Ping payload.
export type PingPayload = {nonce: Bytes}

## Encodes a Ping payload.
export pure encode_ping(ping: PingPayload) -> Result[Bytes, Error] {
  if ping.nonce.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: ping.nonce.len()))
  }
  Ok(ping.nonce)
}

## Decodes a Ping payload.
export pure decode_ping(payload: Bytes) -> Result[PingPayload, Error] {
  if payload.len() != 32 { return Err(xerr.XnetError.Bounds(limit: 32, received: payload.len())) }
  Ok(PingPayload(nonce: payload))
}

## ServerChallenge payload: the per-connection 16-byte nonce the client signs.
export type ServerChallengePayload = {challenge: Bytes}

## Encodes the host's per-connection ServerChallenge payload.
export pure encode_server_challenge(challenge: Bytes) -> Result[Bytes, Error] {
  if challenge.len() != CHALLENGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHALLENGE_BYTES, received: challenge.len()))
  }
  Ok(challenge)
}

## Decodes a ServerChallenge payload.
export pure decode_server_challenge(payload: Bytes) -> Result[ServerChallengePayload, Error] {
  if payload.len() != CHALLENGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHALLENGE_BYTES, received: payload.len()))
  }
  Ok(ServerChallengePayload(challenge: payload))
}

## Bye request payload.
export type ByeRequest = {reason: Int}

## Encodes a Bye request.
export pure encode_bye_request(request: ByeRequest) -> Result[Bytes, Error] {
  if request.reason < 0 or request.reason > 255 {
    return Err(xerr.XnetError.Invalid("bye reason is out of range"))
  }
  Ok(bytes.from_ints([request.reason])?)
}

## Decodes a Bye request.
export pure decode_bye_request(payload: Bytes) -> Result[ByeRequest, Error] {
  if payload.len() != 1 { return Err(xerr.XnetError.Bounds(limit: 1, received: payload.len())) }
  Ok(ByeRequest(reason: byte_at(payload, 0)?))
}

## Encodes an empty Bye response.
export pure encode_bye_response() -> Result[Bytes, Error] {
  Ok(bytes.zero(0)?)
}

## Requires an empty Bye response payload.
export pure decode_bye_response(payload: Bytes) -> Result[Unit, Error] {
  if payload.len() != 0 {
    return Err(xerr.XnetError.Invalid("bye response must be empty"))
  }
  Ok(())
}

## Error payload.
export type ErrorPayload = {code: Int, text: Str}

## Encodes one Error payload.
export pure encode_error(error: ErrorPayload) -> Result[Bytes, Error] {
  if error.code < 1 or error.code > 11 {
    return Err(xerr.XnetError.Invalid(f"invalid error code {error.code}"))
  }
  let raw = bytes.from_text(error.text)
  if raw.len() > MAX_ERROR_TEXT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_ERROR_TEXT_BYTES, received: raw.len()))
  }
  Ok(bytes.concat([bytes.from_ints([error.code])?, put_u16(raw.len())?, raw]))
}

## Decodes one Error payload.
export pure decode_error(payload: Bytes) -> Result[ErrorPayload, Error] {
  var at = 0
  let code = byte_at(payload, at)?
  at += 1
  if error_of(code) == null { return Err(xerr.XnetError.Invalid(f"unknown error code {code}")) }
  let text_len = u16_at(payload, at)?
  at += 2
  if text_len > MAX_ERROR_TEXT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_ERROR_TEXT_BYTES, received: text_len))
  }
  let raw = fixed_at(payload, at, text_len)?
  at += text_len
  finish(payload, at)?
  Ok(ErrorPayload(code:, text: raw.utf8()?))
}

## Encodes an error frame payload from a code name and text.
export pure encode_error_code(code: ErrorCode, text: Str) -> Result[Bytes, Error] {
  encode_error(ErrorPayload(code: error_code(code), text:))
}

## The text of an error frame for a code name.
export pure error_text(code: ErrorCode) -> Str {
  match code {
    Unauthenticated => "unauthenticated"
    Forbidden => "forbidden"
    Expired => "expired"
    Revoked => "revoked"
    Malformed => "malformed"
    NotFound => "not-found"
    Bounds => "bounds"
    Conflict => "conflict"
    AdmissionRefused => "admission-refused"
    ContinuationDoubt => "continuation-doubt"
    Internal => "internal"
  }
}

type TextPart = {value: Str, next: Int}

pure byte_at(data: Bytes, at: Int) -> Result[Int, Error] {
  if at < 0 or at >= data.len() { return Err(xerr.XnetError.Invalid("payload is truncated")) }
  Ok(data.byte_at(at) ?? 0)
}

pure need(data: Bytes, at: Int, count: Int) -> Result[Unit, Error] {
  if at < 0 or count < 0 or at + count > data.len() {
    return Err(xerr.XnetError.Invalid("payload is truncated"))
  }
  Ok(())
}

pure fixed_at(data: Bytes, at: Int, count: Int) -> Result[Bytes, Error] {
  let _ = need(data, at, count)?
  Ok(data.slice(at, count))
}

pure u16_at(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 2)?
  bytes.unpack_be(data, 2, at)
}

pure u32_at(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 4)?
  bytes.unpack_be(data, 4, at)
}

pure u64_at(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 8)?
  let value = bytes.unpack_be(data, 8, at)?
  if value < 0 { return Err(xerr.XnetError.Invalid("encoded 64-bit value is out of range")) }
  Ok(value)
}

pure put_u16(value: Int) -> Result[Bytes, Error] {
  if value < 0 or value > 65535 {
    return Err(xerr.XnetError.Invalid("encoded 16-bit value is out of range"))
  }
  bytes.pack_be(value, 2)
}

pure put_u64(value: Int) -> Result[Bytes, Error] {
  if value < 0 { return Err(xerr.XnetError.Invalid("encoded time is negative")) }
  bytes.pack_be(value, 8)
}

pure finish(data: Bytes, at: Int) -> Result[Unit, Error] {
  if at != data.len() {
    return Err(xerr.XnetError.Invalid(f"payload carries {data.len() - at} trailing bytes"))
  }
  Ok(())
}

pure text_field(text: Str, limit: Int) -> Result[Bytes?, Error] {
  let raw = bytes.from_text(text)
  if raw.len() > limit {
    return Err(xerr.XnetError.Bounds(limit:, received: raw.len()))
  }
  let opt: Bytes? = raw
  Ok(opt)
}

pure id_bytes_of(id_text: Str) -> Result[Bytes, Error] {
  if id_text.is_empty() { return Err(xerr.XnetError.Invalid("session id is empty")) }
  let raw = bytes.from_text(id_text)
  if raw.len() > MAX_SESSION_ID_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_SESSION_ID_BYTES, received: raw.len()))
  }
  Ok(raw)
}

pure term_bytes_of(term: Str) -> Result[Bytes, Error] {
  if term.is_empty() { return Err(xerr.XnetError.Invalid("terminal name is empty")) }
  let raw = bytes.from_text(term)
  if raw.len() > MAX_TERM_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_TERM_BYTES, received: raw.len()))
  }
  Ok(raw)
}

pure path_bytes_of(text: Str, allow_empty: Bool) -> Result[Bytes, Error] {
  if text.is_empty() and !allow_empty { return Err(xerr.XnetError.Invalid("file path is empty")) }
  let raw = bytes.from_text(text)
  if raw.len() > MAX_PATH_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_PATH_BYTES, received: raw.len()))
  }
  Ok(raw)
}

pure encode_id_field(id_text: Str) -> Result[Bytes, Error] {
  let raw = id_bytes_of(id_text)?
  Ok(bytes.concat([put_u16(raw.len())?, raw]))
}

pure read_id_only(payload: Bytes) -> Result[Str, Error] {
  let part = read_text_u16(payload, 0, MAX_SESSION_ID_BYTES)?
  let _ = finish(payload, part.next)?
  if part.value.is_empty() { return Err(xerr.XnetError.Invalid("session id is empty")) }
  Ok(part.value)
}

pure read_term_only(payload: Bytes) -> Result[Str, Error] {
  let part = read_text_u16(payload, 0, MAX_TERM_BYTES)?
  let _ = finish(payload, part.next)?
  if part.value.is_empty() { return Err(xerr.XnetError.Invalid("terminal name is empty")) }
  Ok(part.value)
}

pure encode_path_field(text: Str, allow_empty: Bool) -> Result[Bytes, Error] {
  let raw = path_bytes_of(text, allow_empty)?
  Ok(bytes.concat([put_u16(raw.len())?, raw]))
}

pure read_path_field(payload: Bytes, allow_empty: Bool) -> Result[Str, Error] {
  let part = read_text_u16(payload, 0, MAX_PATH_BYTES)?
  let _ = finish(payload, part.next)?
  if part.value.is_empty() and !allow_empty {
    return Err(xerr.XnetError.Invalid("file path is empty"))
  }
  Ok(part.value)
}

pure read_text_u16(data: Bytes, at: Int, limit: Int) -> Result[TextPart, Error] {
  let length = u16_at(data, at)?
  if length > limit {
    return Err(xerr.XnetError.Bounds(limit:, received: length))
  }
  let raw = fixed_at(data, at + 2, length)?
  Ok(TextPart(value: raw.utf8()?, next: at + 2 + length))
}

pure sorted_sessions(items: List[SessionSummary]) -> List[SessionSummary] {
  let ordered = items |> sort-by .id
  ordered
}

pure sorted_entries(items: List[FileEntry]) -> List[FileEntry] {
  let ordered = items |> sort-by .name
  ordered
}
