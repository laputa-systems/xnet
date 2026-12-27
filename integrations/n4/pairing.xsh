##! One-use, expiring pairing tickets and session tokens for N4-A.
##!
##! A ticket binds the controller name, session host device, subject device,
##! subject control and WireGuard keys, authorized op subset, issued/expiry
##! window and a 16-byte nonce. Its binary layout is big-endian and exact:
##! `[u8 version=1][u8 ticket_id_len][ticket_id][u8 controller_len][controller]`
##! `[u8 host_len][session_host_device][u8 subject_len][subject_device]`
##! `[32 subject_control_key][32 subject_wg_key][u16 ops_count][u16 op_code...]`
##! `[u64 issued_ms][u64 expires_ms][16 nonce][64 signature]`.
##!
##! The ticket signature is Ed25519 by the session host's control key over
##! ASCII `xnet-pair-v1` followed by a zero byte and every ticket byte before
##! the signature. Client authorization signatures are Ed25519 by the subject
##! control key over `xnet-n4-auth-v1`, zero, kind byte (1 ticket, 2 session
##! token), zero, blob, zero, u64 big-endian now_ms, zero, the 16-byte
##! per-connection server challenge. The challenge comes from the host's
##! ServerChallenge frame on that connection, never from the ticket or token,
##! so a captured PairRequest does not replay on another connection.
##!
##! Redemption checks the ticket signature, ticket window, configured skew and
##! per-ticket monotonic timestamp, subject authorization signature, revoked and
##! consumed sets, and the controller registry device/lease state. Refusals
##! never consume the ticket. Host state keeps a `high_water_ms` so a backwards
##! wall clock cannot revive expired tickets, tokens or leases; entries past
##! their expiry plus `MAX_SKEW_MS` are pruned on save. Ticket state is
##! persisted in `<state_dir>/ticket-state.json` with mode 0600 through a
##! temporary file, file fsync, rename and directory fsync.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use fs
use json
use random
use store.registry as reg
use time
use framing as strm

## Ticket binary format version.
export const TICKET_VERSION = 1

## Session token binary format version.
export const TOKEN_VERSION = 1

## Size of an Ed25519 signature in bytes.
export const SIGNATURE_BYTES = 64

## Size of the ticket and token nonce in bytes.
export const NONCE_BYTES = 16

## Largest ticket id in bytes.
export const MAX_TICKET_ID_BYTES = 64

## Largest session id in bytes.
export const MAX_SESSION_ID_BYTES = 64

## Largest ticket state file in bytes.
export const MAX_STATE_BYTES = 1048576

## Most consumed, revoked or timestamp entries retained in ticket state.
export const MAX_STATE_ENTRIES = 4096

## Failure family for pairing and session authorization.
export error PairError = Unauthenticated(message: Str) | Forbidden(message: Str) | Expired(message: Str) | Revoked(message: Str) | Malformed(message: Str) | NotFound(message: Str) | Bounds(message: Str) | Conflict(message: Str)

## Wire error code for a pairing failure.
export pure pair_error_code(failure: Error) -> Int {
  match failure {
    PairError.Unauthenticated {..} => 1
    PairError.Forbidden {..} => 2
    PairError.Expired {..} => 3
    PairError.Revoked {..} => 4
    PairError.Malformed {..} => 5
    PairError.NotFound {..} => 6
    PairError.Bounds {..} => 7
    PairError.Conflict {..} => 8
    else => 11
  }
}

## A one-use pairing ticket.
export type Ticket = {
  ticket_id: Str,
  controller: Str,
  host: Str,
  subject: Str,
  subject_control_key: Bytes,
  subject_wg_key: Bytes,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  nonce: Bytes,
  signature: Bytes,
}

## Ticket fields before the host signature is attached.
export type TicketDraft = {
  ticket_id: Str,
  controller: Str,
  host: Str,
  subject: Str,
  subject_control_key: Bytes,
  subject_wg_key: Bytes,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  nonce: Bytes,
}

## A redeemed session's bounded authority token.
export type SessionToken = {
  session_id: Str,
  device: Str,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  nonce: Bytes,
}

## One consumed ticket record kept in host state.
export type ConsumedTicket = {ticket_id: Str, subject: Str, consumed_ms: Int, expires_ms: Int}

## One revoked ticket or session record; `expires_ms` 0 means unknown expiry
## and the record is kept until the state bound prunes it.
export type RevokedRecord = {revoked_ms: Int, expires_ms: Int}

## Durable host pairing state.
export type TicketState = {
  version: Int,
  high_water_ms: Int,
  consumed_tickets: Map[ConsumedTicket],
  revoked_tickets: Map[RevokedRecord],
  revoked_sessions: Map[RevokedRecord],
  last_ticket_ms: Map[Int],
  last_session_ms: Map[Int],
}

## Successful ticket redemption result.
export type Redemption = {ticket: Ticket, token: SessionToken, token_bytes: Bytes, state: TicketState}

## Successful session token authorization result.
export type SessionAuthorization = {token: SessionToken, state: TicketState}

## Successful device and lease authorization result.
export type DeviceAuthorization = {device: ctl.Device, lease: reg.Lease}

## Whether an ops list is a non-empty subset of session op codes.
export pure ops_ok(ops: List[Int]) -> Bool {
  if ops.len() == 0 or ops.len() > 16 { return false }
  var seen: List[Int] = []
  for op in ops {
    if op < 1 or op > 16 { return false }
    if op in seen { return false }
    seen += [op]
  }
  true
}

## Whether an authorized ops list includes one op code.
export pure ops_has(ops: List[Int], op: Int) -> Bool {
  op in ops
}

## Canonical sorted ops list.
export pure ops_sorted(ops: List[Int]) -> List[Int] {
  ops |> sort
}

## Comma-separated canonical ops text.
export pure ops_text(ops: List[Int]) -> Str {
  (ops_sorted(ops) |> map { f"{.}" } |> join(",")) ?? ""
}

## Parses a comma-separated ops list, refusing malformed or duplicate codes.
export pure ops_parse(text: Str) -> Result[List[Int], Error] {
  if text.is_empty() { return Err(PairError.Malformed(message: "ops list is empty")) }
  var out: List[Int] = []
  for raw in text.split(",") {
    let part = raw.trim()
    if part.is_empty() { return Err(PairError.Malformed(message: "ops list has an empty entry")) }
    guard let value = part.parse_int() else {
      return Err(PairError.Malformed(message: f"invalid op code {part}"))
    }
    if value < 1 or value > 16 {
      return Err(PairError.Bounds(message: f"op code {value} is out of range"))
    }
    if value in out {
      return Err(PairError.Malformed(message: f"duplicate op code {value}"))
    }
    out += [value]
  }
  if !ops_ok(out) { return Err(PairError.Malformed(message: "invalid ops list")) }
  Ok(ops_sorted(out))
}

## Whether a ticket id names the canonical `pair-<16 hex>` form.
export pure ticket_id_ok(ticket_id: Str) -> Bool {
  ticket_id.byte_len() <= MAX_TICKET_ID_BYTES and rx"^pair-[0-9a-f]{16}$".matches(ticket_id)
}

## Whether a session id names the canonical `sess-<16 hex>` form.
export pure session_id_ok(session_id: Str) -> Bool {
  session_id.byte_len() <= MAX_SESSION_ID_BYTES and rx"^sess-[0-9a-f]{16}$".matches(session_id)
}

## Generates a fresh canonical ticket id.
export proc new_ticket_id() -> Result[Str, Error] {
  Ok("pair-" + (random.secure_bytes(8)?.hex()))
}

## Generates a fresh canonical session id.
export proc new_session_id() -> Result[Str, Error] {
  Ok("sess-" + (random.secure_bytes(8)?.hex()))
}

## Generates a fresh 16-byte pairing nonce.
export proc new_nonce() -> Result[Bytes, Error] {
  random.secure_bytes(NONCE_BYTES)
}

## Empty host ticket state.
export pure empty_state() -> TicketState {
  TicketState(
    version: 1,
    high_water_ms: 0,
    consumed_tickets: {},
    revoked_tickets: {},
    revoked_sessions: {},
    last_ticket_ms: {},
    last_session_ms: {},
  )
}

pure check_key_pair(control_key: Bytes, wg_key: Bytes) -> Result[Unit, Error] {
  let _ = id.key_bytes(control_key)?
  let _ = id.key_bytes(wg_key)?
  guard id.ed25519_public_ok(control_key) else {
    return Err(PairError.Malformed(message: "subject control key is small-order or non-canonical"))
  }
  if control_key == wg_key {
    return Err(PairError.Malformed(message: "control and WireGuard keys must differ"))
  }
  Ok(())
}

pure check_window(issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  if issued_ms < 0 { return Err(PairError.Malformed(message: "issue time is negative")) }
  if expires_ms <= issued_ms {
    return Err(PairError.Malformed(message: "expiry must be after issue time"))
  }
  if expires_ms - issued_ms > ctl.MAX_LEASE_MS {
    return Err(PairError.Bounds(message: f"window exceeds {ctl.MAX_LEASE_MS} ms"))
  }
  Ok(())
}

pure check_ticket_fields(draft: TicketDraft) -> Result[Unit, Error] {
  guard ticket_id_ok(draft.ticket_id) else {
    return Err(PairError.Malformed(message: f"invalid ticket id {draft.ticket_id}"))
  }
  guard id.name_ok(draft.controller) else {
    return Err(PairError.Malformed(message: f"invalid controller name {draft.controller}"))
  }
  guard id.name_ok(draft.host) else {
    return Err(PairError.Malformed(message: f"invalid host device name {draft.host}"))
  }
  guard id.name_ok(draft.subject) else {
    return Err(PairError.Malformed(message: f"invalid subject device name {draft.subject}"))
  }
  let _ = check_key_pair(draft.subject_control_key, draft.subject_wg_key)?
  if !ops_ok(draft.ops) {
    return Err(PairError.Malformed(message: "ticket ops must be a non-empty subset of op codes 1..16"))
  }
  let _ = check_window(draft.issued_ms, draft.expires_ms)?
  if draft.nonce.len() != NONCE_BYTES {
    return Err(PairError.Bounds(message: f"nonce has {draft.nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  Ok(())
}

pure draft_of(ticket: Ticket) -> TicketDraft {
  TicketDraft(
    ticket_id: ticket.ticket_id,
    controller: ticket.controller,
    host: ticket.host,
    subject: ticket.subject,
    subject_control_key: ticket.subject_control_key,
    subject_wg_key: ticket.subject_wg_key,
    ops: ticket.ops,
    issued_ms: ticket.issued_ms,
    expires_ms: ticket.expires_ms,
    nonce: ticket.nonce,
  )
}

## Validates one complete ticket including its signature length and bounds.
export pure validate_ticket(ticket: Ticket) -> Result[Ticket, Error] {
  let _ = check_ticket_fields(draft_of(ticket))?
  if ticket.signature.len() != SIGNATURE_BYTES {
    return Err(PairError.Bounds(message: f"signature has {ticket.signature.len()} bytes, expected {SIGNATURE_BYTES}"))
  }
  Ok(ticket)
}

## Validates one ticket draft before signing.
export pure validate_draft(draft: TicketDraft) -> Result[TicketDraft, Error] {
  let _ = check_ticket_fields(draft)?
  Ok(draft)
}

pure encode_fields(
  ticket_id: Str,
  controller: Str,
  host: Str,
  subject: Str,
  control_key: Bytes,
  wg_key: Bytes,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
  nonce: Bytes,
) -> Result[Bytes, Error] {
  guard ticket_id_ok(ticket_id) else {
    return Err(PairError.Malformed(message: f"invalid ticket id {ticket_id}"))
  }
  guard id.name_ok(controller) else {
    return Err(PairError.Malformed(message: f"invalid controller name {controller}"))
  }
  guard id.name_ok(host) else {
    return Err(PairError.Malformed(message: f"invalid host device name {host}"))
  }
  guard id.name_ok(subject) else {
    return Err(PairError.Malformed(message: f"invalid subject device name {subject}"))
  }
  let _ = check_key_pair(control_key, wg_key)?
  if !ops_ok(ops) {
    return Err(PairError.Malformed(message: "ticket ops must be a non-empty subset of op codes 1..16"))
  }
  let _ = check_window(issued_ms, expires_ms)?
  if nonce.len() != NONCE_BYTES {
    return Err(PairError.Bounds(message: f"nonce has {nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  let ticket_bytes = bytes.from_text(ticket_id)
  let controller_bytes = bytes.from_text(controller)
  let host_bytes = bytes.from_text(host)
  let subject_bytes = bytes.from_text(subject)
  if controller_bytes.len() > 255 or host_bytes.len() > 255 or subject_bytes.len() > 255 {
    return Err(PairError.Bounds(message: "ticket name exceeds 255 bytes"))
  }
  var parts: List[Bytes] = [
    bytes.from_ints([TICKET_VERSION])?,
    bytes.from_ints([ticket_bytes.len()])?, ticket_bytes,
    bytes.from_ints([controller_bytes.len()])?, controller_bytes,
    bytes.from_ints([host_bytes.len()])?, host_bytes,
    bytes.from_ints([subject_bytes.len()])?, subject_bytes,
    control_key, wg_key,
    bytes.pack_be(ops.len(), 2)?,
  ]
  for op in ops { parts += [bytes.pack_be(op, 2)?] }
  parts += [
    bytes.pack_be(issued_ms, 8)?, bytes.pack_be(expires_ms, 8)?, nonce,
  ]
  Ok(bytes.concat(parts))
}

## Bytes of a ticket before the host signature.
export pure ticket_unsigned_bytes(ticket: Ticket) -> Result[Bytes, Error] {
  let _ = check_ticket_fields(draft_of(ticket))?
  encode_fields(
    ticket.ticket_id, ticket.controller, ticket.host, ticket.subject,
    ticket.subject_control_key, ticket.subject_wg_key, ticket.ops,
    ticket.issued_ms, ticket.expires_ms, ticket.nonce,
  )
}

## Canonical host-signed bytes before the signature: `xnet-pair-v1`, zero, body.
export pure ticket_signing_message(ticket: Ticket) -> Result[Bytes, Error] {
  let body = ticket_unsigned_bytes(ticket)?
  Ok(bytes.concat([
    bytes.from_text("xnet-pair-v1"), bytes.from_ints([0])?, body,
  ]))
}

## Canonical host-signed message for a ticket draft.
export pure ticket_draft_signing_message(draft: TicketDraft) -> Result[Bytes, Error] {
  let checked = validate_draft(draft)?
  let body = encode_fields(
    checked.ticket_id, checked.controller, checked.host, checked.subject,
    checked.subject_control_key, checked.subject_wg_key, checked.ops,
    checked.issued_ms, checked.expires_ms, checked.nonce,
  )?
  Ok(bytes.concat([
    bytes.from_text("xnet-pair-v1"), bytes.from_ints([0])?, body,
  ]))
}

## Creates a validated ticket from a draft and its host signature.
export pure create_ticket(draft: TicketDraft, signature: Bytes) -> Result[Ticket, Error] {
  let checked = validate_draft(draft)?
  if signature.len() != SIGNATURE_BYTES {
    return Err(PairError.Bounds(message: f"signature has {signature.len()} bytes, expected {SIGNATURE_BYTES}"))
  }
  Ok(Ticket(
    ticket_id: checked.ticket_id,
    controller: checked.controller,
    host: checked.host,
    subject: checked.subject,
    subject_control_key: checked.subject_control_key,
    subject_wg_key: checked.subject_wg_key,
    ops: checked.ops,
    issued_ms: checked.issued_ms,
    expires_ms: checked.expires_ms,
    nonce: checked.nonce,
    signature:,
  ))
}

## Verifies a ticket's Ed25519 signature against the host control key.
export pure verify_ticket(ticket: Ticket, host_control_key: Bytes) -> Result[Bool, Error] {
  let message = ticket_signing_message(ticket)?
  keys.verify_ed25519(host_control_key, message, ticket.signature)
}

## Encodes one validated ticket including its signature.
export pure encode_ticket(ticket: Ticket) -> Result[Bytes, Error] {
  let checked = validate_ticket(ticket)?
  let body = encode_fields(
    checked.ticket_id, checked.controller, checked.host, checked.subject,
    checked.subject_control_key, checked.subject_wg_key, checked.ops,
    checked.issued_ms, checked.expires_ms, checked.nonce,
  )?
  Ok(bytes.concat([body, checked.signature]))
}

## Decodes one ticket from exact bytes and validates all bounded fields.
export pure decode_ticket(data: Bytes) -> Result[Ticket, Error] {
  var at = 0
  let version = byte_at(data, at)?
  at += 1
  if version != TICKET_VERSION { return Err(PairError.Malformed(message: f"ticket version {version}")) }
  let ticket_id = read_name_u8(data, at, MAX_TICKET_ID_BYTES)?
  at += 1 + ticket_id.byte_len()
  let controller = read_name_u8(data, at, id.NAME_BYTES)?
  at += 1 + controller.byte_len()
  let host = read_name_u8(data, at, id.NAME_BYTES)?
  at += 1 + host.byte_len()
  let subject = read_name_u8(data, at, id.NAME_BYTES)?
  at += 1 + subject.byte_len()
  let control_key = fixed_at(data, at, 32)?
  at += 32
  let wg_key = fixed_at(data, at, 32)?
  at += 32
  let ops_count = u16_at(data, at)?
  at += 2
  if ops_count == 0 or ops_count > 16 {
    return Err(PairError.Bounds(message: f"ticket ops count {ops_count} is out of range"))
  }
  var ops: List[Int] = []
  for _ in range(ops_count) {
    let op = u16_at(data, at)?
    at += 2
    if op < 1 or op > 16 { return Err(PairError.Malformed(message: f"invalid op code {op}")) }
    ops += [op]
  }
  let issued_ms = u64_at(data, at)?
  at += 8
  let expires_ms = u64_at(data, at)?
  at += 8
  let nonce = fixed_at(data, at, NONCE_BYTES)?
  at += NONCE_BYTES
  let signature = fixed_at(data, at, SIGNATURE_BYTES)?
  at += SIGNATURE_BYTES
  if at != data.len() {
    return Err(PairError.Malformed(message: f"ticket carries {data.len() - at} trailing bytes"))
  }
  validate_ticket(Ticket(
    ticket_id:, controller:, host:, subject:,
    subject_control_key: control_key, subject_wg_key: wg_key, ops:,
    issued_ms:, expires_ms:, nonce:, signature:,
  ))
}

## Validates a session token's fields and bounds.
export pure validate_token(token: SessionToken) -> Result[SessionToken, Error] {
  guard session_id_ok(token.session_id) else {
    return Err(PairError.Malformed(message: f"invalid session id {token.session_id}"))
  }
  guard id.name_ok(token.device) else {
    return Err(PairError.Malformed(message: f"invalid device name {token.device}"))
  }
  if !ops_ok(token.ops) {
    return Err(PairError.Malformed(message: "token ops must be a non-empty subset of op codes 1..16"))
  }
  let _ = check_window(token.issued_ms, token.expires_ms)?
  if token.nonce.len() != NONCE_BYTES {
    return Err(PairError.Bounds(message: f"nonce has {token.nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  Ok(token)
}

## Encodes one validated session token.
export pure encode_token(token: SessionToken) -> Result[Bytes, Error] {
  let checked = validate_token(token)?
  let session_bytes = bytes.from_text(checked.session_id)
  let device_bytes = bytes.from_text(checked.device)
  var parts: List[Bytes] = [
    bytes.from_ints([TOKEN_VERSION])?,
    bytes.from_ints([session_bytes.len()])?, session_bytes,
    bytes.from_ints([device_bytes.len()])?, device_bytes,
    bytes.pack_be(checked.ops.len(), 2)?,
  ]
  for op in checked.ops { parts += [bytes.pack_be(op, 2)?] }
  parts += [
    bytes.pack_be(checked.issued_ms, 8)?, bytes.pack_be(checked.expires_ms, 8)?, checked.nonce,
  ]
  Ok(bytes.concat(parts))
}

## Decodes one session token from exact bytes.
export pure decode_token(data: Bytes) -> Result[SessionToken, Error] {
  var at = 0
  let version = byte_at(data, at)?
  at += 1
  if version != TOKEN_VERSION { return Err(PairError.Malformed(message: f"token version {version}")) }
  let session_id = read_name_u8(data, at, MAX_SESSION_ID_BYTES)?
  at += 1 + session_id.byte_len()
  let device = read_name_u8(data, at, id.NAME_BYTES)?
  at += 1 + device.byte_len()
  let ops_count = u16_at(data, at)?
  at += 2
  if ops_count == 0 or ops_count > 16 {
    return Err(PairError.Bounds(message: f"token ops count {ops_count} is out of range"))
  }
  var ops: List[Int] = []
  for _ in range(ops_count) {
    let op = u16_at(data, at)?
    at += 2
    if op < 1 or op > 16 { return Err(PairError.Malformed(message: f"invalid op code {op}")) }
    ops += [op]
  }
  let issued_ms = u64_at(data, at)?
  at += 8
  let expires_ms = u64_at(data, at)?
  at += 8
  let nonce = fixed_at(data, at, NONCE_BYTES)?
  at += NONCE_BYTES
  if at != data.len() {
    return Err(PairError.Malformed(message: f"token carries {data.len() - at} trailing bytes"))
  }
  validate_token(SessionToken(
    session_id:, device:, ops:, issued_ms:, expires_ms:, nonce:,
  ))
}

## Canonical client authorization message for kind 1 (ticket) or 2 (token).
export pure auth_message(kind: Int, blob: Bytes, now_ms: Int, nonce: Bytes) -> Result[Bytes, Error] {
  if kind != 1 and kind != 2 {
    return Err(PairError.Malformed(message: f"invalid authorization kind {kind}"))
  }
  if blob.len() == 0 or blob.len() > strm.MAX_BLOB_BYTES {
    return Err(PairError.Bounds(message: f"authorization blob has {blob.len()} bytes"))
  }
  if now_ms < 0 {
    return Err(PairError.Malformed(message: "authorization time is negative"))
  }
  if nonce.len() != NONCE_BYTES {
    return Err(PairError.Bounds(message: f"nonce has {nonce.len()} bytes, expected {NONCE_BYTES}"))
  }
  Ok(bytes.concat([
    bytes.from_text("xnet-n4-auth-v1"), bytes.from_ints([0])?,
    bytes.from_ints([kind])?, bytes.from_ints([0])?,
    blob, bytes.from_ints([0])?,
    bytes.pack_be(now_ms, 8)?, bytes.from_ints([0])?,
    nonce,
  ]))
}

## Verifies a client authorization signature by the device's control key.
export pure verify_auth(
  control_key: Bytes,
  kind: Int,
  blob: Bytes,
  now_ms: Int,
  nonce: Bytes,
  signature: Bytes,
) -> Result[Bool, Error] {
  let message = auth_message(kind, blob, now_ms, nonce)?
  keys.verify_ed25519(control_key, message, signature)
}

pure check_authority_time(
  now_ms: Int,
  at_ms: Int,
  issued_ms: Int,
  expires_ms: Int,
  last_ms: Int?,
) -> Result[Unit, Error] {
  if now_ms < 0 or at_ms < 0 {
    return Err(PairError.Malformed(message: "authorization time is negative"))
  }
  if now_ms < issued_ms {
    return Err(PairError.Malformed(message: "authorization time is before issue time"))
  }
  if now_ms >= expires_ms {
    return Err(PairError.Expired(message: f"authority expired at {expires_ms} before {now_ms}"))
  }
  if now_ms > at_ms + ctl.MAX_SKEW_MS {
    return Err(PairError.Malformed(message: "authorization time is too far in the future"))
  }
  if let previous = last_ms {
    if now_ms <= previous {
      return Err(PairError.Conflict(message: "authorization timestamp is not monotonic"))
    }
  }
  Ok(())
}

## Checks one device and lease in the registry at `now_ms`.
export proc check_device_lease(db: SqliteDb, device: Str, now_ms: Int) -> Result[DeviceAuthorization, Error] {
  if now_ms < 0 { return Err(PairError.Malformed(message: "time is negative")) }
  guard let found = reg.get_device(db, device)? else {
    return Err(PairError.NotFound(message: f"unknown device {device}"))
  }
  if !found.active or found.revoked_at_ms != null {
    return Err(PairError.Revoked(message: f"device {device} is revoked"))
  }
  guard let lease = reg.get_lease(db, device)? else {
    return Err(PairError.NotFound(message: f"device {device} has no lease"))
  }
  if now_ms >= lease.expires_ms {
    return Err(PairError.Expired(message: f"device {device} lease expired at {lease.expires_ms}"))
  }
  Ok(DeviceAuthorization(device: found, lease:))
}

## Issues a session token bounded by both the ticket and the device lease.
export pure issue_token(
  ticket: Ticket,
  lease_expires_ms: Int,
  session_id: Str,
  now_ms: Int,
) -> Result[SessionToken, Error] {
  let checked = validate_ticket(ticket)?
  guard session_id_ok(session_id) else {
    return Err(PairError.Malformed(message: f"invalid session id {session_id}"))
  }
  if lease_expires_ms < 0 {
    return Err(PairError.Malformed(message: "lease expiry is negative"))
  }
  let mut_expires = if checked.expires_ms < lease_expires_ms { checked.expires_ms } else { lease_expires_ms }
  let _ = check_authority_time(now_ms, now_ms, checked.issued_ms, mut_expires, null)?
  Ok(SessionToken(
    session_id:, device: checked.subject, ops: checked.ops,
    issued_ms: now_ms, expires_ms: mut_expires, nonce: checked.nonce,
  ))
}

## Redeems a one-use ticket: verifies signatures, window, registry lease and
## state. `challenge` is the per-connection server challenge the subject signed.
export proc redeem_ticket(
  db: SqliteDb,
  state: TicketState,
  ticket_bytes: Bytes,
  signature: Bytes,
  now_ms: Int,
  at_ms: Int,
  host_control_key: Bytes,
  session_id: Str,
  challenge: Bytes,
) -> Result[Redemption, Error] {
  guard ticket_bytes.len() <= strm.MAX_BLOB_BYTES else {
    return Err(PairError.Bounds(message: "ticket exceeds blob bound"))
  }
  let ticket = decode_ticket(ticket_bytes)?
  guard verify_ticket(ticket, host_control_key)? else {
    return Err(PairError.Unauthenticated(message: "ticket signature is invalid"))
  }
  if ticket.ticket_id in state.revoked_tickets {
    return Err(PairError.Revoked(message: f"ticket {ticket.ticket_id} is revoked"))
  }
  if ticket.ticket_id in state.consumed_tickets {
    return Err(PairError.Conflict(message: f"ticket {ticket.ticket_id} was already consumed"))
  }
  let effective = effective_now(state, now_ms)
  let effective_at = effective_now(state, at_ms)
  let _ = check_authority_time(
    effective, effective_at, ticket.issued_ms, ticket.expires_ms,
    state.last_ticket_ms.get(ticket.ticket_id) ?? null,
  )?
  guard verify_auth(ticket.subject_control_key, 1, ticket_bytes, effective, challenge, signature)? else {
    return Err(PairError.Unauthenticated(message: "ticket authorization signature is invalid"))
  }
  let authorized = check_device_lease(db, ticket.subject, effective)?
  if authorized.device.control_key != ticket.subject_control_key {
    return Err(PairError.Forbidden(message: "ticket control key does not match the registered device"))
  }
  if authorized.device.wg_key != ticket.subject_wg_key {
    return Err(PairError.Forbidden(message: "ticket WireGuard key does not match the registered device"))
  }
  let token = issue_token(ticket, authorized.lease.expires_ms, session_id, effective)?
  let token_bytes = encode_token(token)?
  var next_state = state
  next_state.high_water_ms = effective
  next_state.consumed_tickets[ticket.ticket_id] = ConsumedTicket(
    ticket_id: ticket.ticket_id, subject: ticket.subject, consumed_ms: effective,
    expires_ms: ticket.expires_ms,
  )
  next_state.last_ticket_ms[ticket.ticket_id] = effective
  next_state.last_session_ms[token.session_id] = effective
  Ok(Redemption(ticket:, token:, token_bytes:, state: next_state))
}

## Authorizes a session token against the registry and monotonic state.
## `challenge` is the per-connection server challenge the device signed.
export proc authorize_token(
  db: SqliteDb,
  state: TicketState,
  token_bytes: Bytes,
  signature: Bytes,
  now_ms: Int,
  at_ms: Int,
  challenge: Bytes,
) -> Result[SessionAuthorization, Error] {
  let token = decode_token(token_bytes)?
  if token.session_id in state.revoked_sessions {
    return Err(PairError.Revoked(message: f"session {token.session_id} is revoked"))
  }
  if token.session_id in state.revoked_tickets {
    return Err(PairError.Revoked(message: f"session {token.session_id} is revoked"))
  }
  let effective = effective_now(state, now_ms)
  let effective_at = effective_now(state, at_ms)
  let authorized = check_device_lease(db, token.device, effective)?
  let _ = check_authority_time(
    effective, effective_at, token.issued_ms, token.expires_ms,
    state.last_session_ms.get(token.session_id) ?? null,
  )?
  guard verify_auth(authorized.device.control_key, 2, token_bytes, effective, challenge, signature)? else {
    return Err(PairError.Unauthenticated(message: "session authorization signature is invalid"))
  }
  var next_state = state
  next_state.high_water_ms = effective
  next_state.last_session_ms[token.session_id] = effective
  Ok(SessionAuthorization(token:, state: next_state))
}

## Effective wall-clock time: never earlier than the recorded high-water mark.
export pure effective_now(state: TicketState, now_ms: Int) -> Int {
  if now_ms > state.high_water_ms { now_ms } else { state.high_water_ms }
}

## Drops state entries whose expiry plus skew is already behind the high-water
## mark, then validates bounds.
export pure prune_state(state: TicketState) -> Result[TicketState, Error] {
  let horizon = state.high_water_ms
  var consumed: Map[ConsumedTicket] = {}
  for {key, value: entry} in state.consumed_tickets {
    if entry.expires_ms + ctl.MAX_SKEW_MS >= horizon { consumed[key] = entry }
  }
  var revoked: Map[RevokedRecord] = {}
  for {key, value: entry} in state.revoked_tickets {
    if entry.expires_ms == 0 or entry.expires_ms + ctl.MAX_SKEW_MS >= horizon { revoked[key] = entry }
  }
  var revoked_sessions: Map[RevokedRecord] = {}
  for {key, value: entry} in state.revoked_sessions {
    if entry.expires_ms == 0 or entry.expires_ms + ctl.MAX_SKEW_MS >= horizon { revoked_sessions[key] = entry }
  }
  var ticket_times: Map[Int] = {}
  for {key, value} in state.last_ticket_ms {
    if value + ctl.MAX_LEASE_MS + ctl.MAX_SKEW_MS >= horizon { ticket_times[key] = value }
  }
  var session_times: Map[Int] = {}
  for {key, value} in state.last_session_ms {
    if value + ctl.MAX_LEASE_MS + ctl.MAX_SKEW_MS >= horizon { session_times[key] = value }
  }
  Ok(TicketState(
    version: state.version, high_water_ms: state.high_water_ms,
    consumed_tickets: consumed, revoked_tickets: revoked, revoked_sessions:,
    last_ticket_ms: ticket_times, last_session_ms: session_times,
  ))
}

## Validates the host ticket state structure and bounds.
export pure validate_state(state: TicketState) -> Result[TicketState, Error] {
  if state.version != 1 {
    return Err(PairError.Malformed(message: f"ticket state version {state.version}"))
  }
  if state.high_water_ms < 0 {
    return Err(PairError.Malformed(message: "ticket state high-water mark is negative"))
  }
  if state.consumed_tickets.len() > MAX_STATE_ENTRIES
    or state.revoked_tickets.len() > MAX_STATE_ENTRIES
    or state.revoked_sessions.len() > MAX_STATE_ENTRIES
    or state.last_ticket_ms.len() > MAX_STATE_ENTRIES
    or state.last_session_ms.len() > MAX_STATE_ENTRIES {
    return Err(PairError.Bounds(message: "ticket state exceeds entry bound"))
  }
  for {key, value} in state.consumed_tickets {
    if key != value.ticket_id or !ticket_id_ok(key) or !id.name_ok(value.subject)
      or value.consumed_ms < 0 or value.expires_ms < 0 or value.expires_ms < value.consumed_ms {
      return Err(PairError.Malformed(message: "malformed consumed ticket record"))
    }
  }
  for {key, value} in state.revoked_tickets {
    if !ticket_id_ok(key) or value.revoked_ms < 0 or value.expires_ms < 0 {
      return Err(PairError.Malformed(message: "malformed revoked ticket record"))
    }
  }
  for {key, value} in state.revoked_sessions {
    if !session_id_ok(key) or value.revoked_ms < 0 or value.expires_ms < 0 {
      return Err(PairError.Malformed(message: "malformed revoked session record"))
    }
  }
  for {key, value} in state.last_ticket_ms {
    if !ticket_id_ok(key) or value < 0 {
      return Err(PairError.Malformed(message: "malformed ticket timestamp record"))
    }
  }
  for {key, value} in state.last_session_ms {
    if !session_id_ok(key) or value < 0 {
      return Err(PairError.Malformed(message: "malformed session timestamp record"))
    }
  }
  Ok(state)
}

## Loads host ticket state; a missing file is empty and corrupt files are refused.
export proc load_state(state_dir: Path) -> Result[TicketState, Error] {
  let path = state_dir / "ticket-state.json"
  let kind = path.kind()?
  if kind == null { return Ok(empty_state()) }
  if kind != "file" { return Err(PairError.Malformed(message: "ticket state path is not a regular file")) }
  let meta = path.metadata()?
  if meta.size > MAX_STATE_BYTES {
    return Err(PairError.Bounds(message: f"ticket state is {meta.size} bytes"))
  }
  let text = path.read_text()?
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(failure) => {
      return Err(PairError.Malformed(message: failure.message), cause: failure)
    }
  }
  let parsed = match decoded.require(TicketState) {
    Ok(value) => value
    Err(failure) => {
      return Err(PairError.Malformed(message: failure.message), cause: failure)
    }
  }
  validate_state(parsed)
}

## Saves host ticket state atomically after pruning expired entries.
export proc save_state(state_dir: Path, state: TicketState) -> Result[Unit, Error] {
  let validated = validate_state(state)?
  let checked = prune_state(validated)?
  let kind = state_dir.kind()?
  if kind != "dir" { return Err(PairError.Malformed(message: "state directory is missing")) }
  let text = json.encode(checked)?
  let path = state_dir / "ticket-state.json"
  write_private_atomic(path, bytes.from_text(text + "\n"))
}

## Marks a ticket revoked in durable state.
export proc revoke_ticket(state_dir: Path, ticket_id: Str) -> Result[TicketState, Error] {
  guard ticket_id_ok(ticket_id) else {
    return Err(PairError.Malformed(message: f"invalid ticket id {ticket_id}"))
  }
  let state = load_state(state_dir)?
  var next = state
  next.revoked_tickets[ticket_id] = RevokedRecord(revoked_ms: time.now(), expires_ms: 0)
  save_state(state_dir, next)?
  Ok(next)
}

## Marks a session revoked in durable state.
export proc revoke_session(state_dir: Path, session_id: Str) -> Result[TicketState, Error] {
  guard session_id_ok(session_id) else {
    return Err(PairError.Malformed(message: f"invalid session id {session_id}"))
  }
  let state = load_state(state_dir)?
  var next = state
  next.revoked_sessions[session_id] = RevokedRecord(revoked_ms: time.now(), expires_ms: 0)
  save_state(state_dir, next)?
  Ok(next)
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

pure byte_at(data: Bytes, at: Int) -> Result[Int, Error] {
  if at < 0 or at >= data.len() { return Err(PairError.Malformed(message: "ticket bytes are truncated")) }
  Ok(data.byte_at(at) ?? 0)
}

pure fixed_at(data: Bytes, at: Int, count: Int) -> Result[Bytes, Error] {
  if at < 0 or count < 0 or at + count > data.len() {
    return Err(PairError.Malformed(message: "ticket bytes are truncated"))
  }
  Ok(data.slice(at, count))
}

pure u16_at(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = fixed_at(data, at, 2)?
  bytes.unpack_be(data, 2, at)
}

pure u64_at(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = fixed_at(data, at, 8)?
  let value = bytes.unpack_be(data, 8, at)?
  if value < 0 { return Err(PairError.Malformed(message: "encoded time is out of range")) }
  Ok(value)
}

pure read_name_u8(data: Bytes, at: Int, limit: Int) -> Result[Str, Error] {
  let length = byte_at(data, at)?
  if length == 0 or length > limit {
    return Err(PairError.Bounds(message: f"name length {length} is out of range"))
  }
  let raw = fixed_at(data, at + 1, length)?
  let text = raw.utf8()?
  guard id.name_ok(text) else {
    return Err(PairError.Malformed(message: f"invalid name {text}"))
  }
  Ok(text)
}
