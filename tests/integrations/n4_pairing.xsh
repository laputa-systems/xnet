##! Pairing ticket, session token, authorization and state persistence tests.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use integrations.n4.pairing as pairing
use n4_fixtures as fixtures
use store.registry as reg
use sqlite

proc setup_registry(
  path: Path,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  active: Bool,
  revoked_at_ms: Int?,
  lease_expires_ms: Int,
) -> Result[Unit, Error] {
  let _ = path.remove()
  let db = reg.open(path)?
  let active_value = if active { 1 } else { 0 }
  let _ = db.execute(
    "INSERT INTO device (device, control_key, wg_key, binding, v4, v6, active, revoked_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    [device, control_key, wg_key, bytes.zero(64)?, "100.64.0.2", "fd00::2", active_value, revoked_at_ms],
  )?
  let _ = db.execute(
    "INSERT INTO lease (device, issued_ms, expires_ms) VALUES (?, ?, ?)",
    [device, 0, lease_expires_ms],
  )?
  Ok(())
}

proc default_registry(path: Path) -> Result[Unit, Error] {
  setup_registry(
    path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, true, null, 300000,
  )
}

proc redeem_code(
  db: SqliteDb,
  state: pairing.TicketState,
  ticket_bytes: Bytes,
  signature: Bytes,
  now_ms: Int,
  at_ms: Int,
  host_key: Bytes,
) -> Int {
  match pairing.redeem_ticket(
    db, state, ticket_bytes, signature, now_ms, at_ms, host_key, fixtures.session_id(),
  ) {
    Ok(_) => 0
    Err(failure) => pairing.pair_error_code(failure)
  }
}

proc authorize_code(
  db: SqliteDb,
  state: pairing.TicketState,
  token_bytes: Bytes,
  signature: Bytes,
  now_ms: Int,
  at_ms: Int,
) -> Int {
  match pairing.authorize_token(db, state, token_bytes, signature, now_ms, at_ms) {
    Ok(_) => 0
    Err(failure) => pairing.pair_error_code(failure)
  }
}

test ticket_codec_and_fixed_signature_vectors {
  let raw = fixtures.ticket_bytes()?
  let ticket = pairing.decode_ticket(raw)?
  let draft = fixtures.draft()?
  assert ticket.ticket_id == "pair-0123456789abcdef"
  assert ticket.controller == "ctrl"
  assert ticket.host == "host-a"
  assert ticket.subject == "client-a"
  assert ticket.subject_control_key == fixtures.subject_key()?
  assert ticket.subject_wg_key == fixtures.wg_key()?
  assert ticket.ops == [1, 2, 3, 4, 5, 6, 7, 8]
  assert ticket.issued_ms == 1000 and ticket.expires_ms == 400000
  assert ticket.nonce == fixtures.nonce()
  assert ticket.signature == fixtures.ticket_signature()?
  assert pairing.encode_ticket(ticket)? == raw
  let host_key = fixtures.host_key()?
  assert pairing.verify_ticket(ticket, host_key)?
  assert !(pairing.verify_ticket(ticket, fixtures.subject_key()?)?)
  assert pairing.ticket_draft_signing_message(draft)? == pairing.ticket_signing_message(ticket)?
  let prefix = bytes.from_text("xnet-pair-v1")
  let message = pairing.ticket_signing_message(ticket)?
  assert message == bytes.concat([prefix, bytes.from_ints([0])?, pairing.ticket_unsigned_bytes(ticket)?])
  let created = pairing.create_ticket(draft, fixtures.ticket_signature()?)?
  assert created == ticket
  assert pairing.create_ticket(draft, bytes.zero(63)?) is Err(_)

  let tampered_sig = bytes.concat([ticket.signature.slice(0, 63), bytes.from_ints([1])?])
  let tampered = pairing.Ticket(
    ticket_id: ticket.ticket_id, controller: ticket.controller, host: ticket.host,
    subject: ticket.subject, subject_control_key: ticket.subject_control_key,
    subject_wg_key: ticket.subject_wg_key, ops: ticket.ops,
    issued_ms: ticket.issued_ms, expires_ms: ticket.expires_ms,
    nonce: ticket.nonce, signature: tampered_sig,
  )
  assert !(pairing.verify_ticket(tampered, host_key)?)
  assert pairing.decode_ticket(bytes.concat([raw, bytes.from_ints([0])?])) is Err(_)
  assert pairing.decode_ticket(raw.slice(0, raw.len() - 1)) is Err(_)
  let wrong_version = bytes.concat([bytes.from_ints([2])?, raw.slice(1, raw.len() - 1)])
  assert pairing.decode_ticket(wrong_version) is Err(_)

  let small = bytes.zero(32)?
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: small, subject_wg_key: draft.subject_wg_key,
    ops: draft.ops, issued_ms: draft.issued_ms, expires_ms: draft.expires_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_control_key, ops: draft.ops,
    issued_ms: draft.issued_ms, expires_ms: draft.expires_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: "pair-short", controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: draft.ops,
    issued_ms: draft.issued_ms, expires_ms: draft.expires_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: [],
    issued_ms: draft.issued_ms, expires_ms: draft.expires_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: [1, 1],
    issued_ms: draft.issued_ms, expires_ms: draft.expires_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: draft.ops,
    issued_ms: draft.issued_ms, expires_ms: draft.issued_ms, nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: draft.ops,
    issued_ms: draft.issued_ms, expires_ms: draft.issued_ms + ctl.MAX_LEASE_MS + 1,
    nonce: draft.nonce,
  ), fixtures.ticket_signature()?) is Err(_)
  assert pairing.create_ticket(pairing.TicketDraft(
    ticket_id: draft.ticket_id, controller: draft.controller, host: draft.host,
    subject: draft.subject, subject_control_key: draft.subject_control_key,
    subject_wg_key: draft.subject_wg_key, ops: draft.ops,
    issued_ms: draft.issued_ms, expires_ms: draft.expires_ms,
    nonce: bytes.zero(15)?,
  ), fixtures.ticket_signature()?) is Err(_)
}

test ops_and_id_helpers {
  assert pairing.ops_parse("4,1,3")? == [1, 3, 4]
  assert pairing.ops_text([4, 1, 3]) == "1,3,4"
  assert pairing.ops_has([1, 2], 2)
  assert !pairing.ops_has([1, 2], 3)
  assert pairing.ops_ok([1, 16])
  assert !pairing.ops_ok([])
  assert !pairing.ops_ok([0, 1])
  assert !pairing.ops_ok([1, 17])
  assert !pairing.ops_ok([1, 1])
  assert pairing.ops_parse("") is Err(_)
  assert pairing.ops_parse("1,,2") is Err(_)
  assert pairing.ops_parse("1,1") is Err(_)
  assert pairing.ops_parse("0") is Err(_)
  assert pairing.ops_parse("17") is Err(_)
  assert pairing.ops_parse("x") is Err(_)
  assert pairing.ticket_id_ok("pair-0123456789abcdef")
  assert !pairing.ticket_id_ok("pair-xyz")
  assert !pairing.ticket_id_ok("sess-0123456789abcdef")
  assert pairing.session_id_ok("sess-0123456789abcdef")
  assert !pairing.session_id_ok("sess-xyz")
  assert pairing.ticket_id_ok(pairing.new_ticket_id()?)
  assert pairing.session_id_ok(pairing.new_session_id()?)
  assert pairing.new_nonce()?.len() == 16
}

test token_codec_and_auth_messages {
  let raw = fixtures.token_bytes()?
  let token = pairing.decode_token(raw)?
  assert token.session_id == fixtures.session_id()
  assert token.device == "client-a"
  assert token.ops == [1, 2, 3, 4, 5, 6, 7, 8]
  assert token.issued_ms == 1500 and token.expires_ms == 300000
  assert token.nonce == fixtures.nonce()
  assert pairing.encode_token(token)? == raw
  assert pairing.decode_token(bytes.concat([raw, bytes.from_ints([0])?])) is Err(_)
  assert pairing.decode_token(raw.slice(0, raw.len() - 1)) is Err(_)
  assert pairing.decode_token(bytes.concat([bytes.from_ints([2])?, raw.slice(1, raw.len() - 1)])) is Err(_)
  let invalid_id = pairing.SessionToken(
    session_id: "sess-short", device: token.device, ops: token.ops,
    issued_ms: 1500, expires_ms: 300000, nonce: token.nonce,
  )
  assert pairing.validate_token(invalid_id) is Err(_)
  let invalid_ops = pairing.SessionToken(
    session_id: token.session_id, device: token.device, ops: [],
    issued_ms: 1500, expires_ms: 300000, nonce: token.nonce,
  )
  assert pairing.validate_token(invalid_ops) is Err(_)
  let invalid_window = pairing.SessionToken(
    session_id: token.session_id, device: token.device, ops: token.ops,
    issued_ms: 1500, expires_ms: 1500, nonce: token.nonce,
  )
  assert pairing.validate_token(invalid_window) is Err(_)
  let invalid_nonce = pairing.SessionToken(
    session_id: token.session_id, device: token.device, ops: token.ops,
    issued_ms: 1500, expires_ms: 300000, nonce: bytes.zero(15)?,
  )
  assert pairing.validate_token(invalid_nonce) is Err(_)

  let nonce = fixtures.nonce()
  let ticket_raw = fixtures.ticket_bytes()?
  let subject = fixtures.subject_key()?
  let expected1 = bytes.concat([
    bytes.from_text("xnet-n4-auth-v1"), bytes.from_ints([0, 1, 0])?,
    ticket_raw, bytes.from_ints([0])?, bytes.pack_be(1500, 8)?,
    bytes.from_ints([0])?, nonce,
  ])
  assert pairing.auth_message(1, ticket_raw, 1500, nonce)? == expected1
  assert pairing.auth_message(2, raw, 2500, nonce)? == bytes.concat([
    bytes.from_text("xnet-n4-auth-v1"), bytes.from_ints([0, 2, 0])?,
    raw, bytes.from_ints([0])?, bytes.pack_be(2500, 8)?,
    bytes.from_ints([0])?, nonce,
  ])
  assert pairing.verify_auth(subject, 1, ticket_raw, 1500, nonce, fixtures.auth1_signature()?)?
  assert !(pairing.verify_auth(subject, 1, ticket_raw, 1501, nonce, fixtures.auth1_signature()?)?)
  assert !(pairing.verify_auth(subject, 2, ticket_raw, 1500, nonce, fixtures.auth1_signature()?)?)
  assert !(pairing.verify_auth(fixtures.host_key()?, 1, ticket_raw, 1500, nonce, fixtures.auth1_signature()?)?)
  assert !(pairing.verify_auth(subject, 1, raw, 1500, nonce, fixtures.auth1_signature()?)?)
  assert pairing.verify_auth(subject, 2, raw, 2500, nonce, fixtures.auth2_signature()?)?
  assert !(pairing.verify_auth(subject, 2, raw, 2501, nonce, fixtures.auth2_signature()?)?)
  assert pairing.verify_auth(subject, 1, ticket_raw, 1500, nonce, bytes.zero(64)?) is Ok(false)
  assert pairing.verify_auth(subject, 1, ticket_raw, 1500, nonce, bytes.zero(63)?) is Err(_)
  assert pairing.verify_auth(bytes.zero(32)?, 1, ticket_raw, 1500, nonce, fixtures.auth1_signature()?) is Err(_)
  assert pairing.verify_auth(subject, 3, ticket_raw, 1500, nonce, fixtures.auth1_signature()?) is Err(_)
  assert pairing.verify_auth(subject, 1, bytes.zero(0)?, 1500, nonce, fixtures.auth1_signature()?) is Err(_)
  assert pairing.verify_auth(subject, 1, ticket_raw, 1500, bytes.zero(15)?, fixtures.auth1_signature()?) is Err(_)
}

test ticket_state_persistence_and_revoke { |ctx| {
  let dir = fp"{ctx.temp_root}/state"
  dir.mkdir()?
  dir.chmod(0o700)
  let empty = pairing.load_state(dir)?
  assert empty.consumed_tickets.len() == 0 and empty.revoked_tickets.len() == 0
  var state = pairing.empty_state()
  state.consumed_tickets[fixtures.ticket_id()] = pairing.ConsumedTicket(
    ticket_id: fixtures.ticket_id(), subject: "client-a", consumed_ms: 1500,
  )
  state.revoked_tickets[fixtures.ticket_id()] = true
  state.last_ticket_ms[fixtures.ticket_id()] = 1500
  state.last_session_ms[fixtures.session_id()] = 2500
  pairing.save_state(dir, state)?
  let path = dir / "ticket-state.json"
  let meta = path.metadata()?
  assert meta.kind == "file"
  assert meta.mode % 4096 == 384
  let loaded = pairing.load_state(dir)?
  assert loaded.consumed_tickets.get(fixtures.ticket_id())?.consumed_ms == 1500
  assert loaded.revoked_tickets.get(fixtures.ticket_id())? == true
  assert loaded.last_ticket_ms.get(fixtures.ticket_id())? == 1500
  assert loaded.last_session_ms.get(fixtures.session_id())? == 2500
  let _ = pairing.revoke_ticket(dir, "pair-fedcba9876543210")?
  assert pairing.load_state(dir)?.revoked_tickets.get("pair-fedcba9876543210")? == true
  assert pairing.revoke_ticket(dir, "bad-id") is Err(_)

  path.write("{truncated")?
  assert pairing.load_state(dir) is Err(_)
  let wrong_version = pairing.TicketState(
    version: 2, consumed_tickets: {}, revoked_tickets: {}, last_ticket_ms: {}, last_session_ms: {},
  )
  assert pairing.validate_state(wrong_version) is Err(_)
  var bad_consumed = pairing.empty_state()
  bad_consumed.consumed_tickets["pair-0123456789abcdef"] = pairing.ConsumedTicket(
    ticket_id: "pair-ffffffffffffffff", subject: "client-a", consumed_ms: 1,
  )
  assert pairing.validate_state(bad_consumed) is Err(_)
  var bad_session = pairing.empty_state()
  bad_session.last_session_ms["not-a-session"] = 10
  assert pairing.validate_state(bad_session) is Err(_)
  var bad_revoked = pairing.empty_state()
  bad_revoked.revoked_tickets["pair-0123456789abcdef"] = false
  assert pairing.validate_state(bad_revoked) is Err(_)
}}

test redeem_ticket_flow_and_refusals { |ctx| {
  let db_path = fp"{ctx.temp_root}/registry.db"
  default_registry(db_path)?
  let db = reg.open(db_path)?
  let ticket_raw = fixtures.ticket_bytes()?
  let auth1 = fixtures.auth1_signature()?
  let host = fixtures.host_key()?
  let redemption = pairing.redeem_ticket(
    db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, host, fixtures.session_id(),
  )?
  assert redemption.ticket.ticket_id == fixtures.ticket_id()
  assert redemption.token.session_id == fixtures.session_id()
  assert redemption.token.device == "client-a"
  assert redemption.token.ops == [1, 2, 3, 4, 5, 6, 7, 8]
  assert redemption.token.issued_ms == 1500
  assert redemption.token.expires_ms == 300000
  assert redemption.token.nonce == fixtures.nonce()
  assert redemption.token_bytes == fixtures.token_bytes()?
  assert redemption.state.consumed_tickets.get(fixtures.ticket_id())?.subject == "client-a"
  assert redemption.state.consumed_tickets.get(fixtures.ticket_id())?.consumed_ms == 1500
  assert redemption.state.last_ticket_ms.get(fixtures.ticket_id())? == 1500
  assert redemption.state.last_session_ms.get(fixtures.session_id())? == 1500

  assert redeem_code(db, redemption.state, ticket_raw, auth1, 1500, 1500, host) == 8
  assert redeem_code(db, pairing.empty_state(), ticket_raw, bytes.zero(64)?, 1500, 1500, host) == 1
  assert redeem_code(db, pairing.empty_state(), ticket_raw, auth1, 400000, 400000, host) == 3
  assert redeem_code(db, pairing.empty_state(), ticket_raw, bytes.zero(64)?, 350000, 0, host) == 5
  var last_state = pairing.empty_state()
  last_state.last_ticket_ms[fixtures.ticket_id()] = 1500
  assert redeem_code(db, last_state, ticket_raw, auth1, 1500, 1500, host) == 8
  var revoked_state = pairing.empty_state()
  revoked_state.revoked_tickets[fixtures.ticket_id()] = true
  assert redeem_code(db, revoked_state, ticket_raw, auth1, 1500, 1500, host) == 4
  assert redeem_code(db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, fixtures.subject_key()?) == 1
  let tampered = bytes.concat([ticket_raw.slice(0, ticket_raw.len() - 1), bytes.from_ints([1])?])
  assert redeem_code(db, pairing.empty_state(), tampered, auth1, 1500, 1500, host) == 1
  assert redeem_code(db, pairing.empty_state(), ticket_raw.slice(0, ticket_raw.len() - 1), auth1, 1500, 1500, host) == 5

  let revoked_db_path = fp"{ctx.temp_root}/revoked.db"
  setup_registry(revoked_db_path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, false, 1200, 300000)?
  let revoked_db = reg.open(revoked_db_path)?
  assert redeem_code(revoked_db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, host) == 4

  let expired_lease_db_path = fp"{ctx.temp_root}/expired-lease.db"
  setup_registry(expired_lease_db_path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, true, null, 1000)?
  let expired_lease_db = reg.open(expired_lease_db_path)?
  assert redeem_code(expired_lease_db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, host) == 3

  let wrong_wg_db_path = fp"{ctx.temp_root}/wrong-wg.db"
  setup_registry(
    wrong_wg_db_path, "client-a", fixtures.subject_key()?,
    id.key_from_text("Sx1BYbv6MI0R+zkqt24gNv7WDBlYmXlc4XWrgRDZj5s=")?, true, null, 300000,
  )?
  let wrong_wg_db = reg.open(wrong_wg_db_path)?
  assert redeem_code(wrong_wg_db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, host) == 2

  let wrong_control_db_path = fp"{ctx.temp_root}/wrong-control.db"
  setup_registry(wrong_control_db_path, "client-a", host, fixtures.wg_key()?, true, null, 300000)?
  let wrong_control_db = reg.open(wrong_control_db_path)?
  assert redeem_code(wrong_control_db, pairing.empty_state(), ticket_raw, auth1, 1500, 1500, host) == 2

  let ticket = fixtures.ticket()?
  assert pairing.issue_token(ticket, 200000, fixtures.session_id(), 1500)?.expires_ms == 200000
  assert pairing.issue_token(ticket, 500000, fixtures.session_id(), 1500)?.expires_ms == 400000
  assert pairing.issue_token(ticket, 300000, "sess-bad", 1500) is Err(_)
  assert pairing.issue_token(ticket, 1000, fixtures.session_id(), 1500) is Err(_)
}}

test authorize_token_flow_and_refusals { |ctx| {
  let db_path = fp"{ctx.temp_root}/registry.db"
  default_registry(db_path)?
  let db = reg.open(db_path)?
  let raw = fixtures.token_bytes()?
  let auth2 = fixtures.auth2_signature()?
  let authorized = pairing.authorize_token(db, pairing.empty_state(), raw, auth2, 2500, 2500)?
  assert authorized.token.session_id == fixtures.session_id()
  assert authorized.token.device == "client-a"
  assert authorized.state.last_session_ms.get(fixtures.session_id())? == 2500
  assert authorize_code(db, authorized.state, raw, auth2, 2500, 2500) == 8
  assert authorize_code(db, pairing.empty_state(), raw, bytes.zero(64)?, 2500, 2500) == 1
  var revoked_state = pairing.empty_state()
  revoked_state.revoked_tickets[fixtures.session_id()] = true
  assert authorize_code(db, revoked_state, raw, auth2, 2500, 2500) == 4

  let revoked_db_path = fp"{ctx.temp_root}/revoked.db"
  setup_registry(revoked_db_path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, false, 2000, 300000)?
  let revoked_db = reg.open(revoked_db_path)?
  assert authorize_code(revoked_db, pairing.empty_state(), raw, auth2, 2500, 2500) == 4

  let expired_db_path = fp"{ctx.temp_root}/expired.db"
  setup_registry(expired_db_path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, true, null, 2000)?
  let expired_db = reg.open(expired_db_path)?
  assert authorize_code(expired_db, pairing.empty_state(), raw, auth2, 2500, 2500) == 3

  let long_lease_path = fp"{ctx.temp_root}/long-lease.db"
  setup_registry(long_lease_path, "client-a", fixtures.subject_key()?, fixtures.wg_key()?, true, null, 500000)?
  let long_lease_db = reg.open(long_lease_path)?
  assert authorize_code(long_lease_db, pairing.empty_state(), raw, auth2, 300000, 300000) == 3
  let future_token = pairing.validate_token(pairing.SessionToken(
    session_id: fixtures.session_id(), device: "client-a", ops: [1, 2],
    issued_ms: 1500, expires_ms: 400000, nonce: fixtures.nonce(),
  ))?
  let future_bytes = pairing.encode_token(future_token)?
  assert authorize_code(long_lease_db, pairing.empty_state(), future_bytes, bytes.zero(64)?, 350000, 0) == 5

  let missing_db_path = fp"{ctx.temp_root}/missing.db"
  setup_registry(missing_db_path, "other", fixtures.subject_key()?, fixtures.wg_key()?, true, null, 500000)?
  let missing_db = reg.open(missing_db_path)?
  assert authorize_code(missing_db, pairing.empty_state(), raw, auth2, 2500, 2500) == 6
  match pairing.check_device_lease(missing_db, "client-a", 2500) {
    Ok(_) => assert false
    Err(failure) => assert pairing.pair_error_code(failure) == 6
  }
}}
