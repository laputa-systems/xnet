##! CLI for the N4-A synthetic remote-execution consumer.
##!
##! Subcommands: `ticket-create`, `ticket-revoke`, `session-revoke`, `host`,
##! `client`, `selfcheck`. The CLI consumes a controller registry SQLite
##! database prepared by the harness and never creates registry entries. All
##! lines printed for receipts are concise `key=value` pairs. Connections read
##! the host's ServerChallenge frame first and sign it as the auth nonce. The
##! host accepts configurable admission limits (`--memory-max`, `--pids-max`,
##! `--committed-memory`, `--committed-pids`), `--lease-ms` and `--idle-ms`,
##! and listens on loopback 127.0.0.1 only.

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
use session as sess
use store.registry as reg
use framing as strm
use time

type RemoteFields = {code: Int, text: Str}

type PairOpened = {token: pairing.SessionToken, token_bytes: Bytes}

type LoadedTicket = {ticket: pairing.Ticket, bytes: Bytes}

type Addr = {host: Str, port: Int}

type ClientContext = {
  state_dir: Path,
  registry: Path,
  device: Str,
  seed: Str,
  keytool: Path,
  tmp_dir: Path,
  host: Str,
  port: Int,
  ticket_path: Str,
  workdir: Path,
}

proc usage() {
  eprint "usage: xsh integrations/n4/consumer.xsh ticket-create|ticket-revoke|session-revoke|host|client|selfcheck ..."
  exit 2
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

proc ensure_dir(path: Path) -> Result[Path, Error] {
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  } else if kind != "dir" {
    return Err(xerr.XnetError.Invalid(f"{path.display()} is not a directory"))
  }
  Ok(path)
}

proc state_directory(text: Str) -> Result[Path, Error] {
  if text.is_empty() { return Err(xerr.XnetError.Invalid("--state is required")) }
  ensure_dir(fp"{text}")
}

proc load_seed(text: Str) -> Result[Str, Error] {
  if text.is_empty() { return Err(xerr.XnetError.Invalid("seed file is required")) }
  let path = fp"{text}"
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid("seed file is not a regular 0600 file")) }
  let meta = path.metadata()?
  if meta.mode % 4096 != 384 {
    return Err(xerr.XnetError.Denied("seed file must have mode 0600"))
  }
  if meta.size > 1024 { return Err(xerr.XnetError.Bounds(limit: 1024, received: meta.size)) }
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
  if seed_text.is_empty() { return Err(xerr.XnetError.Invalid("seed file is empty")) }
  let raw = id.key_from_text(seed_text)?
  Ok(raw.base64())
}

proc read_bounded_file(text: Str, limit: Int, what: Str) -> Result[Bytes, Error] {
  if text.is_empty() { return Err(xerr.XnetError.Invalid(f"{what} path is required")) }
  let path = fp"{text}"
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid(f"{what} is not a regular file")) }
  let meta = path.metadata()?
  if meta.size > limit {
    return Err(xerr.XnetError.Bounds(limit:, received: meta.size))
  }
  path.read_bytes()
}

proc parse_addr(text: Str, what: Str) -> Result[Addr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or parts[0].is_empty() or parts[1].is_empty() {
    return Err(xerr.XnetError.Invalid(f"invalid {what} address {text}"))
  }
  let host = parts[0]
  let port_text = parts[1]
  guard let port = port_text.parse_int() else {
    return Err(xerr.XnetError.Invalid(f"invalid {what} port"))
  }
  if port < 0 or port > 65535 {
    return Err(xerr.XnetError.Invalid(f"invalid {what} port {port}"))
  }
  Ok(Addr(host:, port:))
}

proc host_control_key(db: SqliteDb, device: Str) -> Result[Bytes, Error] {
  guard let found = reg.get_device(db, device)? else {
    return Err(xerr.XnetError.Invalid(f"unknown host device {device}"))
  }
  if !found.active or found.revoked_at_ms != null {
    return Err(xerr.XnetError.Denied(f"host device {device} is revoked"))
  }
  Ok(found.control_key)
}

proc check_seed_matches(keytool: Path, seed: Str, expected: Bytes) -> Result[Unit, Error] {
  let public_text = keys.ed_public(keytool, seed)?
  let public = id.key_from_text(public_text)?
  if public != expected {
    return Err(xerr.XnetError.Denied("seed does not match the registered control key"))
  }
  Ok(())
}

proc auth_payload(
  keytool: Path,
  seed: Str,
  tmp_dir: Path,
  kind: Int,
  blob: Bytes,
  now_ms: Int,
  nonce: Bytes,
) -> Result[Bytes, Error] {
  let message = pairing.auth_message(kind, blob, now_ms, nonce)?
  let signature = keys.sign(keytool, seed, message, tmp_dir)?
  strm.encode_pair_request(strm.PairRequestPayload(kind:, blob:, now_ms:, signature:))
}

proc fresh_now(previous: Int) -> Result[Int, Error] {
  var now = time.now()
  var tries = 0
  while now <= previous and tries < 500 {
    let _ = time.sleep(1ms)?
    now = time.now()
    tries += 1
  }
  if now <= previous {
    return Err(xerr.XnetError.Denied("clock did not advance past the previous authorization time"))
  }
  Ok(now)
}

proc rpc_ok(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  what: Str,
) -> Result[strm.Frame, Error] {
  match sess.rpc(conn, op, request_id, payload, 5s) {
    Ok(frame) => Ok(frame)
    Err(sess.RpcError.Remote { code, text }) => {
      Err(xerr.XnetError.Denied(f"{what}: remote error {code} {text}"))
    }
    Err(sess.RpcError.Transport { message }) => {
      Err(xerr.XnetError.Denied(f"{what}: transport {message}"))
    }
    else => Err(xerr.XnetError.Denied(f"{what}: rpc failed"))
  }
}

proc rpc_expect_remote(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  what: Str,
) -> Result[RemoteFields, Error] {
  match sess.rpc(conn, op, request_id, payload, 5s) {
    Ok(_) => Err(xerr.XnetError.Denied(f"{what}: unexpected success")),
    Err(sess.RpcError.Remote { code, text }) => Ok(RemoteFields(code:, text:)),
    Err(sess.RpcError.Transport { message }) => {
      Err(xerr.XnetError.Denied(f"{what}: transport {message}"))
    }
    else => Err(xerr.XnetError.Denied(f"{what}: rpc failed"))
  }
}

proc connect_host(context: ClientContext, label: Str) -> Result[sess.Channel, Error] {
  sess.connect_session(context.host, context.port, label, 5s)
}

proc pair_kind1(
  conn: TcpConnection,
  challenge: Bytes,
  context: ClientContext,
  ticket: pairing.Ticket,
  ticket_bytes: Bytes,
  now_ms: Int,
  request_id: Int,
) -> Result[PairOpened, Error] {
  let _ = ticket
  let payload = auth_payload(
    context.keytool, context.seed, context.tmp_dir, 1, ticket_bytes, now_ms, challenge,
  )?
  let frame = rpc_ok(conn, .PairRequest, request_id, payload, "pair")?
  let response = strm.decode_pair_response(frame.payload)?
  let token = pairing.decode_token(response.token)?
  if token.expires_ms != response.expires_ms {
    return Err(xerr.XnetError.Invalid("pair response expiry does not match its token"))
  }
  Ok(PairOpened(token:, token_bytes: response.token))
}

proc pair_kind2(
  conn: TcpConnection,
  challenge: Bytes,
  context: ClientContext,
  token_bytes: Bytes,
  token: pairing.SessionToken,
  now_ms: Int,
  request_id: Int,
) -> Result[PairOpened, Error] {
  let payload = auth_payload(
    context.keytool, context.seed, context.tmp_dir, 2, token_bytes, now_ms, challenge,
  )?
  let frame = rpc_ok(conn, .PairRequest, request_id, payload, "reattach")?
  let response = strm.decode_pair_response(frame.payload)?
  let renewed = pairing.decode_token(response.token)?
  if renewed.session_id != token.session_id {
    return Err(xerr.XnetError.Invalid("reattach returned a different session"))
  }
  Ok(PairOpened(token: renewed, token_bytes: response.token))
}

proc save_paired_state(
  state_dir: Path,
  device: Str,
  ticket_id: Str,
  opened: PairOpened,
) -> Result[Unit, Error] {
  sess.save_client_state(state_dir, sess.ClientState(
    device:, session_id: opened.token.session_id,
    token_b64: opened.token_bytes.base64(), ticket_id:,
  ))
}

proc attach_rpc(conn: TcpConnection, session_id: Str, request_id: Int) -> Result[strm.SessionAttachResponse, Error] {
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(id: session_id))?
  let frame = rpc_ok(conn, .SessionAttach, request_id, payload, "attach")?
  if frame.op != .SessionAttach {
    return Err(xerr.XnetError.Invalid("attach returned the wrong op"))
  }
  strm.decode_session_attach_response(frame.payload)
}

proc terminal_attach_rpc(
  conn: TcpConnection,
  session_id: Str,
  request_id: Int,
) -> Result[strm.TerminalAttachResponse, Error] {
  let payload = strm.encode_terminal_attach_request(strm.TerminalAttachRequest(id: session_id))?
  let frame = rpc_ok(conn, .TerminalAttach, request_id, payload, "terminal-attach")?
  if frame.op != .TerminalAttach {
    return Err(xerr.XnetError.Invalid("terminal-attach returned the wrong op"))
  }
  strm.decode_terminal_attach_response(frame.payload)
}

proc terminal_input_rpc(
  conn: TcpConnection,
  term: Str,
  input: Str,
  request_id: Int,
) -> Result[strm.TerminalInputResponse, Error] {
  let payload = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text(input),
  ))?
  let frame = rpc_ok(conn, .TerminalInput, request_id, payload, "terminal-input")?
  if frame.op != .TerminalInput {
    return Err(xerr.XnetError.Invalid("terminal-input returned the wrong op"))
  }
  strm.decode_terminal_input_response(frame.payload)
}

proc terminal_output_rpc(
  conn: TcpConnection,
  term: Str,
  from_seq: Int,
  request_id: Int,
) -> Result[strm.TerminalOutputResponse, Error] {
  let payload = strm.encode_terminal_output_request(strm.TerminalOutputRequest(term:, from_seq:))? 
  let frame = rpc_ok(conn, .TerminalOutput, request_id, payload, "terminal-output")?
  if frame.op != .TerminalOutput {
    return Err(xerr.XnetError.Invalid("terminal-output returned the wrong op"))
  }
  strm.decode_terminal_output_response(frame.payload)
}

proc chunks_text(response: strm.TerminalOutputResponse) -> Result[Str, Error] {
  var text = ""
  for chunk in response.chunks {
    text = text + (chunk.utf8()?)
  }
  Ok(text)
}

proc count_markers(workdir: Path) -> Result[Int, Error] {
  let kind = workdir.kind()?
  if kind == null { return Ok(0) }
  if kind != "dir" { return Err(xerr.XnetError.Invalid("marker directory is not a directory")) }
  var count = 0
  for entry in fs.children(workdir, ordered: true)? {
    if entry.kind == "file" and entry.name.starts_with("marker-") { count += 1 }
  }
  Ok(count)
}

proc ticket_create(
  state_text: Str,
  registry_text: Str,
  host_device: Str,
  host_keytool_text: Str,
  host_seed_text: Str,
  subject: Str,
  ops_text: Str,
  ttl_text: Str,
  out_text: Str,
) -> Result[Unit, Error] {
  let state_dir = state_directory(state_text)?
  if registry_text.is_empty() or host_device.is_empty() or host_keytool_text.is_empty()
    or host_seed_text.is_empty() or subject.is_empty() or out_text.is_empty() {
    return Err(xerr.XnetError.Invalid("missing required ticket-create argument"))
  }
  let keytool = fp"{host_keytool_text}"
  let tmp_dir = ensure_dir(state_dir / "tmp")?
  let seed = load_seed(host_seed_text)?
  var ops = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
  if !ops_text.is_empty() { ops = pairing.ops_parse(ops_text)? }
  var ttl_ms = 600000
  if !ttl_text.is_empty() {
    guard let parsed = ttl_text.parse_int() else {
      return Err(xerr.XnetError.Invalid("invalid --ttl-ms"))
    }
    if parsed <= 0 or parsed > ctl.MAX_LEASE_MS {
      return Err(xerr.XnetError.Bounds(limit: ctl.MAX_LEASE_MS, received: parsed))
    }
    ttl_ms = parsed
  }
  let db = reg.open(fp"{registry_text}")?
  let host_key = host_control_key(db, host_device)?
  check_seed_matches(keytool, seed, host_key)?
  guard let host = reg.get_device(db, host_device)? else {
    return Err(xerr.XnetError.Invalid(f"unknown host device {host_device}"))
  }
  guard let subject_device = reg.get_device(db, subject)? else {
    return Err(xerr.XnetError.Invalid(f"unknown subject device {subject}"))
  }
  if !subject_device.active or subject_device.revoked_at_ms != null {
    return Err(xerr.XnetError.Denied(f"subject device {subject} is revoked"))
  }
  guard let lease = reg.get_lease(db, subject)? else {
    return Err(xerr.XnetError.Invalid(f"subject device {subject} has no lease"))
  }
  let now = time.now()
  if now >= lease.expires_ms {
    return Err(xerr.XnetError.Expired(deadline_ms: lease.expires_ms, now_ms: now))
  }
  let requested_expires = now + ttl_ms
  let expires = if requested_expires > lease.expires_ms { lease.expires_ms } else { requested_expires }
  if expires <= now {
    return Err(xerr.XnetError.Expired(deadline_ms: lease.expires_ms, now_ms: now))
  }
  let _ = host
  let draft = pairing.TicketDraft(
    ticket_id: pairing.new_ticket_id()?,
    controller: "ctrl",
    host: host_device,
    subject: subject,
    subject_control_key: subject_device.control_key,
    subject_wg_key: subject_device.wg_key,
    ops: ops,
    issued_ms: now,
    expires_ms: expires,
    nonce: pairing.new_nonce()?,
  )
  let message = pairing.ticket_draft_signing_message(draft)?
  let signature = keys.sign(keytool, seed, message, tmp_dir)?
  let ticket = pairing.create_ticket(draft, signature)?
  let raw = pairing.encode_ticket(ticket)?
  let out = fp"{out_text}"
  pairing.write_private_atomic(out, raw)?
  let initial = pairing.load_state(state_dir)?
  pairing.save_state(state_dir, initial)?
  print f"ticket id={ticket.ticket_id} expires_ms={ticket.expires_ms} ops={pairing.ops_text(ticket.ops)}"
  Ok(())
}

proc ticket_revoke(state_text: Str, ticket_id: Str) -> Result[Unit, Error] {
  let state_dir = state_directory(state_text)?
  let _ = pairing.revoke_ticket(state_dir, ticket_id)?
  print f"ticket id={ticket_id} revoked=1"
  Ok(())
}

proc session_revoke(state_text: Str, session_id: Str) -> Result[Unit, Error] {
  let state_dir = state_directory(state_text)?
  let _ = pairing.revoke_session(state_dir, session_id)?
  print f"session id={session_id} revoked=1"
  Ok(())
}

proc size_or_exit_78(text: Str, what: Str) -> Int {
  match adm.parse_size(text) {
    Ok(value) => value
    Err(failure) => {
      eprint f"host refused: 78 invalid {what}: {failure.message}"
      exit 78
    }
  }
}

proc int_or_exit_78(text: Str, what: Str, minimum: Int) -> Int {
  let parsed = text.parse_int() ?? -1
  if parsed < minimum {
    eprint f"host refused: 78 invalid {what}: {text}"
    exit 78
  }
  parsed
}

proc host_command(
  state_text: Str,
  registry_text: Str,
  host_device: Str,
  host_seed_text: Str,
  keytool_text: Str,
  listen_text: Str,
  stop_text: Str,
  ready_text: Str,
  memory_max_text: Str,
  pids_max_text: Str,
  committed_memory_text: Str,
  committed_pids_text: Str,
  lease_ms_text: Str,
  idle_ms_text: Str,
) -> Result[Unit, Error] {
  let state_dir = state_directory(state_text)?
  if registry_text.is_empty() or host_device.is_empty() or host_seed_text.is_empty()
    or keytool_text.is_empty() {
    return Err(xerr.XnetError.Invalid("missing required host argument"))
  }
  let memory_max = size_or_exit_78(
    if memory_max_text.is_empty() { "1G" } else { memory_max_text }, "--memory-max",
  )
  let pids_max = int_or_exit_78(
    if pids_max_text.is_empty() { "4096" } else { pids_max_text }, "--pids-max", 1,
  )
  if memory_max > adm.MAX_HOST_MEMORY_BYTES or pids_max > adm.MAX_HOST_PIDS {
    eprint "host refused: 78 host limits exceed the lab declaration bounds"
    exit 78
  }
  let committed_memory = if committed_memory_text.is_empty() {
    0
  } else {
    size_or_exit_78(committed_memory_text, "--committed-memory")
  }
  let committed_pids = int_or_exit_78(
    if committed_pids_text.is_empty() { "0" } else { committed_pids_text }, "--committed-pids", 0,
  )
  let lease_ms = int_or_exit_78(
    if lease_ms_text.is_empty() { "0" } else { lease_ms_text }, "--lease-ms", 0,
  )
  let idle_ms = int_or_exit_78(
    if idle_ms_text.is_empty() { "0" } else { idle_ms_text }, "--idle-ms", 0,
  )
  let keytool = fp"{keytool_text}"
  let tmp_dir = ensure_dir(state_dir / "tmp")?
  let seed = load_seed(host_seed_text)?
  let db = reg.open(fp"{registry_text}")?
  let control_key = host_control_key(db, host_device)?
  check_seed_matches(keytool, seed, control_key)?
  let _ = tmp_dir
  let addr = parse_addr(if listen_text.is_empty() { "127.0.0.1:0" } else { listen_text }, "listen")?
  if !sess.listen_host_ok(addr.host) {
    eprint "host refused: --listen host must be 127.0.0.1"
    exit 2
  }
  let stop_file: Str? = if stop_text.is_empty() { null } else { stop_text }
  let ready_file: Str? = if ready_text.is_empty() { null } else { ready_text }
  let limits = sess.HostLimits(
    budget: adm.HostBudget(memory_max_bytes: memory_max, pids_max:, class: .Agent),
    committed_memory_bytes: committed_memory,
    committed_pids:,
    lease_ms:,
    idle_ms:,
  )
  let config = sess.HostConfig(
    state_dir:, registry: fp"{registry_text}", host_device:, host_control_key: control_key,
    keytool:, listen_host: addr.host, listen_port: addr.port,
    stop_file:, ready_file:, limits:,
  )
  sess.host_run(config, db)
}

proc open_client_context(
  state_text: Str,
  registry_text: Str,
  device: Str,
  seed_text: Str,
  keytool_text: Str,
  host_addr: Str,
  ticket_text: Str,
  workdir_text: Str,
) -> Result[ClientContext, Error] {
  let state_dir = state_directory(state_text)?
  if registry_text.is_empty() or device.is_empty() or seed_text.is_empty()
    or keytool_text.is_empty() or host_addr.is_empty() {
    return Err(xerr.XnetError.Invalid("missing required client argument"))
  }
  let seed = load_seed(seed_text)?
  let keytool = fp"{keytool_text}"
  let tmp_dir = ensure_dir(state_dir / "tmp")?
  let addr = parse_addr(host_addr, "host")?
  if addr.port <= 0 { return Err(xerr.XnetError.Invalid("host port must be positive")) }
  let workdir = if workdir_text.is_empty() {
    ensure_dir(state_dir / "work")?
  } else {
    ensure_dir(fp"{workdir_text}")?
  }
  let db = reg.open(fp"{registry_text}")?
  guard let device_row = reg.get_device(db, device)? else {
    return Err(xerr.XnetError.Invalid(f"unknown client device {device}"))
  }
  let public_text = keys.ed_public(keytool, seed)?
  let public = id.key_from_text(public_text)?
  if public != device_row.control_key {
    return Err(xerr.XnetError.Denied("client seed does not match the registered control key"))
  }
  Ok(ClientContext(
    state_dir:, registry: fp"{registry_text}", device:, seed:, keytool:, tmp_dir:,
    host: addr.host, port: addr.port, ticket_path: ticket_text, workdir:,
  ))
}

proc load_ticket(context: ClientContext) -> Result[LoadedTicket, Error] {
  let raw = read_bounded_file(context.ticket_path, strm.MAX_BLOB_BYTES, "ticket")?
  let ticket = pairing.decode_ticket(raw)?
  Ok(LoadedTicket(ticket: ticket, bytes: raw))
}

proc scenario_pair(
  context: ClientContext,
  db: SqliteDb,
) -> Result[Unit, Error] {
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let now = time.now()
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, now, 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let attached = attach_rpc(conn, opened.token.session_id, 2)?
  let list_payload = bytes.zero(0)?
  let list_frame = rpc_ok(conn, .SessionList, 3, list_payload, "session-list")?
  let listed = strm.decode_session_list_response(list_frame.payload)?
  print f"pair session={opened.token.session_id} expires_ms={opened.token.expires_ms} phase={attached.phase} sessions={listed.sessions.len()}"
  print "scenario=pair ok"
  Ok(())
}

proc scenario_revoke(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let now = time.now()
  let payload = auth_payload(
    context.keytool, context.seed, context.tmp_dir, 1, loaded.bytes, now, channel.challenge,
  )?
  match sess.rpc(conn, .PairRequest, 1, payload, 5s) {
    Ok(frame) => {
      let response = strm.decode_pair_response(frame.payload)?
      let token = pairing.decode_token(response.token)?
      save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, PairOpened(token:, token_bytes: response.token))?
      let now_revoke = time.now()
      let _ = reg.revoke_device(db, context.device, now_revoke)?
      let refused = rpc_expect_remote(conn, .SessionList, 2, bytes.zero(0)?, "revoked-op")?
      if refused.code != 4 {
        return Err(xerr.XnetError.Denied(f"expected revoked refusal 4, got {refused.code} {refused.text}"))
      }
      print f"redeem=ok after_revoke_code={refused.code}"
    }
    Err(sess.RpcError.Remote { code, text }) => {
      if code != 3 and code != 4 and code != 8 {
        return Err(xerr.XnetError.Denied(f"unexpected refusal {code} {text}"))
      }
      print f"redeem=refused code={code} text={text}"
    }
    Err(sess.RpcError.Transport { message }) => {
      return Err(xerr.XnetError.Denied(f"transport failure during revoke scenario: {message}"))
    }
    else => {
      return Err(xerr.XnetError.Denied("unexpected rpc failure during revoke scenario"))
    }
  }
  print "scenario=revoke ok"
  Ok(())
}

proc file_put_rpc(
  conn: TcpConnection,
  path: Str,
  data: Bytes,
  request_id: Int,
) -> Result[strm.FilePutResponse, Error] {
  if data.len() > strm.MAX_FILE_BYTES {
    return Err(xerr.XnetError.Denied(
      f"file payload exceeds MAX_FILE_BYTES: error 7 bounds limit={strm.MAX_FILE_BYTES}",
    ))
  }
  let sha = sess.sha256_bytes(data)?
  let payload = strm.encode_file_put_request(strm.FilePutRequest(path:, sha256: sha, data:))? 
  let frame = rpc_ok(conn, .FilePut, request_id, payload, "file-put")?
  if frame.op != .FilePut {
    return Err(xerr.XnetError.Invalid("file-put returned the wrong op"))
  }
  strm.decode_file_put_response(frame.payload)
}

proc file_get_rpc(
  conn: TcpConnection,
  path: Str,
  request_id: Int,
) -> Result[strm.FileGetResponse, Error] {
  let payload = strm.encode_file_get_request(strm.FileGetRequest(path:))? 
  let frame = rpc_ok(conn, .FileGet, request_id, payload, "file-get")?
  if frame.op != .FileGet {
    return Err(xerr.XnetError.Invalid("file-get returned the wrong op"))
  }
  strm.decode_file_get_response(frame.payload)
}

proc file_list_rpc(
  conn: TcpConnection,
  path: Str,
  request_id: Int,
) -> Result[strm.FileListResponse, Error] {
  let payload = strm.encode_file_list_request(strm.FileListRequest(path:))? 
  let frame = rpc_ok(conn, .FileList, request_id, payload, "file-list")?
  if frame.op != .FileList {
    return Err(xerr.XnetError.Invalid("file-list returned the wrong op"))
  }
  strm.decode_file_list_response(frame.payload)
}

proc scenario_files(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let _ = attach_rpc(conn, opened.token.session_id, 2)?
  let data = bytes.from_text(f"hello-from-{context.device}\n")
  let put = file_put_rpc(conn, "hello.txt", data, 3)?
  let expected_sha = sess.sha256_bytes(data)?
  if put.sha256 != expected_sha {
    return Err(xerr.XnetError.Denied("file-put response digest mismatch"))
  }
  let got = file_get_rpc(conn, "hello.txt", 4)?
  if got.data != data or got.sha256 != expected_sha {
    return Err(xerr.XnetError.Denied("file-get round trip mismatch"))
  }
  let _ = file_put_rpc(conn, "notes/inner.txt", bytes.from_text("inner"), 5)?
  let listed = file_list_rpc(conn, "", 6)?
  var found = false
  for entry in listed.entries {
    if entry.name == "hello.txt" and entry.size == data.len() { found = true }
  }
  if !found { return Err(xerr.XnetError.Denied("file-list omitted hello.txt")) }
  let nested = file_list_rpc(conn, "notes", 7)?
  if nested.entries.len() != 1 or nested.entries[0].name != "inner.txt" {
    return Err(xerr.XnetError.Denied("nested file listing mismatch"))
  }
  let escaped = rpc_expect_remote(
    conn, .FileGet, 8,
    strm.encode_file_get_request(strm.FileGetRequest(path: "../escape"))?,
    "path-escape",
  )?
  if escaped.code != 5 {
    return Err(xerr.XnetError.Denied(f"path escape expected code 5, got {escaped.code}"))
  }
  let absolute = rpc_expect_remote(
    conn, .FileGet, 9,
    strm.encode_file_get_request(strm.FileGetRequest(path: "/etc/passwd"))?,
    "absolute-path",
  )?
  if absolute.code != 5 {
    return Err(xerr.XnetError.Denied(f"absolute path expected code 5, got {absolute.code}"))
  }
  let missing = rpc_expect_remote(
    conn, .FileGet, 10,
    strm.encode_file_get_request(strm.FileGetRequest(path: "missing.txt"))?,
    "missing-file",
  )?
  if missing.code != 6 {
    return Err(xerr.XnetError.Denied(f"missing file expected code 6, got {missing.code}"))
  }
  let bad_sha = rpc_expect_remote(
    conn, .FilePut, 11,
    strm.encode_file_put_request(strm.FilePutRequest(
      path: "bad-sha.txt", sha256: bytes.zero(32)?, data: bytes.from_text("bad"),
    ))?,
    "bad-sha",
  )?
  if bad_sha.code != 8 {
    return Err(xerr.XnetError.Denied(f"bad digest expected code 8, got {bad_sha.code}"))
  }
  let workdir = sess.session_workdir(context.state_dir, opened.token.session_id)
  let link_path = workdir / "link.txt"
  match link_path.symlink(to: fp"{workdir}/hello.txt") {
    Ok(_) => {
      let linked = rpc_expect_remote(
        conn, .FileGet, 12,
        strm.encode_file_get_request(strm.FileGetRequest(path: "link.txt"))?,
        "symlink",
      )?
      if linked.code != 5 {
        return Err(xerr.XnetError.Denied(f"symlink expected code 5, got {linked.code}"))
      }
    }
    Err(_) => {}
  }
  print f"files bytes={data.len()} entries={listed.entries.len()} escape_code=5"
  print "scenario=files ok"
  Ok(())
}

proc scenario_terminal(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let _ = attach_rpc(conn, opened.token.session_id, 2)?
  let term_info = terminal_attach_rpc(conn, opened.token.session_id, 3)?
  let term = term_info.term
  let _ = terminal_input_rpc(conn, term, "hello\n", 4)?
  let first = terminal_output_rpc(conn, term, term_info.next_seq, 5)?
  let first_text = chunks_text(first)?
  if !("OUT: hello" in first_text) {
    return Err(xerr.XnetError.Denied("terminal echo missing hello"))
  }
  let cursor = first.next_seq
  let resize_payload = strm.encode_terminal_resize(strm.TerminalResizePayload(term:, rows: 40, cols: 100))?
  let resize_frame = rpc_ok(conn, .TerminalResize, 6, resize_payload, "terminal-resize")?
  let resized = strm.decode_terminal_resize(resize_frame.payload)?
  if resized.rows != 40 or resized.cols != 100 {
    return Err(xerr.XnetError.Denied("terminal resize response mismatch"))
  }
  let _ = terminal_input_rpc(conn, term, "world\n", 7)?
  let second = terminal_output_rpc(conn, term, cursor, 8)?
  let second_text = chunks_text(second)?
  if !("OUT: world" in second_text) or ("OUT: hello" in second_text) {
    return Err(xerr.XnetError.Denied("terminal output cursor did not follow the sequence"))
  }
  let cursor2 = second.next_seq
  let detach_payload = strm.encode_terminal_detach_request(strm.TerminalDetachRequest(term:))? 
  let detach_frame = rpc_ok(conn, .TerminalDetach, 9, detach_payload, "terminal-detach")?
  let detached = strm.decode_terminal_detach_response(detach_frame.payload)?
  if detached.next_seq != cursor2 {
    return Err(xerr.XnetError.Denied("terminal detach cursor mismatch"))
  }
  let reattached = terminal_attach_rpc(conn, opened.token.session_id, 10)?
  if reattached.next_seq != cursor2 {
    return Err(xerr.XnetError.Denied("terminal history did not survive detach"))
  }
  let empty = terminal_output_rpc(conn, term, cursor2, 11)?
  if empty.chunks.len() != 0 {
    return Err(xerr.XnetError.Denied("terminal returned stale output after cursor"))
  }
  print f"terminal term={term} cursor={cursor2} resize=40x100"
  print "scenario=terminal ok"
  Ok(())
}

proc scenario_reconnect(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let direct_channel = connect_host(context, "direct")?
  let direct = direct_channel.conn
  let opened = pair_kind1(direct, direct_channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let _ = attach_rpc(direct, opened.token.session_id, 2)?
  let term_info = terminal_attach_rpc(direct, opened.token.session_id, 3)?
  let term = term_info.term
  let _ = terminal_input_rpc(direct, term, "before\n", 4)?
  let first = terminal_output_rpc(direct, term, term_info.next_seq, 5)?
  let cursor = first.next_seq
  let raw_input = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text("once\n"),
  ))?
  let raw_frame = strm.encode_frame(.TerminalInput, 6, raw_input)?
  let _ = sess.send_tcp_frame(direct, raw_frame, 5s)?
  let _ = direct.close()?
  let _ = time.sleep(30ms)?
  let relay_channel = connect_host(context, "relay")?
  let relay = relay_channel.conn
  defer { let _ = relay.close() }
  let now = fresh_now(opened.token.issued_ms)?
  let reattached = pair_kind2(relay, relay_channel.challenge, context, opened.token_bytes, opened.token, now, 1)?
  let resume_payload = strm.encode_session_resume_request(strm.SessionResumeRequest(
    id: opened.token.session_id, from_seq: cursor,
  ))?
  let resume_frame = rpc_ok(relay, .SessionResume, 2, resume_payload, "resume")?
  let resumed = strm.decode_session_resume_response(resume_frame.payload)?
  let output = terminal_output_rpc(relay, term, cursor, 3)?
  let text = chunks_text(output)?
  let echoes = text.split("OUT: once").len() - 1
  if echoes != 1 {
    return Err(xerr.XnetError.Denied(f"expected one once echo after reconnect, got {echoes}"))
  }
  print f"path=direct->relay pending={resumed.pending.len()} once_echoes={echoes} session={reattached.token.session_id}"
  print "scenario=reconnect ok"
  Ok(())
}

proc scenario_continuation_crash(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(
    id: opened.token.session_id,
  ))?
  match sess.rpc(conn, .SessionAttach, 2, payload, 5s) {
    Ok(_) => {
      let _ = conn.close()
      return Err(xerr.XnetError.Denied("host did not crash after the marker write"))
    }
    Err(sess.RpcError.Transport { message }) => {
      let _ = message
      let _ = conn.close()
      let markers_dir = cont.marker_dir(context.state_dir, opened.token.session_id)?
      let markers = count_markers(markers_dir)?
      if markers != 1 {
        return Err(xerr.XnetError.Denied(f"expected one marker after crash, found {markers}"))
      }
      print f"crash=1 marker_count={markers} session={opened.token.session_id}"
      print "scenario=continuation-crash ok"
      Ok(())
    }
    Err(sess.RpcError.Remote { code, text }) => {
      let _ = conn.close()
      Err(xerr.XnetError.Denied(f"continuation-crash unexpected refusal {code} {text}"))
    }
    else => {
      let _ = conn.close()
      Err(xerr.XnetError.Denied("continuation-crash unexpected rpc failure"))
    }
  }
}

proc scenario_continuation_resume(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  guard let state = sess.load_client_state(context.state_dir)? else {
    return Err(xerr.XnetError.Invalid("continuation-resume needs a saved client session token"))
  }
  let token_bytes = match state.token_b64.base64_decode() {
    Ok(value) => value
    Err(_) => {
      return Err(xerr.XnetError.Invalid("saved client token is not base64"))
    }
  }
  let token = pairing.decode_token(token_bytes)?
  let _ = time.sleep(5ms)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let now = time.now()
  let reopened = pair_kind2(conn, channel.challenge, context, token_bytes, token, now, 1)?
  let resume_payload = strm.encode_session_resume_request(strm.SessionResumeRequest(
    id: state.session_id, from_seq: 0,
  ))?
  let resume_frame = rpc_ok(conn, .SessionResume, 2, resume_payload, "resume")?
  let resumed = strm.decode_session_resume_response(resume_frame.payload)?
  let markers_dir = cont.marker_dir(context.state_dir, state.session_id)?
  let markers = count_markers(markers_dir)?
  if markers != 1 {
    return Err(xerr.XnetError.Denied(f"expected one marker across recovery, found {markers}"))
  }
  print f"doubt_resolved=applied marker_count={markers} phase={resumed.phase} session={reopened.token.session_id}"
  print "scenario=continuation-resume ok"
  Ok(())
}

proc scenario_admission(context: ClientContext, expect_text: Str) -> Result[Unit, Error] {
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(
    id: opened.token.session_id,
  ))?
  let refused = rpc_expect_remote(conn, .SessionAttach, 2, payload, "admission")?
  if refused.code != 9 {
    return Err(xerr.XnetError.Denied(f"expected admission code 9, got {refused.code} {refused.text}"))
  }
  if !expect_text.is_empty() and !(expect_text in refused.text) {
    return Err(xerr.XnetError.Denied(f"admission text missing {expect_text}: {refused.text}"))
  }
  print f"admission_refused code={refused.code} text={refused.text}"
  print "scenario=admission ok"
  Ok(())
}

proc scenario_idempotent(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let attach_payload = strm.encode_session_attach_request(strm.SessionAttachRequest(
    id: opened.token.session_id,
  ))?
  let attach_first = rpc_ok(conn, .SessionAttach, 2, attach_payload, "attach")?
  let attach_again = rpc_ok(conn, .SessionAttach, 2, attach_payload, "attach-dup")?
  if attach_first.payload != attach_again.payload {
    return Err(xerr.XnetError.Denied("duplicate attach returned a different response"))
  }
  let data_a = bytes.from_text("idempotent-first")
  let data_b = bytes.from_text("idempotent-second")
  let put_a = strm.encode_file_put_request(strm.FilePutRequest(
    path: "idem.txt", sha256: sess.sha256_bytes(data_a)?, data: data_a,
  ))?
  let put_b = strm.encode_file_put_request(strm.FilePutRequest(
    path: "idem.txt", sha256: sess.sha256_bytes(data_b)?, data: data_b,
  ))?
  let first_put = rpc_ok(conn, .FilePut, 10, put_a, "file-put")?
  let duplicate_put = rpc_ok(conn, .FilePut, 10, put_b, "file-put-dup")?
  if first_put.payload != duplicate_put.payload {
    return Err(xerr.XnetError.Denied("duplicate file-put returned a different response"))
  }
  let got = file_get_rpc(conn, "idem.txt", 11)?
  if got.data != data_a {
    return Err(xerr.XnetError.Denied("duplicate file-put overwrote the file"))
  }
  let term_info = terminal_attach_rpc(conn, opened.token.session_id, 12)?
  let term = term_info.term
  let input_a = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text("first\n"),
  ))?
  let input_b = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text("second\n"),
  ))?
  let first_input = rpc_ok(conn, .TerminalInput, 20, input_a, "terminal-input")?
  let duplicate_input = rpc_ok(conn, .TerminalInput, 20, input_b, "terminal-input-dup")?
  if first_input.payload != duplicate_input.payload {
    return Err(xerr.XnetError.Denied("duplicate terminal-input returned a different response"))
  }
  let output = terminal_output_rpc(conn, term, term_info.next_seq, 21)?
  let text = chunks_text(output)?
  if !("OUT: first" in text) or ("OUT: second" in text) {
    return Err(xerr.XnetError.Denied("duplicate terminal-input was applied twice"))
  }
  print f"duplicate_attach=1 duplicate_put=1 duplicate_input=1 echoes={text.split("OUT: first").len() - 1}"
  print "scenario=idempotent ok"
  Ok(())
}

proc scenario_idle(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let raw = sess.recv_tcp_frame(conn, 3s)?
  let frame = strm.decode_frame(raw)?
  if frame.op != .Bye {
    return Err(xerr.XnetError.Denied("expected the host Bye frame on idle timeout"))
  }
  let bye = strm.decode_bye_request(frame.payload)?
  if bye.reason != 1 {
    return Err(xerr.XnetError.Denied(f"expected idle Bye reason 1, got {bye.reason}"))
  }
  print f"idle_bye=1 reason={bye.reason}"
  print "scenario=idle ok"
  Ok(())
}

proc scenario_lease_expiry(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let _ = attach_rpc(conn, opened.token.session_id, 2)?
  let _ = time.sleep(250ms)?
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(
    id: opened.token.session_id,
  ))?
  let refused = rpc_expect_remote(conn, .SessionAttach, 3, payload, "lease-expiry")?
  if refused.code != 9 {
    return Err(xerr.XnetError.Denied(f"expected lease refusal code 9, got {refused.code} {refused.text}"))
  }
  if !("78" in refused.text) {
    return Err(xerr.XnetError.Denied(f"lease refusal text missing 78: {refused.text}"))
  }
  print f"lease_refused code={refused.code} text={refused.text}"
  print "scenario=lease-expiry ok"
  Ok(())
}

proc send_simple_allowed(
  conn: TcpConnection,
  op: strm.Op,
  session_id: Str,
  request_id: Int,
) -> Result[Unit, Error] {
  match op {
    strm.SessionList => {
      let _ = rpc_ok(conn, .SessionList, request_id, bytes.zero(0)?, "session-list")?
      Ok(())
    }
    strm.SessionAttach => {
      let _ = attach_rpc(conn, session_id, request_id)?
      Ok(())
    }
    strm.SessionDetach => {
      let payload = strm.encode_session_detach_request(strm.SessionDetachRequest(id: session_id))?
      let _ = rpc_ok(conn, .SessionDetach, request_id, payload, "session-detach")?
      Ok(())
    }
    strm.FileList => {
      let _ = file_list_rpc(conn, "", request_id)?
      Ok(())
    }
    strm.TerminalAttach => {
      let _ = terminal_attach_rpc(conn, session_id, request_id)?
      Ok(())
    }
    strm.Ping => {
      let payload = strm.encode_ping(strm.PingPayload(nonce: bytes.zero(32)?))?
      let _ = rpc_ok(conn, .Ping, request_id, payload, "ping")?
      Ok(())
    }
    else => Err(xerr.XnetError.Invalid("unsupported allowed-op probe"))
  }
}

proc send_simple_request(
  conn: TcpConnection,
  op: strm.Op,
  session_id: Str,
  request_id: Int,
) -> Result[RemoteFields, Error] {
  match op {
    strm.FileList => rpc_expect_remote(
      conn, .FileList, request_id,
      strm.encode_file_list_request(strm.FileListRequest(path: ""))?,
      "scope-file-list",
    )
    strm.FileGet => rpc_expect_remote(
      conn, .FileGet, request_id,
      strm.encode_file_get_request(strm.FileGetRequest(path: "missing.txt"))?,
      "scope-file-get",
    )
    strm.TerminalAttach => rpc_expect_remote(
      conn, .TerminalAttach, request_id,
      strm.encode_terminal_attach_request(strm.TerminalAttachRequest(id: session_id))?,
      "scope-terminal-attach",
    )
    strm.Ping => rpc_expect_remote(
      conn, .Ping, request_id,
      strm.encode_ping(strm.PingPayload(nonce: bytes.zero(32)?))?,
      "scope-ping",
    )
    strm.SessionList => rpc_expect_remote(conn, .SessionList, request_id, bytes.zero(0)?, "scope-session-list"),
    else => Err(xerr.XnetError.Invalid("unsupported refused-op probe"))
  }
}

proc scenario_scope(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 1)?
  save_paired_state(context.state_dir, context.device, loaded.ticket.ticket_id, opened)?
  let candidates: List[strm.Op] = [
    strm.SessionList, strm.FileList, strm.FileGet, strm.TerminalAttach, strm.Ping,
  ]
  var allowed: strm.Op? = null
  var refused: strm.Op? = null
  for op in candidates {
    if strm.op_code(op) in opened.token.ops {
      if allowed == null { allowed = op }
    } else if refused == null {
      refused = op
    }
  }
  guard let allowed_op = allowed else {
    return Err(xerr.XnetError.Denied("ticket scope excludes every probe op"))
  }
  guard let refused_op = refused else {
    return Err(xerr.XnetError.Denied("ticket scope allows every probe op; nothing to refuse"))
  }
  let _ = send_simple_allowed(conn, allowed_op, opened.token.session_id, 2)?
  let denied = send_simple_request(conn, refused_op, opened.token.session_id, 3)?
  if denied.code != 2 {
    return Err(xerr.XnetError.Denied(f"expected forbidden code 2, got {denied.code} {denied.text}"))
  }
  print f"scope_allowed={strm.op_code(allowed_op)} scope_refused={strm.op_code(refused_op)} code={denied.code}"
  print "scenario=scope ok"
  Ok(())
}

proc scenario_privileges(context: ClientContext, db: SqliteDb) -> Result[Unit, Error] {
  let _ = db
  let budget = adm.default_budget(.Agent)
  let session_id = "sess-0123456789abcdef"
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let over = adm.AdmissionRequest(
    session_id:, class: .Agent, name: "over", memory_bytes: budget.memory_max_bytes + 1,
    pids: 1, command: "script",
  )
  let over_code = match adm.admit(budget, committed, over) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
  if over_code != 69 { return Err(xerr.XnetError.Denied(f"expected over-host code 69, got {over_code}")) }
  let first_request = adm.AdmissionRequest(
    session_id:, class: .Agent, name: "first", memory_bytes: 536870912, pids: 16, command: "script",
  )
  let lease = match adm.admit(budget, committed, first_request) {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"first admit refused {adm.refusal_code(failure)}"))
    }
  }
  let committed_with = match adm.commit_lease(budget, committed, lease) {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"commit refused {adm.refusal_code(failure)}"))
    }
  }
  let second = adm.AdmissionRequest(
    session_id:, class: .Agent, name: "second", memory_bytes: 629145600, pids: 16, command: "script",
  )
  let full_code = match adm.admit(budget, committed_with, second) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
  if full_code != 75 { return Err(xerr.XnetError.Denied(f"expected budget-full code 75, got {full_code}")) }
  let invalid_budget = adm.HostBudget(memory_max_bytes: 0, pids_max: 4096, class: .Agent)
  let invalid_code = match adm.admit(invalid_budget, committed, first_request) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
  if invalid_code != 78 { return Err(xerr.XnetError.Denied(f"expected invalid-limits code 78, got {invalid_code}")) }
  let account = adm.execution_account(session_id)
  let conflict_committed = adm.empty_committed(account, 4000, 1000)
  let conflict_code = match adm.admit(budget, conflict_committed, first_request) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
  if conflict_code != 78 {
    return Err(xerr.XnetError.Denied(f"expected execution-account refusal 78, got {conflict_code}"))
  }
  let unauth_channel = connect_host(context, "direct")?
  let unauth = rpc_expect_remote(unauth_channel.conn, .SessionList, 1, bytes.zero(0)?, "unauthenticated")?
  let _ = unauth_channel.conn.close()?
  if unauth.code != 1 {
    return Err(xerr.XnetError.Denied(f"expected unauthenticated code 1, got {unauth.code}"))
  }
  let loaded = load_ticket(context)?
  let channel = connect_host(context, "direct")?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = pair_kind1(conn, channel.challenge, context, loaded.ticket, loaded.bytes, time.now(), 2)?
  let _ = attach_rpc(conn, opened.token.session_id, 3)?
  guard let sfile = sess.load_session_file(context.state_dir, opened.token.session_id)? else {
    return Err(xerr.XnetError.Denied("session record missing after attach"))
  }
  guard let lease_record = sfile.lease else {
    return Err(xerr.XnetError.Denied("session command ran without an execution lease"))
  }
  if lease_record.session_id != opened.token.session_id {
    return Err(xerr.XnetError.Denied("execution lease belongs to another session"))
  }
  if lease_record.expires_ms > sfile.session.expires_ms {
    return Err(xerr.XnetError.Denied("execution lease outlives the session"))
  }
  if adm.execution_account(opened.token.session_id) == context.device {
    return Err(xerr.XnetError.Denied("execution account equals the device identity"))
  }
  print f"over_host={over_code} budget_full={full_code} invalid_limits={invalid_code} account_conflict={conflict_code} unauth={unauth.code} lease_bounded=1"
  print "scenario=privileges ok"
  Ok(())
}

proc client_command(
  state_text: Str,
  registry_text: Str,
  device: Str,
  seed_text: Str,
  keytool_text: Str,
  host_addr: Str,
  ticket_text: Str,
  scenario: Str,
  workdir_text: Str,
  expect_admission: Str,
) -> Result[Unit, Error] {
  let context = open_client_context(
    state_text, registry_text, device, seed_text, keytool_text, host_addr, ticket_text, workdir_text,
  )?
  let db = reg.open(fp"{registry_text}")?
  match scenario {
    "pair" => scenario_pair(context, db)
    "revoke" => scenario_revoke(context, db)
    "files" => scenario_files(context, db)
    "terminal" => scenario_terminal(context, db)
    "reconnect" => scenario_reconnect(context, db)
    "continuation-crash" => scenario_continuation_crash(context, db)
    "continuation-resume" => scenario_continuation_resume(context, db)
    "privileges" => scenario_privileges(context, db)
    "scope" => scenario_scope(context, db)
    "admission" => scenario_admission(context, expect_admission)
    "idempotent" => scenario_idempotent(context, db)
    "idle" => scenario_idle(context, db)
    "lease-expiry" => scenario_lease_expiry(context, db)
    else => Err(xerr.XnetError.Invalid(f"unknown scenario {scenario}"))
  }
}

proc selfcheck() -> Result[Unit, Error] {
  let nonce = bytes.zero(32)?
  let ping = strm.encode_ping(strm.PingPayload(nonce:))? 
  let frame = strm.encode_frame(.Ping, 7, ping)?
  let decoded = strm.decode_frame(frame)?
  if decoded.op != .Ping or decoded.request_id != 7 { return Err(xerr.XnetError.Invalid("stream selfcheck failed")) }
  if pairing.ops_text(pairing.ops_parse("4,1,3")?) != "1,3,4" {
    return Err(xerr.XnetError.Invalid("pairing ops selfcheck failed"))
  }
  let challenge = strm.encode_server_challenge(bytes.zero(strm.CHALLENGE_BYTES)?)?
  if strm.decode_server_challenge(challenge)?.challenge.len() != strm.CHALLENGE_BYTES {
    return Err(xerr.XnetError.Invalid("challenge selfcheck failed"))
  }
  if strm.op_code(.ServerChallenge) != 17 {
    return Err(xerr.XnetError.Invalid("server challenge op selfcheck failed"))
  }
  let state = cont.recover_state(cont.empty_state())?
  let _ = state
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 5000, 1000)
  let request = adm.AdmissionRequest(
    session_id: "sess-0123456789abcdef", class: .Agent, name: "selfcheck",
    memory_bytes: 1048576, pids: 4, command: "script",
  )
  let lease = adm.admit(budget, committed, request)?
  if lease.expires_ms > 5000 { return Err(xerr.XnetError.Invalid("admission selfcheck failed")) }
  print "selfcheck ok"
  Ok(())
}

var command = ""
var state_text = ""
var registry_text = ""
var host_device = ""
var host_keytool_text = ""
var host_seed_text = ""
var subject = ""
var ops_text = ""
var ttl_text = ""
var out_text = ""
var keytool_text = ""
var listen_text = ""
var stop_text = ""
var ready_text = ""
var device = ""
var seed_text = ""
var host_addr = ""
var ticket_text = ""
var scenario = ""
var workdir_text = ""
var session_text = ""
var memory_max_text = ""
var pids_max_text = ""
var committed_memory_text = ""
var committed_pids_text = ""
var lease_ms_text = ""
var idle_ms_text = ""
var expect_admission_text = ""

var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "ticket-create" or argument == "ticket-revoke" or argument == "session-revoke"
    or argument == "host" or argument == "client" or argument == "selfcheck" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--state" or argument == "--registry" or argument == "--host-device"
    or argument == "--host-keytool" or argument == "--host-seed-file" or argument == "--subject"
    or argument == "--ops" or argument == "--ttl-ms" or argument == "--out" or argument == "--ticket"
    or argument == "--keytool" or argument == "--listen" or argument == "--stop-file"
    or argument == "--ready-file" or argument == "--device" or argument == "--seed-file"
    or argument == "--host-addr" or argument == "--scenario" or argument == "--workdir"
    or argument == "--session" or argument == "--memory-max" or argument == "--pids-max"
    or argument == "--committed-memory" or argument == "--committed-pids"
    or argument == "--lease-ms" or argument == "--idle-ms" or argument == "--expect-admission" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--state" { state_text = value }
    if argument == "--registry" { registry_text = value }
    if argument == "--host-device" { host_device = value }
    if argument == "--host-keytool" { host_keytool_text = value }
    if argument == "--host-seed-file" { host_seed_text = value }
    if argument == "--subject" { subject = value }
    if argument == "--ops" { ops_text = value }
    if argument == "--ttl-ms" { ttl_text = value }
    if argument == "--out" { out_text = value }
    if argument == "--ticket" { ticket_text = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--listen" { listen_text = value }
    if argument == "--stop-file" { stop_text = value }
    if argument == "--ready-file" { ready_text = value }
    if argument == "--device" { device = value }
    if argument == "--seed-file" { seed_text = value }
    if argument == "--host-addr" { host_addr = value }
    if argument == "--scenario" { scenario = value }
    if argument == "--workdir" { workdir_text = value }
    if argument == "--session" { session_text = value }
    if argument == "--memory-max" { memory_max_text = value }
    if argument == "--pids-max" { pids_max_text = value }
    if argument == "--committed-memory" { committed_memory_text = value }
    if argument == "--committed-pids" { committed_pids_text = value }
    if argument == "--lease-ms" { lease_ms_text = value }
    if argument == "--idle-ms" { idle_ms_text = value }
    if argument == "--expect-admission" { expect_admission_text = value }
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
  "ticket-create" => ticket_create(
    state_text, registry_text, host_device, host_keytool_text, host_seed_text,
    subject, ops_text, ttl_text, out_text,
  )
  "ticket-revoke" => ticket_revoke(state_text, ticket_text)
  "session-revoke" => session_revoke(state_text, session_text)
  "host" => host_command(
    state_text, registry_text, host_device, host_seed_text, keytool_text,
    listen_text, stop_text, ready_text, memory_max_text, pids_max_text,
    committed_memory_text, committed_pids_text, lease_ms_text, idle_ms_text,
  )
  "client" => client_command(
    state_text, registry_text, device, seed_text, keytool_text, host_addr,
    ticket_text, scenario, workdir_text, expect_admission_text,
  )
  "selfcheck" => selfcheck()
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => {}
  Err(failure) => {
    eprint f"n4 consumer {command} failed: {error_text(failure)}"
    exit 1
  }
}
