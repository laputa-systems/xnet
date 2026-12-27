##! Dev-only N4 synthetic boundary probe.
##!
##! Drives the reviewed consumer protocol over loopback TCP for receipt
##! evidence that the CLI scenarios do not print directly: MAX_FILE_BYTES
##! (60000 accepted, 60001 refused with Error 7 without dropping the
##! connection), MAX_LIST_ENTRIES (65 entries refused with Error 7),
##! host-only marker isolation against a pre-planted session-workdir marker,
##! and relay->direct reconnect with SessionResume pending-frame evidence.

use bytes
use contracts.identity as id
use contracts.error as xerr
use control.keys as keys
use fs
use hash
use integrations.n4.continuation as cont
use integrations.n4.framing as strm
use integrations.n4.pairing as pairing
use integrations.n4.session as sess
use net
use time

type Addr = {host: Str, port: Int}

type Ctx = {
  state_dir: Path,
  device: Str,
  seed: Str,
  keytool: Path,
  tmp_dir: Path,
  host: Str,
  port: Int,
  ticket_path: Path,
}

type Opened = {token: pairing.SessionToken, token_bytes: Bytes}

type Remote = {code: Int, text: Str}

proc usage() {
  eprint "usage: xsh boundary.xsh file-bounds|preplant-marker|pending-reconnect --state DIR --device NAME --seed-file PATH --keytool PATH --host-addr HOST:PORT --ticket FILE"
  exit 2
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

proc load_seed(text: Str) -> Result[Str, Error] {
  if text.is_empty() { return Err(xerr.XnetError.Invalid("--seed-file is required")) }
  let path = fp"{text}"
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid("seed file is not a regular file")) }
  let meta = path.metadata()?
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

proc parse_addr(text: Str) -> Result[Addr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or parts[0].is_empty() or parts[1].is_empty() {
    return Err(xerr.XnetError.Invalid(f"invalid host address {text}"))
  }
  guard let port = parts[1].parse_int() else {
    return Err(xerr.XnetError.Invalid("invalid host port"))
  }
  if port <= 0 or port > 65535 { return Err(xerr.XnetError.Invalid(f"invalid host port {port}")) }
  Ok(Addr(host: parts[0], port:))
}

proc read_ticket(path: Path) -> Result[Bytes, Error] {
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid("ticket file is not a regular file")) }
  let meta = path.metadata()?
  if meta.size <= 0 or meta.size > strm.MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: strm.MAX_BLOB_BYTES, received: meta.size))
  }
  path.read_bytes()
}

proc auth_payload(
  ctx: Ctx,
  kind: Int,
  blob: Bytes,
  now_ms: Int,
  nonce: Bytes,
) -> Result[Bytes, Error] {
  let message = pairing.auth_message(kind, blob, now_ms, nonce)?
  let signature = keys.sign(ctx.keytool, ctx.seed, message, ctx.tmp_dir)?
  strm.encode_pair_request(strm.PairRequestPayload(kind:, blob:, now_ms:, signature:))
}

proc rpc_frame(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  what: Str,
  timeout: Duration,
) -> Result[strm.Frame, Error] {
  match sess.rpc(conn, op, request_id, payload, timeout) {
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

proc expect_remote(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  what: Str,
) -> Result[Remote, Error] {
  match sess.rpc(conn, op, request_id, payload, 5s) {
    Ok(_) => Err(xerr.XnetError.Denied(f"{what}: unexpected success")),
    Err(sess.RpcError.Remote { code, text }) => Ok(Remote(code:, text:)),
    Err(sess.RpcError.Transport { message }) => {
      Err(xerr.XnetError.Denied(f"{what}: transport {message}"))
    }
    else => Err(xerr.XnetError.Denied(f"{what}: rpc failed"))
  }
}

proc pair_kind1(
  conn: TcpConnection,
  challenge: Bytes,
  ctx: Ctx,
  ticket_bytes: Bytes,
  now_ms: Int,
  request_id: Int,
) -> Result[Opened, Error] {
  let payload = auth_payload(ctx, 1, ticket_bytes, now_ms, challenge)?
  let frame = rpc_frame(conn, .PairRequest, request_id, payload, "pair", 5s)?
  let response = strm.decode_pair_response(frame.payload)?
  let token = pairing.decode_token(response.token)?
  if token.expires_ms != response.expires_ms {
    return Err(xerr.XnetError.Invalid("pair response expiry does not match its token"))
  }
  Ok(Opened(token:, token_bytes: response.token))
}

proc pair_kind2(
  conn: TcpConnection,
  challenge: Bytes,
  ctx: Ctx,
  token_bytes: Bytes,
  token: pairing.SessionToken,
  now_ms: Int,
  request_id: Int,
) -> Result[Opened, Error] {
  let payload = auth_payload(ctx, 2, token_bytes, now_ms, challenge)?
  let frame = rpc_frame(conn, .PairRequest, request_id, payload, "reattach", 5s)?
  let response = strm.decode_pair_response(frame.payload)?
  let renewed = pairing.decode_token(response.token)?
  if renewed.session_id != token.session_id {
    return Err(xerr.XnetError.Invalid("reattach returned a different session"))
  }
  Ok(Opened(token: renewed, token_bytes: response.token))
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

proc attach(conn: TcpConnection, session_id: Str, request_id: Int) -> Result[strm.SessionAttachResponse, Error] {
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(id: session_id))?
  let frame = rpc_frame(conn, .SessionAttach, request_id, payload, "attach", 5s)?
  strm.decode_session_attach_response(frame.payload)
}

proc put_file(conn: TcpConnection, path: Str, data: Bytes, request_id: Int) -> Result[Bytes, Error] {
  let sha = sess.sha256_bytes(data)?
  let payload = strm.encode_file_put_request(strm.FilePutRequest(path:, sha256: sha, data:))? 
  let frame = rpc_frame(conn, .FilePut, request_id, payload, "file-put", 5s)?
  let response = strm.decode_file_put_response(frame.payload)?
  Ok(response.sha256)
}

proc ping_ok(conn: TcpConnection, request_id: Int) -> Result[Bool, Error] {
  let nonce = bytes.zero(32)?
  let payload = strm.encode_ping(strm.PingPayload(nonce:))? 
  let frame = rpc_frame(conn, .Ping, request_id, payload, "ping", 5s)?
  let decoded = strm.decode_ping(frame.payload)?
  Ok(decoded.nonce == nonce)
}

proc open_direct(ctx: Ctx, label: Str, timeout: Duration) -> Result[sess.Channel, Error] {
  sess.connect_session(ctx.host, ctx.port, label, timeout)
}

proc file_bounds(ctx: Ctx) -> Result[Unit, Error] {
  let channel = open_direct(ctx, "direct", 5s)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let ticket_bytes = read_ticket(ctx.ticket_path)?
  let _ = pairing.decode_ticket(ticket_bytes)?
  let t0 = time.now()
  let opened = pair_kind1(conn, channel.challenge, ctx, ticket_bytes, t0, 1)?
  let session_id = opened.token.session_id
  let _ = attach(conn, session_id, 2)?

  let max_data = bytes.zero(strm.MAX_FILE_BYTES)?
  let max_sha = sess.sha256_bytes(max_data)?
  let put_sha = put_file(conn, "max.bin", max_data, 3)?
  if put_sha != max_sha {
    return Err(xerr.XnetError.Denied("60000-byte FilePut digest mismatch"))
  }
  let get_payload = strm.encode_file_get_request(strm.FileGetRequest(path: "max.bin"))? 
  let get_frame = rpc_frame(conn, .FileGet, 4, get_payload, "file-get-60000", 5s)?
  let got = strm.decode_file_get_response(get_frame.payload)?
  if got.data.len() != strm.MAX_FILE_BYTES or got.sha256 != max_sha or got.data != max_data {
    return Err(xerr.XnetError.Denied("60000-byte FileGet round trip mismatch"))
  }

  let over_data = bytes.zero(strm.MAX_FILE_BYTES + 1)?
  let over_sha = sess.sha256_bytes(over_data)?
  let over_path = bytes.from_text("over.bin")
  let over_payload = bytes.concat([
    bytes.pack_be(over_path.len(), 2)?, over_path, over_sha,
    bytes.pack_be(over_data.len(), 4)?, over_data,
  ])
  let over_put = expect_remote(conn, .FilePut, 5, over_payload, "file-put-60001")?
  if over_put.code != 7 {
    return Err(xerr.XnetError.Denied(f"60001-byte FilePut expected code 7, got {over_put.code} {over_put.text}"))
  }

  let workdir = sess.session_workdir(ctx.state_dir, session_id)
  let huge = workdir / "huge.bin"
  huge.write(over_data)?
  let huge_payload = strm.encode_file_get_request(strm.FileGetRequest(path: "huge.bin"))? 
  let huge_remote = match sess.rpc(conn, .FileGet, 6, huge_payload, 5s) {
    Ok(_) => Remote(code: 0, text: "unexpected success")
    Err(sess.RpcError.Remote { code, text }) => Remote(code:, text:)
    Err(sess.RpcError.Transport { message }) => {
      return Err(xerr.XnetError.Denied(f"file-get-60001: transport {message}"))
    }
    else => Remote(code: 11, text: "rpc failed")
  }
  if huge_remote.code != 7 {
    return Err(xerr.XnetError.Denied(f"60001-byte FileGet expected code 7, got {huge_remote.code} {huge_remote.text}"))
  }

  var index = 0
  while index < strm.MAX_LIST_ENTRIES + 1 {
    let name = f"many/f{index}"
    let body = bytes.from_text(f"v{index}")
    let sha = put_file(conn, name, body, 100 + index)?
    if sha != sess.sha256_bytes(body)? {
      return Err(xerr.XnetError.Denied("file-put digest mismatch while filling directory"))
    }
    index += 1
  }
  let list_payload = strm.encode_file_list_request(strm.FileListRequest(path: "many"))? 
  let list_remote = expect_remote(conn, .FileList, 200, list_payload, "file-list-65")?
  if list_remote.code != 7 {
    return Err(xerr.XnetError.Denied(f"65-entry FileList expected code 7, got {list_remote.code} {list_remote.text}"))
  }
  if !ping_ok(conn, 201)? {
    return Err(xerr.XnetError.Denied("connection did not stay alive after Error 7 bounds refusals"))
  }
  print f"file_put_60000=ok file_get_60000=ok over_put_code={over_put.code} over_get_code={huge_remote.code} list_over_code={list_remote.code} alive_after_errors=1"
  print "scenario=file-bounds ok"
  Ok(())
}

proc preplant_marker(ctx: Ctx) -> Result[Unit, Error] {
  let channel = open_direct(ctx, "direct", 5s)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let ticket_bytes = read_ticket(ctx.ticket_path)?
  let _ = pairing.decode_ticket(ticket_bytes)?
  let t0 = time.now()
  let opened = pair_kind1(conn, channel.challenge, ctx, ticket_bytes, t0, 1)?
  let session_id = opened.token.session_id
  let effect_key = sess.session_effect_key(session_id)
  let input_sha = sess.session_task_sha256(session_id)?
  let workdir = sess.session_workdir(ctx.state_dir, session_id)
  let planted = workdir / f"marker-{effect_key}"
  planted.write("pre-planted-wrong-content")?

  let attached = attach(conn, session_id, 2)?
  let markers_dir = cont.marker_dir(ctx.state_dir, session_id)?
  let marker = markers_dir / f"marker-{effect_key}"
  let marker_kind = marker.kind()?
  if marker_kind != "file" {
    return Err(xerr.XnetError.Denied("host-only marker was not written during attach"))
  }
  let expected_content = cont.marker_content_text(effect_key, input_sha)?
  let content = marker.read_text()?
  if content != expected_content {
    return Err(xerr.XnetError.Denied("host-only marker content does not match key|input|derived"))
  }
  let data = marker.read_bytes()?
  let digest = hash.sha256(data).hex()
  let expected_digest = cont.expected_marker_sha256(effect_key, input_sha)?
  if digest != expected_digest {
    return Err(xerr.XnetError.Denied("host-only marker digest does not match the recorded expectation"))
  }
  var entries = 0
  for entry in fs.children(markers_dir, ordered: true)? {
    if entry.kind == "file" and entry.name.starts_with("marker-") { entries += 1 }
  }
  if entries != 1 {
    return Err(xerr.XnetError.Denied(f"host marker dir has {entries} markers, expected 1"))
  }
  if planted.read_text()? != "pre-planted-wrong-content" {
    return Err(xerr.XnetError.Denied("pre-planted workdir marker was modified"))
  }
  let cont_text = fp"{ctx.state_dir}/continuation.json".read_text()?
  if (cont_text.find("\"state\":\"applied\"") ?? -1) < 0 {
    return Err(xerr.XnetError.Denied("continuation state has no applied effect"))
  }
  if (cont_text.find("\"phase\":\"done\"") ?? -1) < 0 {
    return Err(xerr.XnetError.Denied("continuation task phase is not done"))
  }
  print f"preplant_workdir_ignored=1 marker_count={entries} marker_digest_match=1 phase={attached.phase}"
  print "scenario=preplant ok"
  Ok(())
}

proc pending_reconnect(ctx: Ctx) -> Result[Unit, Error] {
  let channel = open_direct(ctx, "direct", 5s)?
  let conn = channel.conn
  let ticket_bytes = read_ticket(ctx.ticket_path)?
  let _ = pairing.decode_ticket(ticket_bytes)?
  let t0 = time.now()
  let opened = pair_kind1(conn, channel.challenge, ctx, ticket_bytes, t0, 1)?
  let session_id = opened.token.session_id
  let _ = attach(conn, session_id, 2)?
  let term_payload = strm.encode_terminal_attach_request(strm.TerminalAttachRequest(id: session_id))?
  let term_frame = rpc_frame(conn, .TerminalAttach, 3, term_payload, "terminal-attach", 5s)?
  let term_info = strm.decode_terminal_attach_response(term_frame.payload)?
  let term = term_info.term

  let big = bytes.zero(strm.MAX_FILE_BYTES)?
  let put_sha = put_file(conn, "pending.bin", big, 4)?
  if put_sha != sess.sha256_bytes(big)? {
    return Err(xerr.XnetError.Denied("pending.bin FilePut digest mismatch"))
  }
  let before_payload = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text("before\n"),
  ))?
  let before_frame = rpc_frame(conn, .TerminalInput, 5, before_payload, "terminal-input", 5s)?
  let _ = strm.decode_terminal_input_response(before_frame.payload)?
  let out_payload = strm.encode_terminal_output_request(strm.TerminalOutputRequest(
    term:, from_seq: term_info.next_seq,
  ))?
  let out_frame = rpc_frame(conn, .TerminalOutput, 6, out_payload, "terminal-output", 5s)?
  let first = strm.decode_terminal_output_response(out_frame.payload)?
  let cursor = first.next_seq

  let once_payload = strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.from_text("once\n"),
  ))?
  let _ = sess.send_tcp_frame(conn, strm.encode_frame(.TerminalInput, 7, once_payload)?, 5s)?
  let get_payload = strm.encode_file_get_request(strm.FileGetRequest(path: "pending.bin"))? 
  var index = 0
  while index < 4 {
    let raw = strm.encode_frame(.FileGet, 8 + index, get_payload)?
    let _ = sess.send_tcp_frame(conn, raw, 5s)?
    index += 1
  }
  let _ = conn.close()?
  let _ = time.sleep(80ms)?

  let relay_ch = open_direct(ctx, "relay", 15s)?
  let relay = relay_ch.conn
  let now1 = fresh_now(t0)?
  let reopened = pair_kind2(relay, relay_ch.challenge, ctx, opened.token_bytes, opened.token, now1, 1)?
  let resume_payload = strm.encode_session_resume_request(strm.SessionResumeRequest(
    id: session_id, from_seq: cursor,
  ))?
  let resume_frame = rpc_frame(relay, .SessionResume, 2, resume_payload, "resume-relay", 15s)?
  let resumed = strm.decode_session_resume_response(resume_frame.payload)?
  let pending_initial = resumed.pending.len()
  let _ = relay.close()?

  let direct_ch = open_direct(ctx, "direct", 15s)?
  let direct = direct_ch.conn
  defer { let _ = direct.close() }
  let now2 = fresh_now(now1)?
  let _ = pair_kind2(direct, direct_ch.challenge, ctx, opened.token_bytes, reopened.token, now2, 1)?
  let resume2_payload = strm.encode_session_resume_request(strm.SessionResumeRequest(
    id: session_id, from_seq: cursor,
  ))?
  let resume2_frame = rpc_frame(direct, .SessionResume, 2, resume2_payload, "resume-direct", 15s)?
  let resumed2 = strm.decode_session_resume_response(resume2_frame.payload)?
  let pending_second = resumed2.pending.len()
  let output_frame = rpc_frame(direct, .TerminalOutput, 3,
    strm.encode_terminal_output_request(strm.TerminalOutputRequest(term:, from_seq: cursor))?,
    "terminal-output-back", 15s)?
  let output = strm.decode_terminal_output_response(output_frame.payload)?
  var text = ""
  for chunk in output.chunks {
    text = text + (chunk.utf8() ?? "")
  }
  let echoes = text.split("OUT: once").len() - 1
  if echoes != 1 {
    return Err(xerr.XnetError.Denied(f"expected one once echo after relay->direct reconnect, got {echoes}"))
  }
  print f"path=direct->relay->direct pending_initial={pending_initial} pending_second={pending_second} once_echoes={echoes} session={session_id}"
  print "scenario=pending-reconnect ok"
  Ok(())
}

proc run_cli() -> Result[Unit, Error] {
  var command = ""
  var state_text = ""
  var device = ""
  var seed_text = ""
  var keytool_text = ""
  var host_addr = ""
  var ticket_text = ""
  var arg_index = 0
  while arg_index < args.len() {
    let argument = args[arg_index]
    if argument == "file-bounds" or argument == "preplant-marker" or argument == "pending-reconnect" {
      if !command.is_empty() { usage() }
      command = argument
      arg_index += 1
    } else if argument == "--state" or argument == "--device" or argument == "--seed-file"
      or argument == "--keytool" or argument == "--host-addr" or argument == "--ticket" {
      if arg_index + 1 >= args.len() { usage() }
      let value = args[arg_index + 1]
      if argument == "--state" { state_text = value }
      if argument == "--device" { device = value }
      if argument == "--seed-file" { seed_text = value }
      if argument == "--keytool" { keytool_text = value }
      if argument == "--host-addr" { host_addr = value }
      if argument == "--ticket" { ticket_text = value }
      arg_index += 2
    } else if argument == "--help" or argument == "-h" {
      usage()
    } else {
      eprint f"unknown argument {argument}"
      usage()
    }
  }
  if command.is_empty() or state_text.is_empty() or device.is_empty() or seed_text.is_empty()
    or keytool_text.is_empty() or host_addr.is_empty() or ticket_text.is_empty() {
    usage()
  }
  let state_dir = ensure_dir(fp"{state_text}")?
  let tmp_dir = ensure_dir(state_dir / "tmp")?
  let addr = parse_addr(host_addr)?
  let ctx = Ctx(
    state_dir:, device:, seed: load_seed(seed_text)?, keytool: fp"{keytool_text}",
    tmp_dir:, host: addr.host, port: addr.port, ticket_path: fp"{ticket_text}",
  )
  match command {
    "file-bounds" => file_bounds(ctx)
    "preplant-marker" => preplant_marker(ctx)
    "pending-reconnect" => pending_reconnect(ctx)
    else => {
      usage()
      Ok(())
    }
  }
}

match run_cli() {
  Ok(_) => ()
  Err(failure) => {
    eprint f"boundary {args.get(0) ?? ""} failed: {failure.message}"
    exit 1
  }
}
