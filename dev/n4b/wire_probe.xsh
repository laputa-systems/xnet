##! Dev-only N4-B wire probe for negatives the scripted client cannot send:
##! an unauthenticated SessionList before any PairRequest, and a SessionAttach
##! whose id does not match the token binding. Never prints secrets.

use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use integrations.n4.framing as strm
use integrations.n4.pairing as pairing
use integrations.n4.session as sess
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

type Remote = {code: Int, text: Str}

proc usage() {
  eprint "usage: xsh wire_probe.xsh unauthenticated|mismatched-id --state DIR --device NAME --seed-file PATH --keytool PATH --host-addr HOST:PORT --ticket FILE"
  exit 2
}

proc ensure_dir(path: Path) -> Result[Path, Error] {
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  } else if kind != "dir" {
    return Err(xerr.XnetError.Invalid(message: f"{path.display()} is not a directory"))
  }
  Ok(path)
}

proc load_seed(text: Str) -> Result[Str, Error] {
  if text.is_empty() { return Err(xerr.XnetError.Invalid(message: "--seed-file is required")) }
  let path = fp"{text}"
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid(message: "seed file is not a regular file")) }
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
  if seed_text.is_empty() { return Err(xerr.XnetError.Invalid(message: "seed file is empty")) }
  let raw = id.key_from_text(seed_text)?
  Ok(raw.base64())
}

proc parse_addr(text: Str) -> Result[Addr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or parts[0].is_empty() or parts[1].is_empty() {
    return Err(xerr.XnetError.Invalid(message: f"invalid host address {text}"))
  }
  guard let port = parts[1].parse_int() else {
    return Err(xerr.XnetError.Invalid(message: "invalid host port"))
  }
  if port <= 0 or port > 65535 {
    return Err(xerr.XnetError.Invalid(message: f"invalid host port {port}"))
  }
  Ok(Addr(host: parts[0], port:))
}

proc read_ticket(path: Path) -> Result[Bytes, Error] {
  let kind = path.kind()?
  if kind != "file" { return Err(xerr.XnetError.Invalid(message: "ticket file is not a regular file")) }
  let meta = path.metadata()?
  if meta.size <= 0 or meta.size > strm.MAX_BLOB_BYTES {
    return Err(xerr.XnetError.Bounds(limit: strm.MAX_BLOB_BYTES, received: meta.size))
  }
  path.read_bytes()
}

proc single_line(text: Str) -> Str {
  (text.split("\n") |> map { .trim() } |> join(" ")) ?? ""
}

proc expect_remote(
  conn: TcpConnection,
  op: strm.Op,
  request_id: Int,
  payload: Bytes,
  what: Str,
) -> Result[Remote, Error] {
  match sess.rpc(conn, op, request_id, payload, 5s) {
    Ok(_) => Err(xerr.XnetError.Denied(reason: f"{what}: unexpected success")),
    Err(sess.RpcError.Remote { code, text }) => Ok(Remote(code:, text:)),
    Err(sess.RpcError.Transport { message }) => {
      Err(xerr.XnetError.Denied(reason: f"{what}: transport {message}"))
    }
    else => Err(xerr.XnetError.Denied(reason: f"{what}: rpc failed"))
  }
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

proc open_direct(ctx: Ctx, timeout: Duration) -> Result[sess.Channel, Error] {
  sess.connect_session(ctx.host, ctx.port, "direct", timeout)
}

proc unauthenticated(ctx: Ctx) -> Result[Unit, Error] {
  let channel = open_direct(ctx, 5s)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let refused = expect_remote(conn, .SessionList, 1, bytes.zero(0)?, "unauthenticated")?
  if refused.code != 1 {
    return Err(xerr.XnetError.Denied(reason: f"expected unauthenticated code 1, got {refused.code} {refused.text}"))
  }
  print f"unauthenticated code={refused.code} text={single_line(refused.text)}"
  Ok(())
}

proc mismatched_id(ctx: Ctx) -> Result[Unit, Error] {
  let ticket_bytes = read_ticket(ctx.ticket_path)?
  let _ = pairing.decode_ticket(ticket_bytes)?
  let channel = open_direct(ctx, 5s)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let pair_payload = auth_payload(ctx, 1, ticket_bytes, time.now(), channel.challenge)?
  let pair_frame = match sess.rpc(conn, .PairRequest, 1, pair_payload, 5s) {
    Ok(value) => value
    Err(sess.RpcError.Remote { code, text }) => {
      return Err(xerr.XnetError.Denied(reason: f"pair refused: remote error {code} {text}"))
    }
    Err(sess.RpcError.Transport { message }) => {
      return Err(xerr.XnetError.Denied(reason: f"pair transport failure: {message}"))
    }
    else => { return Err(xerr.XnetError.Denied(reason: "pair rpc failed")) }
  }
  let response = strm.decode_pair_response(pair_frame.payload)?
  let token = pairing.decode_token(response.token)?
  let session_id = token.session_id
  let wrong_id = "sess-0000000000000000"
  if wrong_id == session_id { return Err(xerr.XnetError.Denied(reason: "wrong id equals the bound id")) }
  let attach_payload = strm.encode_session_attach_request(strm.SessionAttachRequest(id: wrong_id))?
  let refused = expect_remote(conn, .SessionAttach, 2, attach_payload, "mismatched-id")?
  if refused.code != 2 {
    return Err(xerr.XnetError.Denied(reason: f"expected mismatched-id code 2, got {refused.code} {refused.text}"))
  }
  let list_frame = match sess.rpc(conn, .SessionList, 3, bytes.zero(0)?, 5s) {
    Ok(value) => value
    Err(sess.RpcError.Remote { code, text }) => {
      return Err(xerr.XnetError.Denied(reason: f"session list after refusal error {code} {text}"))
    }
    else => { return Err(xerr.XnetError.Denied(reason: "session list after refusal failed")) }
  }
  let listed = strm.decode_session_list_response(list_frame.payload)?
  if listed.sessions.len() < 1 {
    return Err(xerr.XnetError.Denied(reason: "session list is empty after pair"))
  }
  print f"mismatched_id code={refused.code} text={single_line(refused.text)}"
  print f"session={session_id} after_mismatch_list=ok count={listed.sessions.len()}"
  Ok(())
}

proc usage_fail() {
  usage()
}

var mode = ""
var state_text = ""
var device = ""
var seed_text = ""
var keytool_text = ""
var host_addr_text = ""
var ticket_text = ""
var index = 0
while index < args.len() {
  let argument = args[index]
  if argument == "unauthenticated" or argument == "mismatched-id" {
    if !mode.is_empty() { usage() }
    mode = argument
    index += 1
  } else if argument == "--state" or argument == "--device" or argument == "--seed-file"
    or argument == "--keytool" or argument == "--host-addr" or argument == "--ticket" {
    if index + 1 >= args.len() { usage() }
    let value = args[index + 1]
    if argument == "--state" { state_text = value }
    if argument == "--device" { device = value }
    if argument == "--seed-file" { seed_text = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--host-addr" { host_addr_text = value }
    if argument == "--ticket" { ticket_text = value }
    index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if mode.is_empty() { usage() }
if state_text.is_empty() or device.is_empty() or seed_text.is_empty() or keytool_text.is_empty()
  or host_addr_text.is_empty() or ticket_text.is_empty() {
  usage()
}
if !id.name_ok(device) {
  eprint f"invalid device {device}"
  exit 2
}
let state_dir = ensure_dir(fp"{state_text}")?
let tmp_dir = ensure_dir(state_dir / "tmp")?
let seed = load_seed(seed_text)?
let addr = parse_addr(host_addr_text)?
let ctx = Ctx(
  state_dir:, device:, seed:, keytool: fp"{keytool_text}", tmp_dir:,
  host: addr.host, port: addr.port, ticket_path: fp"{ticket_text}",
)
let outcome = match mode {
  "unauthenticated" => unauthenticated(ctx)
  "mismatched-id" => mismatched_id(ctx)
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => ()
  Err(failure) => {
    eprint f"wire_probe {mode} failed: {failure.message}"
    exit 1
  }
}
