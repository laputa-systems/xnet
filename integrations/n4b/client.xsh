##! N4-B scripted client over the N4-A session stream framing and the pinned
##! `xd.xsh` inspect/steer CLI.
##!
##! Wire scenarios: `attach` (pair kind 1 + SessionAttach, prints
##! `attach session=<id> phase=<n> result=ok|error:<code>:<text>`; `--expect
##! error9:78` or `--expect ok` sets the expected outcome), `list` (SessionList
##! over the wire, or xd.xsh list when `--store` is set), `ping` (PairRequest
##! then Ping over the wire).
##!
##! XD inspect/steer scenarios run `<xsh-runtime> <xd-root>/xd.xsh ...` with
##! `XSH_MODULE_PATH=<xd-root>`: `observe` (prints `observe lines=<n>` and one
##! task summary per line), `unresolved` (prints `unresolved lines=<n>` and
##! each row), `show` (prints the task JSON and `show task=<task> result=ok`),
##! `resolve` (runs `xd.xsh resolve` and prints `resolve task=<task>
##! number=<n> finding=<finding> result=ok`).

use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use framing as strm
use fs
use json
use pairing
use process
use random
use session as sess
use store.registry as reg
use time

const MAX_TICKET_BYTES = 4096
const MAX_XD_OUTPUT_BYTES = 1048576
const RPC_TIMEOUT = 5s
const ATTACH_TIMEOUT = 60s

type Addr = {host: Str, port: Int}

type ClientContext = {
  state_dir: Path,
  tmp_dir: Path,
  device: Str,
  seed: Str,
  keytool: Path,
  host: Str,
  port: Int,
  ticket_path: Str,
}

type LoadedTicket = {ticket: pairing.Ticket, bytes: Bytes}

type PairOpened = {token: pairing.SessionToken, token_bytes: Bytes}

type Expectation = {kind: Str, code: Int, needle: Str}

type FailureInfo = {code: Int, text: Str}

## Client-side failure family carrying remote wire error codes.
export error ClientError = Remote(code: Int, text: Str) | Transport(text: Str) | Local(text: Str)

type ObservedTask = {
  task_id: Str,
  kind: Str,
  phase: Str,
  verdict: Str?,
  effects: List[Any],
}

proc usage() {
  eprint "usage: xsh integrations/n4b/client.xsh attach|ping|list ..."
  eprint "       xsh integrations/n4b/client.xsh observe|unresolved|show|resolve --xd-root DIR --xsh-runtime PATH --store PATH ..."
  exit 2
}

proc ensure_dir(path: Path) -> Result[Path, Error] {
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  } else if kind != "dir" {
    fail f"{path.display()} is not a directory"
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

proc parse_addr(text: Str, what: Str) -> Result[Addr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or parts[0].is_empty() or parts[1].is_empty() {
    fail f"invalid {what} address {text}"
  }
  guard let port = parts[1].parse_int() else {
    fail f"invalid {what} port"
  }
  if port <= 0 or port > 65535 {
    fail f"invalid {what} port {port}"
  }
  Ok(Addr(host: parts[0], port:))
}

proc open_context(
  state_text: Str,
  registry_text: Str,
  device: Str,
  seed_text: Str,
  keytool_text: Str,
  host_addr_text: Str,
  ticket_text: Str,
) -> Result[ClientContext, Error] {
  if registry_text.is_empty() or device.is_empty() or seed_text.is_empty()
    or keytool_text.is_empty() or host_addr_text.is_empty() {
    fail "missing required client argument"
  }
  let state_dir = ensure_dir(fp"{state_text}")?
  let tmp_dir = ensure_dir(state_dir / "tmp")?
  let seed = load_seed(seed_text)?
  let keytool = fp"{keytool_text}"
  let addr = parse_addr(host_addr_text, "host")?
  let db = reg.open(fp"{registry_text}")?
  guard let device_row = reg.get_device(db, device)? else {
    fail f"unknown client device {device}"
  }
  let public_text = keys.ed_public(keytool, seed)?
  let public = id.key_from_text(public_text)?
  if public != device_row.control_key {
    fail "client seed does not match the registered control key"
  }
  Ok(ClientContext(
    state_dir:, tmp_dir:, device:, seed:, keytool:, host: addr.host, port: addr.port, ticket_path: ticket_text,
  ))
}

proc load_ticket(context: ClientContext) -> Result[LoadedTicket, Error] {
  if context.ticket_path.is_empty() { fail "--ticket is required" }
  let path = fp"{context.ticket_path}"
  let kind = path.kind()?
  if kind != "file" { fail "ticket is not a regular file" }
  let meta = path.metadata()?
  if meta.size > MAX_TICKET_BYTES { fail "ticket exceeds bound" }
  let raw = path.read_bytes()?
  let ticket = pairing.decode_ticket(raw)?
  Ok(LoadedTicket(ticket:, bytes: raw))
}

proc auth_payload(
  context: ClientContext,
  kind: Int,
  blob: Bytes,
  now_ms: Int,
  nonce: Bytes,
) -> Result[Bytes, Error] {
  let message = pairing.auth_message(kind, blob, now_ms, nonce)?
  let signature = keys.sign(context.keytool, context.seed, message, context.tmp_dir)?
  strm.encode_pair_request(strm.PairRequestPayload(kind:, blob:, now_ms:, signature:))
}

proc connect_channel(context: ClientContext) -> Result[sess.Channel, Error] {
  sess.connect_session(context.host, context.port, "direct", RPC_TIMEOUT)
}

proc failure_info(failure: Error) -> FailureInfo {
  match failure {
    ClientError.Remote { code, text } => FailureInfo(code:, text:)
    ClientError.Transport { text } => FailureInfo(code: 11, text:)
    ClientError.Local { text } => FailureInfo(code: 11, text:)
    else => FailureInfo(code: 11, text: failure.message)
  }
}

proc pair_kind1(
  conn: TcpConnection,
  challenge: Bytes,
  context: ClientContext,
  loaded: LoadedTicket,
  request_id: Int,
) -> Result[PairOpened, Error] {
  let payload = auth_payload(context, 1, loaded.bytes, time.now(), challenge)?
  match sess.rpc(conn, .PairRequest, request_id, payload, RPC_TIMEOUT) {
    Ok(frame) => {
      let response = match strm.decode_pair_response(frame.payload) {
        Ok(value) => value
        Err(failure) => { return Err(ClientError.Local(text: f"pair response invalid: {failure.message}")) }
      }
      let token = match pairing.decode_token(response.token) {
        Ok(value) => value
        Err(failure) => { return Err(ClientError.Local(text: f"pair token invalid: {failure.message}")) }
      }
      if token.expires_ms != response.expires_ms {
        return Err(ClientError.Local(text: "pair response expiry does not match its token"))
      }
      Ok(PairOpened(token:, token_bytes: response.token))
    }
    Err(sess.RpcError.Remote { code, text }) => Err(ClientError.Remote(code:, text:))
    Err(sess.RpcError.Transport { message }) => Err(ClientError.Transport(text: message))
    else => Err(ClientError.Local(text: "pair rpc failed"))
  }
}

proc pair_kind2(
  conn: TcpConnection,
  challenge: Bytes,
  context: ClientContext,
  token_bytes: Bytes,
  token: pairing.SessionToken,
  request_id: Int,
) -> Result[PairOpened, Error] {
  let payload = auth_payload(context, 2, token_bytes, time.now(), challenge)?
  match sess.rpc(conn, .PairRequest, request_id, payload, RPC_TIMEOUT) {
    Ok(frame) => {
      let response = match strm.decode_pair_response(frame.payload) {
        Ok(value) => value
        Err(failure) => { return Err(ClientError.Local(text: f"reattach response invalid: {failure.message}")) }
      }
      let renewed = match pairing.decode_token(response.token) {
        Ok(value) => value
        Err(failure) => { return Err(ClientError.Local(text: f"reattach token invalid: {failure.message}")) }
      }
      if renewed.session_id != token.session_id {
        return Err(ClientError.Local(text: "reattach returned a different session"))
      }
      Ok(PairOpened(token: renewed, token_bytes: response.token))
    }
    Err(sess.RpcError.Remote { code, text }) => Err(ClientError.Remote(code:, text:))
    Err(sess.RpcError.Transport { message }) => Err(ClientError.Transport(text: message))
    else => Err(ClientError.Local(text: "reattach rpc failed"))
  }
}

proc parse_expect(text: Str) -> Result[Expectation, Error] {
  let trimmed = text.trim()
  if trimmed.is_empty() or trimmed == "ok" {
    return Ok(Expectation(kind: "ok", code: 0, needle: ""))
  }
  if !trimmed.starts_with("error") {
    fail f"invalid --expect {text}"
  }
  var rest = trimmed[5..]
  if rest.starts_with(":") { rest = rest[1..] }
  let parts = rest.split(":")
  guard let code = parts[0].trim().parse_int() else {
    fail f"invalid --expect {text}"
  }
  let needle = if parts.len() >= 2 { parts[1] } else { "" }
  Ok(Expectation(kind: "error", code:, needle:))
}

proc expect_matches(expectation: Expectation, ok: Bool, code: Int, text: Str) -> Bool {
  if expectation.kind == "ok" { return ok }
  if ok { return false }
  if code != expectation.code { return false }
  if !expectation.needle.is_empty() and !(expectation.needle in text) { return false }
  true
}

proc single_line(text: Str) -> Str {
  (text.split("\n") |> map { .trim() } |> join(" ")) ?? ""
}

proc resume_phase(conn: TcpConnection, session_id: Str, request_id: Int) -> Int {
  let payload = match strm.encode_session_resume_request(strm.SessionResumeRequest(
    id: session_id, from_seq: 0,
  )) {
    Ok(value) => value
    Err(_) => { return 0 }
  }
  match sess.rpc(conn, .SessionResume, request_id, payload, RPC_TIMEOUT) {
    Ok(frame) => {
      let response = match strm.decode_session_resume_response(frame.payload) {
        Ok(value) => value
        Err(_) => { return 0 }
      }
      response.phase
    }
    Err(_) => 0
  }
}

proc pair_for_attach(
  conn: TcpConnection,
  challenge: Bytes,
  context: ClientContext,
  resume: Bool,
) -> Result[PairOpened, Error] {
  if resume {
    let saved = sess.load_client_state(context.state_dir)?
    guard let state = saved else { fail "no saved client state to resume" }
    if state.device != context.device { fail "saved client state belongs to another device" }
    let token_bytes = state.token_b64.base64_decode()?
    let token = pairing.decode_token(token_bytes)?
    return pair_kind2(conn, challenge, context, token_bytes, token, 1)
  }
  let loaded = load_ticket(context)?
  let opened = pair_kind1(conn, challenge, context, loaded, 1)?
  sess.save_client_state(context.state_dir, sess.ClientState(
    device: context.device, session_id: opened.token.session_id,
    token_b64: opened.token_bytes.base64(), ticket_id: loaded.ticket.ticket_id,
  ))?
  Ok(opened)
}

proc scenario_attach(context: ClientContext, expect_text: Str, resume: Bool) -> Result[Int, Error] {
  let expectation = parse_expect(expect_text)?
  let channel = connect_channel(context)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = match pair_for_attach(conn, channel.challenge, context, resume) {
    Ok(value) => value
    Err(failure) => {
      let info = failure_info(failure)
      print f"attach session=- phase=0 result=error:{info.code}:{single_line(info.text)}"
      if expect_matches(expectation, false, info.code, info.text) { return Ok(0) }
      return Ok(1)
    }
  }
  let session_id = opened.token.session_id
  let payload = strm.encode_session_attach_request(strm.SessionAttachRequest(id: session_id))?
  match sess.rpc(conn, .SessionAttach, 2, payload, ATTACH_TIMEOUT) {
    Ok(frame) => {
      let response = match strm.decode_session_attach_response(frame.payload) {
        Ok(value) => value
        Err(failure) => {
          let line = f"attach session={session_id} phase=0 result=error:11:{single_line(failure.message)}"
          print $line
          return Ok(1)
        }
      }
      print f"attach session={session_id} phase={response.phase} result=ok"
      Ok(if expect_matches(expectation, true, 0, "") { 0 } else { 1 })
    }
    Err(sess.RpcError.Remote { code, text }) => {
      let phase = resume_phase(conn, session_id, 3)
      let line = f"attach session={session_id} phase={phase} result=error:{code}:{single_line(text)}"
      print $line
      Ok(if expect_matches(expectation, false, code, text) { 0 } else { 1 })
    }
    Err(sess.RpcError.Transport { message }) => {
      let line = f"attach session={session_id} phase=0 result=error:11:{single_line(message)}"
      print $line
      Ok(1)
    }
    else => {
      let line = f"attach session={session_id} phase=0 result=error:11:rpc failed"
      print $line
      Ok(1)
    }
  }
}

proc scenario_ping(context: ClientContext, resume: Bool) -> Result[Int, Error] {
  let channel = connect_channel(context)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = match pair_for_attach(conn, channel.challenge, context, resume) {
    Ok(value) => value
    Err(failure) => {
      let info = failure_info(failure)
      print f"ping session=- result=error:{info.code}:{single_line(info.text)}"
      return Ok(1)
    }
  }
  let fresh = random.secure_bytes(32)?
  let payload = strm.encode_ping(strm.PingPayload(nonce: fresh))?
  match sess.rpc(conn, .Ping, 2, payload, RPC_TIMEOUT) {
    Ok(frame) => {
      let pong = strm.decode_ping(frame.payload)?
      if pong.nonce != fresh {
        print f"ping session={opened.token.session_id} result=error:11:nonce mismatch"
        return Ok(1)
      }
      print f"ping session={opened.token.session_id} result=ok"
      Ok(0)
    }
    Err(sess.RpcError.Remote { code, text }) => {
      print f"ping session={opened.token.session_id} result=error:{code}:{single_line(text)}"
      Ok(1)
    }
    Err(sess.RpcError.Transport { message }) => {
      print f"ping session={opened.token.session_id} result=error:11:{single_line(message)}"
      Ok(1)
    }
    else => {
      print f"ping session={opened.token.session_id} result=error:11:rpc failed"
      Ok(1)
    }
  }
}

proc scenario_wire_list(context: ClientContext, resume: Bool) -> Result[Int, Error] {
  let channel = connect_channel(context)?
  let conn = channel.conn
  defer { let _ = conn.close() }
  let opened = match pair_for_attach(conn, channel.challenge, context, resume) {
    Ok(value) => value
    Err(failure) => {
      let info = failure_info(failure)
      print f"list result=error:{info.code}:{single_line(info.text)}"
      return Ok(1)
    }
  }
  let payload = bytes.zero(0)?
  match sess.rpc(conn, .SessionList, 2, payload, RPC_TIMEOUT) {
    Ok(frame) => {
      let listed = strm.decode_session_list_response(frame.payload)?
      print f"list count={listed.sessions.len()}"
      for summary in listed.sessions {
        print f"session id={summary.id} phase={summary.phase} command={summary.command}"
      }
      let _ = opened
      Ok(0)
    }
    Err(sess.RpcError.Remote { code, text }) => {
      print f"list result=error:{code}:{single_line(text)}"
      Ok(1)
    }
    Err(sess.RpcError.Transport { message }) => {
      print f"list result=error:11:{single_line(message)}"
      Ok(1)
    }
    else => {
      print "list result=error:11:rpc failed"
      Ok(1)
    }
  }
}

proc run_xd(xd_root_text: Str, xsh_runtime_text: Str, arguments: List[Str]) -> Result[Str, Error] {
  if xd_root_text.is_empty() or xsh_runtime_text.is_empty() {
    fail "--xd-root and --xsh-runtime are required"
  }
  let xd_root = fp"{xd_root_text}"
  let xd_entry = xd_root / "xd.xsh"
  let kind = xd_entry.kind()?
  if kind != "file" { fail f"{xd_entry.display()} is missing" }
  let xsh = fp"{xsh_runtime_text}"
  var argv: List[Str] = [xsh_runtime_text, xd_entry.display()]
  argv = [@argv, @arguments]
  var child_env: Map[Str, Bytes] = {}
  child_env["XSH_MODULE_PATH"] = bytes.from_text(xd_root_text)
  let command = process.command_argv(xsh, argv, env: child_env)
  let captured = match process.capture(command, max_output: MAX_XD_OUTPUT_BYTES) {
    Ok(value) => value
    Err(failure) => {
      fail f"xd.xsh failed to run: {failure.message}"
    }
  }
  let stderr = captured.stderr.utf8() ?? ""
  if !captured.status.exited() {
    fail f"xd.xsh terminated by a signal: {stderr.trim()}"
  }
  let code = captured.status.exit_code() ?? -1
  if code != 0 {
    fail f"xd.xsh exited with {code}: {stderr.trim()}"
  }
  Ok(captured.stdout.utf8() ?? "")
}

proc nonempty_lines(text: Str) -> List[Str] {
  var out: List[Str] = []
  for line in text.split("\n") {
    let trimmed = line.trim()
    if !trimmed.is_empty() { out += [trimmed] }
  }
  out
}

proc scenario_observe(xd_root: Str, xsh_runtime: Str, store: Str) -> Result[Int, Error] {
  let output = run_xd(xd_root, xsh_runtime, ["observe", store, "--jsonl"])?
  let lines = nonempty_lines(output)
  print f"observe lines={lines.len()}"
  for line in lines {
    match json.decode(line) {
      Ok(value) => {
        match value.require(ObservedTask) {
          Ok(task) => {
            let verdict = if let decided = task.verdict { decided } else { "null" }
            print f"observe task={task.task_id} kind={task.kind} phase={task.phase} verdict={verdict} effects={task.effects.len()}"
          }
          Err(_) => {
            print f"observe raw={single_line(line)}"
          }
        }
      }
      Err(_) => {
        print f"observe raw={single_line(line)}"
      }
    }
  }
  Ok(0)
}

proc scenario_unresolved(xd_root: Str, xsh_runtime: Str, store: Str) -> Result[Int, Error] {
  let output = run_xd(xd_root, xsh_runtime, ["unresolved", store])?
  let lines = nonempty_lines(output)
  print f"unresolved lines={lines.len()}"
  for line in lines { print f"unresolved {line}" }
  Ok(0)
}

proc scenario_show(xd_root: Str, xsh_runtime: Str, store: Str, task: Str) -> Result[Int, Error] {
  let output = run_xd(xd_root, xsh_runtime, ["show", store, task])?
  let lines = nonempty_lines(output)
  for line in lines { print $line }
  print f"show task={task} lines={lines.len()} result=ok"
  Ok(0)
}

proc scenario_resolve(
  xd_root: Str,
  xsh_runtime: Str,
  store: Str,
  task: Str,
  number_text: Str,
  finding: Str,
  json_text: Str,
) -> Result[Int, Error] {
  if finding != "applied" and finding != "rejected" and finding != "not-applied" {
    fail f"invalid --finding {finding}"
  }
  guard let number = number_text.parse_int() else {
    fail f"invalid --number {number_text}"
  }
  if number < 1 { fail "invalid --number" }
  let _ = run_xd(xd_root, xsh_runtime, [
    "resolve", store, task, f"{number}", finding, json_text,
  ])?
  print f"resolve task={task} number={number} finding={finding} result=ok"
  Ok(0)
}

proc scenario_xd_list(xd_root: Str, xsh_runtime: Str, store: Str, all: Bool) -> Result[Int, Error] {
  var arguments: List[Str] = ["list", store]
  if all { arguments = [@arguments, "--all"] }
  let output = run_xd(xd_root, xsh_runtime, arguments)?
  let lines = nonempty_lines(output)
  print f"list lines={lines.len()}"
  for line in lines { print f"list {line}" }
  Ok(0)
}

var command = ""
var state_text = ""
var registry_text = ""
var device = ""
var seed_text = ""
var keytool_text = ""
var host_addr_text = ""
var ticket_text = ""
var expect_text = ""
var xd_root_text = ""
var xsh_runtime_text = ""
var store_text = ""
var task_text = "session-task"
var number_text = ""
var finding_text = ""
var json_text = ""
var all = false
var resume = false
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "attach" or argument == "ping" or argument == "list" or argument == "observe"
    or argument == "unresolved" or argument == "show" or argument == "resolve" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--all" {
    all = true
    arg_index += 1
  } else if argument == "--resume" {
    resume = true
    arg_index += 1
  } else if argument == "--state" or argument == "--registry" or argument == "--device"
    or argument == "--seed-file" or argument == "--keytool" or argument == "--host-addr"
    or argument == "--ticket" or argument == "--expect" or argument == "--xd-root"
    or argument == "--xsh-runtime" or argument == "--store" or argument == "--task"
    or argument == "--number" or argument == "--finding" or argument == "--json" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--state" { state_text = value }
    if argument == "--registry" { registry_text = value }
    if argument == "--device" { device = value }
    if argument == "--seed-file" { seed_text = value }
    if argument == "--keytool" { keytool_text = value }
    if argument == "--host-addr" { host_addr_text = value }
    if argument == "--ticket" { ticket_text = value }
    if argument == "--expect" { expect_text = value }
    if argument == "--xd-root" { xd_root_text = value }
    if argument == "--xsh-runtime" { xsh_runtime_text = value }
    if argument == "--store" { store_text = value }
    if argument == "--task" { task_text = value }
    if argument == "--number" { number_text = value }
    if argument == "--finding" { finding_text = value }
    if argument == "--json" { json_text = value }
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
  "attach" => {
    let context = open_context(
      state_text, registry_text, device, seed_text, keytool_text, host_addr_text, ticket_text,
    )?
    scenario_attach(context, expect_text, resume)
  }
  "ping" => {
    let context = open_context(
      state_text, registry_text, device, seed_text, keytool_text, host_addr_text, ticket_text,
    )?
    scenario_ping(context, resume)
  }
  "list" => {
    if !store_text.is_empty() {
      scenario_xd_list(xd_root_text, xsh_runtime_text, store_text, all)
    } else {
      let context = open_context(
        state_text, registry_text, device, seed_text, keytool_text, host_addr_text, ticket_text,
      )?
      scenario_wire_list(context, resume)
    }
  }
  "observe" => scenario_observe(xd_root_text, xsh_runtime_text, store_text)
  "unresolved" => scenario_unresolved(xd_root_text, xsh_runtime_text, store_text)
  "show" => scenario_show(xd_root_text, xsh_runtime_text, store_text, task_text)
  "resolve" => scenario_resolve(
    xd_root_text, xsh_runtime_text, store_text, task_text, number_text, finding_text, json_text,
  )
  else => {
    usage()
    Ok(2)
  }
}
match outcome {
  Ok(status) => exit status
  Err(failure) => {
    eprint f"n4b client {command} failed: {failure.message}"
    exit 1
  }
}
