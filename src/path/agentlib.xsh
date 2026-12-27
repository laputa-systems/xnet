##! Path agent core: config validation, path-file mapping, atomic path file
##! writes, authenticated probe exchanges and the relay-ready loop.
##!
##! The agent binds one UDP probe socket, signs every challenge and answer with
##! this device's Ed25519 control seed through keytool, verifies every incoming
##! probe against the peer's control public key, answers only authenticated
##! challenges, adopts only the UDP source of an authenticated answer, feeds
##! answered/failed probes and silence into `path.machine`, and publishes the
##! authorized path to the adapter path file. A direct path is adopted only
##! from an authenticated answered probe; the path file is staged with an
##! O_NOFOLLOW exclusive temporary file in the same directory, chmodded 0600
##! and renamed over the destination, never written partially.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.path as paths
use discovery.probe as probe
use fs
use io
use json
use net
use path.machine as machine
use process
use random
use time
use unix

## Most candidate endpoints one path agent probes.
export const MAX_CANDIDATES = 16

## Longest accepted probe interval, in milliseconds.
export const MAX_PROBE_INTERVAL_MS = 600000

## Bytes of the opaque payload carried by each probe challenge.
export const PROBE_PAYLOAD_BYTES = 8

## Most bytes one keytool invocation may print on one stream.
export const MAX_KEYTOOL_OUTPUT_BYTES = 65536

## Raw JSON document shape read from the path agent config file. `control_seed`
## is this device's base64 Ed25519 control seed, `peer_control_key` the peer's
## base64 Ed25519 control public key, `keytool_binary` the reviewed keytool
## path, and `fallback_mode` ("none" or "relay") the path file directive when
## the machine authorizes no direct path. `direct_peer` optionally names the
## adapter underlay endpoint written to the path file when direct is
## authorized, when probes are answered by a separate responder port.
export type RawConfig = {
  device: Str,
  peer: Str,
  adapter_pid: Int,
  path_file: Str,
  candidates: List[Str],
  relay_ready: Bool,
  probe_interval_ms: Int,
  control_seed: Str,
  peer_control_key: Str,
  keytool_binary: Str,
  fallback_mode: Str? = null,
  direct_peer: Str? = null,
}

## Validated path agent configuration.
export type Config = {
  device: Str,
  peer: Str,
  adapter_pid: Int,
  path_file: Path,
  candidates: List[ctl.Endpoint],
  relay_ready: Bool,
  probe_interval_ms: Int,
  control_seed: Bytes,
  peer_control_key: Bytes,
  keytool_binary: Path,
  fallback_mode: Str,
  direct_peer: ctl.Endpoint?,
}

## One probe round's counters.
export type RunSummary = {
  mode: Str,
  endpoint: Str,
  probes_sent: Int,
  answers_received: Int,
  answers_sent: Int,
  path_writes: Int,
  rounds: Int,
}

type Pending = {
  endpoint: ctl.Endpoint,
  nonce: Bytes,
  sent_ms: Int,
  payload: Bytes,
}

type FileSync = {last: Str?, writes: Int}

type KeytoolRun = {status: Int, stdout: Str, stderr: Str}

## A safe absolute config path: rooted, no empty, `.` or `..` components and no
## whitespace or control separators.
export pure safe_absolute_path(text: Str) -> Bool {
  if text.byte_len() < 2 or text.byte_len() > 4096 or !text.starts_with("/") { return false }
  let parts = text.split("/")
  for index in range(parts.len()) {
    let part = parts[index]
    if index == 0 {
      if !part.is_empty() { return false }
    } else {
      if part.is_empty() or part == "." or part == ".." { return false }
      if part.find(" ") != null or part.find("\t") != null or part.find("\n") != null or part.find("\r") != null {
        return false
      }
    }
  }
  true
}

## Parses a canonical `host:port` IPv4 candidate endpoint. Loopback is accepted
## for lab tests; the unspecified and broadcast addresses are refused.
export pure parse_endpoint_text(text: Str) -> Result[ctl.Endpoint, Error] {
  let parts = text.split(":")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}")) }
  let host = parts[0]
  let port_text = parts[1]
  if host.is_empty() or port_text.is_empty() or port_text.byte_len() > 5 {
    return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}"))
  }
  for index in range(port_text.count_chars()) {
    let ch = port_text[index..index + 1]
    if "0123456789".find(ch) == null {
      return Err(xerr.XnetError.Invalid(f"invalid endpoint port in {text}"))
    }
  }
  let port = port_text.parse_int() ?? -1
  if !id.ipv4_ok(host) or !id.port_ok(port) { return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}")) }
  let canonical = id.canonical_ipv4(host)?
  if canonical != host { return Err(xerr.XnetError.Invalid(f"endpoint host {host} is not canonical")) }
  if !id.host_address_ok(.V4, host) and !host.starts_with("127.") {
    return Err(xerr.XnetError.Invalid(f"endpoint {text} is not a candidate host"))
  }
  Ok(ctl.Endpoint(address: host, port:, family: .V4))
}

## Validates one parsed path agent configuration document.
export pure validate_raw(raw: RawConfig) -> Result[Config, Error] {
  if !id.name_ok(raw.device) { return Err(xerr.XnetError.Invalid(f"invalid device name {raw.device}")) }
  if !id.name_ok(raw.peer) { return Err(xerr.XnetError.Invalid(f"invalid peer name {raw.peer}")) }
  if raw.adapter_pid < 1 { return Err(xerr.XnetError.Invalid("adapter_pid must be positive")) }
  if !safe_absolute_path(raw.path_file) {
    return Err(xerr.XnetError.Invalid(f"path_file {raw.path_file} is not a safe absolute path"))
  }
  if raw.candidates.len() > MAX_CANDIDATES {
    return Err(xerr.XnetError.Bounds(limit: MAX_CANDIDATES, received: raw.candidates.len()))
  }
  if raw.probe_interval_ms < 1 { return Err(xerr.XnetError.Invalid("probe_interval_ms must be positive")) }
  if raw.probe_interval_ms > MAX_PROBE_INTERVAL_MS {
    return Err(xerr.XnetError.Bounds(limit: MAX_PROBE_INTERVAL_MS, received: raw.probe_interval_ms))
  }
  var candidates: List[ctl.Endpoint] = []
  var seen: Map[Bool] = {}
  for text in raw.candidates {
    let endpoint = parse_endpoint_text(text)?
    let key = f"{endpoint.address}:{endpoint.port}"
    if key in seen { return Err(xerr.XnetError.Invalid(f"duplicate candidate endpoint {text}")) }
    seen[key] = true
    candidates = [@candidates, endpoint]
  }
  var direct_peer: ctl.Endpoint? = null
  if let text = raw.direct_peer {
    direct_peer = parse_endpoint_text(text)?
  }
  let control_seed = id.key_from_text(raw.control_seed)?
  let peer_control_key = id.key_from_text(raw.peer_control_key)?
  guard id.ed25519_public_ok(peer_control_key) else {
    return Err(xerr.XnetError.Denied("peer_control_key is small-order or non-canonical"))
  }
  if !safe_absolute_path(raw.keytool_binary) {
    return Err(xerr.XnetError.Invalid(f"keytool_binary {raw.keytool_binary} is not a safe absolute path"))
  }
  var fallback_mode = "none"
  if let mode = raw.fallback_mode {
    if mode != "relay" and mode != "none" {
      return Err(xerr.XnetError.Invalid(f"invalid fallback_mode {mode}"))
    }
    fallback_mode = mode
  }
  Ok(Config(
    device: raw.device,
    peer: raw.peer,
    adapter_pid: raw.adapter_pid,
    path_file: fp"{raw.path_file}",
    candidates:,
    relay_ready: raw.relay_ready,
    probe_interval_ms: raw.probe_interval_ms,
    control_seed:,
    peer_control_key:,
    keytool_binary: fp"{raw.keytool_binary}",
    fallback_mode:,
    direct_peer:,
  ))
}

## Parses and validates a path agent config JSON document.
export pure parse_config_text(text: Str) -> Result[Config, Error] {
  let raw = json.decode(text)?.require(RawConfig)?
  validate_raw(raw)
}

## Reads a path agent config file and validates it.
export proc load_config(path: Path) -> Result[Config, Error] {
  let meta = path.metadata()?
  if meta.kind != "file" { return Err(xerr.XnetError.Invalid(f"config {path} is a {meta.kind}, not a regular file")) }
  parse_config_text(path.read_text()?)
}

## Maps an authorized path state to the adapter path file content: direct with
## an endpoint, relay while the relay is ready, otherwise `mode=none` or
## `mode=relay` per `fallback_mode`. A direct state without an endpoint is an
## error so the caller never writes a partial directive.
export pure path_file_text_for(state: paths.PathState, direct_peer: ctl.Endpoint?, fallback_mode: Str) -> Result[Str, Error] {
  if state.kind == .Direct {
    if let observed = state.endpoint {
      var endpoint = observed
      if let override = direct_peer { endpoint = override }
      if endpoint.family != .V4 {
        return Err(xerr.XnetError.Unsupported("path file peer must be an IPv4 endpoint"))
      }
      if !probe.observed_endpoint_ok(endpoint) {
        return Err(xerr.XnetError.Invalid("invalid direct path endpoint"))
      }
      return Ok(f"mode=direct peer={endpoint.address}:{endpoint.port}\n")
    }
    return Err(xerr.XnetError.Invalid("direct path has no endpoint"))
  }
  if state.kind == .Relay { return Ok("mode=relay\n") }
  if fallback_mode == "relay" { return Ok("mode=relay\n") }
  Ok("mode=none\n")
}

## Maps an authorized path state to the adapter path file content with no
## direct-peer override and the `none` fallback.
export pure path_file_text(state: paths.PathState) -> Result[Str, Error] {
  path_file_text_for(state, null, "none")
}

pure permission_bits(mode: Int) -> Int {
  mode % 4096
}

pure group_write_set(perm: Int) -> Bool {
  (perm / 16) % 2 == 1
}

## Atomically writes the adapter path file mode 0600 through an O_NOFOLLOW
## exclusive temporary sibling chmodded before the rename.
export proc write_path_file(file: Path, text: Str) -> Result[Unit, Error] {
  let parent = file.parent()
  let parent_meta = parent.metadata()?
  if parent_meta.kind != "dir" {
    return Err(xerr.XnetError.Invalid(f"path file parent {parent} is a {parent_meta.kind}, not a directory"))
  }
  let euid = (unix.id()?).euid
  if parent_meta.uid != euid and parent_meta.uid != 0 {
    return Err(xerr.XnetError.Invalid(f"path file parent {parent} is owned by uid {parent_meta.uid}"))
  }
  if parent_meta.world_writable or group_write_set(permission_bits(parent_meta.mode)) {
    return Err(xerr.XnetError.Invalid(f"path file parent {parent} is group or world writable"))
  }
  let temp = fs.temp_sibling(file)?
  let handle = fs.open_file(temp, create: true, exclusive: true)?
  let outcome = try {
    temp.chmod(0o600)?
    handle.write_at(0, text)?
    handle.sync()?
    handle.close()?
    temp.rename(to: file, overwrite: true)?
    ()
  }
  match outcome {
    Ok(_) => {
      let _ = try { fs.fsync(parent) }
      Ok(())
    }
    Err(problem) => {
      let _ = try { handle.close() }
      let _ = try { temp.remove() }
      Err(problem)
    }
  }
}

## Whether `pid` names a live non-zombie process.
export proc pid_alive(pid: Int) -> Result[Bool, Error] {
  if pid <= 0 { return Ok(false) }
  let listed = process.list()?
  for entry in listed {
    if entry.pid == pid {
      if entry.status == "Z" or entry.status == "X" { return Ok(false) }
      return Ok(true)
    }
  }
  Ok(false)
}

## Validates the configured keytool binary: regular file owned by the effective
## user or root, not group or world writable, and owner executable.
export proc validate_keytool_binary(path: Path) -> Result[Unit, Error] {
  let meta = path.metadata()?
  if meta.kind != "file" { return Err(xerr.XnetError.Invalid(f"keytool_binary {path} is a {meta.kind}, not a regular file")) }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    return Err(xerr.XnetError.Invalid(f"keytool_binary {path} is owned by uid {meta.uid}"))
  }
  if meta.world_writable or group_write_set(permission_bits(meta.mode)) {
    return Err(xerr.XnetError.Invalid(f"keytool_binary {path} is group or world writable"))
  }
  if !meta.owner_executable {
    return Err(xerr.XnetError.Invalid(f"keytool_binary {path} is not executable"))
  }
  Ok(())
}

proc write_private_file(path: Path, data: Bytes) -> Result[Unit, Error] {
  let handle = fs.open_file(path, writable: true, create: false)?
  defer { let _ = handle.close() }
  handle.write_at(0, data)?
  Ok(())
}

proc keytool_capture(binary: Path, arguments: List[Str]) -> Result[KeytoolRun, Error] {
  let command = process.command_argv(binary, arguments)
  let outcome = process.capture(command, max_output: MAX_KEYTOOL_OUTPUT_BYTES)
  let captured = match outcome {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"keytool failed to run: {failure.message}"))
    }
  }
  let stdout = captured.stdout.utf8() ?? ""
  let stderr = captured.stderr.utf8() ?? ""
  if !captured.status.exited() {
    return Err(xerr.XnetError.Denied(f"keytool terminated by a signal: {stderr.trim()}"))
  }
  let code = captured.status.exit_code() ?? -1
  Ok(KeytoolRun(status: code, stdout:, stderr:))
}

pure parse_signature_text(output: Str) -> Result[Bytes, Error] {
  for raw_line in output.split("\n") {
    var line = raw_line
    if line.ends_with("\r") { line = line[0..line.byte_len() - 1] }
    if line.starts_with("signature=") {
      let raw = line[10..line.byte_len()].base64_decode()?
      if raw.len() != probe.AUTH_BYTES {
        return Err(xerr.XnetError.Bounds(limit: probe.AUTH_BYTES, received: raw.len()))
      }
      return Ok(raw)
    }
  }
  Err(xerr.XnetError.Invalid("keytool output is missing signature"))
}

## Signs `message` with the Ed25519 seed `seed_b64` through keytool. The seed
## and message are written to private mode-0600 files under `tmp_dir` and
## removed on every path; the frozen keytool CLI reads the seed from its file.
## A keytool built before the file-based CLI is accepted by retrying with the
## legacy base64 argv form after the file form is refused.
export proc sign_probe_message(binary: Path, seed_b64: Str, message: Bytes, tmp_dir: Path) -> Result[Bytes, Error] {
  let seed = id.key_from_text(seed_b64)?
  let kind = tmp_dir.kind()?
  if kind != "dir" { return Err(xerr.XnetError.Invalid(f"{tmp_dir.display()} is not a directory")) }
  let token = random.secure_bytes(12)?.hex()
  let seed_path = tmp_dir / f"xnet-seed-{token}.tmp"
  let message_path = tmp_dir / f"xnet-probe-{token}.tmp"
  fs.mknod(seed_path, "file", 0o600)?
  defer { let _ = seed_path.remove() }
  write_private_file(seed_path, bytes.from_text(seed.base64()))?
  fs.mknod(message_path, "file", 0o600)?
  defer { let _ = message_path.remove() }
  write_private_file(message_path, message)?
  let modern = try { keytool_capture(binary, ["xnet-keytool", "ed-sign", seed_path.display(), message_path.display()])? }
  match modern {
    Ok(first) => {
      if first.status == 0 { return parse_signature_text(first.stdout) }
      let legacy_marker = first.stderr.find("invalid 32-byte base64 seed")
      if legacy_marker == null {
        let detail = first.stderr.trim()
        return Err(xerr.XnetError.Denied(f"keytool ed-sign exited with {first.status}: {detail}"))
      }
    }
    Err(problem) => { return Err(problem) }
  }
  let legacy = try { keytool_capture(binary, ["xnet-keytool", "ed-sign", seed.base64(), message_path.display()])? }
  match legacy {
    Ok(second) => {
      if second.status != 0 {
        let detail = second.stderr.trim()
        return Err(xerr.XnetError.Denied(f"keytool ed-sign exited with {second.status}: {detail}"))
      }
      Ok(parse_signature_text(second.stdout)?)
    }
    Err(problem) => Err(problem)
  }
}

proc sign_probe_cli(binary: Path, seed_b64: Str, message: Bytes, tmp_dir: Path, legacy: Bool) -> Result[Bytes, Error] {
  let seed = id.key_from_text(seed_b64)?
  let kind = tmp_dir.kind()?
  if kind != "dir" { return Err(xerr.XnetError.Invalid(f"{tmp_dir.display()} is not a directory")) }
  let token = random.secure_bytes(12)?.hex()
  let message_path = tmp_dir / f"xnet-probe-{token}.tmp"
  fs.mknod(message_path, "file", 0o600)?
  defer { let _ = message_path.remove() }
  write_private_file(message_path, message)?
  if legacy {
    let outcome = keytool_capture(binary, ["xnet-keytool", "ed-sign", seed.base64(), message_path.display()])?
    if outcome.status != 0 {
      let detail = outcome.stderr.trim()
      return Err(xerr.XnetError.Denied(f"keytool ed-sign exited with {outcome.status}: {detail}"))
    }
    return parse_signature_text(outcome.stdout)
  }
  let seed_path = tmp_dir / f"xnet-seed-{token}.tmp"
  fs.mknod(seed_path, "file", 0o600)?
  defer { let _ = seed_path.remove() }
  write_private_file(seed_path, bytes.from_text(seed.base64()))?
  let outcome = keytool_capture(binary, ["xnet-keytool", "ed-sign", seed_path.display(), message_path.display()])?
  if outcome.status != 0 {
    let detail = outcome.stderr.trim()
    return Err(xerr.XnetError.Denied(f"keytool ed-sign exited with {outcome.status}: {detail}"))
  }
  parse_signature_text(outcome.stdout)
}

proc detect_legacy_cli(binary: Path, seed_b64: Str, tmp_dir: Path) -> Result[Bool, Error] {
  let check_message = bytes.from_text("xnet-probe-cli-check")
  match try { sign_probe_cli(binary, seed_b64, check_message, tmp_dir, false)? } {
    Ok(_) => Ok(false)
    Err(_) => {
      match try { sign_probe_cli(binary, seed_b64, check_message, tmp_dir, true)? } {
        Ok(_) => Ok(true)
        Err(problem) => Err(problem)
      }
    }
  }
}

proc signed_challenge_cli(binary: Path, seed_b64: Str, tmp_dir: Path, nonce: Bytes, payload: Bytes, legacy: Bool) -> Result[Bytes, Error] {
  let placeholder = bytes.zero(probe.AUTH_BYTES)?
  let unsigned = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: placeholder)
  let signed = probe.signing_bytes(unsigned)?
  let auth = sign_probe_cli(binary, seed_b64, signed, tmp_dir, legacy)?
  probe.challenge_message(nonce, payload, auth)
}

proc signed_answer_cli(binary: Path, seed_b64: Str, tmp_dir: Path, request: Bytes, endpoint: ctl.Endpoint, legacy: Bool) -> Result[Bytes, Error] {
  let decoded = probe.decode(request)?
  if decoded.kind != .Challenge { return Err(xerr.XnetError.Invalid("probe request is not a challenge")) }
  let placeholder = bytes.zero(probe.AUTH_BYTES)?
  let unsigned = probe.ProbeMessage(kind: .Answer, nonce: decoded.nonce, endpoint:, payload: decoded.payload, auth: placeholder)
  let signed = probe.signing_bytes(unsigned)?
  let auth = sign_probe_cli(binary, seed_b64, signed, tmp_dir, legacy)?
  probe.answer_message(request, endpoint, auth)
}

## Builds a signed challenge for `nonce` and opaque `payload`.
export proc signed_challenge(binary: Path, seed_b64: Str, tmp_dir: Path, nonce: Bytes, payload: Bytes) -> Result[Bytes, Error] {
  let placeholder = bytes.zero(probe.AUTH_BYTES)?
  let unsigned = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: placeholder)
  let signed = probe.signing_bytes(unsigned)?
  let auth = sign_probe_message(binary, seed_b64, signed, tmp_dir)?
  probe.challenge_message(nonce, payload, auth)
}

## Builds a signed answer to the authenticated challenge `request` declaring
## the observed `endpoint`.
export proc signed_answer(binary: Path, seed_b64: Str, tmp_dir: Path, request: Bytes, endpoint: ctl.Endpoint) -> Result[Bytes, Error] {
  let decoded = probe.decode(request)?
  if decoded.kind != .Challenge { return Err(xerr.XnetError.Invalid("probe request is not a challenge")) }
  let placeholder = bytes.zero(probe.AUTH_BYTES)?
  let unsigned = probe.ProbeMessage(kind: .Answer, nonce: decoded.nonce, endpoint:, payload: decoded.payload, auth: placeholder)
  let signed = probe.signing_bytes(unsigned)?
  let auth = sign_probe_message(binary, seed_b64, signed, tmp_dir)?
  probe.answer_message(request, endpoint, auth)
}

proc sync_path_file(
  file: Path,
  state: paths.PathState,
  direct_peer: ctl.Endpoint?,
  fallback_mode: Str,
  last: Str?,
  writes: Int,
  log: Bool,
) -> Result[FileSync, Error] {
  match path_file_text_for(state, direct_peer, fallback_mode) {
    Err(problem) => {
      if log { eprint f"path-agent skipped path file: {problem.message}" }
      Ok(FileSync(last:, writes:))
    }
    Ok(text) => {
      if let existing = last {
        if existing == text { return Ok(FileSync(last:, writes:)) }
      }
      write_path_file(file, text)?
      if log {
        print f"path-agent path-file {text.trim()}"
        let _ = io.flush_stdout()
      }
      Ok(FileSync(last: text, writes: writes + 1))
    }
  }
}

pure kind_text(kind: paths.PathKind) -> Str {
  if kind == .Direct { return "direct" }
  if kind == .Relay { return "relay" }
  "none"
}

pure endpoint_text(endpoint: ctl.Endpoint?) -> Str {
  if let ep = endpoint { f"{ep.address}:{ep.port}" } else { "" }
}

## Runs the path agent over an already bound UDP probe socket. `rounds` > 0
## stops after that many probe rounds; 0 runs until the stop file appears, a
## captured signal arrives, or the adapter pid disappears (when checked).
export proc run_agent(
  config: Config,
  sock: UdpSocket,
  tmp_dir: Path,
  rounds: Int,
  stop_file: Path?,
  check_adapter: Bool,
  stop_on_signal: Bool,
  log: Bool,
) -> Result[RunSummary, Error] {
  if rounds < 0 { return Err(xerr.XnetError.Invalid("path agent round limit is not negative")) }
  let _ = validate_keytool_binary(config.keytool_binary)?
  let seed_b64 = id.key_text(config.control_seed)?
  let legacy_cli = detect_legacy_cli(config.keytool_binary, seed_b64, tmp_dir)?
  let peer_key = config.peer_control_key
  let started_ns = time.monotonic()?
  var state = machine.start(0)
  var targets: List[ctl.Endpoint] = config.candidates
  if config.candidates.len() > 0 {
    state = machine.observe_endpoint(state, config.candidates[0])
  }
  if config.relay_ready { state = machine.relay_ready(state, 0) }
  var last_written: Str? = null
  var path_writes = 0
  let initial = sync_path_file(config.path_file, state.path, config.direct_peer, config.fallback_mode, last_written, path_writes, log)?
  last_written = initial.last
  path_writes = initial.writes
  var probes_sent = 0
  var answers_received = 0
  var answers_sent = 0
  var completed_rounds = 0
  var stopping = false
  var pending: Map[Pending] = {}
  while !stopping {
    if rounds > 0 and completed_rounds >= rounds { break }
    if let stop = stop_file {
      let kind = stop.kind()?
      if kind != null { break }
    }
    if stop_on_signal {
      let signals = unix.take_signals() ?? []
      if !signals.is_empty() { break }
    }
    if check_adapter and !(pid_alive(config.adapter_pid)?) { break }
    let round_ns = time.monotonic()?
    let round_ms = (round_ns - started_ns) / 1000000
    let ticked = machine.tick(state, round_ms)
    state = ticked.machine
    let synced = sync_path_file(config.path_file, state.path, config.direct_peer, config.fallback_mode, last_written, path_writes, log)?
    last_written = synced.last
    path_writes = synced.writes
    var retained: Map[Pending] = {}
    for {key: pending_nonce, value: entry} in pending {
      if round_ms - entry.sent_ms <= config.probe_interval_ms * 4 { retained[pending_nonce] = entry }
    }
    pending = retained
    var sent_this_round = 0
    var attempted_this_round = 0
    if targets.len() > 0 {
      let payload = random.secure_bytes(PROBE_PAYLOAD_BYTES)?
      for target in targets {
        attempted_this_round += 1
        let nonce = random.secure_bytes(probe.NONCE_BYTES)?
        let message = signed_challenge_cli(config.keytool_binary, seed_b64, tmp_dir, nonce, payload, legacy_cli)?
        match sock.send_to(message, target.address, target.port) {
          Ok(sent) => {
            if sent == message.len() {
              let sent_ms = (time.monotonic()? - started_ns) / 1000000
              pending[nonce.hex()] = Pending(endpoint: target, nonce:, sent_ms:, payload:)
              probes_sent += 1
              sent_this_round += 1
            }
          }
          Err(_) => ()
        }
      }
    }
    var round_answered = false
    let deadline_ms = round_ms + config.probe_interval_ms
    var waiting = true
    while waiting {
      let now_ns = time.monotonic()?
      let now_ms = (now_ns - started_ns) / 1000000
      if now_ms >= deadline_ms {
        waiting = false
        break
      }
      if let stop = stop_file {
        let kind = stop.kind()?
        if kind != null { stopping = true; waiting = false; break }
      }
      if stop_on_signal {
        let signals = unix.take_signals() ?? []
        if !signals.is_empty() { stopping = true; waiting = false; break }
      }
      if check_adapter and !(pid_alive(config.adapter_pid)?) { stopping = true; waiting = false; break }
      let remaining = deadline_ms - now_ms
      let slice = if remaining > 50 { 50 } else if remaining < 1 { 1 } else { remaining }
      match sock.recv_from(timeout: time.millis(slice)) {
        Ok(packet) => {
          match probe.decode(packet.data) {
            Ok(message) => {
              let verified = probe.verify_auth(message, peer_key) ?? false
              if verified {
                if message.kind == .Challenge {
                  if id.ipv4_ok(packet.host) and probe.observed_endpoint_ok(ctl.Endpoint(address: packet.host, port: packet.port, family: .V4)) {
                    let observed = ctl.Endpoint(address: packet.host, port: packet.port, family: .V4)
                    match signed_answer_cli(config.keytool_binary, seed_b64, tmp_dir, packet.data, observed, legacy_cli) {
                      Ok(answer_bytes) => {
                        match sock.send_to(answer_bytes, packet.host, packet.port) {
                          Ok(sent) => {
                            if sent == answer_bytes.len() { answers_sent += 1 }
                          }
                          Err(_) => ()
                        }
                      }
                      Err(_) => ()
                    }
                  }
                } else if message.kind == .Answer {
                  let nonce_key = message.nonce.hex()
                  match pending.get(nonce_key) {
                    Ok(entry) => {
                      if message.payload == entry.payload and id.ipv4_ok(packet.host) {
                        let source = ctl.Endpoint(address: packet.host, port: packet.port, family: .V4)
                        if probe.observed_endpoint_ok(source) {
                          pending = pending.remove(nonce_key)
                          let answered_ms = (time.monotonic()? - started_ns) / 1000000
                          let rtt = if answered_ms > entry.sent_ms { answered_ms - entry.sent_ms } else { 0 }
                          answers_received += 1
                          if !round_answered {
                            if log {
                              print f"path-agent probe answered rtt_ms={rtt} source={source.address}:{source.port}"
                              let _ = io.flush_stdout()
                            }
                            state = machine.probe_answered(state, source, answered_ms, rtt)
                            round_answered = true
                            if !(source in targets) and targets.len() < MAX_CANDIDATES {
                              targets = [@targets, source]
                            }
                            let updated = sync_path_file(config.path_file, state.path, config.direct_peer, config.fallback_mode, last_written, path_writes, log)?
                            last_written = updated.last
                            path_writes = updated.writes
                          }
                        }
                      }
                    }
                    Err(_) => ()
                  }
                }
              }
            }
            Err(_) => ()
          }
        }
        Err(NetError.Timeout {..}) => ()
        Err(_) => ()
      }
    }
    if stopping { break }
    let end_ms = (time.monotonic()? - started_ns) / 1000000
    if !round_answered and attempted_this_round > 0 {
      if log {
        print f"path-agent probe failed round={completed_rounds} attempted={attempted_this_round}"
        let _ = io.flush_stdout()
      }
      state = machine.probe_failed(state, end_ms)
      let failed = sync_path_file(config.path_file, state.path, config.direct_peer, config.fallback_mode, last_written, path_writes, log)?
      last_written = failed.last
      path_writes = failed.writes
    }
    completed_rounds += 1
  }
  var final_endpoint = endpoint_text(state.path.endpoint)
  if state.path.kind == .Direct {
    if let override = config.direct_peer { final_endpoint = endpoint_text(override) }
  }
  if log {
    print f"path-agent summary device={config.device} peer={config.peer} mode={kind_text(state.path.kind)} endpoint={final_endpoint} rounds={completed_rounds} probes_sent={probes_sent} answers_received={answers_received} answers_sent={answers_sent} path_writes={path_writes}"
  }
  Ok(RunSummary(
    mode: kind_text(state.path.kind),
    endpoint: final_endpoint,
    probes_sent:,
    answers_received:,
    answers_sent:,
    path_writes:,
    rounds: completed_rounds,
  ))
}
