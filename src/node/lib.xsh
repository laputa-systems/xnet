##! Shared node-agent host helpers: state-directory checks, bounded private
##! file reads, rooted atomic 0600 writes, binary validation and exact-argv
##! adapter process handling. No network or control-channel operations live
##! here.

use bytes
use contracts.error as xerr
use contracts.identity as id
use fs
use hash
use process
use random
use time
use unix

const READ_CHUNK_BYTES = 65536
const MAX_CA_BYTES = 1048576

## Permission bits of a host mode.
export pure permission_bits(mode: Int) -> Int {
  mode % 4096
}

## Whether the group-write bit is set in a permission field.
export pure group_write_set(perm: Int) -> Bool {
  (perm / 16) % 2 == 1
}

## Last path component of a path string.
export pure path_leaf_text(path: Str) -> Str {
  var marker = -1
  var index = 0
  while index < path.byte_len() {
    if path[index..index + 1] == "/" { marker = index }
    index += 1
  }
  if marker < 0 { path } else { path[marker + 1..path.byte_len()] }
}

## Parent directory text of a path string, empty when there is no slash.
export pure path_parent_text(path: Str) -> Str {
  var marker = -1
  var index = 0
  while index < path.byte_len() {
    if path[index..index + 1] == "/" { marker = index }
    index += 1
  }
  if marker < 0 { "" } else if marker == 0 { "/" } else { path[0..marker] }
}

## Whether two token lists are identical.
export pure same_tokens(left: List[Str], right: List[Str]) -> Bool {
  if left.len() != right.len() { return false }
  var index = 0
  while index < left.len() {
    if left[index] != right[index] { return false }
    index += 1
  }
  true
}

## One running adapter process identified by its exact argv tokens.
export type AdapterProcess = {
  device: Str,
  pid: Int,
  state_file: Str,
  tokens: List[Str],
}

## Creates state_dir mode 0700 when absent and refuses a symlink or a
## directory not owned by the effective uid.
export proc ensure_state_dir(text: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let euid = (unix.id()?).euid
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  if permission_bits(meta.mode) != 448 {
    path.chmod(0o700)?
    let tightened = path.metadata()?
    if tightened.kind != "dir" or permission_bits(tightened.mode) != 448 {
      fail f"state_dir {text} could not be tightened to mode 0700"
    }
  }
  Ok(())
}

## Requires state_dir to exist, be owned by the effective uid and mode 0700.
export proc check_state_dir(text: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let kind = path.kind()?
  if kind == null { fail f"state_dir {text} does not exist" }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  let euid = (unix.id()?).euid
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  if permission_bits(meta.mode) != 448 { fail f"state_dir {text} is not mode 0700" }
  Ok(())
}

## Whether state_dir exists and is a directory owned by the effective uid.
export proc state_dir_usable(text: Str) -> Result[Bool, Error] {
  let path = fp"{text}"
  let kind = path.kind()?
  if kind == null { return Ok(false) }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  let euid = (unix.id()?).euid
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  Ok(true)
}

## Removes one derived regular state file inside state_dir; absent succeeds.
export proc remove_state_file(state_dir: Str, name: Str) -> Result[Unit, Error] {
  if name.is_empty() or name == "." or name == ".." or "/" in name {
    fail f"refusing to remove unsafe state file name {name}"
  }
  if !(state_dir_usable(state_dir)?) { return Ok(()) }
  let path = fp"{state_dir}/{name}"
  let kind = path.kind()?
  if kind == null { return Ok(()) }
  let meta = path.metadata()?
  if meta.kind != "file" {
    fail f"refusing to remove {state_dir}/{name} because it is a {meta.kind}, not a regular file"
  }
  path.remove()
}

## Requires a regular executable file owned by root or the effective uid and
## not group or world writable.
export proc validate_binary_file(text: Str, label: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let meta = path.metadata()?
  if meta.kind != "file" { fail f"{label} {text} is a {meta.kind}, not a regular file" }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    fail f"{label} {text} is owned by uid {meta.uid}, expected root or {euid}"
  }
  if meta.world_writable or group_write_set(permission_bits(meta.mode)) {
    fail f"{label} {text} is group or world writable"
  }
  if !meta.owner_executable { fail f"{label} {text} is not executable" }
  Ok(())
}

## Reads a bounded regular file through O_NOFOLLOW and fstat. When `private` is
## true the file must be owned by root or the effective uid with no group or
## world permission bits.
export proc read_regular_bytes(
  path_text: Str,
  label: Str,
  max_bytes: Int,
  private: Bool,
) -> Result[Bytes, Error] {
  let path = fp"{path_text}"
  let fd = match unix.open_fd(path, flags: ["nofollow", "nonblock"]) {
    Ok(value) => value
    Err(problem) => { return Err(xerr.XnetError.Invalid(f"{label} {path_text}: {problem.message}")) }
  }
  defer unix.close_fd(fd)
  let info = match unix.fd_stat(fd) {
    Ok(value) => value
    Err(problem) => { return Err(xerr.XnetError.Invalid(f"{label} {path_text}: {problem.message}")) }
  }
  if info.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"{label} {path_text} is a {info.kind}, not a regular file"))
  }
  if private {
    let euid = (unix.id()?).euid
    if info.uid != euid and info.uid != 0 {
      return Err(xerr.XnetError.Invalid(f"{label} {path_text} is owned by uid {info.uid}, expected root or {euid}"))
    }
    if permission_bits(info.mode) % 64 != 0 {
      return Err(xerr.XnetError.Invalid(f"{label} {path_text} is group or world accessible; use mode 0600"))
    }
  }
  if info.size < 0 or info.size > max_bytes {
    return Err(xerr.XnetError.Bounds(limit: max_bytes, received: info.size))
  }
  var chunks: List[Bytes] = []
  var offset = 0
  var running = true
  while running {
    var want = READ_CHUNK_BYTES
    if max_bytes + 1 - offset < want { want = max_bytes + 1 - offset }
    let chunk = unix.read_fd(fd, want)?
    if chunk.len() == 0 {
      running = false
    } else {
      offset += chunk.len()
      if offset > max_bytes {
        return Err(xerr.XnetError.Bounds(limit: max_bytes, received: offset))
      }
      chunks = [@chunks, chunk]
    }
  }
  if chunks.len() == 0 { return bytes.zero(0) }
  bytes.concat(chunks)
}

## Reads a bounded regular file when present; an absent path yields null.
export proc read_optional_regular_bytes(
  path_text: Str,
  label: Str,
  max_bytes: Int,
  private: Bool,
) -> Result[Bytes?, Error] {
  let kind = fp"{path_text}".kind()?
  if kind == null {
    let missing: Bytes? = null
    return Ok(missing)
  }
  let present: Bytes? = read_regular_bytes(path_text, label, max_bytes, private)?
  Ok(present)
}

## Atomically writes bytes to a path with exact mode 0600 through a rooted
## parent capability, refusing to replace a symlink or non-regular entry.
export proc write_atomic_private(path_text: Str, data: Bytes) -> Result[Unit, Error] {
  let parent_text = path_parent_text(path_text)
  let leaf = path_leaf_text(path_text)
  if parent_text.is_empty() or leaf.is_empty() or leaf == "." or leaf == ".." {
    return Err(xerr.XnetError.Invalid(f"invalid file path {path_text}"))
  }
  let rel: RelPath = fp"{leaf}".require()?
  let root = fs.open_root(fp"{parent_text}")?
  let outcome = root.write_atomic(rel, data, mode: 0o600, replace: "regular_or_absent")
  let _ = root.close()
  outcome
}

## Reads a regular file bounded and returns the SHA-256 digest bytes of its
## exact contents.
export proc file_digest(path_text: Str, label: Str, max_bytes: Int, private: Bool) -> Result[Bytes, Error] {
  let raw = read_regular_bytes(path_text, label, max_bytes, private)?
  let digest = hash.sha256(raw)
  digest.base64().base64_decode()
}

## Reads the CA file bytes bounded and returns their SHA-256 digest bytes.
export proc ca_file_digest(ca_file: Str) -> Result[Bytes, Error] {
  file_digest(ca_file, "controller ca_file", MAX_CA_BYTES, false)
}

pure parse_keytool_fields(text: Str) -> Result[Map[Str], Error] {
  var fields: Map[Str] = {}
  var count = 0
  for raw_line in text.split("\n") {
    var line = raw_line
    if line.ends_with("\r") { line = line[0..line.byte_len() - 1] }
    if line.is_empty() { continue }
    count += 1
    if count > 8 { return Err(xerr.XnetError.Bounds(limit: 8, received: count)) }
    let eq = line.find("=") ?? -1
    if eq <= 0 { return Err(xerr.XnetError.Invalid("malformed keytool output line")) }
    let key = line[0..eq]
    let value = line[eq + 1..line.byte_len()]
    guard rx"^[a-z_]+$".matches(key) and key.byte_len() <= 32 else {
      return Err(xerr.XnetError.Invalid("malformed keytool output key"))
    }
    if value.is_empty() or value.byte_len() > 256 {
      return Err(xerr.XnetError.Bounds(limit: 256, received: value.byte_len()))
    }
    if key in fields { return Err(xerr.XnetError.Invalid(f"duplicate keytool field {key}")) }
    fields[key] = value
  }
  Ok(fields)
}

## Derives a public key from one base64 secret via keytool's secret-file CLI.
## The secret is written to an exclusively created 0600 file under tmp_dir,
## passed by path (never in argv) and removed on every return path.
export proc keytool_public(
  keytool: Path,
  command: Str,
  secret_b64: Str,
  field: Str,
  ed25519: Bool,
  tmp_dir: Path,
) -> Result[Str, Error] {
  let secret = id.key_from_text(secret_b64)?
  let kind = tmp_dir.kind()?
  if kind != "dir" { return Err(xerr.XnetError.Invalid("tmp_dir is not a directory")) }
  let token = random.secure_bytes(12)?.hex()
  let path = tmp_dir / f"xnet-secret-{token}.tmp"
  fs.mknod(path, "file", 0o600)?
  defer { let _ = path.remove() }
  let file = fs.open_file(path, writable: true, create: false)?
  defer { let _ = file.close() }
  file.write_at(0, bytes.from_text(secret.base64() + "\n"))?
  file.sync()?
  let argv = ["xnet-keytool", command, path.display()]
  let command_line = process.command_argv(keytool, argv)
  let captured = match process.capture(command_line, max_output: 65536) {
    Ok(result) => result
    Err(problem) => { return Err(xerr.XnetError.Denied(f"keytool failed to run: {problem.message}")) }
  }
  if !captured.status.exited() {
    let stderr = captured.stderr.utf8() ?? ""
    return Err(xerr.XnetError.Denied(f"keytool terminated by a signal: {stderr.trim()}"))
  }
  let code = captured.status.exit_code() ?? -1
  if code != 0 {
    let stderr = captured.stderr.utf8() ?? ""
    return Err(xerr.XnetError.Denied(f"keytool exited with {code}: {stderr.trim()}"))
  }
  let stdout = captured.stdout.utf8() ?? ""
  let fields = parse_keytool_fields(stdout)?
  guard let value = fields.get(field) else {
    return Err(xerr.XnetError.Invalid(f"keytool output is missing {field}"))
  }
  let raw = id.key_from_text(value)?
  if ed25519 and !id.ed25519_public_ok(raw) {
    return Err(xerr.XnetError.Denied(f"{field} is small-order or non-canonical"))
  }
  Ok(raw.base64())
}

## Derives the Ed25519 control public key for a base64 seed.
export proc derive_ed_public(keytool: Path, seed_b64: Str, tmp_dir: Path) -> Result[Str, Error] {
  keytool_public(keytool, "ed-public", seed_b64, "ed_public", true, tmp_dir)
}

## Derives the WireGuard public key for a base64 private key.
export proc derive_wg_public(keytool: Path, private_b64: Str, tmp_dir: Path) -> Result[Str, Error] {
  keytool_public(keytool, "wg-public", private_b64, "wg_public", false, tmp_dir)
}

## Whether pid names a live non-zombie process.
export proc pid_alive(pid: Int) -> Result[Bool, Error] {
  let listed = process.list()?
  for entry in listed {
    if entry.pid == pid {
      if entry.status == "Z" or entry.status == "X" { return Ok(false) }
      return Ok(true)
    }
  }
  Ok(false)
}

## Stops one process with SIGTERM, then SIGKILL after a bounded wait.
export proc stop_pid(pid: Int) -> Result[Unit, Error] {
  let _ = try { process.kill(pid, signal: "SIGTERM") }
  var attempts = 0
  while attempts < 100 {
    if !(pid_alive(pid)?) { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  let _ = try { process.kill(pid, signal: "SIGKILL") }
  attempts = 0
  while attempts < 50 {
    if !(pid_alive(pid)?) { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  fail f"process {pid} did not stop"
}

## Scans live processes for adapter invocations whose state file lives under
## state_dir. Exact argv tokens are preserved for comparison.
export proc adapter_processes(state_dir: Str) -> Result[List[AdapterProcess], Error] {
  let listed = process.list()?
  let prefix = f"{state_dir}/adapter-"
  var found: List[AdapterProcess] = []
  for entry in listed {
    if entry.status == "Z" or entry.status == "X" { continue }
    let tokens = entry.argv.split(" ")
    if tokens.len() < 3 or tokens[0] != "xnet-adapter" { continue }
    var state_text = ""
    var index = 1
    while index + 1 < tokens.len() {
      if tokens[index] == "--state" { state_text = tokens[index + 1] }
      index += 1
    }
    if !state_text.starts_with(prefix) or !state_text.ends_with(".state") { continue }
    let rest = state_text[prefix.byte_len()..state_text.byte_len() - 6]
    if rest.is_empty() or "/" in rest or !id.name_ok(rest) { continue }
    found = [@found, AdapterProcess(device: rest, pid: entry.pid, state_file: state_text, tokens:)]
  }
  Ok(found)
}

## Waits until a spawned adapter writes its state file or exits.
export proc wait_adapter_ready(
  state_dir: Str,
  device: Str,
  pid: Int,
  state_text: Str,
) -> Result[Unit, Error] {
  let state_path = fp"{state_text}"
  var attempt = 0
  while attempt < 100 {
    if !(pid_alive(pid)?) {
      let log_path = fp"{state_dir}/adapter-{device}.log"
      let logged = (try { log_path.read_text()? }) ?? ""
      if !logged.is_empty() { eprint logged.trim() }
      fail f"adapter for {device} exited before becoming ready"
    }
    let kind = state_path.kind()?
    if let found = kind {
      if found == "file" { return Ok(()) }
    }
    let _ = time.sleep(20ms)?
    attempt += 1
  }
  fail f"adapter for {device} did not write its state file"
}
