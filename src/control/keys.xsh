##! Thin wrappers around the external `xnet-keytool` helper.
##!
##! xnet performs no cryptography in XSH: Ed25519 signing and key generation
##! run through the reviewed native keytool with a `key=value` stdout contract.
##! Seed and message bytes stay local; signing uses an exclusively created
##! mode-0600 temporary file that is removed on every return path.

use bytes
use contracts.error as xerr
use contracts.identity as id
use crypto
use fs
use process
use random

## Most bytes a keytool invocation may print on one stream.
export const MAX_OUTPUT_BYTES = 65536

## Most bytes a signed message may carry.
export const MAX_MESSAGE_BYTES = 4194304

## One generated X25519 WireGuard key pair in base64 text.
export type WgKeypair = {private: Str, public: Str}

## One generated Ed25519 control key pair in base64 text.
export type EdKeypair = {seed: Str, public: Str}

## Parses bounded `key=value` lines printed by keytool.
export pure parse_fields(text: Str) -> Result[Map[Str], Error] {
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

## Verifies one Ed25519 signature after refusing small-order or non-canonical
## public keys.
export pure verify_ed25519(public: Bytes, message: Bytes, signature: Bytes) -> Result[Bool, Error] {
  if public.len() != id.KEY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.KEY_BYTES, received: public.len()))
  }
  guard id.ed25519_public_ok(public) else {
    return Err(xerr.XnetError.Denied("public key is small-order or non-canonical"))
  }
  if signature.len() != 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: signature.len()))
  }
  crypto.ed25519_verify(message, public, signature)
}

proc run_keytool(binary: Path, arguments: List[Str]) -> Result[Str, Error] {
  let command = process.command_argv(binary, arguments)
  let captured = match process.capture(command, max_output: MAX_OUTPUT_BYTES) {
    Ok(result) => result,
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
  if code != 0 {
    return Err(xerr.XnetError.Denied(f"keytool exited with {code}: {stderr.trim()}"))
  }
  Ok(stdout)
}

pure require_key(fields: Map[Str], name: Str) -> Result[Str, Error] {
  guard let value = fields.get(name) else {
    return Err(xerr.XnetError.Invalid(f"keytool output is missing {name}"))
  }
  let raw = id.key_from_text(value)?
  Ok(raw.base64())
}

pure require_ed_public(fields: Map[Str], name: Str) -> Result[Str, Error] {
  guard let value = fields.get(name) else {
    return Err(xerr.XnetError.Invalid(f"keytool output is missing {name}"))
  }
  let raw = id.key_from_text(value)?
  guard id.ed25519_public_ok(raw) else {
    return Err(xerr.XnetError.Denied(f"{name} is small-order or non-canonical"))
  }
  Ok(raw.base64())
}

pure require_signature(fields: Map[Str], name: Str) -> Result[Bytes, Error] {
  guard let value = fields.get(name) else {
    return Err(xerr.XnetError.Invalid(f"keytool output is missing {name}"))
  }
  let raw = value.base64_decode()?
  if raw.len() != 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: raw.len()))
  }
  Ok(raw)
}

## Generates one WireGuard X25519 key pair with keytool.
export proc wg_keygen(binary: Path) -> Result[WgKeypair, Error] {
  let fields = parse_fields(run_keytool(binary, ["xnet-keytool", "wg-keygen"])?)?
  Ok(WgKeypair(
    private: require_key(fields, "wg_private")?,
    public: require_key(fields, "wg_public")?,
  ))
}

## Derives the WireGuard public key for one base64 private key.
export proc wg_public(binary: Path, private_b64: Str) -> Result[Str, Error] {
  let raw = id.key_from_text(private_b64)?
  let fields = parse_fields(run_keytool(binary, ["xnet-keytool", "wg-public", raw.base64()])?)?
  require_key(fields, "wg_public")
}

## Generates one Ed25519 control key pair with keytool.
export proc ed_keygen(binary: Path) -> Result[EdKeypair, Error] {
  let fields = parse_fields(run_keytool(binary, ["xnet-keytool", "ed-keygen"])?)?
  Ok(EdKeypair(
    seed: require_key(fields, "ed_seed")?,
    public: require_ed_public(fields, "ed_public")?,
  ))
}

## Derives the Ed25519 public key for one base64 seed.
export proc ed_public(binary: Path, seed_b64: Str) -> Result[Str, Error] {
  let raw = id.key_from_text(seed_b64)?
  let fields = parse_fields(run_keytool(binary, ["xnet-keytool", "ed-public", raw.base64()])?)?
  require_ed_public(fields, "ed_public")
}

## Signs `message` with the Ed25519 seed `seed_b64`. The message is written to
## a mode-0600 exclusively created temporary file under `tmp_dir`, keytool
## signs the exact bytes, and the temporary file is removed on every path.
export proc sign(
  binary: Path,
  seed_b64: Str,
  message: Bytes,
  tmp_dir: Path,
) -> Result[Bytes, Error] {
  let seed = id.key_from_text(seed_b64)?
  let kind = tmp_dir.kind()?
  if kind != "dir" { return Err(xerr.XnetError.Invalid(f"{tmp_dir.display()} is not a directory")) }
  if message.len() > MAX_MESSAGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_MESSAGE_BYTES, received: message.len()))
  }
  let token = random.secure_bytes(12)?.hex()
  let path = tmp_dir / f"xnet-sign-{token}.tmp"
  fs.mknod(path, "file", 0o600)?
  defer { let _ = path.remove() }
  let file = fs.open_file(path, writable: true, create: false)?
  defer { let _ = file.close() }
  file.write_at(0, message)?
  file.sync()?
  let fields = parse_fields(run_keytool(binary, [
    "xnet-keytool", "ed-sign", seed.base64(), path.display(),
  ])?)?
  require_signature(fields, "signature")
}
