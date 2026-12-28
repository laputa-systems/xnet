##! Controller configuration validation and trust-anchor construction.
##!
##! The controller config JSON is validated as a whole before the service uses
##! it: names, addresses, ports, safe absolute paths, bounded lease windows and
##! all-or-none relay settings. Files named by the config are checked for
##! existence and regular-file shape when the service starts or when the trust
##! anchor is built.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use hash
use json
use unix

## Longest accepted controller config file in bytes.
export const MAX_CONFIG_BYTES = 65536

## Longest accepted controller TLS file in bytes.
export const MAX_TLS_FILE_BYTES = 1048576

## Controller service configuration.
export type ControllerConfig = {
  name: Str,
  listen_host: Str,
  listen_port: Int,
  advertise_address: Str,
  advertise_port: Int,
  cert_chain: Str,
  key: Str,
  ca_file: Str,
  state_db: Str,
  lease_ms: Int,
  relay_name: Str? = null,
  relay_address: Str? = null,
  relay_port: Int? = null,
  relay_ca_file: Str? = null,
  relay_key: Str? = null,
}

pure safe_absolute_path(path: Str, allow_trailing_slash: Bool) -> Bool {
  if !path.starts_with("/") or path == "/" { return false }
  if path.byte_len() > 200 { return false }
  if path.find("//") != null { return false }
  if path.ends_with("/") and !allow_trailing_slash { return false }
  guard rx"^[A-Za-z0-9._/-]+$".matches(path) else { return false }
  for part in path.split("/") {
    if part == "." or part == ".." { return false }
  }
  true
}

pure canonical_ipv4(text: Str) -> Result[Unit, Error] {
  guard id.ipv4_ok(text) and id.canonical_ipv4(text)? == text else {
    return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {text}"))
  }
  Ok(())
}

pure check_path(value: Str, label: Str) -> Result[Unit, Error] {
  guard safe_absolute_path(value, false) else {
    return Err(xerr.XnetError.Invalid(f"{label} {value} is not an absolute safe path"))
  }
  Ok(())
}

## Validates one controller configuration and returns it unchanged.
export pure validate_config(config: ControllerConfig) -> Result[ControllerConfig, Error] {
  guard id.name_ok(config.name) else {
    return Err(xerr.XnetError.Invalid(f"invalid controller name {config.name}"))
  }
  let _ = canonical_ipv4(config.listen_host)?
  guard id.port_ok(config.listen_port) else {
    return Err(xerr.XnetError.Invalid(f"invalid listen port {config.listen_port}"))
  }
  let _ = canonical_ipv4(config.advertise_address)?
  guard id.port_ok(config.advertise_port) else {
    return Err(xerr.XnetError.Invalid(f"invalid advertise port {config.advertise_port}"))
  }
  guard id.endpoint_ok(config.advertise_address, config.advertise_port, .V4) else {
    return Err(xerr.XnetError.Invalid("advertise endpoint must be a unicast IPv4 host and port"))
  }
  let _ = check_path(config.cert_chain, "cert_chain")?
  let _ = check_path(config.key, "key")?
  let _ = check_path(config.ca_file, "ca_file")?
  let _ = check_path(config.state_db, "state_db")?
  if config.lease_ms < 1000 or config.lease_ms > ctl.MAX_LEASE_MS {
    return Err(xerr.XnetError.Invalid(
      f"lease_ms {config.lease_ms} is outside 1000..{ctl.MAX_LEASE_MS}",
    ))
  }
  let relay_fields = [
    config.relay_name != null, config.relay_address != null, config.relay_port != null,
    config.relay_ca_file != null, config.relay_key != null,
  ]
  var present = 0
  for flag in relay_fields {
    if flag { present += 1 }
  }
  if present == 0 { return Ok(config) }
  if present != 5 {
    return Err(xerr.XnetError.Invalid("relay configuration fields must be all present or all absent"))
  }
  guard let relay_name = config.relay_name else {
    return Err(xerr.XnetError.Invalid("relay_name is missing"))
  }
  guard let relay_address = config.relay_address else {
    return Err(xerr.XnetError.Invalid("relay_address is missing"))
  }
  guard let relay_port = config.relay_port else {
    return Err(xerr.XnetError.Invalid("relay_port is missing"))
  }
  guard let relay_ca_file = config.relay_ca_file else {
    return Err(xerr.XnetError.Invalid("relay_ca_file is missing"))
  }
  guard let relay_key = config.relay_key else {
    return Err(xerr.XnetError.Invalid("relay_key is missing"))
  }
  guard id.name_ok(relay_name) else {
    return Err(xerr.XnetError.Invalid(f"invalid relay name {relay_name}"))
  }
  let _ = canonical_ipv4(relay_address)?
  guard id.endpoint_ok(relay_address, relay_port, .V4) else {
    return Err(xerr.XnetError.Invalid("relay endpoint must be a unicast IPv4 host and port"))
  }
  let _ = check_path(relay_ca_file, "relay_ca_file")?
  let _ = id.key_from_text(relay_key)?
  Ok(config)
}

## Whether the validated config carries a complete relay configuration.
export pure relay_enabled(config: ControllerConfig) -> Bool {
  config.relay_name != null and config.relay_address != null and config.relay_port != null
    and config.relay_ca_file != null and config.relay_key != null
}

## Reads and validates a controller config file. The file must be a regular,
## non-symlink file of bounded size, owned by the effective user or root and
## with no group or world permission bits (the relay key is a shared secret).
export proc read_config(path: Path) -> Result[ControllerConfig, Error] {
  let fd = unix.open_fd(path, flags: ["nofollow", "nonblock"])?
  defer unix.close_fd(fd)
  let meta = unix.fd_stat(fd)?
  if meta.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"config {path.display()} is a {meta.kind}, not a regular file"))
  }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    return Err(xerr.XnetError.Invalid(f"config {path.display()} is owned by uid {meta.uid}"))
  }
  if meta.mode % 64 != 0 {
    return Err(xerr.XnetError.Invalid(f"config {path.display()} is group or world accessible; use mode 0600"))
  }
  if meta.size < 0 or meta.size > MAX_CONFIG_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_CONFIG_BYTES, received: meta.size))
  }
  var chunks: List[Bytes] = []
  var total = 0
  var running = true
  while running {
    let want = MAX_CONFIG_BYTES + 1 - total
    let chunk = unix.read_fd(fd, if want > 65536 { 65536 } else { want })?
    if chunk.len() == 0 {
      running = false
    } else {
      total += chunk.len()
      if total > MAX_CONFIG_BYTES {
        return Err(xerr.XnetError.Bounds(limit: MAX_CONFIG_BYTES, received: total))
      }
      chunks = [@chunks, chunk]
    }
  }
  let raw = if chunks.is_empty() { bytes.zero(0)? } else { bytes.concat(chunks) }
  let document = json.decode(raw.utf8()?)?
  let config = document.require(ControllerConfig)?
  validate_config(config)
}

## Checks that a path names an existing regular, non-symlink file.
export proc require_regular_file(path: Path, label: Str) -> Result[Path, Error] {
  let kind = path.kind()?
  guard let found = kind else {
    return Err(xerr.XnetError.Invalid(f"{label} {path.display()} does not exist"))
  }
  if found != "file" {
    return Err(xerr.XnetError.Invalid(f"{label} {path.display()} is a {found}, not a regular file"))
  }
  Ok(path)
}

## Requires a private TLS file to be regular, owned by the effective user or
## root, with no group or world permission bits and bounded size.
export proc require_private_file(path: Path, label: Str) -> Result[Path, Error] {
  let fd = unix.open_fd(path, flags: ["nofollow", "nonblock"])?
  defer unix.close_fd(fd)
  let meta = unix.fd_stat(fd)?
  if meta.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"{label} {path.display()} is a {meta.kind}, not a regular file"))
  }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    return Err(xerr.XnetError.Invalid(f"{label} {path.display()} is owned by uid {meta.uid}"))
  }
  if meta.mode % 64 != 0 {
    return Err(xerr.XnetError.Invalid(f"{label} {path.display()} is group or world accessible; use mode 0600"))
  }
  if meta.size < 1 or meta.size > MAX_TLS_FILE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_TLS_FILE_BYTES, received: meta.size))
  }
  Ok(path)
}

## Builds the controller trust anchor from the config: the CA digest is the
## SHA-256 of the exact CA PEM file bytes and the endpoint is the advertised
## IPv4 control endpoint.
export proc anchor(config: ControllerConfig) -> Result[ctl.TrustAnchor, Error] {
  let ca_path = fp"{config.ca_file}"
  let _ = require_regular_file(ca_path, "ca_file")?
  let digest = hash.sha256(ca_path)?
  let raw = digest.base64().base64_decode()?
  if raw.len() != 32 {
    return Err(xerr.XnetError.Invalid("CA digest is not 32 bytes"))
  }
  ctl.validate_trust_anchor(ctl.TrustAnchor(
    controller: config.name, ca_sha256: raw,
    endpoint: ctl.Endpoint(address: config.advertise_address, port: config.advertise_port, family: .V4),
  ))
}

## SHA-256 of the relay CA PEM file bytes when a relay is configured.
export proc relay_ca_sha256(config: ControllerConfig) -> Result[Bytes, Error] {
  guard let file = config.relay_ca_file else {
    return Err(xerr.XnetError.Invalid("relay is not configured"))
  }
  let path = fp"{file}"
  let _ = require_regular_file(path, "relay_ca_file")?
  let digest = hash.sha256(path)?
  let raw = digest.base64().base64_decode()?
  if raw.len() != 32 {
    return Err(xerr.XnetError.Invalid("relay CA digest is not 32 bytes"))
  }
  Ok(raw)
}

## Decoded relay admission key when a relay is configured.
export pure relay_key_bytes(config: ControllerConfig) -> Result[Bytes, Error] {
  guard let text = config.relay_key else {
    return Err(xerr.XnetError.Invalid("relay is not configured"))
  }
  id.key_from_text(text)
}
