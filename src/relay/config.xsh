##! Relay service configuration: JSON parsing, bounds and file checks.
##!
##! The relay config names the relay identity, bind address, TLS files, shared
##! grant key, quota policy, binding lifetime cap and the synthetic endpoint
##! metadata bound per device. All names, ports, paths, keys, quotas and
##! endpoints are validated before the listener opens.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.relay as relay
use fs
use json

## Raw JSON document shape read from the relay config file.
export type RawConfig = {
  relay: Str,
  listen_host: Str,
  listen_port: Int,
  cert_chain: Str,
  key: Str,
  grant_key: Str,
  quota_capacity: Int,
  quota_per_second: Int,
  binding_ms: Int,
  endpoints: Map[Str],
}

## Validated relay service configuration.
export type RelayConfig = {
  relay: Str,
  listen_host: Str,
  listen_port: Int,
  cert_chain: Path,
  key_file: Path,
  grant_key: Bytes,
  quota_capacity: Int,
  quota_per_second: Int,
  binding_ms: Int,
  endpoints: Map[ctl.Endpoint],
}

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

## Parses a canonical `host:port` IPv4 unicast endpoint.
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
  if !id.endpoint_ok(host, port, .V4) {
    return Err(xerr.XnetError.Invalid(f"endpoint {text} is not a unicast IPv4 endpoint"))
  }
  Ok(ctl.Endpoint(address: host, port:, family: .V4))
}

## Validates one parsed relay configuration document.
export pure validate_raw(raw: RawConfig) -> Result[RelayConfig, Error] {
  if !id.name_ok(raw.relay) { return Err(xerr.XnetError.Invalid(f"invalid relay name {raw.relay}")) }
  if !id.ipv4_ok(raw.listen_host) and !id.ipv6_ok(raw.listen_host) {
    return Err(xerr.XnetError.Invalid(f"invalid listen host {raw.listen_host}"))
  }
  if !id.port_ok(raw.listen_port) {
    return Err(xerr.XnetError.Invalid(f"invalid listen port {raw.listen_port}"))
  }
  if !safe_absolute_path(raw.cert_chain) {
    return Err(xerr.XnetError.Invalid(f"cert_chain path {raw.cert_chain} is not a safe absolute path"))
  }
  if !safe_absolute_path(raw.key) {
    return Err(xerr.XnetError.Invalid(f"key path {raw.key} is not a safe absolute path"))
  }
  let grant_key = id.key_from_text(raw.grant_key)?
  if raw.quota_capacity < 1 { return Err(xerr.XnetError.Invalid("relay quota capacity must be positive")) }
  if raw.quota_capacity > relay.MAX_QUOTA {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_QUOTA, received: raw.quota_capacity))
  }
  if raw.quota_per_second < 1 { return Err(xerr.XnetError.Invalid("relay quota rate must be positive")) }
  if raw.quota_per_second > relay.MAX_QUOTA {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_QUOTA, received: raw.quota_per_second))
  }
  if raw.binding_ms < 1 { return Err(xerr.XnetError.Invalid("relay binding lifetime must be positive")) }
  if raw.binding_ms > relay.MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_BINDING_MS, received: raw.binding_ms))
  }
  if raw.endpoints.len() == 0 { return Err(xerr.XnetError.Invalid("relay needs at least one device endpoint")) }
  if raw.endpoints.len() > relay.MAX_BINDINGS {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_BINDINGS, received: raw.endpoints.len()))
  }
  var endpoints: Map[ctl.Endpoint] = {}
  for {key: device, value: text} in raw.endpoints {
    if !id.name_ok(device) { return Err(xerr.XnetError.Invalid(f"invalid endpoint device {device}")) }
    let endpoint = parse_endpoint_text(text)?
    endpoints[device] = endpoint
  }
  Ok(RelayConfig(
    relay: raw.relay,
    listen_host: raw.listen_host,
    listen_port: raw.listen_port,
    cert_chain: fp"{raw.cert_chain}",
    key_file: fp"{raw.key}",
    grant_key:,
    quota_capacity: raw.quota_capacity,
    quota_per_second: raw.quota_per_second,
    binding_ms: raw.binding_ms,
    endpoints:,
  ))
}

## Parses and validates a relay config JSON document.
export pure parse_config_text(text: Str) -> Result[RelayConfig, Error] {
  let raw = json.decode(text)?.require(RawConfig)?
  validate_raw(raw)
}

## Requires both TLS paths to be regular non-symlink files.
export proc check_tls_files(config: RelayConfig) -> Result[Unit, Error] {
  let cert = config.cert_chain.metadata()?
  if cert.kind != "file" { return Err(xerr.XnetError.Invalid(f"cert_chain {config.cert_chain} is a {cert.kind}, not a regular file")) }
  let key = config.key_file.metadata()?
  if key.kind != "file" { return Err(xerr.XnetError.Invalid(f"key {config.key_file} is a {key.kind}, not a regular file")) }
  Ok(())
}

## Reads a relay config file, parses it and checks the TLS files.
export proc load_config(path: Path) -> Result[RelayConfig, Error] {
  let meta = path.metadata()?
  if meta.kind != "file" { return Err(xerr.XnetError.Invalid(f"config {path} is a {meta.kind}, not a regular file")) }
  let text = path.read_text()?
  let config = parse_config_text(text)?
  let _ = check_tls_files(config)?
  Ok(config)
}
