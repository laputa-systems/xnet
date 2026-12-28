##! Controller config validation, JSON loading and trust-anchor construction.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.error as xerr
use control.config as configx
use fs
use hash
use json

proc base_config(root: Str, ca_path: Str) -> configx.ControllerConfig {
  configx.ControllerConfig(
    name: "ctrl", listen_host: "0.0.0.0", listen_port: 8443,
    advertise_address: "10.99.9.1", advertise_port: 8443,
    cert_chain: "/run/ctrl/chain.pem", key: "/run/ctrl/srv.key", ca_file: ca_path,
    state_db: f"{root}/registry.sqlite", lease_ms: 3600000,
    relay_name: null, relay_address: null, relay_port: null, relay_ca_file: null, relay_key: null,
  )
}

proc relay_config(root: Str, ca_path: Str, relay_ca_path: Str, relay_key: Str) -> configx.ControllerConfig {
  configx.ControllerConfig(
    name: "ctrl", listen_host: "0.0.0.0", listen_port: 8443,
    advertise_address: "10.99.9.1", advertise_port: 8443,
    cert_chain: "/run/ctrl/chain.pem", key: "/run/ctrl/srv.key", ca_file: ca_path,
    state_db: f"{root}/registry.sqlite", lease_ms: 3600000,
    relay_name: "relay-a", relay_address: "10.99.9.2", relay_port: 443,
    relay_ca_file: relay_ca_path, relay_key: relay_key,
  )
}

test validate_and_anchor_valid_config {
  let root = "/run/ctrl-config-test"
  let config = base_config(root, "/run/ctrl/ca.pem")
  assert configx.validate_config(config)? == config
  assert !configx.relay_enabled(config)
  let lower = configx.validate_config({...config, lease_ms: 1000})?
  assert lower.lease_ms == 1000
  let upper = configx.validate_config({...config, lease_ms: ctl.MAX_LEASE_MS})?
  assert upper.lease_ms == ctl.MAX_LEASE_MS
}

test read_config_and_anchor_use_ca_bytes { |ctx| {
  let ca_path = fp"{ctx.temp_root}/ca.pem"
  let ca_bytes = bytes.from_text("-----BEGIN CERTIFICATE-----\ntest-ca-bytes\n-----END CERTIFICATE-----\n")
  ca_path.write(ca_bytes)?
  let config_path = fp"{ctx.temp_root}/ctrl.json"
  let config = base_config(ctx.temp_root.display(), ca_path.display())
  config_path.write(json.encode(config)?)?
  config_path.chmod(0o600)
  let loaded = configx.read_config(config_path)?
  assert loaded.name == "ctrl" and loaded.listen_port == 8443
  assert loaded.lease_ms == 3600000 and loaded.relay_name == null
  let expected = hash.sha256(ca_bytes).base64().base64_decode()?
  assert expected.len() == 32
  let anchor = configx.anchor(loaded)?
  assert anchor.controller == "ctrl" and anchor.ca_sha256 == expected
  assert anchor.endpoint.address == "10.99.9.1" and anchor.endpoint.port == 8443
  assert anchor.endpoint.family == id.V4
  assert ctl.validate_trust_anchor(anchor) is Ok(_)

  let minimal_path = fp"{ctx.temp_root}/minimal.json"
  minimal_path.write("{\n  \"name\": \"ctrl\", \"listen_host\": \"127.0.0.1\", \"listen_port\": 9443,\n  \"advertise_address\": \"10.99.9.1\", \"advertise_port\": 9443,\n  \"cert_chain\": \"/run/ctrl/chain.pem\", \"key\": \"/run/ctrl/srv.key\",\n  \"ca_file\": \"" + ca_path.display() + "\", \"state_db\": \"/run/ctrl/registry.sqlite\",\n  \"lease_ms\": 60000\n}\n")?
  minimal_path.chmod(0o600)
  let minimal = configx.read_config(minimal_path)?
  assert minimal.listen_host == "127.0.0.1" and minimal.relay_name == null
  assert !configx.relay_enabled(minimal)
  assert configx.anchor(minimal)?.ca_sha256 == expected

  let missing_dir = fp"{ctx.temp_root}/missing-dir"
  missing_dir.mkdir()?
  let missing_ca = base_config(ctx.temp_root.display(), missing_dir.display())
  assert configx.anchor(missing_ca) is Err(_)
  let missing_path = base_config(ctx.temp_root.display(), f"{ctx.temp_root.display()}/does-not-exist.pem")
  assert configx.anchor(missing_path) is Err(_)

  let directory_config = fp"{ctx.temp_root}/config-dir"
  directory_config.mkdir()?
  assert configx.read_config(directory_config) is Err(_)
  assert configx.read_config(fp"{ctx.temp_root}/missing-config.json") is Err(_)
}}

test relay_config_all_or_none_and_anchor {
  let root = "/run/ctrl-config-test"
  let ca_path = "/run/ctrl/ca.pem"
  let relay_key_raw = bytes.from_ints([7 for _ in range(32)])?
  let relay_key = relay_key_raw.base64()
  let config = relay_config(root, ca_path, "/run/ctrl/relay-ca.pem", relay_key)
  assert configx.validate_config(config)? == config
  assert configx.relay_enabled(config)
  assert configx.relay_key_bytes(config)? == relay_key_raw
  let missing_name = configx.ControllerConfig(
    name: "ctrl", listen_host: "0.0.0.0", listen_port: 8443,
    advertise_address: "10.99.9.1", advertise_port: 8443,
    cert_chain: "/run/ctrl/chain.pem", key: "/run/ctrl/srv.key", ca_file: ca_path,
    state_db: f"{root}/registry.sqlite", lease_ms: 3600000,
    relay_name: null, relay_address: "10.99.9.2", relay_port: 443,
    relay_ca_file: "/run/ctrl/relay-ca.pem", relay_key: relay_key,
  )
  assert configx.validate_config(missing_name) is Err(_)
  assert configx.validate_config({...config, relay_name: "Relay-A"}) is Err(_)
  assert configx.validate_config({...config, relay_address: "127.0.0.1"}) is Err(_)
  assert configx.validate_config({...config, relay_port: 0}) is Err(_)
  assert configx.validate_config({...config, relay_ca_file: "relative/ca.pem"}) is Err(_)
  assert configx.validate_config({...config, relay_key: "not-base64"}) is Err(_)
  assert configx.validate_config({...config, relay_key: bytes.zero(31)?.base64()}) is Err(_)
  assert configx.relay_key_bytes(base_config(root, ca_path)) is Err(_)
}

test config_and_tls_files_require_owner_only_mode { |ctx| {
  let dir = fp"{ctx.temp_root}/perm"
  dir.mkdir()?
  dir.chmod(0o700)
  let ca_path = fp"{dir}/ca.pem"
  ca_path.write(bytes.from_text("ca-bytes")?)?
  let config = base_config(ctx.temp_root.display(), ca_path.display())
  let wide = fp"{dir}/wide.json"
  wide.write(json.encode(config)?)?
  wide.chmod(0o644)
  assert configx.read_config(wide) is Err(_)
  wide.chmod(0o640)
  assert configx.read_config(wide) is Err(_)
  wide.chmod(0o600)
  let loaded = configx.read_config(wide)?
  assert loaded.name == "ctrl"
  let link_config = fp"{dir}/link.json"
  link_config.symlink(to: wide)?
  assert configx.read_config(link_config) is Err(_)

  let key = fp"{dir}/srv.key"
  key.write("key-bytes")?
  key.chmod(0o600)
  assert configx.require_private_file(key, "key") is Ok(_)
  key.chmod(0o644)
  assert configx.require_private_file(key, "key") is Err(_)
  key.chmod(0o640)
  assert configx.require_private_file(key, "key") is Err(_)
  key.chmod(0o600)
  let link_key = fp"{dir}/link.key"
  link_key.symlink(to: key)?
  assert configx.require_private_file(link_key, "key") is Err(_)
  assert configx.require_private_file(dir, "key") is Err(_)
  assert configx.require_private_file(fp"{dir}/missing.key", "key") is Err(_)
  let empty = fp"{dir}/empty.key"
  empty.write("")?
  empty.chmod(0o600)
  assert configx.require_private_file(empty, "key") is Err(_)
}}

test invalid_config_fields_are_refused {
  let root = "/run/ctrl-config-test"
  let ca_path = "/run/ctrl/ca.pem"
  let config = base_config(root, ca_path)
  assert configx.validate_config({...config, name: "Ctrl"}) is Err(_)
  assert configx.validate_config({...config, name: "bad_name"}) is Err(_)
  assert configx.validate_config({...config, listen_host: "example.com"}) is Err(_)
  assert configx.validate_config({...config, listen_host: "010.0.0.1"}) is Err(_)
  assert configx.validate_config({...config, listen_port: 0}) is Err(_)
  assert configx.validate_config({...config, listen_port: 65536}) is Err(_)
  assert configx.validate_config({...config, advertise_address: "127.0.0.1"}) is Err(_)
  assert configx.validate_config({...config, advertise_address: "0.0.0.0"}) is Err(_)
  assert configx.validate_config({...config, advertise_address: "10.99.9"}) is Err(_)
  assert configx.validate_config({...config, advertise_port: 0}) is Err(_)
  assert configx.validate_config({...config, advertise_port: 65536}) is Err(_)
  assert configx.validate_config({...config, lease_ms: 999}) is Err(_)
  assert configx.validate_config({...config, lease_ms: ctl.MAX_LEASE_MS + 1}) is Err(_)
  assert configx.validate_config({...config, cert_chain: "chain.pem"}) is Err(_)
  assert configx.validate_config({...config, key: "/run/../srv.key"}) is Err(_)
  assert configx.validate_config({...config, ca_file: "/run//ca.pem"}) is Err(_)
  assert configx.validate_config({...config, state_db: "/run/ctrl/"}) is Err(_)
  let long_path = "/" + "a".repeat(210)?
  assert configx.validate_config({...config, ca_file: long_path}) is Err(_)
}
