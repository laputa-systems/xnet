##! Relay service config validation, file policy and live-clock binding expiry over TLS.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use json
use net
use relay.client as client
use relay.config as config
use relay.frames as frames
use relay.server as server
use time

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure grant(grant_key: Bytes, device: Str, seed: Int, issued_ms: Int, expires_ms: Int) -> Result[Bytes] {
  relay.issue_grant(grant_key, "relay-a", device, bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])?, issued_ms, expires_ms)
}

pure is_rejected(kind: wire.RelayKind) -> Bool { kind == .Rejected }

pure endpoints() -> Map[ctl.Endpoint] {
  {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: id.V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: id.V4),
  }
}

pure raw_config(grant_key: Bytes) -> config.RawConfig {
  config.RawConfig(
    relay: "relay-a",
    listen_host: "127.0.0.1",
    listen_port: 8443,
    cert_chain: "/etc/xnet/server.pem",
    key: "/etc/xnet/server.key",
    grant_key: grant_key.base64(),
    quota_capacity: 1000,
    quota_per_second: 1000,
    binding_ms: 1000,
    endpoints: {alpha: "192.0.2.10:51820", beta: "192.0.2.11:51821"},
    max_connections: 64,
    handshake_timeout_ms: 2000,
    idle_timeout_ms: 30000,
  )
}

pure encode_raw(raw: config.RawConfig) -> Result[Str, Error] {
  json.encode(raw)
}

pure with_files(parsed: config.RelayConfig, cert: Path, key_file: Path) -> config.RelayConfig {
  config.RelayConfig(
    relay: parsed.relay, listen_host: parsed.listen_host, listen_port: parsed.listen_port,
    cert_chain: cert, key_file: key_file, grant_key: parsed.grant_key,
    quota_capacity: parsed.quota_capacity, quota_per_second: parsed.quota_per_second,
    binding_ms: parsed.binding_ms, endpoints: parsed.endpoints,
    max_connections: parsed.max_connections, handshake_timeout_ms: parsed.handshake_timeout_ms,
    idle_timeout_ms: parsed.idle_timeout_ms,
  )
}

test config_validates_relay_settings_and_endpoints {
  let grant_key = key(1)?
  let base = raw_config(grant_key)
  let parsed = config.parse_config_text(encode_raw(base)?)?
  assert parsed.relay == "relay-a"
  assert parsed.listen_host == "127.0.0.1" and parsed.listen_port == 8443
  assert parsed.grant_key == grant_key
  assert parsed.quota_capacity == 1000 and parsed.quota_per_second == 1000
  assert parsed.binding_ms == 1000
  assert parsed.max_connections == 64
  assert parsed.handshake_timeout_ms == 2000
  assert parsed.idle_timeout_ms == 30000
  assert parsed.endpoints.get("alpha")?.address == "192.0.2.10"
  assert parsed.endpoints.get("beta")?.port == 51821
  assert config.parse_config_text(encode_raw(base)?)?.relay == "relay-a"

  let optional = config.RawConfig(
    relay: "relay-a", listen_host: "127.0.0.1", listen_port: 8443,
    cert_chain: "/etc/xnet/server.pem", key: "/etc/xnet/server.key",
    grant_key: grant_key.base64(), quota_capacity: 1000, quota_per_second: 1000,
    binding_ms: 1000, endpoints: {alpha: "192.0.2.10:51820"},
  )
  let defaults = config.parse_config_text(encode_raw(optional)?)?
  assert defaults.max_connections == config.DEFAULT_MAX_CONNECTIONS
  assert defaults.handshake_timeout_ms == config.DEFAULT_HANDSHAKE_TIMEOUT_MS
  assert defaults.idle_timeout_ms == config.DEFAULT_IDLE_TIMEOUT_MS

  var bad = base
  bad.relay = "Relay-A"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.relay = "a"
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)
  bad = base
  bad.relay = "relay-"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  bad = base
  bad.listen_host = "localhost"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.listen_host = "999.0.0.1"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.listen_host = "::1"
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)
  bad = base
  bad.listen_port = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.listen_port = 65536
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  bad = base
  bad.cert_chain = "etc/xnet/server.pem"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.cert_chain = "/etc/xnet/../server.pem"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.cert_chain = "/etc/xnet/server.pem "
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.key = "/etc/xnet/./server.key"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.key = "/"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  bad = base
  bad.grant_key = "not-base64!!"
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.grant_key = (bytes.zero(31)?).base64()
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.grant_key = (bytes.zero(33)?).base64()
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.grant_key = grant_key.hex()
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  bad = base
  bad.quota_capacity = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.quota_capacity = relay.MAX_QUOTA + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.quota_capacity = relay.MAX_QUOTA
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)
  bad = base
  bad.quota_per_second = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.quota_per_second = relay.MAX_QUOTA + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  bad = base
  bad.binding_ms = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.binding_ms = relay.MAX_BINDING_MS + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.binding_ms = relay.MAX_BINDING_MS
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)

  bad = base
  bad.max_connections = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.max_connections = relay.MAX_BINDINGS + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.max_connections = relay.MAX_BINDINGS
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)
  bad = base
  bad.handshake_timeout_ms = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.handshake_timeout_ms = config.MAX_HANDSHAKE_TIMEOUT_MS + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.handshake_timeout_ms = config.MAX_HANDSHAKE_TIMEOUT_MS
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)
  bad = base
  bad.idle_timeout_ms = 0
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.idle_timeout_ms = config.MAX_IDLE_TIMEOUT_MS + 1
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.idle_timeout_ms = config.MAX_IDLE_TIMEOUT_MS
  assert config.parse_config_text(encode_raw(bad)?) is Ok(_)

  bad = base
  bad.endpoints = {}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {Bad: "192.0.2.10:51820"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "127.0.0.1:51820"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "0.0.0.0:51820"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "224.0.0.1:51820"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.2.10:0"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.2.10:65536"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.2.10"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.2.10:51820:7"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.2.10:abc"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)
  bad = base
  bad.endpoints = {alpha: "192.0.02.10:51820"}
  assert config.parse_config_text(encode_raw(bad)?) is Err(_)

  assert config.parse_endpoint_text("192.0.2.10:51820") is Ok(_)
  assert config.parse_endpoint_text("127.0.0.1:51820") is Err(_)
  assert config.parse_endpoint_text("192.0.2.10:51820")?.family == id.V4
}

test tls_files_and_config_file_policy { |ctx| {
  let grant_key = key(2)?
  let parsed = config.parse_config_text(encode_raw(raw_config(grant_key)?)?)?
  let dir = fp"{ctx.temp_root}/relay-cfg"
  dir.mkdir()?
  dir.chmod(0o700)?
  let cert = fp"{dir}/server.pem"
  cert.write(p"tests/relay/fixtures/server.pem".read_text()?)?
  cert.chmod(0o644)?
  let key_file = fp"{dir}/server.key"
  key_file.write(p"tests/relay/fixtures/server.key".read_text()?)?
  key_file.chmod(0o600)?
  let ok = with_files(parsed, cert, key_file)
  assert config.check_tls_files(ok) is Ok(_)
  assert config.check_tls_files(with_files(parsed, p"tests/relay/fixtures/missing.pem", key_file)) is Err(_)
  assert config.check_tls_files(with_files(parsed, p"tests/relay/fixtures", key_file)) is Err(_)
  assert config.check_tls_files(with_files(parsed, cert, p"tests/relay/fixtures")) is Err(_)
  let wide_key = fp"{dir}/wide.key"
  wide_key.write(p"tests/relay/fixtures/server.key".read_text()?)?
  wide_key.chmod(0o644)?
  assert config.check_tls_files(with_files(parsed, cert, wide_key)) is Err(_)
  let group_key = fp"{dir}/group.key"
  group_key.write(p"tests/relay/fixtures/server.key".read_text()?)?
  group_key.chmod(0o640)?
  assert config.check_tls_files(with_files(parsed, cert, group_key)) is Err(_)
  assert config.load_config(p"tests/relay/fixtures/absent-relay.json") is Err(_)
  assert config.load_config(p"tests/relay/fixtures") is Err(_)

  let good_json = fp"{dir}/relay.json"
  let file_raw = config.RawConfig(
    relay: parsed.relay, listen_host: parsed.listen_host, listen_port: parsed.listen_port,
    cert_chain: cert.display(), key: key_file.display(), grant_key: parsed.grant_key.base64(),
    quota_capacity: parsed.quota_capacity, quota_per_second: parsed.quota_per_second,
    binding_ms: parsed.binding_ms, endpoints: {alpha: "192.0.2.10:51820"},
    max_connections: parsed.max_connections, handshake_timeout_ms: parsed.handshake_timeout_ms,
    idle_timeout_ms: parsed.idle_timeout_ms,
  )
  let text = json.encode(file_raw)?
  good_json.write(text, mode: 0o600)?
  let loaded = config.load_config(good_json)?
  assert loaded.relay == "relay-a" and loaded.max_connections == 64
  let wide_json = fp"{dir}/wide.json"
  wide_json.write(text, mode: 0o644)?
  wide_json.chmod(0o644)?
  assert config.load_config(wide_json) is Err(_)
  let link_json = fp"{dir}/link.json"
  link_json.symlink(to: good_json)?
  assert config.load_config(link_json) is Err(_)
  let big_json = fp"{dir}/big.json"
  big_json.write(bytes.zero(config.MAX_CONFIG_BYTES + 1)?)?
  big_json.chmod(0o600)?
  assert config.load_config(big_json) is Err(_)
  let empty_json = fp"{dir}/empty.json"
  empty_json.write("")?
  empty_json.chmod(0o600)?
  assert config.load_config(empty_json) is Err(_)
}}

test live_service_expires_bindings_over_tls {
  let grant_key = key(23)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  let release = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
    let _ = release.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let release_port = release.port
  let cfg = server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms: 0, capacity: 100000, per_second: 100000,
    queue_limit_bytes: 4096, endpoints: endpoints(),
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections: 2, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000,
    deadline_ms: 8000, binding_ms: 120,
  )
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, null, 2, 8000, false, false)?
      assert summary.accepted == 2 and summary.binds == 2 and summary.rejections == 1
      assert summary.forwarded_frames == 0 and summary.forwarded_bytes == 0
      f"server {summary.accepted}/{summary.binds}/{summary.rejections}/{summary.forwarded_frames}/{summary.forwarded_bytes}/{summary.backpressure}"
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let now_ms = time.now()
      let token = grant(grant_key, "beta", 2, now_ms, now_ms + 10000)?
      assert client.bind(conn, "beta", token, 3s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let now_ms = time.now()
      let token = grant(grant_key, "alpha", 1, now_ms, now_ms + 10000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let _ = time.sleep(300ms)?
      client.send_payload(conn, "alpha", "beta", bytes.from_text("after-expiry"), 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      let reason = frames.rejected_text(frame)?
      assert reason.find("expired") != null
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0] == "server 2/2/1/0/0/0"
  assert results[1] == "beta" and results[2] == "alpha"
}
