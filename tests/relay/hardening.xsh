##! Relay server hardening: duplicate binding ownership, connection cap,
##! bounded handshakes, idle/unauthenticated timeouts and uniform bind denials.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use net
use relay.client as client
use relay.frames as frames
use relay.server as server
use time

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure grant(grant_key: Bytes, device: Str, seed: Int, issued_ms: Int, expires_ms: Int) -> Result[Bytes] {
  relay.issue_grant(grant_key, "relay-a", device, bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])?, issued_ms, expires_ms)
}

pure bind_kind() -> wire.RelayKind { .Bind }

pure is_rejected(kind: wire.RelayKind) -> Bool { kind == .Rejected }

pure endpoints() -> Map[ctl.Endpoint] {
  {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: id.V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: id.V4),
  }
}

pure make_config(grant_key: Bytes, max_connections: Int, handshake_timeout_ms: Int, idle_timeout_ms: Int) -> server.ServerConfig {
  server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms: 0, capacity: 100000, per_second: 100000,
    queue_limit_bytes: 4096, endpoints: endpoints(),
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections: 1, max_connections:, handshake_timeout_ms:, idle_timeout_ms:,
    deadline_ms: 12000, binding_ms: relay.MAX_BINDING_MS,
  )
}

test duplicate_bind_is_rejected_and_owner_keeps_binding { |ctx| {
  let grant_key = key(31)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let stop_file = fp"{ctx.temp_root}/dup.stop"
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 8, 500, 10000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, stop_file, 0, 10000, false, false)?
      f"server accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections} frames={summary.forwarded_frames}"
    } else {
      let alpha = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let beta = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let dup = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let now_ms = time.now()
      assert client.bind(alpha, "alpha", grant(grant_key, "alpha", 1, now_ms, now_ms + 10000)?, 3s)? == "alpha"
      assert client.bind(beta, "beta", grant(grant_key, "beta", 2, now_ms, now_ms + 10000)?, 3s)? == "beta"
      client.send_frame(dup, bind_kind(), "alpha", null, grant(grant_key, "alpha", 3, now_ms, now_ms + 10000)?, 3s)?
      let frame = client.recv_frame(dup, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay bind rejected"
      let _ = dup.close()
      let _ = time.sleep(50ms)?
      client.send_payload(alpha, "alpha", "beta", bytes.from_text("still-owner"), 3s)?
      let got = client.recv_deliver(beta, 3s)?
      assert got.from == "alpha" and got.to == "beta" and got.payload == bytes.from_text("still-owner")
      let _ = alpha.close()
      let _ = beta.close()
      stop_file.write("stop")?
      "clients"
    }
  }
  assert results[1] == "clients"
  assert results[0] == "server accepted=3 binds=2 rejections=1 frames=1"
}}

test connection_cap_sheds_excess_connections { |ctx| {
  let grant_key = key(32)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let stop_file = fp"{ctx.temp_root}/cap.stop"
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 1, 500, 10000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, stop_file, 0, 10000, false, false)?
      f"server accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections}"
    } else {
      let first = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let now_ms = time.now()
      assert client.bind(first, "alpha", grant(grant_key, "alpha", 1, now_ms, now_ms + 10000)?, 3s)? == "alpha"
      let second = client.connect_tls("127.0.0.1", port, "localhost", ca, 1s)
      assert second is Err(_)
      client.keepalive(first, "alpha", 3s)?
      let _ = first.close()
      stop_file.write("stop")?
      "clients"
    }
  }
  assert results[1] == "clients"
  assert results[0] == "server accepted=2 binds=1 rejections=1"
}}

test stalled_handshake_does_not_block_other_clients { |ctx| {
  let grant_key = key(33)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let stop_file = fp"{ctx.temp_root}/stall.stop"
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 8, 5000, 120000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, stop_file, 0, 10000, false, false)?
      f"server accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections} frames={summary.forwarded_frames}"
    } else {
      let stalled = net.connect("127.0.0.1", port, timeout: 2s)?
      let _ = time.sleep(120ms)?
      let alpha = client.connect_tls("127.0.0.1", port, "localhost", ca, 2s)?
      let beta = client.connect_tls("127.0.0.1", port, "localhost", ca, 2s)?
      let now_ms = time.now()
      assert client.bind(alpha, "alpha", grant(grant_key, "alpha", 1, now_ms, now_ms + 10000)?, 2s)? == "alpha"
      assert client.bind(beta, "beta", grant(grant_key, "beta", 2, now_ms, now_ms + 10000)?, 2s)? == "beta"
      client.send_payload(alpha, "alpha", "beta", bytes.from_text("not-blocked"), 2s)?
      let got = client.recv_deliver(beta, 2s)?
      assert got.from == "alpha" and got.to == "beta"
      let _ = stalled.close()
      let _ = alpha.close()
      let _ = beta.close()
      stop_file.write("stop")?
      "clients"
    }
  }
  assert results[1] == "clients"
  assert results[0] == "server accepted=3 binds=2 rejections=1 frames=1"
}}

test unauthenticated_and_idle_connections_time_out { |ctx| {
  let grant_key = key(34)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let stop_file = fp"{ctx.temp_root}/idle.stop"
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 8, 150, 150)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, stop_file, 0, 12000, false, false)?
      f"server accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections}"
    } else {
      let silent = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let _ = time.sleep(1200ms)?
      let now_ms = time.now()
      let bind_outcome = try { client.bind(silent, "alpha", grant(grant_key, "alpha", 1, now_ms, now_ms + 10000)?, 1s)? }
      assert bind_outcome is Err(_)
      let _ = silent.close()
      let idle = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      assert client.bind(idle, "beta", grant(grant_key, "beta", 2, now_ms, now_ms + 10000)?, 3s)? == "beta"
      let _ = time.sleep(1200ms)?
      let _ = try { client.keepalive(idle, "beta", 500ms) }
      let recv_outcome = try { client.recv_frame(idle, 500ms)? }
      match recv_outcome {
        Ok(_) => fail "idle bound connection stayed open"
        Err(_) => ()
      }
      let _ = idle.close()
      stop_file.write("stop")?
      "clients"
    }
  }
  assert results[1] == "clients"
  assert results[0] == "server accepted=2 binds=1 rejections=0"
}}

test bind_denials_use_one_uniform_text { |ctx| {
  let grant_key = key(35)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let stop_file = fp"{ctx.temp_root}/uniform.stop"
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 8, 500, 10000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let summary = server.serve_live(listener, cfg, stop_file, 0, 10000, false, false)?
      f"server accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections}"
    } else {
      let now_ms = time.now()
      let ghost = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      client.send_frame(ghost, bind_kind(), "ghost", null, grant(grant_key, "ghost", 1, now_ms, now_ms + 10000)?, 3s)?
      let ghost_frame = client.recv_frame(ghost, 3s)?
      assert is_rejected(ghost_frame.kind)
      let ghost_reason = frames.rejected_text(ghost_frame)?
      let _ = ghost.close()
      let tampered = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 2, now_ms, now_ms + 10000)?
      let last = token.byte_at(token.len() - 1) ?? 0
      let bad_token = bytes.concat([token.slice(0, token.len() - 1), bytes.from_ints([(last + 1) % 256])?])
      client.send_frame(tampered, bind_kind(), "alpha", null, bad_token, 3s)?
      let tampered_frame = client.recv_frame(tampered, 3s)?
      assert is_rejected(tampered_frame.kind)
      let tampered_reason = frames.rejected_text(tampered_frame)?
      let _ = tampered.close()
      assert ghost_reason == "relay bind rejected"
      assert tampered_reason == ghost_reason
      stop_file.write("stop")?
      "clients"
    }
  }
  assert results[1] == "clients"
  assert results[0] == "server accepted=2 binds=0 rejections=2"
}}
