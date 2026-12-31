##! Relay over real loopback TLS: opaque round trip, admission, bounds, quota and backpressure.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use net
use relay.client as client
use relay.frames as frames
use relay.queue as queue
use relay.session as session
use relay.server as server
use time

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])
}

pure grant(grant_key: Bytes, device: Str, seed: Int, issued_ms: Int, expires_ms: Int) -> Result[Bytes] {
  relay.issue_grant(grant_key, "relay-a", device, nonce(seed)?, issued_ms, expires_ms)
}

pure endpoints() -> Map[ctl.Endpoint] {
  {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
  }
}

pure make_config(grant_key: Bytes, now_ms: Int, connections: Int, queue_limit_bytes: Int, capacity: Int, per_second: Int) -> server.ServerConfig {
  server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms:, capacity:, per_second:, queue_limit_bytes:,
    endpoints: endpoints(),
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections:, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000, deadline_ms: 8000, binding_ms: relay.MAX_BINDING_MS,
  )
}

pure bind_kind() -> wire.RelayKind { .Bind }
pure send_kind() -> wire.RelayKind { .Send }
pure is_rejected(kind: wire.RelayKind) -> Bool { kind == .Rejected }

proc serve_expect(listener: TcpListener, cfg: server.ServerConfig, binds: Int, rejections: Int, frames_forwarded: Int, bytes_forwarded: Int, backpressure: Int) -> Str {
  let summary = server.serve(listener, cfg)?
  assert summary.accepted == cfg.connections
  assert summary.binds == binds
  assert summary.rejections == rejections
  assert summary.forwarded_frames == frames_forwarded
  assert summary.forwarded_bytes == bytes_forwarded
  assert summary.backpressure == backpressure
  f"server {summary.accepted}/{summary.binds}/{summary.rejections}/{summary.forwarded_frames}/{summary.forwarded_bytes}/{summary.backpressure}"
}

test tls_relay_round_trips_opaque_payloads {
  let grant_key = key(7)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let cfg = make_config(grant_key, 2000, 2, 4096, 100000, 100000)
  let payload1 = bytes.concat([bytes.from_text("OPAQUE-A-TO-B"), bytes.from_ints([0, 255, 1, 254])?])
  let payload2 = bytes.concat([bytes.from_ints([9, 8, 7])?, bytes.from_text("OPAQUE-B-TO-A")])
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 0, 2, payload1.len() + payload2.len() + 2 * session.CHARGE_OVERHEAD, 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      let device = client.bind(conn, "beta", token, 3s)?
      assert device == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let got = client.recv_deliver(conn, 3s)?
      assert got.from == "alpha" and got.to == "beta" and got.payload == payload1
      client.send_payload(conn, "beta", "alpha", payload2, 3s)?
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      let device = client.bind(conn, "alpha", token, 3s)?
      assert device == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "alpha", "beta", payload1, 3s)?
      let got = client.recv_deliver(conn, 3s)?
      assert got.from == "beta" and got.to == "alpha" and got.payload == payload2
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/0/2/")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_keepalive_is_accepted_for_bound_device {
  let grant_key = key(16)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 1, 0, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      client.keepalive(conn, "alpha", 3s)?
      let _ = conn.close()
      "kept"
    }
  }
  assert results[0].starts_with("server 1/1/0/0/0/0")
  assert results[1] == "kept"
}

test tls_relay_rejects_tampered_grant {
  let grant_key = key(8)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 0, 1, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      let last = token.byte_at(token.len() - 1) ?? 0
      let tampered = bytes.concat([token.slice(0, token.len() - 1), bytes.from_ints([(last + 1) % 256])?])
      client.send_frame(conn, bind_kind(), "alpha", null, tampered, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay bind rejected"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/0/1/0/0/0")
  assert results[1] == "rejected"
}

test tls_relay_rejects_expired_grant {
  let grant_key = key(9)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 5000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 0, 1, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      client.send_frame(conn, bind_kind(), "alpha", null, token, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      let reason = frames.rejected_text(frame)?
      assert reason == "relay bind rejected"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/0/1/0/0/0")
  assert results[1] == "rejected"
}

test tls_relay_rejects_unbound_sender {
  let grant_key = key(10)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 0, 1, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      client.send_frame(conn, send_kind(), "alpha", "beta", bytes.from_text("unbound"), 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "sender has no relay binding"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/0/1/0/0/0")
  assert results[1] == "rejected"
}

test tls_relay_rejects_oversized_declared_frame {
  let grant_key = key(11)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 0, 1, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      client.send_raw(conn, bytes.pack_be(2 * id.NAME_BYTES + wire.RELAY_BYTES + 4, 4)?, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay frame exceeds RELAY_BYTES"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/0/1/0/0/0")
  assert results[1] == "rejected"
}

test tls_relay_rejects_trailing_bytes {
  let grant_key = key(12)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 1, 1, 0, 0, 0)
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let keepalive = frames.keepalive_frame("alpha")?
      let garbage = bytes.from_ints([0, 0, 0, 0])?
      client.send_raw(conn, bytes.concat([keepalive, garbage]), 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay frame declares an empty body"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/1/1/0/0/0")
  assert results[1] == "rejected"
}

test tls_relay_rejects_reused_grant {
  let grant_key = key(17)?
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
  let cfg = make_config(grant_key, 2000, 2, 4096, 100000, 100000)
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 1, 1, 0, 0, 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "first"
    } else {
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      client.send_frame(conn, bind_kind(), "alpha", null, token, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay bind rejected"
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "second"
    }
  }
  assert results[0].starts_with("server 2/1/1/0/0/0")
  assert results[1] == "first" and results[2] == "second"
}

test tls_relay_enforces_quota {
  let grant_key = key(13)?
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
  let cfg = make_config(grant_key, 2000, 2, 4096, 100, 1)
  let payload1 = bytes.zero(80)?
  let payload2 = bytes.zero(30)?
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 1, 1, 80 + session.CHARGE_OVERHEAD, 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 3s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let got = client.recv_deliver(conn, 3s)?
      assert got.from == "alpha" and got.to == "beta" and got.payload == payload1
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "alpha", "beta", payload1, 3s)?
      client.send_payload(conn, "alpha", "beta", payload2, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      let reason = frames.rejected_text(frame)?
      assert reason.find("quota") != null
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/1/1/96/0")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_enforces_backpressure {
  let grant_key = key(14)?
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
  let cfg = make_config(grant_key, 2000, 2, 128, 100000, 100000)
  let payload = bytes.zero(200)?
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 1, 0, 216, 1)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 3s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "alpha", "beta", payload, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "relay outbound queue is full"
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/1/0/216/1")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_backpressure_drops_consume_quota {
  let grant_key = key(19)?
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
  let cfg = make_config(grant_key, 2000, 2, 128, 1000, 1)
  let payload = bytes.zero(200)?
  let charged = payload.len() + session.CHARGE_OVERHEAD
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 5, 0, charged * 4, 4)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 3s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(4) {
        client.send_payload(conn, "alpha", "beta", payload, 3s)?
        let dropped = client.recv_frame(conn, 3s)?
        assert is_rejected(dropped.kind)
        assert frames.rejected_text(dropped)? == "relay outbound queue is full"
      }
      client.send_payload(conn, "alpha", "beta", payload, 3s)?
      let refused = client.recv_frame(conn, 3s)?
      assert is_rejected(refused.kind)
      let reason = frames.rejected_text(refused)?
      assert reason.find("quota") != null
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/5/0/864/4")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_destination_missing_keeps_sender_bound {
  let grant_key = key(20)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  let bound = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
    let _ = bound.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let bound_port = bound.port
  let cfg = make_config(grant_key, 2000, 2, 4096, 100000, 100000)
  let before = bytes.from_text("before-peer-binds")
  let payload = bytes.from_text("after-peer-binds")
  let reply = bytes.from_text("peer-bound")
  let charged = payload.len() + reply.len() + 2 * session.CHARGE_OVERHEAD
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 1, 2, charged, 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 3s)? == "alpha"
      client.send_payload(conn, "alpha", "beta", before, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert is_rejected(frame.kind)
      assert frames.rejected_text(frame)? == "destination has no relay binding"
      client.keepalive(conn, "alpha", 3s)?
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let bound_conn = bound.accept(timeout: 3s)?
      let _ = bound_conn.close()
      client.send_payload(conn, "alpha", "beta", payload, 3s)?
      let got = client.recv_deliver(conn, 3s)?
      assert got.from == "beta" and got.to == "alpha" and got.payload == reply
      let _ = conn.close()
      "alpha"
    } else {
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 3s)? == "beta"
      let bound_conn = net.connect("127.0.0.1", bound_port, timeout: 2s)?
      let _ = bound_conn.close()
      let got = client.recv_deliver(conn, 3s)?
      assert got.from == "alpha" and got.to == "beta" and got.payload == payload
      client.send_payload(conn, "beta", "alpha", reply, 3s)?
      let _ = conn.close()
      "beta"
    }
  }
  assert results[0].starts_with("server 2/2/1/2/")
  assert results[1] == "alpha" and results[2] == "beta"
}

test tls_relay_rejects_endpoint_outside_bound {
  let grant_key = key(18)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let endpoints_map: Map[ctl.Endpoint] = {alpha: ctl.Endpoint(address: "127.0.0.1", port: 51820, family: .V4)}
  let cfg = server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms: 2000, capacity: 100000, per_second: 100000,
    queue_limit_bytes: 4096, endpoints: endpoints_map,
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections: 1, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000, deadline_ms: 5000, binding_ms: relay.MAX_BINDING_MS,
  )
  let outcome = server.serve(listener, cfg)
  assert outcome is Err(_)
}

test tls_relay_requires_verified_server_certificate {
  let grant_key = key(15)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let port = listener.port
  let cfg = make_config(grant_key, 2000, 1, 4096, 100000, 100000)
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 0, 1, 0, 0, 0)
    } else {
      let outcome = client.connect_tls("127.0.0.1", port, "wrong.invalid", ca, 2s)
      assert outcome is Err(_)
      "refused"
    }
  }
  assert results[0].starts_with("server 1/0/1/0/0/0")
  assert results[1] == "refused"
}

test tls_relay_burst_drains_under_default_bound {
  let grant_key = key(20)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let count = 1600
  let payload_size = 1200
  let payload = bytes.from_ints([i % 251 for i in range(payload_size)])?
  let cfg = make_config(grant_key, 2000, 2, queue.DEFAULT_LIMIT_BYTES, 100000000, 100000000)
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 0, count, count * (payload_size + session.CHARGE_OVERHEAD), 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 5s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(count) {
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "alpha" and got.to == "beta" and got.payload.len() == payload_size
      }
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 5s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(count) {
        client.send_payload(conn, "alpha", "beta", payload, 5s)?
      }
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/0/1600/")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_paced_bench_burst_delivers_under_bench_quota {
  let grant_key = key(25)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let count = 2000
  let payload_size = 1200
  let payload = bytes.from_ints([i % 251 for i in range(payload_size)])?
  # Bench-shaped relay configuration (tests/netns/n3.sh n3-bench): quota far
  # above the ~2.55 MB charged burst, paced 20 frames per 1 ms like net_bench.
  let cfg = make_config(grant_key, 2000, 2, queue.DEFAULT_LIMIT_BYTES, 100000000, 100000000)
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      serve_expect(listener, cfg, 2, 0, count, count * (payload_size + session.CHARGE_OVERHEAD), 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 5s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(count) {
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "alpha" and got.to == "beta" and got.payload.len() == payload_size
      }
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 5s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      for index in range(count) {
        client.send_payload(conn, "alpha", "beta", payload, 5s)?
        if (index + 1) % 20 == 0 {
          let _ = time.sleep(time.millis(1))?
        }
      }
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/0/2000/")
  assert results[1] == "beta" and results[2] == "alpha"
}

test tls_relay_two_connections_drain_independently { |ctx| {
  let grant_key = key(24)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate_beta = net.listen("127.0.0.1", 0)?
  let gate_delta = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate_beta.close()
    let _ = gate_delta.close()
  }
  let port = listener.port
  let beta_gate_port = gate_beta.port
  let delta_gate_port = gate_delta.port
  let done_file = fp"{ctx.temp_root}/n6-delta-burst.done"
  let endpoints_map: Map[ctl.Endpoint] = {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
    gamma: ctl.Endpoint(address: "192.0.2.12", port: 51822, family: .V4),
    delta: ctl.Endpoint(address: "192.0.2.13", port: 51823, family: .V4),
  }
  let cfg = server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms: 2000, capacity: 100000000, per_second: 100000000,
    queue_limit_bytes: queue.DEFAULT_LIMIT_BYTES, endpoints: endpoints_map,
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections: 4, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000,
    deadline_ms: 8000, binding_ms: relay.MAX_BINDING_MS,
  )
  let payload = bytes.from_ints([i % 251 for i in range(1200)])?
  let alpha_count = 700
  let gamma_count = 40
  let results = [0, 1, 2, 3, 4] |> par-map(jobs: 5) { |slot|
    if slot == 0 {
      let summary = server.serve(listener, cfg)?
      assert summary.forwarded_frames == alpha_count + gamma_count
      assert summary.backpressure == 0 and summary.rejections == 0
      f"server {summary.accepted}/{summary.binds}/{summary.rejections}/{summary.forwarded_frames}/{summary.backpressure}"
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "beta", 2, 1000, 5000)?
      assert client.bind(conn, "beta", token, 5s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", beta_gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      var waited = false
      var polls = 0
      while !waited and polls < 400 {
        let kind = done_file.kind()
        match kind {
          Ok(found) => {
            if found != null {
              waited = true
            } else {
              polls += 1
              let _ = time.sleep(time.millis(5))?
            }
          }
          Err(_) => {
            polls += 1
            let _ = time.sleep(time.millis(5))?
          }
        }
      }
      for _ in range(alpha_count) {
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "alpha" and got.to == "beta" and got.payload.len() == 1200
      }
      let _ = conn.close()
      f"beta waited={waited}"
    } else if slot == 2 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "delta", 4, 1000, 5000)?
      assert client.bind(conn, "delta", token, 5s)? == "delta"
      let gate_conn = net.connect("127.0.0.1", delta_gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(gamma_count) {
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "gamma" and got.to == "delta" and got.payload.len() == 1200
      }
      done_file.write("done")?
      let _ = conn.close()
      "delta"
    } else if slot == 3 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "alpha", 1, 1000, 5000)?
      assert client.bind(conn, "alpha", token, 5s)? == "alpha"
      let gate_conn = gate_beta.accept(timeout: 3s)?
      let _ = gate_conn.close()
      for _ in range(alpha_count) {
        client.send_payload(conn, "alpha", "beta", payload, 5s)?
      }
      let _ = conn.close()
      f"alpha sent={alpha_count}"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "gamma", 3, 1000, 5000)?
      assert client.bind(conn, "gamma", token, 5s)? == "gamma"
      let gate_conn = gate_delta.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let _ = time.sleep(time.millis(50))?
      for _ in range(gamma_count) {
        client.send_payload(conn, "gamma", "delta", payload, 5s)?
      }
      let _ = conn.close()
      f"gamma sent={gamma_count}"
    }
  }
  assert results[0] == "server 4/4/0/740/0"
  assert results[1] == "beta waited=true"
  assert results[2] == "delta"
  assert results[3] == "alpha sent=700" and results[4] == "gamma sent=40"
}}
