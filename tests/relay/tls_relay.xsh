##! Relay over real loopback TLS: opaque round trip, admission, bounds, quota and backpressure.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use net
use relay.client as client
use relay.frames as frames
use relay.server as server

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure endpoint(port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address: "127.0.0.1", port:, family: .V4)
}

pure make_config(grant_key: Bytes, now_ms: Int, connections: Int, queue_limit_bytes: Int, capacity: Int, per_second: Int) -> server.ServerConfig {
  server.ServerConfig(
    key: grant_key, now_ms:, capacity:, per_second:, queue_limit_bytes:,
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections:, handshake_timeout: 3s, deadline_ms: 8000,
  )
}

pure bind_kind() -> wire.RelayKind { .Bind }
pure send_kind() -> wire.RelayKind { .Send }
pure keepalive_kind() -> wire.RelayKind { .Keepalive }
pure rejected_kind(kind: wire.RelayKind) -> Bool { kind == .Rejected }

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
      serve_expect(listener, cfg, 2, 0, 2, payload1.len() + payload2.len(), 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "beta", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40001), 3s)?
      assert ack.device == "beta" and ack.expires_ms == 5000
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let got = client.recv_deliver(conn, 3s)?
      assert got.peer == "alpha" and got.payload == payload1
      client.send_payload(conn, "alpha", payload2, 3s)?
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40002), 3s)?
      assert ack.device == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "beta", payload1, 3s)?
      let got = client.recv_deliver(conn, 3s)?
      assert got.peer == "beta" and got.payload == payload2
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/0/2/")
  assert results[1] == "beta" and results[2] == "alpha"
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
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let tampered = bytes.concat([token.slice(0, 10), bytes.from_ints([98])?, token.slice(11)])
      let body = frames.encode_bind(tampered, endpoint(40001))?
      client.send_frame(conn, bind_kind(), body, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      assert frames.decode_rejected(frame.payload)? == "relay grant signature does not verify"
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
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let body = frames.encode_bind(token, endpoint(40001))?
      client.send_frame(conn, bind_kind(), body, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      let reason = frames.decode_rejected(frame.payload)?
      assert reason.find("expire") != null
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
      let body = frames.encode_send("beta", bytes.from_text("unbound"))?
      client.send_frame(conn, send_kind(), body, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      assert frames.decode_rejected(frame.payload)? == "sender has no relay binding"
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
      client.send_raw(conn, bytes.pack_be(wire.RELAY_BYTES + 2, 4)?, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      assert frames.decode_rejected(frame.payload)? == "relay frame exceeds RELAY_BYTES"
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
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40001), 3s)?
      assert ack.device == "alpha"
      let keepalive = wire.encode_relay(keepalive_kind(), frames.keepalive()?)?
      let garbage = bytes.from_ints([0, 0, 0, 0])?
      client.send_raw(conn, bytes.concat([keepalive, garbage]), 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      assert frames.decode_rejected(frame.payload)? == "relay frame declares an empty body"
      let _ = conn.close()
      "rejected"
    }
  }
  assert results[0].starts_with("server 1/1/1/0/0/0")
  assert results[1] == "rejected"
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
      serve_expect(listener, cfg, 2, 1, 1, 80, 0)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "beta", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40001), 3s)?
      assert ack.device == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let got = client.recv_deliver(conn, 3s)?
      assert got.peer == "alpha" and got.payload == payload1
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40002), 3s)?
      assert ack.device == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "beta", payload1, 3s)?
      client.send_payload(conn, "beta", payload2, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      let reason = frames.decode_rejected(frame.payload)?
      assert reason.find("quota") != null
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/1/1/80/0")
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
      serve_expect(listener, cfg, 2, 1, 0, 0, 1)
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "beta", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40001), 3s)?
      assert ack.device == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      let _ = gate_conn.close()
      let release_conn = release.accept(timeout: 3s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 3s)?
      let token = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
      let ack = client.bind(conn, token, endpoint(40002), 3s)?
      assert ack.device == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      client.send_payload(conn, "beta", payload, 3s)?
      let frame = client.recv_frame(conn, 3s)?
      assert rejected_kind(frame.kind)
      assert frames.decode_rejected(frame.payload)? == "relay outbound queue is full"
      let release_conn = net.connect("127.0.0.1", release_port, timeout: 2s)?
      let _ = release_conn.close()
      let _ = conn.close()
      "alpha"
    }
  }
  assert results[0].starts_with("server 2/2/1/0/0/1")
  assert results[1] == "beta" and results[2] == "alpha"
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
