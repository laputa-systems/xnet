##! Bounded loopback TLS relay round-trip and goodput measurement.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use net
use relay.client as client
use relay.server as server
use relay.session as session
use time

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])
}

pure grant(grant_key: Bytes, device: Str, seed: Int) -> Result[Bytes] {
  relay.issue_grant(grant_key, "relay-a", device, nonce(seed)?, 1000, 5000)
}

pure endpoints() -> Map[ctl.Endpoint] {
  {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
  }
}

proc measure(payload_size: Int, iterations: Int) -> Result[Str, Error] {
  let grant_key = key(21)?
  let ca = p"tests/relay/fixtures/ca.pem"
  let listener = net.listen("127.0.0.1", 0)?
  let gate = net.listen("127.0.0.1", 0)?
  defer {
    let _ = listener.close()
    let _ = gate.close()
  }
  let port = listener.port
  let gate_port = gate.port
  let cfg = server.ServerConfig(
    key: grant_key, relay: "relay-a", now_ms: 2000, capacity: 100000000, per_second: 100000000,
    queue_limit_bytes: 1048576, endpoints: endpoints(),
    cert_chain: p"tests/relay/fixtures/server.pem",
    key_file: p"tests/relay/fixtures/server.key",
    connections: 2, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000, deadline_ms: 60000, binding_ms: relay.MAX_BINDING_MS,
  )
  let payload = bytes.from_ints([i % 251 for i in range(payload_size)])?
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      let summary = server.serve(listener, cfg)?
      assert summary.forwarded_frames == iterations * 2
      assert summary.forwarded_bytes == (payload_size + session.CHARGE_OVERHEAD) * iterations * 2
      assert summary.rejections == 0
      f"server frames={summary.forwarded_frames}"
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "beta", 2)?
      assert client.bind(conn, "beta", token, 5s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      for _turn in range(iterations) {
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "alpha" and got.to == "beta" and got.payload.len() == payload_size
        client.send_payload(conn, "beta", "alpha", got.payload, 5s)?
      }
      let _ = conn.close()
      "beta"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "alpha", 1)?
      assert client.bind(conn, "alpha", token, 5s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let started = time.monotonic()?
      for _turn in range(iterations) {
        client.send_payload(conn, "alpha", "beta", payload, 5s)?
        let got = client.recv_deliver(conn, 5s)?
        assert got.from == "beta" and got.to == "alpha" and got.payload == payload
      }
      let elapsed_ns = time.monotonic()? - started
      let _ = conn.close()
      let rtt_us = elapsed_ns / iterations / 1000
      let total_bytes = payload_size * iterations * 2
      let goodput_kib_s = total_bytes * 1000000000 / elapsed_ns / 1024
      f"rtt_us={rtt_us} goodput_kib_s={goodput_kib_s}"
    }
  }
  assert results[1] == "beta"
  Ok(f"payload={payload_size} iterations={iterations} {results[2]} {results[0]}")
}

proc main() {
  let small = measure(64, 500)?
  print $small
  let medium = measure(1024, 300)?
  print $medium
  let large = measure(8192, 100)?
  print $large
  let jumbo = measure(60000, 50)?
  print $jumbo
}
