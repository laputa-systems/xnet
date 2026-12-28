##! Exploratory TLS relay queue/backpressure probe for N5-E-BENCH-001.
##!
##! Runs a loopback TLS relay in-process and measures how many 1200-byte
##! payloads arrive when one bound connection bursts unpaced or paced sends
##! to another, recording the relay's own backpressure counter. It attributes
##! the sink-delivery shortfall to the bounded outbound queue instead of
##! inferring it. Dev-only diagnostic; not a qualification claim.
##!
##! Usage: xsh dev/n5/bench/relay_queue_probe.xsh [REPO_ROOT]

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use net
use relay.client as client
use relay.queue as queue
use relay.server as server
use time

pure key(n: Int) -> Result[Bytes, Error] {
  bytes.from_ints([n for _ in range(32)])
}

pure nonce(seed: Int) -> Result[Bytes, Error] {
  bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])
}

pure grant(grant_key: Bytes, device: Str, seed: Int) -> Result[Bytes, Error] {
  relay.issue_grant(grant_key, "relay-a", device, nonce(seed)?, 1000, 5000)
}

pure endpoints() -> Map[ctl.Endpoint] {
  {
    alpha: ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4),
    beta: ctl.Endpoint(address: "192.0.2.11", port: 51821, family: .V4),
  }
}

proc run_probe(
  root: Str,
  label: Str,
  payload_size: Int,
  count: Int,
  pace_batch: Int,
  pace_ms: Int,
  seed: Int,
) -> Result[Unit, Error] {
  let grant_key = key(21)?
  let ca = fp"{root}/tests/relay/fixtures/ca.pem"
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
    queue_limit_bytes: queue.DEFAULT_LIMIT_BYTES, endpoints: endpoints(),
    cert_chain: fp"{root}/tests/relay/fixtures/server.pem",
    key_file: fp"{root}/tests/relay/fixtures/server.key",
    connections: 2, max_connections: 16, handshake_timeout_ms: 500, idle_timeout_ms: 120000,
    deadline_ms: 60000, binding_ms: relay.MAX_BINDING_MS,
  )
  let payload = bytes.from_ints([i % 251 for i in range(payload_size)])?
  let beta_seed = seed + 2
  let alpha_seed = seed + 1
  let results = [0, 1, 2] |> par-map(jobs: 3) { |slot|
    if slot == 0 {
      let summary = server.serve(listener, cfg)?
      f"server forwarded_frames={summary.forwarded_frames} forwarded_bytes={summary.forwarded_bytes} rejections={summary.rejections} backpressure={summary.backpressure}"
    } else if slot == 1 {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "beta", beta_seed)?
      assert client.bind(conn, "beta", token, 5s)? == "beta"
      let gate_conn = net.connect("127.0.0.1", gate_port, timeout: 3s)?
      let _ = gate_conn.close()
      let started = time.monotonic()?
      var received = 0
      var total_bytes = 0
      var reading = true
      while reading {
        match (try { client.recv_deliver(conn, 2s)? }) {
          Ok(got) => {
            received += 1
            total_bytes += got.payload.len()
            if received >= count { reading = false }
          }
          Err(_) => { reading = false }
        }
      }
      let elapsed_ns = time.monotonic()? - started
      let _ = conn.close()
      f"receiver received={received} requested={count} bytes={total_bytes} elapsed_ms={elapsed_ns / 1000000}"
    } else {
      let conn = client.connect_tls("127.0.0.1", port, "localhost", ca, 5s)?
      let token = grant(grant_key, "alpha", alpha_seed)?
      assert client.bind(conn, "alpha", token, 5s)? == "alpha"
      let gate_conn = gate.accept(timeout: 3s)?
      let _ = gate_conn.close()
      let started = time.monotonic()?
      var sent = 0
      var send_error = "none"
      var sending = true
      for _turn in range(count) {
        if !sending {
          break
        }
        match (try { client.send_payload(conn, "alpha", "beta", payload, 5s)? }) {
          Ok(_) => {
            sent += 1
            if pace_batch > 0 and pace_ms > 0 and sent % pace_batch == 0 {
              let _ = time.sleep(time.millis(pace_ms))?
            }
          }
          Err(problem) => {
            send_error = problem.message
            sending = false
          }
        }
      }
      let elapsed_ns = time.monotonic()? - started
      # Keep the sender open briefly so the relay reads and accounts for every
      # queued frame instead of discarding buffered bytes on close.
      let _ = time.sleep(2s)?
      let _ = conn.close()
      f"sender sent={sent} requested={count} bytes={sent * payload_size} elapsed_ms={elapsed_ns / 1000000} error={send_error}"
    }
  }
  print f"probe name={label} payload_bytes={payload_size} count={count} pace_batch={pace_batch} pace_ms={pace_ms} queue_limit_bytes={queue.DEFAULT_LIMIT_BYTES} {results[0]}"
  print f"probe name={label} {results[2]}"
  print f"probe name={label} {results[1]}"
  Ok(())
}

proc run_all() -> Result[Unit, Error] {
  let root = args.get(0) ?? "."
  run_probe(root, "unpaced-2000", 1200, 2000, 0, 0, 11)?
  run_probe(root, "unpaced-200", 1200, 200, 0, 0, 21)?
  run_probe(root, "paced-b1-1ms-200", 1200, 200, 1, 1, 31)?
  run_probe(root, "paced-b1-2ms-2000", 1200, 2000, 1, 2, 41)?
  Ok(())
}

match run_all() {
  Ok(_) => ()
  Err(problem) => {
    eprint f"relay queue probe failed: {problem.message}"
    exit 1
  }
}
