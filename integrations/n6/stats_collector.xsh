##! Stats-style telemetry collector for the N6-F-UNIT-002 consumer fixture
##! (lab-only).
##!
##! Listens on loopback as the SDK named-service target, reads one framed
##! upload per connection (`[u32 body_len][STB2 batch]`, see
##! integrations/n6/stats_wire.xsh), validates it against the config
##! generation it was started with, appends a ledger line, and answers with a
##! STA2 ack. In `--raw-drain` mode it sleeps `--delay-ms` and then drains a
##! nonconforming oversized upload without an ack, so the fixture can measure
##! bounded SDK backpressure.
##!
##! Usage: xsh integrations/n6/stats_collector.xsh --config PATH
##!   --ledger PATH --ready-file PATH [--listen HOST:PORT] [--stop-file PATH]
##!   [--max-ms N] [--max-connections N] [--delay-ms N] [--raw-drain]

use bytes
use contracts.error as xerr
use fs
use integrations.n6.stats_wire as wire
use io
use net
use time

proc usage() {
  eprint "usage: xsh integrations/n6/stats_collector.xsh --config PATH --ledger PATH --ready-file PATH [--listen HOST:PORT] [--stop-file PATH] [--max-ms N] [--max-connections N] [--delay-ms N] [--raw-drain]"
  exit 2
}

var config_path = ""
var ledger_path = ""
var ready_file = ""
var listen_text = "127.0.0.1:0"
var stop_file = ""
var max_ms_text = "20000"
var max_connections_text = "1"
var delay_text = "0"
var raw_drain = false
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--config" {
    if arg_index + 1 >= args.len() { usage() }
    config_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--ledger" {
    if arg_index + 1 >= args.len() { usage() }
    ledger_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--ready-file" {
    if arg_index + 1 >= args.len() { usage() }
    ready_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--listen" {
    if arg_index + 1 >= args.len() { usage() }
    listen_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-ms" {
    if arg_index + 1 >= args.len() { usage() }
    max_ms_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-connections" {
    if arg_index + 1 >= args.len() { usage() }
    max_connections_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--delay-ms" {
    if arg_index + 1 >= args.len() { usage() }
    delay_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--raw-drain" {
    raw_drain = true
    arg_index += 1
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if config_path.is_empty() or ledger_path.is_empty() or ready_file.is_empty() { usage() }
let max_ms = max_ms_text.parse_int() ?? -1
let max_connections = max_connections_text.parse_int() ?? -1
let delay_ms = delay_text.parse_int() ?? -1
if max_ms < 1 or max_connections < 1 or delay_ms < 0 { usage() }
let config_text = match fp"{config_path}".read_text() {
  Ok(value) => value
  Err(problem) => {
    eprint f"collector-error reason=config detail={problem.message}"
    exit 1
  }
}
let parsed = wire.parse_config(config_text)
if parsed is Err(_) {
  eprint "collector-error reason=config detail=invalid-config"
  exit 1
}
let config = match parsed {
  Ok(value) => value
  Err(_) => wire.StatsConfig(generation: 0, host: "", upload_interval_ms: 10000, max_batch_bytes: 1)
}
let parts = listen_text.split(":")
if parts.len() != 2 { usage() }
let port = parts[1].parse_int() ?? -1
if port < 0 or port > 65535 { usage() }
let listener = match net.listen(parts[0], port) {
  Ok(bound) => bound
  Err(problem) => {
    eprint f"collector-error reason=listen detail={problem.message}"
    exit 1
  }
}
let bound_port = listener.port
fp"{ready_file}".write(f"port={bound_port} generation={config.generation} raw_drain={raw_drain}\n", mode: 0o600)?
print f"stats-collector listening={parts[0]}:{bound_port} generation={config.generation} max_batch_bytes={config.max_batch_bytes} raw_drain={raw_drain}"
let _ = io.flush_stdout()

proc append_ledger(line: Str) {
  let existing = match fp"{ledger_path}".read_text() {
    Ok(value) => value
    Err(_) => ""
  }
  let _ = fp"{ledger_path}".write(existing + line + "\n", mode: 0o600)
}

proc read_exact(conn: TcpConnection, want: Int, timeout_ms: Int) -> Result[Bytes, Error] {
  var chunks: List[Bytes] = []
  var have = 0
  let start = time.monotonic()?
  while have < want {
    if (time.monotonic()? - start) / 1000000 >= timeout_ms {
      return Err(xerr.XnetError.Invalid(f"read timeout after {have} of {want} bytes"))
    }
    match conn.recv(want - have, timeout: 200ms) {
      Ok(chunk) => {
        if chunk.len() == 0 { return Err(xerr.XnetError.Invalid("connection closed early")) }
        chunks = [@chunks, chunk]
        have += chunk.len()
      }
      Err(NetError.Timeout { .. }) => { continue }
      Err(problem) => { return Err(xerr.XnetError.Invalid(f"recv failed: {problem.message}")) }
    }
  }
  Ok(bytes.concat(chunks))
}

var accepted_total = 0
var samples_total = 0
var bytes_total = 0
var rejected = 0

proc handle_connection(conn: TcpConnection) {
  if delay_ms > 0 { let _ = time.sleep(time.millis(delay_ms))? }
  if raw_drain {
    var received = 0
    var draining = true
    while draining {
      match conn.recv(60000, timeout: 3000ms) {
        Ok(chunk) => {
          if chunk.len() == 0 { draining = false } else { received += chunk.len() }
        }
        Err(NetError.Timeout { .. }) => { draining = false }
        Err(_) => { draining = false }
      }
    }
    bytes_total += received
    print f"stats-collector raw-upload generation={config.generation} received={received}"
    append_ledger(f"raw generation={config.generation} received={received}")
    let _ = io.flush_stdout()
  } else {
    let header_result = read_exact(conn, 4, 5000)
    if header_result is Err(_) {
      print f"stats-collector upload generation={config.generation} rejected=short-header"
      append_ledger(f"rejected generation={config.generation} detail=short-header")
    } else {
      let header = match header_result { Ok(value) => value, Err(_) => bytes.zero(4)? }
      let body_len = bytes.unpack_be(header, 4, 0)?
      let body_result = read_exact(conn, body_len, 5000)
      if body_result is Err(_) {
        print f"stats-collector upload generation={config.generation} rejected=short-body bytes={body_len}"
        append_ledger(f"rejected generation={config.generation} detail=short-body")
      } else {
        let body = match body_result { Ok(value) => value, Err(_) => bytes.zero(0)? }
        bytes_total += body.len()
        let decoded_result = wire.decode_batch(body)
        if decoded_result is Err(_) {
          print f"stats-collector upload generation={config.generation} rejected=decode bytes={body.len()}"
          append_ledger(f"rejected generation={config.generation} detail=decode bytes={body.len()}")
          let ack = wire.encode_ack(wire.Ack(generation: config.generation, seq: 0, accepted: 0, duplicates: 0))?
          let _ = conn.send(ack, timeout: 3000ms)
        } else {
          let decoded = match decoded_result { Ok(value) => value, Err(_) => wire.Batch(generation: 0, seq: 0, host_id: bytes.zero(16)?, tag: bytes.zero(0)?, samples: []) }
          let generation_ok = decoded.generation == config.generation
          let accepted = if generation_ok { decoded.samples.len() } else { 0 }
          if generation_ok {
            accepted_total += accepted
            samples_total += accepted
          } else {
            rejected += 1
          }
          let ack = wire.Ack(generation: config.generation, seq: decoded.seq, accepted: accepted, duplicates: 0)
          let ack_bytes = wire.encode_ack(ack)?
          let _ = conn.send(ack_bytes, timeout: 3000ms)
          print f"stats-collector upload generation={config.generation} batch_generation={decoded.generation} seq={decoded.seq} samples={decoded.samples.len()} accepted={accepted} bytes={body.len()}"
          append_ledger(f"upload generation={config.generation} batch_generation={decoded.generation} seq={decoded.seq} accepted={accepted} bytes={body.len()} ack_generation={ack.generation}")
          let _ = io.flush_stdout()
        }
      }
    }
  }
  let _ = conn.close()
}

let start = time.monotonic()?
var connections = 0
var stopping = false
while connections < max_connections and !stopping {
  match listener.accept(timeout: 50ms) {
    Ok(conn) => {
      connections += 1
      handle_connection(conn)
    }
    Err(NetError.Timeout { .. }) => {
      if !stop_file.is_empty() {
        let kind = match fp"{stop_file}".kind() {
          Ok(value) => value
          Err(_) => null
        }
        if kind != null { stopping = true }
      }
      if (time.monotonic()? - start) / 1000000 >= max_ms { stopping = true }
    }
    Err(_) => { stopping = true }
  }
}
let elapsed_ms = (time.monotonic()? - start) / 1000000
let _ = listener.close()
print f"stats-collector summary generation={config.generation} connections={connections} accepted={accepted_total} samples={samples_total} rejected={rejected} bytes={bytes_total} elapsed_ms={elapsed_ms}"
