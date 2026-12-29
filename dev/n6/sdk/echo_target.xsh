##! Rootless SDK lab target fixture: listen on loopback, accept at most one
##! connection, buffer up to `--expect-bytes` (optionally after a delay), echo
##! them back and print a one-line summary. Exits with connections=0 when
##! stopped without a connection, so denial tests can prove the target was
##! never reached.
##!
##! Usage: xsh dev/n6/sdk/echo_target.xsh --listen HOST:PORT --ready-file PATH
##!   --expect-bytes N [--delay-ms N] [--max-ms N] [--stop-file PATH]

use bytes
use io
use net
use time

proc usage() {
  eprint "usage: xsh dev/n6/sdk/echo_target.xsh --listen HOST:PORT --ready-file PATH --expect-bytes N [--delay-ms N] [--max-ms N] [--stop-file PATH]"
  exit 2
}

var listen_text = "127.0.0.1:0"
var ready_file = ""
var expect_text = "0"
var delay_text = "0"
var max_ms_text = "15000"
var stop_file = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--listen" {
    if arg_index + 1 >= args.len() { usage() }
    listen_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--ready-file" {
    if arg_index + 1 >= args.len() { usage() }
    ready_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--expect-bytes" {
    if arg_index + 1 >= args.len() { usage() }
    expect_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--delay-ms" {
    if arg_index + 1 >= args.len() { usage() }
    delay_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-ms" {
    if arg_index + 1 >= args.len() { usage() }
    max_ms_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if ready_file.is_empty() { usage() }
let expect_bytes = expect_text.parse_int() ?? -1
let delay_ms = delay_text.parse_int() ?? -1
let max_ms = max_ms_text.parse_int() ?? -1
if expect_bytes < 0 or delay_ms < 0 or max_ms < 1 { usage() }
let parts = listen_text.split(":")
if parts.len() != 2 { usage() }
let port = parts[1].parse_int() ?? -1
if port < 0 or port > 65535 { usage() }
let listener = match net.listen(parts[0], port) {
  Ok(bound) => bound
  Err(problem) => {
    eprint f"target-error reason=listen detail={problem.message}"
    exit 1
  }
}
defer { let _ = listener.close() }
let bound_port = listener.port
fp"{ready_file}".write(f"port={bound_port}\n", mode: 0o600)?
print f"target listening={parts[0]}:{bound_port} expect_bytes={expect_bytes} delay_ms={delay_ms}"
let _ = io.flush_stdout()
let start = time.monotonic()?
var connection: TcpConnection? = null
var stopping = false
while connection == null and !stopping {
  match listener.accept(timeout: 50ms) {
    Ok(conn) => { connection = conn }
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
if let conn = connection {
  {
    defer { let _ = conn.close() }
    if delay_ms > 0 { let _ = time.sleep(time.millis(delay_ms))? }
    var chunks: List[Bytes] = []
    var received = 0
    var reading = true
    while reading and received < expect_bytes {
      match conn.recv(4096, timeout: 5000ms) {
        Ok(chunk) => {
          if chunk.len() == 0 {
            reading = false
          } else {
            chunks = [@chunks, chunk]
            received += chunk.len()
          }
        }
        Err(NetError.Timeout { .. }) => { reading = false }
        Err(_) => { reading = false }
      }
    }
    var echoed = 0
    if received > 0 {
      let all = bytes.concat(chunks)
      match conn.send(all, timeout: 10000ms) {
        Ok(_) => { echoed = all.len() }
        Err(_) => { echoed = 0 }
      }
    }
    print f"target connections=1 received={received} echoed={echoed}"
  }
} else {
  print "target connections=0 received=0 echoed=0"
}
