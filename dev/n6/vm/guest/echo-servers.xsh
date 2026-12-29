##! Looping UDP/TCP echo server for the two-guest N6 drill.
##!
##! Binds the beta guest's mesh address once wg0 carries it, then echoes
##! datagrams/streams until the deadline or a stop file appears. One process
##! serves one protocol; the beta drill spawns one for UDP and one for TCP.
##!
##! Usage: xsh echo-servers.xsh udp|tcp <bind_host> <port> <duration_seconds> [stop_file]
##! Prints `ready <proto> <host> <port>` once bound.

use io
use net
use time

const BIND_RETRY_MS = 500
const BIND_WAIT_MS = 90000
const UDP_WAIT_MS = 1000
const TCP_ACCEPT_WAIT_MS = 500
const TCP_RECV_WAIT_MS = 1000

proc usage() {
  eprint "usage: echo-servers.xsh udp|tcp <bind_host> <port> <duration_seconds> [stop_file]"
  exit 2
}

proc stopped(stop_file: Str, stop_path: Path) -> Bool {
  if stop_file.is_empty() { return false }
  match stop_path.kind() {
    Ok(found) => found != null,
    Err(_) => false,
  }
}

if args.len() != 4 and args.len() != 5 { usage() }
let proto = args[0]
if proto != "udp" and proto != "tcp" { usage() }
let host = args[1]
let port = args[2].parse_int() ?? -1
let duration_s = args[3].parse_int() ?? -1
if host.is_empty() or port < 1 or port > 65535 or duration_s < 1 { usage() }
let stop_file = if args.len() == 5 { args[4] } else { "" }
let stop_path = fp"{stop_file}"

if proto == "udp" {
  let bind_start = time.monotonic()?
  var bound: UdpSocket? = null
  var trying = true
  while trying {
    match net.udp_bind(host, port) {
      Ok(value) => {
        bound = value
        trying = false
      }
      Err(_) => {
        let waited_ms = (time.monotonic()? - bind_start) / 1000000
        if waited_ms >= BIND_WAIT_MS {
          eprint f"echo-servers: udp bind {host}:{port} did not become possible within {BIND_WAIT_MS} ms"
          exit 1
        }
        let _ = time.sleep(time.millis(BIND_RETRY_MS))?
      }
    }
  }
  guard let sock = bound else {
    eprint f"echo-servers: udp bind {host}:{port} failed"
    exit 1
  }
  print f"ready udp {host} {port}"
  let _ = io.flush_stdout()
  let started = time.monotonic()?
  let deadline_ns = started + duration_s * 1000000000
  var running = true
  var received = 0
  while running {
    if time.monotonic()? >= deadline_ns { break }
    if stopped(stop_file, stop_path) { break }
    match sock.recv_from(time.millis(UDP_WAIT_MS)) {
      Ok(packet) => {
        received += 1
        print f"echoed udp count={received} bytes={packet.data.len()} from={packet.host}"
        let _ = io.flush_stdout()
        let _ = sock.send_to(packet.data, packet.host, packet.port)
      }
      Err(NetError.Timeout {..}) => ()
      Err(_) => ()
    }
  }
  let _ = sock.close()
  exit 0
}

let bind_start = time.monotonic()?
var listener: TcpListener? = null
var trying = true
while trying {
  match net.listen(host, port) {
    Ok(value) => {
      listener = value
      trying = false
    }
    Err(_) => {
      let waited_ms = (time.monotonic()? - bind_start) / 1000000
      if waited_ms >= BIND_WAIT_MS {
        eprint f"echo-servers: tcp bind {host}:{port} did not become possible within {BIND_WAIT_MS} ms"
        exit 1
      }
      let _ = time.sleep(time.millis(BIND_RETRY_MS))?
    }
  }
}
guard let bound = listener else {
  eprint f"echo-servers: tcp bind {host}:{port} failed"
  exit 1
}
print f"ready tcp {host} {port}"
let _ = io.flush_stdout()
let started = time.monotonic()?
let deadline_ns = started + duration_s * 1000000000
var running = true
while running {
  if time.monotonic()? >= deadline_ns { break }
  if stopped(stop_file, stop_path) { break }
  match bound.accept(timeout: time.millis(TCP_ACCEPT_WAIT_MS)) {
    Ok(conn) => {
      var echoing = true
      while echoing {
        if time.monotonic()? >= deadline_ns { echoing = false; break }
        match conn.recv(max_bytes: 65536, timeout: time.millis(TCP_RECV_WAIT_MS)) {
          Ok(data) => {
            if data.is_empty() {
              echoing = false
            } else {
              let _ = conn.send(data)
            }
          }
          Err(NetError.Timeout {..}) => { echoing = false }
          Err(_) => { echoing = false }
        }
      }
      let _ = conn.close()
    }
    Err(NetError.Timeout {..}) => ()
    Err(_) => ()
  }
}
let _ = bound.close()
