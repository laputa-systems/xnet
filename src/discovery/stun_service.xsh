##! STUN-like rendezvous service CLI:
##! `xsh src/discovery/stun_service.xsh --listen HOST:PORT [--max-requests N] [--stop-file PATH]`.
##!
##! Binds an IPv4 UDP socket, answers valid requests with the observed source
##! endpoint until the request bound, stop file or a signal ends the loop, and
##! prints request/reply/ignore counters.

use contracts.identity as id
use discovery.stun as stun
use io
use unix

proc usage() {
  eprint "usage: xsh src/discovery/stun_service.xsh --listen HOST:PORT [--max-requests N] [--stop-file PATH]"
  exit 2
}

var listen_text = ""
var max_requests = 0
var stop_file = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--listen" {
    if arg_index + 1 >= args.len() { usage() }
    listen_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--max-requests" {
    if arg_index + 1 >= args.len() { usage() }
    max_requests = args[arg_index + 1].parse_int() ?? -1
    if max_requests < 0 { usage() }
    arg_index += 2
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/discovery/stun_service.xsh --listen HOST:PORT [--max-requests N] [--stop-file PATH]"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if listen_text.is_empty() { usage() }
let parts = listen_text.split(":")
if parts.len() != 2 or !id.ipv4_ok(parts[0]) { usage() }
let port = parts[1].parse_int() ?? -1
if !id.port_ok(port) { usage() }
let _ = unix.signal_setup(["INT", "TERM"])?
var stop_path: Path? = null
if !stop_file.is_empty() { stop_path = fp"{stop_file}" }
print f"stun listening={parts[0]}:{port}"
let _ = io.flush_stdout()
let outcome = try { stun.serve(parts[0], port, max_requests, stop_path, true)? }
match outcome {
  Ok(summary) => {
    print f"stun summary received={summary.received} replies={summary.replies} ignored={summary.ignored}"
  }
  Err(problem) => {
    eprint f"stun failed: {problem.message}"
    exit 1
  }
}
