##! Repeatable LAN file server for the two-guest N6 drill.
##!
##! Serves the current bytes of one file to every TCP connection on the lab
##! socket-netdev LAN (eth1) until its deadline or a stop file appears. The
##! file is read per request, so a writer can publish a marker later without
##! restarting the server; a missing file yields an empty response.
##!
##! Usage: xsh lan-serve.xsh <file_path> <port> <duration_seconds> [stop_file]
##! Prints `lan-serve ready port=<port> file=<file>` once listening.

use bytes
use io
use net
use time

const ACCEPT_WAIT_MS = 500

proc usage() {
  eprint "usage: lan-serve.xsh <file_path> <port> <duration_seconds> [stop_file]"
  exit 2
}

if args.len() != 3 and args.len() != 4 { usage() }
let file_text = args[0]
let port = args[1].parse_int() ?? -1
let duration_s = args[2].parse_int() ?? -1
if file_text.is_empty() or port < 1 or port > 65535 or duration_s < 1 { usage() }
let stop_file = if args.len() == 4 { args[3] } else { "" }

let started = time.monotonic()?
let deadline_ns = started + duration_s * 1000000000
let listener = net.listen("0.0.0.0", port)?
print f"lan-serve ready port={port} file={file_text}"
let _ = io.flush_stdout()
let path = fp"{file_text}"
let stop_path = fp"{stop_file}"
var running = true
while running {
  if time.monotonic()? >= deadline_ns { break }
  if !stop_file.is_empty() {
    let stop_kind = stop_path.kind()?
    if stop_kind != null { break }
  }
  match listener.accept(timeout: time.millis(ACCEPT_WAIT_MS)) {
    Ok(conn) => {
      let kind = path.kind()?
      var payload = bytes.from_text("")
      if kind == "file" {
        payload = path.read_bytes()?
      }
      let _ = conn.send(payload)
      let _ = conn.close()
    }
    Err(NetError.Timeout {..}) => ()
    Err(_) => ()
  }
}
let _ = listener.close()
