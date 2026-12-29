##! Repeatable UDP LAN file server for the N6 stage-2 drill.
##!
##! Serves the current bytes of one file to every datagram received on the
##! lab socket-netdev LAN (eth1) until its deadline or a stop file appears.
##! The stage-2 image firewall is narrow (`udp dport 52840-52903 accept`,
##! `iifname wg0 accept`, tcp 22 and ICMP only), so cross-guest lab markers and
##! host-key fingerprints travel over UDP ports inside that admitted range.
##! The file is read per datagram, so a writer can publish a marker later
##! without restarting the server; a missing file yields an empty reply.
##!
##! Usage: xsh lan-serve-udp.xsh <file_path> <port> <duration_seconds> [stop_file]
##! Prints `lan-serve-udp ready port=<port> file=<file>` once bound.

use bytes
use io
use net
use time

const RECV_WAIT_MS = 500
const MAX_REPLY_BYTES = 4096

proc usage() {
  eprint "usage: lan-serve-udp.xsh <file_path> <port> <duration_seconds> [stop_file]"
  exit 2
}

if args.len() != 3 and args.len() != 4 { usage() }
let file_text = args[0]
let port = args[1].parse_int() ?? -1
let duration_s = args[2].parse_int() ?? -1
if file_text.is_empty() or port < 1 or port > 65535 or duration_s < 1 { usage() }
let stop_file = if args.len() == 4 { args[3] } else { "" }
let stop_path = fp"{stop_file}"

let started = time.monotonic()?
let deadline_ns = started + duration_s * 1000000000
let socket = net.udp_bind("0.0.0.0", port)?
print f"lan-serve-udp ready port={port} file={file_text}"
let _ = io.flush_stdout()
let path = fp"{file_text}"
var running = true
while running {
  if time.monotonic()? >= deadline_ns { break }
  if !stop_file.is_empty() {
    let stop_kind = stop_path.kind()?
    if stop_kind != null { break }
  }
  match socket.recv_from(time.millis(RECV_WAIT_MS)) {
    Ok(packet) => {
      let kind = path.kind()?
      var payload = bytes.from_text("")
      if kind == "file" {
        let raw = path.read_bytes()?
        if raw.len() > MAX_REPLY_BYTES {
          payload = raw.slice(0, MAX_REPLY_BYTES)
        } else {
          payload = raw
        }
      }
      let _ = socket.send_to(payload, packet.host, packet.port)
    }
    Err(NetError.Timeout {..}) => ()
    Err(_) => ()
  }
}
let _ = socket.close()
