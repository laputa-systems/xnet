##! Dev helper: UDP or TCP echo server/client over a mesh address.
##! Usage:
##!   xsh echo.xsh udp-server BIND_HOST PORT COUNT
##!   xsh echo.xsh udp-client HOST PORT MARKER
##!   xsh echo.xsh tcp-server BIND_HOST PORT
##!   xsh echo.xsh tcp-client HOST PORT MARKER

use bytes
use io
use net

if args.len() < 3 {
  eprint "usage: xsh echo.xsh udp-server|tcp-server|udp-client|tcp-client ..."
  exit 2
}
let mode = args[0]
if mode == "udp-server" {
  if args.len() != 4 { exit 2 }
  let port = args[2].parse_int() ?? -1
  let count = args[3].parse_int() ?? -1
  if port < 1 or port > 65535 or count < 1 { exit 2 }
  let sock = net.udp_bind(args[1], port)?
  defer { let _ = sock.close() }
  print f"ready udp {args[1]}:{port}"
  let _ = io.flush_stdout()
  var echoed = 0
  for _turn in range(count) {
    let packet = sock.recv_from(timeout: 15s)?
    let sent = sock.send_to(packet.data, packet.host, packet.port)?
    if sent == packet.data.len() { echoed += 1 }
  }
  print f"echo udp server echoed={echoed}"
} else if mode == "udp-client" {
  if args.len() != 4 { exit 2 }
  let port = args[2].parse_int() ?? -1
  if port < 1 or port > 65535 { exit 2 }
  let marker = bytes.from_text(args[3])
  let sock = net.udp_bind("0.0.0.0", 0)?
  defer { let _ = sock.close() }
  let sent = sock.send_to(marker, args[1], port)?
  assert sent == marker.len()
  let reply = sock.recv_from(timeout: 5s)?
  assert reply.data == marker
  print f"PASS echo-udp mesh marker_roundtrip=yes bytes={reply.data.len()} marker={args[3]}"
} else if mode == "tcp-server" {
  if args.len() != 3 { exit 2 }
  let port = args[2].parse_int() ?? -1
  if port < 1 or port > 65535 { exit 2 }
  let listener = net.listen(args[1], port)?
  defer { let _ = listener.close() }
  print f"ready tcp {args[1]}:{port}"
  let _ = io.flush_stdout()
  let conn = listener.accept(timeout: 15s)?
  let data = conn.recv(65536, timeout: 5s)?
  conn.send(data, timeout: 5s)?
  let _ = conn.close()
  print f"echo tcp server bytes={data.len()}"
} else if mode == "tcp-client" {
  if args.len() != 4 { exit 2 }
  let port = args[2].parse_int() ?? -1
  if port < 1 or port > 65535 { exit 2 }
  let marker = bytes.from_text(args[3])
  let conn = net.connect(args[1], port, timeout: 5s)?
  conn.send(marker, timeout: 5s)?
  let reply = conn.recv(65536, timeout: 5s)?
  assert reply == marker
  let _ = conn.close()
  print f"PASS echo-tcp mesh marker_roundtrip=yes bytes={reply.len()} marker={args[3]}"
} else {
  eprint f"unknown mode {mode}"
  exit 2
}
