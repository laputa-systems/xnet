##! Plaintext marker negative control: send `--marker` in clear over UDP so a
##! capture on the same underlay link proves the capture hook sees plaintext
##! when it exists, while the SDK capture shows the marker absent.
##!
##! Usage: xsh dev/n6/sdk/udp_marker.xsh --to HOST:PORT --marker TEXT [--count N]

use bytes
use net
use time

proc usage() {
  eprint "usage: xsh dev/n6/sdk/udp_marker.xsh --to HOST:PORT --marker TEXT [--count N]"
  exit 2
}

var to_text = ""
var marker = ""
var count_text = "3"
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--to" {
    if arg_index + 1 >= args.len() { usage() }
    to_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--marker" {
    if arg_index + 1 >= args.len() { usage() }
    marker = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--count" {
    if arg_index + 1 >= args.len() { usage() }
    count_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
let parts = to_text.split(":")
if parts.len() != 2 or marker.is_empty() { usage() }
let port = parts[1].parse_int() ?? -1
if port < 1 or port > 65535 { usage() }
let count = count_text.parse_int() ?? -1
if count < 1 { usage() }
let sock = net.udp_bind("0.0.0.0", 0)?
defer { let _ = sock.close() }
let data = bytes.from_text(marker)
var sent = 0
var index = 0
while index < count {
  match sock.send_to(data, parts[0], port) {
    Ok(taken) => { if taken == data.len() { sent += 1 } }
    Err(_) => ()
  }
  index += 1
  if index < count { let _ = time.sleep(10ms) }
}
print f"udp-marker sent={sent} to={to_text}"
