##! Dev-only UDP responder stub for DNS forwarding receipts.
##!
##! Usage: xsh udp_stub.xsh --host HOST --port PORT --answer IP --ready PATH --count N

use bytes
use contracts.error as xerr
use contracts.identity as id
use net

proc u16(data: Bytes, at: Int) -> Int {
  bytes.unpack_be(data, 2, at) ?? -1
}

proc usage() {
  eprint "usage: xsh udp_stub.xsh --host HOST --port PORT --answer IP --ready PATH --count N"
  exit 2
}

var host = "127.0.0.1"
var port = -1
var answer_text = "203.0.113.7"
var ready_path = ""
var count = 1
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--host" or argument == "--port" or argument == "--answer" or argument == "--ready"
    or argument == "--count" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--host" { host = value }
    if argument == "--port" { port = value.parse_int() ?? -1 }
    if argument == "--answer" { answer_text = value }
    if argument == "--ready" { ready_path = value }
    if argument == "--count" { count = value.parse_int() ?? -1 }
    arg_index += 2
  } else {
    usage()
  }
}
if port < 1 or count < 1 { usage() }
let answer_ip = id.ipv4_bytes(answer_text)?
let socket = net.udp_bind(host, port)?
if !ready_path.is_empty() { fp"{ready_path}".write("ready\n")? }
var handled = 0
while handled < count {
  let packet = socket.recv_from(timeout: 10s)?
  let query = packet.data
  if query.len() < 12 { continue }
  let qid = u16(query, 0)
  var position = 12
  var done = false
  while !done and position < query.len() {
    let length = query.byte_at(position) ?? 0
    if length == 0 {
      position += 1
      done = true
    } else {
      position += 1 + length
    }
  }
  let question = query.slice(12, position + 4 - 12)
  let header = bytes.concat([
    bytes.pack_be(qid, 2)?, bytes.pack_be(33152, 2)?, bytes.pack_be(1, 2)?,
    bytes.pack_be(1, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
  ])
  let answer_rr = bytes.concat([
    bytes.from_ints([192, 12])?, bytes.pack_be(1, 2)?, bytes.pack_be(1, 2)?,
    bytes.pack_be(60, 4)?, bytes.pack_be(4, 2)?, answer_ip,
  ])
  let reply = bytes.concat([header, question, answer_rr])
  let _ = socket.send_to(reply, packet.host, packet.port)?
  handled += 1
  print f"stub answered query={handled} from={packet.host}:{packet.port}"
}
