##! Dev-only DNS query tool for N2 receipts.
##!
##! Usage: xsh dnsq.xsh HOST PORT NAME TYPE [ID]

use bytes
use contracts.error as xerr
use contracts.identity as id
use net

proc u16(data: Bytes, at: Int) -> Int {
  bytes.unpack_be(data, 2, at) ?? -1
}

proc usage() {
  eprint "usage: xsh dnsq.xsh HOST PORT NAME TYPE [ID]"
  exit 2
}

proc type_code(text: Str) -> Int {
  if text == "A" { return 1 }
  if text == "AAAA" { return 28 }
  if text == "TXT" { return 16 }
  text.parse_int() ?? -1
}

if args.len() < 4 { usage() }
let host = args[0]
let port = args[1].parse_int() ?? -1
let name = args[2]
let qtype = type_code(args[3])
let query_id = if args.len() >= 5 { args[4].parse_int() ?? -1 } else { 4660 }
if port < 1 or port > 65535 or qtype < 0 or query_id < 0 { usage() }

var chunks: List[Bytes] = [
  bytes.pack_be(query_id, 2)?, bytes.pack_be(256, 2)?, bytes.pack_be(1, 2)?, bytes.pack_be(0, 2)?,
  bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
]
for label in name.split(".") {
  if label.is_empty() { continue }
  let raw = bytes.from_text(label)
  chunks = [@chunks, bytes.from_ints([raw.len()])?, raw]
}
chunks = [@chunks, bytes.from_ints([0])?, bytes.pack_be(qtype, 2)?, bytes.pack_be(1, 2)?]
let query = bytes.concat(chunks)
let socket = net.udp_bind("0.0.0.0", 0)?
let _ = socket.send_to(query, host, port)?
let reply = socket.recv_from(timeout: 3s)?.data
if reply.len() < 12 {
  eprint f"short DNS reply {reply.len()} bytes"
  exit 1
}
let reply_id = u16(reply, 0)
let flags = u16(reply, 2)
let rcode = flags.bit_and(15)
let aa = if flags.bit_and(1024) != 0 { 1 } else { 0 }
let tc = if flags.bit_and(512) != 0 { 1 } else { 0 }
let ancount = u16(reply, 6)
var position = 12
var done = false
while !done {
  let length = reply.byte_at(position) ?? 0
  if length == 0 {
    position += 1
    done = true
  } else {
    position += 1 + length
  }
}
position += 4
var rdata_text = "-"
if ancount > 0 and position < reply.len() {
  let lead = reply.byte_at(position) ?? 0
  if lead.bit_and(192) == 192 {
    position += 2
  } else {
    var named = false
    while !named {
      let length = reply.byte_at(position) ?? 0
      if length == 0 {
        position += 1
        named = true
      } else {
        position += 1 + length
      }
    }
  }
  let rdlength = u16(reply, position + 8)
  if rdlength >= 0 and position + 10 + rdlength <= reply.len() {
    rdata_text = reply.slice(position + 10, rdlength).hex()
  }
}
print f"id={reply_id} rcode={rcode} aa={aa} tc={tc} an={ancount} rdata={rdata_text}"
