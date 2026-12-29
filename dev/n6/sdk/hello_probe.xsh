##! N6 SDK Hello probe fixture for container receipts.
##!
##! Sends one crafted Hello to a running SDK listener and reports whether a
##! Reply arrives and its stable reason token. Modes:
##!   low-order        authorized device seed with a 32-zero low-order ephemeral
##!                    (expects a signed bad-request Reply)
##!   unknown          unknown device name signed by an unrelated seed
##!                    (expects no Reply: silent drop)
##!   unauthenticated  claimed map device signed by an unrelated seed
##!                    (expects no Reply: silent drop)
##!
##! Usage: xsh dev/n6/sdk/hello_probe.xsh --agent PATH --to HOST:PORT
##!   --mode low-order|unknown|unauthenticated [--timeout-ms N]

use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use net
use node.agentlib as agentlib
use sdk.handshake as handshake
use sdk.transport as transport
use sdk.wire as wire
use time

type HostPort = {host: Str, port: Int}

const WRONG_SEED = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

proc usage() {
  eprint "usage: xsh dev/n6/sdk/hello_probe.xsh --agent PATH --to HOST:PORT --mode low-order|unknown|unauthenticated [--timeout-ms N]"
  exit 2
}

proc parse_host_port(text: Str) -> Result[HostPort] {
  let parts = text.split(":")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"invalid --to {text}")) }
  let port = parts[1].parse_int() ?? -1
  if !id.ipv4_ok(parts[0]) or port < 1 or port > 65535 {
    return Err(xerr.XnetError.Invalid(f"invalid --to {text}"))
  }
  Ok({host: parts[0], port: port})
}

proc wait_reply(sock: UdpSocket, host: Str, port: Int, timeout_ms: Int) -> Result[Bytes?] {
  let started = time.monotonic()?
  var found: Bytes? = null
  var waiting = true
  while waiting {
    let elapsed = (time.monotonic()? - started) / 1000000
    if elapsed >= timeout_ms {
      waiting = false
    } else {
      let remaining = timeout_ms - elapsed
      match sock.recv_from(timeout: time.millis(remaining)) {
        Ok(packet) => {
          if packet.host == host and packet.port == port {
            found = packet.data
            waiting = false
          }
        }
        Err(NetError.Timeout { .. }) => { waiting = false }
        Err(_) => { waiting = false }
      }
    }
  }
  Ok(found)
}

var agent_path = ""
var to_text = ""
var mode = ""
var timeout_text = "600"
var index = 0
while index < args.len() {
  let argument = args[index]
  if argument == "--agent" and index + 1 < args.len() {
    agent_path = args[index + 1]
    index += 2
  } else if argument == "--to" and index + 1 < args.len() {
    to_text = args[index + 1]
    index += 2
  } else if argument == "--mode" and index + 1 < args.len() {
    mode = args[index + 1]
    index += 2
  } else if argument == "--timeout-ms" and index + 1 < args.len() {
    timeout_text = args[index + 1]
    index += 2
  } else {
    usage()
  }
}
if agent_path.is_empty() or to_text.is_empty() or mode.is_empty() { usage() }
if mode != "low-order" and mode != "unknown" and mode != "unauthenticated" { usage() }
let timeout_ms = timeout_text.parse_int() ?? -1
if timeout_ms < 1 { usage() }
let target_opt = parse_host_port(to_text)?
let target = target_opt
let config = agentlib.load_agent_config(agent_path, true)?
let sock = net.udp_bind("127.0.0.1", 0)?

var hello = bytes.zero(0)?
var verify_body = bytes.zero(0)?
if mode == "low-order" {
  let sid = bytes.from_ints([(index * 7 + 3) % 256 for index in range(wire.SID_BYTES)])?
  let body = wire.encode_hello_fields(wire.HelloFields(
    sid: sid, ephemeral: bytes.zero(32)?, device: config.device, service: "echo",
  ))?
  let auth = keys.sign(config.control_seed, handshake.hello_sign_input(body)?)?
  hello = bytes.concat([body, auth])
  verify_body = body
} else if mode == "unknown" {
  let built = handshake.build_hello(WRONG_SEED, "ghost", "echo")?
  hello = built.hello
  verify_body = built.body
} else {
  let built = handshake.build_hello(WRONG_SEED, config.device, "echo")?
  hello = built.hello
  verify_body = built.body
}
let sent = transport.udp_send(sock, target.host, target.port, hello)?
if !sent {
  eprint f"hello-probe fail mode={mode} send=false"
  exit 1
}
let reply = wait_reply(sock, target.host, target.port, timeout_ms)?
let _ = sock.close()
if mode == "low-order" {
  if let reply_bytes = reply {
    let map_opt = agentlib.load_map_for(config)?
    guard let map = map_opt else {
      eprint "hello-probe fail mode=low-order map=missing"
      exit 1
    }
    var peer_key: Bytes? = null
    match map.peers.get("beta") {
      Ok(peer) => { peer_key = peer.control_key }
      Err(_) => ()
    }
    guard let control_key = peer_key else {
      eprint "hello-probe fail mode=low-order peer=missing"
      exit 1
    }
    let verified = handshake.verify_reply(reply_bytes, verify_body, control_key)?
    let token = wire.reason_token(verified.reply.reason)
    print f"hello-probe mode={mode} replies=1 signed=true reason={token} bytes={reply_bytes.len()}"
    if token == "bad-request" { exit 0 }
    exit 1
  }
  print f"hello-probe mode={mode} replies=0 reason=none"
  exit 1
}
if reply != null {
  print f"hello-probe mode={mode} replies=1 reason=unexpected"
  exit 1
}
print f"hello-probe mode={mode} replies=0 reason=none"
exit 0
