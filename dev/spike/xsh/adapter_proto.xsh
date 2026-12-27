##! Dev-only local UDP adapter prototype in XSH for the xnet N0 spike.
##! Proves net.udp_bind + TcpConnection.tls_connect are usable for the adapter;
##! the measured adapter uses tools/adapter.c because XSH has no readiness
##! multiplexing for UdpSocket and no shared-state worker threads.

use bytes
use contracts.wire
use env
use net

let side = e"SPIKE_ADAPTER_SIDE" ?? "a"
let other = if side == "a" { "b" } else { "a" }
let mode = e"SPIKE_ADAPTER_MODE" ?? "direct"
let peer_host = if side == "a" { "10.99.1.2" } else { "10.99.1.1" }
let relay_host = if side == "a" { "10.99.2.3" } else { "10.99.3.3" }

let out_dir = e"OUT" ?? "/spike/out"
let ready_path = fp"{out_dir}/xsh-adapter-{side}.ready"
let wg_sock = net.udp_bind("127.0.0.1", 51901)?
let net_sock = net.udp_bind("0.0.0.0", 51900)?

if mode == "relay" {
  let conn = net.connect(relay_host, 443, timeout: 10s)?
  conn.tls_connect(server_name: "relay.xnet.test", ca_certificate: p"/spike/out/ca.pem", timeout: 10s)
  conn.send(wire.encode_relay(.Bind, side, null, bytes.from_text("token-" + side))?)
  var rx = bytes.zero(0)?
  var bound = false
  while !bound {
    let chunk = conn.recv(max_bytes: 66000)?
    if chunk.is_empty() {
      eprint "adapter proto: relay closed before BindAck"
      exit 1
    }
    rx = bytes.concat([rx, chunk])
    if rx.len() >= 4 {
      let declared = bytes.unpack_be(rx, 4, 0)?
      if declared >= 3 and 4 + declared <= rx.len() {
        let ack = wire.decode_relay(rx.slice(0, 4 + declared))?
        if ack.kind != .BindAck {
          eprint "adapter proto: expected BindAck"
          exit 1
        }
        bound = true
      }
    }
  }
  let _ = try { ready_path.write("relay\n") }
  print f"READY xsh-adapter side={side} mode=relay"
  var tls_rx = bytes.zero(0)?
  while true {
    if let Ok(msg) = wg_sock.recv_from(timeout: 1ms) {
      conn.send(wire.encode_relay(.Send, side, other, msg.data)?)
    }
    if let Ok(msg) = net_sock.recv_from(timeout: 1ms) {
      let _ = wg_sock.send_to(msg.data, "127.0.0.1", 51820)?
    }
    let ready = net.wait_ready(readable: [conn], timeout: 0ms)?
    if !ready.readable.is_empty() {
      let chunk = conn.recv(max_bytes: 66000)?
      if !chunk.is_empty() {
        tls_rx = bytes.concat([tls_rx, chunk])
        while tls_rx.len() >= 4 {
          let declared = bytes.unpack_be(tls_rx, 4, 0)?
          if declared < 3 or declared - 3 > 2 * 63 + wire.RELAY_BYTES {
            eprint "adapter proto: bad relay frame length"
            exit 1
          }
          break when 4 + declared > tls_rx.len()
          let frame = wire.decode_relay(tls_rx.slice(0, 4 + declared))?
          if frame.kind == .Deliver or frame.kind == .Send {
            let _ = wg_sock.send_to(frame.payload, "127.0.0.1", 51820)?
          }
          tls_rx = tls_rx.slice(4 + declared, tls_rx.len() - 4 - declared)
        }
      }
    }
  }
} else {
  let _ = try { ready_path.write("direct\n") }
  print f"READY xsh-adapter side={side} mode=direct"
  while true {
    if let Ok(msg) = wg_sock.recv_from(timeout: 1ms) {
      let _ = net_sock.send_to(msg.data, peer_host, 51900)?
    }
    if let Ok(msg) = net_sock.recv_from(timeout: 1ms) {
      let _ = wg_sock.send_to(msg.data, "127.0.0.1", 51820)?
    }
  }
}
