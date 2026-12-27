##! STUN-like rendezvous encoding, validation and loopback UDP exchanges.

use bytes
use contracts.control as ctl
use contracts.identity as id
use discovery.stun as stun
use net

pure sample_nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([(seed + i) % 200 for i in range(stun.NONCE_BYTES)])
}

pure v4(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: id.V4)
}

test encoding_round_trips_and_validates_observed_endpoints {
  let nonce = sample_nonce(5)?
  let request = stun.request(nonce)?
  assert request.len() == stun.REQUEST_BYTES
  assert request == stun.request(nonce)?
  assert stun.decode_request(request)? == nonce
  assert request.slice(0, stun.MAGIC_BYTES) == stun.magic()
  assert stun.magic().len() == stun.MAGIC_BYTES
  assert stun.magic().byte_at(11) == 0

  let observed = v4("203.0.113.7", 41000)
  let encoded = stun.reply(nonce, observed)?
  assert encoded.len() == stun.REPLY_BYTES
  let decoded = stun.decode_reply(encoded, nonce)?
  assert decoded == observed and decoded.family == id.V4
  assert encoded.byte_at(stun.MAGIC_BYTES + stun.NONCE_BYTES) == stun.FAMILY_IPV4

  let loopback = v4("127.0.0.1", 41001)
  assert stun.decode_reply(stun.reply(nonce, loopback)?, nonce)? == loopback
  assert stun.observed_ok("127.0.0.1", 41001)
  assert stun.observed_ok("10.0.0.1", 51820)
  assert stun.observed_ok("192.0.2.5", 1)
  assert !stun.observed_ok("0.0.0.0", 51820)
  assert !stun.observed_ok("127.0.0.1", 0)
  assert !stun.observed_ok("127.0.0.1", 65536)
  assert !stun.observed_ok("999.0.0.1", 51820)
  assert !stun.observed_ok("::1", 51820)

  let v6: ctl.Endpoint = ctl.Endpoint(address: "2001:db8::1", port: 51820, family: id.V6)
  assert stun.reply(nonce, v6) is Err(_)
  assert stun.reply(nonce, v4("0.0.0.0", 51820)) is Err(_)
  assert stun.reply(nonce, v4("127.0.0.1", 0)) is Err(_)
  assert stun.reply(bytes.zero(15)?, observed) is Err(_)
  assert stun.reply(bytes.zero(17)?, observed) is Err(_)
  assert stun.request(bytes.zero(15)?) is Err(_)
  assert stun.request(bytes.zero(17)?) is Err(_)
}

test decoding_refuses_bad_magic_size_nonce_and_family {
  let nonce = sample_nonce(11)?
  let request = stun.request(nonce)?
  let reply = stun.reply(nonce, v4("203.0.113.9", 443))?

  assert stun.decode_request(request.slice(0, request.len() - 1)) is Err(_)
  assert stun.decode_request(bytes.concat([request, bytes.from_ints([0])?])) is Err(_)
  assert stun.decode_request(bytes.zero(0)?) is Err(_)
  assert stun.decode_request(bytes.zero(stun.REQUEST_BYTES)?) is Err(_)
  let bad_version = bytes.concat([bytes.from_text("XNET-STUN-2"), bytes.from_ints([0])?, nonce])
  assert stun.decode_request(bad_version) is Err(_)
  let bad_magic = bytes.concat([bytes.from_ints([0])?, request.slice(1, request.len() - 1)])
  assert stun.decode_request(bad_magic) is Err(_)

  let wrong_nonce = sample_nonce(12)?
  assert stun.decode_reply(reply, wrong_nonce) is Err(_)
  assert stun.decode_reply(reply, bytes.zero(15)?) is Err(_)
  assert stun.decode_reply(reply.slice(0, reply.len() - 1), nonce) is Err(_)
  assert stun.decode_reply(bytes.concat([reply, bytes.from_ints([0])?]), nonce) is Err(_)
  let bad_reply_magic = bytes.concat([bytes.from_ints([0])?, reply.slice(1, reply.len() - 1)])
  assert stun.decode_reply(bad_reply_magic, nonce) is Err(_)
  let family_at = stun.MAGIC_BYTES + stun.NONCE_BYTES
  let family6 = bytes.concat([reply.slice(0, family_at), bytes.from_ints([6])?, reply.slice(family_at + 1, reply.len() - family_at - 1)])
  assert stun.decode_reply(family6, nonce) is Err(_)
  let zero_address = bytes.concat([reply.slice(0, family_at + 1), bytes.from_ints([0, 0, 0, 0])?, reply.slice(family_at + 5, reply.len() - family_at - 5)])
  assert stun.decode_reply(zero_address, nonce) is Err(_)
  let zero_port = bytes.concat([reply.slice(0, family_at + 5), bytes.from_ints([0, 0])?])
  assert stun.decode_reply(zero_port, nonce) is Err(_)
  let short_reply = bytes.zero(stun.REPLY_BYTES - 1)?
  assert stun.decode_reply(short_reply, nonce) is Err(_)
}

test respond_handles_ipv4_only_and_rejects_malformed {
  let nonce = sample_nonce(21)?
  let request = stun.request(nonce)?
  let encoded = stun.respond(request, "198.51.100.4", 51820)?
  if let bytes_out = encoded {
    let observed = stun.decode_reply(bytes_out, nonce)?
    assert observed.address == "198.51.100.4" and observed.port == 51820
  } else {
    fail "IPv4 stun request must produce a reply"
  }
  let from_v6 = stun.respond(request, "2001:db8::1", 51820)?
  assert from_v6 == null
  assert stun.respond(request, "0.0.0.0", 51820) is Err(_)
  assert stun.respond(bytes.zero(stun.REQUEST_BYTES)?, "198.51.100.4", 51820) is Err(_)
  assert stun.respond(request.slice(0, 20), "198.51.100.4", 51820) is Err(_)
}

test loopback_udp_service_and_observe_agree {
  let gate = net.listen("127.0.0.1", 0)?
  let gate_port = gate.port
  defer { let _ = gate.close() }
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let server = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = server.close() }
      let announce = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      announce.send(bytes.pack_be(server.port, 2)?, timeout: 2s)?
      let _ = announce.close()
      let summary = stun.serve_socket(server, 1, null, false)?
      assert summary.received == 1 and summary.replies == 1 and summary.ignored == 0
      f"server {summary.received}/{summary.replies}/{summary.ignored}"
    } else {
      let announce = gate.accept(timeout: 3s)?
      let port_bytes = announce.recv(2, timeout: 2s)?
      let _ = announce.close()
      let port = bytes.unpack_be(port_bytes, 2, 0)?
      assert port >= 1 and port <= 65535
      let observed = stun.observe(v4("127.0.0.1", port), 2s)?
      assert observed.address == "127.0.0.1" and observed.family == id.V4
      assert observed.port >= 1 and observed.port <= 65535
      "client"
    }
  }
  assert results[0] == "server 1/1/0"
  assert results[1] == "client"
}

test loopback_udp_service_ignores_malformed_and_answers_valid_request {
  let gate = net.listen("127.0.0.1", 0)?
  let gate_port = gate.port
  defer { let _ = gate.close() }
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let server = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = server.close() }
      let announce = net.connect("127.0.0.1", gate_port, timeout: 2s)?
      announce.send(bytes.pack_be(server.port, 2)?, timeout: 2s)?
      let _ = announce.close()
      let summary = stun.serve_socket(server, 2, null, false)?
      assert summary.received == 2 and summary.replies == 1 and summary.ignored == 1
      f"server {summary.received}/{summary.replies}/{summary.ignored}"
    } else {
      let announce = gate.accept(timeout: 3s)?
      let port_bytes = announce.recv(2, timeout: 2s)?
      let _ = announce.close()
      let server_port = bytes.unpack_be(port_bytes, 2, 0)?
      let client = net.udp_bind("127.0.0.1", 0)?
      defer { let _ = client.close() }
      let client_port = client.port
      let bad = bytes.zero(stun.REQUEST_BYTES)?
      let sent_bad = client.send_to(bad, "127.0.0.1", server_port)?
      assert sent_bad == bad.len()
      let nonce = sample_nonce(31)?
      let request = stun.request(nonce)?
      let sent = client.send_to(request, "127.0.0.1", server_port)?
      assert sent == request.len()
      let packet = client.recv_from(timeout: 2s)?
      assert packet.host == "127.0.0.1" and packet.port == server_port
      let observed = stun.decode_reply(packet.data, nonce)?
      assert observed.address == "127.0.0.1" and observed.port == client_port
      "client"
    }
  }
  assert results[0] == "server 2/1/1"
  assert results[1] == "client"
}

test observe_times_out_without_reply {
  let silent = net.udp_bind("127.0.0.1", 0)?
  let port = silent.port
  defer { let _ = silent.close() }
  let outcome = stun.observe(v4("127.0.0.1", port), 150ms)
  assert outcome is Err(_)
  assert stun.observe(v4("0.0.0.0", port), 150ms) is Err(_)
  let v6: ctl.Endpoint = ctl.Endpoint(address: "::1", port: port, family: id.V6)
  assert stun.observe(v6, 150ms) is Err(_)
}
