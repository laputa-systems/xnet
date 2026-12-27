##! DNS UDP handler: local mesh answers, upstream forwarding and config bounds.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use dns.resolver as resolver
use dns.udp as server
use net

pure u16(data: Bytes, at: Int) -> Int {
  bytes.unpack_be(data, 2, at) ?? -1
}

pure query(id_text: Int, name: Str, qtype: Int) -> Result[Bytes, Error] {
  var chunks: List[Bytes] = [
    bytes.pack_be(id_text, 2)?, bytes.pack_be(256, 2)?, bytes.pack_be(1, 2)?,
    bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
  ]
  for label in name.split(".") {
    if label.is_empty() { continue }
    let raw = bytes.from_text(label)
    chunks = [@chunks, bytes.from_ints([raw.len()])?, raw]
  }
  chunks = [@chunks, bytes.from_ints([0])?, bytes.pack_be(qtype, 2)?, bytes.pack_be(1, 2)?]
  bytes.concat(chunks)
}

pure question_end(data: Bytes) -> Int {
  var position = 12
  var done = false
  while !done {
    let length = data.byte_at(position) ?? 0
    if length == 0 {
      position += 1
      done = true
    } else {
      position += 1 + length
    }
  }
  position + 4
}

pure zone() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "service.mesh.xnet", kind: .A, value: "100.64.0.10", ttl_s: 30),
    dnsx.DnsRecord(name: "service.mesh.xnet", kind: .Aaaa, value: "fd00::10", ttl_s: 30),
  ])
}

pure split() -> List[dnsx.SplitRule] {
  [dnsx.SplitRule(suffix: "corp.example", servers: [
    dnsx.Server(address: "192.0.2.53", port: 5354, family: .V4),
  ])]
}

pure reply_with_a(query_bytes: Bytes, address: Bytes) -> Result[Bytes, Error] {
  let qend = question_end(query_bytes)
  let id_text = u16(query_bytes, 0)
  let question = query_bytes.slice(12, qend + 4 - 12)
  let header = bytes.concat([
    bytes.pack_be(id_text, 2)?, bytes.pack_be(33152, 2)?, bytes.pack_be(1, 2)?,
    bytes.pack_be(1, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
  ])
  let answer = bytes.concat([
    bytes.from_ints([192, 12])?, bytes.pack_be(1, 2)?, bytes.pack_be(1, 2)?,
    bytes.pack_be(60, 4)?, bytes.pack_be(4, 2)?, address,
  ])
  Ok(bytes.concat([header, question, answer]))
}

test validate_config_refuses_self_forwarding_and_non_unicast {
  let config = server.ServerConfig(
    zone: zone(), split: split(), listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "192.0.2.53", port: 5354, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(config) is Ok(_)
  let same_port_other_host = server.ServerConfig(
    zone: zone(), split: split(), listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "192.0.2.53", port: 5353, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(same_port_other_host) is Ok(_)
  let self_upstream = server.ServerConfig(
    zone: zone(), split: [], listen_host: "192.0.2.53", listen_port: 5353,
    upstream: ctl.Endpoint(address: "192.0.2.53", port: 5353, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(self_upstream) is Err(_)
  let self_split = server.ServerConfig(
    zone: zone(), split: [dnsx.SplitRule(suffix: "corp.example", servers: [
      dnsx.Server(address: "192.0.2.53", port: 5353, family: .V4),
    ])], listen_host: "192.0.2.53", listen_port: 5353, upstream: null,
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(self_split) is Err(_)
  let wildcard_self = server.ServerConfig(
    zone: zone(), split: [], listen_host: "0.0.0.0", listen_port: 5353,
    upstream: ctl.Endpoint(address: "192.0.2.53", port: 5353, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(wildcard_self) is Err(_)
  let wildcard_with_split = server.ServerConfig(
    zone: zone(), split: split(), listen_host: "0.0.0.0", listen_port: 5353,
    upstream: null, stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(wildcard_with_split) is Err(_)
  let wildcard_mesh_only = server.ServerConfig(
    zone: zone(), split: [], listen_host: "0.0.0.0", listen_port: 5353,
    upstream: null, stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(wildcard_mesh_only) is Ok(_)
  let loopback_upstream = server.ServerConfig(
    zone: zone(), split: [], listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "127.0.0.1", port: 5354, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(loopback_upstream) is Err(_)
  let wildcard_upstream = server.ServerConfig(
    zone: zone(), split: [], listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "0.0.0.0", port: 5354, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(wildcard_upstream) is Err(_)
  let link_local_upstream = server.ServerConfig(
    zone: zone(), split: [], listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "169.254.1.1", port: 5354, family: .V4),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(link_local_upstream) is Err(_)
  let mapped_upstream = server.ServerConfig(
    zone: zone(), split: [], listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "2001:0db8::1", port: 5354, family: .V6),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(mapped_upstream) is Err(_)
  let mapped_v6 = server.ServerConfig(
    zone: zone(), split: [], listen_host: "127.0.0.1", listen_port: 5353,
    upstream: ctl.Endpoint(address: "::ffff:192.0.2.53", port: 5354, family: .V6),
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(mapped_v6) is Err(_)
  let loopback_split = server.ServerConfig(
    zone: zone(), split: [dnsx.SplitRule(suffix: "corp.example", servers: [
      dnsx.Server(address: "127.0.0.1", port: 53, family: .V4),
    ])], listen_host: "127.0.0.1", listen_port: 5353, upstream: null,
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(loopback_split) is Err(_)
  let bad_zone = server.ServerConfig(
    zone: dnsx.Zone(name: "mesh.xnet", records: []), split: split(),
    listen_host: "127.0.0.1", listen_port: 5353, upstream: null,
    stop_file: null, ready_file: null, max_queries: 0, handle_signals: false,
  )
  assert server.validate_config(bad_zone) is Ok(_)
  let overlap = [
    dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)]),
    dnsx.SplitRule(suffix: "db.corp.example", servers: [dnsx.Server(address: "192.0.2.54", port: 53, family: .V4)]),
  ]
  assert server.validate_config({...bad_zone, split: overlap}) is Err(_)
  assert server.validate_config({...bad_zone, max_queries: -1}) is Err(_)
}

test handle_udp_answers_mesh_and_refuses_oversize {
  let query_bytes = query(7001, "service.mesh.xnet", resolver.TYPE_A)?
  let reply = server.handle_udp(query_bytes, zone(), [], null, 2s)?
  guard let response = reply else { fail "missing UDP mesh reply" }
  assert u16(response, 0) == 7001 and u16(response, 2).bit_and(15) == 0
  assert u16(response, 6) == 1
  let qend = question_end(response)
  assert response.slice(qend + 12, 4) == id.ipv4_bytes("100.64.0.10")?

  let malformed = bytes.concat([
    bytes.pack_be(7002, 2)?, bytes.pack_be(256, 2)?, bytes.pack_be(1, 2)?, bytes.zero(6)?, bytes.from_ints([9, 97])?,
  ])
  let formerr_reply = server.handle_udp(malformed, zone(), [], null, 2s)?
  guard let formerr = formerr_reply else { fail "missing FORMERR reply" }
  assert u16(formerr, 0) == 7002 and u16(formerr, 2).bit_and(15) == 1

  assert server.handle_udp(bytes.zero(513)?, zone(), [], null, 2s) is Err(_)
}

test handle_udp_forwards_system_query_to_upstream {
  let probe = net.udp_bind("127.0.0.1", 0)?
  let stub_port = probe.port
  let _ = probe.close()
  let upstream = ctl.Endpoint(address: "127.0.0.1", port: stub_port, family: .V4)
  let query_bytes = query(7003, "example.org", resolver.TYPE_A)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let stub = net.udp_bind("127.0.0.1", stub_port)?
      let packet = stub.recv_from(timeout: 3s)?
      let response = reply_with_a(packet.data, id.ipv4_bytes("203.0.113.7")?)?
      let _ = stub.send_to(response, packet.host, packet.port)?
      let _ = stub.close()
      "stub"
    } else {
      let reply = server.handle_udp(query_bytes, zone(), split(), upstream, 2s)?
      guard let response = reply else { fail "missing forwarded reply" }
      let qend = question_end(response)
      assert u16(response, 0) == 7003 and u16(response, 2).bit_and(15) == 0
      assert u16(response, 6) == 1
      assert response.slice(qend + 12, 4) == id.ipv4_bytes("203.0.113.7")?
      "forwarded"
    }
  }
  assert results[0] == "stub" and results[1] == "forwarded"
}

pure is_servfail(reply: Bytes, query_id: Int) -> Bool {
  if reply.len() < 12 { return false }
  let flags = u16(reply, 2)
  u16(reply, 0) == query_id and flags.bit_and(32768) != 0 and flags.bit_and(128) != 0
    and flags.bit_and(15) == 2 and u16(reply, 6) == 0
}

test handle_udp_rejects_mismatched_upstream_reply_as_servfail {
  let probe = net.udp_bind("127.0.0.1", 0)?
  let stub_port = probe.port
  let _ = probe.close()
  let upstream = ctl.Endpoint(address: "127.0.0.1", port: stub_port, family: .V4)
  let query_bytes = query(7004, "example.org", resolver.TYPE_A)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let stub = net.udp_bind("127.0.0.1", stub_port)?
      let packet = stub.recv_from(timeout: 3s)?
      let good = reply_with_a(packet.data, id.ipv4_bytes("203.0.113.7")?)?
      let wrong_id = bytes.concat([bytes.pack_be(9999, 2)?, good.slice(2)])
      let _ = stub.send_to(wrong_id, packet.host, packet.port)?
      let _ = stub.close()
      "stub"
    } else {
      let reply = server.handle_udp(query_bytes, zone(), split(), upstream, 2s)?
      guard let response = reply else { fail "missing servfail reply" }
      assert is_servfail(response, 7004)
      let qend = question_end(query_bytes)
      assert u16(response, 4) == 1
      assert response.slice(12, qend + 4 - 12) == query_bytes.slice(12, qend + 4 - 12)
      "servfail"
    }
  }
  assert results[0] == "stub" and results[1] == "servfail"
}

test handle_udp_rejects_non_response_bits_as_servfail {
  let probe = net.udp_bind("127.0.0.1", 0)?
  let stub_port = probe.port
  let _ = probe.close()
  let upstream = ctl.Endpoint(address: "127.0.0.1", port: stub_port, family: .V4)
  let query_bytes = query(7005, "example.org", resolver.TYPE_A)?
  let results = [0, 1] |> par-map(jobs: 2) { |slot|
    if slot == 0 {
      let stub = net.udp_bind("127.0.0.1", stub_port)?
      let packet = stub.recv_from(timeout: 3s)?
      let good = reply_with_a(packet.data, id.ipv4_bytes("203.0.113.7")?)?
      let not_response = bytes.concat([good.slice(0, 2), bytes.pack_be(256, 2)?, good.slice(4)])
      let _ = stub.send_to(not_response, packet.host, packet.port)?
      let _ = stub.close()
      "stub"
    } else {
      let reply = server.handle_udp(query_bytes, zone(), split(), upstream, 2s)?
      guard let response = reply else { fail "missing servfail reply" }
      assert is_servfail(response, 7005)
      "servfail"
    }
  }
  assert results[0] == "stub" and results[1] == "servfail"
}

test handle_udp_upstream_timeout_returns_servfail {
  let probe = net.udp_bind("127.0.0.1", 0)?
  let dead_port = probe.port
  let _ = probe.close()
  let upstream = ctl.Endpoint(address: "127.0.0.1", port: dead_port, family: .V4)
  let query_bytes = query(7006, "example.org", resolver.TYPE_A)?
  let reply = server.handle_udp(query_bytes, zone(), [], upstream, 100ms)?
  guard let response = reply else { fail "missing servfail reply" }
  assert is_servfail(response, 7006)
  let qend = question_end(query_bytes)
  assert u16(response, 4) == 1
  assert response.slice(12, qend + 4 - 12) == query_bytes.slice(12, qend + 4 - 12)
}
