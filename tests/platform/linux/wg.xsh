##! Pure generic-netlink encoding and readback decoding tests for kernel WireGuard.

use bytes
use contracts.identity as id
use platform.linux.rtnetlink as rt
use platform.linux.wg

pure hex_nibble(code: Int) -> Int {
  if code >= 48 and code <= 57 { return code - 48 }
  if code >= 97 and code <= 102 { return code - 87 }
  if code >= 65 and code <= 70 { return code - 55 }
  -1
}

pure hex_bytes(text: Str) -> Result[Bytes, Error] {
  if text.byte_len() % 2 != 0 { fail "hex text has odd length" }
  var values: List[Int] = []
  var index = 0
  while index < text.byte_len() {
    let high = hex_nibble(text.byte_at(index) ?? -1)
    let low = hex_nibble(text.byte_at(index + 1) ?? -1)
    if high < 0 or low < 0 { fail "hex text has a non-hex digit" }
    values = [@values, high * 16 + low]
    index += 2
  }
  bytes.from_ints(values)
}

pure sample_key() -> Bytes {
  id.key_from_text("uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=")?
}

test sockaddr_and_request_encoding {
  assert wg.encode_sockaddr_in("127.0.0.1", 51831)?.hex() == "0200ca777f0000010000000000000000"
  assert wg.encode_sockaddr_in("10.99.1.2", 51820)?.hex() == "0200ca6c0a6301020000000000000000"
  assert wg.encode_sockaddr_in("fd00::1", 51820) is Err(_)
  assert wg.encode_sockaddr_in("127.0.0.1", 0) is Err(_)
  assert wg.encode_get_device_payload("wg0")?.hex() == "000100000800020077673000"
  assert wg.encode_get_device_payload("") is Err(_)
  assert wg.encode_newlink_wireguard("wg0")?.hex() == "000000000000000000000000000000000800030077673000140012800e000100776972656775617264000000"
}

test set_device_payload_encoding {
  let key = hex_bytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")?
  let payload = wg.encode_set_device_payload("wg0", key, 51820)?
  assert payload.slice(0, 4).hex() == "01010000"
  let attrs = rt.parse_attrs(payload.slice(4, payload.len() - 4))?
  assert attrs.len() == 3
  assert attrs[0].kind == 2 and attrs[0].data.hex() == "77673000"
  assert attrs[1].kind == 3 and attrs[1].data == key
  assert attrs[2].kind == 6 and attrs[2].data.hex() == "6cca"
  assert wg.encode_set_device_payload("wg0", bytes.zero(31)?, 51820) is Err(_)
  assert wg.encode_set_device_payload("wg0", key, 0) is Err(_)
}

test add_peer_payload_encoding {
  let peer_key = sample_key()
  let payload = wg.encode_add_peer_payload(
    "wg0", peer_key, "127.0.0.1:51831", ["100.64.0.2/32", "fd00::2/128"],
  )?
  assert payload.slice(0, 4).hex() == "01010000"
  let attrs = rt.parse_attrs(payload.slice(4, payload.len() - 4))?
  assert attrs.len() == 2 and attrs[0].kind == 2 and attrs[1].kind == 8
  let containers = rt.parse_attrs(attrs[1].data)?
  assert containers.len() == 1
  let peer_attrs = rt.parse_attrs(containers[0].data)?
  assert peer_attrs.len() == 4
  assert peer_attrs[0].kind == 1 and peer_attrs[0].data == peer_key
  assert peer_attrs[1].kind == 3 and peer_attrs[1].data.hex() == "02000000"
  assert peer_attrs[2].kind == 4 and peer_attrs[2].data.hex() == "0200ca777f0000010000000000000000"
  assert peer_attrs[3].kind == 9
  let allowed = rt.parse_attrs(peer_attrs[3].data)?
  assert allowed.len() == 2
  let v4 = rt.parse_attrs(allowed[0].data)?
  assert v4.len() == 3
  assert v4[0].kind == 1 and v4[0].data.hex() == "0200"
  assert v4[1].kind == 2 and v4[1].data.hex() == "64400002"
  assert v4[2].kind == 3 and v4[2].data.hex() == "20"
  let v6 = rt.parse_attrs(allowed[1].data)?
  assert v6[0].kind == 1 and v6[0].data.hex() == "0a00"
  assert v6[1].kind == 2 and v6[1].data.hex() == "fd000000000000000000000000000002"
  assert v6[2].kind == 3 and v6[2].data.hex() == "80"
  let minimal = wg.encode_peer(peer_key, null, [])?
  let minimal_outer = rt.parse_attrs(minimal)?
  assert minimal_outer.len() == 1
  let minimal_attrs = rt.parse_attrs(minimal_outer[0].data)?
  assert minimal_attrs.len() == 2
  assert wg.encode_peer(bytes.zero(31)?, null, ["100.64.0.2/32"]) is Err(_)
  assert wg.encode_add_peer_payload("wg0", peer_key, "not-an-endpoint", ["100.64.0.2/32"]) is Err(_)
  assert wg.encode_add_peer_payload("wg0", peer_key, "127.0.0.1:51831", ["100.64.0.2"]) is Err(_)
}

test remove_peer_payload_encoding {
  let peer_key = sample_key()
  let payload = wg.encode_remove_peer_payload("wg0", peer_key)?
  assert payload.slice(0, 4).hex() == "01010000"
  let attrs = rt.parse_attrs(payload.slice(4, payload.len() - 4))?
  assert attrs.len() == 2 and attrs[0].kind == 2 and attrs[1].kind == 8
  let containers = rt.parse_attrs(attrs[1].data)?
  assert containers.len() == 1
  let peer_attrs = rt.parse_attrs(containers[0].data)?
  assert peer_attrs.len() == 2
  assert peer_attrs[0].kind == 1 and peer_attrs[0].data == peer_key
  assert peer_attrs[1].kind == 3 and peer_attrs[1].data.hex() == "01000000"
  assert wg.encode_remove_peer_payload("wg0", bytes.zero(31)?) is Err(_)
}

test decode_device_from_kernel_reply {
  let fixture = hex_bytes("0001000008000100050000000800020077673000240003001111111111111111111111111111111111111111111111111111111111111111240004002222222222222222222222222222222222222222222222222222222222222222060006006cca0000b4000880b0000080240001003333333333333333333333333333333333333333333333333333333333333333140004000200ca777f0000010000000000000000480009801c00008006000100020000000800020064400002050003002000000028000080060001000a00000014000200fd00000000000000000000000000000205000300800000001400060000f153650000000000000000000000000c00070039300000000000000c000800851a000000000000")?
  let device = wg.decode_device([fixture], "wg0")?
  assert device.ifname == "wg0" and device.ifindex == 5 and device.listen_port == 51820
  if let key = device.private_key { assert key.hex() == "1111111111111111111111111111111111111111111111111111111111111111" }
  if let key = device.public_key { assert key.hex() == "2222222222222222222222222222222222222222222222222222222222222222" }
  assert device.peers.len() == 1
  let peer = device.peers[0]
  assert peer.public_key.hex() == "3333333333333333333333333333333333333333333333333333333333333333"
  assert (peer.endpoint ?? "") == "127.0.0.1:51831"
  assert peer.allowed_ips == ["100.64.0.2/32", "fd00::2/128"]
  assert peer.last_handshake_sec == 1700000000
  assert peer.persistent_keepalive == 0
  assert peer.rx_bytes == 12345 and peer.tx_bytes == 6789
  assert wg.decode_device([fixture], "wg1") is Err(_)
  assert wg.decode_device([], "wg0") is Err(_)
  assert wg.decode_device([fixture, fixture], "wg0") is Err(_)
  assert wg.decode_device([fixture, bytes.from_ints([0, 1])?], "wg0") is Err(_)
  assert wg.decode_device([bytes.from_ints([0, 1])?], "wg0") is Err(_)
  let truncated = hex_bytes("0001000008000100")?
  assert wg.decode_device([truncated], "wg0") is Err(_)
}
