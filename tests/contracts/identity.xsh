##! Keys, device names, addresses and key hygiene at the identity boundary.

use bytes
use contracts.error as xerr
use contracts.identity as id

test key_lengths_and_text {
  let raw = bytes.from_ints([7 for _ in range(32)])?
  let text = id.key_text(raw)?
  assert id.key_from_text(text)? == raw
  assert id.key_bytes(raw)? == raw
  assert id.key_from_text("AAAA") is Err(_)
  assert id.key_bytes(bytes.zero(31)?) is Err(_)
  assert id.key_text(bytes.zero(33)?) is Err(_)
}

test small_order_and_non_canonical_ed25519_keys_are_rejected {
  for hex in id.SMALL_ORDER_KEYS {
    let raw = hex_bytes(hex)?
    assert !id.ed25519_public_ok(raw), f"accepted small-order key {hex}"
  }
  assert !id.ed25519_public_ok(id.key_from_text("3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=")?) == false
  assert id.ed25519_public_ok(id.key_from_text("3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=")?)
  assert !id.ed25519_public_ok(bytes.zero(31)?)
  let non_canonical = hex_bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")?
  assert !id.ed25519_public_ok(non_canonical)
  let unreduced = hex_bytes("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")?
  assert !id.ed25519_public_ok(unreduced)
}

proc hex_bytes(hex: Str) -> Result[Bytes] {
  var values: List[Int] = []
  var index = 0
  while index < hex.byte_len() {
    let pair = hex[index..index + 2]
    let high = "0123456789abcdef".find(pair[0..1]) ?? -1
    let low = "0123456789abcdef".find(pair[1..2]) ?? -1
    if high < 0 or low < 0 { return Err(xerr.XnetError.Invalid("invalid hex")) }
    values = [@values, high * 16 + low]
    index += 2
  }
  bytes.from_ints(values)
}

test device_names_are_canonical {
  assert id.name_ok("alpha")
  assert id.name_ok("a1-b2")
  assert id.name_ok("a")
  assert !id.name_ok("Alpha")
  assert !id.name_ok("1alpha")
  assert !id.name_ok("")
  assert !id.name_ok("alpha-")
  assert !id.name_ok("a b")
  assert !id.name_ok("a.b")
  assert !id.name_ok("a".repeat(64)?)
}

test ipv4_syntax_and_canonical_form {
  assert id.ipv4_ok("10.0.0.1")
  assert id.ipv4_ok("0.0.0.0")
  assert id.ipv4_ok("255.255.255.255")
  assert !id.ipv4_ok("256.0.0.1")
  assert !id.ipv4_ok("10.0.0")
  assert !id.ipv4_ok("10.0.0.01")
  assert !id.ipv4_ok("10.0.0.1.2")
  assert !id.ipv4_ok("10.0.0.x")
  assert id.canonical_ipv4("100.64.0.2")? == "100.64.0.2"
  assert id.address_key(.V4, "100.64.0.2")? == "100.64.0.2"
}

test ipv6_syntax_and_canonical_form {
  assert id.ipv6_ok("::")
  assert id.ipv6_ok("::1")
  assert id.ipv6_ok("fd00:1::1")
  assert id.ipv6_ok("2001:db8:0:0:0:0:0:1")
  assert id.ipv6_ok("fd12:3456:789a:1::")
  assert !id.ipv6_ok(":::")
  assert !id.ipv6_ok("fd00::1::2")
  assert !id.ipv6_ok("1:2:3:4:5:6:7:8:9")
  assert !id.ipv6_ok("1:2:3:4:5:6:7")
  assert !id.ipv6_ok("12345::1")
  assert !id.ipv6_ok("fd00:1::g")
  assert !id.ipv6_ok("1:2:3:4:5:6:7::8")
  assert !id.ipv6_ok("")
  assert id.canonical_ipv6(id.ipv6_bytes("fd00:0:0:0:0:0:0:2")?)? == "fd00::2"
  assert id.canonical_ipv6(id.ipv6_bytes("2001:0db8:0000:0000:0000:0000:0000:0001")?)? == "2001:db8::1"
  assert id.canonical_ipv6(id.ipv6_bytes("::")?)? == "::"
  assert id.canonical_ipv6(id.ipv6_bytes("::1")?)? == "::1"
  assert id.canonical_ipv6(id.ipv6_bytes("fd12:3456:789a:0001:0:0:0:0")?)? == "fd12:3456:789a:1::"
  assert id.canonical_ipv6(id.ipv6_bytes("fd00:1:0:0:2:0:0:3")?)? == "fd00:1::2:0:0:3"
  assert id.address_key(.V6, "fd00:0:0:0:0:0:0:2")? == id.address_key(.V6, "FD00::2")?
}

test mesh_and_host_addresses {
  assert id.mesh_address_ok(.V4, "100.64.0.2")
  assert id.mesh_address_ok(.V4, "100.127.255.254")
  assert !id.mesh_address_ok(.V4, "100.128.0.1")
  assert !id.mesh_address_ok(.V4, "10.0.0.1")
  assert id.mesh_address_ok(.V6, "fd00::2")
  assert !id.mesh_address_ok(.V6, "2001:db8::1")
  assert id.host_address_ok(.V4, "192.0.2.1")
  assert id.host_address_ok(.V4, "10.0.0.1")
  assert id.host_address_ok(.V4, "172.16.0.1")
  assert id.host_address_ok(.V4, "192.168.1.1")
  assert !id.host_address_ok(.V4, "0.0.0.0")
  assert !id.host_address_ok(.V4, "127.0.0.1")
  assert !id.host_address_ok(.V4, "127.255.255.254")
  assert !id.host_address_ok(.V4, "224.0.0.1")
  assert !id.host_address_ok(.V4, "255.255.255.255")
  assert !id.host_address_ok(.V4, "169.254.1.1")
  assert id.host_address_ok(.V6, "2001:db8::1")
  assert id.host_address_ok(.V6, "fd00::1")
  assert !id.host_address_ok(.V6, "::")
  assert !id.host_address_ok(.V6, "::1")
  assert !id.host_address_ok(.V6, "ff02::1")
  assert !id.host_address_ok(.V6, "fe80::1")
  assert !id.host_address_ok(.V6, "::ffff:7f00:1")
  assert !id.host_address_ok(.V6, "::ffff:cb00:7107")
  assert !id.host_address_ok(.V6, "::ffff:0:0")
  assert !id.host_address_ok(.V6, "::7f00:1")
}

# The classification cases of anomalyco/blood-p2p `pkg/p2p_core/core_tests.blood`
# (see docs/third-party-notices.md). Two outcomes differ on purpose: xnet takes
# private underlay addresses, because peers may share a LAN, and refuses every
# IPv4-mapped address, a public one included, because the same host has a plain
# IPv4 spelling.
test disguised_and_special_host_addresses {
  for text in ["172.15.0.1", "172.31.255.255", "172.32.0.1", "8.8.8.8"] { assert id.host_address_ok(.V4, text), text }
  for text in ["169.254.169.254", "239.1.2.3", "240.0.0.1"] { assert !id.host_address_ok(.V4, text), text }
  assert id.host_address_ok(.V6, "fd12::1")
  for text in [
    "::ffff:a00:5", "::ffff:a9fe:a9fe", "::ffff:e000:1", "::ffff:101:101", "0:0:0:0:0:ffff:7f00:1",
    "0000:0000::FFFF:7F00:0001", "::ffff:127.0.0.1",
  ] { assert !id.host_address_ok(.V6, text), text }
}

test ipv4_syntax_takes_only_plain_decimal_octets {
  for text in [
    "127.1", "0177.0.0.1", "0x7f.0.0.1", "2130706433", "::ffff:1.2.3.4", "", "1.2.3.", "1.2.3.4.5", "256.0.0.1",
    " 1.2.3.4", "1.2.3.4 ", "1. 2.3.4", "1.2.3.4\n", "+1.2.3.4", "1.2.3.-4", "1_0.2.3.4", "1.2.3.\u{664}",
  ] { assert !id.ipv4_ok(text), f"accepted [{text}]" }
  assert id.canonical_ipv4("1.2.3.4")? == "1.2.3.4"
}

test ports_and_endpoints {
  assert id.port_ok(1) and id.port_ok(65535)
  assert !id.port_ok(0) and !id.port_ok(65536)
  assert id.endpoint_ok("192.0.2.1", 51820, .V4)
  assert id.endpoint_ok("fd00::1", 51820, .V6)
  assert !id.endpoint_ok("fd00::1", 51820, .V4)
  assert !id.endpoint_ok("192.0.2.1", 0, .V4)
  assert !id.endpoint_ok("127.0.0.1", 51820, .V4)
}
