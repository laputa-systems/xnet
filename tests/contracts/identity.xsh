##! Keys, device names and mesh addresses at the identity boundary.

use bytes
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

test device_names_are_canonical {
  assert id.name_ok("alpha")
  assert id.name_ok("a1-b2")
  assert !id.name_ok("Alpha")
  assert !id.name_ok("1alpha")
  assert !id.name_ok("")
  assert !id.name_ok("a b")
  assert !id.name_ok("a.b")
  assert !id.name_ok("a".repeat(64)?)
}

test ipv4_syntax {
  assert id.ipv4_ok("10.0.0.1")
  assert id.ipv4_ok("0.0.0.0")
  assert id.ipv4_ok("255.255.255.255")
  assert !id.ipv4_ok("256.0.0.1")
  assert !id.ipv4_ok("10.0.0")
  assert !id.ipv4_ok("10.0.0.01")
  assert !id.ipv4_ok("10.0.0.1.2")
  assert !id.ipv4_ok("10.0.0.x")
}

test ipv6_syntax {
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
}

test ports_and_endpoints {
  assert id.port_ok(1) and id.port_ok(65535)
  assert !id.port_ok(0) and !id.port_ok(65536)
  assert id.endpoint_ok("192.0.2.1", 51820, .V4)
  assert id.endpoint_ok("fd00::1", 51820, .V6)
  assert !id.endpoint_ok("fd00::1", 51820, .V4)
  assert !id.endpoint_ok("192.0.2.1", 0, .V4)
}
