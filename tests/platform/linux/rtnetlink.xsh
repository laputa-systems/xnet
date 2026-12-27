##! Pure netlink encoding and decoding tests for the Linux rtnetlink module.

use bytes
use platform.linux.rtnetlink as rt

test attribute_encoding_and_parse {
  let attr = rt.encode_attr(1, bytes.from_text("abc"))?
  assert attr.hex() == "0700010061626300"
  let aligned = rt.encode_attr(3, bytes.zero(4)?)?
  assert aligned.hex() == "0800030000000000"
  let stream_bytes = bytes.concat([
    attr, aligned, rt.encode_nested_attr(18, attr)?,
  ])
  let parsed = rt.parse_attrs(stream_bytes)?
  assert parsed.len() == 3
  assert parsed[0].kind == 1 and parsed[0].data == bytes.from_text("abc")
  assert parsed[1].kind == 3 and parsed[1].data == bytes.zero(4)?
  assert parsed[2].kind == 18 and parsed[2].data == attr
  let padded = rt.parse_attrs(bytes.concat([attr, bytes.zero(3)?]))?
  assert padded.len() == 1 and padded[0].kind == 1
}

test nested_attribute_encoding {
  let inner = rt.encode_attr(1, bytes.from_text("abc"))?
  let nested = rt.encode_nested_attr(18, inner)?
  assert nested.hex() == "0c0012800700010061626300"
  let link = rt.encode_newlink_kind("wg0", "wireguard")?
  assert link.hex() == "000000000000000000000000000000000800030077673000140012800e000100776972656775617264000000"
  let attrs = rt.parse_attrs(link.slice(16, link.len() - 16))?
  assert attrs.len() == 2 and attrs[0].kind == 3 and attrs[1].kind == 18
  assert attrs[0].data.hex() == "77673000"
  let info = rt.parse_attrs(attrs[1].data)?
  assert info.len() == 1 and info[0].kind == 1 and info[0].data.hex() == "77697265677561726400"
  assert rt.encode_newlink_kind("abcdefghijklmnopq", "wireguard") is Err(_)
  assert rt.encode_newlink_kind("wg0", "") is Err(_)
  assert rt.encode_newlink_kind("wg0\0x", "wireguard") is Err(_)
  assert rt.encode_newlink_kind("wg0", "wire\0guard") is Err(_)
}

test netlink_struct_encoders {
  assert rt.encode_ifinfomsg(0, 0, 3, 1, 1)?.hex() == "00000000030000000100000001000000"
  assert rt.encode_ifinfomsg(0, 0, 3, 0, 1)?.hex() == "00000000030000000000000001000000"
  assert rt.encode_ifaddrmsg(2, 32, 0, 0, 3)?.hex() == "0220000003000000"
  assert rt.encode_ifaddrmsg(10, 128, 0, 0, 7)?.hex() == "0a80000007000000"
  assert rt.encode_rtmsg(2, 32, 254, 4, 253, 1, 0)?.hex() == "02200000fe04fd0100000000"
  assert rt.encode_rtmsg(10, 128, 254, 4, 253, 1, 0)?.hex() == "0a800000fe04fd0100000000"
}

test link_and_address_payloads {
  assert rt.encode_link_flags(3, true)?.hex() == "00000000030000000100000001000000"
  assert rt.encode_link_flags(3, false)?.hex() == "00000000030000000000000001000000"
  assert rt.encode_dellink(3)?.hex() == "00000000030000000000000000000000"
  assert rt.encode_address("100.64.0.1/32", 3)?.hex() == "022000000300000008000200644000010800010064400001"
  assert rt.encode_address("fd00::1/128", 7)?.hex() == "0a8000000700000014000200fd00000000000000000000000000000114000100fd000000000000000000000000000001"
  assert rt.encode_address("100.64.0.1/24", 3)?.hex() == "021800000300000008000200644000010800010064400001"
  assert rt.encode_address("not-a-cidr", 3) is Err(_)
  assert rt.encode_address("100.64.0.1/33", 3) is Err(_)
}

test route_payloads {
  assert rt.encode_route("100.64.0.2/32", 3)?.hex() == "02200000fe04fd010000000008000100644000020800040003000000"
  assert rt.encode_route("fd00::2/128", 3)?.hex() == "0a800000fe04fd010000000014000100fd0000000000000000000000000000020800040003000000"
  assert rt.encode_route("100.64.0.0/24", 3)?.hex() == "02180000fe04fd010000000008000100644000000800040003000000"
  assert rt.encode_route("fd00::/64", 3)?.hex() == "0a400000fe04fd010000000014000100fd0000000000000000000000000000000800040003000000"
  assert rt.encode_route("::/0", 3)?.hex() == "0a000000fe04fd010000000014000100000000000000000000000000000000000800040003000000"
  assert rt.encode_route("bad", 3) is Err(_)
}

test parse_attrs_refuses_malformed {
  assert rt.parse_attrs(bytes.from_ints([8, 0, 1])?) is Err(_)
  assert rt.parse_attrs(bytes.from_ints([4, 0, 1, 0, 1])?) is Err(_)
  assert rt.parse_attrs(bytes.from_ints([3, 0, 1, 0])?) is Err(_)
  assert rt.parse_attrs(bytes.from_ints([4, 0, 1, 0, 0, 0, 0, 0])?) is Err(_)
  assert rt.parse_attrs(bytes.zero(2)?)?.is_empty()
  assert rt.encode_attr(70000, bytes.zero(0)?) is Err(_)
}

test link_up_flag {
  assert rt.is_link_up(1)
  assert rt.is_link_up(3)
  assert !rt.is_link_up(0)
  assert !rt.is_link_up(2)
  assert rt.is_link_up(rt.IFF_UP)
}
