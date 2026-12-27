##! Cryptographic device identity, names, addresses and key hygiene.
##!
##! Keys are 32 opaque bytes in their canonical text form (standard base64, the
##! WireGuard key encoding). xnet never invents key material here: this module
##! parses addresses and rejects malformed or weak inputs at boundary points.
##! Ed25519 public keys must be canonical curve encodings that are not in the
##! small-order torsion subgroup, because the pinned runtime's verifier accepts
##! small-order keys.

use bytes
use contracts.error as xerr

## Public key size in bytes for both WireGuard and control-channel identities.
export const KEY_BYTES = 32

## Address family of a mesh address.
export enum IpFamily: Str { V4 = "v4", V6 = "v6" }

## Longest device name, in bytes.
export const NAME_BYTES = 63

## Small-order Ed25519 encodings (the eight torsion points and the two sign
## variants of the points with zero x), in lowercase hexadecimal.
export const SMALL_ORDER_KEYS = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]

## Decodes a base64 key and requires exactly 32 bytes.
export pure key_from_text(text: Str) -> Result[Bytes, Error] {
  let raw = text.base64_decode()?
  if raw.len() != KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"key has {raw.len()} bytes, expected {KEY_BYTES}"))
  }
  Ok(raw)
}

## Requires an existing byte string to be exactly one key.
export pure key_bytes(raw: Bytes) -> Result[Bytes, Error] {
  if raw.len() != KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"key has {raw.len()} bytes, expected {KEY_BYTES}"))
  }
  Ok(raw)
}

## Canonical text form of a key.
export pure key_text(raw: Bytes) -> Result[Str, Error] {
  if raw.len() != KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"key has {raw.len()} bytes, expected {KEY_BYTES}"))
  }
  Ok(raw.base64())
}

## Whether an Ed25519 public key is a canonical non-small-order encoding. The
## pinned runtime verifier accepts small-order keys, so every control key is
## checked here before it is trusted.
export pure ed25519_public_ok(raw: Bytes) -> Bool {
  if raw.len() != KEY_BYTES { return false }
  if !ed25519_canonical(raw) { return false }
  !(raw.hex() in SMALL_ORDER_KEYS)
}

# An Ed25519 encoding is canonical when the y coordinate (low 255 bits) is
# below the field prime 2^255 - 19; the top bit carries the sign of x.
pure ed25519_canonical(raw: Bytes) -> Bool {
  let top = raw.byte_at(31) ?? 0
  var y_high = top
  if top >= 128 { y_high = top - 128 }
  if y_high != 127 { return true }
  for index in range(1, 31) {
    if (raw.byte_at(index) ?? 0) != 255 { return true }
  }
  (raw.byte_at(0) ?? 0) < 237
}

## A lowercase DNS-safe device name: starts with a letter, then letters, digits
## or hyphens, never ending in a hyphen, at most 63 bytes.
export pure name_ok(name: Str) -> Bool {
  name.byte_len() <= NAME_BYTES and rx"^[a-z]([a-z0-9-]*[a-z0-9])?$".matches(name)
}

## Parses dotted-quad IPv4 syntax without leading zeros into four bytes.
export pure ipv4_bytes(text: Str) -> Result[Bytes, Error] {
  let parts = text.split(".")
  if parts.len() != 4 { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {text}")) }
  var values: List[Int] = []
  for part in parts {
    if part.is_empty() or part.byte_len() > 3 { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {text}")) }
    if part.byte_len() > 1 and part.starts_with("0") { return Err(xerr.XnetError.Invalid(f"IPv4 address {text} has a leading zero")) }
    let value = part.parse_int() ?? -1
    if value < 0 or value > 255 { return Err(xerr.XnetError.Invalid(f"invalid IPv4 address {text}")) }
    values = [@values, value]
  }
  bytes.from_ints(values)
}

## Dotted-quad IPv4 syntax without leading zeros.
export pure ipv4_ok(text: Str) -> Bool {
  ipv4_bytes(text) is Ok(_)
}

## Canonical dotted-quad text of four IPv4 bytes.
export pure ipv4_text(raw: Bytes) -> Result[Str, Error] {
  if raw.len() != 4 { return Err(xerr.XnetError.Invalid("IPv4 address must be 4 bytes")) }
  Ok(bytes_text([raw.byte_at(0) ?? 0, raw.byte_at(1) ?? 0, raw.byte_at(2) ?? 0, raw.byte_at(3) ?? 0]))
}

## Canonical dotted-quad form of an IPv4 address.
export pure canonical_ipv4(text: Str) -> Result[Str, Error] {
  ipv4_text(ipv4_bytes(text)?)
}

pure bytes_text(values: List[Int]) -> Str {
  (values |> map { f"{.}" } |> join(".")) ?? ""
}

## Parses IPv6 syntax: up to eight 16-bit hexadecimal groups with at most one
## `::` elision, into 16 bytes. Embedded IPv4 notation is refused.
export pure ipv6_bytes(text: Str) -> Result[Bytes, Error] {
  if text.is_empty() or text.byte_len() > 39 { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {text}")) }
  let halves = text.split("::")
  if halves.len() > 2 { return Err(xerr.XnetError.Invalid(f"invalid IPv6 address {text}")) }
  var left: List[Int] = []
  var right: List[Int] = []
  if halves.len() == 1 {
    left = hex_groups(halves[0])?
    if left.len() != 8 { return Err(xerr.XnetError.Invalid(f"IPv6 address {text} does not have 8 groups")) }
  } else {
    left = hex_groups(halves[0])?
    right = hex_groups(halves[1])?
    if left.len() + right.len() > 7 { return Err(xerr.XnetError.Invalid(f"IPv6 address {text} elides too few groups")) }
  }
  var groups: List[Int] = left
  var zeros = 8 - left.len() - right.len()
  while zeros > 0 {
    groups = [@groups, 0]
    zeros -= 1
  }
  groups = [@groups, @right]
  var raw: List[Int] = []
  for value in groups {
    raw = [@raw, value / 256, value % 256]
  }
  bytes.from_ints(raw)
}

pure hex_groups(text: Str) -> Result[List[Int], Error] {
  if text.is_empty() { return Ok([]) }
  var out: List[Int] = []
  for group in text.split(":") {
    if group.is_empty() or group.byte_len() > 4 { return Err(xerr.XnetError.Invalid(f"invalid IPv6 group {group}")) }
    var value = 0
    for index in range(group.count_chars()) {
      let ch = group[index..index + 1].lower()
      let digit = "0123456789abcdef".find(ch) ?? -1
      if digit < 0 { return Err(xerr.XnetError.Invalid(f"invalid IPv6 group {group}")) }
      value = value * 16 + digit
    }
    out = [@out, value]
  }
  Ok(out)
}

## IPv6 syntax in textual form.
export pure ipv6_ok(text: Str) -> Bool {
  ipv6_bytes(text) is Ok(_)
}

## RFC 5952 canonical lowercase text of 16 IPv6 bytes.
export pure canonical_ipv6(raw: Bytes) -> Result[Str, Error] {
  if raw.len() != 16 { return Err(xerr.XnetError.Invalid("IPv6 address must be 16 bytes")) }
  var groups: List[Int] = []
  for index in range(8) {
    groups = [@groups, (raw.byte_at(index * 2) ?? 0) * 256 + (raw.byte_at(index * 2 + 1) ?? 0)]
  }
  var best_start = -1
  var best_len = 0
  var index = 0
  while index < 8 {
    if groups[index] == 0 {
      var end = index
      while end < 8 and groups[end] == 0 { end += 1 }
      let length = end - index
      if length >= 2 and length > best_len {
        best_start = index
        best_len = length
      }
      index = end
    } else {
      index += 1
    }
  }
  var out = ""
  var position = 0
  while position < 8 {
    if best_len > 0 and position == best_start {
      out = out + "::"
      position += best_len
    } else {
      if position > 0 and !out.ends_with("::") { out = out + ":" }
      let text = format_hex_group(groups[position])
      out = out + text
      position += 1
    }
  }
  Ok(out)
}

pure format_hex_group(value: Int) -> Str {
  let text = format_hex4(value)
  var trimmed = text
  while trimmed.byte_len() > 1 and trimmed.starts_with("0") { trimmed = trimmed[1..] }
  trimmed
}

pure format_hex4(value: Int) -> Str {
  let digits = "0123456789abcdef"
  let d3 = value / 4096
  let d2 = value / 256 % 16
  let d1 = value / 16 % 16
  let d0 = value % 16
  digits[d3..d3 + 1] + digits[d2..d2 + 1] + digits[d1..d1 + 1] + digits[d0..d0 + 1]
}

## Canonical lowercase text of an address: dotted quad for IPv4, RFC 5952 for
## IPv6. Two texts naming the same address always share one key.
export pure address_key(family: IpFamily, text: Str) -> Result[Str, Error] {
  match family {
    V4 => canonical_ipv4(text)
    V6 => canonical_ipv6(ipv6_bytes(text)?)
  }
}

## Whether `text` is a valid address of `family`.
export pure address_ok(family: IpFamily, text: Str) -> Bool {
  match family {
    V4 => ipv4_ok(text)
    V6 => ipv6_ok(text)
  }
}

## Mesh addresses live in RFC 6598 (100.64.0.0/10) and IPv6 ULA (fd00::/8).
export pure mesh_address_ok(family: IpFamily, text: Str) -> Bool {
  match family {
    V4 => {
      let raw = ipv4_bytes(text) ?? bytes.zero(0)?
      raw.len() == 4 and (raw.byte_at(0) ?? 0) == 100 and (raw.byte_at(1) ?? 0) >= 64 and (raw.byte_at(1) ?? 0) <= 127
    }
    V6 => {
      let raw = ipv6_bytes(text) ?? bytes.zero(0)?
      raw.len() == 16 and (raw.byte_at(0) ?? 0) == 253
    }
  }
}

## Whether `text` is a unicast host address suitable as an underlay endpoint or
## DNS server: unspecified, loopback, multicast, broadcast, IPv4 link-local,
## IPv6 link-local and IPv4-mapped/IPv4-compatible IPv6 addresses are refused.
export pure host_address_ok(family: IpFamily, text: Str) -> Bool {
  match family {
    V4 => {
      let raw = ipv4_bytes(text) ?? bytes.zero(0)?
      if raw.len() != 4 { return false }
      let first = raw.byte_at(0) ?? 0
      let second = raw.byte_at(1) ?? 0
      first != 0 and first != 127 and first < 224 and !(first == 169 and second == 254)
    }
    V6 => {
      let raw = ipv6_bytes(text) ?? bytes.zero(0)?
      if raw.len() != 16 { return false }
      let first = raw.byte_at(0) ?? 0
      let second = raw.byte_at(1) ?? 0
      if first == 255 { return false }
      if first == 254 and second >= 128 and second <= 191 { return false }
      if first == 0 and second == 0 {
        var middle_zero = true
        for index in range(2, 15) {
          if (raw.byte_at(index) ?? 0) != 0 { middle_zero = false }
        }
        if middle_zero and (raw.byte_at(15) ?? 0) <= 1 { return false }
        var prefix_zero = true
        for index in range(2, 10) {
          if (raw.byte_at(index) ?? 0) != 0 { prefix_zero = false }
        }
        if prefix_zero and (raw.byte_at(10) ?? 0) == 255 and (raw.byte_at(11) ?? 0) == 255 {
          return false
        }
        if prefix_zero and (raw.byte_at(10) ?? 0) == 0 and (raw.byte_at(11) ?? 0) == 0 {
          return false
        }
      }
      true
    }
  }
}

## Validates a host service port: 1 through 65535.
export pure port_ok(port: Int) -> Bool { port >= 1 and port <= 65535 }

## Validates a unicast transport endpoint.
export pure endpoint_ok(address: Str, port: Int, family: IpFamily) -> Bool {
  host_address_ok(family, address) and port_ok(port)
}
