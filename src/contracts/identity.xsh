##! Cryptographic device identity, names and mesh address syntax.
##!
##! Keys are 32 opaque bytes in their canonical text form (standard base64, the
##! WireGuard key encoding). xnet never invents key material here: this module
##! only checks lengths, names and address syntax at boundary points.

use bytes
use contracts.error as xerr

## Public key size in bytes for both WireGuard and control-channel identities.
export const KEY_BYTES = 32

## Address family of a mesh address.
export enum IpFamily: Str { V4 = "v4", V6 = "v6" }

## Longest device name, in bytes.
export const NAME_BYTES = 63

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

## A lowercase DNS-safe device name: starts with a letter, then letters, digits
## or hyphens, at most 63 bytes.
export pure name_ok(name: Str) -> Bool {
  name.byte_len() <= NAME_BYTES and rx"^[a-z][a-z0-9-]*$".matches(name)
}

## Dotted-quad IPv4 syntax without leading zeros.
export pure ipv4_ok(text: Str) -> Bool {
  let parts = text.split(".")
  if parts.len() != 4 { return false }
  for part in parts {
    if part.is_empty() or part.byte_len() > 3 { return false }
    if part.byte_len() > 1 and part.starts_with("0") { return false }
    let value = part.parse_int() ?? -1
    if value < 0 or value > 255 { return false }
  }
  true
}

## IPv6 syntax in textual form: up to eight 16-bit hexadecimal groups, with at
## most one `::` elision. Embedded IPv4 notation is refused.
export pure ipv6_ok(text: Str) -> Bool {
  if text.is_empty() or text.byte_len() > 39 { return false }
  let halves = text.split("::")
  if halves.len() > 2 { return false }
  if halves.len() == 1 { return groups_ok(halves[0]) and halves[0].split(":").len() == 8 }
  let left = group_count(halves[0])
  let right = group_count(halves[1])
  left >= 0 and right >= 0 and left + right <= 7
}

pure group_count(text: Str) -> Int {
  return 0 when text.is_empty()
  return -1 unless groups_ok(text)
  text.split(":").len()
}

pure groups_ok(text: Str) -> Bool {
  if text.is_empty() { return false }
  for group in text.split(":") {
    if group.is_empty() or group.byte_len() > 4 { return false }
    return false unless rx"^[0-9A-Fa-f]+$".matches(group)
  }
  true
}

## Whether `text` is a valid address of `family`.
export pure address_ok(family: IpFamily, text: Str) -> Bool {
  match family {
    V4 => ipv4_ok(text)
    V6 => ipv6_ok(text)
  }
}

## Validates a host service port: 1 through 65535.
export pure port_ok(port: Int) -> Bool { port >= 1 and port <= 65535 }

## Validates a UDP endpoint port: 1 through 65535.
export pure endpoint_ok(address: Str, port: Int, family: IpFamily) -> Bool {
  address_ok(family, address) and port_ok(port)
}
