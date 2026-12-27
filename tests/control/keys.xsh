##! Keytool output parsing and Ed25519 verification with fixed vectors.

use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use fs

pure hex_bytes(hex: Str) -> Result[Bytes, Error] {
  if hex.byte_len() % 2 != 0 { return Err(xerr.XnetError.Invalid("odd-length hex")) }
  var values: List[Int] = []
  var index = 0
  while index < hex.byte_len() {
    let high = "0123456789abcdef".find(hex[index..index + 1]) ?? -1
    let low = "0123456789abcdef".find(hex[index + 1..index + 2]) ?? -1
    if high < 0 or low < 0 { return Err(xerr.XnetError.Invalid("invalid hex")) }
    values = [@values, high * 16 + low]
    index += 2
  }
  bytes.from_ints(values)
}

test parse_fields_accepts_keytool_lines_and_refuses_malformed {
  let parsed = keys.parse_fields("wg_private=AAAA\nwg_public=BBBB\n")?
  assert parsed.get("wg_private")? == "AAAA" and parsed.get("wg_public")? == "BBBB"
  let crlf = keys.parse_fields("ed_seed=AAAA\r\ned_public=BBBB\r\n")?
  assert crlf.get("ed_seed")? == "AAAA"
  assert parsed.get("missing") is Err(_)
  assert keys.parse_fields("no-equals") is Err(_)
  assert keys.parse_fields("=value") is Err(_)
  assert keys.parse_fields("Upper=value") is Err(_)
  assert keys.parse_fields("key=") is Err(_)
  assert keys.parse_fields("key=a\nkey=b") is Err(_)
  assert keys.parse_fields("key=a\nkey2=b\nkey3=c\nkey4=d\nkey5=e\nkey6=f\nkey7=g\nkey8=h\nkey9=i") is Err(_)
  assert keys.parse_fields("key=" + "a".repeat(257)?) is Err(_)
}

test verify_ed25519_rfc8032_vector_and_refusals {
  let public = hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?
  let signature = hex_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")?
  assert keys.verify_ed25519(public, bytes.zero(0)?, signature)?
  assert !(keys.verify_ed25519(public, bytes.from_ints([0])?, signature)?)
  let last = signature.byte_at(63) ?? 0
  let flipped = if last == 255 { 254 } else { last + 1 }
  let tampered = bytes.concat([signature.slice(0, 63), bytes.from_ints([flipped])?])
  assert !(keys.verify_ed25519(public, bytes.zero(0)?, tampered)?)

  assert keys.verify_ed25519(bytes.zero(31)?, bytes.zero(0)?, signature) is Err(_)
  assert keys.verify_ed25519(public, bytes.zero(0)?, bytes.zero(63)?) is Err(_)
  assert keys.verify_ed25519(bytes.zero(32)?, bytes.zero(0)?, signature) is Err(_)
  let small_order = hex_bytes(id.SMALL_ORDER_KEYS[0])?
  assert small_order.len() == 32
  assert keys.verify_ed25519(small_order, bytes.zero(0)?, bytes.zero(64)?) is Err(_)
  let non_canonical = hex_bytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")?
  assert keys.verify_ed25519(non_canonical, bytes.zero(0)?, bytes.zero(64)?) is Err(_)
}

test file_based_wrappers_write_private_temp_files_and_clean_up { |ctx| {
  let wg_secret = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
  let wg_public = "WQib82O+IuAN1PmqH5JVW1Jr4IVDpMpcCci5KZR4ZRU="
  let ed_secret = "7/IjURASwI/IrOyVVXprn5nZIg6HJHfsfKbWvzR2lK0="
  let ed_public = "zPZXQfRd4cEEamWJo6/wFcJsB3uQOxsOvQY/zxuwo1I="
  let signature = bytes.zero(64)?.base64()
  let script_lines = [
    "#!/bin/sh",
    "set -eu",
    "cmd=$1",
    "case \"$cmd\" in",
    "  wg-public)",
    "    [ -f \"$2\" ] || exit 11",
    "    [ \"$(cat \"$2\")\" = \"" + wg_secret + "\" ] || exit 12",
    "    printf 'wg_public=%s\\n' '" + wg_public + "'",
    "    ;;",
    "  ed-public)",
    "    [ -f \"$2\" ] || exit 21",
    "    [ \"$(cat \"$2\")\" = \"" + ed_secret + "\" ] || exit 22",
    "    printf 'ed_public=%s\\n' '" + ed_public + "'",
    "    ;;",
    "  ed-sign)",
    "    [ -f \"$2\" ] || exit 31",
    "    [ -f \"$3\" ] || exit 32",
    "    [ \"$(cat \"$2\")\" = \"" + ed_secret + "\" ] || exit 33",
    "    [ \"$(cat \"$3\")\" = \"hello-xnet\" ] || exit 34",
    "    printf 'signature=%s\\n' '" + signature + "'",
    "    ;;",
    "  *)",
    "    exit 40",
    "    ;;",
    "esac",
  ]
  let script = fp"{ctx.temp_root}/fake-keytool"
  script.write((script_lines |> join("\n")) + "\n", mode: 0o755)?
  script.chmod(0o755)
  let work = fp"{ctx.temp_root}/work"
  work.mkdir()?
  work.chmod(0o700)

  assert keys.wg_public(script, wg_secret)? == wg_public
  assert keys.ed_public(script, ed_secret)? == ed_public
  let signed = keys.sign(script, ed_secret, bytes.from_text("hello-xnet"), work)?
  assert signed == bytes.zero(64)?
  var leftovers = 0
  for child in fs.children(work)? { let _ = child; leftovers += 1 }
  assert leftovers == 0

  assert keys.wg_public(script, "not-a-key") is Err(_)
  assert keys.ed_public(script, "not-a-key") is Err(_)
  assert keys.sign(script, ed_secret, bytes.from_text("wrong"), work) is Err(_)
  leftovers = 0
  for child in fs.children(work)? { let _ = child; leftovers += 1 }
  assert leftovers == 0
  let missing_dir = fp"{ctx.temp_root}/missing-dir"
  assert keys.sign(script, ed_secret, bytes.from_text("hello-xnet"), missing_dir) is Err(_)
}}
