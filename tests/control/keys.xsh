##! In-process Ed25519 and X25519 key helpers with RFC 8032 and RFC 7748 vectors.

use bytes
use contracts.error as xerr
use contracts.identity as id
use control.keys as keys
use crypto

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

test ed_public_sign_and_keygen_match_rfc8032_vector {
  let seed = hex_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")?
  let expected_public = hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?
  let expected_signature = hex_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")?
  let seed_b64 = seed.base64()
  let public = id.key_from_text(keys.ed_public(seed_b64)?)?
  assert public == expected_public
  let signature = keys.sign(seed_b64, bytes.zero(0)?)?
  assert signature == expected_signature
  assert keys.verify_ed25519(public, bytes.zero(0)?, signature)?
  assert !(keys.verify_ed25519(public, bytes.from_text("other"), signature)?)

  let generated = keys.ed_keygen()?
  let generated_seed = id.key_from_text(generated.seed)?
  let generated_public = id.key_from_text(generated.public)?
  assert generated_seed.len() == id.KEY_BYTES
  assert generated_public.len() == id.KEY_BYTES
  assert id.ed25519_public_ok(generated_public)
  assert keys.ed_public(generated.seed)? == generated.public
  let message = bytes.from_text("xnet-ed25519-keygen-roundtrip")
  let signed = keys.sign(generated.seed, message)?
  assert signed.len() == 64
  assert keys.verify_ed25519(generated_public, message, signed)?
  assert !(keys.verify_ed25519(generated_public, bytes.from_text("xnet-ed25519-keygen-roundtrip!"), signed)?)

  assert keys.ed_public("not-a-key") is Err(_)
  assert keys.ed_public(bytes.zero(31)?.base64()) is Err(_)
  assert keys.sign("not-a-key", message) is Err(_)
  assert keys.sign(bytes.zero(31)?.base64(), message) is Err(_)
  let too_long = bytes.zero(keys.MAX_MESSAGE_BYTES + 1)?
  assert keys.sign(generated.seed, too_long) is Err(_)
}

test x25519_rfc7748_vector_and_wg_keygen {
  let alice_private = hex_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")?
  let alice_public = hex_bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")?
  let bob_private = hex_bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")?
  let bob_public = hex_bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")?
  let expected_shared = hex_bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")?
  assert keys.wg_public(alice_private.base64())? == alice_public.base64()
  assert keys.wg_public(bob_private.base64())? == bob_public.base64()
  assert crypto.x25519_public(alice_private)? == alice_public
  assert crypto.x25519_shared(alice_private, bob_public)? == expected_shared
  assert crypto.x25519_shared(bob_private, alice_public)? == expected_shared

  let generated = keys.wg_keygen()?
  let private = id.key_from_text(generated.private)?
  let public = id.key_from_text(generated.public)?
  assert private.len() == id.KEY_BYTES
  assert public.len() == id.KEY_BYTES
  let first_byte = private.byte_at(0) ?? 255
  let last_byte = private.byte_at(31) ?? 0
  assert first_byte.bit_and(7) == 0
  assert last_byte.bit_and(192) == 64
  assert keys.wg_public(generated.private)? == generated.public
  assert crypto.x25519_public(private)? == public

  assert keys.wg_public("not-a-key") is Err(_)
  assert keys.wg_public(bytes.zero(31)?.base64()) is Err(_)
  assert keys.wg_public(bytes.zero(33)?.base64()) is Err(_)
}
