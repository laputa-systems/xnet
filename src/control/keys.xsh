##! In-process Ed25519 and X25519 key helpers over the pinned XSH crypto
##! primitives (Graviola): key generation, public-key derivation and signing
##! run in this process with no external process, no secret in argv and no
##! secret temp files. Verification refuses small-order or non-canonical
##! Ed25519 public keys because the runtime verifier accepts them.

use bytes
use contracts.error as xerr
use contracts.identity as id
use crypto
use random

## Most bytes a signed message may carry.
export const MAX_MESSAGE_BYTES = 4194304

## One generated X25519 WireGuard key pair in base64 text.
export type WgKeypair = {private: Str, public: Str}

## One generated Ed25519 control key pair in base64 text.
export type EdKeypair = {seed: Str, public: Str}

## Verifies one Ed25519 signature after refusing small-order or non-canonical
## public keys.
export pure verify_ed25519(public: Bytes, message: Bytes, signature: Bytes) -> Result[Bool, Error] {
  if public.len() != id.KEY_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.KEY_BYTES, received: public.len()))
  }
  guard id.ed25519_public_ok(public) else {
    return Err(xerr.XnetError.Denied("public key is small-order or non-canonical"))
  }
  if signature.len() != 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: signature.len()))
  }
  crypto.ed25519_verify(message, public, signature)
}

## Generates one WireGuard X25519 key pair. The random private scalar is
## clamped as RFC 7748 specifies (`b[0] &= 248`, `b[31] = (b[31] & 127) | 64`)
## before it is stored in base64.
export proc wg_keygen() -> Result[WgKeypair, Error] {
  let raw = random.secure_bytes(id.KEY_BYTES)?
  let first_byte = raw.byte_at(0) ?? 0
  let last_byte = raw.byte_at(id.KEY_BYTES - 1) ?? 0
  let first = bytes.from_ints([first_byte.bit_and(248)])?
  let last = bytes.from_ints([last_byte.bit_and(127).bit_or(64)])?
  let private = bytes.concat([first, raw.slice(1, id.KEY_BYTES - 2), last])
  let public = crypto.x25519_public(private)?
  Ok(WgKeypair(private: private.base64(), public: public.base64()))
}

## Derives the WireGuard public key for one base64 private key.
export proc wg_public(private_b64: Str) -> Result[Str, Error] {
  let raw = id.key_from_text(private_b64)?
  Ok(crypto.x25519_public(raw)?.base64())
}

## Generates one Ed25519 control key pair from a fresh 32-byte seed.
export proc ed_keygen() -> Result[EdKeypair, Error] {
  let seed = random.secure_bytes(id.KEY_BYTES)?
  let public = crypto.ed25519_public(seed)?
  guard id.ed25519_public_ok(public) else {
    return Err(xerr.XnetError.Denied("derived Ed25519 public key is small-order or non-canonical"))
  }
  Ok(EdKeypair(seed: seed.base64(), public: public.base64()))
}

## Derives the Ed25519 public key for one base64 seed.
export proc ed_public(seed_b64: Str) -> Result[Str, Error] {
  let raw = id.key_from_text(seed_b64)?
  let public = crypto.ed25519_public(raw)?
  guard id.ed25519_public_ok(public) else {
    return Err(xerr.XnetError.Denied("derived Ed25519 public key is small-order or non-canonical"))
  }
  Ok(public.base64())
}

## Signs `message` in process with the Ed25519 seed `seed_b64`.
export proc sign(seed_b64: Str, message: Bytes) -> Result[Bytes, Error] {
  let seed = id.key_from_text(seed_b64)?
  if message.len() > MAX_MESSAGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_MESSAGE_BYTES, received: message.len()))
  }
  let signature = crypto.ed25519_sign(seed, message)?
  if signature.len() != 64 {
    return Err(xerr.XnetError.Bounds(limit: 64, received: signature.len()))
  }
  Ok(signature)
}
