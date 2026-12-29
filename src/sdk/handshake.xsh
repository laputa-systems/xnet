##! Rootless SDK handshake: ephemeral X25519 keys, Ed25519 device
##! authentication and transcript-bound directional session keys.
##!
##! The client Hello and server Reply are signed with the devices' control
##! keys over domain-separated, transcript-bound bytes. Both endpoints derive
##! the same X25519 shared secret and expand it with HKDF-SHA256 into one key
##! per direction, bound to the session id and to the exact handshake bodies.

use bytes
use contracts.error as xerr
use control.keys as keys
use crypto
use hash
use random
use sdk.wire as wire

## A generated ephemeral X25519 key pair.
export type Ephemeral = {secret: Bytes, public: Bytes}

## Directional session keys: client-to-server and server-to-client.
export type SessionKeys = {c2s: Bytes, s2c: Bytes}

## A built client Hello with the body that was signed and the ephemeral secret.
export type BuiltHello = {
  hello: Bytes, body: Bytes, sid: Bytes, secret: Bytes, public: Bytes,
}

## A built server Reply with the body that was signed and the ephemeral secret.
export type BuiltReply = {
  reply: Bytes, body: Bytes, sid: Bytes, secret: Bytes, public: Bytes,
}

## Generates one ephemeral X25519 key pair from the OS random source.
export proc ephemeral_keypair() -> Result[Ephemeral, Error] {
  let secret = random.secure_bytes(wire.KEY_BYTES)?
  let public = crypto.x25519_public(secret)?
  Ok(Ephemeral(secret: secret, public: public))
}

## Canonical bytes signed by the client control key over a Hello body.
export pure hello_sign_input(body: Bytes) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    bytes.from_text(wire.HELLO_DOMAIN), bytes.from_ints([0])?, body,
  ]))
}

## Canonical bytes signed by the server control key: the Reply domain, the
## client Hello body and the server Reply body, so a Reply is bound to the
## exact handshake it answers.
export pure reply_sign_input(hello_body: Bytes, reply_body: Bytes) -> Result[Bytes, Error] {
  Ok(bytes.concat([
    bytes.from_text(wire.REPLY_DOMAIN), bytes.from_ints([0])?, hello_body,
    bytes.from_ints([0])?, reply_body,
  ]))
}

## Builds and signs one client Hello with a fresh session id and ephemeral key.
export proc build_hello(seed_b64: Str, device: Str, service: Str) -> Result[BuiltHello, Error] {
  let sid = random.secure_bytes(wire.SID_BYTES)?
  let ephemeral = ephemeral_keypair()?
  let body = wire.encode_hello_fields(wire.HelloFields(
    sid: sid, ephemeral: ephemeral.public, device: device, service: service,
  ))?
  let auth = keys.sign(seed_b64, hello_sign_input(body)?)?
  let hello = bytes.concat([body, auth])
  Ok(BuiltHello(hello: hello, body: body, sid: sid, secret: ephemeral.secret, public: ephemeral.public))
}

## Decodes and verifies one client Hello against the claimed device's control
## public key.
export pure verify_hello(data: Bytes, control_key: Bytes) -> Result[wire.DecodedHello, Error] {
  let decoded = wire.decode_hello(data)?
  guard keys.verify_ed25519(control_key, hello_sign_input(decoded.body)?, decoded.hello.auth)? else {
    return Err(xerr.XnetError.Denied("sdk hello signature does not verify"))
  }
  Ok(decoded)
}

## Builds and signs one server Reply for the exact Hello body it answers.
export proc build_reply(
  seed_b64: Str,
  device: Str,
  hello_body: Bytes,
  sid: Bytes,
  reason: wire.Reason,
  text: Str,
) -> Result[BuiltReply, Error] {
  let ephemeral = ephemeral_keypair()?
  let body = wire.encode_reply_fields(wire.ReplyFields(
    sid: sid, ephemeral: ephemeral.public, reason: reason, device: device, text: text,
  ))?
  let auth = keys.sign(seed_b64, reply_sign_input(hello_body, body)?)?
  let reply = bytes.concat([body, auth])
  Ok(BuiltReply(reply: reply, body: body, sid: sid, secret: ephemeral.secret, public: ephemeral.public))
}

## Decodes and verifies one server Reply against the peer device's control
## public key and the client Hello body it answers.
export pure verify_reply(
  data: Bytes,
  hello_body: Bytes,
  control_key: Bytes,
) -> Result[wire.DecodedReply, Error] {
  let decoded = wire.decode_reply(data)?
  guard keys.verify_ed25519(control_key, reply_sign_input(hello_body, decoded.body)?, decoded.reply.auth)? else {
    return Err(xerr.XnetError.Denied("sdk reply signature does not verify"))
  }
  Ok(decoded)
}

## HKDF-SHA256 expansion of the X25519 secret into directional session keys,
## bound to the session id and to both exact handshake bodies.
export proc session_keys(
  shared: Bytes,
  sid: Bytes,
  hello_body: Bytes,
  reply_body: Bytes,
) -> Result[SessionKeys, Error] {
  if shared.len() != wire.KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"shared secret has {shared.len()} bytes, expected {wire.KEY_BYTES}"))
  }
  if sid.len() != wire.SID_BYTES {
    return Err(xerr.XnetError.Invalid(f"session id has {sid.len()} bytes, expected {wire.SID_BYTES}"))
  }
  let transcript = hash.sha256(bytes.concat([hello_body, reply_body])).base64().base64_decode()?
  let prk = crypto.hkdf_sha256_extract(sid, shared)?
  let zero = bytes.from_ints([0])?
  let domain = bytes.from_text(wire.KEY_DOMAIN)
  let c2s_info = bytes.concat([domain, zero, bytes.from_text("c2s"), zero, transcript])
  let s2c_info = bytes.concat([domain, zero, bytes.from_text("s2c"), zero, transcript])
  let c2s = crypto.hkdf_sha256_expand(prk, c2s_info, wire.KEY_BYTES)?
  let s2c = crypto.hkdf_sha256_expand(prk, s2c_info, wire.KEY_BYTES)?
  Ok(SessionKeys(c2s: c2s, s2c: s2c))
}

## Derives directional session keys on the client side of a handshake.
export proc client_keys(
  client_secret: Bytes,
  server_public: Bytes,
  sid: Bytes,
  hello_body: Bytes,
  reply_body: Bytes,
) -> Result[SessionKeys, Error] {
  let shared = crypto.x25519_shared(client_secret, server_public)?
  session_keys(shared, sid, hello_body, reply_body)
}

## Derives directional session keys on the server side of a handshake.
export proc server_keys(
  server_secret: Bytes,
  client_public: Bytes,
  sid: Bytes,
  hello_body: Bytes,
  reply_body: Bytes,
) -> Result[SessionKeys, Error] {
  let shared = crypto.x25519_shared(server_secret, client_public)?
  session_keys(shared, sid, hello_body, reply_body)
}
