##! Discovery probe v2 encoding, Ed25519 auth vectors and loopback UDP exchange.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use discovery.probe as probe

pure sample_nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([(seed + i) % 200 for i in range(probe.NONCE_BYTES)])
}

pure v4(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V4)
}

pure v6(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V6)
}

pure zero_auth() -> Result[Bytes] {
  bytes.zero(probe.AUTH_BYTES)
}

pure vector_public() -> Result[Bytes] {
  "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".base64_decode()
}

pure vector_nonce() -> Result[Bytes] {
  bytes.from_ints([i for i in range(16)])
}

test encoding_round_trip_is_deterministic {
  let nonce = sample_nonce(7)?
  let payload = bytes.from_ints([0, 255, 1, 254, 42, 127])?
  let auth = zero_auth()?
  let challenge = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth:)
  let encoded = probe.encode(challenge)?
  assert encoded.len() <= probe.MAX_PROBE_BYTES
  assert encoded.len() == 1 + 1 + probe.NONCE_BYTES + 1 + payload.len() + 1 + probe.AUTH_BYTES
  let again = probe.encode(challenge)?
  assert encoded == again
  let decoded = probe.decode(encoded)?
  assert decoded.kind == .Challenge
  assert decoded.nonce == nonce
  assert decoded.endpoint == null
  assert decoded.payload == payload
  assert decoded.auth == auth

  let observed_v4 = v4("192.0.2.7", 51820)
  let answer = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: observed_v4, payload:, auth:)
  let answer_bytes = probe.encode(answer)?
  let decoded_answer = probe.decode(answer_bytes)?
  assert decoded_answer.kind == .Answer
  assert decoded_answer.nonce == nonce
  assert decoded_answer.payload == payload
  assert decoded_answer.auth == auth
  if let ep = decoded_answer.endpoint {
    assert ep == observed_v4 and ep.family == .V4
  } else {
    fail "decoded answer lost its endpoint"
  }

  let observed_v6 = v6("2001:db8::1", 443)
  let answer6 = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: observed_v6, payload: bytes.from_text("opaque-marker"), auth:)
  let decoded6 = probe.decode(probe.encode(answer6)?)?
  if let ep = decoded6.endpoint {
    assert ep == observed_v6 and ep.family == .V6
  } else {
    fail "decoded IPv6 answer lost its endpoint"
  }

  let loopback = v4("127.0.0.1", 41000)
  let observed = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: loopback, payload: bytes.zero(0)?, auth:)
  let decoded_loopback = probe.decode(probe.encode(observed)?)?
  if let ep = decoded_loopback.endpoint {
    assert ep == loopback and probe.observed_endpoint_ok(ep)
  } else {
    fail "an observed loopback endpoint must round trip"
  }
}

test signing_bytes_and_auth_vectors {
  let nonce = vector_nonce()?
  let payload = bytes.from_text("xnet-probe-v2-test")
  let auth = zero_auth()?
  let challenge = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth:)
  let challenge_signed = probe.signing_bytes(challenge)?
  assert challenge_signed.base64() == "eG5ldC1wcm9iZS12MgABAAABAgMEBQYHCAkKCwwNDg8AEnhuZXQtcHJvYmUtdjItdGVzdAAA"
  let challenge_sig = "D7z2Xa089uOYFZnkMoNWcvRbN+Fq/7aUpryjSyerpS3XkkywibGNEgc28OnmsnJ45JVIHqWLWm8rhjMmLIcpDA==".base64_decode()?
  let signed_challenge = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: challenge_sig)
  let public = vector_public()?
  assert probe.verify_auth(signed_challenge, public)?
  assert probe.decode(probe.encode(signed_challenge)?)?.auth == challenge_sig

  let target = v4("192.0.2.7", 51820)
  let answer = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: target, payload:, auth:)
  let answer_signed = probe.signing_bytes(answer)?
  assert answer_signed.base64() == "eG5ldC1wcm9iZS12MgACAAABAgMEBQYHCAkKCwwNDg8AEnhuZXQtcHJvYmUtdjItdGVzdAABCTE5Mi4wLjIuN8ps"
  let answer_sig = "wfpkimf9Tl/Q8Oy8mM5f6E1ntLU1DD0dEu7Pn6dWrPyxTdCYxnPI1WzohecgzEskzsU0oecJWV1Rt6Lbz0bPDQ==".base64_decode()?
  let signed_answer = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: target, payload:, auth: answer_sig)
  assert probe.verify_auth(signed_answer, public)?

  let flipped_last = (challenge_sig.byte_at(63) ?? 0) + 1
  let tampered_sig = bytes.concat([challenge_sig.slice(0, 63), bytes.from_ints([flipped_last % 256])?])
  let tampered = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: tampered_sig)
  assert !(probe.verify_auth(tampered, public)?)
  let swapped = probe.ProbeMessage(kind: .Challenge, nonce: sample_nonce(3)?, endpoint: null, payload:, auth: challenge_sig)
  assert !(probe.verify_auth(swapped, public)?)
  let other_payload = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload: bytes.from_text("xnet-probe-v2-tesu"), auth: challenge_sig)
  assert !(probe.verify_auth(other_payload, public)?)

  let other_public = "OMMfMQXxCJCrDx00V1f8UahLM95wOMys0nF6LjHxni8=".base64_decode()?
  assert !(probe.verify_auth(signed_challenge, other_public)?)
  assert !(probe.verify_auth(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: zero_auth()?), public)?)
  assert probe.verify_auth(signed_challenge, bytes.zero(31)?) is Err(_)
  let small_order_key = bytes.from_ints([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?
  assert probe.verify_auth(signed_challenge, small_order_key) is Err(_)
  let short_auth = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: bytes.zero(63)?)
  assert probe.verify_auth(short_auth, public) is Err(_)
}

test encoding_refuses_bad_messages {
  let nonce = sample_nonce(1)?
  let payload = bytes.from_text("x")
  let auth = zero_auth()?
  let good = v4("192.0.2.7", 51820)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce: bytes.zero(15)?, endpoint: null, payload:, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload: bytes.zero(probe.MAX_PAYLOAD_BYTES + 1)?, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: good, payload:, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: null, payload:, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v4("999.0.0.1", 51820), payload:, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v4("192.0.2.7", 0), payload:, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: ctl.Endpoint(address: "192.0.2.7", port: 51820, family: id.V4), payload: bytes.zero(probe.MAX_PAYLOAD_BYTES)?, auth:)) is Ok(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v4("192.0.2.7", 51820), payload: bytes.zero(probe.MAX_PAYLOAD_BYTES + 1)?, auth:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: bytes.zero(0)?)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: bytes.zero(63)?)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:, auth: bytes.zero(65)?)) is Err(_)
  assert !probe.observed_endpoint_ok(v6("2001:db8::1", 70000))
  assert probe.observed_endpoint_ok(v6("2001:db8::1", 443))

  let encoded = probe.challenge_message(nonce, payload, auth)?
  assert probe.decode(bytes.from_ints([1])?) is Err(_)
  assert probe.decode(bytes.zero(probe.MAX_PROBE_BYTES + 1)?) is Err(_)
  assert probe.decode(bytes.concat([bytes.from_ints([1])?, encoded.slice(1)])) is Err(_)
  assert probe.decode(bytes.concat([encoded.slice(0, 1), bytes.from_ints([9])?, encoded.slice(2)])) is Err(_)
  assert probe.decode(bytes.concat([encoded.slice(0, 18), bytes.from_ints([33])?, encoded.slice(19)])) is Err(_)
  assert probe.decode(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert probe.decode(encoded.slice(0, encoded.len() - probe.AUTH_BYTES)) is Err(_)
  assert probe.decode(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)

  let answer = probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: good, payload: bytes.zero(0)?, auth:))?
  let endpoint_at = 1 + 1 + probe.NONCE_BYTES + 1
  let bad_family = bytes.concat([answer.slice(0, endpoint_at), bytes.from_ints([9])?, answer.slice(endpoint_at + 1)])
  assert probe.decode(bad_family) is Err(_)
  assert probe.decode(answer.slice(0, answer.len() - 1)) is Err(_)
  assert probe.answer_message(answer, good, auth) is Err(_)
  let short_auth = bytes.concat([encoded.slice(0, encoded.len() - 1)])
  assert probe.decode(short_auth) is Err(_)
}

test loopback_udp_echo_observes_endpoint {
  let nonce = sample_nonce(9)?
  let payload = bytes.from_text("xnet-probe-payload")
  let first = probe.loopback_exchange(nonce, payload)?
  assert first.nonce == nonce
  assert first.payload == payload
  assert first.endpoint.address == "127.0.0.1"
  assert first.endpoint.family == .V4
  assert first.endpoint.port >= 1 and first.endpoint.port <= 65535
  let second = probe.loopback_exchange(nonce, payload)?
  assert second.nonce == nonce and second.payload == payload
  assert second.endpoint.address == first.endpoint.address
  assert probe.challenge_message(nonce, payload, zero_auth()?)? == probe.challenge_message(nonce, payload, zero_auth()?)?
}
