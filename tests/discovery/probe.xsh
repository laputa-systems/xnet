##! Discovery probe encoding, bounds and loopback UDP echo exchange.

use bytes
use contracts.identity as id
use contracts.path as paths
use discovery.probe as probe

pure sample_nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([(seed + i) % 200 for i in range(probe.NONCE_BYTES)])
}

test encoding_round_trip_is_deterministic {
  let nonce = sample_nonce(7)?
  let payload = bytes.from_ints([0, 255, 1, 254, 42, 127])?
  let challenge = probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload:)
  let encoded = probe.encode(challenge)?
  assert encoded.len() <= probe.MAX_PROBE_BYTES
  let again = probe.encode(challenge)?
  assert encoded == again
  let decoded = probe.decode(encoded)?
  assert decoded.kind == .Challenge
  assert decoded.nonce == nonce
  assert decoded.endpoint == null
  assert decoded.payload == payload

  let v4 = paths.Endpoint(address: "192.0.2.7", port: 51820, family: .V4)
  let answer = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v4, payload:)
  let answer_bytes = probe.encode(answer)?
  let decoded_answer = probe.decode(answer_bytes)?
  assert decoded_answer.kind == .Answer
  assert decoded_answer.nonce == nonce
  assert decoded_answer.payload == payload
  if let ep = decoded_answer.endpoint {
    assert ep == v4
  } else {
    fail "decoded answer lost its endpoint"
  }

  let v6 = paths.Endpoint(address: "2001:db8::1", port: 443, family: .V6)
  let answer6 = probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v6, payload: bytes.from_text("opaque-marker"))
  let decoded6 = probe.decode(probe.encode(answer6)?)?
  if let ep = decoded6.endpoint {
    assert ep == v6 and ep.family == .V6
  } else {
    fail "decoded IPv6 answer lost its endpoint"
  }
}

test encoding_refuses_bad_messages {
  let nonce = sample_nonce(1)?
  let payload = bytes.from_text("x")
  let v4 = paths.Endpoint(address: "192.0.2.7", port: 51820, family: .V4)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce: bytes.zero(15)?, endpoint: null, payload:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: null, payload: bytes.zero(probe.MAX_PAYLOAD_BYTES + 1)?)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Challenge, nonce:, endpoint: v4, payload:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: null, payload:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: paths.Endpoint(address: "999.0.0.1", port: 51820, family: .V4), payload:)) is Err(_)
  assert probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: paths.Endpoint(address: "192.0.2.7", port: 0, family: .V4), payload:)) is Err(_)

  let encoded = probe.challenge_message(nonce, payload)?
  assert probe.decode(bytes.from_ints([1])?) is Err(_)
  assert probe.decode(bytes.zero(probe.MAX_PROBE_BYTES + 1)?) is Err(_)
  assert probe.decode(bytes.concat([bytes.from_ints([2])?, encoded.slice(1)])) is Err(_)
  assert probe.decode(bytes.concat([encoded.slice(0, 1), bytes.from_ints([9])?, encoded.slice(2)])) is Err(_)
  assert probe.decode(bytes.concat([encoded.slice(0, 18), bytes.from_ints([33])?, encoded.slice(19)])) is Err(_)
  assert probe.decode(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert probe.decode(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)

  let answer = probe.encode(probe.ProbeMessage(kind: .Answer, nonce:, endpoint: v4, payload: bytes.zero(0)?))?
  let flag_at = 1 + 1 + probe.NONCE_BYTES + 1
  let bad_flag = bytes.concat([answer.slice(0, flag_at), bytes.from_ints([2])?, answer.slice(flag_at + 1)])
  assert probe.decode(bad_flag) is Err(_)
  let family_at = flag_at + 1
  let bad_family = bytes.concat([answer.slice(0, family_at), bytes.from_ints([9])?, answer.slice(family_at + 1)])
  assert probe.decode(bad_family) is Err(_)
  assert probe.decode(answer.slice(0, answer.len() - 1)) is Err(_)
  assert probe.answer_message(answer, v4) is Err(_)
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
  assert probe.challenge_message(nonce, payload)? == probe.challenge_message(nonce, payload)?
}
