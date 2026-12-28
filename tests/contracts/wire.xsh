##! Control and relay envelope framing: round trips, bounds, and malformed input.

use bytes
use contracts.wire

test envelope_round_trip {
  let body = bytes.from_text("hello xnet")
  let frame = wire.encode_control(.MapSnapshot, body)?
  let decoded = wire.decode_control(frame)?
  assert decoded.kind == .MapSnapshot
  assert decoded.body == body
}

test control_kinds_round_trip {
  let kinds: List[wire.ControlKind] = [.Hello, .Enroll, .EnrollResult, .MapSnapshot, .MapDelta, .Acknowledge, .Revoke, .Rotate, .Refused]
  for kind in kinds {
    let frame = wire.encode_control(kind, bytes.zero(0)?)?
    assert wire.decode_control(frame)?.kind == kind
  }
}

test control_refuses_bad_frames {
  let good = wire.encode_control(.MapDelta, bytes.from_text("x"))?
  let short = bytes.from_ints([1, 5])?
  assert wire.decode_control(short) is Err(_)
  let bad_version = bytes.concat([bytes.from_ints([2])?, good.slice(1)])
  assert wire.decode_control(bad_version) is Err(_)
  let bad_kind = bytes.concat([good.slice(0, 1), bytes.from_ints([200])?, good.slice(2)])
  assert wire.decode_control(bad_kind) is Err(_)
  let trailing = bytes.concat([good, bytes.from_ints([0])?])
  assert wire.decode_control(trailing) is Err(_)
  let lying = bytes.concat([good.slice(0, 2), bytes.pack_be(99, 4)?, good.slice(6)])
  assert wire.decode_control(lying) is Err(_)
}

test control_refuses_oversized_body {
  let too_big = bytes.zero(wire.CONTROL_BYTES + 1)?
  assert wire.encode_control(.Enroll, too_big) is Err(_)
  let largest = bytes.zero(wire.CONTROL_BYTES)?
  let frame = wire.encode_control(.Enroll, largest)?
  assert wire.decode_control(frame)?.body.len() == wire.CONTROL_BYTES
}

test relay_round_trip_and_bounds {
  let payload = bytes.from_text("opaque wireguard packet")
  let frame = wire.encode_relay(.Send, "alpha", "beta", payload)?
  let decoded = wire.decode_relay(frame)?
  assert decoded.kind == .Send
  assert (decoded.device ?? "") == "alpha"
  assert (decoded.peer ?? "") == "beta"
  assert decoded.payload == payload
  let max_payload = bytes.zero(wire.RELAY_BYTES)?
  let big = wire.encode_relay(.Deliver, "beta", "alpha", max_payload)?
  assert wire.decode_relay(big)?.payload.len() == wire.RELAY_BYTES
  assert wire.encode_relay(.Deliver, "beta", "alpha", bytes.zero(wire.RELAY_BYTES + 1)?) is Err(_)
  assert wire.decode_relay(frame.slice(0, 3)) is Err(_)
  assert wire.decode_relay(bytes.concat([frame, bytes.from_ints([0])?])) is Err(_)
  let declared = bytes.concat([bytes.pack_be(wire.RELAY_BYTES + 2, 4)?, bytes.from_ints([3])?])
  assert wire.decode_relay(declared) is Err(_)
  assert wire.decode_relay(bytes.pack_be(0, 4)?) is Err(_)
}

test relay_shapes_are_enforced {
  let payload = bytes.from_text("token")
  let bind = wire.encode_relay(.Bind, "alpha", null, payload)?
  let decoded = wire.decode_relay(bind)?
  assert decoded.kind == .Bind and (decoded.device ?? "") == "alpha" and decoded.peer == null
  assert wire.encode_relay(.Bind, "alpha", "beta", payload) is Err(_)
  assert wire.encode_relay(.Bind, "alpha", null, bytes.zero(0)?) is Err(_)
  assert wire.encode_relay(.Bind, null, null, payload) is Err(_)
  assert wire.encode_relay(.Bind, "Alpha", null, payload) is Err(_)
  let ack = wire.decode_relay(wire.encode_relay(.BindAck, "alpha", null, bytes.zero(0)?)?)?
  assert ack.kind == .BindAck and ack.peer == null
  assert wire.encode_relay(.BindAck, "alpha", "beta", bytes.zero(0)?) is Err(_)
  assert wire.encode_relay(.Send, "alpha", null, payload) is Err(_)
  assert wire.encode_relay(.Send, "alpha", "beta", bytes.zero(0)?) is Err(_)
  let keepalive = wire.decode_relay(wire.encode_relay(.Keepalive, "alpha", null, bytes.zero(0)?)?)?
  assert keepalive.kind == .Keepalive
  assert wire.encode_relay(.Keepalive, "alpha", null, payload) is Err(_)
  assert wire.encode_relay(.Rejected, "alpha", null, bytes.zero(0)?) is Err(_)
  let rejected = wire.decode_relay(wire.encode_relay(.Rejected, "alpha", null, bytes.from_text("expired"))?)?;
  assert rejected.payload == bytes.from_text("expired")
  let long_reason = wire.encode_relay(.Rejected, "alpha", null, bytes.zero(300)?)
  assert long_reason is Err(_)
  let forged_name_len = bytes.concat([bytes.pack_be(4, 4)?, bytes.from_ints([1, 65, 0])?])
  assert wire.decode_relay(forged_name_len) is Err(_)
  let short_names = bytes.concat([bytes.pack_be(3, 4)?, bytes.from_ints([3, 9, 9])?])
  assert wire.decode_relay(short_names) is Err(_)
  let mismatch = bytes.concat([bytes.pack_be(4, 4)?, bytes.from_ints([2, 1, 1])?, bytes.zero(0)?])
  assert wire.decode_relay(mismatch) is Err(_)
}

test relay_deliver_envelope_matches_encoded_deliver {
  let payload = bytes.from_ints([i % 251 for i in range(1200)])?
  let sent = wire.encode_relay(.Send, "alpha", "beta", payload)?
  let decoded = wire.decode_relay(sent)?
  assert decoded.envelope == sent
  let expected = wire.encode_relay(.Deliver, "alpha", "beta", payload)?
  let deliver = wire.relay_deliver_envelope(decoded.envelope)?
  assert deliver == expected
  assert wire.decode_relay(deliver)?.kind == .Deliver
  assert wire.relay_deliver_envelope(expected) is Err(_)
  assert wire.relay_deliver_envelope(sent.slice(0, 6)) is Err(_)
}
