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
  let frame = wire.encode_relay(.Send, payload)?
  let decoded = wire.decode_relay(frame)?
  assert decoded.kind == .Send
  assert decoded.payload == payload
  assert wire.encode_relay(.Deliver, bytes.zero(wire.RELAY_BYTES + 1)?) is Err(_)
  assert wire.decode_relay(frame.slice(0, 3)) is Err(_)
  assert wire.decode_relay(bytes.concat([frame, bytes.from_ints([0])?])) is Err(_)
  let declared = bytes.concat([bytes.pack_be(wire.RELAY_BYTES + 2, 4)?, bytes.from_ints([3])?])
  assert wire.decode_relay(declared) is Err(_)
  assert wire.decode_relay(bytes.pack_be(0, 4)?) is Err(_)
}
