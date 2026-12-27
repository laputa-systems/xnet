##! Relay frame helpers over contracts.wire: shapes, opaque payloads and bounds.

use bytes
use contracts.wire as wire
use relay.frames as frames

test bind_and_ack_frames_round_trip {
  let token = bytes.from_ints([0, 255, 7, 9])?
  let bind = wire.decode_relay(frames.bind_frame("alpha", token)?)?
  assert bind.kind == .Bind
  assert (bind.device ?? "") == "alpha"
  assert bind.peer == null
  assert bind.payload == token
  assert frames.delivery(bind) is Err(_)
  let ack = wire.decode_relay(frames.bind_ack_frame("alpha")?)?
  assert ack.kind == .BindAck and (ack.device ?? "") == "alpha" and ack.peer == null and ack.payload.len() == 0
}

test routed_frames_preserve_opaque_payload {
  let marker = bytes.from_text("PLAINTEXT-MARKER-relay-must-not-read")
  let nested = bytes.concat([bytes.from_ints([0, 1, 2, 3])?, marker])
  let sent = wire.decode_relay(frames.send_frame("alpha", "beta", nested)?)?
  assert sent.kind == .Send and (sent.device ?? "") == "alpha" and (sent.peer ?? "") == "beta"
  assert sent.payload == nested
  let delivered = wire.decode_relay(frames.deliver_frame("alpha", "beta", nested)?)?
  let delivery = frames.delivery(delivered)?
  assert delivery.from == "alpha" and delivery.to == "beta"
  assert delivery.payload == nested
  let empty = wire.decode_relay(frames.keepalive_frame("alpha")?)?
  assert empty.kind == .Keepalive and empty.peer == null and empty.payload.len() == 0
  let rejected = wire.decode_relay(frames.rejected_frame("alpha", "relay quota exceeded")?)?
  assert rejected.kind == .Rejected
  assert frames.rejected_text(rejected)? == "relay quota exceeded"
  assert frames.rejected_text(empty) is Err(_)
  let biggest = bytes.zero(wire.RELAY_BYTES)?
  assert (wire.decode_relay(frames.send_frame("alpha", "beta", biggest)?)?.payload.len()) == wire.RELAY_BYTES
}

test frame_helpers_refuse_bad_shapes {
  let token = bytes.from_text("grant-token")
  assert frames.bind_frame("Alpha", token) is Err(_)
  assert frames.bind_frame("alpha", bytes.zero(0)?) is Err(_)
  assert frames.bind_ack_frame("alpha-nope-") is Err(_)
  assert frames.send_frame("alpha", "Beta", token) is Err(_)
  assert frames.send_frame("alpha", "beta", bytes.zero(0)?) is Err(_)
  assert frames.send_frame("alpha", "beta", bytes.zero(wire.RELAY_BYTES + 1)?) is Err(_)
  assert frames.deliver_frame("alpha", "beta", bytes.zero(0)?) is Err(_)
  assert frames.keepalive_frame("Alpha") is Err(_)
  assert frames.rejected_frame("alpha", "") is Err(_)
  let long_reason = "r".repeat(257)?
  assert frames.rejected_frame("alpha", long_reason) is Err(_)
  let bind = frames.bind_frame("alpha", token)?
  assert wire.decode_relay(bind.slice(0, bind.len() - 1)) is Err(_)
  assert wire.decode_relay(bytes.concat([bind, bytes.from_ints([0])?])) is Err(_)
}
