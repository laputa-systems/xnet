##! Relay frame payload layouts: bounds, round trips and opaque payload preservation.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use relay.frames as frames

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

test bind_and_bind_ack_round_trip {
  let grant_key = key(1)?
  let grant = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
  let v4 = ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4)
  let payload = frames.encode_bind(grant, v4)?
  let decoded = frames.decode_bind(payload)?
  assert decoded.grant == grant
  assert decoded.endpoint == v4
  let v6 = ctl.Endpoint(address: "2001:db8::10", port: 443, family: .V6)
  let decoded6 = frames.decode_bind(frames.encode_bind(grant, v6)?)?
  assert decoded6.endpoint == v6 and decoded6.endpoint.family == .V6

  let ack = frames.encode_bind_ack("alpha", 5000)?
  let ack_decoded = frames.decode_bind_ack(ack)?
  assert ack_decoded.device == "alpha" and ack_decoded.expires_ms == 5000
}

test routed_frames_preserve_opaque_payload {
  let marker = bytes.from_text("PLAINTEXT-MARKER-relay-must-not-read")
  let nested = bytes.concat([bytes.from_ints([0, 1, 2, 3])?, marker])
  let sent = frames.encode_send("beta", nested)?
  let routed = frames.decode_send(sent)?
  assert routed.peer == "beta"
  assert routed.payload == nested
  let delivered = frames.encode_deliver("alpha", nested)?
  let received = frames.decode_deliver(delivered)?
  assert received.peer == "alpha"
  assert received.payload == nested
  assert received.payload.len() == nested.len()

  let empty = frames.keepalive()?
  assert empty.len() == 0
  let rejected = frames.encode_rejected("relay quota exceeded")?
  assert frames.decode_rejected(rejected)? == "relay quota exceeded"
}

test bind_frames_refuse_invalid_grant_and_endpoint {
  let grant_key = key(1)?
  let grant = relay.issue_grant(grant_key, "alpha", 1000, 5000)?
  let v4 = ctl.Endpoint(address: "192.0.2.10", port: 51820, family: .V4)
  assert frames.encode_bind(bytes.zero(41)?, v4) is Err(_)
  assert frames.encode_bind(bytes.zero(frames.MAX_GRANT_BYTES + 1)?, v4) is Err(_)
  assert frames.encode_bind(grant, ctl.Endpoint(address: "999.0.0.1", port: 51820, family: .V4)) is Err(_)
  assert frames.encode_bind(grant, ctl.Endpoint(address: "192.0.2.10", port: 0, family: .V4)) is Err(_)

  let payload = frames.encode_bind(grant, v4)?
  assert frames.decode_bind(payload.slice(0, payload.len() - 1)) is Err(_)
  assert frames.decode_bind(bytes.concat([payload, bytes.from_ints([0])?])) is Err(_)
  assert frames.decode_bind(bytes.from_ints([0, 0])?) is Err(_)
  let too_long = bytes.concat([bytes.pack_be(frames.MAX_GRANT_BYTES + 1, 2)?, payload.slice(2)])
  assert frames.decode_bind(too_long) is Err(_)
  let family_at = 2 + grant.len()
  let bad_family = bytes.concat([payload.slice(0, family_at), bytes.from_ints([9])?, payload.slice(family_at + 1)])
  assert frames.decode_bind(bad_family) is Err(_)
  assert frames.encode_bind_ack("Alpha", 5000) is Err(_)
  assert frames.encode_bind_ack("alpha", -1) is Err(_)
  let ack = frames.encode_bind_ack("alpha", 5000)?
  assert frames.decode_bind_ack(ack.slice(0, ack.len() - 1)) is Err(_)
  assert frames.decode_bind_ack(bytes.concat([ack, bytes.from_ints([0])?])) is Err(_)
  assert frames.decode_bind_ack(bytes.from_ints([0, 0])?) is Err(_)
}

test routed_and_rejected_frames_refuse_bad_shapes {
  assert frames.encode_send("Beta", bytes.zero(0)?) is Err(_)
  assert frames.encode_deliver("", bytes.zero(0)?) is Err(_)
  assert frames.encode_send("beta", bytes.zero(wire.RELAY_BYTES)?) is Err(_)
  assert frames.decode_send(bytes.zero(0)?) is Err(_)
  assert frames.decode_send(bytes.from_ints([0])?) is Err(_)
  assert frames.decode_deliver(bytes.concat([bytes.from_ints([1])?, bytes.from_text("A"), bytes.from_ints([0])?])) is Err(_)
  assert frames.decode_rejected(bytes.zero(0)?) is Err(_)
  assert frames.decode_rejected(bytes.from_ints([2, 65])?) is Err(_)
  let long_reason = "r".repeat(frames.MAX_REASON_BYTES + 1)?
  assert frames.encode_rejected(long_reason) is Err(_)
}
