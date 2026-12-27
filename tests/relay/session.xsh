##! Pure relay admission, binding, routing, quota, queue and frame-effect rules.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use relay.engine as engine
use relay.frames as frames
use relay.queue as queue
use relay.session as session

pure key(n: Int) -> Result[Bytes] {
  bytes.from_ints([n for _ in range(32)])
}

pure ep(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V4)
}

pure grant(signing_key: Bytes, device: Str, issued_ms: Int, expires_ms: Int) -> Result[Bytes] {
  relay.issue_grant(signing_key, device, issued_ms, expires_ms)
}

test admission_and_binding_lifetimes {
  let grant_key = key(1)?
  let base = session.open(1000, 1000)?
  assert session.open(0, 1000) is Err(_)
  assert session.open(1000, 0) is Err(_)
  let token = grant(grant_key, "alpha", 1000, 5000)?
  let admitted = session.admit(base, grant_key, token, ep("192.0.2.10", 51820), 2000)?
  assert admitted.grant.device == "alpha" and admitted.grant.expires_ms == 5000
  assert admitted.binding.device == "alpha" and admitted.binding.expires_ms == 5000
  assert admitted.binding.bound_ms == 2000 and admitted.binding.last_rx_ms == 2000
  assert admitted.core.table.bindings.len() == 1
  assert session.admit(base, key(2)?, token, ep("192.0.2.10", 51820), 2000) is Err(_)
  assert session.admit(base, grant_key, token, ep("192.0.2.10", 51820), 5000) is Err(_)
  assert session.admit(base, grant_key, token, ep("999.0.0.1", 51820), 2000) is Err(_)
  let tampered = bytes.concat([token.slice(0, 10), bytes.from_ints([98])?, token.slice(11)])
  assert session.admit(base, grant_key, tampered, ep("192.0.2.10", 51820), 2000) is Err(_)

  let long_token = grant(grant_key, "alpha", 0, relay.GRANT_MAX_MS)?
  let capped = session.admit(base, grant_key, long_token, ep("192.0.2.10", 51820), 2000)?
  assert capped.binding.expires_ms == 2000 + relay.MAX_BINDING_MS

  let moved_token = grant(grant_key, "alpha", 1000, 90000)?
  let moved = session.admit(admitted.core, grant_key, moved_token, ep("192.0.2.11", 51821), 3000)?
  assert moved.core.table.bindings.len() == 1
  assert moved.core.table.bindings.get("alpha")?.endpoint.port == 51821

  let beta_token = grant(grant_key, "beta", 700000, 800000)?
  let evicted = session.admit(moved.core, grant_key, beta_token, ep("192.0.2.12", 51822), 700000)?
  assert evicted.core.table.bindings.len() == 1
  assert "beta" in evicted.core.table.bindings and !("alpha" in evicted.core.table.bindings)
}

test routing_is_opaque_bounded_and_charges_quota {
  let grant_key = key(3)?
  let base = session.open(100, 10)?
  let alpha = session.admit(base, grant_key, grant(grant_key, "alpha", 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let both = session.admit(alpha.core, grant_key, grant(grant_key, "beta", 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let opaque = bytes.concat([bytes.from_text("OPAQUE-MARKER"), bytes.from_ints([0, 255, 42])?])
  let routed = session.forward(both.core, "alpha", "beta", opaque, 100)?
  assert routed.target.device == "beta" and routed.charged == opaque.len()
  assert routed.core.forwarded_bytes == opaque.len()
  let deliver = frames.decode_deliver(routed.deliver)?
  assert deliver.peer == "alpha" and deliver.payload == opaque
  assert frames.decode_send(frames.encode_send("beta", opaque)?)? == frames.Routed(peer: "beta", payload: opaque)

  assert session.forward(both.core, "alpha", "gamma", opaque, 100) is Err(_)
  assert session.forward(both.core, "gamma", "beta", opaque, 100) is Err(_)
  assert session.forward(both.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES + 1)?, 100) is Err(_)
  assert session.forward(both.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES - 1)?, 100) is Err(_)
  assert session.forward(both.core, "alpha", "beta", bytes.zero(0)?, 100) is Ok(_)

  let sixty = bytes.zero(60)?
  let spent = session.forward(both.core, "alpha", "beta", sixty, 0)?
  assert session.forward(spent.core, "alpha", "beta", bytes.zero(41)?, 0) is Err(_)
  let emptied = session.forward(spent.core, "alpha", "beta", bytes.zero(40)?, 0)?
  let refilled = session.forward(emptied.core, "alpha", "beta", bytes.zero(10)?, 1000)?
  assert session.forward(refilled.core, "alpha", "beta", bytes.zero(1)?, 1000) is Err(_)
  let beta_fresh = session.forward(both.core, "beta", "alpha", bytes.zero(100)?, 0)?
  assert beta_fresh.charged == 100
  assert session.forward(beta_fresh.core, "beta", "alpha", bytes.zero(1)?, 0) is Err(_)

  let expired_base = session.open(1000, 1000)?
  let short = session.admit(expired_base, grant_key, grant(grant_key, "alpha", 1000, 1500)?, ep("192.0.2.10", 51820), 1000)?
  let expired_target = session.admit(short.core, grant_key, grant(grant_key, "beta", 1000, 5000)?, ep("192.0.2.11", 51821), 1000)?
  assert session.forward(expired_target.core, "alpha", "beta", opaque, 1499) is Ok(_)
  assert session.forward(expired_target.core, "alpha", "beta", opaque, 1500) is Err(_)
  let disconnected = session.disconnect(expired_target.core, "beta")
  assert session.forward(disconnected, "alpha", "beta", opaque, 1200) is Err(_)

  let long_payload = bytes.zero(wire.RELAY_BYTES)?
  assert session.forward(both.core, "alpha", "beta", long_payload, 0) is Err(_)
  let giant = session.open(200000, 200000)?
  let giant_a = session.admit(giant, grant_key, grant(grant_key, "alpha", 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let giant_b = session.admit(giant_a.core, grant_key, grant(grant_key, "beta", 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let max_ok = session.forward(giant_b.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES - 6)?, 0)
  assert max_ok is Ok(_)
  assert session.forward(giant_b.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES - 5)?, 0) is Err(_)

  let opaque_bind = wire.encode_relay(.Bind, frames.encode_bind(grant(grant_key, "gamma", 0, 5000)?, ep("192.0.2.13", 51823))?)?
  let opaque_core = session.open(1000, 1000)?
  let opaque_a = session.admit(opaque_core, grant_key, grant(grant_key, "alpha", 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let opaque_b = session.admit(opaque_a.core, grant_key, grant(grant_key, "beta", 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let carried = session.forward(opaque_b.core, "alpha", "beta", opaque_bind, 100)?
  assert carried.target.device == "beta"
  assert frames.decode_deliver(carried.deliver)?.payload == opaque_bind
  assert !("gamma" in carried.core.table.bindings)
}

test bounded_queue_refuses_backpressure {
  let empty = queue.empty()
  assert queue.fits(empty, 10, 10) and !queue.fits(empty, 11, 10)
  assert !queue.fits(empty, 0, 0)
  assert queue.push(empty, bytes.zero(0)?, 10) is Ok(_)
  assert queue.push(empty, bytes.zero(1)?, 0) is Err(_)
  let six = queue.push(empty, bytes.from_text("abcdef"), 10)?
  assert six.bytes == 6 and queue.fits(six, 4, 10) and !queue.fits(six, 5, 10)
  let full = queue.push(six, bytes.from_text("ghij"), 10)?
  assert full.bytes == 10
  assert queue.push(full, bytes.from_text("k"), 10) is Err(_)
  assert queue.consume(full, -1) is Err(_)
  assert queue.consume(full, 11) is Err(_)
  let three = queue.consume(full, 3)?
  assert three.bytes == 7 and queue.consume(three, 0)?.bytes == 7
  let drained = queue.consume(three, 7)?
  assert drained.bytes == 0 and drained.chunks.is_empty()
  assert queue.consume(drained, 1) is Err(_)

  let chunks = queue.push(queue.push(empty, bytes.from_text("abc"), 6)?, bytes.from_text("def"), 6)?
  let after = queue.consume(chunks, 4)?
  assert after.bytes == 2 and after.chunks.len() == 1 and after.chunks[0] == bytes.from_text("ef")
  let one = queue.consume(after, 1)?
  assert one.bytes == 1 and one.chunks[0] == bytes.from_text("f")
}

test engine_bind_and_send_effects {
  let grant_key = key(5)?
  let base = session.open(1000, 1000)?
  let alpha_bind = frames.encode_bind(grant(grant_key, "alpha", 1000, 5000)?, ep("192.0.2.10", 51820))?
  let bound = engine.bind(base, null, alpha_bind, grant_key, 2000)?
  assert bound.device == "alpha"
  let ack = wire.decode_relay(bound.ack)?
  assert ack.kind == .BindAck
  let ack_payload = frames.decode_bind_ack(ack.payload)?
  assert ack_payload.device == "alpha" and ack_payload.expires_ms == 5000

  let beta_bind = frames.encode_bind(grant(grant_key, "beta", 1000, 5000)?, ep("192.0.2.11", 51821))?
  let both = engine.bind(bound.core, null, beta_bind, grant_key, 2000)?
  let send_payload = frames.encode_send("beta", bytes.from_text("opaque-effect"))?
  let sent = engine.send(both.core, "alpha", send_payload, 2100)?
  assert sent.target == "beta" and sent.charged == bytes.from_text("opaque-effect").len()
  let deliver_frame = wire.decode_relay(sent.frame)?
  assert deliver_frame.kind == .Deliver
  let deliver = frames.decode_deliver(deliver_frame.payload)?
  assert deliver.peer == "alpha" and deliver.payload == bytes.from_text("opaque-effect")
  assert engine.send(both.core, null, send_payload, 2100) is Err(_)
  assert engine.send(both.core, "gamma", send_payload, 2100) is Err(_)
  assert engine.send(both.core, "alpha", frames.encode_send("gamma", bytes.zero(1)?)?, 2100) is Err(_)
  assert engine.keepalive(bytes.zero(0)?) is Ok(_)
  assert engine.keepalive(bytes.from_ints([1])?) is Err(_)
}
