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

pure nonce(seed: Int) -> Result[Bytes] {
  bytes.from_ints([seed for _ in range(relay.NONCE_BYTES)])
}

pure ep(address: Str, port: Int) -> ctl.Endpoint {
  ctl.Endpoint(address:, port:, family: .V4)
}

pure grant(signing_key: Bytes, device: Str, nonce_seed: Int, issued_ms: Int, expires_ms: Int) -> Result[Bytes] {
  let n = nonce(nonce_seed)?
  relay.issue_grant(signing_key, "relay-a", device, n, issued_ms, expires_ms)
}

pure frame_of(encoded: Bytes) -> Result[wire.RelayFrame] {
  wire.decode_relay(encoded)
}

test admission_and_binding_lifetimes {
  let grant_key = key(1)?
  let base = session.open(1000, 1000)?
  assert session.open(0, 1000) is Err(_)
  assert session.open(1000, 0) is Err(_)
  assert session.open(relay.MAX_QUOTA + 1, 1000) is Err(_)
  assert session.open(1000, relay.MAX_QUOTA + 1) is Err(_)
  let token = grant(grant_key, "alpha", 1, 1000, 5000)?
  let admitted = session.admit(base, grant_key, "relay-a", token, ep("192.0.2.10", 51820), 2000)?
  assert admitted.grant.device == "alpha" and admitted.grant.relay == "relay-a"
  assert admitted.grant.issued_ms == 1000 and admitted.grant.expires_ms == 5000
  assert admitted.grant.nonce == nonce(1)?
  assert admitted.binding.device == "alpha" and admitted.binding.bound_ms == 2000
  assert admitted.binding.last_rx_ms == 2000 and admitted.binding.expires_ms == 5000
  assert admitted.binding.endpoint.port == 51820
  assert admitted.core.table.bindings.len() == 1 and admitted.core.table.nonces.len() == 1

  assert session.admit(base, grant_key, "relay-b", token, ep("192.0.2.10", 51820), 2000) is Err(_)
  assert session.admit(base, key(2)?, "relay-a", token, ep("192.0.2.10", 51820), 2000) is Err(_)
  assert session.admit(base, grant_key, "relay-a", token, ep("192.0.2.10", 51820), 5000) is Err(_)
  assert session.admit(base, grant_key, "relay-a", token, ep("192.0.2.10", 0), 2000) is Err(_)
  assert session.admit(base, grant_key, "relay-a", token, ep("127.0.0.1", 51820), 2000) is Err(_)
  let tampered = bytes.concat([token.slice(0, token.len() - 1), bytes.from_ints([(token.byte_at(token.len() - 1) ?? 0) + 1])?])
  assert session.admit(base, grant_key, "relay-a", tampered, ep("192.0.2.10", 51820), 2000) is Err(_)

  assert session.admit(admitted.core, grant_key, "relay-a", token, ep("192.0.2.10", 51820), 2100) is Err(_)
  let second = grant(grant_key, "alpha", 2, 3000, 9000)?
  let moved = session.admit(admitted.core, grant_key, "relay-a", second, ep("192.0.2.11", 51821), 3000)?
  assert moved.core.table.bindings.len() == 1 and moved.core.table.nonces.len() == 2
  assert moved.binding.endpoint.port == 51821 and moved.binding.bound_ms == 3000
  assert moved.binding.expires_ms == 9000

  let long_token = grant(grant_key, "alpha", 3, 0, relay.GRANT_MAX_MS)?
  let capped = session.admit(base, grant_key, "relay-a", long_token, ep("192.0.2.10", 51820), 2000)?
  assert capped.binding.expires_ms == 2000 + relay.MAX_BINDING_MS

  let beta_token = grant(grant_key, "beta", 4, 600000, 700000)?
  let evicted = session.admit(admitted.core, grant_key, "relay-a", beta_token, ep("192.0.2.12", 51822), 600000)?
  assert evicted.core.table.bindings.len() == 1
  assert "beta" in evicted.core.table.bindings and !("alpha" in evicted.core.table.bindings)
  assert evicted.core.table.nonces.len() == 2
  assert evicted.binding.expires_ms == 700000
  assert session.forward(evicted.core, "alpha", "beta", bytes.zero(1)?, 600000) is Err(_)
}

test routing_is_opaque_bounded_and_charges_quota {
  let grant_key = key(3)?
  let base = session.open(200, 100)?
  let alpha = session.admit(base, grant_key, "relay-a", grant(grant_key, "alpha", 1, 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let both = session.admit(alpha.core, grant_key, "relay-a", grant(grant_key, "beta", 2, 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let opaque = bytes.concat([bytes.from_text("OPAQUE-MARKER"), bytes.from_ints([0, 255, 42])?])
  let routed = session.forward(both.core, "alpha", "beta", opaque, 0)?
  assert routed.target.device == "beta" and routed.charged == opaque.len() + session.CHARGE_OVERHEAD
  assert routed.core.forwarded_bytes == opaque.len() + session.CHARGE_OVERHEAD

  assert session.forward(both.core, "alpha", "gamma", opaque, 0) is Err(_)
  assert session.forward(both.core, "gamma", "beta", opaque, 0) is Err(_)
  assert session.forward(both.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES + 1)?, 0) is Err(_)
  let opaque_bind = wire.encode_relay(.Bind, "gamma", null, grant(grant_key, "gamma", 9, 0, 5000)?)?
  let carried = session.forward(both.core, "alpha", "beta", opaque_bind, 0)?
  assert !("gamma" in carried.core.table.bindings)

  let first = session.forward(both.core, "alpha", "beta", bytes.zero(20)?, 0)?
  assert first.charged == 20 + session.CHARGE_OVERHEAD
  assert first.core.quotas.get("alpha")?.available == 164
  assert session.forward(first.core, "alpha", "beta", bytes.zero(149)?, 0) is Err(_)
  let second = session.forward(first.core, "alpha", "beta", bytes.zero(139)?, 0)?
  assert second.charged == 139 + session.CHARGE_OVERHEAD
  assert second.core.quotas.get("alpha")?.available == 9
  assert session.forward(second.core, "alpha", "beta", bytes.zero(1)?, 0) is Err(_)
  let refilled = session.forward(second.core, "alpha", "beta", bytes.zero(1)?, 100)?
  assert refilled.charged == 1 + session.CHARGE_OVERHEAD
  assert refilled.core.quotas.get("alpha")?.available == 2
  assert session.forward(refilled.core, "alpha", "beta", bytes.zero(1)?, 100) is Err(_)
  assert session.forward(refilled.core, "alpha", "beta", bytes.zero(1)?, 50) is Err(_)

  let isolated = session.admit(base, grant_key, "relay-a", grant(grant_key, "alpha", 5, 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let isolated_both = session.admit(isolated.core, grant_key, "relay-a", grant(grant_key, "beta", 6, 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let beta_spent = session.forward(isolated_both.core, "beta", "alpha", bytes.zero(184)?, 0)?
  assert beta_spent.core.quotas.get("beta")?.available == 0
  assert session.forward(beta_spent.core, "beta", "alpha", bytes.zero(1)?, 0) is Err(_)
  assert session.forward(beta_spent.core, "alpha", "beta", bytes.zero(20)?, 0) is Ok(_)

  let giant = session.open(200000, 200000)?
  let giant_a = session.admit(giant, grant_key, "relay-a", grant(grant_key, "alpha", 7, 0, 5000)?, ep("192.0.2.10", 51820), 0)?
  let giant_b = session.admit(giant_a.core, grant_key, "relay-a", grant(grant_key, "beta", 8, 0, 5000)?, ep("192.0.2.11", 51821), 0)?
  let max_ok = session.forward(giant_b.core, "alpha", "beta", bytes.zero(wire.RELAY_BYTES)?, 0)?
  assert max_ok.charged == wire.RELAY_BYTES + session.CHARGE_OVERHEAD

  let expired_admit = session.admit(base, grant_key, "relay-a", grant(grant_key, "alpha", 10, 1000, 1500)?, ep("192.0.2.10", 51820), 1500)
  assert expired_admit is Err(_)
  let expiry_base = session.open(1000, 1000)?
  let short_a = session.admit(expiry_base, grant_key, "relay-a", grant(grant_key, "alpha", 11, 1000, 1500)?, ep("192.0.2.10", 51820), 1000)?
  let with_b = session.admit(short_a.core, grant_key, "relay-a", grant(grant_key, "beta", 12, 1000, 5000)?, ep("192.0.2.11", 51821), 1000)?
  assert session.forward(with_b.core, "alpha", "beta", opaque, 1499) is Ok(_)
  assert session.forward(with_b.core, "alpha", "beta", opaque, 1500) is Err(_)
  let disconnected = session.disconnect(with_b.core, "beta")
  assert session.forward(disconnected, "alpha", "beta", opaque, 1200) is Err(_)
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

test queue_peeks_batches_and_consumes_prefix {
  assert queue.DEFAULT_LIMIT_BYTES == 1048576
  let empty = queue.empty()
  assert queue.peek(empty, 64).len() == 0
  let one = queue.push(empty, bytes.from_text("abcd"), 100)?
  assert queue.peek(one, 0).len() == 0
  assert queue.peek(one, 2) == bytes.from_text("ab")
  let two = queue.push(one, bytes.from_text("efghij"), 100)?
  assert two.bytes == 10
  assert queue.peek(two, 4) == bytes.from_text("abcd")
  assert queue.peek(two, 7) == bytes.from_text("abcdefg")
  assert queue.peek(two, 100) == bytes.from_text("abcdefghij")
  let after = queue.consume(two, 5)?
  assert after.bytes == 5 and after.chunks.len() == 1
  assert after.chunks[0] == bytes.from_text("fghij")
  let many = queue.push(queue.push(empty, bytes.from_text("aa"), 10)?, bytes.from_text("bb"), 10)?
  assert queue.peek(many, 3) == bytes.from_text("aab")
  let whole = queue.consume(two, 4)?
  assert whole.bytes == 6 and whole.chunks.len() == 1 and whole.chunks[0] == bytes.from_text("efghij")
  let drained = queue.consume(two, 10)?
  assert drained.bytes == 0 and drained.chunks.is_empty()
  assert queue.consume(two, 11) is Err(_)
  assert queue.consume(after, 6) is Err(_)
}

test destination_unavailable_classifies_send_failures {
  let grant_key = key(6)?
  let base = session.open(1000, 1000)?
  let alpha_token = grant(grant_key, "alpha", 1, 1000, 9000)?
  let beta_token = grant(grant_key, "beta", 2, 1000, 3000)?
  let beta_admitted = session.admit(base, grant_key, "relay-a", beta_token, ep("192.0.2.11", 51821), 1500)?
  assert beta_admitted.binding.expires_ms == 3000
  let alpha_admitted = session.admit(beta_admitted.core, grant_key, "relay-a", alpha_token, ep("192.0.2.10", 51820), 2000)?
  assert alpha_admitted.binding.expires_ms == 9000
  let payload = bytes.from_text("opaque")?

  let expired_destination = session.forward(alpha_admitted.core, "alpha", "beta", payload, 3500)
  match expired_destination {
    Ok(_) => fail "send to an expired destination succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure)
  }
  let expired_sender = session.forward(alpha_admitted.core, "alpha", "beta", payload, 9500)
  match expired_sender {
    Ok(_) => fail "send from an expired sender succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure) == false
  }

  let only_alpha = session.admit(base, grant_key, "relay-a", alpha_token, ep("192.0.2.10", 51820), 2000)?
  let missing_destination = session.forward(only_alpha.core, "alpha", "beta", payload, 2500)
  match missing_destination {
    Ok(_) => fail "send to an unbound destination succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure)
  }
  let missing_sender = session.forward(alpha_admitted.core, "gamma", "beta", payload, 2500)
  match missing_sender {
    Ok(_) => fail "send from an unbound sender succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure) == false
  }

  let tiny = session.open(1, 1)?
  let tiny_beta = session.admit(tiny, grant_key, "relay-a", beta_token, ep("192.0.2.11", 51821), 1500)?
  let tiny_alpha = session.admit(tiny_beta.core, grant_key, "relay-a", alpha_token, ep("192.0.2.10", 51820), 2000)?
  let over_quota = session.forward(tiny_alpha.core, "alpha", "beta", payload, 2500)
  match over_quota {
    Ok(_) => fail "send over quota succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure) == false
  }

  let send_frame = frame_of(frames.send_frame("alpha", "beta", payload)?)?
  let unbound_connection = engine.send(alpha_admitted.core, null, send_frame, 2500)
  match unbound_connection {
    Ok(_) => fail "send from an unconnected device succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure) == false
  }
  let mismatched = engine.send(alpha_admitted.core, "beta", send_frame, 2500)
  match mismatched {
    Ok(_) => fail "send with a mismatched device succeeded"
    Err(failure) => assert relay.route_destination_unavailable(failure) == false
  }
}

test engine_bind_and_send_effects {
  let grant_key = key(5)?
  let base = session.open(1000, 1000)?
  let alpha_token = grant(grant_key, "alpha", 1, 1000, 5000)?
  let alpha_frame = frame_of(frames.bind_frame("alpha", alpha_token)?)?
  let bound = engine.bind(base, null, alpha_frame, ep("192.0.2.10", 51820), grant_key, "relay-a", 2000)?
  assert bound.device == "alpha"
  let ack = wire.decode_relay(bound.ack)?
  assert ack.kind == .BindAck and (ack.device ?? "") == "alpha"
  assert bound.core.table.bindings.get("alpha")?.expires_ms == 5000

  assert engine.bind(bound.core, null, alpha_frame, ep("192.0.2.10", 51820), grant_key, "relay-a", 2100) is Err(_)
  let wrong_device = frame_of(frames.bind_frame("beta", alpha_token)?)?
  assert engine.bind(bound.core, null, wrong_device, ep("192.0.2.10", 51820), grant_key, "relay-a", 2100) is Err(_)
  let beta_token = grant(grant_key, "beta", 2, 1000, 5000)?
  let beta_frame = frame_of(frames.bind_frame("beta", beta_token)?)?
  assert engine.bind(bound.core, "alpha", beta_frame, ep("192.0.2.11", 51821), grant_key, "relay-a", 2000) is Err(_)
  let alpha_renew = frame_of(frames.bind_frame("alpha", grant(grant_key, "alpha", 3, 1000, 5000)?)?)?
  let renewed = engine.bind(bound.core, "alpha", alpha_renew, ep("192.0.2.12", 51823), grant_key, "relay-a", 2100)?
  assert renewed.device == "alpha" and renewed.core.table.bindings.get("alpha")?.endpoint.port == 51823
  let both = engine.bind(bound.core, null, beta_frame, ep("192.0.2.11", 51821), grant_key, "relay-a", 2000)?
  let send_frame = frame_of(frames.send_frame("alpha", "beta", bytes.from_text("opaque-effect"))?)?
  let sent = engine.send(both.core, "alpha", send_frame, 2100)?
  assert sent.target == "beta" and sent.charged == bytes.from_text("opaque-effect").len() + session.CHARGE_OVERHEAD
  let delivery = frames.delivery(wire.decode_relay(sent.frame)?)?
  assert delivery.from == "alpha" and delivery.to == "beta" and delivery.payload == bytes.from_text("opaque-effect")
  assert engine.send(both.core, null, send_frame, 2100) is Err(_)
  assert engine.send(both.core, "beta", send_frame, 2100) is Err(_)
  let to_unknown = frame_of(frames.send_frame("alpha", "gamma", bytes.zero(1)?)?)?
  assert engine.send(both.core, "alpha", to_unknown, 2100) is Err(_)
  assert engine.send(both.core, "alpha", beta_frame, 2100) is Err(_)

  let keepalive_frame = frame_of(frames.keepalive_frame("alpha")?)?
  assert engine.keepalive(keepalive_frame, "alpha") is Ok(_)
  assert engine.keepalive(keepalive_frame, null) is Err(_)
  assert engine.keepalive(keepalive_frame, "beta") is Err(_)
  assert engine.keepalive(send_frame, "alpha") is Err(_)
}
