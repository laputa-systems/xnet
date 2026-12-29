##! Pure tests for the XSH adapter loop model: state file text and key order,
##! path file token mapping, relay reconnect backoff, endpoint parsing and the
##! streaming relay frame decoder and frame decisions over `contracts.wire`.

use adapter.looplib as model
use bytes
use contracts.wire as wire

pure endpoint(text: Str) -> model.Endpoint {
  model.parse_endpoint(text)?
}

test endpoint_parse_and_format {
  let parsed = endpoint("127.0.0.1:52840")?
  assert parsed.host == "127.0.0.1" and parsed.port == 52840
  assert model.format_endpoint(parsed) == "127.0.0.1:52840"
  assert endpoint("10.99.1.12:65535")?.port == 65535
  assert model.parse_endpoint("127.0.0.1") is Err(_)
  assert model.parse_endpoint("127.0.0.1:") is Err(_)
  assert model.parse_endpoint(":51820") is Err(_)
  assert model.parse_endpoint("127.0.0.1:0") is Err(_)
  assert model.parse_endpoint("127.0.0.1:65536") is Err(_)
  assert model.parse_endpoint("127.0.0.1:052840") is Err(_)
  assert model.parse_endpoint("127.0.0.1:52840x") is Err(_)
  assert model.parse_endpoint("127.0.0.1:52840:1") is Err(_)
  assert model.parse_endpoint("127.0.0.256:1") is Err(_)
  assert model.parse_endpoint("localhost:1") is Err(_)
  assert model.parse_endpoint("127.0.0.01:1") is Err(_)
  assert model.parse_endpoint("127.0.0.1:+1") is Err(_)
  assert model.parse_endpoint(" 127.0.0.1:1") is Err(_)
}

test zero_counters_and_state_text_keys {
  let counters = model.zero_counters()
  let text = model.state_text(counters, .Direct, endpoint("10.99.1.12:52840")?)
  assert text == (
    "from_wg_pkts=0\n"
    + "from_wg_bytes=0\n"
    + "from_underlay_pkts=0\n"
    + "from_underlay_bytes=0\n"
    + "drops=0\n"
    + "oversized=0\n"
    + "relay_connects=0\n"
    + "relay_errors=0\n"
    + "relay_frames_tx=0\n"
    + "relay_frames_rx=0\n"
    + "mode=direct\n"
    + "peer=10.99.1.12:52840\n"
  )
  let busy = model.Counters(
    from_wg_pkts: 7, from_wg_bytes: 8820, from_underlay_pkts: 3, from_underlay_bytes: 3780,
    drops: 2, oversized: 1, relay_connects: 4, relay_errors: 5, relay_frames_tx: 6,
    relay_frames_rx: 8,
  )
  assert model.state_text(busy, .Relay, null) == (
    "from_wg_pkts=7\n"
    + "from_wg_bytes=8820\n"
    + "from_underlay_pkts=3\n"
    + "from_underlay_bytes=3780\n"
    + "drops=2\n"
    + "oversized=1\n"
    + "relay_connects=4\n"
    + "relay_errors=5\n"
    + "relay_frames_tx=6\n"
    + "relay_frames_rx=8\n"
    + "mode=relay\n"
    + "peer=\n"
  )
  assert model.state_text(busy, .None, null).ends_with("mode=none\npeer=\n")
  assert model.mode_text(.Direct) == "direct"
  assert model.mode_text(.Relay) == "relay"
  assert model.mode_text(.None) == "none"
}

test path_text_modes_and_peer_tokens {
  let initial = model.PathState(mode: .Direct, peer: endpoint("10.99.1.12:52840")?)
  let to_relay = model.parse_path_text("mode=relay\n", true, initial)
  assert to_relay.mode == .Relay
  assert model.format_endpoint(to_relay.peer ?? endpoint("0.0.0.0:1")?) == "10.99.1.12:52840"
  let to_none = model.parse_path_text("mode=none\r\n", true, initial)
  assert to_none.mode == .None
  let relay_off = model.parse_path_text("mode=relay\n", false, initial)
  assert relay_off.mode == .Direct
  let unknown = model.parse_path_text("mode=bogus\nother=1\n", true, initial)
  assert unknown.mode == .Direct
  let updated_peer = model.parse_path_text("mode=direct peer=10.99.1.77:40000\n", true, initial)
  assert updated_peer.mode == .Direct
  assert model.format_endpoint(updated_peer.peer ?? endpoint("0.0.0.0:1")?) == "10.99.1.77:40000"
  let bad_peer = model.parse_path_text("peer=not-an-endpoint\n", true, initial)
  assert model.format_endpoint(bad_peer.peer ?? endpoint("0.0.0.0:1")?) == "10.99.1.12:52840"
  let tabs = model.parse_path_text("mode=relay\tpeer=10.0.0.9:1234\r\n", true, initial)
  assert tabs.mode == .Relay
  assert model.format_endpoint(tabs.peer ?? endpoint("0.0.0.0:1")?) == "10.0.0.9:1234"
  let multiline = model.parse_path_text("mode=direct peer=10.0.0.1:1\nmode=relay\n", true, initial)
  assert multiline.mode == .Relay
  assert model.format_endpoint(multiline.peer ?? endpoint("0.0.0.0:1")?) == "10.0.0.1:1"
  let long_token = "mode=" + ("a".repeat(160) ?? "")
  let overflow = model.parse_path_text(long_token + "\n", true, initial)
  assert overflow.mode == .Direct
  let no_peer = model.parse_path_text("mode=none\n", true, model.PathState(mode: .Direct, peer: null))
  assert no_peer.mode == .None and no_peer.peer == null
}

test backoff_doubles_from_200ms_to_2000ms {
  let start = model.backoff_start()
  assert start.delay_ms == 0 and start.next_attempt_ms == 0
  let f1 = model.backoff_failed(start, 1000)
  assert f1.delay_ms == 200 and f1.next_attempt_ms == 1200
  let f2 = model.backoff_failed(f1, 1200)
  assert f2.delay_ms == 400 and f2.next_attempt_ms == 1600
  let f3 = model.backoff_failed(f2, 1600)
  assert f3.delay_ms == 800 and f3.next_attempt_ms == 2400
  let f4 = model.backoff_failed(f3, 2400)
  assert f4.delay_ms == 1600 and f4.next_attempt_ms == 4000
  let f5 = model.backoff_failed(f4, 4000)
  assert f5.delay_ms == 2000 and f5.next_attempt_ms == 6000
  let f6 = model.backoff_failed(f5, 6000)
  assert f6.delay_ms == 2000 and f6.next_attempt_ms == 8000
  let reset = model.backoff_bound()
  assert reset.delay_ms == 0 and reset.next_attempt_ms == 0
  assert model.backoff_failed(reset, 50).delay_ms == 200
}

test stream_decode_complete_incomplete_and_bad_frames {
  let payload = bytes.from_text("opaque wireguard datagram")
  let frame = wire.encode_relay(.Send, "alpha", "beta", payload)?
  let complete = model.decode_stream(frame)
  assert complete.outcome == .Complete and complete.consume == frame.len()
  let decoded = complete.frame ?? wire.decode_relay(frame)?
  assert decoded.kind == .Send and decoded.device == "alpha" and decoded.peer == "beta"
  assert decoded.payload == payload
  let partial_header = model.decode_stream(frame.slice(0, 3))
  assert partial_header.outcome == .Incomplete and partial_header.consume == 0
  let partial_body = model.decode_stream(frame.slice(0, frame.len() - 1))
  assert partial_body.outcome == .Incomplete and partial_body.consume == 0
  let bad_length = model.decode_stream(bytes.pack_be(2, 4)?)
  assert bad_length.outcome == .BadLength and bad_length.consume == 0
  let too_long = bytes.pack_be(model.MAX_BODY_BYTES + 1, 4)?
  assert model.decode_stream(too_long).outcome == .BadLength
  let body_minus_one = bytes.pack_be(2, 4)?
  assert model.decode_stream(body_minus_one).outcome == .BadLength
  let largest_declared = bytes.pack_be(model.MAX_BODY_BYTES, 4)?
  assert model.decode_stream(largest_declared).outcome == .Incomplete
  let bad_kind = wire.encode_relay(.Send, "alpha", "beta", payload)?
  let corrupted = bytes.concat([bad_kind.slice(0, 4), bytes.from_ints([99])?, bad_kind.slice(5)])
  let bad_frame = model.decode_stream(corrupted)
  assert bad_frame.outcome == .BadFrame and bad_frame.consume == corrupted.len()
  let declared = bytes.pack_be(model.MAX_BODY_BYTES, 4)?
  let largest_partial = model.decode_stream(bytes.concat([declared, bytes.zero(10)?]))
  assert largest_partial.outcome == .Incomplete
  let buffered = bytes.concat([frame, frame.slice(0, 5)])
  let first = model.decode_stream(buffered)
  assert first.outcome == .Complete and first.consume == frame.len()
  let rest = buffered.slice(first.consume, buffered.len() - first.consume)
  assert model.decode_stream(rest).outcome == .Incomplete
}

test frame_decisions_follow_adapter_contract {
  let bind_ack = wire.decode_relay(wire.encode_relay(.BindAck, "alpha", null, bytes.zero(0)?)?)?
  let binding_ok = model.frame_decision(.Binding, .Relay, bind_ack, "alpha", "beta")
  assert binding_ok.action == .AckBind and binding_ok.relay_frames_rx == 1
  let bound_again = model.frame_decision(.Bound, .Relay, bind_ack, "alpha", "beta")
  assert bound_again.action == .CountRx and bound_again.relay_frames_rx == 1
  let wrong_device = model.frame_decision(.Binding, .Relay, bind_ack, "gamma", "beta")
  assert wrong_device.action == .Drop and wrong_device.drops == 1 and wrong_device.relay_frames_rx == 0
  let idle_ack = model.frame_decision(.Idle, .Relay, bind_ack, "alpha", "beta")
  assert idle_ack.action == .Drop and idle_ack.drops == 1

  let deliver = wire.decode_relay(wire.encode_relay(.Deliver, "alpha", "beta", bytes.from_text("w"))? )?
  let deliver_ok = model.frame_decision(.Bound, .Relay, deliver, "beta", "alpha")
  assert deliver_ok.action == .Deliver and deliver_ok.drops == 0 and deliver_ok.relay_frames_rx == 0
  let deliver_direct = model.frame_decision(.Bound, .Direct, deliver, "beta", "alpha")
  assert deliver_direct.action == .Drop and deliver_direct.drops == 1
  let deliver_unbound = model.frame_decision(.Binding, .Relay, deliver, "beta", "alpha")
  assert deliver_unbound.action == .Drop and deliver_unbound.drops == 1
  let deliver_wrong_peer = model.frame_decision(.Bound, .Relay, deliver, "beta", "gamma")
  assert deliver_wrong_peer.action == .Drop and deliver_wrong_peer.drops == 1

  let keepalive = wire.decode_relay(wire.encode_relay(.Keepalive, "alpha", null, bytes.zero(0)?)?)?
  let keep_bound = model.frame_decision(.Bound, .Relay, keepalive, "alpha", "beta")
  assert keep_bound.action == .CountRx and keep_bound.relay_frames_rx == 1
  let keep_binding = model.frame_decision(.Binding, .Relay, keepalive, "alpha", "beta")
  assert keep_binding.action == .Drop and keep_binding.drops == 1

  let rejected = wire.decode_relay(wire.encode_relay(.Rejected, "alpha", null, bytes.from_text("full"))? )?
  let bound_rejected = model.frame_decision(.Bound, .Relay, rejected, "alpha", "beta")
  assert bound_rejected.action == .Drop and bound_rejected.drops == 1 and bound_rejected.relay_frames_rx == 1
  let binding_rejected = model.frame_decision(.Binding, .Relay, rejected, "alpha", "beta")
  assert binding_rejected.action == .Fail and binding_rejected.relay_frames_rx == 1 and binding_rejected.drops == 0

  let bind = wire.decode_relay(wire.encode_relay(.Bind, "alpha", null, bytes.from_text("grant"))? )?
  let bind_inbound = model.frame_decision(.Bound, .Relay, bind, "alpha", "beta")
  assert bind_inbound.action == .Drop and bind_inbound.drops == 1
  let send = wire.decode_relay(wire.encode_relay(.Send, "alpha", "beta", bytes.from_text("w"))? )?
  let send_inbound = model.frame_decision(.Bound, .Relay, send, "alpha", "beta")
  assert send_inbound.action == .Drop and send_inbound.drops == 1
}

test relay_bounds_match_wire_contract {
  assert model.RELAY_BYTES == wire.RELAY_BYTES
  assert model.RELAY_BYTES == 65568
  assert model.NAME_BYTES == 63
  assert model.MAX_BODY_BYTES == 3 + 2 * 63 + 65568
  assert model.MAX_FRAME_BYTES == 4 + model.MAX_BODY_BYTES
  assert model.RX_CAPACITY == 2 * model.MAX_FRAME_BYTES
  assert model.RELAY_RETRY_MIN_MS == 200 and model.RELAY_RETRY_MAX_MS == 2000
  assert model.PATH_POLL_MS == 100 and model.STATE_WRITE_MS == 5000
  assert model.GRANT_MAX_BYTES == 1024 and model.PATH_FILE_MAX_BYTES == 4096
  assert model.DRAIN_BUDGET == 64
}
