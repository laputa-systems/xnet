##! Bounded SDK wire codecs: handshake messages, records and stream frames.

use bytes
use sdk.wire as wire

proc sid_bytes(seed: Int) -> Result[Bytes, Error] {
  bytes.from_ints([seed for _ in range(wire.SID_BYTES)])
}

proc key_bytes(seed: Int) -> Result[Bytes, Error] {
  bytes.from_ints([seed for _ in range(wire.KEY_BYTES)])
}

test hello_roundtrip_and_bounds {
  let sid = sid_bytes(1)?
  let ephemeral = key_bytes(2)?
  let auth = key_bytes(3)?
  let signed_auth = bytes.concat([auth, key_bytes(4)?])
  let fields = wire.HelloFields(sid: sid, ephemeral: ephemeral, device: "alpha", service: "echo")
  let body = wire.encode_hello_fields(fields)?
  assert body.byte_at(0) == wire.VERSION
  let decoded_fields = wire.decode_hello_fields(body)?
  assert decoded_fields.sid == sid
  assert decoded_fields.ephemeral == ephemeral
  assert decoded_fields.device == "alpha" and decoded_fields.service == "echo"

  let hello = wire.encode_hello(wire.Hello(sid: sid, ephemeral: ephemeral, device: "alpha", service: "echo", auth: signed_auth))?
  let decoded = wire.decode_hello(hello)?
  assert decoded.body == body
  assert decoded.hello.auth == signed_auth
  assert decoded.hello.device == "alpha" and decoded.hello.service == "echo"

  assert wire.decode_hello(bytes.concat([hello, bytes.from_ints([0])?])) is Err(_)
  assert wire.decode_hello(hello.slice(0, hello.len() - 1)) is Err(_)
  let bad_version = bytes.concat([bytes.from_ints([2])?, body.slice(1, body.len() - 1)])
  assert wire.decode_hello_fields(bad_version) is Err(_)
  assert wire.decode_hello_fields(bytes.concat([body, bytes.from_ints([0])?])) is Err(_)
  assert wire.decode_hello_fields(bytes.zero(0)?) is Err(_)
  assert wire.decode_hello_fields(bytes.zero(400)?) is Err(_)
  assert wire.decode_hello_fields(bytes.concat([body.slice(0, body.len() - 1)])) is Err(_)

  assert wire.encode_hello(wire.Hello(sid: sid, ephemeral: ephemeral, device: "Alpha", service: "echo", auth: signed_auth)) is Err(_)
  assert wire.encode_hello(wire.Hello(sid: sid, ephemeral: ephemeral, device: "alpha", service: "echo bad", auth: signed_auth)) is Err(_)
  assert wire.encode_hello(wire.Hello(sid: sid, ephemeral: ephemeral, device: "alpha", service: "echo", auth: auth)) is Err(_)
  assert wire.encode_hello(wire.Hello(sid: bytes.zero(15)?, ephemeral: ephemeral, device: "alpha", service: "echo", auth: signed_auth)) is Err(_)
  assert wire.encode_hello(wire.Hello(sid: sid, ephemeral: bytes.zero(31)?, device: "alpha", service: "echo", auth: signed_auth)) is Err(_)
}

test reply_roundtrip_and_bounds {
  let sid = sid_bytes(5)?
  let ephemeral = key_bytes(6)?
  let auth = bytes.concat([key_bytes(7)?, key_bytes(8)?])
  let fields = wire.ReplyFields(sid: sid, ephemeral: ephemeral, reason: .DeniedPolicy, device: "beta", text: "denied: policy")
  let body = wire.encode_reply_fields(fields)?
  let decoded_fields = wire.decode_reply_fields(body)?
  assert decoded_fields.sid == sid
  assert decoded_fields.reason == .DeniedPolicy
  assert decoded_fields.device == "beta"
  assert decoded_fields.text == "denied: policy"

  let reply = wire.encode_reply(wire.Reply(
    sid: sid, ephemeral: ephemeral, reason: .Accept, device: "beta", text: "", auth: auth,
  ))?
  let decoded = wire.decode_reply(reply)?
  assert decoded.reply.reason == .Accept and decoded.reply.device == "beta" and decoded.reply.text.is_empty()
  assert decoded.body == wire.encode_reply_fields(wire.ReplyFields(sid: sid, ephemeral: ephemeral, reason: .Accept, device: "beta", text: ""))?
  assert wire.decode_reply(bytes.concat([reply, bytes.from_ints([9])?])) is Err(_)
  assert wire.decode_reply(reply.slice(0, 40)) is Err(_)
  for reason in [wire.Accept, wire.DeniedPolicy, wire.UnknownPeer, wire.ServiceNotFound, wire.Unauthenticated, wire.Capacity, wire.LeaseExpired, wire.BadRequest] {
    match wire.reason_from_code(wire.reason_code(reason)) {
      null => assert false
      found => assert found == reason
    }
    assert wire.reason_token(reason) != ""
  }
  assert wire.reason_from_code(99) == null
  assert wire.reason_token(.DeniedPolicy) == "policy"
  assert wire.reason_token(.ServiceNotFound) == "unknown-service"
  assert wire.reason_token(.Capacity) == "backpressure"
  assert wire.reason_token(.LeaseExpired) == "map-expired"

  let long_text = "x".repeat(200)?
  assert wire.encode_reply_fields(wire.ReplyFields(sid: sid, ephemeral: ephemeral, reason: .BadRequest, device: "beta", text: long_text)) is Err(_)
  assert wire.encode_reply_fields(wire.ReplyFields(sid: sid, ephemeral: ephemeral, reason: .BadRequest, device: "Beta", text: "")) is Err(_)
  let bad_code = bytes.concat([bytes.from_ints([wire.VERSION])?, sid, ephemeral, bytes.from_ints([77, 4])?, bytes.from_text("beta"), bytes.from_ints([0])?])
  assert wire.decode_reply_fields(bad_code) is Err(_)
}

test frames_roundtrip_all_kinds_and_refusals {
  let data = bytes.from_text("hello sdk frame")
  let data_frame = wire.Frame(kind: .Data, seq: 3, ack: 7, window: 4096, data: data)
  let encoded = wire.encode_frame(data_frame)?
  assert encoded.len() == wire.FRAME_HEADER_BYTES + data.len()
  let decoded = wire.decode_frame(encoded)?
  assert decoded.kind == .Data and decoded.seq == 3 and decoded.ack == 7 and decoded.window == 4096 and decoded.data == data

  let ack_frame = wire.Frame(kind: .Ack, seq: 0, ack: 9, window: 1024, data: bytes.zero(0)?)
  let ack_decoded = wire.decode_frame(wire.encode_frame(ack_frame)?)?
  assert ack_decoded.kind == .Ack and ack_decoded.ack == 9 and ack_decoded.window == 1024

  let fin_frame = wire.Frame(kind: .Fin, seq: 12, ack: 4, window: 8, data: bytes.zero(0)?)
  let fin_decoded = wire.decode_frame(wire.encode_frame(fin_frame)?)?
  assert fin_decoded.kind == .Fin and fin_decoded.seq == 12

  let reset_data = wire.encode_reset_data(wire.ResetInfo(reason: .Denied, text: "not allowed"))?
  let reset_frame = wire.Frame(kind: .Reset, seq: 0, ack: 0, window: 0, data: reset_data)
  let reset_decoded = wire.decode_frame(wire.encode_frame(reset_frame)?)?
  assert reset_decoded.kind == .Reset
  let info = wire.decode_reset_data(reset_decoded.data)?
  assert info.reason == .Denied and info.text == "not allowed"
  for reason in [wire.Denied, wire.UnknownService, wire.MapExpired, wire.Backpressure, wire.Protocol, wire.Closed, wire.PeerUnknown] {
    match wire.reset_from_code(wire.reset_code(reason)) {
      null => assert false
      found => assert found == reason
    }
    assert wire.reset_token(reason) != ""
  }
  assert wire.reset_from_code(0) == null
  assert wire.reset_token(.UnknownService) == "unknown-service"
  assert wire.reset_token(.MapExpired) == "map-expired"
  assert wire.reset_token(.PeerUnknown) == "unknown-peer"

  assert wire.encode_frame(wire.Frame(kind: .Data, seq: 0, ack: 0, window: 0, data: bytes.zero(0)?)) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Ack, seq: 1, ack: 0, window: 0, data: bytes.zero(0)?)) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Fin, seq: 0, ack: 0, window: 0, data: bytes.from_ints([1])?)) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Reset, seq: 0, ack: 1, window: 0, data: reset_data)) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Data, seq: 0, ack: 0, window: wire.RECV_WINDOW_BYTES + 1, data: bytes.from_text("x"))) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Data, seq: 0, ack: 0, window: 0, data: bytes.zero(wire.CHUNK_BYTES + 1)?)) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Data, seq: wire.MAX_SEQ + 1, ack: 0, window: 0, data: bytes.from_text("x"))) is Err(_)
  assert wire.encode_frame(wire.Frame(kind: .Data, seq: 0, ack: 0, window: 0, data: bytes.from_text("x"))) is Ok(_)

  assert wire.decode_frame(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert wire.decode_frame(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert wire.decode_frame(bytes.zero(10)?) is Err(_)
  let unknown_kind = bytes.concat([bytes.from_ints([9])?, encoded.slice(1, encoded.len() - 1)])
  assert wire.decode_frame(unknown_kind) is Err(_)
  let oversized_len = bytes.concat([
    bytes.from_ints([1])?, bytes.pack_be(0, 8)?, bytes.pack_be(0, 8)?, bytes.pack_be(0, 4)?, bytes.pack_be(wire.CHUNK_BYTES + 1, 2)?,
  ])
  assert wire.decode_frame(oversized_len) is Err(_)

  assert wire.encode_reset_data(wire.ResetInfo(reason: .Closed, text: "x".repeat(97)?)) is Err(_)
  assert wire.decode_reset_data(bytes.zero(1)?) is Err(_)
  assert wire.decode_reset_data(bytes.from_ints([8, 0])?) is Err(_)
  assert wire.decode_reset_data(bytes.from_ints([1, 2, 65])?) is Err(_)
}

test record_header_nonce_and_parts {
  let sid = sid_bytes(9)?
  let header = wire.record_header(sid, 42)?
  assert header.len() == wire.RECORD_HEADER_BYTES
  assert header.byte_at(0) == wire.VERSION
  let nonce = wire.counter_nonce(42)?
  assert nonce.len() == wire.NONCE_BYTES
  assert nonce == bytes.concat([bytes.zero(4)?, bytes.pack_be(42, 8)?])
  assert wire.counter_nonce(-1) is Err(_)
  assert wire.counter_nonce(wire.MAX_SEQ + 1) is Err(_)
  assert wire.record_header(bytes.zero(15)?, 0) is Err(_)
  assert wire.record_header(sid, -1) is Err(_)

  let frame = wire.encode_frame(wire.Frame(kind: .Ack, seq: 0, ack: 1, window: 2, data: bytes.zero(0)?))?
  let sealed = bytes.concat([frame, bytes.zero(wire.TAG_BYTES)?])
  let record = wire.encode_record(header, sealed)?
  assert record.len() == wire.RECORD_HEADER_BYTES + sealed.len()
  let parts = wire.decode_record_parts(record)?
  assert parts.sid == sid and parts.counter == 42 and parts.header == header and parts.sealed == sealed
  assert wire.decode_record_parts(bytes.concat([record, bytes.zero(1)?])) is Ok(_)
  assert wire.decode_record_parts(record.slice(0, wire.RECORD_HEADER_BYTES)) is Err(_)
  assert wire.decode_record_parts(bytes.zero(wire.MAX_RECORD_BYTES + 1)?) is Err(_)
  let bad_version = bytes.concat([bytes.from_ints([9])?, record.slice(1, record.len() - 1)])
  assert wire.decode_record_parts(bad_version) is Err(_)
  assert wire.encode_record(bytes.zero(wire.RECORD_HEADER_BYTES)?, bytes.zero(wire.TAG_BYTES)?) is Err(_)
  assert wire.encode_record(header, bytes.zero(wire.MAX_RECORD_BYTES)?) is Err(_)
}
