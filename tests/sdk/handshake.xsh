##! SDK handshake authentication, transcript binding and record sealing.

use bytes
use contracts.identity as id
use control.keys as keys
use crypto
use sdk.handshake as handshake
use sdk.session as session
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const ALPHA_PUBLIC = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="

pure flip_byte(value: Int) -> Int {
  if value == 255 { 254 } else { value + 1 }
}

proc frame_for(seq: Int, text: Str) -> Result[wire.Frame] {
  wire.Frame(kind: .Data, seq: seq, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.from_text(text))
}

test hello_signature_binds_device_service_and_key {
  let alpha_public = id.key_from_text(keys.ed_public(ALPHA_SEED)?)?
  assert alpha_public.base64() == ALPHA_PUBLIC
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  assert built.sid.len() == wire.SID_BYTES
  assert built.secret.len() == wire.KEY_BYTES and built.public.len() == wire.KEY_BYTES
  assert crypto.x25519_public(built.secret)? == built.public
  assert built.hello.len() <= wire.MAX_HANDSHAKE_BYTES

  let verified = handshake.verify_hello(built.hello, alpha_public)?
  assert verified.hello.device == "alpha" and verified.hello.service == "echo"
  assert verified.hello.sid == built.sid and verified.hello.ephemeral == built.public
  assert verified.body == built.body

  let beta_public = id.key_from_text(keys.ed_public(BETA_SEED)?)?
  assert handshake.verify_hello(built.hello, beta_public) is Err(_)

  let flip_at = 10
  let original = built.hello.byte_at(flip_at) ?? 0
  let flipped = flip_byte(original)
  let tampered_body = bytes.concat([built.hello.slice(0, flip_at), bytes.from_ints([flipped])?, built.hello.slice(flip_at + 1, built.hello.len() - flip_at - 1)])
  assert handshake.verify_hello(tampered_body, alpha_public) is Err(_)

  let last = built.hello.len() - 1
  let last_byte = built.hello.byte_at(last) ?? 0
  let tampered_sig = bytes.concat([built.hello.slice(0, last), bytes.from_ints([flip_byte(last_byte)])?])
  assert handshake.verify_hello(tampered_sig, alpha_public) is Err(_)

  assert handshake.build_hello("not-a-seed", "alpha", "echo") is Err(_)
  assert handshake.build_hello(ALPHA_SEED, "Alpha", "echo") is Err(_)
  assert handshake.build_hello(ALPHA_SEED, "alpha", "echo service") is Err(_)
  let small_order = bytes.zero(32)?
  assert keys.verify_ed25519(small_order, handshake.hello_sign_input(built.body)?, verified.hello.auth) is Err(_)
}

test reply_signature_binds_hello_body_and_server_key {
  let alpha_public = id.key_from_text(keys.ed_public(ALPHA_SEED)?)?
  let beta_public = id.key_from_text(keys.ed_public(BETA_SEED)?)?
  let hello = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let accept = handshake.build_reply(BETA_SEED, "beta", hello.body, hello.sid, .Accept, "")?
  assert accept.sid == hello.sid and accept.body.len() > 0
  let verified = handshake.verify_reply(accept.reply, hello.body, beta_public)?
  assert verified.reply.reason == .Accept
  assert verified.reply.device == "beta"
  assert verified.reply.sid == hello.sid
  assert verified.reply.ephemeral == accept.public
  assert verified.body == accept.body

  assert handshake.verify_reply(accept.reply, hello.body, alpha_public) is Err(_)
  let other_hello = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  assert handshake.verify_reply(accept.reply, other_hello.body, beta_public) is Err(_)
  let modified_body = bytes.concat([hello.body, bytes.from_ints([0])?])
  assert handshake.verify_reply(accept.reply, modified_body, beta_public) is Err(_)

  let denied = handshake.build_reply(BETA_SEED, "beta", hello.body, hello.sid, .DeniedPolicy, "denied: policy")?
  let denied_verified = handshake.verify_reply(denied.reply, hello.body, beta_public)?
  assert denied_verified.reply.reason == .DeniedPolicy
  assert denied_verified.reply.text == "denied: policy"
  assert wire.reason_token(denied_verified.reply.reason) == "policy"

  let last = accept.reply.len() - 1
  let last_byte = accept.reply.byte_at(last) ?? 0
  let tampered = bytes.concat([accept.reply.slice(0, last), bytes.from_ints([flip_byte(last_byte)])?])
  assert handshake.verify_reply(tampered, hello.body, beta_public) is Err(_)

  assert handshake.build_reply(BETA_SEED, "beta", hello.body, hello.sid, .Accept, "x".repeat(wire.MAX_REASON_BYTES + 1)?) is Err(_)
}

test directional_keys_match_and_bind_transcript {
  let alpha = handshake.ephemeral_keypair()?
  let beta = handshake.ephemeral_keypair()?
  let sid = bytes.from_ints([7 for _ in range(wire.SID_BYTES)])?
  let hello_body = bytes.from_text("hello-body")
  let reply_body = bytes.from_text("reply-body")
  let client_keys = handshake.client_keys(alpha.secret, beta.public, sid, hello_body, reply_body)?
  let server_keys = handshake.server_keys(beta.secret, alpha.public, sid, hello_body, reply_body)?
  assert client_keys.c2s == server_keys.c2s
  assert client_keys.s2c == server_keys.s2c
  assert client_keys.c2s != client_keys.s2c
  assert client_keys.c2s.len() == wire.KEY_BYTES and client_keys.s2c.len() == wire.KEY_BYTES

  let other_sid = bytes.from_ints([8 for _ in range(wire.SID_BYTES)])?
  let sid_keys = handshake.client_keys(alpha.secret, beta.public, other_sid, hello_body, reply_body)?
  assert sid_keys.c2s != client_keys.c2s and sid_keys.s2c != client_keys.s2c
  let transcript_keys = handshake.client_keys(alpha.secret, beta.public, sid, hello_body, bytes.from_text("other"))?
  assert transcript_keys.c2s != client_keys.c2s and transcript_keys.s2c != client_keys.s2c
  let other_ephemeral = handshake.ephemeral_keypair()?
  let other_keys = handshake.client_keys(other_ephemeral.secret, beta.public, sid, hello_body, reply_body)?
  assert other_keys.c2s != client_keys.c2s and other_keys.s2c != client_keys.s2c

  assert handshake.client_keys(alpha.secret, bytes.zero(32)?, sid, hello_body, reply_body) is Err(_)
  assert handshake.client_keys(bytes.zero(31)?, beta.public, sid, hello_body, reply_body) is Err(_)
  assert handshake.session_keys(bytes.zero(31)?, sid, hello_body, reply_body) is Err(_)
  assert handshake.session_keys(bytes.zero(32)?, bytes.zero(15)?, hello_body, reply_body) is Err(_)
}

test session_records_authenticate_replay_and_direction {
  let alpha_public = id.key_from_text(keys.ed_public(ALPHA_SEED)?)?
  let beta_public = id.key_from_text(keys.ed_public(BETA_SEED)?)?
  let hello = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let reply = handshake.build_reply(BETA_SEED, "beta", hello.body, hello.sid, .Accept, "")?
  let ck = handshake.client_keys(hello.secret, reply.public, hello.sid, hello.body, reply.body)?
  let sk = handshake.server_keys(reply.secret, hello.public, hello.sid, hello.body, reply.body)?
  let client = session.new_session(hello.sid, true, ck)
  let server = session.new_session(hello.sid, false, sk)

  let frame0 = frame_for(0, "first message")?
  let sealed0 = session.seal_frame(client, frame0)?
  assert sealed0.session.send_counter == 1
  assert sealed0.record.len() <= wire.MAX_RECORD_BYTES
  let opened0 = session.open_record(server, sealed0.record)?
  assert opened0.frame == frame0
  assert opened0.counter == 0
  assert opened0.session.replay.highest == 0

  # Replay of the same record is refused.
  assert session.open_record(opened0.session, sealed0.record) is Err(_)

  # A record sealed by the client cannot be opened as if it were server traffic.
  let client_again = session.new_session(hello.sid, true, ck)
  assert session.open_record(client_again, sealed0.record) is Err(_)

  # Tampering with header, ciphertext or tag is refused.
  let last = sealed0.record.len() - 1
  let last_byte = sealed0.record.byte_at(last) ?? 0
  let tampered_tag = bytes.concat([sealed0.record.slice(0, last), bytes.from_ints([flip_byte(last_byte)])?])
  assert session.open_record(server, tampered_tag) is Err(_)
  let counter_byte_at = 1 + wire.SID_BYTES + 7
  let counter_byte = sealed0.record.byte_at(counter_byte_at) ?? 0
  let tampered_counter = bytes.concat([
    sealed0.record.slice(0, counter_byte_at), bytes.from_ints([flip_byte(counter_byte)])?,
    sealed0.record.slice(counter_byte_at + 1, sealed0.record.len() - counter_byte_at - 1),
  ])
  assert session.open_record(server, tampered_counter) is Err(_)

  # Records for another session are refused before decryption.
  let other_sid = bytes.from_ints([3 for _ in range(wire.SID_BYTES)])?
  let foreign = session.new_session(other_sid, false, sk)
  assert session.open_record(foreign, sealed0.record) is Err(_)

  # Server replies use the other directional key.
  let frame_s = frame_for(0, "reply")?
  let sealed_s = session.seal_frame(server, frame_s)?
  let opened_s = session.open_record(client, sealed_s.record)?
  assert opened_s.frame == frame_s
  assert session.open_record(server, sealed_s.record) is Err(_)
}

test replay_window_slides_and_refuses_old_and_duplicate_counters {
  let alpha = handshake.ephemeral_keypair()?
  let beta = handshake.ephemeral_keypair()?
  let sid = bytes.from_ints([11 for _ in range(wire.SID_BYTES)])?
  let keys = handshake.client_keys(alpha.secret, beta.public, sid, bytes.from_text("h"), bytes.from_text("r"))?
  let sender = session.new_session(sid, true, keys)
  let receiver = session.new_session(sid, false, keys)
  var sealed: List[Bytes] = []
  var current = sender
  var index = 0
  while index < 80 {
    let frame = frame_for(index, f"chunk {index}")?
    let outcome = session.seal_frame(current, frame)?
    current = outcome.session
    sealed = [@sealed, outcome.record]
    index += 1
  }
  var opening = receiver
  # Out-of-order within the window: 5 then 3 are accepted, then 4, then 6.
  let five = session.open_record(opening, sealed[5])?
  opening = five.session
  assert five.frame.seq == 5 and opening.replay.highest == 5
  let three = session.open_record(opening, sealed[3])?
  opening = three.session
  assert three.frame.seq == 3 and opening.replay.highest == 5
  assert session.open_record(opening, sealed[5]) is Err(_)
  let four = session.open_record(opening, sealed[4])?
  opening = four.session
  let six = session.open_record(opening, sealed[6])?
  opening = six.session
  assert six.frame.seq == 6
  # Counter 0 is still within the 64-record window and accepted once.
  let zero = session.open_record(opening, sealed[0])?
  opening = zero.session
  assert zero.counter == 0
  assert session.open_record(opening, sealed[0]) is Err(_)
  # Advance the window to 79; counter 10 is now older than 79 - 63 and refused.
  var next = opening
  var counter = 7
  while counter < 80 {
    if counter == 17 {
      counter += 1
      continue
    }
    let opened = session.open_record(next, sealed[counter])?
    next = opened.session
    counter += 1
  }
  assert next.replay.highest == 79
  assert session.open_record(next, sealed[10]) is Err(_)
  assert session.open_record(next, sealed[16]) is Err(_)
  assert session.replay_accepts(next.replay, 16) == false
  assert session.replay_accepts(next.replay, 17) == true
  let late = session.open_record(next, sealed[17])?
  assert late.counter == 17 and late.frame.seq == 17
  assert session.replay_accepts(late.session.replay, 17) == false
  assert late.session.replay.seen.len() <= session.REPLAY_WINDOW
  assert session.replay_accepts(session.replay_new(), -1) == false
  assert session.replay_accepts(session.replay_new(), wire.MAX_SEQ + 1) == false
  assert session.replay_accepts(session.replay_new(), 0) == true
}
