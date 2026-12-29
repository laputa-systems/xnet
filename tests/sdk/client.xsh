##! SDK client Reply judgment: mismatched sid/device, denial reasons and a
##! low-order server ephemeral are bounded outcomes, never accepted sessions.

use bytes
use contracts.control as ctl
use control.keys as keys
use sdk.client as client
use sdk.handshake as handshake
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="

proc beta_peer() -> ctl.Peer {
  ctl.Peer(
    device: "beta", control_key: bytes.zero(32)?, wg_key: bytes.zero(32)?,
    binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2",
    endpoints: [], expires_ms: 100000,
  )
}

test judge_reply_rejects_mismatches_denials_and_low_order_ephemeral {
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let peer = beta_peer()
  # A verified Reply for another Hello (sid mismatch) is bad-request.
  let other_hello = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let other_reply = handshake.build_reply(BETA_SEED, "beta", other_hello.body, other_hello.sid, .Accept, "")?
  let other_decoded = wire.decode_reply(other_reply.reply)?
  let sid_mismatch = client.judge_reply(other_decoded, built, peer)?
  assert !sid_mismatch.accept and sid_mismatch.denied and sid_mismatch.reason == "bad-request"
  assert sid_mismatch.session == null
  # A Reply naming another server device is bad-request.
  let wrong_device = handshake.build_reply(BETA_SEED, "gamma", built.body, built.sid, .Accept, "")?
  let wrong_decoded = wire.decode_reply(wrong_device.reply)?
  let device_mismatch = client.judge_reply(wrong_decoded, built, peer)?
  assert !device_mismatch.accept and device_mismatch.reason == "bad-request"
  # A signed policy denial keeps its stable reason and detail.
  let denied = handshake.build_reply(BETA_SEED, "beta", built.body, built.sid, .DeniedPolicy, "denied: policy")?
  let denied_decoded = wire.decode_reply(denied.reply)?
  let denied_decision = client.judge_reply(denied_decoded, built, peer)?
  assert !denied_decision.accept and denied_decision.denied
  assert denied_decision.reason == "policy" and denied_decision.detail == "denied: policy"
  assert denied_decision.session == null
  # An accept Reply with a low-order server ephemeral fails key agreement.
  let low_body = wire.encode_reply_fields(wire.ReplyFields(
    sid: built.sid, ephemeral: bytes.zero(32)?, reason: .Accept, device: "beta", text: "",
  ))?
  let low_auth = keys.sign(BETA_SEED, handshake.reply_sign_input(built.body, low_body)?)?
  let low_decoded = wire.decode_reply(bytes.concat([low_body, low_auth]))?
  assert client.judge_reply(low_decoded, built, peer) is Err(_)
  # A proper accept Reply yields a client-role session matching the transcript keys.
  let good = handshake.build_reply(BETA_SEED, "beta", built.body, built.sid, .Accept, "")?
  let good_decoded = wire.decode_reply(good.reply)?
  let accepted = client.judge_reply(good_decoded, built, peer)?
  assert accepted.accept and !accepted.denied and accepted.reason == "accept"
  if let session = accepted.session {
    assert session.client
    let expected = handshake.client_keys(
      built.secret, good_decoded.reply.ephemeral, built.sid, built.body, good_decoded.body,
    )?
    assert session.keys.c2s == expected.c2s and session.keys.s2c == expected.s2c
  } else {
    assert false
  }
}
