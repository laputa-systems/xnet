##! Binary payload codecs: round trips, bounds and malformed input from untrusted bytes.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.identity as id
use contracts.wire

type Vector = {public: Str, wg: Str, sig: Str}

pure vector(name: Str) -> Vector {
  match name {
    "self" => Vector(public: "6oinNyyTLZi1D/MJEXdmBl6dB1gU5Nb4ykxCb4JM8Pk=", wg: "Sx1BYbv6MI0R+zkqt24gNv7WDBlYmXlc4XWrgRDZj5s=", sig: "xeZTeo6EbIrBmtB+q3bl8vnt+y+l4yQiRM3CTJEubPd9/mdUZuxeqqLGRP0xE5dZjH8GC65IcglY/ouw/ZE6AQ==")
    "alpha" => Vector(public: "hbT+cmJlRpdtoTen4G3XK8ZNGGNN/LNPNRNjr1tfg0k=", wg: "iAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo8=", sig: "0wl8oGur0xsq4xiQa0dPBY8UuUfyIaddHtv0wsZ0EhogV1ahHdS8MVfoDmcD7YlVYUupJTzWfiVIY+NBKfWHAQ==")
    else => Vector(public: "", wg: "", sig: "")
  }
}

proc peer(name: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let v = vector(name)
  ctl.validate_peer(ctl.Peer(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4: v4, v6: v6,
    endpoints: [ctl.Endpoint(address: "192.0.2.1", port: 51820, family: .V4)], expires_ms: expires_ms,
  ))
}

pure anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(controller: "ctrl", ca_sha256: bytes.zero(32)?, endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4))
}

pure nonce() -> Bytes { bytes.from_ints([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]) ?? bytes.zero(0)? }

test snapshot_round_trip_and_trailing_bytes_refused {
  let snap = ctl.Snapshot(generation: 3, issued_ms: 1000, expires_ms: 60000, self: peer("self", "100.64.0.1", "fd00::1", 60000)?, peers: [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])
  let encoded = codecx.encode_snapshot(snap)?
  let decoded = codecx.decode_snapshot(encoded)?
  assert decoded.generation == 3 and decoded.peers.len() == 1 and decoded.peers[0].device == "alpha"
  assert decoded.self.endpoints.len() == 1
  assert codecx.decode_snapshot(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert codecx.decode_snapshot(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert codecx.decode_snapshot(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
  assert codecx.decode_snapshot(bytes.zero(0)?) is Err(_)
}

test delta_and_update_round_trip {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let delta = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [alpha], removed: ["ghost"], changed: [])
  let decoded = codecx.decode_delta(codecx.encode_delta(delta)?)?
  assert decoded.generation == 2 and decoded.base == 1 and decoded.added.len() == 1 and decoded.removed == ["ghost"]
  let with_proof = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: alpha, continuity: bytes.zero(64)?)])
  let decoded_proof = codecx.decode_delta(codecx.encode_delta(with_proof)?)?
  assert decoded_proof.changed.len() == 1
  if let proof = decoded_proof.changed[0].continuity { assert proof.len() == 64 } else { fail "expected a continuity proof" }
  assert codecx.decode_delta(codecx.encode_delta(delta)?.slice(0, 10)) is Err(_)
  assert codecx.decode_delta(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
}

test invitation_round_trip_and_malformed_input {
  let invitation = ctl.Invitation(id: "inv-1", issued_ms: 1000, expires_ms: 5000, used_by: null, controller: anchor(), nonce: nonce())
  let decoded = codecx.decode_invitation(codecx.encode_invitation(invitation)?)?
  assert decoded.id == "inv-1" and decoded.nonce == nonce() and decoded.used_by == null
  let used = ctl.Invitation(id: "inv-1", issued_ms: 1000, expires_ms: 5000, used_by: "alpha", controller: anchor(), nonce: nonce())
  assert (codecx.decode_invitation(codecx.encode_invitation(used)?)?.used_by ?? "") == "alpha"
  let encoded = codecx.encode_invitation(invitation)?
  assert codecx.decode_invitation(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert codecx.decode_invitation(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert codecx.decode_invitation(bytes.from_ints([0])?) is Err(_)
  assert codecx.decode_invitation(bytes.zero(40)?) is Err(_)
  let bad_flag = bytes.concat([encoded.slice(0, 18 + 5), bytes.from_ints([2])?, encoded.slice(19 + 5)])
  assert codecx.decode_invitation(bad_flag) is Err(_)
  assert codecx.decode_invitation(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
}

test anchor_round_trip {
  let encoded = codecx.encode_anchor(anchor())?
  let decoded = codecx.decode_invitation(codecx.encode_invitation(ctl.Invitation(id: "inv-9", issued_ms: 1000, expires_ms: 5000, used_by: null, controller: anchor(), nonce: nonce()))?)?
  assert ctl.anchor_equal(anchor(), decoded.controller)
  assert codecx.decode_invitation(bytes.concat([bytes.from_ints([5])?, bytes.from_text("inv-9"), bytes.pack_be(1000, 8)?, bytes.pack_be(5000, 8)?, bytes.from_ints([0])?, encoded, bytes.from_ints([16])?, nonce()]))?.controller.controller == "ctrl"
}
