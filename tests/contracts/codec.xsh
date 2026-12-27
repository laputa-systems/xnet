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
    "beta" => Vector(public: "6BMdfl0nl3b6FQ/sCjkIWHuxongDn8cDIEwPn9f6gqQ=", wg: "rfULcX5iV6y3ktUaFJUg99vh4tocOc2Wjp1LV3hrozc=", sig: "T0wRfqJyyq8A4DB9MysmMjWkQwXT8aBw3D+JNanTzhyHNEXhCG4QXyy4NwXeFVgNZRb5ZxOeoppRr9HOm32QBg==")
    "gamma" => Vector(public: "HB0ilRgSrHDE6QlpIMUvKyWV02S7learemmD5XemNok=", wg: "Nn9/gYCdAsueSmspcrxXZocWmy1TDuyeO3705b4oNME=", sig: "6/Q82h0l+KbR49H2ac+Qi79RyDAEB9t+JNumZrT5N3E5z+eA+ZBr1pRp5gbYtG1AZMZOcTilkK2tJyALa+4MDQ==")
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

proc sample_map() -> Result[ctl.PeerMap] {
  let a = vector("alpha")
  let b = vector("beta")
  let g = vector("gamma")
  let self = ctl.Peer(device: "alpha", control_key: id.key_from_text(a.public)?, wg_key: id.key_from_text(a.wg)?, binding: a.sig.base64_decode()?, v4: "100.64.0.1", v6: "fd00::1", endpoints: [ctl.Endpoint(address: "192.0.2.1", port: 51820, family: .V4)], expires_ms: 60000)
  let beta = ctl.Peer(device: "beta", control_key: id.key_from_text(b.public)?, wg_key: id.key_from_text(b.wg)?, binding: b.sig.base64_decode()?, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 50000)
  let gamma = ctl.Peer(device: "gamma", control_key: id.key_from_text(g.public)?, wg_key: id.key_from_text(g.wg)?, binding: g.sig.base64_decode()?, v4: "100.64.0.3", v6: "fd00::3", endpoints: [], expires_ms: 55000)
  Ok(ctl.PeerMap(
    generation: 7, issued_ms: 1000, expires_ms: 60000, high_water_ms: 40000, self: self,
    peers: {["beta"]: beta, ["gamma"]: gamma},
    retired_control: {[self.control_key.hex()]: true}, retired_wg: {[self.wg_key.hex()]: true},
  ))
}

test peer_map_and_update_round_trip {
  let map = sample_map()?
  let encoded = codecx.encode_map(map)?
  let decoded = codecx.decode_map(encoded)?
  assert decoded.generation == 7 and decoded.high_water_ms == 50000 - 10000
  assert decoded.peers.len() == 2 and decoded.peers.get("beta")?.v4 == "100.64.0.2"
  assert decoded.self.endpoints.len() == 1
  assert decoded.retired_control.len() == 1 and decoded.retired_wg.len() == 1
  assert codecx.decode_map(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert codecx.decode_map(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert codecx.decode_map(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
  let snap = ctl.Snapshot(generation: 7, issued_ms: 1000, expires_ms: 60000, self: map.self, peers: [map.peers.get("beta")?])
  let full = codecx.encode_map_update(.Full(snap))?
  let back_full = codecx.decode_map_update(full)?
  match back_full {
    ctl.Full(decoded_snap) => assert decoded_snap.peers.len() == 1
    ctl.Incremental(_) => fail "expected a snapshot"
  }
  let delta = ctl.Delta(generation: 8, base: 7, issued_ms: 2000, expires_ms: 60000, added: [], removed: ["gamma"], changed: [])
  let inc = codecx.encode_map_update(.Incremental(delta))?
  match codecx.decode_map_update(inc)? {
    ctl.Incremental(decoded_delta) => assert decoded_delta.removed == ["gamma"]
    ctl.Full(_) => fail "expected a delta"
  }
  assert codecx.decode_map_update(bytes.from_ints([9, 0])?) is Err(_)
  assert codecx.decode_map_update(bytes.from_ints([0])?) is Err(_)
}

test snapshot_continuity_codec_round_trip_and_bounds {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let proof = bytes.from_ints([7 for _ in range(64)])?
  let snap = ctl.Snapshot(
    generation: 2, issued_ms: 1000, expires_ms: 60000,
    self: peer("self", "100.64.0.1", "fd00::1", 60000)?, peers: [alpha],
    continuity: [ctl.PeerUpdate(peer: alpha, continuity: proof)],
  )
  assert ctl.validate_snapshot(snap) is Ok(_)
  let encoded = codecx.encode_snapshot(snap)?
  let decoded = codecx.decode_snapshot(encoded)?
  assert decoded.generation == 2 and decoded.peers.len() == 1 and decoded.peers[0].device == "alpha"
  assert decoded.continuity.len() == 1 and decoded.continuity[0].peer.device == "alpha"
  guard let decoded_proof = decoded.continuity[0].continuity else { fail "missing decoded continuity proof" }
  assert decoded_proof == proof
  assert codecx.decode_snapshot(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert codecx.decode_snapshot(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert codecx.decode_snapshot(encoded.slice(0, encoded.len() - 70)) is Err(_)
  assert codecx.decode_snapshot(bytes.zero(wire.CONTROL_BYTES + 1)?) is Err(_)
  let bad = ctl.Snapshot(
    generation: 2, issued_ms: 1000, expires_ms: 60000,
    self: peer("self", "100.64.0.1", "fd00::1", 60000)?, peers: [alpha],
    continuity: [ctl.PeerUpdate(peer: peer("beta", "100.64.0.3", "fd00::3", 50000)?, continuity: proof)],
  )
  assert codecx.encode_snapshot(bad) is Err(_)
}
