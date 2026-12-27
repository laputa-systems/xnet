##! Peer map snapshots, deltas, expiry, key continuity, bindings, trust anchors
##! and registry transitions.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id

type Vector = {public: Str, wg: Str, sig: Str}

# Ed25519 identities generated once; the signature binds each device name to its WireGuard key.
pure vector(name: Str) -> Vector {
  match name {
    "self" => Vector(
      public: "6oinNyyTLZi1D/MJEXdmBl6dB1gU5Nb4ykxCb4JM8Pk=",
      wg: "Sx1BYbv6MI0R+zkqt24gNv7WDBlYmXlc4XWrgRDZj5s=",
      sig: "xeZTeo6EbIrBmtB+q3bl8vnt+y+l4yQiRM3CTJEubPd9/mdUZuxeqqLGRP0xE5dZjH8GC65IcglY/ouw/ZE6AQ==",
    )
    "alpha" => Vector(
      public: "hbT+cmJlRpdtoTen4G3XK8ZNGGNN/LNPNRNjr1tfg0k=",
      wg: "iAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo8=",
      sig: "0wl8oGur0xsq4xiQa0dPBY8UuUfyIaddHtv0wsZ0EhogV1ahHdS8MVfoDmcD7YlVYUupJTzWfiVIY+NBKfWHAQ==",
    )
    "beta" => Vector(
      public: "Y249L2/H4RYKHZL6bz00JYUFKhilLCRBLfqr5OqRqF8=",
      wg: "KVPe+iC2WFO8qllRZXEtqK/NhWejBFoJzm7/AMDQUts=",
      sig: "OlBJ8OuQkSWYXPiNFsfs1J+F0u6m7PPyswSOpVvLS73GeuppNnThnhnoIolr3/eLTz9S0fEwZH2KbZQpnBqFDw==",
    )
    "gamma" => Vector(
      public: "JrzO+n6vPZ6xidjGsFOxhG0wynExRn6ABQqkEEKAjLM=",
      wg: "OU7CFyA7hK+tIZ0jlA4TuHokgjWXhHSXXRw3QFPEoCU=",
      sig: "r7CSghZC16KXDmhr2dALnU+yqRwnuPa1yvisZ/0W8jzxn0Z/6urjVNThVxNsjqRSjXSOAOXVrs2I5WLkI9KWBQ==",
    )
    "ghost" => Vector(
      public: "e3gMHjT8ZzEo6CrITwv5jMV569A++q0JCFe0Y9C64gQ=",
      wg: "JX4zREW8Vq4k2xDmsbrf5ZmIk8zFtBOnoVs/IaI/6es=",
      sig: "CeT8nDHdwCwB99HwvcAckSJXX3bpRZWtRdtshjP9skzsqzvMeUe+GRGeQTYGF6g93VU8yg6OwCg2ThfZ9eu3BA==",
    )
    "alpha-rotated" => Vector(
      public: "U1irzdYAcqK+VQu31tu8NtTabeBPL39ERdGeGCz500U=",
      wg: "oYTYqwaIJgF11z+1k08+sfgDB910JHLPAMBEDqlrh94=",
      sig: "KFTpKnBnO2y7Nkmq3MLgd+fJr2m60lLW3RoWkwn9V5tUOKTmm+VkGXdSoHk2788ZFlgeuu3YxeA9wz7hYnwPCw==",
    )
    "beta-rotated" => Vector(
      public: "w0ybSVq7cqv9rkfVVlxU16as2WvXzBq/O9pLB4IWKCU=",
      wg: "jGzKj6zEL8S/GlKPj3kfmTDR6DHNcgbLkLGek/ZuQdQ=",
      sig: "e8Bkk7znHVQGWo8WukqJ2npA2ZnGDtpASdUzt0F3iAlGNoRZrBPl0bDRAXoSqABM6A+k31qBK/jwMpfaepfeAg==",
    )
    else => Vector(public: "", wg: "", sig: "")
  }
}

pure anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(
    controller: "ctrl",
    ca_sha256: id.key_from_text("XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=") ?? bytes.zero(0)?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
  )
}

pure nonce() -> Bytes {
  bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?
}

pure invite(name: Str = "inv-1", issued_ms = 1000, expires_ms = 5000, used_by: Str? = null) -> ctl.Invitation {
  ctl.Invitation(id: name, issued_ms: issued_ms, expires_ms: expires_ms, used_by: used_by, controller: anchor(), nonce: nonce())
}

proc hex_bytes(hex: Str) -> Result[Bytes] {
  var values: List[Int] = []
  var index = 0
  while index < hex.byte_len() {
    let high = "0123456789abcdef".find(hex[index..index + 1]) ?? -1
    let low = "0123456789abcdef".find(hex[index + 1..index + 2]) ?? -1
    if high < 0 or low < 0 { return Err(xerr.XnetError.Invalid("invalid hex")) }
    values = [@values, high * 16 + low]
    index += 2
  }
  bytes.from_ints(values)
}

pure enroll_sig() -> Str {
  "+W9b8s15mqkd7jrLuwicshxg/G6M5a4QLlQt4lccrdPVLKkf1FfPqcRTpR4PAZ7OundPdsEp37pOhsN73+puBg=="
}

pure rotate_sig() -> Str {
  "+cMJcjKZs91oInlV3Aj2wEuiNPQmOX5rnfd5wMF3sKHvp1mnRvTbUw2QvADmd6XQb/ze+b79WFPtEvSybb8eDQ=="
}

proc peer(name: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let v = vector(name)
  ctl.validate_peer(ctl.Peer(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4: v4, v6: v6,
    endpoints: [ctl.Endpoint(address: "192.0.2.1", port: 51820, family: .V4)], expires_ms: expires_ms,
  ))
}

proc device(name: Str, vector_name: Str) -> Result[ctl.Device] {
  let v = vector(vector_name)
  ctl.validate_device(ctl.Device(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4: "100.64.0.2", v6: "fd00::2", active: true, revoked_at_ms: null,
  ))
}

proc snapshot(generation: Int, peers: List[ctl.Peer], issued_ms = 1000, expires_ms = 60000) -> Result[ctl.Snapshot] {
  ctl.validate_snapshot(ctl.Snapshot(
    generation: generation, issued_ms: issued_ms, expires_ms: expires_ms,
    self: peer("self", "100.64.0.1", "fd00::1", expires_ms)?, peers: peers,
  ))
}

test binding_format_and_verification {
  let alpha = vector("alpha")
  let wg = id.key_from_text(alpha.wg)?
  let message = ctl.binding_message("alpha", wg)?
  assert message.hex() == "786e65742d77672d62696e64696e672d763100616c706861008801d9016a74d51dcbb52ddff640dbb4630a5a30b8c5273912d813923a9a2a8f"
  let control = id.key_from_text(alpha.public)?
  let binding = alpha.sig.base64_decode()?
  assert ctl.verify_binding(control, "alpha", wg, binding)?
  assert !ctl.verify_binding(control, "beta", wg, binding)?
  assert !ctl.verify_binding(control, "alpha", id.key_from_text(vector("beta").wg)?, binding)?
  assert ctl.verify_binding(control, "alpha", wg, binding.slice(0, 63)) is Err(_)
  let bad_peer = ctl.Peer(device: "alpha", control_key: control, wg_key: wg, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 5000)
  assert ctl.validate_peer(bad_peer) is Err(_)
}

test small_order_control_keys_are_refused {
  let small = hex_bytes("0100000000000000000000000000000000000000000000000000000000000000")?
  let alpha_wg = id.key_from_text(vector("alpha").wg)?
  let forged = ctl.verify_binding(small, "alpha", alpha_wg, bytes.zero(64)?)
  assert forged is Err(_)
  let peer_small = ctl.Peer(device: "alpha", control_key: small, wg_key: alpha_wg, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 5000)
  assert ctl.validate_peer(peer_small) is Err(_)
  let device_small = ctl.Device(device: "alpha", control_key: small, wg_key: alpha_wg, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", active: true, revoked_at_ms: null)
  assert ctl.validate_device(device_small) is Err(_)
  let big = hex_bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")?
  assert ctl.verify_binding(big, "alpha", alpha_wg, bytes.zero(64)?) is Err(_)
}

test trust_anchor_and_enrollment_proof {
  let invitation = invite()
  let alpha = device("alpha", "alpha")?
  let proof = enroll_sig().base64_decode()?
  let message = ctl.enroll_proof_message("inv-1", nonce(), "alpha", alpha.control_key)?
  assert message.hex() == "786e65742d656e726f6c6c2d70726f6f662d763100696e762d3100000102030405060708090a0b0c0d0e0f00616c7068610085b4fe72626546976da137a7e06dd72bc64d18634dfcb34f351363af5b5f8349"
  assert ctl.verify_enroll_proof(invitation, "alpha", alpha.control_key, proof)?
  let wrong = "I0inY+U3j2Oa33ChgCgCS3XOOGjXRvAjTwTlOjzbY29/6zcJewfpTT36ZiZkFJI1It0MUar1G8lgwSULXljTAA==".base64_decode()?
  assert !ctl.verify_enroll_proof(invitation, "alpha", alpha.control_key, wrong)?
  let other_invitation = invite("inv-2")
  assert !ctl.verify_enroll_proof(other_invitation, "alpha", alpha.control_key, proof)?
  assert ctl.validate_trust_anchor(anchor()) is Ok(_)
  let wrong_anchor = ctl.TrustAnchor(controller: "ctrl", ca_sha256: alpha.control_key, endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4))
  assert ctl.require_anchor(anchor(), wrong_anchor) is Err(_)
  assert ctl.require_anchor(anchor(), anchor()) is Ok(_)
  let other_endpoint = ctl.TrustAnchor(controller: "ctrl", ca_sha256: anchor().ca_sha256, endpoint: ctl.Endpoint(address: "192.0.2.2", port: 443, family: .V4))
  assert ctl.require_anchor(anchor(), other_endpoint) is Err(_)
}

test snapshot_replaces_state_and_requires_newer_generation {
  let snap = snapshot(1, [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])?
  let first = ctl.apply(null, .Full(snap), 2000)?
  assert first.generation == 1
  assert first.peers.len() == 1
  let same = snapshot(1, [])?
  assert ctl.apply(first, .Full(same), 2000) is Err(_)
  let next = snapshot(2, [])?
  let advanced = ctl.apply(first, .Full(next), 2000)?
  assert advanced.generation == 2
  assert advanced.peers.len() == 0
  let older = snapshot(1, [])?
  assert ctl.apply(advanced, .Full(older), 2000) is Err(_)
  let older_issue = snapshot(3, [], issued_ms: 500, expires_ms: 60000)?
  assert ctl.apply(advanced, .Full(older_issue), 2000) is Err(_)
}

test snapshot_refuses_expired_future_and_bad_records {
  let snap = snapshot(1, [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])?
  assert ctl.apply(null, .Full(snap), 60000) is Err(_)
  let zero_skew = snapshot(1, [], issued_ms: 400000, expires_ms: 460000)?
  assert ctl.apply(null, .Full(zero_skew), 0) is Err(_)
  let clash = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: snap.self, peers: [
    peer("alpha", "100.64.0.1", "fd00::2", 50000)?,
  ])
  assert ctl.apply(null, .Full(clash), 2000) is Err(_)
  let duplicate = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: snap.self, peers: [
    peer("alpha", "100.64.0.2", "fd00::2", 50000)?, peer("alpha", "100.64.0.3", "fd00::3", 50000)?,
  ])
  assert ctl.apply(null, .Full(duplicate), 2000) is Err(_)
  let long = snapshot(1, [], issued_ms: 1000, expires_ms: 1000 + ctl.MAX_LEASE_MS + 1)
  assert long is Err(_)
  let long_peer = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: snap.self, peers: [
    peer("alpha", "100.64.0.2", "fd00::2", 60001)?,
  ])
  assert ctl.apply(null, .Full(long_peer), 2000) is Err(_)
  let short_peer = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: snap.self, peers: [
    peer("alpha", "100.64.0.2", "fd00::2", 1000)?,
  ])
  assert ctl.apply(null, .Full(short_peer), 2000) is Err(_)
  let self_mismatch = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: peer("self", "100.64.0.1", "fd00::1", 50000)?, peers: [])
  assert ctl.validate_snapshot(self_mismatch) is Err(_)
}

test non_canonical_ipv6_and_duplicate_keys_are_refused {
  let bad_form = ctl.Peer(device: "alpha", control_key: id.key_from_text(vector("alpha").public)?, wg_key: id.key_from_text(vector("alpha").wg)?, binding: vector("alpha").sig.base64_decode()?, v4: "100.64.0.2", v6: "fd00:0:0:0:0:0:0:2", endpoints: [], expires_ms: 5000)
  assert ctl.validate_peer(bad_form) is Err(_)
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let clean = snapshot(1, [alpha, beta])?
  assert clean.peers.len() == 2
  let same_v6 = ctl.Peer(device: "beta", control_key: id.key_from_text(vector("beta").public)?, wg_key: id.key_from_text(vector("beta").wg)?, binding: vector("beta").sig.base64_decode()?, v4: "100.64.0.3", v6: "fd00:0:0:0:0:0:0:2", endpoints: [], expires_ms: 50000)
  assert ctl.validate_peer(same_v6) is Err(_)
  let self = peer("self", "100.64.0.1", "fd00::1", 60000)?
  let duplicate_address = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: self, peers: [
    alpha,
    ctl.Peer(device: "beta", control_key: id.key_from_text(vector("beta").public)?, wg_key: id.key_from_text(vector("beta").wg)?, binding: vector("beta").sig.base64_decode()?, v4: "100.64.0.2", v6: "fd00::3", endpoints: [], expires_ms: 50000),
  ])
  assert ctl.validate_snapshot(duplicate_address) is Err(_)
  let duplicate_key = ctl.Snapshot(generation: 1, issued_ms: 1000, expires_ms: 60000, self: self, peers: [
    alpha,
    ctl.Peer(device: "beta", control_key: alpha.control_key, wg_key: id.key_from_text(vector("beta").wg)?, binding: vector("beta").sig.base64_decode()?, v4: "100.64.0.3", v6: "fd00::3", endpoints: [], expires_ms: 50000),
  ])
  assert ctl.validate_snapshot(duplicate_key) is Err(_)
}

test delta_applies_only_at_exact_base {
  let base = ctl.apply(null, .Full(snapshot(4, [])?), 2000)?
  let added = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let delta = ctl.Delta(generation: 5, base: 4, issued_ms: 3000, expires_ms: 70000, added: [added], removed: [], changed: [])
  let next = ctl.apply(base, .Incremental(delta), 4000)?
  assert next.generation == 5
  assert "alpha" in next.peers
  let wrong_base = ctl.Delta(generation: 6, base: 4, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [])
  assert ctl.apply(next, .Incremental(wrong_base), 4000) is Err(_)
  let gap = ctl.Delta(generation: 7, base: 5, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [])
  assert ctl.apply(next, .Incremental(gap), 4000) is Err(_)
  let no_base = ctl.Delta(generation: 1, base: 0, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [])
  assert ctl.apply(null, .Incremental(no_base), 4000) is Err(_)
  let older_issue = ctl.Delta(generation: 6, base: 5, issued_ms: 1500, expires_ms: 70000, added: [], removed: [], changed: [])
  assert ctl.apply(next, .Incremental(older_issue), 4000) is Err(_)
}

test delta_removes_changes_and_refuses_unknown_or_duplicate {
  let base = ctl.apply(null, .Full(snapshot(1, [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])?), 2000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 70000)?
  let add = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [beta], removed: [], changed: [])
  let with_beta = ctl.apply(base, .Incremental(add), 4000)?
  assert with_beta.peers.len() == 2
  let unknown_remove = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: ["ghost"], changed: [])
  assert ctl.apply(with_beta, .Incremental(unknown_remove), 4000) is Err(_)
  let unknown_change = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: peer("ghost", "100.64.0.4", "fd00::4", 70000)?, continuity: null)])
  assert ctl.apply(with_beta, .Incremental(unknown_change), 4000) is Err(_)
  let duplicate_add = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [beta], removed: [], changed: [])
  assert ctl.apply(with_beta, .Incremental(duplicate_add), 4000) is Err(_)
  let clash = peer("gamma", "100.64.0.1", "fd00::5", 70000)?
  let bad = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [clash], removed: [], changed: [])
  assert ctl.apply(with_beta, .Incremental(bad), 4000) is Err(_)
  let removed = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: ["alpha"], changed: [])
  let after = ctl.apply(with_beta, .Incremental(removed), 4000)?
  assert after.generation == 3 and !("alpha" in after.peers)
  let changed = ctl.Delta(generation: 4, base: 3, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: peer("beta", "100.64.0.5", "fd00::5", 70000)?, continuity: null)])
  let rewritten = ctl.apply(after, .Incremental(changed), 4000)?
  assert rewritten.peers.get("beta")?.v4 == "100.64.0.5"
  let duplicate_change = ctl.Delta(generation: 4, base: 3, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [
    ctl.PeerUpdate(peer: peer("beta", "100.64.0.5", "fd00::5", 70000)?, continuity: null),
    ctl.PeerUpdate(peer: peer("beta", "100.64.0.6", "fd00::6", 70000)?, continuity: null),
  ])
  assert ctl.apply(after, .Incremental(duplicate_change), 4000) is Err(_)
}

test key_changes_require_continuity_proof_and_retired_keys_stay_retired {
  let base = ctl.apply(null, .Full(snapshot(1, [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])?), 2000)?
  let old = vector("alpha")
  let rotated = vector("alpha-rotated")
  let new_controls = id.key_from_text(rotated.public)?
  let new_wg = id.key_from_text(rotated.wg)?
  let new_binding = rotated.sig.base64_decode()?
  let message = ctl.rotation_message("alpha", id.key_from_text(old.public)?, id.key_from_text(old.wg)?, new_controls, new_wg)?
  assert message.hex() == "786e65742d726f746174696f6e2d763100616c7068610085b4fe72626546976da137a7e06dd72bc64d18634dfcb34f351363af5b5f8349008801d9016a74d51dcbb52ddff640dbb4630a5a30b8c5273912d813923a9a2a8f005358abcdd60072a2be550bb7d6dbbc36d4da6de04f2f7f4445d19e182cf9d34500a184d8ab0688260175d73fb5934f3eb1f80307dd742472cf00c0440ea96b87de"
  let proof = rotate_sig().base64_decode()?
  assert ctl.verify_rotation(id.key_from_text(old.public)?, "alpha", id.key_from_text(old.wg)?, new_controls, new_wg, proof)?
  let wrong = "FzuhU/sgQ7eWm9DwXhR7Som8N4HbKgVp96bbDrkknjsXpnaxbZt/6qt+GTmmlinL98gRYtqPPEV17AseEQZHBw==".base64_decode()?
  assert !ctl.verify_rotation(id.key_from_text(old.public)?, "alpha", id.key_from_text(old.wg)?, new_controls, new_wg, wrong)?
  let new_peer = ctl.Peer(device: "alpha", control_key: new_controls, wg_key: new_wg, binding: new_binding, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 70000)
  let without = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: new_peer, continuity: null)])
  assert ctl.apply(base, .Incremental(without), 4000) is Err(_)
  let with_wrong = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: new_peer, continuity: wrong)])
  assert ctl.apply(base, .Incremental(with_wrong), 4000) is Err(_)
  let with_proof = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: new_peer, continuity: proof)])
  let rotated_map = ctl.apply(base, .Incremental(with_proof), 4000)?
  assert rotated_map.peers.get("alpha")?.wg_key == new_wg
  assert (id.key_from_text(old.wg)?.hex()) in rotated_map.retired_wg
  let back = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let reuse = ctl.Delta(generation: 3, base: 2, issued_ms: 5000, expires_ms: 70000, added: [], removed: [], changed: [ctl.PeerUpdate(peer: back, continuity: bytes.zero(64)?)])
  assert ctl.apply(rotated_map, .Incremental(reuse), 6000) is Err(_)
  let readd = ctl.Delta(generation: 3, base: 2, issued_ms: 5000, expires_ms: 70000, added: [back], removed: [], changed: [])
  assert ctl.apply(rotated_map, .Incremental(readd), 6000) is Err(_)
}

test active_peers_honours_peer_and_map_expiry_and_clock_rollback {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 15000)?
  let base = ctl.apply(null, .Full(snapshot(1, [alpha], issued_ms: 1000, expires_ms: 20000)?), 2000)?
  assert ctl.active_peers(base, 15000).len() == 0
  assert ctl.active_peers(base, 14999).len() == 1
  assert ctl.active_peers(base, 20000).len() == 0
  assert ctl.active_peers(base, 0).len() == 1
  let long = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let wide = ctl.apply(null, .Full(snapshot(1, [long], issued_ms: 1000, expires_ms: 60000)?), 2000)?
  assert ctl.active_peers(wide, 19999).len() == 1
  assert ctl.active_peers(wide, 20000).len() == 1
  assert ctl.active_peers(wide, 50000).len() == 0
  assert !ctl.map_live(wide, 60000) and ctl.map_live(wide, 0)
  assert ctl.self_live(wide, 59999) and !ctl.self_live(wide, 60000)
  let stale = peer("beta", "100.64.0.3", "fd00::3", 10000)?
  let mixed = ctl.apply(null, .Full(snapshot(1, [long, stale], issued_ms: 1000, expires_ms: 60000)?), 2000)?
  assert ctl.active_peers(mixed, 9999).len() == 2
  assert ctl.active_peers(mixed, 10000).len() == 1
  let late = ctl.apply(mixed, .Full(snapshot(2, [long], issued_ms: 30000, expires_ms: 70000)?), 30000)?
  assert late.high_water_ms == 30000
  assert ctl.active_peers(late, 0).len() == 1
  assert ctl.active_peers(late, 60000).len() == 0
  let observed = ctl.observe(late, 60000)
  assert observed.high_water_ms == 60000
  assert ctl.map_live(observed, 0) and ctl.active_peers(observed, 0).len() == 0
  assert observed == ctl.observe(observed, 0)
  let rolled_back = ctl.observe(base, 20000)
  assert !ctl.map_live(rolled_back, 0) and ctl.active_peers(rolled_back, 0).len() == 0
}

test enrollment_consumes_one_use_invitation {
  let inv = invite()
  let alpha = device("alpha", "alpha")?
  let proof = enroll_sig().base64_decode()?
  let result = ctl.enroll(inv, alpha, proof, 2000)?
  assert result.invitation.used_by == "alpha"
  assert ctl.enroll(result.invitation, alpha, proof, 2001) is Err(_)
  assert ctl.enroll(inv, alpha, proof, 5000) is Err(_)
  let future_inv = invite("inv-7", issued_ms: 400000, expires_ms: 460000)
  assert ctl.enroll(future_inv, alpha, proof, 0) is Err(_)
  let wrong = "I0inY+U3j2Oa33ChgCgCS3XOOGjXRvAjTwTlOjzbY29/6zcJewfpTT36ZiZkFJI1It0MUar1G8lgwSULXljTAA==".base64_decode()?
  assert ctl.enroll(inv, alpha, wrong, 2000) is Err(_)
  let revoked = ctl.revoke(alpha, 1500)
  assert ctl.enroll(inv, revoked, proof, 2000) is Err(_)
  assert ctl.validate_device(revoked) is Ok(_)
  let contradictory = ctl.Device(device: "alpha", control_key: alpha.control_key, wg_key: alpha.wg_key, binding: alpha.binding, v4: "100.64.0.2", v6: "fd00::2", active: true, revoked_at_ms: 1000)
  assert ctl.validate_device(contradictory) is Err(_)
  let unbound = ctl.Device(device: "alpha", control_key: alpha.control_key, wg_key: alpha.wg_key, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", active: true, revoked_at_ms: null)
  assert ctl.enroll(inv, unbound, proof, 2000) is Err(_)
  let inactive = ctl.Device(device: "alpha", control_key: alpha.control_key, wg_key: alpha.wg_key, binding: alpha.binding, v4: "100.64.0.2", v6: "fd00::2", active: false, revoked_at_ms: null)
  assert ctl.enroll(inv, inactive, proof, 2000) is Err(_)
  assert ctl.invitation_live(inv, 2000)
  assert !ctl.invitation_live(inv, 5000)
  let inverted = invite("inv-2", issued_ms: 5000, expires_ms: 5000)
  assert !ctl.invitation_live(inverted, 5000)
  assert ctl.validate_invitation(inverted) is Err(_)
  let future = invite("inv-3", issued_ms: 400000, expires_ms: 460000)
  assert !ctl.invitation_live(future, 0)
  let too_long = invite("inv-4", issued_ms: 1000, expires_ms: 1000 + ctl.MAX_INVITE_MS + 1)
  assert ctl.validate_invitation(too_long) is Err(_)
  let short_nonce = ctl.Invitation(id: "inv-5", issued_ms: 1000, expires_ms: 5000, used_by: null, controller: anchor(), nonce: bytes.zero(8)?)
  assert ctl.validate_invitation(short_nonce) is Err(_)
}

test revocation_is_permanent_and_key_rotation_changes_both {
  let alpha = device("alpha", "alpha")?
  let revoked = ctl.revoke(alpha, 3000)
  assert !revoked.active and revoked.revoked_at_ms == 3000
  let again = ctl.revoke(revoked, 4000)
  assert again.revoked_at_ms == 3000
  let rotated_vector = vector("alpha-rotated")
  let new_control = id.key_from_text(rotated_vector.public)?
  let new_wg = id.key_from_text(rotated_vector.wg)?
  let new_binding = rotated_vector.sig.base64_decode()?
  let proof = rotate_sig().base64_decode()?
  assert ctl.rotate(revoked, new_control, new_wg, new_binding, proof, 4000) is Err(_)
  let rotated = ctl.rotate(alpha, new_control, new_wg, new_binding, proof, 4000)?
  assert rotated.retired_wg_key == alpha.wg_key
  assert rotated.device.wg_key == new_wg and rotated.device.control_key == new_control
  assert ctl.rotate(alpha, alpha.control_key, alpha.wg_key, alpha.binding, proof, 4000) is Err(_)
  assert ctl.rotate(alpha, new_control, new_wg, alpha.binding, proof, 4000) is Err(_)
  assert ctl.rotate(alpha, new_control, new_wg, new_binding, bytes.zero(64)?, 4000) is Err(_)
  assert ctl.rotate(alpha, alpha.wg_key, alpha.control_key, new_binding, proof, 4000) is Err(_)
  assert ctl.rotate(alpha, alpha.control_key, alpha.wg_key, alpha.binding, bytes.zero(64)?, 4000) is Err(_)
}

test snapshot_continuity_key_changes_and_retired_keys {
  let old = vector("alpha")
  let rotated = vector("alpha-rotated")
  let proof = rotate_sig().base64_decode()?
  let old_control = id.key_from_text(old.public)?
  let old_wg = id.key_from_text(old.wg)?
  let new_control = id.key_from_text(rotated.public)?
  let new_wg = id.key_from_text(rotated.wg)?
  let old_alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let new_alpha = ctl.Peer(
    device: "alpha", control_key: id.key_from_text(rotated.public)?,
    wg_key: id.key_from_text(rotated.wg)?, binding: rotated.sig.base64_decode()?,
    v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 50000,
  )
  let base = ctl.apply(null, .Full(snapshot(1, [old_alpha])?), 2000)?
  let self_peer = peer("self", "100.64.0.1", "fd00::1", 60000)?
  let changed = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000, self: self_peer, peers: [new_alpha],
    continuity: [ctl.PeerUpdate(peer: new_alpha, continuity: proof)],
  )
  assert ctl.validate_snapshot(changed) is Ok(_)
  let next = ctl.apply(base, .Full(changed), 4000)?
  assert next.peers.get("alpha")?.control_key == new_control
  assert next.peers.get("alpha")?.wg_key == new_wg
  assert old_control.hex() in next.retired_control and old_wg.hex() in next.retired_wg
  assert !(new_control.hex() in next.retired_control) and !(new_wg.hex() in next.retired_wg)

  let missing = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000, self: self_peer, peers: [new_alpha],
  )
  assert ctl.validate_snapshot(missing) is Ok(_)
  assert ctl.apply(base, .Full(missing), 4000) is Err(_)
  let wrong = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000, self: self_peer, peers: [new_alpha],
    continuity: [ctl.PeerUpdate(peer: new_alpha, continuity: bytes.zero(64)?)],
  )
  assert ctl.apply(base, .Full(wrong), 4000) is Err(_)
  let extra = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000, self: self_peer, peers: [old_alpha],
    continuity: [ctl.PeerUpdate(peer: old_alpha, continuity: bytes.zero(64)?)],
  )
  assert ctl.validate_snapshot(extra) is Ok(_)
  assert ctl.apply(base, .Full(extra), 4000) is Err(_)

  let removed_snap = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000, self: self_peer, peers: [],
  )
  let removed = ctl.apply(base, .Full(removed_snap), 4000)?
  assert removed.peers.len() == 0
  assert old_control.hex() in removed.retired_control and old_wg.hex() in removed.retired_wg
  let readd = ctl.Snapshot(
    generation: 3, issued_ms: 4000, expires_ms: 60000, self: self_peer, peers: [old_alpha],
  )
  assert ctl.apply(removed, .Full(readd), 4500) is Err(_)
}

test snapshot_self_key_change_and_structural_continuity_checks {
  let old_self = peer("alpha", "100.64.0.1", "fd00::1", 60000)?
  let old_vector = vector("alpha")
  let rotated_vector = vector("alpha-rotated")
  let new_self = ctl.Peer(
    device: "alpha", control_key: id.key_from_text(rotated_vector.public)?,
    wg_key: id.key_from_text(rotated_vector.wg)?, binding: rotated_vector.sig.base64_decode()?,
    v4: "100.64.0.1", v6: "fd00::1", endpoints: [], expires_ms: 70000,
  )
  let proof = rotate_sig().base64_decode()?
  let base = ctl.apply(null, .Full(ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: old_self, peers: [],
  )), 2000)?
  let rotated_snap = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 70000, self: new_self, peers: [],
    continuity: [ctl.PeerUpdate(peer: new_self, continuity: proof)],
  )
  let next = ctl.apply(base, .Full(rotated_snap), 4000)?
  assert next.self.device == "alpha" and next.self.control_key == id.key_from_text(rotated_vector.public)?
  assert id.key_from_text(old_vector.public)?.hex() in next.retired_control
  assert id.key_from_text(old_vector.wg)?.hex() in next.retired_wg
  let missing_self = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 70000, self: new_self, peers: [],
  )
  assert ctl.apply(base, .Full(missing_self), 4000) is Err(_)

  let initial_self = peer("self", "100.64.0.1", "fd00::1", 60000)?
  let with_initial_continuity = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [],
    continuity: [ctl.PeerUpdate(peer: initial_self, continuity: bytes.zero(64)?)],
  )
  assert ctl.validate_snapshot(with_initial_continuity) is Ok(_)
  assert ctl.apply(null, .Full(with_initial_continuity), 2000) is Err(_)

  let plain = snapshot(1, [])?
  let switch_self = ctl.Snapshot(
    generation: 2, issued_ms: 3000, expires_ms: 60000,
    self: peer("alpha", "100.64.0.1", "fd00::1", 60000)?, peers: [],
  )
  assert ctl.validate_snapshot(switch_self) is Ok(_)
  let first = ctl.apply(null, .Full(plain), 2000)?
  assert ctl.apply(first, .Full(switch_self), 4000) is Err(_)

  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let duplicate = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [alpha],
    continuity: [
      ctl.PeerUpdate(peer: alpha, continuity: bytes.zero(64)?),
      ctl.PeerUpdate(peer: alpha, continuity: bytes.zero(64)?),
    ],
  )
  assert ctl.validate_snapshot(duplicate) is Err(_)
  let unknown = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [],
    continuity: [ctl.PeerUpdate(peer: alpha, continuity: bytes.zero(64)?)],
  )
  assert ctl.validate_snapshot(unknown) is Err(_)
  let mismatch = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [alpha],
    continuity: [ctl.PeerUpdate(peer: peer("alpha", "100.64.0.4", "fd00::4", 50000)?, continuity: bytes.zero(64)?)],
  )
  assert ctl.validate_snapshot(mismatch) is Err(_)
  let no_proof = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [alpha],
    continuity: [ctl.PeerUpdate(peer: alpha, continuity: null)],
  )
  assert ctl.validate_snapshot(no_proof) is Err(_)
  let short_proof = ctl.Snapshot(
    generation: 1, issued_ms: 1000, expires_ms: 60000, self: initial_self, peers: [alpha],
    continuity: [ctl.PeerUpdate(peer: alpha, continuity: bytes.zero(63)?)],
  )
  assert ctl.validate_snapshot(short_proof) is Err(_)
}
