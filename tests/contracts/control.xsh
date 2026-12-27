##! Peer map snapshots, deltas, expiry, key bindings and registry transitions.

use bytes
use contracts.control as ctl
use contracts.identity as id

type Vector = {public: Str, wg: Str, sig: Str}

# Ed25519 identities generated once; the signature binds each device name to its WireGuard key.
pure vector(name: Str) -> Vector {
  match name {
    "self" => Vector(
      public: "MPYJAWO1rnK4z1cQoEHYumKLDmbcc0uAggDODrk7bzM=",
      wg: "gHJXTOieI/9pWwATuiGaTnI8NpThSEOrPepXKhiu/sY=",
      sig: "JHk4WILYMA0larfgEaQeJksEL7bLfsWB5N5bR5Ap1yn7oFmwC9L15hHm9YVdbvHD39NgBKLViemCZk2W9PzFAw==",
    )
    "alpha" => Vector(
      public: "3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=",
      wg: "wuSpXzXB22UWKfJp5lV6TcrfNx+gpYPWJGZO4Km8w8k=",
      sig: "XeACF9PBiL1YYHRlLi7CVnX9idlu1IitFc83Zmlh/nwFcJBFxgq/0IX7sEAkxU3Ri4445ICidf/lozmgxdfYBg==",
    )
    "beta" => Vector(
      public: "8CtHWs797FvQPddg2WUurUTNZixinI5D4cFHGgohM0Q=",
      wg: "GefVZ5A9324Esnj873cWI3oI+YGRuO+ek20U+HNwAbg=",
      sig: "zDSJ/hFHmj72AC3nrgp8T2OZ+AF7/SMCV5Udv3XzaIhSZx0KMyVHwCIjZT2FPQmIym4qy8/h8UMEAaZa2AeaBA==",
    )
    "gamma" => Vector(
      public: "m8OJECLdM2LcJizkCcDOGtpK1nOklVlBA9aCTLPUHLM=",
      wg: "9Wj1WCYIHWwA2K/iKCl8g6tSW5+ehFlfdb6wEit4yXc=",
      sig: "4AmKgghLRr79kwf+AqvexpirkcvcYtV2SdnTrRySyw835n39R4ZkgAieQWxxlkuUOUXWLMu3JSjkuqXviMK7CQ==",
    )
    "ghost" => Vector(
      public: "NKyEHtxnWXIZM5ivxq8OCdFpHSbLHLxmS8AyKl8Ow0Y=",
      wg: "fb6j1KaJxd580ZIN43lAUny9Ql5dS7mJeqxxlNPlSss=",
      sig: "kELRxx8yUjahiBIo+G8PQJCWn7hNhPLD8NCsWM4L3q+FSv0rWe0tPCW5QSb/BLAVPR4OuoM2VwXHo5GlHQ2zAA==",
    )
    "alpha-rotated" => Vector(
      public: "WjQoj2fd2Lfxolcjg//02LoHojUnZSD9EzPPUmk4t2Y=",
      wg: "7vUqOwbKOAp8Lv/MhGP2a23GSFoBdDjbsNfTgN0QkU4=",
      sig: "ibIv2qdHYMyxz2E5tziOqhYcQLhblUhA2Fi5EoNPi2PvNaOFol3+R6L78K8spodMphl3K2cKNTLAP7jNjiLbCQ==",
    )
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
  assert message.hex() == "786e65742d77672d62696e64696e672d763100616c70686100c2e4a95f35c1db651629f269e6557a4dcadf371fa0a583d624664ee0a9bcc3c9"
  let control = id.key_from_text(alpha.public)?
  let binding = alpha.sig.base64_decode()?
  assert ctl.verify_binding(control, "alpha", wg, binding)?
  assert !ctl.verify_binding(control, "beta", wg, binding)?
  assert !ctl.verify_binding(control, "alpha", id.key_from_text(vector("beta").wg)?, binding)?
  assert ctl.verify_binding(control, "alpha", wg, binding.slice(0, 63)) is Err(_)
  let bad_peer = ctl.Peer(device: "alpha", control_key: control, wg_key: wg, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", endpoints: [], expires_ms: 5000)
  assert ctl.validate_peer(bad_peer) is Err(_)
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
}

test delta_removes_changes_and_refuses_unknown_or_duplicate {
  let base = ctl.apply(null, .Full(snapshot(1, [peer("alpha", "100.64.0.2", "fd00::2", 50000)?])?), 2000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 70000)?
  let add = ctl.Delta(generation: 2, base: 1, issued_ms: 3000, expires_ms: 70000, added: [beta], removed: [], changed: [])
  let with_beta = ctl.apply(base, .Incremental(add), 4000)?
  assert with_beta.peers.len() == 2
  let unknown_remove = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: ["ghost"], changed: [])
  assert ctl.apply(with_beta, .Incremental(unknown_remove), 4000) is Err(_)
  let unknown_change = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [peer("ghost", "100.64.0.4", "fd00::4", 70000)?])
  assert ctl.apply(with_beta, .Incremental(unknown_change), 4000) is Err(_)
  let duplicate_add = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [beta], removed: [], changed: [])
  assert ctl.apply(with_beta, .Incremental(duplicate_add), 4000) is Err(_)
  let clash = peer("gamma", "100.64.0.1", "fd00::5", 70000)?
  let bad = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [clash], removed: [], changed: [])
  assert ctl.apply(with_beta, .Incremental(bad), 4000) is Err(_)
  let removed = ctl.Delta(generation: 3, base: 2, issued_ms: 3000, expires_ms: 70000, added: [], removed: ["alpha"], changed: [])
  let after = ctl.apply(with_beta, .Incremental(removed), 4000)?
  assert after.generation == 3 and !("alpha" in after.peers)
  let changed = ctl.Delta(generation: 4, base: 3, issued_ms: 3000, expires_ms: 70000, added: [], removed: [], changed: [peer("beta", "100.64.0.5", "fd00::5", 70000)?])
  let rewritten = ctl.apply(after, .Incremental(changed), 4000)?
  assert rewritten.peers.get("beta")?.v4 == "100.64.0.5"
}

test active_peers_honours_peer_and_map_expiry {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let base = ctl.apply(null, .Full(snapshot(1, [alpha], issued_ms: 1000, expires_ms: 20000)?), 2000)?
  assert ctl.active_peers(base, 19999).len() == 1
  assert ctl.active_peers(base, 20000).len() == 0
  let stale = peer("beta", "100.64.0.3", "fd00::3", 10000)?
  let mixed = ctl.apply(null, .Full(snapshot(1, [alpha, stale], issued_ms: 1000, expires_ms: 60000)?), 2000)?
  assert ctl.active_peers(mixed, 9999).len() == 2
  assert ctl.active_peers(mixed, 10000).len() == 1
}

test enrollment_consumes_one_use_invitation {
  let invitation = ctl.Invitation(id: "inv-1", issued_ms: 1000, expires_ms: 5000, used_by: null)
  let alpha = device("alpha", "alpha")?
  let result = ctl.enroll(invitation, alpha, 2000)?
  assert result.invitation.used_by == "alpha"
  assert ctl.enroll(result.invitation, alpha, 2001) is Err(_)
  assert ctl.enroll(invitation, alpha, 5000) is Err(_)
  let unbound = ctl.Device(device: "alpha", control_key: alpha.control_key, wg_key: alpha.wg_key, binding: bytes.zero(64)?, v4: "100.64.0.2", v6: "fd00::2", active: true, revoked_at_ms: null)
  assert ctl.enroll(invitation, unbound, 2000) is Err(_)
  let inactive = ctl.Device(device: "alpha", control_key: alpha.control_key, wg_key: alpha.wg_key, binding: alpha.binding, v4: "100.64.0.2", v6: "fd00::2", active: false, revoked_at_ms: null)
  assert ctl.enroll(invitation, inactive, 2000) is Err(_)
  let live = ctl.invitation_live(invitation, 2000)
  assert live and !ctl.invitation_live(invitation, 5000)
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
  assert ctl.rotate(revoked, new_control, new_wg, new_binding, 4000) is Err(_)
  let rotated = ctl.rotate(alpha, new_control, new_wg, new_binding, 4000)?
  assert rotated.retired_wg_key == alpha.wg_key
  assert rotated.device.wg_key == new_wg and rotated.device.control_key == new_control
  assert ctl.rotate(alpha, alpha.control_key, alpha.wg_key, alpha.binding, 4000) is Err(_)
  assert ctl.rotate(alpha, new_control, new_wg, alpha.binding, 4000) is Err(_)
  let alpha2 = device("alpha", "alpha")?
  assert ctl.rotate(alpha2, new_control, new_control, new_binding, 4000) is Err(_)
}
