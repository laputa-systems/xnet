##! Controller enrollment, revocation, rotation and map issuance tests.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.enroll as ctrl
use sqlite
use store.registry as reg

type Vector = {public: Str, wg: Str, sig: Str}
type Material = {control_key: Bytes, wg_key: Bytes, binding: Bytes}

pure vector(name: Str) -> Vector {
  match name {
    "alpha" => Vector(
      public: "3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=",
      wg: "wuSpXzXB22UWKfJp5lV6TcrfNx+gpYPWJGZO4Km8w8k=",
      sig: "XeACF9PBiL1YYHRlLi7CVnX9idlu1IitFc83Zmlh/nwFcJBFxgq/0IX7sEAkxU3Ri4445ICidf/lozmgxdfYBg==",
    )
    "alpha-rotated" => Vector(
      public: "WjQoj2fd2Lfxolcjg//02LoHojUnZSD9EzPPUmk4t2Y=",
      wg: "7vUqOwbKOAp8Lv/MhGP2a23GSFoBdDjbsNfTgN0QkU4=",
      sig: "ibIv2qdHYMyxz2E5tziOqhYcQLhblUhA2Fi5EoNPi2PvNaOFol3+R6L78K8spodMphl3K2cKNTLAP7jNjiLbCQ==",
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
    else => Vector(public: "", wg: "", sig: "")
  }
}

proc material(label: Str) -> Result[Material, Error] {
  let v = vector(label)
  Ok(Material(
    control_key: id.key_from_text(v.public)?,
    wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?,
  ))
}

proc enroll_using(
  db: SqliteDb,
  invitation_id: Str,
  name: Str,
  label: Str,
  now_ms: Int,
  lease_expires_ms: Int,
  v4: Str?,
  v6: Str?,
) -> Result[ctrl.Enrolled, Error] {
  let m = material(label)?
  ctrl.enroll(db, invitation_id, name, m.control_key, m.wg_key, m.binding, now_ms, lease_expires_ms, v4, v6)
}

proc must_device(db: SqliteDb, name: Str) -> Result[ctl.Device, Error] {
  let found = reg.get_device(db, name)?
  guard let device = found else { return Err(xerr.XnetError.Invalid(f"missing device {name}")) }
  Ok(device)
}

proc must_invitation(db: SqliteDb, id: Str) -> Result[ctl.Invitation, Error] {
  let found = reg.get_invitation(db, id)?
  guard let invitation = found else { return Err(xerr.XnetError.Invalid(f"missing invitation {id}")) }
  Ok(invitation)
}

proc must_lease(db: SqliteDb, name: Str) -> Result[reg.Lease, Error] {
  let found = reg.get_lease(db, name)?
  guard let lease = found else { return Err(xerr.XnetError.Invalid(f"missing lease {name}")) }
  Ok(lease)
}

proc must_snapshot(
  db: SqliteDb,
  name: Str,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Snapshot, Error] {
  ctrl.snapshot_for(db, name, issued_ms, expires_ms, now_ms)
}

proc must_update(
  db: SqliteDb,
  name: Str,
  current: ctl.PeerMap?,
  issued_ms: Int,
  expires_ms: Int,
  now_ms: Int,
) -> Result[ctl.Update, Error] {
  let found = ctrl.update_for(db, name, current, issued_ms, expires_ms, now_ms)?
  guard let update = found else { return Err(xerr.XnetError.Invalid("expected a map update")) }
  Ok(update)
}

test enrollment_issuance_and_delta_progression { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let issued = ctrl.issue_invitation(db, "inv-a", 1000, 60000)?
    assert issued.issued_ms == 1000 and issued.expires_ms == 61000 and issued.used_by == null
    assert ctrl.issue_invitation(db, "inv-zero", 1000, 0) is Err(_)
    assert ctrl.issue_invitation(db, "inv-too-long", 1000, ctl.MAX_LEASE_MS + 1) is Err(_)
    assert ctrl.issue_invitation(db, "inv-a", 1000, 60000) is Err(_)

    let enrolled_a = enroll_using(db, "inv-a", "alpha", "alpha", 2000, 50000, null, null)?
    assert enrolled_a.enrollment.device.device == "alpha"
    assert enrolled_a.enrollment.invitation.used_by == "alpha"
    assert enrolled_a.map.generation == 1 and enrolled_a.map.self.device == "alpha"
    assert enrolled_a.map.peers.len() == 0
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    assert map_a1.generation == 1 and map_a1.expires_ms == 50000

    let _ = ctrl.issue_invitation(db, "inv-b", 2000, 60000)?
    let enrolled_b = enroll_using(db, "inv-b", "beta", "beta", 3000, 60000, null, null)?
    assert enrolled_b.map.generation == 2
    let map_b2 = ctl.apply(null, .Full(enrolled_b.map), 3000)?
    assert map_b2.generation == 2 and "alpha" in map_b2.peers
    assert map_b2.peers.get("alpha")?.v4 == "100.64.0.1"

    let update_a2 = must_update(db, "alpha", map_a1, 3000, 50000, 3000)?
    match update_a2 {
      ctl.Incremental(delta) => {
        assert delta.base == 1 and delta.generation == 2
        assert delta.added.len() == 1 and delta.removed.len() == 0 and delta.changed.len() == 0
        assert delta.added[0].device == "beta"
      }
      ctl.Full(_) => assert false
    }
    let map_a2 = ctl.apply(map_a1, update_a2, 3000)?
    assert map_a2.generation == 2 and "beta" in map_a2.peers
    let unchanged = ctrl.update_for(db, "alpha", map_a2, 3000, 50000, 3000)?
    assert unchanged == null
    assert ctl.apply(map_a2, .Full(enrolled_a.map), 3000) is Err(_)
    let gapped = ctl.Delta(
      generation: 4, base: 2, issued_ms: 3000, expires_ms: 50000,
      added: [], removed: [], changed: [],
    )
    assert ctl.apply(map_a2, .Incremental(gapped), 3000) is Err(_)
    assert ctrl.update_for(db, "beta", map_a2, 3000, 50000, 3000) is Err(_)

    let _ = ctrl.issue_invitation(db, "inv-g", 3000, 60000)?
    let _ = enroll_using(db, "inv-g", "gamma", "gamma", 4000, 50000, null, null)?
    let _ = ctrl.revoke(db, "gamma", 4500)?
    assert reg.generation(db)? == 4
    let jump = must_update(db, "alpha", map_a2, 4500, 50000, 4500)?
    match jump {
      ctl.Full(snap) => {
        assert snap.generation == 4 and snap.peers.len() == 1 and snap.peers[0].device == "beta"
      }
      ctl.Incremental(_) => assert false
    }
    assert ctl.apply(map_a2, jump, 4500)?.generation == 4
  }
}}

test revoke_and_rotate_update_maps { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let _ = ctrl.issue_invitation(db, "inv-a", 1000, 60000)?
    let _ = ctrl.issue_invitation(db, "inv-b", 1000, 60000)?
    let enrolled_a = enroll_using(db, "inv-a", "alpha", "alpha", 2000, 500000, null, null)?
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    let enrolled_b = enroll_using(db, "inv-b", "beta", "beta", 3000, 500000, null, null)?
    let map_b2 = ctl.apply(null, .Full(enrolled_b.map), 3000)?
    let map_a2 = ctl.apply(map_a1, must_update(db, "alpha", map_a1, 3000, 500000, 3000)?, 3000)?
    assert map_a2.generation == 2 and "beta" in map_a2.peers

    let rotated = material("alpha-rotated")?
    let rotation = ctrl.rotate(db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, 4000)?
    assert rotation.device.wg_key == rotated.wg_key
    assert reg.generation(db)? == 3

    let update_a3 = must_update(db, "alpha", map_a2, 4000, 500000, 4000)?
    match update_a3 {
      ctl.Full(snap) => {
        assert snap.generation == 3 and snap.self.wg_key == rotated.wg_key
      }
      ctl.Incremental(_) => assert false
    }
    let map_a3 = ctl.apply(map_a2, update_a3, 4000)?
    assert map_a3.self.wg_key == rotated.wg_key and "beta" in map_a3.peers

    let update_b3 = must_update(db, "beta", map_b2, 4000, 500000, 4000)?
    match update_b3 {
      ctl.Incremental(delta) => {
        assert delta.base == 2 and delta.generation == 3
        assert delta.changed.len() == 1 and delta.changed[0].device == "alpha"
        assert delta.changed[0].wg_key == rotated.wg_key
      }
      ctl.Full(_) => assert false
    }
    let map_b3 = ctl.apply(map_b2, update_b3, 4000)?
    assert map_b3.generation == 3
    assert map_b3.peers.get("alpha")?.wg_key == rotated.wg_key
    assert ctl.apply(map_b3, .Full(enrolled_b.map), 4000) is Err(_)
    let gap_delta = ctl.Delta(
      generation: 5, base: 3, issued_ms: 4000, expires_ms: 500000,
      added: [], removed: [], changed: [],
    )
    assert ctl.apply(map_b3, .Incremental(gap_delta), 4000) is Err(_)

    let revoked_b = ctrl.revoke(db, "beta", 4500)?
    assert !revoked_b.active and revoked_b.revoked_at_ms == 4500
    assert reg.generation(db)? == 4
    let update_a4 = must_update(db, "alpha", map_a3, 4500, 500000, 4500)?
    match update_a4 {
      ctl.Incremental(delta) => {
        assert delta.base == 3 and delta.generation == 4
        assert delta.removed.len() == 1 and delta.removed[0] == "beta"
      }
      ctl.Full(_) => assert false
    }
    let map_a4 = ctl.apply(map_a3, update_a4, 4500)?
    assert map_a4.generation == 4 and !("beta" in map_a4.peers)
    assert ctrl.snapshot_for(db, "beta", 4500, 500000, 4500) is Err(_)
    assert ctrl.update_for(db, "beta", map_b3, 4500, 500000, 4500) is Err(_)

    let _ = ctrl.issue_invitation(db, "inv-g", 4500, 60000)?
    let _ = enroll_using(db, "inv-g", "gamma", "gamma", 4600, 500000, null, null)?
    assert reg.generation(db)? == 5
    let update_a5 = must_update(db, "alpha", map_a4, 4600, 500000, 4600)?
    match update_a5 {
      ctl.Incremental(delta) => {
        assert delta.base == 4 and delta.generation == 5 and delta.added.len() == 1
      }
      ctl.Full(_) => assert false
    }
    let map_a5 = ctl.apply(map_a4, update_a5, 4600)?
    assert map_a5.generation == 5 and "gamma" in map_a5.peers
    let revoked_a = ctrl.revoke(db, "alpha", 4700)?
    assert !revoked_a.active and reg.generation(db)? == 6
    assert ctrl.snapshot_for(db, "alpha", 4700, 500000, 4700) is Err(_)
    assert ctrl.rotate(db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, 4700) is Err(_)
  }
}}

test lease_expiry_bounds_authority_after_outage { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let _ = ctrl.issue_invitation(db, "inv-a", 1000, 60000)?
    let _ = ctrl.issue_invitation(db, "inv-b", 1000, 60000)?
    let _ = ctrl.issue_invitation(db, "inv-g", 1000, 60000)?
    let _ = enroll_using(db, "inv-a", "alpha", "alpha", 2000, 20000, null, null)?
    let _ = enroll_using(db, "inv-b", "beta", "beta", 2000, 15000, null, null)?
    let _ = enroll_using(db, "inv-g", "gamma", "gamma", 2000, 5000000, null, null)?

    let snap = must_snapshot(db, "alpha", 2000, 20000, 2000)?
    assert snap.expires_ms == 20000 and snap.peers.len() == 2
    let map = ctl.apply(null, .Full(snap), 2000)?
    assert ctl.map_live(map, 19999) and ctl.active_peers(map, 14999).len() == 2
    assert ctl.active_peers(map, 15000).len() == 1
    assert ctl.active_peers(map, 19999).len() == 1
    assert !ctl.map_live(map, 20000) and ctl.active_peers(map, 20000).len() == 0
    assert ctl.apply(null, .Full(snap), 20000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 20000, 50000, 20000) is Err(_)
    assert ctrl.renew(db, "alpha", 20000, 60000) is Err(_)

    assert ctrl.snapshot_for(db, "alpha", 2000, 20001, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 2000, 2000 + ctl.MAX_LEASE_MS + 1, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 2000, 2000, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 1000, 50000, 2000) is Err(_)
    let ahead = 2000 + ctl.MAX_SKEW_MS + 1
    assert ctrl.snapshot_for(db, "gamma", ahead, 500000, 2000) is Err(_)
    let within_skew = ctrl.snapshot_for(db, "gamma", 2000 + ctl.MAX_SKEW_MS, 5000000, 2000)?
    assert within_skew.issued_ms == 2000 + ctl.MAX_SKEW_MS
    assert ctl.apply(null, .Full(within_skew), 2000) is Ok(_)
    let stale_update = ctrl.update_for(db, "alpha", map, 2000, 20000, 20000)?
    assert stale_update == null
    let renewed = ctrl.renew(db, "gamma", 15000, 5015000)?
    assert renewed.expires_ms == 5015000
    assert ctrl.update_for(db, "alpha", map, 20000, 50000, 20000) is Err(_)
  }
}}

test invitation_rejections_leave_state_unchanged { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let _ = ctrl.issue_invitation(db, "inv-exp", 1000, 1000)?
    assert enroll_using(db, "inv-exp", "alpha", "alpha", 2000, 50000, null, null) is Err(_)
    assert reg.generation(db)? == 0

    let _ = ctrl.issue_invitation(db, "inv-a", 1000, 60000)?
    let _ = enroll_using(db, "inv-a", "alpha", "alpha", 2000, 50000, null, null)?
    assert reg.generation(db)? == 1
    assert enroll_using(db, "inv-a", "beta", "beta", 2500, 50000, null, null) is Err(_)
    assert reg.generation(db)? == 1

    let _ = ctrl.issue_invitation(db, "inv-bad", 1000, 60000)?
    let alpha_material = material("alpha")?
    let zero = bytes.zero(64)?
    assert ctrl.enroll(
      db, "inv-bad", "beta", alpha_material.control_key, alpha_material.wg_key, zero, 3000, 50000, null, null,
    ) is Err(_)
    assert must_invitation(db, "inv-bad").used_by == null
    assert reg.generation(db)? == 1

    let _ = ctrl.issue_invitation(db, "inv-conflict", 1000, 60000)?
    assert enroll_using(db, "inv-conflict", "beta", "beta", 3500, 50000, "100.64.0.1", "fd00::2") is Err(_)
    assert reg.generation(db)? == 1
    assert must_invitation(db, "inv-conflict").used_by == null
    let _ = enroll_using(db, "inv-conflict", "beta", "beta", 3600, 50000, null, null)?
    assert reg.generation(db)? == 2

    let _ = ctrl.issue_invitation(db, "inv-dup", 1000, 60000)?
    assert enroll_using(db, "inv-dup", "alpha", "alpha-rotated", 3700, 50000, null, null) is Err(_)
    assert must_invitation(db, "inv-dup").used_by == null
    assert reg.generation(db)? == 2

    let future = ctl.Invitation(
      id: "inv-future", issued_ms: 1000 + ctl.MAX_SKEW_MS + 1,
      expires_ms: 1000 + ctl.MAX_SKEW_MS + 50000, used_by: null,
    )
    reg.create_invitation(db, future)?
    assert enroll_using(db, "inv-future", "gamma", "gamma", 1000, 50000, null, null) is Err(_)
    assert must_invitation(db, "inv-future").used_by == null
    assert reg.generation(db)? == 2
  }
}}

test controller_state_persists_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  let rotated = material("alpha-rotated")?
  with db = reg.open(path)? {
    let _ = ctrl.issue_invitation(db, "inv-a", 1000, 60000)?
    let _ = ctrl.issue_invitation(db, "inv-b", 1000, 60000)?
    let _ = enroll_using(db, "inv-a", "alpha", "alpha", 2000, 50000, null, null)?
    let _ = enroll_using(db, "inv-b", "beta", "beta", 2500, 50000, null, null)?
    assert reg.generation(db)? == 2
  }
  with db = reg.open(path)? {
    let snap = ctrl.snapshot_for(db, "alpha", 3000, 50000, 3000)?
    assert snap.generation == 2 and snap.peers.len() == 1 and snap.peers[0].device == "beta"
    let rotation = ctrl.rotate(db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, 3500)?
    assert rotation.device.wg_key == rotated.wg_key
    assert reg.generation(db)? == 3
  }
  with db = reg.open(path)? {
    let alpha = must_device(db, "alpha")
    assert alpha.wg_key == rotated.wg_key and alpha.active
    let map_b = ctl.apply(null, .Full(ctrl.snapshot_for(db, "beta", 4000, 50000, 4000)?), 4000)?
    assert map_b.peers.get("alpha")?.wg_key == rotated.wg_key
    let revoked = ctrl.revoke(db, "beta", 4500)?
    assert !revoked.active and revoked.revoked_at_ms == 4500
    assert reg.generation(db)? == 4
  }
  with db = reg.open(path)? {
    assert reg.generation(db)? == 4
    assert must_device(db, "alpha").active
    assert !must_device(db, "beta").active
    assert ctrl.snapshot_for(db, "beta", 5000, 50000, 5000) is Err(_)
    assert must_invitation(db, "inv-a").used_by == "alpha"
    assert must_invitation(db, "inv-b").used_by == "beta"
  }
}}

pure next_seed(state: Int) -> Int {
  (state * 1103515245 + 12345) % 2147483648
}

test fixed_seed_map_updates_track_registry { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    for index in range(12) {
      let _ = ctrl.issue_invitation(db, f"inv-{index}", 1000, 9000000)?
    }
    let _ = ctrl.issue_invitation(db, "inv-alpha", 1000, 9000000)?
    let _ = enroll_using(db, "inv-alpha", "alpha", "alpha", 2000, 900000, null, null)?
    let _ = ctrl.issue_invitation(db, "inv-beta", 1000, 9000000)?
    let _ = enroll_using(db, "inv-beta", "beta", "beta", 2000, 900000, null, null)?
    let _ = ctrl.issue_invitation(db, "inv-gamma", 1000, 9000000)?
    let _ = enroll_using(db, "inv-gamma", "gamma", "gamma", 2000, 900000, null, null)?
    let map0 = ctl.apply(null, .Full(must_snapshot(db, "alpha", 2000, 205000, 2000)?), 2000)?
    var current_map = map0
    var seed = 424242
    var step = 0
    var last_generation = current_map.generation
    let names = ["beta", "gamma", "ghost"]
    while step < 60 {
      seed = next_seed(seed)
      let choice = seed % 6
      let now_ms = 3000 + step * 50
      let expires_ms = now_ms + 50000
      let lease_expires = now_ms + 900000
      if choice == 0 or choice == 1 {
        seed = next_seed(seed)
        let target = names[seed % 3]
        seed = next_seed(seed)
        let invitation_id = f"inv-{seed % 12}"
        let _ = enroll_using(db, invitation_id, target, target, now_ms, lease_expires, null, null)
      } else if choice == 2 {
        seed = next_seed(seed)
        let target = names[seed % 3]
        let _ = ctrl.revoke(db, target, now_ms)
      } else if choice == 3 {
        seed = next_seed(seed)
        let target = names[seed % 3]
        let _ = ctrl.renew(db, target, now_ms, lease_expires)
      } else if choice == 4 {
        let m = material("alpha-rotated")?
        let _ = ctrl.rotate(db, "alpha", m.control_key, m.wg_key, m.binding, now_ms)
      } else {
        let _ = ctrl.renew(db, "alpha", now_ms, lease_expires)
      }
      let generation = reg.generation(db)?
      let update = ctrl.update_for(db, "alpha", current_map, now_ms, expires_ms, now_ms)?
      if generation == current_map.generation {
        assert update == null
      } else {
        guard let present = update else { assert false; return }
        current_map = ctl.apply(current_map, present, now_ms)?
        assert current_map.generation == generation
        assert current_map.generation > last_generation
        last_generation = current_map.generation
      }
      let active = reg.active_devices(db, now_ms)?
      var expected: Map[Bool] = {}
      for entry in active {
        if entry.device.device != "alpha" {
          expected[entry.device.device] = true
          let peer = current_map.peers.get(entry.device.device)?
          assert peer.wg_key == entry.device.wg_key and peer.control_key == entry.device.control_key
          assert peer.v4 == entry.device.v4 and peer.v6 == entry.device.v6
          assert peer.expires_ms == entry.lease.expires_ms
        }
      }
      assert current_map.peers.len() == expected.len()
      for key in current_map.peers.keys() {
        assert key in expected
        assert reg.get_device(db, key)? != null
      }
      let alpha_device = must_device(db, "alpha")
      let alpha_lease = must_lease(db, "alpha")
      assert current_map.self.wg_key == alpha_device.wg_key
      assert current_map.self.control_key == alpha_device.control_key
      assert current_map.self.v4 == alpha_device.v4 and current_map.self.v6 == alpha_device.v6
      assert current_map.self.expires_ms == alpha_lease.expires_ms
      assert current_map.expires_ms <= alpha_lease.expires_ms
      step += 1
    }
    assert last_generation > map0.generation
  }
}}
