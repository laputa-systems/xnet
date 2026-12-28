##! Controller enrollment, revocation, rotation and map issuance tests.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use control.enroll as ctrl
use fixtures
use sqlite
use store.registry as reg

proc issue(db: SqliteDb, which: Str, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  let entry = fixtures.invite(which)
  let _ = ctrl.issue_invitation(db, entry.id, issued_ms, expires_ms - issued_ms, entry.nonce, fixtures.anchor())?
  Ok(())
}

proc enroll_using(
  db: SqliteDb,
  which: Str,
  now_ms: Int,
  lease_expires_ms: Int,
  v4: Str? = null,
  v6: Str? = null,
) -> Result[ctrl.Enrolled, Error] {
  let entry = fixtures.invite(which)
  let m = fixtures.material(entry.vector)?
  let proof = fixtures.proof(which)?
  ctrl.enroll(db, which, entry.device, m.control_key, m.wg_key, m.binding, proof, now_ms, lease_expires_ms, v4, v6)
}

proc must_device(db: SqliteDb, name: Str) -> Result[ctl.Device, Error] {
  let found = reg.get_device(db, name)?
  guard let device = found else { return Err(xerr.XnetError.Invalid(f"missing device {name}")) }
  Ok(device)
}

proc must_lease(db: SqliteDb, name: Str) -> Result[reg.Lease, Error] {
  let found = reg.get_lease(db, name)?
  guard let lease = found else { return Err(xerr.XnetError.Invalid(f"missing lease {name}")) }
  Ok(lease)
}

proc must_invitation(db: SqliteDb, id: Str) -> Result[ctl.Invitation, Error] {
  let found = reg.get_invitation(db, id)?
  guard let invitation = found else { return Err(xerr.XnetError.Invalid(f"missing invitation {id}")) }
  Ok(invitation)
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

pure min_int(left: Int, right: Int) -> Int {
  if left < right { left } else { right }
}

test fixture_vectors_verify {
  let invitation = fixtures.invitation("inv-1", 1000, 60000)
  let alpha = fixtures.material("alpha")?
  assert ctl.verify_enroll_proof(invitation, "alpha", alpha.control_key, fixtures.proof("inv-1")?)?
  let rotated = fixtures.material("alpha-rotated")?
  assert ctl.verify_binding(rotated.control_key, "alpha", rotated.wg_key, rotated.binding)?
  assert ctl.verify_rotation(
    alpha.control_key, "alpha", alpha.wg_key, rotated.control_key, rotated.wg_key, fixtures.rotation("alpha-1")?,
  )?
}

test enrollment_issuance_and_delta_progression { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let issued = ctrl.issue_invitation(db, "inv-1", 1000, 60000, fixtures.invite("inv-1").nonce, fixtures.anchor())?
    assert issued.issued_ms == 1000 and issued.expires_ms == 61000 and issued.used_by == null
    assert issued.controller.controller == "ctrl" and issued.nonce == fixtures.invite("inv-1").nonce
    assert ctrl.issue_invitation(db, "inv-zero", 1000, 0, fixtures.invite("inv-1").nonce, fixtures.anchor()) is Err(_)
    assert ctrl.issue_invitation(db, "inv-long", 1000, ctl.MAX_INVITE_MS + 1, fixtures.invite("inv-1").nonce, fixtures.anchor()) is Err(_)
    assert ctrl.issue_invitation(db, "inv-1", 1000, 60000, fixtures.invite("inv-1").nonce, fixtures.anchor()) is Err(_)
    assert ctrl.issue_invitation(db, "inv-short", 1000, 60000, bytes.zero(8)?, fixtures.anchor()) is Err(_)

    let enrolled_a = enroll_using(db, "inv-1", 2000, 50000)?
    assert enrolled_a.enrollment.device.device == "alpha"
    assert enrolled_a.enrollment.invitation.used_by == "alpha"
    assert enrolled_a.map.generation == 1 and enrolled_a.map.self.device == "alpha"
    assert enrolled_a.map.self.expires_ms == 50000 and enrolled_a.map.expires_ms == 50000
    assert enrolled_a.map.peers.len() == 0
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    assert map_a1.generation == 1 and map_a1.expires_ms == 50000 and map_a1.high_water_ms == 2000

    issue(db, "inv-2", 2000, 62000)?
    let enrolled_b = enroll_using(db, "inv-2", 3000, 60000)?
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
    assert ctrl.update_for(db, "alpha", map_a2, 3000, 50000, 3000)? == null
    assert ctl.apply(map_a2, .Full(enrolled_a.map), 3000) is Err(_)
    let gapped = ctl.Delta(
      generation: 4, base: 2, issued_ms: 3000, expires_ms: 50000,
      added: [], removed: [], changed: [],
    )
    assert ctl.apply(map_a2, .Incremental(gapped), 3000) is Err(_)
    assert ctrl.update_for(db, "beta", map_a2, 3000, 50000, 3000) is Err(_)

    issue(db, "inv-3", 3000, 63000)?
    let _ = enroll_using(db, "inv-3", 4000, 50000)?
    let _ = ctrl.revoke(db, "gamma", 4500)?
    assert reg.generation(db)? == 4
    let jump = must_update(db, "alpha", map_a2, 4500, 50000, 4500)?
    match jump {
      ctl.Full(snap) => {
        assert snap.generation == 4 and snap.peers.len() == 1 and snap.peers[0].device == "beta"
      }
      ctl.Incremental(_) => assert false
    }
    let map_a4 = ctl.apply(map_a2, jump, 4500)?
    assert map_a4.generation == 4
  }
}}

test revoke_and_rotate_update_maps { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    let enrolled_a = enroll_using(db, "inv-1", 2000, 500000)?
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    let enrolled_b = enroll_using(db, "inv-2", 3000, 500000)?
    let map_b2 = ctl.apply(null, .Full(enrolled_b.map), 3000)?
    let map_a2 = ctl.apply(map_a1, must_update(db, "alpha", map_a1, 3000, 500000, 3000)?, 3000)?
    assert map_a2.generation == 2 and "beta" in map_a2.peers

    let rotated = fixtures.material("alpha-rotated")?
    assert ctrl.rotate(
      db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, bytes.zero(64)?, 3800,
    ) is Err(_)
    assert reg.generation(db)? == 2
    assert ctrl.rotate(
      db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("alpha-2")?, 3800,
    ) is Err(_)
    assert reg.generation(db)? == 2

    let rotation = ctrl.rotate(
      db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("alpha-1")?, 4000,
    )?
    assert rotation.device.wg_key == rotated.wg_key and rotation.retired_wg_key != rotated.wg_key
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
        assert delta.changed.len() == 1 and delta.changed[0].peer.device == "alpha"
        assert delta.changed[0].peer.wg_key == rotated.wg_key
        assert delta.changed[0].continuity == fixtures.rotation("alpha-1")?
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

    issue(db, "inv-3", 4500, 60000)?
    let _ = enroll_using(db, "inv-3", 4600, 500000)?
    assert reg.generation(db)? == 5
    let update_a5 = must_update(db, "alpha", map_a4, 4600, 500000, 4600)?
    match update_a5 {
      ctl.Incremental(delta) => {
        assert delta.base == 4 and delta.generation == 5 and delta.added.len() == 1
        assert delta.added[0].device == "gamma"
      }
      ctl.Full(_) => assert false
    }
    let map_a5 = ctl.apply(map_a4, update_a5, 4600)?
    assert map_a5.generation == 5 and "gamma" in map_a5.peers
    let revoked_a = ctrl.revoke(db, "alpha", 4700)?
    assert !revoked_a.active and reg.generation(db)? == 6
    assert ctrl.snapshot_for(db, "alpha", 4700, 500000, 4700) is Err(_)
    assert ctrl.rotate(
      db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("alpha-1")?, 4700,
    ) is Err(_)
  }
}}

test lease_expiry_bounds_authority_after_outage { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 60000)?
    issue(db, "inv-2", 1000, 60000)?
    issue(db, "inv-3", 1000, 60000)?
    let _ = enroll_using(db, "inv-1", 2000, 20000)?
    let _ = enroll_using(db, "inv-2", 2000, 15000)?
    let _ = enroll_using(db, "inv-3", 2000, 5000000)?

    let snap = must_snapshot(db, "alpha", 2000, 20000, 2000)?
    assert snap.expires_ms == 20000 and snap.self.expires_ms == 20000 and snap.peers.len() == 2
    let map = ctl.apply(null, .Full(snap), 2000)?
    assert map.high_water_ms == 2000
    assert ctl.map_live(map, 19999) and !ctl.map_live(map, 20000)
    assert ctl.active_peers(map, 14999).len() == 2
    assert ctl.active_peers(map, 15000).len() == 1
    assert ctl.active_peers(map, 19999).len() == 1
    assert ctl.active_peers(map, 20000).len() == 0
    assert ctl.apply(null, .Full(snap), 20000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 20000, 50000, 20000) is Err(_)
    assert ctrl.renew(db, "alpha", 20000, 60000) is Err(_)

    assert ctrl.snapshot_for(db, "alpha", 2000, 20001, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 2000, 2000 + ctl.MAX_LEASE_MS + 1, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 2000, 2000, 2000) is Err(_)
    assert ctrl.snapshot_for(db, "alpha", 1000, 50000, 2000) is Err(_)
    let ahead = 2000 + ctl.MAX_SKEW_MS + 1
    assert ctrl.snapshot_for(db, "gamma", ahead, 5000000, 2000) is Err(_)
    let skewed = must_snapshot(db, "gamma", 2000 + ctl.MAX_SKEW_MS, 5000000, 2000)?
    assert skewed.issued_ms == 2000 + ctl.MAX_SKEW_MS
    assert skewed.peers.len() == 0
    assert ctl.apply(null, .Full(skewed), 2000) is Ok(_)

    let observed = ctl.observe(map, 20000)
    assert observed.high_water_ms == 20000
    assert ctl.effective_now(observed, 0) == 20000
    assert !ctl.map_live(observed, 0) and ctl.active_peers(observed, 0).len() == 0
    assert observed == ctl.observe(observed, 0)

    let stale_issue = ctl.Snapshot(
      generation: 4, issued_ms: 1500, expires_ms: 20000, self: snap.self, peers: [],
    )
    assert ctl.validate_snapshot(stale_issue) is Ok(_)
    assert ctl.apply(map, .Full(stale_issue), 2000) is Err(_)

    let alpha_device = must_device(db, "alpha")
    let bad_self = ctl.Peer(
      device: "alpha", control_key: alpha_device.control_key, wg_key: alpha_device.wg_key,
      binding: alpha_device.binding, v4: alpha_device.v4, v6: alpha_device.v6,
      endpoints: [], expires_ms: 19000,
    )
    let self_mismatch = ctl.Snapshot(
      generation: 4, issued_ms: 3000, expires_ms: 50000, self: bad_self, peers: [],
    )
    assert ctl.validate_snapshot(self_mismatch) is Err(_)

    let renewed = ctrl.renew(db, "gamma", 15000, 5015000)?
    assert renewed.expires_ms == 5015000
    assert ctrl.update_for(db, "alpha", map, 20000, 50000, 20000) is Err(_)
  }
}}

test invitation_rejections_leave_state_unchanged { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let expired = ctl.Invitation(
      id: "expired-1", issued_ms: 1000, expires_ms: 2000, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-2").nonce,
    )
    reg.create_invitation(db, expired)?
    let beta_material = fixtures.material("beta")?
    assert ctrl.enroll(
      db, "expired-1", "beta", beta_material.control_key, beta_material.wg_key,
      beta_material.binding, fixtures.proof("inv-2")?, 2000, 50000,
    ) is Err(_)
    assert must_invitation(db, "expired-1").used_by == null
    assert reg.generation(db)? == 0

    issue(db, "inv-1", 1000, 61000)?
    let _ = enroll_using(db, "inv-1", 2000, 50000)?
    assert reg.generation(db)? == 1
    assert enroll_using(db, "inv-1", 2500, 50000) is Err(_)
    assert reg.generation(db)? == 1

    let manual = ctl.Invitation(
      id: "manual-1", issued_ms: 1000, expires_ms: 60000, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    reg.create_invitation(db, manual)?
    let alpha_material = fixtures.material("alpha")?
    assert ctrl.enroll(
      db, "manual-1", "alpha", alpha_material.control_key, alpha_material.wg_key,
      alpha_material.binding, bytes.zero(64)?, 3000, 50000,
    ) is Err(_)
    assert must_invitation(db, "manual-1").used_by == null
    assert reg.generation(db)? == 1

    let manual2 = ctl.Invitation(
      id: "manual-2", issued_ms: 1000, expires_ms: 60000, used_by: null,
      controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    reg.create_invitation(db, manual2)?
    let ghost_material = fixtures.material("ghost")?
    assert ctrl.enroll(
      db, "manual-2", "ghost", ghost_material.control_key, ghost_material.wg_key,
      ghost_material.binding, fixtures.proof("inv-1")?, 3000, 50000,
    ) is Err(_)
    assert must_invitation(db, "manual-2").used_by == null
    assert reg.generation(db)? == 1

    let future = ctl.Invitation(
      id: "future-1", issued_ms: 1000 + ctl.MAX_SKEW_MS + 1, expires_ms: 1000 + ctl.MAX_SKEW_MS + 50000,
      used_by: null, controller: fixtures.anchor(), nonce: fixtures.invite("inv-1").nonce,
    )
    reg.create_invitation(db, future)?
    assert ctrl.enroll(
      db, "future-1", "ghost", ghost_material.control_key, ghost_material.wg_key,
      ghost_material.binding, fixtures.proof("inv-4")?, 1000, 50000,
    ) is Err(_)
    assert must_invitation(db, "future-1").used_by == null
    assert reg.generation(db)? == 1

    issue(db, "inv-2", 1000, 61000)?
    let _ = enroll_using(db, "inv-2", 3500, 50000)?
    assert reg.generation(db)? == 2
    issue(db, "inv-3", 1000, 61000)?
    assert enroll_using(db, "inv-3", 4000, 50000, "100.64.0.1", "fd00::2") is Err(_)
    assert must_invitation(db, "inv-3").used_by == null
    assert reg.generation(db)? == 2
    let _ = enroll_using(db, "inv-3", 4100, 50000)?
    assert reg.generation(db)? == 3
    assert must_invitation(db, "inv-3").used_by == "gamma"
  }
}}

test controller_state_persists_across_reopen { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 61000)?
    issue(db, "inv-2", 1000, 61000)?
    let _ = enroll_using(db, "inv-1", 2000, 50000)?
    let _ = enroll_using(db, "inv-2", 2500, 50000)?
    assert reg.generation(db)? == 2
  }
  with db = reg.open(path)? {
    let snap = must_snapshot(db, "alpha", 3000, 50000, 3000)?
    assert snap.generation == 2 and snap.peers.len() == 1 and snap.peers[0].device == "beta"
    let rotated = fixtures.material("alpha-rotated")?
    let rotation = ctrl.rotate(
      db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("alpha-1")?, 3500,
    )?
    assert rotation.device.wg_key == rotated.wg_key
    assert reg.generation(db)? == 3
  }
  with db = reg.open(path)? {
    let rotated = fixtures.material("alpha-rotated")?
    let alpha = must_device(db, "alpha")
    assert alpha.wg_key == rotated.wg_key and alpha.active
    let map_b = ctl.apply(null, .Full(must_snapshot(db, "beta", 4000, 50000, 4000)?), 4000)?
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
    assert must_invitation(db, "inv-1").used_by == "alpha"
    assert must_invitation(db, "inv-2").used_by == "beta"
    assert must_lease(db, "alpha").expires_ms == 50000
  }
}}

pure next_seed(state: Int) -> Int {
  (state * 1103515245 + 12345) % 2147483648
}

test fixed_seed_map_updates_track_registry { |ctx| {
  let path = fp"{ctx.temp_root}/enroll.db"
  with db = reg.open(path)? {
    let slots = ["inv-1", "inv-2", "inv-3", "inv-4", "inv-5", "inv-6", "inv-7", "inv-8"]
    for which in slots {
      let _ = issue(db, which, 1000, 9000000)?
    }
    let _ = enroll_using(db, "inv-1", 2000, 902000)?
    let _ = enroll_using(db, "inv-2", 2000, 902000)?
    let _ = enroll_using(db, "inv-3", 2000, 902000)?
    let map0 = ctl.apply(null, .Full(must_snapshot(db, "alpha", 2000, 205000, 2000)?), 2000)?
    var current_map = map0
    var seed = 424242
    var step = 0
    let names = ["beta", "gamma", "ghost"]
    while step < 60 {
      seed = next_seed(seed)
      let choice = seed % 7
      let now_ms = 3000 + step * 50
      let expires_ms = now_ms + 40000
      if choice == 0 or choice == 1 {
        seed = next_seed(seed)
        let which = slots[seed % 8]
        let _ = enroll_using(db, which, now_ms, now_ms + 900000)
      } else if choice == 2 {
        seed = next_seed(seed)
        let target = names[seed % 3]
        let _ = ctrl.revoke(db, target, now_ms)
      } else if choice == 3 {
        let current_alpha = reg.get_device(db, "alpha")?
        if current_alpha != null {
          let alpha = must_device(db, "alpha")
          let initial = fixtures.material("alpha")?
          let rotated = fixtures.material("alpha-rotated")?
          let next = fixtures.material("alpha-next")?
          if alpha.control_key == initial.control_key {
            let _ = ctrl.rotate(
              db, "alpha", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("alpha-1")?, now_ms,
            )
          } else if alpha.control_key == rotated.control_key {
            let _ = ctrl.rotate(
              db, "alpha", next.control_key, next.wg_key, next.binding, fixtures.rotation("alpha-2")?, now_ms,
            )
          }
        }
      } else if choice == 4 {
        let current_beta = reg.get_device(db, "beta")?
        if current_beta != null {
          let beta = must_device(db, "beta")
          let initial = fixtures.material("beta")?
          let rotated = fixtures.material("beta-rotated")?
          if beta.control_key == initial.control_key {
            let _ = ctrl.rotate(
              db, "beta", rotated.control_key, rotated.wg_key, rotated.binding, fixtures.rotation("beta-1")?, now_ms,
            )
          }
        }
      } else if choice == 5 {
        let _ = ctrl.renew(db, "alpha", now_ms, now_ms + 900000)
      } else {
        seed = next_seed(seed)
        let target = names[seed % 3]
        let _ = ctrl.renew(db, target, now_ms, now_ms + 900000)
      }
      let generation = reg.generation(db)?
      let update = ctrl.update_for(db, "alpha", current_map, now_ms, expires_ms, now_ms)?
      if generation == current_map.generation {
        assert update == null
      } else {
        guard let present = update else { return Err(xerr.XnetError.Invalid("expected a map update")) }
        let advanced = ctl.apply(current_map, present, now_ms)?
        assert advanced.generation == generation
        assert advanced.generation > current_map.generation
        current_map = advanced
      }
      let active = reg.active_devices(db, now_ms)?
      var expected_names: List[Str] = []
      for entry in active {
        if entry.device.device != "alpha" { expected_names = [@expected_names, entry.device.device] }
      }
      assert current_map.peers.len() == expected_names.len()
      for entry in active {
        if entry.device.device != "alpha" {
          let peer = current_map.peers.get(entry.device.device)?
          assert peer.wg_key == entry.device.wg_key and peer.control_key == entry.device.control_key
          assert peer.v4 == entry.device.v4 and peer.v6 == entry.device.v6
          assert peer.expires_ms == min_int(entry.lease.expires_ms, current_map.expires_ms)
          assert !(peer.control_key.hex() in current_map.retired_control)
          assert !(peer.wg_key.hex() in current_map.retired_wg)
        }
      }
      let alpha_device = must_device(db, "alpha")
      let alpha_lease = must_lease(db, "alpha")
      assert current_map.self.wg_key == alpha_device.wg_key
      assert current_map.self.control_key == alpha_device.control_key
      assert current_map.self.v4 == alpha_device.v4 and current_map.self.v6 == alpha_device.v6
      assert current_map.self.expires_ms == current_map.expires_ms
      assert current_map.expires_ms <= alpha_lease.expires_ms
      step += 1
    }
    assert current_map.generation > map0.generation
  }
}}

test snapshot_continuity_rotations_and_missing_proof_refusal { |ctx| {
  let path = fp"{ctx.temp_root}/continuity.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    issue(db, "inv-3", 1000, 9000000)?
    issue(db, "inv-8", 1000, 9000000)?
    let _ = enroll_using(db, "inv-1", 2000, 900000)?
    let _ = enroll_using(db, "inv-2", 2000, 900000)?
    let _ = enroll_using(db, "inv-3", 2000, 900000)?
    let snap = must_snapshot(db, "alpha", 2000, 900000, 2000)?
    assert snap.continuity.len() == 0
    assert snap.generation == 3 and snap.peers.len() == 2
    let base = ctl.apply(null, .Full(snap), 2000)?

    let rotated_alpha = fixtures.material("alpha-rotated")?
    let _ = ctrl.rotate(
      db, "alpha", rotated_alpha.control_key, rotated_alpha.wg_key, rotated_alpha.binding,
      fixtures.rotation("alpha-1")?, 3000,
    )?
    let update = must_update(db, "alpha", base, 3000, 900000, 3000)?
    match update {
      ctl.Full(snapshot) => {
        assert snapshot.generation == 4
        assert snapshot.self.control_key == rotated_alpha.control_key
        assert snapshot.continuity.len() == 1 and snapshot.continuity[0].peer.device == "alpha"
        guard let proof = snapshot.continuity[0].continuity else { fail "missing alpha proof" }
        assert proof == fixtures.rotation("alpha-1")?
      }
      ctl.Incremental(_) => assert false
    }
    let map_alpha4 = ctl.apply(base, update, 3000)?
    let alpha_initial = fixtures.material("alpha")?
    assert alpha_initial.control_key.hex() in map_alpha4.retired_control
    assert alpha_initial.wg_key.hex() in map_alpha4.retired_wg

    let direct = ctrl.rotated_snapshot_for(db, "alpha", 3000, 900000, 3000)?
    assert direct.continuity.len() == 1
    assert direct.continuity[0].peer.device == "alpha"
    let direct_map = ctl.apply(base, .Full(direct), 3000)?
    assert direct_map.self.control_key == rotated_alpha.control_key

    let rotated_beta = fixtures.material("beta-rotated")?
    let _ = ctrl.rotate(
      db, "beta", rotated_beta.control_key, rotated_beta.wg_key, rotated_beta.binding,
      fixtures.rotation("beta-1")?, 4000,
    )?
    let update_beta = must_update(db, "alpha", map_alpha4, 4000, 900000, 4000)?
    match update_beta {
      ctl.Incremental(delta) => {
        assert delta.base == 4 and delta.generation == 5
        assert delta.changed.len() == 1 and delta.changed[0].peer.device == "beta"
        assert delta.changed[0].continuity == fixtures.rotation("beta-1")?
      }
      ctl.Full(_) => assert false
    }
    let map_alpha5 = ctl.apply(map_alpha4, update_beta, 4000)?
    assert map_alpha5.peers.get("beta")?.wg_key == rotated_beta.wg_key
    assert "gamma" in map_alpha5.peers

    let _ = ctrl.revoke(db, "beta", 5000)?
    let update_removed = must_update(db, "alpha", map_alpha5, 5000, 900000, 5000)?
    let map_alpha6 = ctl.apply(map_alpha5, update_removed, 5000)?
    assert !("beta" in map_alpha6.peers)
    assert rotated_beta.control_key.hex() in map_alpha6.retired_control
    assert rotated_beta.wg_key.hex() in map_alpha6.retired_wg

    let gamma_original = fixtures.material("gamma")?
    let gamma_rotated = fixtures.material("gamma-rotated")?
    let _ = ctrl.revoke(db, "gamma", 5000)?
    let _ = enroll_using(db, "inv-8", 5100, 900000)?
    assert must_device(db, "gamma").wg_key == gamma_rotated.wg_key
    assert gamma_original.control_key.hex() != gamma_rotated.control_key.hex()
    assert ctrl.update_for(db, "alpha", map_alpha4, 6000, 900000, 6000) is Err(_)
    assert ctrl.update_for(db, "alpha", base, 6000, 900000, 6000) is Err(_)
  }
}}

test full_snapshot_continuity_multiple_and_missing_proof_refused { |ctx| {
  let path = fp"{ctx.temp_root}/continuity-full.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    let _ = enroll_using(db, "inv-1", 2000, 900000)?
    let _ = enroll_using(db, "inv-2", 2000, 900000)?
    let base = ctl.apply(null, .Full(must_snapshot(db, "alpha", 2000, 900000, 2000)?), 2000)?
    assert base.generation == 2

    let rotated_alpha = fixtures.material("alpha-rotated")?
    let rotated_beta = fixtures.material("beta-rotated")?
    let _ = ctrl.rotate(
      db, "alpha", rotated_alpha.control_key, rotated_alpha.wg_key, rotated_alpha.binding,
      fixtures.rotation("alpha-1")?, 3000,
    )?
    let _ = ctrl.rotate(
      db, "beta", rotated_beta.control_key, rotated_beta.wg_key, rotated_beta.binding,
      fixtures.rotation("beta-1")?, 3100,
    )?
    let update = must_update(db, "alpha", base, 3200, 900000, 3200)?
    match update {
      ctl.Full(snapshot) => {
        assert snapshot.generation == 4
        assert snapshot.continuity.len() == 2
        var names: List[Str] = []
        var alpha_proof: Bytes? = null
        for entry in snapshot.continuity {
          names = [@names, entry.peer.device]
          if entry.peer.device == "alpha" { alpha_proof = entry.continuity }
        }
        assert "alpha" in names and "beta" in names
        guard let proof = alpha_proof else { fail "missing alpha continuity" }
        assert proof == fixtures.rotation("alpha-1")?
      }
      ctl.Incremental(_) => assert false
    }
    let advanced = ctl.apply(base, update, 3200)?
    assert advanced.self.control_key == rotated_alpha.control_key
    assert advanced.peers.get("beta")?.wg_key == rotated_beta.wg_key

    db.begin(.Immediate)?
    let _ = db.execute("DELETE FROM rotation_proof WHERE device = ?", ["alpha"])?
    db.commit()?
    assert ctrl.update_for(db, "alpha", base, 4000, 900000, 4000) is Err(_)
    assert ctrl.rotated_snapshot_for(db, "alpha", 4000, 900000, 4000) is Err(_)
  }
}}

test cache_loss_older_generation_uses_persisted_served_map { |ctx| {
  let path = fp"{ctx.temp_root}/served-map.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    let enrolled_a = enroll_using(db, "inv-1", 2000, 900000)?
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    let _ = enroll_using(db, "inv-2", 2500, 900000)?
    let update_a2 = must_update(db, "alpha", map_a1, 2500, 900000, 2500)?
    let map_a2 = ctl.apply(map_a1, update_a2, 2500)?
    assert map_a2.generation == 2
    let rotated_beta = fixtures.material("beta-rotated")?
    let original_beta = fixtures.material("beta")?
    let _ = ctrl.rotate(
      db, "beta", rotated_beta.control_key, rotated_beta.wg_key, rotated_beta.binding,
      fixtures.rotation("beta-1")?, 3000,
    )?
    assert reg.generation(db)? == 3

    let stale = must_update(db, "alpha", null, 3100, 900000, 3100)?
    match stale {
      ctl.Full(snapshot) => assert snapshot.generation == 3 and snapshot.continuity.len() == 0
      ctl.Incremental(_) => fail "expected full snapshot without a base"
    }
    assert ctl.apply(map_a2, stale, 3100) is Err(_)

    let loaded = reg.load_served_map(db, "alpha", 2)?
    guard let persisted = loaded else { fail "missing persisted served map for alpha gen 2" }
    assert persisted.generation == 2 and persisted.self.device == "alpha"
    assert persisted.peers.get("beta")?.wg_key == original_beta.wg_key
    let update = must_update(db, "alpha", persisted, 3100, 900000, 3100)?
    let recovered = ctl.apply(map_a2, update, 3100)?
    assert recovered.generation == 3
    assert recovered.peers.get("beta")?.wg_key == rotated_beta.wg_key
    assert reg.load_served_map(db, "alpha", 0)? == null
    assert reg.load_served_map(db, "ghost", 2)? == null
  }
}}

test two_rotation_behind_converges_with_continuity_chain { |ctx| {
  let path = fp"{ctx.temp_root}/chain.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    let _ = enroll_using(db, "inv-1", 2000, 900000)?
    let enrolled_b = enroll_using(db, "inv-2", 2500, 900000)?
    let base_beta = ctl.apply(null, .Full(enrolled_b.map), 2500)?
    assert base_beta.generation == 2

    let rotated_alpha = fixtures.material("alpha-rotated")?
    let next_alpha = fixtures.material("alpha-next")?
    let original_alpha = fixtures.material("alpha")?
    let _ = ctrl.rotate(
      db, "alpha", rotated_alpha.control_key, rotated_alpha.wg_key, rotated_alpha.binding,
      fixtures.rotation("alpha-1")?, 3000,
    )?
    let _ = ctrl.rotate(
      db, "alpha", next_alpha.control_key, next_alpha.wg_key, next_alpha.binding,
      fixtures.rotation("alpha-2")?, 4000,
    )?
    assert reg.generation(db)? == 4

    let stale = must_update(db, "beta", null, 4100, 900000, 4100)?
    match stale {
      ctl.Full(snapshot) => assert snapshot.generation == 4 and snapshot.continuity.len() == 0
      ctl.Incremental(_) => fail "expected full snapshot without a base"
    }
    assert ctl.apply(base_beta, stale, 4100) is Err(_)

    let loaded = reg.load_served_map(db, "beta", 2)?
    guard let persisted = loaded else { fail "missing persisted served map for beta gen 2" }
    let update = must_update(db, "beta", persisted, 4100, 900000, 4100)?
    match update {
      ctl.Full(snapshot) => {
        assert snapshot.generation == 4
        assert snapshot.continuity.len() == 2
        assert snapshot.continuity[0].peer.device == "alpha"
        assert snapshot.continuity[0].peer.control_key == rotated_alpha.control_key
        assert snapshot.continuity[0].peer.wg_key == rotated_alpha.wg_key
        assert snapshot.continuity[0].continuity == fixtures.rotation("alpha-1")?
        assert snapshot.continuity[1].peer.device == "alpha"
        assert snapshot.continuity[1].peer.control_key == next_alpha.control_key
        assert snapshot.continuity[1].peer.wg_key == next_alpha.wg_key
        assert snapshot.continuity[1].continuity == fixtures.rotation("alpha-2")?
      }
      ctl.Incremental(_) => fail "expected full snapshot carrying the continuity chain"
    }
    let recovered = ctl.apply(base_beta, update, 4100)?
    assert recovered.peers.get("alpha")?.control_key == next_alpha.control_key
    assert recovered.peers.get("alpha")?.wg_key == next_alpha.wg_key
    assert original_alpha.control_key.hex() in recovered.retired_control
    assert original_alpha.wg_key.hex() in recovered.retired_wg
    assert rotated_alpha.control_key.hex() in recovered.retired_control
    assert rotated_alpha.wg_key.hex() in recovered.retired_wg
    assert !(next_alpha.control_key.hex() in recovered.retired_control)
    assert !(next_alpha.wg_key.hex() in recovered.retired_wg)

    let cached_update = must_update(db, "beta", base_beta, 4100, 900000, 4100)?
    let cached_map = ctl.apply(base_beta, cached_update, 4100)?
    assert cached_map.peers.get("alpha")?.wg_key == next_alpha.wg_key
  }
}}

test offline_peer_reenroll_returns_recoverable_error { |ctx| {
  let path = fp"{ctx.temp_root}/reenroll-offline.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    issue(db, "inv-5", 1000, 9000000)?
    issue(db, "inv-7", 1000, 9000000)?
    let enrolled_a = enroll_using(db, "inv-1", 2000, 900000)?
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    let _ = enroll_using(db, "inv-2", 2500, 900000)?
    let map_a2 = ctl.apply(map_a1, must_update(db, "alpha", map_a1, 2500, 900000, 2500)?, 2500)?
    let _ = ctrl.revoke(db, "beta", 3000)?
    let _ = enroll_using(db, "inv-7", 3500, 900000)?

    match ctrl.update_for(db, "alpha", map_a2, 3600, 900000, 3600) {
      Ok(_) => fail "expected recoverable re-enrollment refusal",
      Err(xerr.XnetError.Denied { reason }) => {
        assert reason.find("requires re-enrollment") != null
      }
      Err(_) => fail "expected Denied recoverable refusal",
    }

    let _ = ctrl.revoke(db, "alpha", 3700)?
    let recovered = enroll_using(db, "inv-5", 3800, 900000)?
    let fresh = ctl.apply(null, .Full(recovered.map), 3800)?
    assert fresh.self.device == "alpha" and fresh.peers.len() == 1
    assert fresh.peers.get("beta")?.wg_key == fixtures.material("beta-rotated")?.wg_key
  }
}}

test revoked_keys_retire_and_reenroll_delta_converges { |ctx| {
  let path = fp"{ctx.temp_root}/reenroll-delta.db"
  with db = reg.open(path)? {
    issue(db, "inv-1", 1000, 9000000)?
    issue(db, "inv-2", 1000, 9000000)?
    issue(db, "inv-4", 1000, 9000000)?
    issue(db, "inv-7", 1000, 9000000)?
    let beta = fixtures.material("beta")?
    let beta_rotated = fixtures.material("beta-rotated")?
    let ghost = fixtures.material("ghost")?
    let enrolled_a = enroll_using(db, "inv-1", 2000, 900000)?
    let map_a1 = ctl.apply(null, .Full(enrolled_a.map), 2000)?
    let _ = enroll_using(db, "inv-2", 2500, 900000)?
    let map_a2 = ctl.apply(map_a1, must_update(db, "alpha", map_a1, 2500, 900000, 2500)?, 2500)?
    assert map_a2.generation == 2 and "beta" in map_a2.peers

    let _ = ctrl.revoke(db, "beta", 3000)?
    assert reg.generation(db)? == 3
    assert reg.enroll_device(
      db, "inv-4", "ghost", beta.control_key, ghost.wg_key, ghost.binding,
      fixtures.proof("inv-4")?, 3100, 900000,
    ) is Err(_)
    assert must_invitation(db, "inv-4").used_by == null
    assert reg.enroll_device(
      db, "inv-4", "ghost", ghost.control_key, beta.wg_key, ghost.binding,
      fixtures.proof("inv-4")?, 3100, 900000,
    ) is Err(_)
    assert must_invitation(db, "inv-4").used_by == null
    assert reg.generation(db)? == 3

    match ctrl.enroll(
      db, "inv-7", "beta", beta.control_key, beta_rotated.wg_key,
      beta_rotated.binding, fixtures.proof("inv-7")?, 3200, 900000,
    ) {
      Ok(_) => fail "expected revoked control key refusal",
      Err(xerr.XnetError.Invalid { message }) => {
        assert message.find("reuses the revoked control key") != null
      }
      Err(_) => fail "expected Invalid revoked control key refusal",
    }
    assert must_invitation(db, "inv-7").used_by == null
    assert reg.generation(db)? == 3

    let update_removed = must_update(db, "alpha", map_a2, 3300, 900000, 3300)?
    let map_a3 = ctl.apply(map_a2, update_removed, 3300)?
    assert map_a3.generation == 3 and !("beta" in map_a3.peers)
    assert beta.control_key.hex() in map_a3.retired_control
    assert beta.wg_key.hex() in map_a3.retired_wg

    let enrolled_b2 = enroll_using(db, "inv-7", 3500, 900000)?
    assert enrolled_b2.enrollment.device.wg_key == beta_rotated.wg_key
    assert enrolled_b2.enrollment.device.control_key == beta_rotated.control_key
    assert reg.generation(db)? == 4
    let update_added = must_update(db, "alpha", map_a3, 3600, 900000, 3600)?
    let map_a4 = ctl.apply(map_a3, update_added, 3600)?
    assert map_a4.generation == 4
    assert map_a4.peers.get("beta")?.control_key == beta_rotated.control_key
    assert map_a4.peers.get("beta")?.wg_key == beta_rotated.wg_key
    assert beta.control_key.hex() in map_a4.retired_control and beta.wg_key.hex() in map_a4.retired_wg
    assert !(beta_rotated.control_key.hex() in map_a4.retired_control)
    assert !(beta_rotated.wg_key.hex() in map_a4.retired_wg)
  }
}}
