##! Controller handle(): enrollment, sync snapshots/deltas, lease renewal,
##! payload propagation, rotation, revocation and relay offers.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.policy as pol
use contracts.relay as relay
use contracts.routes as rtx
use contracts.wire as wire
use control.config as configx
use control.enroll as ctrl
use control.protocol as proto
use control.server as server
use dns.zone as dnszone
use hash
use sqlite
use store.registry as reg
use vectors

pure controller_config(root: Str, lease_ms: Int) -> configx.ControllerConfig {
  configx.ControllerConfig(
    name: "ctrl", listen_host: "0.0.0.0", listen_port: 8443,
    advertise_address: "10.99.9.1", advertise_port: 8443,
    cert_chain: "/run/ctrl/chain.pem", key: "/run/ctrl/srv.key", ca_file: "/run/ctrl/ca.pem",
    state_db: f"{root}/registry.sqlite", lease_ms:,
    relay_name: null, relay_address: null, relay_port: null, relay_ca_file: null, relay_key: null,
  )
}

proc invite(
  db: SqliteDb,
  id_text: Str,
  nonce: Bytes,
  issued_ms: Int,
  expires_ms: Int,
) -> Result[Unit, Error] {
  let _ = ctrl.issue_invitation(
    db, id_text, issued_ms, expires_ms - issued_ms, nonce, fixtures_anchor(),
  )?
  Ok(())
}

proc fixtures_anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(
    controller: "ctrl", ca_sha256: bytes.from_ints([5 for _ in range(32)])?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
  )
}

proc enroll_request(
  v: vectors.DeviceVectors,
  device: Str,
  invitation_id: Str,
) -> Result[proto.EnrollRequest, Error] {
  Ok(proto.EnrollRequest(
    invitation_id:, device:,
    control_key: id.key_from_text(v.public)?,
    wg_key: id.key_from_text(v.wg)?,
    binding: v.binding.base64_decode()?,
    enroll_proof: v.enroll_proof.base64_decode()?,
    auth_nonce: vectors.nonce_enroll(),
    auth_signature: v.auth_enroll.base64_decode()?,
  ))
}

proc ack_request(
  device: Str,
  signature_b64: Str,
  has_generation: Int,
) -> Result[proto.AuthRequest, Error] {
  Ok(proto.AuthRequest(
    device:, nonce: vectors.nonce_ack(),
    signature: signature_b64.base64_decode()?, has_generation:,
  ))
}

proc refused_reason(outcome: server.HandleOutcome) -> Result[proto.RefusalReason, Error] {
  if outcome.reply.kind != .Refused {
    return Err(xerr.XnetError.Invalid("expected a refused reply"))
  }
  let refusal = proto.decode_refused(outcome.reply.body)?
  Ok(refusal.reason)
}

proc sync_request(device: Str, signature_b64: Str, has_generation: Int) -> Result[proto.AuthRequest, Error] {
  ack_request(device, signature_b64, has_generation)
}

test enroll_sync_refusals_and_lease_expiry { |ctx| {
  let path = fp"{ctx.temp_root}/server.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 10000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    let v = vectors.alpha()
    let enroll = enroll_request(v, "alpha", vectors.invitation_id())?
    let enroll_outcome = server.handle(
      db, config, .Enroll(enroll), vectors.challenge_one(), 2000, {},
    )?
    assert enroll_outcome.reply.kind == wire.EnrollResult
    let snapshot = proto.decode_enroll_result(enroll_outcome.reply.body)?
    assert snapshot.generation == 1 and snapshot.self.device == "alpha"
    assert snapshot.continuity.len() == 0
    assert snapshot.self.control_key == id.key_from_text(v.public)?
    assert snapshot.self.wg_key == id.key_from_text(v.wg)?
    assert snapshot.expires_ms == 12000
    assert "alpha" in enroll_outcome.cache

    let ack = sync_request("alpha", v.auth_ack, 1)?
    let ack_outcome = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 3000, enroll_outcome.cache,
    )?
    assert ack_outcome.reply.kind == wire.Acknowledge
    let decoded = proto.decode_map_response(
      wire.Acknowledge, ack_outcome.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    assert decoded.status == .UpToDate and decoded.generation == 1
    assert decoded.update == null and decoded.relay == null
    guard let policy = decoded.payloads.policy else { fail "missing default policy" }
    assert policy.rules.len() == 0
    assert decoded.payloads.zone == null and decoded.payloads.split == null
    guard let route_list = decoded.payloads.routes else { fail "missing empty routes" }
    assert route_list.len() == 0

    let bad_sig_bytes = v.auth_ack.base64_decode()?
    let bad_last = bad_sig_bytes.byte_at(63) ?? 0
    let flipped = if bad_last == 255 { 254 } else { bad_last + 1 }
    let bad_sig = bytes.concat([bad_sig_bytes.slice(0, 63), bytes.from_ints([flipped])?]).base64()
    let bad_ack = sync_request("alpha", bad_sig, 1)?
    let bad_outcome = server.handle(
      db, config, .Acknowledge(bad_ack), vectors.challenge_one(), 3100, ack_outcome.cache,
    )?
    assert refused_reason(bad_outcome)? == .Unauthenticated

    let ghost = proto.AuthRequest(
      device: "ghost", nonce: vectors.nonce_ack(), signature: bytes.zero(64)?, has_generation: 1,
    )
    let ghost_outcome = server.handle(
      db, config, .Acknowledge(ghost), vectors.challenge_one(), 3100, ack_outcome.cache,
    )?
    assert refused_reason(ghost_outcome)? == .Unauthenticated

    let revoked = reg.revoke_device(db, "alpha", 3500)?
    assert !revoked.active
    let revoked_outcome = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 3600, ack_outcome.cache,
    )?
    assert refused_reason(revoked_outcome)? == .Revoked

  }
}}

test renewal_bumps_generation_and_extends_lease { |ctx| {
  let path = fp"{ctx.temp_root}/renew.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 10000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    let v = vectors.alpha()
    let enroll = enroll_request(v, "alpha", vectors.invitation_id())?
    let enrolled = server.handle(
      db, config, .Enroll(enroll), vectors.challenge_one(), 2000, {},
    )?
    let ack = sync_request("alpha", v.auth_ack, 1)?
    let renewed = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 9000, enrolled.cache,
    )?
    assert renewed.reply.kind == wire.MapSnapshot
    let decoded = proto.decode_map_response(
      wire.MapSnapshot, renewed.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    assert decoded.status == .Snapshot and decoded.generation == 2
    guard let update = decoded.update else { fail "missing renewal snapshot" }
    match update {
      ctl.Full(snapshot) => {
        assert snapshot.generation == 2 and snapshot.self.expires_ms == 19000
        assert snapshot.expires_ms == 19000
      }
      ctl.Incremental(_) => assert false
    }
    assert reg.generation(db)? == 2
    guard let lease = reg.get_lease(db, "alpha")? else { fail "missing lease" }
    assert lease.expires_ms == 19000

    let stable = sync_request("alpha", v.auth_ack, 2)?
    let stable_outcome = server.handle(
      db, config, .Acknowledge(stable), vectors.challenge_one(), 9500, renewed.cache,
    )?
    assert stable_outcome.reply.kind == wire.Acknowledge
    let stable_decoded = proto.decode_map_response(
      wire.Acknowledge, stable_outcome.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    assert stable_decoded.status == .UpToDate and stable_decoded.generation == 2
    assert reg.generation(db)? == 2

    let expired = sync_request("alpha", v.auth_ack, 2)?
    let expired_outcome = server.handle(
      db, config, .Acknowledge(expired), vectors.challenge_one(), 19000, stable_outcome.cache,
    )?
    assert refused_reason(expired_outcome)? == .Expired
  }
}}

test payload_propagation_rotation_delta_and_stale_snapshot { |ctx| {
  let path = fp"{ctx.temp_root}/payloads.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 100000)
    let alpha = vectors.alpha()
    let beta = vectors.beta()
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    invite(db, vectors.invitation_id_beta(), vectors.invitation_nonce_beta(), 1000, 200000)?
    let alpha_enroll = enroll_request(alpha, "alpha", vectors.invitation_id())?
    let alpha_outcome = server.handle(
      db, config, .Enroll(alpha_enroll), vectors.challenge_one(), 2000, {},
    )?
    let beta_enroll = enroll_request(beta, "beta", vectors.invitation_id_beta())?
    let beta_outcome = server.handle(
      db, config, .Enroll(beta_enroll), vectors.challenge_one(), 2500, alpha_outcome.cache,
    )?
    assert beta_outcome.reply.kind == wire.EnrollResult
    assert reg.generation(db)? == 2

    let policy = pol.Policy(rules: [
      pol.Rule(
        id: "allow-web", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
        ports: [pol.PortRange(first: 80, last: 443)], action: .Accept,
      ),
    ])
    reg.set_policy(db, policy)?
    let zone = dnsx.Zone(name: "mesh.xnet", records: [
      dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
    ])
    reg.set_zone(db, zone)?
    dnszone.set_split_rules(db, [dnsx.SplitRule(suffix: "corp.example", servers: [
      dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    ])])?
    reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "10.30.0.0/16", device: "beta"),
    ])?

    let delta_req = sync_request("alpha", alpha.auth_ack, 1)?
    let delta_outcome = server.handle(
      db, config, .Acknowledge(delta_req), vectors.challenge_one(), 3000, alpha_outcome.cache,
    )?
    assert delta_outcome.reply.kind == wire.MapDelta
    let delta_decoded = proto.decode_map_response(
      wire.MapDelta, delta_outcome.reply.body, ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"],
      ["alpha", "beta"],
    )?
    assert delta_decoded.status == .Delta and delta_decoded.generation == 2
    guard let delta_update = delta_decoded.update else { fail "missing delta" }
    match delta_update {
      ctl.Incremental(delta) => {
        assert delta.base == 1 and delta.added.len() == 1 and delta.added[0].device == "beta"
      }
      ctl.Full(_) => assert false
    }
    guard let delivered_policy = delta_decoded.payloads.policy else { fail "missing policy payload" }
    assert delivered_policy.rules.len() == 1
    guard let delivered_zone = delta_decoded.payloads.zone else { fail "missing zone payload" }
    assert delivered_zone.name == "mesh.xnet"
    guard let delivered_split = delta_decoded.payloads.split else { fail "missing split payload" }
    assert delivered_split.len() == 1 and delivered_split[0].suffix == "corp.example"
    guard let delivered_routes = delta_decoded.payloads.routes else { fail "missing routes payload" }
    assert delivered_routes.len() == 2 and delivered_routes[0].prefix == "10.20.0.0/16"

    let up_req = sync_request("alpha", alpha.auth_ack, 2)?
    let up_outcome = server.handle(
      db, config, .Acknowledge(up_req), vectors.challenge_one(), 3100, delta_outcome.cache,
    )?
    assert up_outcome.reply.kind == wire.Acknowledge
    let up_decoded = proto.decode_map_response(
      wire.Acknowledge, up_outcome.reply.body, ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"],
      ["alpha", "beta"],
    )?
    assert up_decoded.status == .UpToDate and up_decoded.update == null
    guard let up_policy = up_decoded.payloads.policy else { fail "missing up-to-date policy" }
    assert up_policy.rules.len() == 1

    let rotated = vectors.rotated()
    let rotate = proto.RotateRequest(
      device: "alpha", new_control_key: id.key_from_text(rotated.public)?,
      new_wg_key: id.key_from_text(rotated.wg)?, new_binding: rotated.binding.base64_decode()?,
      rotation_proof: alpha.rotation_proof.base64_decode()?, nonce: vectors.nonce_rotate(),
      auth_signature: alpha.auth_rotate.base64_decode()?,
    )
    let rotate_outcome = server.handle(
      db, config, .Rotate(rotate), vectors.challenge_one(), 4000, up_outcome.cache,
    )?
    assert rotate_outcome.reply.kind == wire.MapSnapshot
    let rotated_decoded = proto.decode_map_response(
      wire.MapSnapshot, rotate_outcome.reply.body, ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"],
      ["alpha", "beta"],
    )?
    assert rotated_decoded.status == .Snapshot and rotated_decoded.generation == 3
    guard let rotated_update = rotated_decoded.update else { fail "missing rotation snapshot" }
    match rotated_update {
      ctl.Full(snapshot) => {
        assert snapshot.self.control_key == id.key_from_text(rotated.public)?
        assert snapshot.self.wg_key == id.key_from_text(rotated.wg)?
        assert snapshot.continuity.len() == 1
        assert snapshot.continuity[0].peer.device == "alpha"
        guard let rotated_proof = snapshot.continuity[0].continuity else { fail "missing self continuity" }
        assert rotated_proof == alpha.rotation_proof.base64_decode()?
        assert ctl.verify_rotation(
          id.key_from_text(alpha.public)?, "alpha", id.key_from_text(alpha.wg)?,
          id.key_from_text(rotated.public)?, id.key_from_text(rotated.wg)?, rotated_proof,
        )?
      }
      ctl.Incremental(_) => assert false
    }
    guard let rotated_policy = rotated_decoded.payloads.policy else { fail "missing rotation policy" }
    assert rotated_policy.rules.len() == 1

    let _ = reg.revoke_device(db, "beta", 4500)?
    let new_fetch = proto.AuthRequest(
      device: "alpha", nonce: vectors.nonce_fetch(),
      signature: rotated.auth_fetch_new.base64_decode()?, has_generation: 3,
    )
    let remove_outcome = server.handle(
      db, config, .Acknowledge(new_fetch), vectors.challenge_two(), 4600, rotate_outcome.cache,
    )?
    assert remove_outcome.reply.kind == wire.MapDelta
    let remove_decoded = proto.decode_map_response(
      wire.MapDelta, remove_outcome.reply.body, ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"],
      ["alpha", "beta"],
    )?
    assert remove_decoded.generation == 4
    guard let remove_update = remove_decoded.update else { fail "missing removal delta" }
    match remove_update {
      ctl.Incremental(delta) => assert delta.removed == ["beta"] and delta.base == 3
      ctl.Full(_) => assert false
    }
    guard let remaining_routes = remove_decoded.payloads.routes else { fail "missing filtered routes" }
    assert remaining_routes.len() == 1 and remaining_routes[0].prefix == "10.20.0.0/16"

    let old_fetch = proto.AuthRequest(
      device: "alpha", nonce: vectors.nonce_fetch(),
      signature: alpha.auth_fetch_old.base64_decode()?, has_generation: 4,
    )
    let old_outcome = server.handle(
      db, config, .Acknowledge(old_fetch), vectors.challenge_two(), 4700, remove_outcome.cache,
    )?
    assert refused_reason(old_outcome)? == .Unauthenticated

    let missing_base = proto.AuthRequest(
      device: "alpha", nonce: vectors.nonce_fetch(),
      signature: rotated.auth_fetch_new.base64_decode()?, has_generation: 99,
    )
    let fallback_outcome = server.handle(
      db, config, .Acknowledge(missing_base), vectors.challenge_two(), 4800, remove_outcome.cache,
    )?
    assert fallback_outcome.reply.kind == wire.MapSnapshot
    let fallback_decoded = proto.decode_map_response(
      wire.MapSnapshot, fallback_outcome.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    assert fallback_decoded.status == .Snapshot and fallback_decoded.generation == 4
    guard let fallback_update = fallback_decoded.update else { fail "missing fallback snapshot" }
    match fallback_update {
      ctl.Full(snapshot) => assert snapshot.peers.len() == 0
      ctl.Incremental(_) => assert false
    }
  }
}}

test relay_offer_is_issued_per_sync { |ctx| {
  let path = fp"{ctx.temp_root}/relay.db"
  let relay_ca = fp"{ctx.temp_root}/relay-ca.pem"
  let relay_ca_bytes = bytes.from_text("relay-ca-test-bytes")
  relay_ca.write(relay_ca_bytes)?
  let relay_key_raw = bytes.from_ints([9 for _ in range(32)])?
  let config = configx.ControllerConfig(
    name: "ctrl", listen_host: "0.0.0.0", listen_port: 8443,
    advertise_address: "10.99.9.1", advertise_port: 8443,
    cert_chain: "/run/ctrl/chain.pem", key: "/run/ctrl/srv.key", ca_file: "/run/ctrl/ca.pem",
    state_db: "/run/ctrl/registry.sqlite", lease_ms: 100000,
    relay_name: "relay-a", relay_address: "10.99.9.2", relay_port: 443,
    relay_ca_file: relay_ca.display(), relay_key: relay_key_raw.base64(),
  )
  with db = reg.open(path)? {
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    let v = vectors.alpha()
    let enroll = enroll_request(v, "alpha", vectors.invitation_id())?
    let enrolled = server.handle(
      db, config, .Enroll(enroll), vectors.challenge_one(), 2000, {},
    )?
    let ack = sync_request("alpha", v.auth_ack, 1)?
    let synced = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 3000, enrolled.cache,
    )?
    let decoded = proto.decode_map_response(
      wire.Acknowledge, synced.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    guard let offer = decoded.relay else { fail "missing relay offer" }
    assert offer.name == "relay-a"
    assert offer.endpoint.address == "10.99.9.2" and offer.endpoint.port == 443
    assert offer.endpoint.family == id.V4
    let expected_ca = hash.sha256(relay_ca_bytes).base64().base64_decode()?
    assert offer.ca_sha256 == expected_ca
    let grant = relay.admit_grant(relay_key_raw, "relay-a", offer.grant, 3000)?
    assert grant.device == "alpha" and grant.issued_ms == 3000
    assert grant.expires_ms == 3000 + relay.GRANT_MAX_MS

    let ack2 = sync_request("alpha", v.auth_ack, 1)?
    let synced2 = server.handle(
      db, config, .Acknowledge(ack2), vectors.challenge_one(), 3100, synced.cache,
    )?
    let decoded2 = proto.decode_map_response(
      wire.Acknowledge, synced2.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    guard let offer2 = decoded2.relay else { fail "missing second relay offer" }
    assert offer2.grant != offer.grant
  }
}}

test cache_loss_same_generation_returns_uptodate { |ctx| {
  let path = fp"{ctx.temp_root}/cache-loss.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 100000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    let v = vectors.alpha()
    let enroll = enroll_request(v, "alpha", vectors.invitation_id())?
    let enrolled = server.handle(db, config, .Enroll(enroll), vectors.challenge_one(), 2000, {})?
    assert enrolled.reply.kind == wire.EnrollResult
    let ack = sync_request("alpha", v.auth_ack, 1)?
    let outcome = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 3000, {},
    )?
    assert outcome.reply.kind == wire.Acknowledge
    let decoded = proto.decode_map_response(
      .Acknowledge, outcome.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    assert decoded.status == .UpToDate and decoded.generation == 1 and decoded.update == null
    guard let policy = decoded.payloads.policy else { fail "missing up-to-date policy" }
    assert policy.rules.len() == 0
  }
}}

test routes_payload_filters_expired_lease_owners { |ctx| {
  let path = fp"{ctx.temp_root}/route-lease.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 100000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    invite(db, vectors.invitation_id_beta(), vectors.invitation_nonce_beta(), 1000, 200000)?
    let alpha = vectors.alpha()
    let beta = vectors.beta()
    let alpha_enroll = enroll_request(alpha, "alpha", vectors.invitation_id())?
    let _ = server.handle(db, config, .Enroll(alpha_enroll), vectors.challenge_one(), 2000, {})?
    let beta_enroll = enroll_request(beta, "beta", vectors.invitation_id_beta())?
    let _ = server.handle(db, config, .Enroll(beta_enroll), vectors.challenge_one(), 2500, {})?
    reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "alpha"),
      rtx.Route(prefix: "10.30.0.0/16", device: "beta"),
    ])?
    let _ = ctrl.renew(db, "beta", 3000, 5000)?
    let ack = sync_request("alpha", alpha.auth_ack, 2)?
    let outcome = server.handle(
      db, config, .Acknowledge(ack), vectors.challenge_one(), 6000, {},
    )?
    assert outcome.reply.kind == wire.MapSnapshot
    let decoded = proto.decode_map_response(
      .MapSnapshot, outcome.reply.body,
      ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"], ["alpha"],
    )?
    guard let routes = decoded.payloads.routes else { fail "missing routes payload" }
    assert routes.len() == 1 and routes[0].prefix == "10.20.0.0/16" and routes[0].device == "alpha"
    guard let update = decoded.update else { fail "missing update" }
    match update {
      ctl.Full(snapshot) => assert snapshot.peers.len() == 0
      ctl.Incremental(_) => assert false
    }
  }
}}

test rotate_without_cache_carries_self_continuity { |ctx| {
  let path = fp"{ctx.temp_root}/rotate-cache.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 100000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    let alpha = vectors.alpha()
    let rotated = vectors.rotated()
    let enroll = enroll_request(alpha, "alpha", vectors.invitation_id())?
    let _ = server.handle(db, config, .Enroll(enroll), vectors.challenge_one(), 2000, {})?
    let rotate = proto.RotateRequest(
      device: "alpha", new_control_key: id.key_from_text(rotated.public)?,
      new_wg_key: id.key_from_text(rotated.wg)?, new_binding: rotated.binding.base64_decode()?,
      rotation_proof: alpha.rotation_proof.base64_decode()?, nonce: vectors.nonce_rotate(),
      auth_signature: alpha.auth_rotate.base64_decode()?,
    )
    let outcome = server.handle(
      db, config, .Rotate(rotate), vectors.challenge_one(), 4000, {},
    )?
    assert outcome.reply.kind == wire.MapSnapshot
    let decoded = proto.decode_map_response(
      .MapSnapshot, outcome.reply.body, ["100.64.0.1", "fd00::1"], ["alpha"],
    )?
    guard let update = decoded.update else { fail "missing rotation update" }
    match update {
      ctl.Full(snapshot) => {
        assert snapshot.generation == 2
        assert snapshot.self.control_key == id.key_from_text(rotated.public)?
        assert snapshot.continuity.len() == 1 and snapshot.continuity[0].peer.device == "alpha"
        guard let proof = snapshot.continuity[0].continuity else { fail "missing self proof" }
        assert ctl.verify_rotation(
          id.key_from_text(alpha.public)?, "alpha", id.key_from_text(alpha.wg)?,
          id.key_from_text(rotated.public)?, id.key_from_text(rotated.wg)?, proof,
        )?
      }
      ctl.Incremental(_) => assert false
    }
    guard let cached = outcome.cache.get("alpha") else { fail "missing rotated cache entry" }
    assert cached.generation == 2 and cached.self.control_key == id.key_from_text(rotated.public)?
  }
}}

test cache_loss_older_generation_with_rotation_converges { |ctx| {
  let path = fp"{ctx.temp_root}/cache-loss-rotation.db"
  with db = reg.open(path)? {
    let config = controller_config("/run/ctrl", 100000)
    invite(db, vectors.invitation_id(), vectors.invitation_nonce(), 1000, 200000)?
    invite(db, vectors.invitation_id_beta(), vectors.invitation_nonce_beta(), 1000, 200000)?
    let alpha = vectors.alpha()
    let beta = vectors.beta()
    let alpha_enroll = enroll_request(alpha, "alpha", vectors.invitation_id())?
    let alpha_enrolled = server.handle(
      db, config, .Enroll(alpha_enroll), vectors.challenge_one(), 2000, {},
    )?
    assert alpha_enrolled.reply.kind == wire.EnrollResult
    let alpha_map1 = ctl.apply(null, .Full(proto.decode_enroll_result(alpha_enrolled.reply.body)?), 2000)?

    let beta_enroll = enroll_request(beta, "beta", vectors.invitation_id_beta())?
    let beta_enrolled = server.handle(
      db, config, .Enroll(beta_enroll), vectors.challenge_one(), 2500, alpha_enrolled.cache,
    )?
    assert beta_enrolled.reply.kind == wire.EnrollResult
    let beta_map2 = ctl.apply(null, .Full(proto.decode_enroll_result(beta_enrolled.reply.body)?), 2500)?
    assert beta_map2.generation == 2

    let alpha_ack = sync_request("alpha", alpha.auth_ack, 1)?
    let alpha_sync2 = server.handle(
      db, config, .Acknowledge(alpha_ack), vectors.challenge_one(), 2600, beta_enrolled.cache,
    )?
    assert alpha_sync2.reply.kind == wire.MapDelta
    let alpha_delta = proto.decode_map_response(
      wire.MapDelta, alpha_sync2.reply.body,
      ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"], ["alpha", "beta"],
    )?
    guard let alpha_update = alpha_delta.update else { fail "missing alpha update" }
    let alpha_map2 = ctl.apply(alpha_map1, alpha_update, 2600)?
    assert alpha_map2.generation == 2 and "beta" in alpha_map2.peers

    let rotated = vectors.rotated()
    let rotate = proto.RotateRequest(
      device: "alpha", new_control_key: id.key_from_text(rotated.public)?,
      new_wg_key: id.key_from_text(rotated.wg)?, new_binding: rotated.binding.base64_decode()?,
      rotation_proof: alpha.rotation_proof.base64_decode()?, nonce: vectors.nonce_rotate(),
      auth_signature: alpha.auth_rotate.base64_decode()?,
    )
    let rotated_outcome = server.handle(
      db, config, .Rotate(rotate), vectors.challenge_one(), 3000, {},
    )?
    assert rotated_outcome.reply.kind == wire.MapSnapshot

    let beta_ack = sync_request("beta", beta.auth_ack, 2)?
    let lost_cache = server.handle(
      db, config, .Acknowledge(beta_ack), vectors.challenge_one(), 3100, {},
    )?
    assert lost_cache.reply.kind == wire.MapDelta
    let recovered = proto.decode_map_response(
      wire.MapDelta, lost_cache.reply.body,
      ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"], ["alpha", "beta"],
    )?
    guard let update = recovered.update else { fail "missing recovered update" }
    let beta_map3 = ctl.apply(beta_map2, update, 3100)?
    assert beta_map3.generation == 3
    assert beta_map3.peers.get("alpha")?.control_key == id.key_from_text(rotated.public)?
    assert beta_map3.peers.get("alpha")?.wg_key == id.key_from_text(rotated.wg)?
  }
}}
