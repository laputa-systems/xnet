##! Control protocol codecs: round trips, fixed vectors, bounds and malformed
##! input refusal.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.payloads as payloads
use contracts.policy as pol
use contracts.relay as relay
use contracts.routes as rtx
use contracts.wire as wire
use control.keys as keys
use control.protocol as proto
use fixtures
use vectors

pure hex_bytes(hex: Str) -> Result[Bytes, Error] {
  if hex.byte_len() % 2 != 0 { return Err(xerr.XnetError.Invalid("odd-length hex")) }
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

pure challenge() -> Bytes {
  bytes.from_ints([i for i in range(32)]) ?? bytes.zero(0)?
}

pure nonce(seed: Int) -> Bytes {
  bytes.from_ints([(seed + i) % 256 for i in range(16)]) ?? bytes.zero(0)?
}

proc fixture_peer(name: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let material = fixtures.material(name)?
  ctl.validate_peer(ctl.Peer(
    device:, control_key: material.control_key, wg_key: material.wg_key,
    binding: material.binding, v4:, v6:, endpoints: [], expires_ms:,
  ))
}

proc sample_snapshot() -> Result[ctl.Snapshot] {
  ctl.validate_snapshot(ctl.Snapshot(
    generation: 3, issued_ms: 1000, expires_ms: 60000,
    self: fixture_peer("alpha", "alpha", "100.64.0.1", "fd00::1", 60000)?,
    peers: [fixture_peer("beta", "beta", "100.64.0.2", "fd00::2", 50000)?],
  ))
}

pure sample_policy() -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(
      id: "allow-web", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: 80, last: 443)], action: .Accept,
    ),
  ])
}

pure sample_zone() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.1", ttl_s: 30),
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .Aaaa, value: "fd00::1", ttl_s: 30),
    dnsx.DnsRecord(name: "txt.mesh.xnet", kind: .Txt, value: "hello", ttl_s: 60),
  ])
}

pure sample_split() -> List[dnsx.SplitRule] {
  [dnsx.SplitRule(suffix: "corp.example", servers: [
    dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
  ])]
}

pure sample_routes() -> List[rtx.Route] {
  [rtx.Route(prefix: "10.20.0.0/16", device: "alpha")]
}

pure sample_addresses() -> List[Str] {
  ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"]
}

pure sample_active() -> List[Str] {
  ["alpha", "beta"]
}

proc sample_relay() -> Result[proto.RelayOffer] {
  let key = bytes.from_ints([7 for _ in range(32)])?
  let grant = relay.issue_grant(key, "relay-a", "alpha", nonce(5)?, 2000, 5000)?
  Ok(proto.RelayOffer(
    name: "relay-a",
    endpoint: ctl.Endpoint(address: "192.0.2.10", port: 443, family: .V4),
    ca_sha256: bytes.from_ints([9 for _ in range(32)])?, grant:,
  ))
}

test hello_refused_and_reason_mapping {
  let ch = challenge()
  let hello = proto.encode_hello(ch)?
  assert hello.len() == proto.HELLO_BYTES
  assert hello.hex() == "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  assert proto.decode_hello(hello)? == ch
  assert proto.encode_hello(bytes.zero(31)?) is Err(_)
  assert proto.decode_hello(hello.slice(0, 32)) is Err(_)
  assert proto.decode_hello(bytes.concat([hello, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_hello(bytes.concat([bytes.from_ints([2])?, ch])) is Err(_)

  let reasons: List[proto.RefusalReason] = [
    .Unauthenticated, .Revoked, .Expired, .Stale, .Malformed, .Denied, .Internal,
  ]
  var expected = 1
  for reason in reasons {
    assert proto.reason_to_code(reason) == expected
    assert proto.code_to_reason(expected) == reason
    expected += 1
  }
  assert proto.code_to_reason(0) == null and proto.code_to_reason(8) == null
  let refused = proto.encode_refused(1, "unauthenticated")?
  assert refused.len() == 2 + 15
  let decoded = proto.decode_refused(refused)?
  assert decoded.reason == .Unauthenticated and decoded.text == "unauthenticated"
  assert proto.decode_refused(bytes.zero(1)?) is Err(_)
  assert proto.decode_refused(bytes.from_ints([0, 0])?) is Err(_)
  assert proto.decode_refused(bytes.from_ints([8, 0])?) is Err(_)
  assert proto.decode_refused(bytes.concat([refused, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_refused(refused.slice(0, refused.len() - 1)) is Err(_)
  assert proto.encode_refused(0, "x") is Err(_)
  assert proto.encode_refused(8, "x") is Err(_)
  assert proto.encode_refused(6, "r".repeat(256)?) is Err(_)
  assert proto.refusal_reason(xerr.XnetError.Denied("revoked")) == .Denied
  assert proto.refusal_reason(xerr.XnetError.Invalid("bad")) == .Malformed
  assert proto.refusal_reason(xerr.XnetError.Bounds(limit: 1, received: 2)) == .Malformed
  assert proto.refusal_reason(xerr.XnetError.Expired(deadline_ms: 1, now_ms: 2)) == .Expired
  assert proto.refusal_reason(xerr.XnetError.Stale(generation: 1, current: 2)) == .Stale
}

test auth_message_vector_and_acknowledge_codec {
  let ch = challenge()
  let nonce_bytes = bytes.from_ints([i for i in range(16)])?
  let message = proto.auth_message(ch, nonce_bytes, "alpha")?
  assert message.hex() == "786e65742d617574682d763100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000102030405060708090a0b0c0d0e0f00616c706861"
  assert proto.auth_message(bytes.zero(31)?, nonce_bytes, "alpha") is Err(_)
  assert proto.auth_message(ch, bytes.zero(15)?, "alpha") is Err(_)
  assert proto.auth_message(ch, nonce_bytes, "Alpha") is Err(_)

  let signature = bytes.from_ints([(i * 3) % 256 for i in range(64)])?
  let request = proto.AuthRequest(device: "alpha", nonce: nonce_bytes, signature:, has_generation: 7)
  let encoded = proto.encode_acknowledge(request)?
  assert encoded.len() == 92 + 5
  let decoded = proto.decode_acknowledge(encoded)?
  assert decoded == request
  assert proto.decode_acknowledge(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert proto.decode_acknowledge(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_acknowledge(bytes.zero(0)?) is Err(_)
  assert proto.encode_acknowledge(proto.AuthRequest(
    device: "alpha", nonce: bytes.zero(15)?, signature:, has_generation: 0,
  )) is Err(_)
  assert proto.encode_acknowledge(proto.AuthRequest(
    device: "alpha", nonce: nonce_bytes, signature: bytes.zero(63)?, has_generation: 0,
  )) is Err(_)
  assert proto.encode_acknowledge(proto.AuthRequest(
    device: "alpha", nonce: nonce_bytes, signature:, has_generation: -1,
  )) is Err(_)
  let bad_version = bytes.concat([bytes.from_ints([2])?, encoded.slice(1)])
  assert proto.decode_acknowledge(bad_version) is Err(_)
  let bad_nonce_len = bytes.concat([
    encoded.slice(0, 7), bytes.from_ints([15])?, encoded.slice(8),
  ])
  assert proto.decode_acknowledge(bad_nonce_len) is Err(_)

  let alpha = fixtures.material("alpha")?
  let binding_message = ctl.binding_message("alpha", alpha.wg_key)?
  assert keys.verify_ed25519(alpha.control_key, binding_message, alpha.binding)?
  assert !(keys.verify_ed25519(alpha.control_key, bytes.from_text("other"), alpha.binding)?)
}

test enroll_enroll_result_and_rotate_codecs {
  let material = fixtures.material("alpha")?
  let invitation = fixtures.invitation("inv-1", 1000, 60000)
  let proof = fixtures.proof("inv-1")?
  let auth_nonce = nonce(9)
  let auth_signature = bytes.zero(64)?
  let request = proto.EnrollRequest(
    invitation_id: invitation.id, device: "alpha", control_key: material.control_key,
    wg_key: material.wg_key, binding: material.binding, enroll_proof: proof,
    auth_nonce:, auth_signature:,
  )
  let encoded = proto.encode_enroll(request)?
  assert encoded.len() == 275 + invitation.id.byte_len() + 5
  assert proto.decode_enroll(encoded)? == request
  assert proto.decode_enroll(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert proto.decode_enroll(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_enroll(bytes.zero(0)?) is Err(_)
  assert proto.encode_enroll(proto.EnrollRequest(
    invitation_id: "", device: "alpha", control_key: material.control_key,
    wg_key: material.wg_key, binding: material.binding, enroll_proof: proof,
    auth_nonce:, auth_signature:,
  )) is Err(_)
  assert proto.encode_enroll(proto.EnrollRequest(
    invitation_id: invitation.id, device: "alpha",
    control_key: hex_bytes(id.SMALL_ORDER_KEYS[0])?,
    wg_key: material.wg_key, binding: material.binding, enroll_proof: proof,
    auth_nonce:, auth_signature:,
  )) is Err(_)
  let bad_version = bytes.concat([bytes.from_ints([2])?, encoded.slice(1)])
  assert proto.decode_enroll(bad_version) is Err(_)
  let id_len_at = 1
  let bad_id_len = bytes.concat([
    encoded.slice(0, id_len_at), bytes.from_ints([65])?, encoded.slice(id_len_at + 1),
  ])
  assert proto.decode_enroll(bad_id_len) is Err(_)

  let snapshot = sample_snapshot()?
  let enroll_result = proto.encode_enroll_result(snapshot)?
  let decoded_snapshot = proto.decode_enroll_result(enroll_result)?
  assert decoded_snapshot.generation == 3 and decoded_snapshot.peers[0].device == "beta"
  assert proto.decode_enroll_result(bytes.concat([enroll_result, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_enroll_result(enroll_result.slice(0, 10)) is Err(_)

  let rotated = fixtures.material("alpha-rotated")?
  let rotation_request = proto.RotateRequest(
    device: "alpha", new_control_key: rotated.control_key, new_wg_key: rotated.wg_key,
    new_binding: rotated.binding, rotation_proof: fixtures.rotation("alpha-1")?,
    nonce: auth_nonce, auth_signature:,
  )
  let rotate_bytes = proto.encode_rotate(rotation_request)?
  assert rotate_bytes.len() == 274 + 5
  assert proto.decode_rotate(rotate_bytes)? == rotation_request
  assert proto.decode_rotate(rotate_bytes.slice(0, rotate_bytes.len() - 1)) is Err(_)
  assert proto.decode_rotate(bytes.concat([rotate_bytes, bytes.from_ints([0])?])) is Err(_)
  assert proto.decode_rotate(bytes.zero(10)?) is Err(_)
  assert proto.encode_rotate(proto.RotateRequest(
    device: "alpha", new_control_key: rotated.control_key, new_wg_key: rotated.wg_key,
    new_binding: bytes.zero(63)?, rotation_proof: fixtures.rotation("alpha-1")?,
    nonce: auth_nonce, auth_signature:,
  )) is Err(_)
}

test map_response_snapshot_delta_uptodate_round_trip {
  let snapshot = sample_snapshot()?
  let relay_offer = sample_relay()?
  let response = proto.MapResponse(
    status: .Snapshot, generation: 3, update: .Full(snapshot),
    payloads: proto.Payloads(
      policy: sample_policy(), zone: sample_zone(), split: sample_split(), routes: sample_routes(),
    ),
    relay: relay_offer,
  )
  let body = proto.encode_map_response(response, sample_addresses(), sample_active())?
  let decoded = proto.decode_map_response(
    .MapSnapshot, body, sample_addresses(), sample_active(),
  )?
  assert decoded.status == .Snapshot and decoded.generation == 3
  guard let policy = decoded.payloads.policy else { fail "missing policy" }
  assert policy.rules.len() == 1
  guard let zone = decoded.payloads.zone else { fail "missing zone" }
  assert zone.name == "mesh.xnet"
  guard let split = decoded.payloads.split else { fail "missing split" }
  assert split.len() == 1
  guard let route_list = decoded.payloads.routes else { fail "missing routes" }
  assert route_list.len() == 1
  guard let offer = decoded.relay else { fail "missing relay offer" }
  assert offer.name == "relay-a" and offer.grant.len() > 0
  guard let update = decoded.update else { fail "missing update" }
  match update {
    ctl.Full(snap) => assert snap.peers.len() == 1 and snap.self.device == "alpha"
    ctl.Incremental(_) => assert false
  }
  assert proto.decode_map_response(.MapSnapshot, body.slice(0, body.len() - 1), sample_addresses(), sample_active()) is Err(_)
  assert proto.decode_map_response(.MapSnapshot, bytes.concat([body, bytes.from_ints([0])?]), sample_addresses(), sample_active()) is Err(_)
  assert proto.decode_map_response(.MapDelta, body, sample_addresses(), sample_active()) is Err(_)
  assert proto.decode_map_response(.Acknowledge, body, sample_addresses(), sample_active()) is Err(_)
  assert proto.decode_map_response(.MapSnapshot, bytes.zero(wire.CONTROL_BYTES + 1)?, sample_addresses(), sample_active()) is Err(_)
  assert proto.kind_status(.MapSnapshot) == .Snapshot
  assert proto.kind_status(.MapDelta) == .Delta
  assert proto.kind_status(.Acknowledge) == .UpToDate
  assert proto.kind_status(.Hello) == null
  assert proto.map_kind(.Snapshot) == .MapSnapshot
  assert proto.map_kind(.Delta) == .MapDelta
  assert proto.map_kind(.UpToDate) == .Acknowledge

  let delta = ctl.Delta(
    generation: 4, base: 3, issued_ms: 2000, expires_ms: 60000,
    added: [], removed: ["beta"], changed: [],
  )
  let delta_response = proto.MapResponse(
    status: .Delta, generation: 4, update: .Incremental(delta),
    payloads: proto.Payloads(policy: sample_policy(), zone: null, split: null, routes: null),
    relay: null,
  )
  let delta_body = proto.encode_map_response(delta_response, sample_addresses(), sample_active())?
  let decoded_delta = proto.decode_map_response(.MapDelta, delta_body, sample_addresses(), sample_active())?
  assert decoded_delta.status == .Delta and decoded_delta.generation == 4
  assert decoded_delta.payloads.zone == null and decoded_delta.payloads.split == null
  assert decoded_delta.payloads.routes == null and decoded_delta.relay == null
  guard let delta_update = decoded_delta.update else { fail "missing delta update" }
  match delta_update {
    ctl.Incremental(delta_value) => assert delta_value.base == 3 and delta_value.removed == ["beta"]
    ctl.Full(_) => assert false
  }

  let uptodate = proto.MapResponse(
    status: .UpToDate, generation: 4, update: null,
    payloads: proto.Payloads(policy: sample_policy(), zone: sample_zone(), split: sample_split(), routes: sample_routes()),
    relay: null,
  )
  let up_body = proto.encode_map_response(uptodate, sample_addresses(), sample_active())?
  let decoded_up = proto.decode_map_response(.Acknowledge, up_body, sample_addresses(), sample_active())?
  assert decoded_up.status == .UpToDate and decoded_up.update == null
  guard let up_policy = decoded_up.payloads.policy else { fail "missing up-to-date policy" }
  assert up_policy.rules.len() == 1 and decoded_up.relay == null
  assert proto.encode_map_response(proto.MapResponse(
    status: .UpToDate, generation: 4, update: .Full(snapshot),
    payloads: proto.Payloads(policy: null, zone: null, split: null, routes: null), relay: null,
  ), sample_addresses(), sample_active()) is Err(_)
  assert proto.encode_map_response(proto.MapResponse(
    status: .Snapshot, generation: 3, update: null,
    payloads: proto.Payloads(policy: null, zone: null, split: null, routes: null), relay: null,
  ), sample_addresses(), sample_active()) is Err(_)
  assert proto.encode_map_response(proto.MapResponse(
    status: .Snapshot, generation: 3, update: .Full(snapshot),
    payloads: proto.Payloads(policy: null, zone: null, split: sample_split(), routes: null), relay: null,
  ), sample_addresses(), sample_active()) is Err(_)
  assert proto.encode_map_response(proto.MapResponse(
    status: .Snapshot, generation: 3, update: .Full(snapshot),
    payloads: proto.Payloads(policy: null, zone: null, split: null, routes: sample_routes()), relay: null,
  ), sample_addresses(), ["beta"]) is Err(_)
}

test relay_offer_codec_and_route_validation_context {
  let offer = sample_relay()?
  let encoded = proto.encode_relay_offer(offer)?
  let decoded = proto.decode_relay_offer(encoded)?
  assert decoded.name == "relay-a" and decoded.endpoint.address == "192.0.2.10"
  assert decoded.endpoint.port == 443 and decoded.ca_sha256 == offer.ca_sha256
  assert decoded.grant == offer.grant
  assert proto.decode_relay_offer(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert proto.decode_relay_offer(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  let family_at = 1 + "relay-a".byte_len()
  let bad_family = bytes.concat([
    encoded.slice(0, family_at), bytes.from_ints([1])?, encoded.slice(family_at + 1),
  ])
  assert proto.decode_relay_offer(bad_family) is Err(_)
  assert proto.encode_relay_offer(proto.RelayOffer(
    name: "relay-a", endpoint: ctl.Endpoint(address: "192.0.2.10", port: 443, family: .V4),
    ca_sha256: bytes.zero(31)?, grant: offer.grant,
  )) is Err(_)
  assert proto.encode_relay_offer(proto.RelayOffer(
    name: "relay-a", endpoint: ctl.Endpoint(address: "192.0.2.10", port: 443, family: .V4),
    ca_sha256: offer.ca_sha256, grant: bytes.zero(0)?,
  )) is Err(_)
  assert proto.encode_relay_offer(proto.RelayOffer(
    name: "relay-a", endpoint: ctl.Endpoint(address: "192.0.2.10", port: 443, family: .V6),
    ca_sha256: offer.ca_sha256, grant: offer.grant,
  )) is Err(_)

  let snapshot = sample_snapshot()?
  let response = proto.MapResponse(
    status: .Snapshot, generation: 3, update: .Full(snapshot),
    payloads: proto.Payloads(policy: null, zone: null, split: null, routes: sample_routes()),
    relay: null,
  )
  let body = proto.encode_map_response(response, sample_addresses(), sample_active())?
  assert proto.decode_map_response(.MapSnapshot, body, sample_addresses(), sample_active()) is Ok(_)
  assert proto.decode_map_response(.MapSnapshot, body, sample_addresses(), ["beta"]) is Err(_)
  assert proto.decode_map_response_relaxed(.MapSnapshot, body) is Ok(_)
}

test fixed_auth_signature_vectors_verify {
  let alpha = vectors.alpha()
  let rotated = vectors.rotated()
  let beta = vectors.beta()
  let alpha_pub = id.key_from_text(alpha.public)?
  let rotated_pub = id.key_from_text(rotated.public)?
  let beta_pub = id.key_from_text(beta.public)?
  assert keys.verify_ed25519(
    alpha_pub,
    proto.auth_message(vectors.challenge_one(), vectors.nonce_ack(), "alpha")?,
    alpha.auth_ack.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    alpha_pub,
    proto.auth_message(vectors.challenge_one(), vectors.nonce_enroll(), "alpha")?,
    alpha.auth_enroll.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    alpha_pub,
    proto.auth_message(vectors.challenge_one(), vectors.nonce_rotate(), "alpha")?,
    alpha.auth_rotate.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    alpha_pub,
    proto.auth_message(vectors.challenge_two(), vectors.nonce_fetch(), "alpha")?,
    alpha.auth_fetch_old.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    rotated_pub,
    proto.auth_message(vectors.challenge_two(), vectors.nonce_fetch(), "alpha")?,
    rotated.auth_fetch_new.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    beta_pub,
    proto.auth_message(vectors.challenge_one(), vectors.nonce_ack(), "beta")?,
    beta.auth_ack.base64_decode()?,
  )?
  assert keys.verify_ed25519(
    beta_pub,
    proto.auth_message(vectors.challenge_one(), vectors.nonce_enroll(), "beta")?,
    beta.auth_enroll.base64_decode()?,
  )?
  assert !(keys.verify_ed25519(
    rotated_pub,
    proto.auth_message(vectors.challenge_two(), vectors.nonce_fetch(), "alpha")?,
    alpha.auth_fetch_old.base64_decode()?,
  )?)
  assert ctl.verify_binding(alpha_pub, "alpha", id.key_from_text(alpha.wg)?, alpha.binding.base64_decode()?)?
  assert ctl.verify_binding(
    rotated_pub, "alpha", id.key_from_text(rotated.wg)?, rotated.binding.base64_decode()?,
  )?
  assert ctl.verify_rotation(
    alpha_pub, "alpha", id.key_from_text(alpha.wg)?, rotated_pub, id.key_from_text(rotated.wg)?,
    alpha.rotation_proof.base64_decode()?,
  )?
  assert ctl.verify_binding(beta_pub, "beta", id.key_from_text(beta.wg)?, beta.binding.base64_decode()?)?
}

test payload_budget_helper_accepts_small_and_refuses_oversized {
  let sample_size = proto.payload_wire_size(
    sample_policy(), sample_zone(), sample_split(), sample_routes(),
    sample_addresses(), sample_active(),
  )?
  assert sample_size > 0 and sample_size < wire.CONTROL_BYTES - proto.PAYLOAD_HEADROOM_BYTES
  assert proto.check_payload_budget(
    sample_policy(), sample_zone(), sample_split(), sample_routes(),
    sample_addresses(), sample_active(),
  ) is Ok(_)
  assert proto.check_payload_budget_with_limit(
    sample_policy(), sample_zone(), sample_split(), sample_routes(),
    sample_addresses(), sample_active(), sample_size,
  ) is Ok(_)
  assert proto.check_payload_budget_with_limit(
    sample_policy(), sample_zone(), sample_split(), sample_routes(),
    sample_addresses(), sample_active(), sample_size - 1,
  ) is Err(_)
  assert proto.check_payload_budget(
    null, sample_zone(), sample_split(), null, sample_addresses(), sample_active(),
  ) is Ok(_)
  assert proto.check_payload_budget(
    null, null, sample_split(), null, sample_addresses(), sample_active(),
  ) is Err(_)
  assert proto.check_payload_budget_with_limit(
    null, null, null, null, sample_addresses(), sample_active(), -1,
  ) is Err(_)
  assert proto.PAYLOAD_HEADROOM_BYTES == 4096
}
