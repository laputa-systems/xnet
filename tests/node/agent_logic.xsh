##! Pure tests for node-agent trust-anchor checks, relay records, adapter
##! argument construction and path helpers. No network or host effects.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.node as node
use node.apply as apply
use node.lib as lib

pure controller(
  server_name: Str = "ctrl",
  address: Str = "192.0.2.1",
  port: Int = 443,
  ca_sha256: Str = "XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=",
) -> node.ControllerConfig {
  node.ControllerConfig(address:, port:, server_name:, ca_file: "/run/ca.pem", ca_sha256:)
}

pure anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(
    controller: "ctrl",
    ca_sha256: id.key_from_text("XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=") ?? bytes.zero(0)?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
  )
}

pure invitation() -> ctl.Invitation {
  ctl.Invitation(
    id: "inv-1", issued_ms: 1000, expires_ms: 5000, used_by: null,
    controller: anchor(), nonce: bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])?,
  )
}

test invitation_anchor_matches_controller_config {
  let digest = id.key_from_text("XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=")?
  let inv = invitation()
  assert apply.verify_invitation_anchor(inv, controller(), digest) is Ok(_)
  assert apply.verify_invitation_anchor(inv, controller(server_name: "other"), digest) is Err(_)
  assert apply.verify_invitation_anchor(inv, controller(address: "192.0.2.2"), digest) is Err(_)
  assert apply.verify_invitation_anchor(inv, controller(port: 444), digest) is Err(_)
  assert apply.verify_invitation_anchor(inv, controller(ca_sha256: bytes.zero(32)?.base64()), digest) is Err(_)
  assert apply.verify_invitation_anchor(inv, controller(), bytes.zero(32)?) is Err(_)
  assert apply.controller_anchor(controller()) is Ok(_)
  let expected = apply.controller_anchor(controller())?
  assert ctl.anchor_equal(expected, anchor())
}

test relay_record_validation_and_adapter_args {
  let grant_raw = bytes.from_text("opaque-grant")?
  let record = apply.RelayRecord(
    name: "relay-a", address: "10.99.9.2", port: 443,
    ca_sha256: bytes.zero(32)?.base64(), grant: grant_raw.base64(),
    relay_ca_file: "/run/relay-ca.pem",
  )
  assert apply.relay_record_ok(record) is Ok(_)
  let bad_name = apply.RelayRecord(name: "Bad", address: "10.99.9.2", port: 443, ca_sha256: record.ca_sha256, grant: record.grant, relay_ca_file: record.relay_ca_file)
  assert apply.relay_record_ok(bad_name) is Err(_)
  let bad_address = apply.RelayRecord(name: "relay-a", address: "relay.local", port: 443, ca_sha256: record.ca_sha256, grant: record.grant, relay_ca_file: record.relay_ca_file)
  assert apply.relay_record_ok(bad_address) is Err(_)
  let bad_port = apply.RelayRecord(name: "relay-a", address: "10.99.9.2", port: 0, ca_sha256: record.ca_sha256, grant: record.grant, relay_ca_file: record.relay_ca_file)
  assert apply.relay_record_ok(bad_port) is Err(_)
  let bad_ca = apply.RelayRecord(name: "relay-a", address: "10.99.9.2", port: 443, ca_sha256: "AAAA", grant: record.grant, relay_ca_file: record.relay_ca_file)
  assert apply.relay_record_ok(bad_ca) is Err(_)
  let bad_grant = apply.RelayRecord(name: "relay-a", address: "10.99.9.2", port: 443, ca_sha256: record.ca_sha256, grant: "", relay_ca_file: record.relay_ca_file)
  assert apply.relay_record_ok(bad_grant) is Err(_)
  let bad_file = apply.RelayRecord(name: "relay-a", address: "10.99.9.2", port: 443, ca_sha256: record.ca_sha256, grant: record.grant, relay_ca_file: "relay-ca.pem")
  assert apply.relay_record_ok(bad_file) is Err(_)
  let digest = bytes.zero(32)?
  assert apply.verify_relay_ca(digest, digest) is Ok(_)
  assert apply.verify_relay_ca(digest, id.key_from_text("XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=")?) is Err(_)
  assert apply.verify_relay_ca(bytes.zero(31)?, digest) is Err(_)

  let direct = apply.DesiredPeer(
    device: "beta", index: 0, public_key: "KVPe+iC2WFO8qllRZXEtqK/NhWejBFoJzm7/AMDQUts=",
    v4: "100.64.0.3", v6: "fd00::3", allowed_ips: ["100.64.0.3/32", "fd00::3/128"],
    wg_bind: "127.0.0.1:52831", wg_bind_port: 52831,
    underlay_bind: "0.0.0.0:52822", underlay_bind_port: 52822,
    underlay_peer: "10.99.1.2:52822", mode: .Direct, expires_ms: 50000,
  )
  let tokens = apply.adapter_tokens(direct, 51820, "/run/xnet", "alpha", record)?
  assert tokens == [
    "xnet-adapter", "--wg-bind", "127.0.0.1:52831", "--wg-upstream", "127.0.0.1:51820",
    "--underlay-bind", "0.0.0.0:52822", "--underlay-peer", "10.99.1.2:52822",
    "--state", "/run/xnet/adapter-beta.state",
  ]
  let relayed = apply.DesiredPeer(
    device: "beta", index: 0, public_key: direct.public_key, v4: direct.v4, v6: direct.v6,
    allowed_ips: direct.allowed_ips, wg_bind: direct.wg_bind, wg_bind_port: direct.wg_bind_port,
    underlay_bind: direct.underlay_bind, underlay_bind_port: direct.underlay_bind_port,
    underlay_peer: null, mode: .Relay, expires_ms: direct.expires_ms,
  )
  let relay_tokens = apply.adapter_tokens(relayed, 51820, "/run/xnet", "alpha", record)?
  assert "--underlay-peer" not in relay_tokens
  assert "--state" in relay_tokens and "/run/xnet/adapter-beta.state" in relay_tokens
  assert "--peer-device" in relay_tokens and "beta" in relay_tokens
  assert "--relay" in relay_tokens and "10.99.9.2:443" in relay_tokens
  assert "--relay-ca" in relay_tokens and "/run/relay-ca.pem" in relay_tokens
  assert "--relay-name" in relay_tokens and "relay-a" in relay_tokens
  assert "--relay-device" in relay_tokens and "alpha" in relay_tokens
  assert "--grant-file" in relay_tokens and "/run/xnet/relay.grant" in relay_tokens
  assert "--mode" in relay_tokens and "relay" in relay_tokens
  let missing = apply.adapter_tokens(relayed, 51820, "/run/xnet", "alpha", null)
  assert missing is Err(_)
  let direct_missing = apply.adapter_tokens(
    apply.DesiredPeer(
      device: "beta", index: 0, public_key: direct.public_key, v4: direct.v4, v6: direct.v6,
      allowed_ips: direct.allowed_ips, wg_bind: direct.wg_bind, wg_bind_port: direct.wg_bind_port,
      underlay_bind: direct.underlay_bind, underlay_bind_port: direct.underlay_bind_port,
      underlay_peer: null, mode: .Direct, expires_ms: direct.expires_ms,
    ),
    51820, "/run/xnet", "alpha", record,
  )
  assert direct_missing is Err(_)
}

test pure_path_and_permission_helpers {
  assert lib.path_parent_text("/run/xnet/agent.json") == "/run/xnet"
  assert lib.path_leaf_text("/run/xnet/agent.json") == "agent.json"
  assert lib.path_parent_text("/agent.json") == "/"
  assert lib.path_leaf_text("/agent.json") == "agent.json"
  assert lib.path_parent_text("relative") == ""
  assert lib.path_leaf_text("relative") == "relative"
  assert lib.same_tokens(["a", "b"], ["a", "b"])
  assert !lib.same_tokens(["a", "b"], ["a"])
  assert lib.permission_bits(0o600) == 384
  assert lib.group_write_set(0o660) and !lib.group_write_set(0o600)
}
