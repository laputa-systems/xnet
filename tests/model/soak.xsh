##! Long-horizon deterministic soak gates (N5-E-MODEL-001).
##!
##! Fixed-seed, virtual-clock soak cycles over the controller registry,
##! peer-map lifecycle, ACL/DNS/route contracts, relay admission table and the
##! path/relay simulator. Simulator cycles mix link impairment profiles
##! (clean plus loss/jitter/reorder/bandwidth variants) with a relay outage
##! window in every cycle. Each cycle asserts its invariants and folds a
##! deterministic digest into a summary line:
##!
##!   soak <area> cycles=<n> ok=true digest=<n> ...
##!
##! `XNET_SOAK_CYCLES` overrides the cycle count (default 8); the receipt driver
##! runs a long count.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.path as paths
use contracts.policy as pol
use contracts.relay
use contracts.routes as rtx
use contracts.wire
use control.enroll as ctrl
use env
use properties as props
use sim
use sqlite
use store.registry as reg
use tests.control.fixtures

const DEFAULT_CYCLES = 8

type CountRow = {n: Int}
type IntegrityRow = {integrity_check: Str}
type SoakStats = {
  digest: Int,
  checks: Int,
  expiries: Int,
  restarts: Int,
}

type SimCycle = {
  digest: Int,
  impaired: Bool,
  relay_kind_changes: Int,
  relay_counter_resets: Int,
}

proc configured_cycles() -> Result[Int, Error] {
  let cycles = env.int(name: "XNET_SOAK_CYCLES", fallback: DEFAULT_CYCLES)?
  if cycles < 1 { return Err(xerr.XnetError.Invalid("XNET_SOAK_CYCLES must be at least 1")) }
  Ok(cycles)
}

pure min_int(left: Int, right: Int) -> Int {
  if left < right { left } else { right }
}

pure max_int(left: Int, right: Int) -> Int {
  if left > right { left } else { right }
}

pure mix_digest(digest: Int, value: Int) -> Int {
  let next = (digest * 131 + value) % 2147483647
  if next < 0 { next + 2147483647 } else { next }
}

pure peer_of_device(device: ctl.Device, expires_ms: Int) -> ctl.Peer {
  ctl.Peer(
    device: device.device, control_key: device.control_key, wg_key: device.wg_key,
    binding: device.binding, v4: device.v4, v6: device.v6, endpoints: [],
    expires_ms:,
  )
}

pure device_of_material(name: Str, v4: Str, v6: Str, material: fixtures.Material) -> ctl.Device {
  ctl.Device(
    device: name, control_key: material.control_key, wg_key: material.wg_key,
    binding: material.binding, v4:, v6:, active: true, revoked_at_ms: null,
  )
}

pure nonce_for(cycle: Int, serial: Int) -> Bytes {
  let values = collect {
    for index in range(relay.NONCE_BYTES) {
      yield (cycle * 31 + serial * 17 + index * 7) % 256
    }
  }
  bytes.from_ints(values) ?? bytes.zero(relay.NONCE_BYTES)?
}

proc count_rows(db: SqliteDb, table: Str) -> Result[Int, Error] {
  let rows = sqlite.rows(db, f"SELECT COUNT(*) AS n FROM {table}")?.require(List[CountRow])?
  Ok(rows[0].n)
}

proc require_zone(db: SqliteDb) -> Result[dnsx.Zone, Error] {
  let found = reg.get_zone(db)?
  guard let zone = found else { return Err(xerr.XnetError.Invalid("missing stored mesh zone")) }
  Ok(zone)
}

proc issue_fixture(db: SqliteDb, which: Str, issued_ms: Int, expires_ms: Int) -> Result[Unit, Error] {
  let entry = fixtures.invite(which)
  let _ = ctrl.issue_invitation(
    db, which, issued_ms, expires_ms - issued_ms, entry.nonce, fixtures.anchor(),
  )?
  Ok(())
}

proc enroll_fixture(
  db: SqliteDb,
  which: Str,
  now_ms: Int,
  lease_expires_ms: Int,
) -> Result[ctrl.Enrolled, Error] {
  let entry = fixtures.invite(which)
  let material = fixtures.material(entry.vector)?
  ctrl.enroll(
    db, which, entry.device, material.control_key, material.wg_key, material.binding,
    fixtures.proof(which)?, now_ms, lease_expires_ms,
  )
}

proc remove_db(path: Path) -> Result[Unit, Error] {
  path.remove()?
  fp"{path}-wal".remove()?
  fp"{path}-shm".remove()?
  Ok(())
}

pure active_device_names(entries: List[reg.DeviceLease], now_ms: Int) -> List[Str] {
  let names = [entry.device.device for entry in entries if entry.device.active and entry.device.revoked_at_ms == null and now_ms < entry.lease.expires_ms]
  names |> sort()
}

pure peer_names(peers: List[ctl.Peer]) -> List[Str] {
  let names = [peer.device for peer in peers]
  names |> sort()
}

pure names_text(names: List[Str]) -> Str {
  names |> join(",")
}

pure lookup_v4(name: Str, devices: List[pol.DeviceAddress]) -> Str {
  var found = ""
  for entry in devices {
    if entry.device == name { found = entry.v4 }
  }
  found
}

proc device_addresses(db: SqliteDb, now_ms: Int) -> Result[List[pol.DeviceAddress], Error] {
  let entries = reg.device_leases(db)?
  var out: List[pol.DeviceAddress] = []
  for entry in entries {
    let live = entry.device.active and entry.device.revoked_at_ms == null and now_ms < entry.lease.expires_ms
    out = [@out, pol.DeviceAddress(
      device: entry.device.device, v4: entry.device.v4, v6: entry.device.v6, active: live,
    )]
  }
  Ok(out)
}

proc check_map_against_registry(
  db: SqliteDb,
  self_name: Str,
  held: ctl.PeerMap,
  now_ms: Int,
) -> Result[Unit, Error] {
  let entries = reg.device_leases(db)?
  let expected_names = active_device_names(entries, now_ms)
  var expected_peers: List[Str] = []
  for name in expected_names {
    if name != self_name { expected_peers = [@expected_peers, name] }
  }
  let live_names = peer_names(ctl.active_peers(held, now_ms))
  assert live_names == expected_peers, f"map active peers differ from registry at {now_ms}: map={names_text(live_names)} registry={names_text(expected_peers)}"
  var self_device: ctl.Device? = null
  var self_lease = 0
  for entry in entries {
    if entry.device.device == self_name {
      self_device = entry.device
      self_lease = entry.lease.expires_ms
    }
  }
  guard let current_self = self_device else {
    return Err(xerr.XnetError.Invalid(f"missing self device {self_name}"))
  }
  assert held.self.control_key == current_self.control_key
  assert held.self.wg_key == current_self.wg_key
  assert held.self.binding == current_self.binding
  assert held.self.v4 == current_self.v4 and held.self.v6 == current_self.v6
  assert held.expires_ms <= self_lease
  assert held.self.expires_ms == held.expires_ms
  assert held.peers.len() <= ctl.MAX_PEERS
  assert held.retired_control.len() <= ctl.MAX_PEERS * 4
  assert held.retired_wg.len() <= ctl.MAX_PEERS * 4
  for entry in entries {
    if entry.device.device == self_name { continue }
    let live = entry.device.active and entry.device.revoked_at_ms == null and now_ms < entry.lease.expires_ms
    if live {
      guard let peer = held.peers.get(entry.device.device) else {
        return Err(xerr.XnetError.Invalid(f"map is missing live peer {entry.device.device}"))
      }
      assert peer.control_key == entry.device.control_key and peer.wg_key == entry.device.wg_key
      assert peer.v4 == entry.device.v4 and peer.v6 == entry.device.v6
      assert peer.expires_ms <= held.expires_ms and peer.expires_ms <= entry.lease.expires_ms
      assert !(entry.device.control_key.hex() in held.retired_control)
      assert !(entry.device.wg_key.hex() in held.retired_wg)
    }
  }
  Ok(())
}

proc check_acl_rules(devices: List[pol.DeviceAddress]) -> Result[Int, Error] {
  var alpha_addr = ""
  var alpha_live = false
  var beta_addr = ""
  var beta_live = false
  var gamma_addr = ""
  var gamma_live = false
  var inactive_name = ""
  var inactive_addr = ""
  for entry in devices {
    if entry.device == "alpha" {
      alpha_addr = entry.v4
      alpha_live = entry.active
    } else if entry.device == "beta" {
      beta_addr = entry.v4
      beta_live = entry.active
    } else if entry.device == "gamma" {
      gamma_addr = entry.v4
      gamma_live = entry.active
    }
    if !entry.active and inactive_name == "" {
      inactive_name = entry.device
      inactive_addr = entry.v4
    }
  }
  let narrow = pol.Policy(rules: [
    pol.Rule(
      id: "allow-alpha-beta-web", sources: ["alpha"], destinations: ["beta"],
      protocol: .Tcp, ports: [pol.PortRange(first: 80, last: 80)], action: .Accept,
    ),
  ])
  pol.validate_policy(narrow)?
  let open = pol.Policy(rules: [
    pol.Rule(
      id: "allow-all", sources: ["*"], destinations: ["*"], protocol: .All,
      ports: [], action: .Accept,
    ),
  ])
  pol.validate_policy(open)?
  let empty = pol.Policy(rules: [])
  pol.validate_policy(empty)?
  var checks = 0
  assert pol.evaluate(empty, pol.Request(
    peer: "alpha", src_addr: alpha_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 80,
  ), devices)? == .Deny
  checks += 1
  if alpha_live and beta_live {
    assert pol.evaluate(narrow, pol.Request(
      peer: "alpha", src_addr: alpha_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 80,
    ), devices)? == .Accept
    assert pol.evaluate(narrow, pol.Request(
      peer: "alpha", src_addr: alpha_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 443,
    ), devices)? == .Deny
    assert pol.evaluate(narrow, pol.Request(
      peer: "beta", src_addr: beta_addr, dst_addr: alpha_addr, protocol: .Tcp, dst_port: 80,
    ), devices)? == .Deny
    assert pol.evaluate(open, pol.Request(
      peer: "alpha", src_addr: beta_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 80,
    ), devices) is Err(_)
    checks += 4
  }
  if alpha_live and gamma_live {
    assert pol.evaluate(open, pol.Request(
      peer: "gamma", src_addr: gamma_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 80,
    ), devices)? == .Accept
    checks += 1
  }
  if inactive_name != "" and inactive_addr != "" and beta_live {
    let request = pol.Request(
      peer: inactive_name, src_addr: inactive_addr, dst_addr: beta_addr, protocol: .Tcp, dst_port: 80,
    )
    assert pol.evaluate(open, request, devices) is Err(_)
    var mutated: List[pol.DeviceAddress] = []
    for entry in devices {
      if entry.device == inactive_name {
        mutated = [@mutated, pol.DeviceAddress(device: entry.device, v4: entry.v4, v6: entry.v6, active: true)]
      } else {
        mutated = [@mutated, entry]
      }
    }
    assert pol.evaluate(open, request, mutated)? == .Accept
    checks += 2
  }
  Ok(checks)
}

proc check_dns_and_routes(devices: List[pol.DeviceAddress]) -> Result[Int, Error] {
  var records: List[dnsx.DnsRecord] = []
  var routes: List[rtx.Route] = []
  var active_names: List[Str] = []
  var addresses: List[Str] = []
  var inactive_names: List[Str] = []
  var inactive_seen: Map[Bool] = {}
  for entry in devices {
    addresses = [@addresses, entry.v4, entry.v6]
    if entry.active {
      active_names = [@active_names, entry.device]
      records = [
        @records,
        dnsx.DnsRecord(name: f"{entry.device}.mesh.xnet", kind: .A, value: entry.v4, ttl_s: 30),
        dnsx.DnsRecord(name: f"{entry.device}.mesh.xnet", kind: .Aaaa, value: entry.v6, ttl_s: 30),
      ]
      if entry.device == "beta" {
        routes = [@routes, rtx.Route(prefix: "10.20.0.0/16", device: "beta")]
      } else if entry.device == "gamma" {
        routes = [@routes, rtx.Route(prefix: "10.21.0.0/16", device: "gamma")]
      } else if entry.device == "alpha" {
        routes = [@routes, rtx.Route(prefix: "10.30.0.0/16", device: "alpha")]
      }
    } else if !(entry.device in inactive_seen) {
      inactive_seen[entry.device] = true
      inactive_names = [@inactive_names, entry.device]
    }
  }
  let zone = dnsx.Zone(name: "mesh.xnet", records:)
  let checked_zone = dnsx.validate_zone(zone)?
  let split = [
    dnsx.SplitRule(suffix: "corp.example", servers: [
      dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    ]),
  ]
  dnsx.validate_split(split, checked_zone)?
  var checks = 0
  for name in active_names {
    assert dnsx.lookup(checked_zone, f"{name}.mesh.xnet", .A)?.len() == 1
    assert dnsx.lookup(checked_zone, f"{name}.MESH.XNET.", .A)?[0].value == lookup_v4(name, devices)
    checks += 2
  }
  for name in inactive_names {
    assert dnsx.lookup(checked_zone, f"{name}.mesh.xnet", .A)?.is_empty() == true
    checks += 1
  }
  assert dnsx.scope(checked_zone, split, "ALPHA.mesh.xnet.")? is .MeshZone
  assert dnsx.scope(checked_zone, split, "corp.example")? is .SplitServers(_)
  assert dnsx.scope(checked_zone, split, "example.com")? is .System
  assert dnsx.scope(checked_zone, split, "bad..name") is Err(_)
  checks += 4
  let overlapping = [
    dnsx.SplitRule(suffix: "mesh.xnet", servers: [
      dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
    ]),
  ]
  assert dnsx.validate_split(overlapping, checked_zone) is Err(_)
  checks += 1
  rtx.validate_routes(routes, addresses, active_names)?
  checks += 1
  if inactive_names.len() > 0 {
    let inactive = inactive_names[0]
    assert rtx.validate_routes(
      [rtx.Route(prefix: "10.21.0.0/16", device: inactive)], addresses, active_names,
    ) is Err(_)
    assert rtx.validate_routes(
      [rtx.Route(prefix: "10.21.0.0/16", device: inactive)], addresses,
      [@active_names, inactive],
    ) is Ok(_)
    checks += 2
  }
  assert rtx.validate_routes([rtx.Route(prefix: "0.0.0.0/0", device: "beta")], addresses, active_names) is Err(_)
  assert rtx.validate_routes([
    rtx.Route(prefix: "10.20.0.0/16", device: "beta"),
    rtx.Route(prefix: "10.20.5.0/24", device: "beta"),
  ], addresses, active_names) is Err(_)
  assert rtx.validate_routes([rtx.Route(prefix: "100.64.0.0/16", device: "beta")], addresses, active_names) is Err(_)
  checks += 3
  Ok(checks)
}

pure mesh_zone_records(devices: List[pol.DeviceAddress]) -> List[dnsx.DnsRecord] {
  let records = collect {
    for entry in devices {
      if entry.active {
        yield dnsx.DnsRecord(name: f"{entry.device}.mesh.xnet", kind: .A, value: entry.v4, ttl_s: 30)
        yield dnsx.DnsRecord(name: f"{entry.device}.mesh.xnet", kind: .Aaaa, value: entry.v6, ttl_s: 30)
      }
    }
  }
  records
}

proc check_relay_table_cycle(cycle: Int, now_ms: Int) -> Result[Int, Error] {
  let key = bytes.from_ints([7 for _ in range(32)]) ?? bytes.zero(32)?
  let ep_a = sim.endpoint_v4("192.0.2.10", 51820)
  let ep_b = sim.endpoint_v4("192.0.2.11", 51820)
  let token_a = relay.issue_grant(
    key, "relay-a", "alpha", nonce_for(cycle, 1), now_ms, now_ms + 10000,
  )?
  let token_b = relay.issue_grant(
    key, "relay-a", "beta", nonce_for(cycle, 2), now_ms, now_ms + 10000,
  )?
  var table = relay.bind(relay.empty_table(), key, "relay-a", token_a, ep_a, 1000, now_ms)?
  table = relay.bind(table, key, "relay-a", token_b, ep_b, 1000, now_ms)?
  assert table.bindings.len() == 2 and table.nonces.len() == 2
  assert relay.bind(table, key, "relay-a", token_a, ep_a, 1000, now_ms) is Err(_)
  let payload = bytes.zero(64) ?? bytes.from_text("")
  assert relay.route(table, "alpha", "beta", payload, now_ms + 999) is Ok(_)
  assert relay.route(table, "alpha", "beta", payload, now_ms + 1000) is Err(_)
  assert relay.route(table, "gamma", "beta", payload, now_ms) is Err(_)
  assert relay.route(table, "alpha", "beta", bytes.zero(wire.RELAY_BYTES + 1)?, now_ms) is Err(_)
  let fresh_quota = relay.quota(1000, 1000, now_ms)?
  let charged = relay.charge(fresh_quota, 100, now_ms)?
  assert charged.available == 900
  assert relay.charge(charged, 950, now_ms) is Err(_)
  assert relay.charge(charged, 10, now_ms - 1) is Err(_)
  let emptied = relay.charge(charged, 900, now_ms)?
  assert emptied.available == 0
  let expired_token = relay.issue_grant(
    key, "relay-a", "gamma", nonce_for(cycle, 3), now_ms - 100, now_ms - 50,
  )?
  assert relay.bind(relay.empty_table(), key, "relay-a", expired_token, ep_a, 1000, now_ms) is Err(_)
  assert relay.bind(
    relay.empty_table(), key, "relay-a", token_b, ep_a, relay.MAX_BINDING_MS + 1, now_ms,
  ) is Err(_)
  Ok(18 + table.bindings.len() + table.nonces.len())
}

pure contract_seed(cycle: Int) -> Int {
  (20261227 + cycle * 97) % 2147483647
}

proc contract_lifecycle_cycle(cycle: Int) -> Result[Int, Error] {
  let base = cycle * 1000000
  let seed = contract_seed(cycle)
  let inv1 = fixtures.invitation("inv-1", base, base + 50000)
  let inv2 = fixtures.invitation("inv-2", base, base + 50000)
  let inv3 = fixtures.invitation("inv-3", base, base + 50000)
  let inv4 = fixtures.invitation("inv-4", base, base + 50000)
  let inv8 = fixtures.invitation("inv-8", base, base + 50000)
  let m_a = fixtures.material("alpha")?
  let m_b = fixtures.material("beta")?
  let m_g = fixtures.material("gamma")?
  let m_gh = fixtures.material("ghost")?
  let m_ar = fixtures.material("alpha-rotated")?
  let m_br = fixtures.material("beta-rotated")?
  let m_gr = fixtures.material("gamma-rotated")?
  let a_dev = device_of_material("alpha", "100.64.0.1", "fd00::1", m_a)
  let b_dev = device_of_material("beta", "100.64.0.2", "fd00::2", m_b)
  let g_dev = device_of_material("gamma", "100.64.0.3", "fd00::3", m_g)
  let gh_dev = device_of_material("ghost", "100.64.0.4", "fd00::4", m_gh)
  let ea = ctl.enroll(inv1, a_dev, fixtures.proof("inv-1")?, base + 10)?
  let eb = ctl.enroll(inv2, b_dev, fixtures.proof("inv-2")?, base + 10)?
  let eg = ctl.enroll(inv3, g_dev, fixtures.proof("inv-3")?, base + 10)?
  let _ = ctl.enroll(inv4, gh_dev, fixtures.proof("inv-4")?, base + 10)?
  assert ea.invitation.used_by == "alpha" and eb.invitation.used_by == "beta"
  assert eg.invitation.used_by == "gamma"
  assert ctl.enroll(inv1, a_dev, fixtures.proof("inv-1")?, base + 50000) is Err(_)
  let lease_end = base + 40000
  let snap1 = ctl.Snapshot(
    generation: 1, issued_ms: base + 10, expires_ms: lease_end,
    self: peer_of_device(ea.device, lease_end),
    peers: [
      peer_of_device(eb.device, lease_end),
      peer_of_device(eg.device, lease_end),
      peer_of_device(gh_dev, base + 300),
    ],
    continuity: [],
  )
  let map1 = ctl.apply(null, .Full(snap1), base + 10)?
  assert map1.generation == 1
  assert peer_names(ctl.active_peers(map1, base + 10)) == ["beta", "gamma", "ghost"]
  assert peer_names(ctl.active_peers(map1, base + 299)) == ["beta", "gamma", "ghost"]
  assert peer_names(ctl.active_peers(map1, base + 300)) == ["beta", "gamma"]
  assert ctl.self_live(map1, base + 10) and ctl.map_live(map1, base + 10)

  let proof_a = fixtures.rotation("alpha-1")?
  let rot_a = ctl.rotate(ea.device, m_ar.control_key, m_ar.wg_key, m_ar.binding, proof_a, base + 100)?
  assert rot_a.device.wg_key == m_ar.wg_key and rot_a.retired_wg_key == m_a.wg_key
  let alpha_rot_peer = peer_of_device(rot_a.device, lease_end)
  let snap2 = ctl.Snapshot(
    generation: 2, issued_ms: base + 100, expires_ms: lease_end,
    self: alpha_rot_peer,
    peers: [
      peer_of_device(eb.device, lease_end),
      peer_of_device(eg.device, lease_end),
      peer_of_device(gh_dev, base + 300),
    ],
    continuity: [ctl.PeerUpdate(peer: alpha_rot_peer, continuity: proof_a)],
  )
  let map2 = ctl.apply(map1, .Full(snap2), base + 100)?
  assert map2.generation == 2 and map2.self.wg_key == m_ar.wg_key
  assert m_a.control_key.hex() in map2.retired_control and m_a.wg_key.hex() in map2.retired_wg
  assert !(m_ar.control_key.hex() in map2.retired_control)
  assert ctl.apply(map2, .Full(snap1), base + 100) is Err(_)
  let revert_alpha = peer_of_device(a_dev, lease_end)
  assert ctl.apply(map2, .Full(ctl.Snapshot(
    generation: 2, issued_ms: base + 100, expires_ms: lease_end,
    self: revert_alpha,
    peers: snap2.peers,
    continuity: [ctl.PeerUpdate(peer: revert_alpha, continuity: proof_a)],
  )), base + 100) is Err(_)

  let proof_b = fixtures.rotation("beta-1")?
  let rot_b = ctl.rotate(eb.device, m_br.control_key, m_br.wg_key, m_br.binding, proof_b, base + 110)?
  let beta_rot_peer = peer_of_device(rot_b.device, lease_end)
  let delta3 = ctl.Delta(
    generation: 3, base: 2, issued_ms: base + 110, expires_ms: lease_end,
    added: [], removed: [],
    changed: [ctl.PeerUpdate(peer: beta_rot_peer, continuity: proof_b)],
  )
  let map3 = ctl.apply(map2, .Incremental(delta3), base + 110)?
  assert map3.generation == 3
  assert map3.peers.get("beta")?.wg_key == m_br.wg_key
  assert m_b.control_key.hex() in map3.retired_control and m_b.wg_key.hex() in map3.retired_wg
  assert ctl.apply(map3, .Incremental(ctl.Delta(
    generation: 4, base: 3, issued_ms: base + 110, expires_ms: lease_end,
    added: [], removed: [],
    changed: [ctl.PeerUpdate(peer: peer_of_device(eb.device, lease_end), continuity: proof_b)],
  )), base + 110) is Err(_)

  let revoked_gamma = ctl.revoke(eg.device, base + 120)
  assert !revoked_gamma.active and revoked_gamma.revoked_at_ms == base + 120
  assert ctl.rotate(revoked_gamma, m_gr.control_key, m_gr.wg_key, m_gr.binding, proof_a, base + 120) is Err(_)
  let delta4 = ctl.Delta(
    generation: 4, base: 3, issued_ms: base + 120, expires_ms: lease_end,
    added: [], removed: ["gamma"], changed: [],
  )
  let map4 = ctl.apply(map3, .Incremental(delta4), base + 120)?
  assert map4.generation == 4 and !("gamma" in map4.peers)
  assert m_g.control_key.hex() in map4.retired_control and m_g.wg_key.hex() in map4.retired_wg
  let old_gamma_peer = peer_of_device(g_dev, lease_end)
  assert ctl.apply(map4, .Incremental(ctl.Delta(
    generation: 5, base: 4, issued_ms: base + 120, expires_ms: lease_end,
    added: [old_gamma_peer], removed: [], changed: [],
  )), base + 120) is Err(_)

  let m_gr_device = device_of_material("gamma", "100.64.0.5", "fd00::5", m_gr)
  let eg2 = ctl.enroll(inv8, m_gr_device, fixtures.proof("inv-8")?, base + 130)?
  let gamma_rot_peer = peer_of_device(eg2.device, lease_end)
  let delta5 = ctl.Delta(
    generation: 5, base: 4, issued_ms: base + 130, expires_ms: lease_end,
    added: [gamma_rot_peer], removed: [], changed: [],
  )
  let map5 = ctl.apply(map4, .Incremental(delta5), base + 130)?
  assert map5.generation == 5 and map5.peers.get("gamma")?.wg_key == m_gr.wg_key
  assert !(m_gr.control_key.hex() in map5.retired_control)
  assert ctl.rotate(revoked_gamma, m_gr.control_key, m_gr.wg_key, m_gr.binding, proof_a, base + 131) is Err(_)

  let delta6 = ctl.Delta(
    generation: 6, base: 5, issued_ms: base + 300, expires_ms: lease_end,
    added: [], removed: ["ghost"], changed: [],
  )
  let map6 = ctl.apply(map5, .Incremental(delta6), base + 300)?
  assert map6.generation == 6 and !("ghost" in map6.peers)
  assert m_gh.wg_key.hex() in map6.retired_wg
  assert peer_names(ctl.active_peers(map6, base + 299)) == ["beta", "gamma"]
  let delta7 = ctl.Delta(
    generation: 7, base: 6, issued_ms: base + 400, expires_ms: base + 900,
    added: [], removed: [], changed: [],
  )
  let map7 = ctl.apply(map6, .Incremental(delta7), base + 400)?
  assert map7.generation == 7 and map7.expires_ms == base + 900
  assert ctl.map_live(map7, base + 899) and ctl.self_live(map7, base + 899)
  assert ctl.map_live(map7, base + 900) == false
  assert ctl.self_live(map7, base + 900) == false
  assert ctl.active_peers(map7, base + 900).is_empty()
  let observed = ctl.observe(map7, base + 5000)
  assert observed.high_water_ms == base + 5000
  assert ctl.active_peers(observed, 0).is_empty()
  assert ctl.map_live(observed, 0) == false
  assert ctl.apply(map7, .Full(snap1), base + 400) is Err(_)
  assert ctl.apply(map7, .Incremental(ctl.Delta(
    generation: map7.generation + 2, base: map7.generation,
    issued_ms: base + 400, expires_ms: base + 900, added: [], removed: [], changed: [],
  )), base + 400) is Err(_)
  assert ctl.apply(map7, .Incremental(ctl.Delta(
    generation: map7.generation + 1, base: map7.generation,
    issued_ms: base + 400, expires_ms: base + 900,
    added: [old_gamma_peer], removed: [], changed: [],
  )), base + 400) is Err(_)
  assert ctl.apply(map7, .Incremental(ctl.Delta(
    generation: map7.generation + 1, base: map7.generation,
    issued_ms: base + 400, expires_ms: base + 900,
    added: [peer_of_device(gh_dev, base + 900)], removed: [], changed: [],
  )), base + 400) is Err(_)

  let devices: List[pol.DeviceAddress] = [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "gamma", v4: "100.64.0.5", v6: "fd00::5", active: true),
    pol.DeviceAddress(device: "ghost", v4: "100.64.0.4", v6: "fd00::4", active: false),
  ]
  let acl_checks = check_acl_rules(devices)?
  let dns_route_checks = check_dns_and_routes(devices)?
  let relay_checks = check_relay_table_cycle(cycle, base + 500)?
  let digest = mix_digest(
    mix_digest(
      mix_digest(
        mix_digest(seed, map7.generation * 7),
        map7.retired_control.len() * 17 + map7.retired_wg.len() * 19,
      ),
      relay_checks,
    ),
    acl_checks + dns_route_checks,
  )
  Ok(digest)
}

proc registry_lifecycle_cycle(cycle: Int, dir: Path) -> Result[Int, Error] {
  let base = cycle * 1000000
  let db_path = fp"{dir}/lifecycle-{cycle}.db"
  let crash_path = fp"{dir}/lifecycle-{cycle}.crash.db"
  remove_db(db_path)?
  remove_db(crash_path)?
  let lease_a = base + 40000
  let lease_b = base + 40000
  let lease_g = base + 5000
  var saved_gen = 0
  var digest = contract_seed(cycle)
  with db = reg.open(db_path)? {
    issue_fixture(db, "inv-1", base, base + 50000)?
    issue_fixture(db, "inv-2", base, base + 50000)?
    issue_fixture(db, "inv-3", base, base + 50000)?
    issue_fixture(db, "inv-8", base, base + 50000)?
    let _ = enroll_fixture(db, "inv-1", base + 10, lease_a)?
    let _ = enroll_fixture(db, "inv-2", base + 20, lease_b)?
    let _ = enroll_fixture(db, "inv-3", base + 30, lease_g)?
    let devices0 = device_addresses(db, base + 30)?
    assert check_acl_rules(devices0)? > 0
    assert check_dns_and_routes(devices0)? > 0

    let policy = pol.Policy(rules: [
      pol.Rule(
        id: "allow-alpha-beta-web", sources: ["alpha"], destinations: ["beta"],
        protocol: .Tcp, ports: [pol.PortRange(first: 80, last: 80)], action: .Accept,
      ),
    ])
    reg.set_policy(db, policy)?
    let stored_policy = reg.get_policy(db)?
    assert stored_policy.rules.len() == 1 and stored_policy.rules[0].id == "allow-alpha-beta-web"
    let zone0 = dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices0))
    reg.set_zone(db, zone0)?
    let split = [
      dnsx.SplitRule(suffix: "corp.example", servers: [
        dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
      ]),
    ]
    reg.replace_split_rules(db, split)?
    reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "beta"),
      rtx.Route(prefix: "10.21.0.0/16", device: "gamma"),
    ])?
    assert reg.list_routes(db)?.len() == 2

    let snap0 = ctrl.snapshot_for(db, "alpha", base + 30, lease_a, base + 30)?
    let map0 = ctl.apply(null, .Full(snap0), base + 30)?
    assert map0.generation == 3
    check_map_against_registry(db, "alpha", map0, base + 30)?

    let _ = ctrl.rotate(
      db, "alpha", fixtures.material("alpha-rotated")?.control_key,
      fixtures.material("alpha-rotated")?.wg_key, fixtures.material("alpha-rotated")?.binding,
      fixtures.rotation("alpha-1")?, base + 100,
    )?
    let upd1 = ctrl.update_for(db, "alpha", map0, base + 100, lease_a, base + 100)?
    guard let u1 = upd1 else { return Err(xerr.XnetError.Invalid("missing alpha rotation update")) }
    let map1 = ctl.apply(map0, u1, base + 100)?
    assert map1.generation == map0.generation + 1
    assert fixtures.material("alpha")?.control_key.hex() in map1.retired_control
    assert fixtures.material("alpha")?.wg_key.hex() in map1.retired_wg
    assert map1.self.wg_key == fixtures.material("alpha-rotated")?.wg_key
    check_map_against_registry(db, "alpha", map1, base + 100)?
    assert ctl.apply(map1, .Full(snap0), base + 100) is Err(_)

    let _ = ctrl.rotate(
      db, "beta", fixtures.material("beta-rotated")?.control_key,
      fixtures.material("beta-rotated")?.wg_key, fixtures.material("beta-rotated")?.binding,
      fixtures.rotation("beta-1")?, base + 110,
    )?
    let upd2 = ctrl.update_for(db, "alpha", map1, base + 110, lease_a, base + 110)?
    guard let u2 = upd2 else { return Err(xerr.XnetError.Invalid("missing beta rotation update")) }
    let map2 = ctl.apply(map1, u2, base + 110)?
    assert map2.peers.get("beta")?.wg_key == fixtures.material("beta-rotated")?.wg_key
    assert fixtures.material("beta")?.wg_key.hex() in map2.retired_wg
    check_map_against_registry(db, "alpha", map2, base + 110)?

    let prior_gamma = reg.get_device(db, "gamma")?
    guard let old_gamma = prior_gamma else {
      return Err(xerr.XnetError.Invalid("missing gamma before revocation"))
    }
    let _ = ctrl.revoke(db, "gamma", base + 120)?
    assert ctrl.snapshot_for(db, "gamma", base + 120, lease_a, base + 120) is Err(_)
    assert ctrl.rotate(
      db, "gamma", fixtures.material("gamma-rotated")?.control_key,
      fixtures.material("gamma-rotated")?.wg_key, fixtures.material("gamma-rotated")?.binding,
      fixtures.rotation("alpha-1")?, base + 120,
    ) is Err(_)
    assert ctrl.renew(db, "gamma", base + 120, lease_a) is Err(_)
    let devices1 = device_addresses(db, base + 120)?
    assert check_acl_rules(devices1)? > 0
    assert check_dns_and_routes(devices1)? > 0
    assert reg.route_config(db) is Err(_)
    reg.replace_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "beta")])?
    let zone1 = dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices1))
    reg.set_zone(db, zone1)?
    let upd3 = ctrl.update_for(db, "alpha", map2, base + 120, lease_a, base + 120)?
    guard let u3 = upd3 else { return Err(xerr.XnetError.Invalid("missing revoke update")) }
    let map3 = ctl.apply(map2, u3, base + 120)?
    assert !("gamma" in map3.peers)
    assert old_gamma.wg_key.hex() in map3.retired_wg
    check_map_against_registry(db, "alpha", map3, base + 120)?
    assert ctl.apply(map3, .Incremental(ctl.Delta(
      generation: map3.generation + 1, base: map3.generation,
      issued_ms: base + 120, expires_ms: lease_a,
      added: [peer_of_device(old_gamma, lease_a)], removed: [], changed: [],
    )), base + 120) is Err(_)

    let _ = enroll_fixture(db, "inv-8", base + 130, lease_g)?
    let upd4 = ctrl.update_for(db, "alpha", map3, base + 130, lease_a, base + 130)?
    guard let u4 = upd4 else { return Err(xerr.XnetError.Invalid("missing reenroll update")) }
    let map4 = ctl.apply(map3, u4, base + 130)?
    assert map4.peers.get("gamma")?.wg_key == fixtures.material("gamma-rotated")?.wg_key
    assert old_gamma.wg_key.hex() in map4.retired_wg
    assert old_gamma.control_key.hex() in map4.retired_control
    check_map_against_registry(db, "alpha", map4, base + 130)?
    let devices2 = device_addresses(db, base + 130)?
    reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "beta"),
      rtx.Route(prefix: "10.21.0.0/16", device: "gamma"),
    ])?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices2)))?
    check_map_against_registry(db, "alpha", map4, base + 130)?
    assert reg.list_routes(db)?.len() == 2
    assert require_zone(db)?.records.len() == 6

    let _ = ctrl.renew(db, "beta", base + 200, base + 70000)?
    let upd5 = ctrl.update_for(db, "alpha", map4, base + 200, lease_a, base + 200)?
    guard let u5 = upd5 else { return Err(xerr.XnetError.Invalid("missing beta renew update")) }
    var held = ctl.apply(map4, u5, base + 200)?
    check_map_against_registry(db, "alpha", held, base + 200)?

    let exp_now = base + 5000
    let active_entries = reg.active_devices(db, exp_now)?
    let active_names = active_device_names(active_entries, exp_now)
    assert active_names == ["alpha", "beta"]
    assert !(ctl.active_peers(held, exp_now) |> any { .device == "gamma" })
    assert ctrl.update_for(db, "alpha", held, exp_now, base + 9000, exp_now)? == null
    let devices3 = device_addresses(db, exp_now)?
    assert check_acl_rules(devices3)? > 0
    assert check_dns_and_routes(devices3)? > 0
    let _ = ctrl.renew(db, "beta", base + 5100, base + 70000)?
    let upd6 = ctrl.update_for(db, "alpha", held, base + 5100, base + 9000, base + 5100)?
    guard let u6 = upd6 else { return Err(xerr.XnetError.Invalid("missing expiry update")) }
    held = ctl.apply(held, u6, base + 5100)?
    assert !("gamma" in held.peers)
    assert fixtures.material("gamma-rotated")?.wg_key.hex() in held.retired_wg
    assert ctl.map_live(held, base + 9000) == false
    assert ctl.self_live(held, base + 9000) == false
    assert ctl.active_peers(held, base + 9000).is_empty()
    let observed = ctl.observe(held, base + 20000)
    assert observed.high_water_ms == base + 20000 and ctl.active_peers(observed, 0).is_empty()
    check_map_against_registry(db, "alpha", held, base + 5100)?
    reg.replace_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "beta")])?
    assert reg.list_routes(db)?.len() == 1
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices3)))?
    assert require_zone(db)?.records.len() == 4
    let _ = ctrl.renew(db, "alpha", base + 5200, base + 30000)?
    let upd7 = ctrl.update_for(db, "alpha", held, base + 5200, base + 30000, base + 5200)?
    guard let u7 = upd7 else { return Err(xerr.XnetError.Invalid("missing alpha recovery update")) }
    held = ctl.apply(held, u7, base + 5200)?
    assert ctl.map_live(held, base + 5300) and ctl.self_live(held, base + 5300)
    assert peer_names(ctl.active_peers(held, base + 5300)) == ["beta"]
    check_map_against_registry(db, "alpha", held, base + 5300)?

    let count_device = count_rows(db, "device")?
    let count_lease = count_rows(db, "lease")?
    let count_invitation = count_rows(db, "invitation")?
    let count_retired_key = count_rows(db, "retired_key")?
    let count_retired_control = count_rows(db, "retired_control")?
    let count_rotation_proof = count_rows(db, "rotation_proof")?
    let count_policy_rule = count_rows(db, "policy_rule")?
    let count_dns_record = count_rows(db, "dns_record")?
    let count_split_rule = count_rows(db, "split_rule")?
    let count_route = count_rows(db, "subnet_route")?
    assert count_device == 3 and count_lease == 3 and count_invitation == 4
    assert count_retired_key == 3 and count_retired_control == 3 and count_rotation_proof == 2
    assert count_policy_rule == 1 and count_dns_record == 4
    assert count_split_rule == 1 and count_route == 1
    assert count_device <= ctl.MAX_PEERS and count_policy_rule <= pol.MAX_RULES
    assert count_dns_record <= dnsx.MAX_RECORDS and count_split_rule <= dnsx.MAX_SPLIT
    assert count_route <= rtx.MAX_ROUTES
    saved_gen = reg.generation(db)?
    assert saved_gen == held.generation
    let integrity = sqlite.rows(db, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
    assert integrity.len() == 1 and integrity[0].integrity_check == "ok"
    let foreign = sqlite.rows(db, "PRAGMA foreign_key_check")?
    assert foreign.is_empty()
    assert reg.get_policy(db)?.rules.len() == 1
    assert require_zone(db)?.name == "mesh.xnet"
    assert reg.list_split_rules(db)?.len() == 1
    assert reg.list_routes(db)?.len() == 1
    digest = mix_digest(
      mix_digest(
        mix_digest(digest, saved_gen),
        count_retired_key * 17 + count_retired_control * 19 + count_dns_record * 23,
      ),
      held.retired_control.len() * 29 + held.retired_wg.len() * 31,
    )
  }
  with reopened = reg.open(db_path)? {
    assert reg.generation(reopened)? == saved_gen
    let integrity = sqlite.rows(reopened, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
    assert integrity.len() == 1 and integrity[0].integrity_check == "ok"
    let foreign = sqlite.rows(reopened, "PRAGMA foreign_key_check")?
    assert foreign.is_empty()
    assert count_rows(reopened, "device")? == 3
    assert count_rows(reopened, "retired_key")? == 3
    assert count_rows(reopened, "retired_control")? == 3
    assert reg.get_policy(reopened)?.rules.len() == 1
    assert require_zone(reopened)?.name == "mesh.xnet"
    assert reg.list_split_rules(reopened)?.len() == 1
    assert reg.list_routes(reopened)?.len() == 1
    let active = active_device_names(reg.device_leases(reopened)?, base + 5300)
    assert active == ["alpha", "beta"]
    assert ctrl.snapshot_for(reopened, "alpha", base + 5300, base + 30000, base + 5300) is Ok(_)
  }
  db_path.copy(to: crash_path)?
  with crashed = reg.open(crash_path)? {
    let integrity = sqlite.rows(crashed, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
    assert integrity.len() == 1 and integrity[0].integrity_check == "ok"
    assert reg.generation(crashed)? == saved_gen
    assert count_rows(crashed, "device")? == 3
    assert count_rows(crashed, "retired_key")? == 3
    digest = mix_digest(digest, reg.generation(crashed)? + count_rows(crashed, "lease")? * 7)
  }
  remove_db(crash_path)?
  Ok(digest)
}

proc registry_sustained_run(cycles: Int, dir: Path) -> Result[SoakStats, Error] {
  let db_path = fp"{dir}/sustained.db"
  let crash_path = fp"{dir}/sustained.crash.db"
  remove_db(db_path)?
  remove_db(crash_path)?
  var digest = 1
  var checks = 0
  var expiries = 0
  var restarts = 0
  var gamma_handled = false
  let gamma_expires = 1000 + (cycles * 100) / 2 + 50
  var now_ms = 1000
  var current_map: ctl.PeerMap? = null
  var old_snap: ctl.Snapshot? = null
  var old_gamma: ctl.Device? = null
  var last_generation = 0
  with db = reg.open(db_path)? {
    issue_fixture(db, "inv-1", 0, 50000)?
    issue_fixture(db, "inv-2", 0, 50000)?
    issue_fixture(db, "inv-3", 0, 50000)?
    let _ = enroll_fixture(db, "inv-1", 1000, 150000)?
    let _ = enroll_fixture(db, "inv-2", 1000, 80000000)?
    let _ = enroll_fixture(db, "inv-3", 1000, gamma_expires)?
    let devices0 = device_addresses(db, 1000)?
    reg.set_policy(db, pol.Policy(rules: [
      pol.Rule(
        id: "allow-alpha-beta-web", sources: ["alpha"], destinations: ["beta"],
        protocol: .Tcp, ports: [pol.PortRange(first: 80, last: 80)], action: .Accept,
      ),
    ]))?
    reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices0)))?
    reg.replace_split_rules(db, [
      dnsx.SplitRule(suffix: "corp.example", servers: [
        dnsx.Server(address: "192.0.2.53", port: 53, family: .V4),
      ]),
    ])?
    reg.replace_routes(db, [
      rtx.Route(prefix: "10.20.0.0/16", device: "beta"),
      rtx.Route(prefix: "10.21.0.0/16", device: "gamma"),
    ])?
    let snap0 = ctrl.snapshot_for(db, "alpha", 1000, 150000, 1000)?
    old_snap = snap0
    current_map = ctl.apply(null, .Full(snap0), 1000)?
    let prior_gamma = reg.get_device(db, "gamma")?
    guard let gamma_device = prior_gamma else {
      return Err(xerr.XnetError.Invalid("missing sustained gamma"))
    }
    old_gamma = gamma_device
    last_generation = reg.generation(db)?
  }
  var start = 0
  let stride = 64
  while start < cycles {
    let stop = min_int(cycles, start + stride)
    with db = reg.open(db_path)? {
      for index in range(start, stop) {
        now_ms = 1000 + index * 100
        guard let prior_map = current_map else {
          return Err(xerr.XnetError.Invalid("missing sustained node map"))
        }
        var held = prior_map
        let expiring = now_ms >= gamma_expires
        if expiring and !gamma_handled {
          let devices_now = device_addresses(db, now_ms)?
          reg.replace_routes(db, [rtx.Route(prefix: "10.20.0.0/16", device: "beta")])?
          reg.set_zone(db, dnsx.Zone(name: "mesh.xnet", records: mesh_zone_records(devices_now)))?
          gamma_handled = true
          expiries += 1
          checks += 4
        }
        let _ = ctrl.renew(db, "alpha", now_ms, now_ms + 50000)?
        let upd = ctrl.update_for(db, "alpha", held, now_ms, now_ms + 50000, now_ms)?
        guard let update = upd else {
          return Err(xerr.XnetError.Invalid(f"missing sustained update at {now_ms}"))
        }
        let before_gen = held.generation
        held = ctl.apply(held, update, now_ms)?
        assert held.generation > before_gen
        assert held.generation == reg.generation(db)?
        current_map = held
        check_map_against_registry(db, "alpha", held, now_ms)?
        checks += 1
        if expiring {
          assert !("gamma" in held.peers)
          guard let removed = old_gamma else {
            return Err(xerr.XnetError.Invalid("missing old gamma record"))
          }
          assert removed.wg_key.hex() in held.retired_wg
          assert removed.control_key.hex() in held.retired_control
          assert ctrl.renew(db, "gamma", now_ms, now_ms + 50000) is Err(_)
          assert ctl.apply(held, .Incremental(ctl.Delta(
            generation: held.generation + 1, base: held.generation,
            issued_ms: now_ms, expires_ms: now_ms + 50000,
            added: [peer_of_device(removed, now_ms + 50000)], removed: [], changed: [],
          )), now_ms) is Err(_)
          checks += 4
        } else {
          assert "gamma" in held.peers
        }
        guard let stale = old_snap else {
          return Err(xerr.XnetError.Invalid("missing sustained stale snapshot"))
        }
        assert ctl.apply(held, .Full(stale), now_ms) is Err(_)
        assert ctl.apply(held, .Incremental(ctl.Delta(
          generation: held.generation + 2, base: held.generation,
          issued_ms: now_ms, expires_ms: now_ms + 50000,
          added: [], removed: [], changed: [],
        )), now_ms) is Err(_)
        checks += 2
        let observed = ctl.observe(held, now_ms + 50000)
        assert ctl.map_live(observed, now_ms + 50000) == false
        assert ctl.active_peers(observed, now_ms + 50000).is_empty()
        checks += 2
        let devices = device_addresses(db, now_ms)?
        let acl_checks = check_acl_rules(devices)?
        let route_checks = check_dns_and_routes(devices)?
        checks += acl_checks + route_checks
        let stored_policy = reg.get_policy(db)?
        pol.validate_policy(stored_policy)?
        let stored_zone = require_zone(db)?
        let checked_zone = dnsx.validate_zone(stored_zone)?
        dnsx.validate_split(reg.list_split_rules(db)?, checked_zone)?
        let stored_routes = reg.route_config(db)?
        let active_names = active_device_names(reg.device_leases(db)?, now_ms)
        rtx.validate_routes(stored_routes, lookup_addresses(devices), active_names)?
        checks += 4
        let device_count = count_rows(db, "device")?
        let lease_count = count_rows(db, "lease")?
        let retired_rows = count_rows(db, "retired_key")?
        assert device_count == 3 and lease_count == 3 and retired_rows == 0
        assert device_count <= ctl.MAX_PEERS
        assert held.peers.len() <= ctl.MAX_PEERS
        assert held.retired_control.len() <= ctl.MAX_PEERS * 4
        assert held.retired_wg.len() <= ctl.MAX_PEERS * 4
        checks += 7
        digest = mix_digest(
          mix_digest(
            digest,
            held.generation * 7 + active_names.len() * 13
              + held.retired_control.len() * 17 + held.retired_wg.len() * 19,
          ),
          checks,
        )
      }
    }
    restarts += 1
    with reopened = reg.open(db_path)? {
      let integrity = sqlite.rows(reopened, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
      assert integrity.len() == 1 and integrity[0].integrity_check == "ok"
      let foreign = sqlite.rows(reopened, "PRAGMA foreign_key_check")?
      assert foreign.is_empty()
      let generation = reg.generation(reopened)?
      assert generation >= last_generation
      last_generation = generation
      let active_names = active_device_names(reg.device_leases(reopened)?, now_ms)
      var expected_peers: List[Str] = []
      for name in active_names {
        if name != "alpha" { expected_peers = [@expected_peers, name] }
      }
      guard let current = current_map else {
        return Err(xerr.XnetError.Invalid("missing sustained map after reopen"))
      }
      assert peer_names(ctl.active_peers(current, now_ms)) == expected_peers
      checks += 5
      digest = mix_digest(digest, generation + restarts * 37)
    }
    remove_db(crash_path)?
    db_path.copy(to: crash_path)?
    with crashed = reg.open(crash_path)? {
      assert reg.generation(crashed)? == last_generation
      assert count_rows(crashed, "device")? == 3
      checks += 2
    }
    remove_db(crash_path)?
    start = stop
  }
  Ok(SoakStats(digest:, checks:, expiries:, restarts:))
}

pure lookup_addresses(devices: List[pol.DeviceAddress]) -> List[Str] {
  let addresses = collect {
    for entry in devices {
      yield entry.v4
      yield entry.v6
    }
  }
  addresses
}

proc sim_cycle(cycle: Int) -> Result[SimCycle, Error] {
  let seed = 20261227 + cycle
  var cfg = sim.default_scenario(seed)
  let beta_endpoint = sim.endpoint_v4("192.0.2.2", 51820)
  let gamma_endpoint = sim.endpoint_v4("192.0.2.3", 51820)
  let ghost_endpoint = sim.endpoint_v4("192.0.2.4", 51820)
  cfg.peers = [
    sim.peer("beta", beta_endpoint, .Open),
    sim.peer("gamma", gamma_endpoint, .Symmetric),
    sim.peer("ghost", ghost_endpoint, .Open),
  ]
  let profile = cycle % 4
  var link = sim.link(latency_ms: 10)
  if profile == 1 {
    link = sim.link(
      latency_ms: 20, jitter_ms: 4, loss_ppm: 100000, dup_ppm: 50000,
      reorder_ppm: 80000, reorder_extra_ms: 15, bandwidth_bps: 200000,
    )
  } else if profile == 2 {
    link = sim.link(
      latency_ms: 15, jitter_ms: 2, loss_ppm: 200000, dup_ppm: 100000,
      reorder_ppm: 120000, reorder_extra_ms: 20, bandwidth_bps: 80000,
    )
  } else if profile == 3 {
    link = sim.link(
      latency_ms: 5, jitter_ms: 2, loss_ppm: 50000, dup_ppm: 20000,
      reorder_ppm: 40000, reorder_extra_ms: 10, bandwidth_bps: 1000000,
    )
  }
  cfg.links = [
    sim.pair(cfg.local, "beta", link),
    sim.pair(cfg.local, "gamma", link),
    sim.pair(cfg.local, "ghost", link),
  ]
  cfg.probe_interval_ms = 100
  cfg.probe_timeout_ms = 150
  cfg.probe_stop_ms = 900
  cfg.relay_outage = sim.window(150, 300)
  cfg.controller_outages = [sim.window(120, 200)]
  let m_a = fixtures.material("alpha")?
  let m_b = fixtures.material("beta")?
  let m_g = fixtures.material("gamma")?
  let m_gh = fixtures.material("ghost")?
  let m_br = fixtures.material("beta-rotated")?
  let m_gr = fixtures.material("gamma-rotated")?
  let a_dev = device_of_material("alpha", "100.64.0.1", "fd00::1", m_a)
  let b_dev = device_of_material("beta", "100.64.0.2", "fd00::2", m_b)
  let g_dev = device_of_material("gamma", "100.64.0.3", "fd00::3", m_g)
  let gh_dev = device_of_material("ghost", "100.64.0.4", "fd00::4", m_gh)
  let snap1 = ctl.Snapshot(
    generation: 1, issued_ms: 0, expires_ms: 900,
    self: peer_of_device(a_dev, 900),
    peers: [
      peer_of_device(b_dev, 900),
      peer_of_device(g_dev, 900),
      peer_of_device(gh_dev, 400),
    ],
    continuity: [],
  )
  let map1 = ctl.apply(null, .Full(snap1), 0)?
  cfg.initial_map = map1
  let br_dev = device_of_material("beta", "100.64.0.2", "fd00::2", m_br)
  let beta_rot_peer = peer_of_device(br_dev, 900)
  let delta2 = ctl.Delta(
    generation: 2, base: 1, issued_ms: 220, expires_ms: 900,
    added: [], removed: [],
    changed: [ctl.PeerUpdate(peer: beta_rot_peer, continuity: fixtures.rotation("beta-1")?)],
  )
  let delta3 = ctl.Delta(
    generation: 3, base: 2, issued_ms: 280, expires_ms: 900,
    added: [], removed: ["gamma"], changed: [],
  )
  let gr_dev = device_of_material("gamma", "100.64.0.5", "fd00::5", m_gr)
  let gamma_rot_peer = peer_of_device(gr_dev, 900)
  let delta4 = ctl.Delta(
    generation: 4, base: 3, issued_ms: 340, expires_ms: 900,
    added: [gamma_rot_peer], removed: [], changed: [],
  )
  cfg.updates = [
    sim.ScheduledUpdate(at_ms: 150, update: .Incremental(delta2)),
    sim.ScheduledUpdate(at_ms: 230, update: .Incremental(delta2)),
    sim.ScheduledUpdate(at_ms: 290, update: .Incremental(delta3)),
    sim.ScheduledUpdate(at_ms: 350, update: .Incremental(delta4)),
  ]
  let migrated1 = ctl.Endpoint(address: "198.51.100.1", port: 40000, family: id.V4)
  let migrated2 = ctl.Endpoint(address: "198.51.100.2", port: 40001, family: id.V4)
  let migrated3 = ctl.Endpoint(address: "198.51.100.3", port: 40002, family: id.V4)
  cfg.migrations = [
    sim.MigratePlan(at_ms: 450, peer: "beta", endpoint: migrated1),
    sim.MigratePlan(at_ms: 500, peer: "gamma", endpoint: migrated2),
    sim.MigratePlan(at_ms: 700, peer: "beta", endpoint: migrated3),
  ]
  let injected1 = ctl.Endpoint(address: "203.0.113.9", port: 12345, family: id.V4)
  let injected2 = ctl.Endpoint(address: "203.0.113.10", port: 12345, family: id.V4)
  cfg.injections = [
    sim.InjectionPlan(at_ms: 420, endpoint: injected1),
    sim.InjectionPlan(at_ms: 610, endpoint: injected2),
  ]
  var state = sim.run_to(cfg, 50)
  let b1 = sim.bind_relay(state, "self", sim.endpoint_v4("192.0.2.1", 51820), 300)
  assert b1.ok
  state = b1.sim
  let b2 = sim.bind_relay(state, "gamma", sim.endpoint_v4("192.0.2.3", 51821), 300)
  assert b2.ok
  state = b2.sim
  let send1 = sim.relay_send(state, "self", "gamma", 64)
  assert send1.outcome == .Delivered
  state = send1.sim
  state = sim.advance(state, 180)
  assert props.expiry_violations(state).is_empty()
  let send_mid = sim.relay_send(state, "self", "gamma", 64)
  assert send_mid.outcome == .Unavailable
  state = send_mid.sim
  state = sim.advance(state, 320)
  let send2 = sim.relay_send(state, "self", "gamma", 64)
  assert send2.outcome == .Delivered
  state = send2.sim
  state = sim.advance(state, 360)
  let send_expired = sim.relay_send(state, "self", "gamma", 64)
  assert send_expired.outcome == .BindingDenied
  state = send_expired.sim
  let b3 = sim.bind_relay(state, "self", sim.endpoint_v4("192.0.2.1", 51822), 300)
  assert b3.ok
  state = b3.sim
  let b4 = sim.bind_relay(state, "gamma", sim.endpoint_v4("192.0.2.3", 51823), 300)
  assert b4.ok
  state = b4.sim
  let send3 = sim.relay_send(state, "self", "gamma", 64)
  assert send3.outcome == .Delivered
  state = send3.sim
  state = sim.advance(state, 420)
  assert props.expiry_violations(state).is_empty()
  state = sim.advance(state, 710)
  state = sim.advance(state, 900)
  let violations = props.path_violations(state.transitions)
  assert violations.is_empty(), f"cycle={cycle} path violation: {violations[0]}"
  assert props.expiry_violations(state).is_empty()
  assert sim.stat(state, "map_applied") == 3
  assert sim.stat(state, "controller_unavailable") == 1
  assert sim.stat(state, "map_refused") == 0
  assert sim.stat(state, "injections_ignored") == 2
  assert state.relay_table.bindings.len() <= 2
  assert state.relay_table.nonces.len() <= 4
  assert state.pending.len() <= 6
  let adopted = state.transitions |> where { .before.endpoint != .after.endpoint }
  assert (adopted |> all { .trigger == "ProbeAnswered" })
  assert (adopted |> all {
    .endpoint == beta_endpoint or .endpoint == ghost_endpoint
      or (.endpoint == migrated1 or (.endpoint == migrated2 or .endpoint == migrated3))
  })
  assert !transitions_mention(state.transitions, injected1, injected2)
  assert map_generation_monotonic(state.trace)
  var map_generation = 0
  if let held = state.map { map_generation = held.generation }
  assert map_generation == 4
  assert sim.stat(state, "relay_unavailable") >= 1
  assert (state.transitions |> any { .trigger == "RelayLost" })
  assert (state.transitions |> any { .trigger == "RelayReady" and .at_ms == 300 })
  var relay_kind_changes = 0
  var relay_counter_resets = 0
  for change in state.transitions {
    if change.trigger != "RelayLost" and change.trigger != "RelayReady" { continue }
    if change.before.kind != change.after.kind {
      assert change.after.answers == 0 and change.after.failures == 0
      assert change.after.changed_ms == change.at_ms
      relay_kind_changes += 1
      if change.before.answers > 0 or change.before.failures > 0 {
        relay_counter_resets += 1
      }
    }
  }
  assert relay_kind_changes >= 1
  let digest = mix_digest(
    mix_digest(
      sim.stat(state, "probe_answers") * 7 + sim.stat(state, "upgrades") * 13,
      sim.stat(state, "fallbacks") * 17 + state.transitions.len() * 3,
    ),
    sim.stat(state, "late_answers") * 11 + state.deliveries.len() * 5
      + state.relay_table.nonces.len() * 7,
  )
  Ok(SimCycle(
    digest:, impaired: profile != 0, relay_kind_changes:, relay_counter_resets:,
  ))
}

pure transitions_mention(
  transitions: List[sim.Transition],
  first: ctl.Endpoint,
  second: ctl.Endpoint,
) -> Bool {
  for change in transitions {
    if let endpoint = change.endpoint {
      if endpoint == first or endpoint == second { return true }
    }
    if let endpoint = change.after.endpoint {
      if endpoint == first or endpoint == second { return true }
    }
  }
  false
}

pure map_generation_monotonic(trace: List[Str]) -> Bool {
  var previous = 0
  var count_applied = 0
  for line in trace {
    let marker = line.find("map-applied generation=") ?? -1
    if marker >= 0 {
      let pieces = line.split("generation=")
      if pieces.len() != 2 { return false }
      let generation = pieces[1].parse_int() ?? -1
      if generation <= previous { return false }
      previous = generation
      count_applied += 1
    }
  }
  count_applied >= 3
}


test soak_contract_lifecycle_cycles {
  let cycles = configured_cycles()?
  let replay_a = contract_lifecycle_cycle(0)?
  let replay_b = contract_lifecycle_cycle(0)?
  assert replay_a == replay_b, "contract lifecycle cycle is not deterministic"
  var digest = 1
  var checks = 0
  for cycle in range(cycles) {
    digest = mix_digest(digest, contract_lifecycle_cycle(cycle)?)
    checks += 1
  }
  print f"soak contract cycles={cycles} ok=true digest={digest} checks={checks} seed=20261227"
}

test soak_registry_lifecycle_and_sustained { |ctx| {
  let cycles = configured_cycles()?
  let lifecycle_cycles = max_int(2, min_int(32, cycles / 16))
  let replay_a = registry_lifecycle_cycle(0, ctx.temp_root)?
  let replay_b = registry_lifecycle_cycle(0, ctx.temp_root)?
  assert replay_a == replay_b, "registry lifecycle cycle is not deterministic"
  var digest = 1
  var lifecycle_done = 0
  for index in range(lifecycle_cycles) {
    digest = mix_digest(digest, registry_lifecycle_cycle(index, ctx.temp_root)?)
    lifecycle_done += 1
  }
  let stats = registry_sustained_run(cycles, ctx.temp_root)?
  digest = mix_digest(digest, stats.digest)
  print f"soak registry cycles={cycles} lifecycle_cycles={lifecycle_done} ok=true digest={digest} checks={stats.checks + lifecycle_done} expiries={stats.expiries} restarts={stats.restarts} seed=20261227"
}}

test soak_simulator_path_relay_cycles {
  let cycles = configured_cycles()?
  let replay_a = sim_cycle(0)?
  let replay_b = sim_cycle(0)?
  assert replay_a.digest == replay_b.digest, "simulator soak cycle is not deterministic"
  var digest = 1
  var mixed_cycles = 0
  var relay_kind_changes = 0
  var relay_counter_resets = 0
  for cycle in range(cycles) {
    let result = sim_cycle(cycle)?
    digest = mix_digest(digest, result.digest)
    if result.impaired { mixed_cycles += 1 }
    relay_kind_changes += result.relay_kind_changes
    relay_counter_resets += result.relay_counter_resets
  }
  assert mixed_cycles * 4 >= cycles * 3, "mixed impaired+outage cycles are not the default majority"
  if cycles >= 4 { assert relay_counter_resets >= cycles / 4, "mixed soak did not exercise relay counter resets" }
  print f"soak sim cycles={cycles} ok=true digest={digest} virtual_ms={cycles * 900} mixed_cycles={mixed_cycles} relay_kind_changes={relay_kind_changes} relay_counter_resets={relay_counter_resets} seed=20261227"
}

test soak_invariant_mutations_are_detected {
  var checks = 0
  var digest = 1

  var path_cfg = sim.default_scenario(555)
  path_cfg.peers = [sim.peer("beta", sim.endpoint_v4("192.0.2.2", 51820), .Open)]
  path_cfg.links = [sim.pair(path_cfg.local, "beta", sim.link(latency_ms: 10))]
  path_cfg.probe_interval_ms = 100
  path_cfg.probe_timeout_ms = 50
  let normal_path = sim.run_to(path_cfg, 300)
  assert props.path_violations(normal_path.transitions).is_empty()
  path_cfg.mutant = .DirectOnFirstAnswer
  let mutant_path = sim.run_to(path_cfg, 300)
  assert !props.path_violations(mutant_path.transitions).is_empty()
  checks += 2
  digest = mix_digest(digest, checks)

  let m_a = fixtures.material("alpha")?
  let m_b = fixtures.material("beta")?
  let a_dev = device_of_material("alpha", "100.64.0.1", "fd00::1", m_a)
  let b_dev = device_of_material("beta", "100.64.0.2", "fd00::2", m_b)
  let snap = ctl.Snapshot(
    generation: 1, issued_ms: 0, expires_ms: 5000,
    self: peer_of_device(a_dev, 5000),
    peers: [peer_of_device(b_dev, 2000)],
    continuity: [],
  )
  let held = ctl.apply(null, .Full(snap), 0)?
  var expiry_cfg = sim.default_scenario(556)
  expiry_cfg.initial_map = held
  expiry_cfg.peers = [sim.peer("beta", sim.endpoint_v4("192.0.2.2", 51820))]
  expiry_cfg.probe_interval_ms = 1000
  expiry_cfg.probe_timeout_ms = 50
  let before = sim.run_to(expiry_cfg, 1999)
  assert "beta" in sim.authorized(before)
  let expired = sim.run_to(expiry_cfg, 2000)
  assert sim.authorized(expired).is_empty()
  assert props.expiry_violations(expired).is_empty()
  expiry_cfg.mutant = .ExpiryDisabled
  let mutant_expiry = sim.run_to(expiry_cfg, 2000)
  assert "beta" in sim.authorized(mutant_expiry)
  assert !props.expiry_violations(mutant_expiry).is_empty()
  checks += 4
  digest = mix_digest(digest, checks)

  let delta_remove = ctl.Delta(
    generation: 2, base: 1, issued_ms: 100, expires_ms: 5000,
    added: [], removed: ["beta"], changed: [],
  )
  let map2 = ctl.apply(held, .Incremental(delta_remove), 100)?
  assert !("beta" in map2.peers) and m_b.wg_key.hex() in map2.retired_wg
  let readd = ctl.Delta(
    generation: 3, base: 2, issued_ms: 200, expires_ms: 5000,
    added: [peer_of_device(b_dev, 2000)], removed: [], changed: [],
  )
  assert ctl.apply(map2, .Incremental(readd), 200) is Err(_)
  let mutated_map = ctl.PeerMap(
    generation: map2.generation, issued_ms: map2.issued_ms, expires_ms: map2.expires_ms,
    high_water_ms: map2.high_water_ms, self: map2.self, peers: map2.peers,
    retired_control: {}, retired_wg: {},
  )
  assert ctl.apply(mutated_map, .Incremental(readd), 200) is Ok(_)
  assert ctl.apply(map2, .Incremental(ctl.Delta(
    generation: 5, base: 2, issued_ms: 200, expires_ms: 5000,
    added: [], removed: [], changed: [],
  )), 200) is Err(_)
  let valid_next = ctl.apply(map2, .Incremental(ctl.Delta(
    generation: 3, base: 2, issued_ms: 200, expires_ms: 5000,
    added: [], removed: [], changed: [],
  )), 200)?
  assert valid_next.generation == 3
  checks += 6
  digest = mix_digest(digest, checks + map2.retired_wg.len())

  let devices: List[pol.DeviceAddress] = [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.1", v6: "fd00::1", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "ghost", v4: "100.64.0.3", v6: "fd00::3", active: false),
  ]
  let acl_checks = check_acl_rules(devices)?
  let dns_route_checks = check_dns_and_routes(devices)?
  checks += acl_checks + dns_route_checks
  digest = mix_digest(digest, checks + dns_route_checks)

  let zone_without = dnsx.Zone(name: "mesh.xnet", records: [])
  let checked_without = dnsx.validate_zone(zone_without)?
  assert dnsx.lookup(checked_without, "ghost.mesh.xnet", .A)?.is_empty() == true
  let zone_with = dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "ghost.mesh.xnet", kind: .A, value: "100.64.0.3", ttl_s: 30),
  ])
  let checked_with = dnsx.validate_zone(zone_with)?
  assert dnsx.lookup(checked_with, "ghost.mesh.xnet", .A)?.len() == 1
  let active_names = ["alpha", "beta"]
  let addresses = ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2"]
  assert rtx.validate_routes([rtx.Route(prefix: "10.31.0.0/16", device: "ghost")], addresses, active_names) is Err(_)
  assert rtx.validate_routes(
    [rtx.Route(prefix: "10.31.0.0/16", device: "ghost")], addresses, ["alpha", "beta", "ghost"],
  ) is Ok(_)
  checks += 4
  digest = mix_digest(digest, checks)
  print f"soak mutation-checks cycles=1 ok=true digest={digest} checks={checks}"
}

test soak_deterministic_replay_matches { |ctx| {
  let a = contract_lifecycle_cycle(3)?
  let b = contract_lifecycle_cycle(3)?
  assert a == b
  let c = sim_cycle(3)?
  let d = sim_cycle(3)?
  assert c.digest == d.digest and c.relay_kind_changes == d.relay_kind_changes
  let e = registry_lifecycle_cycle(3, ctx.temp_root)?
  let f = registry_lifecycle_cycle(3, ctx.temp_root)?
  assert e == f
  let digest = mix_digest(mix_digest(a, c.digest), e)
  print f"soak replay cycles=1 ok=true digest={digest} areas=3"
}}
