##! Pure tests for node-agent peer planning, route reconciliation, WireGuard
##! specs and firewall device lists. No filesystem, process or network access.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as routes
use node.apply as apply
use node.lib as lib

type Vector = {public: Str, wg: Str, sig: Str}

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
    else => Vector(public: "", wg: "", sig: "")
  }
}

proc peer(name: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let v = vector(name)
  ctl.validate_peer(ctl.Peer(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4:, v6:, endpoints: [], expires_ms:,
  ))
}

proc make_map(peers: List[ctl.Peer], issued_ms: Int, expires_ms: Int) -> Result[ctl.PeerMap] {
  let snap = ctl.Snapshot(
    generation: 1, issued_ms:, expires_ms:,
    self: peer("self", "100.64.0.1", "fd00::1", expires_ms)?, peers:, continuity: [],
  )
  ctl.apply(null, .Full(snap), issued_ms)
}

test desired_peers_sort_ports_and_underlay_lookup {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let gamma = peer("gamma", "100.64.0.4", "fd00::4", 50000)?
  let map = make_map([gamma, beta, alpha], 1000, 60000)?
  var underlay: Map[Str] = {}
  underlay["beta"] = "10.99.1.2:52822"
  let planned = apply.desired_peers(map, 2000, [], underlay, 52831, 52822, true)?
  assert planned.len() == 3
  assert [planned_peer.device for planned_peer in planned] == ["alpha", "beta", "gamma"]
  assert [planned_peer.index for planned_peer in planned] == [0, 1, 2]
  assert planned[0].wg_bind_port == 52831 and planned[1].wg_bind_port == 52832
  assert planned[2].wg_bind_port == 52833
  assert planned[0].underlay_bind_port == 52822 and planned[2].underlay_bind_port == 52824
  assert planned[0].wg_bind == "127.0.0.1:52831"
  assert planned[0].underlay_bind == "0.0.0.0:52822"
  assert planned[1].mode == .Direct and planned[1].underlay_peer == "10.99.1.2:52822"
  assert planned[0].mode == .Relay and planned[0].underlay_peer == null
  assert planned[2].mode == .Relay and planned[2].underlay_peer == null
  let forced = apply.desired_peers(map, 2000, [], underlay, 52831, 52822, true, true)?
  assert forced[1].mode == .Relay and forced[1].underlay_peer == null
  var all_direct: Map[Str] = {}
  all_direct["alpha"] = "10.99.1.2:52822"
  all_direct["beta"] = "10.99.1.3:52822"
  all_direct["gamma"] = "10.99.1.4:52822"
  let direct = apply.desired_peers(map, 2000, [], all_direct, 52831, 52822, false)?
  assert direct[0].mode == .Direct and direct[2].underlay_peer == "10.99.1.4:52822"
}

test missing_underlay_without_relay_is_refused {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let map = make_map([alpha], 1000, 60000)?
  var none: Map[Str] = {}
  assert apply.desired_peers(map, 2000, [], none, 52831, 52822, false) is Err(_)
  assert apply.desired_peers(map, 2000, [], none, 52831, 52822, true, true) is Ok(_)
  var broken: Map[Str] = {}
  broken["alpha"] = "not-an-endpoint"
  assert apply.desired_peers(map, 2000, [], broken, 52831, 52822, true) is Err(_)
  assert apply.desired_peers(map, 2000, [], none, 52831, 52831, true) is Err(_)
}

test lease_expiry_excludes_peer_and_expired_map_yields_none {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 15000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 19000)?
  let map = make_map([alpha, beta], 1000, 20000)?
  assert apply.lease_state(map, 19999) == .Live
  assert apply.lease_state(map, 20000) == .Expired
  let before = apply.desired_peers(map, 14999, [], {}, 52831, 52822, true)?
  assert before.len() == 2
  let after = apply.desired_peers(map, 15000, [], {}, 52831, 52822, true)?
  assert after.len() == 1 and after[0].device == "beta" and after[0].index == 0
  assert after[0].wg_bind_port == 52831
  let expired = apply.desired_peers(map, 20000, [], {}, 52831, 52822, true)?
  assert expired.is_empty()
  assert apply.lease_state(null, 0) == .Expired
  assert apply.desired_peers(null, 0, [], {}, 52831, 52822, true)? == []
}

test subnet_routes_attach_to_owner_and_desired_routes {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let map = make_map([alpha, beta], 1000, 60000)?
  let route_list = [
    routes.Route(prefix: "10.20.0.0/16", device: "alpha"),
    routes.Route(prefix: "fd00:1::/64", device: "beta"),
  ]
  let planned = apply.desired_peers(map, 2000, route_list, {}, 52831, 52822, true)?
  let alpha_peer = planned[0]
  let beta_peer = planned[1]
  assert alpha_peer.allowed_ips == ["100.64.0.2/32", "fd00::2/128", "10.20.0.0/16"]
  assert beta_peer.allowed_ips == ["100.64.0.3/32", "fd00::3/128", "fd00:1::/64"]
  let wanted = apply.desired_routes(planned, route_list, "self")?
  assert wanted == [
    "10.20.0.0/16", "100.64.0.2/32", "100.64.0.3/32", "fd00:1::/64", "fd00::2/128", "fd00::3/128",
  ]
  let self_owned = [routes.Route(prefix: "10.30.0.0/24", device: "self")]
  assert apply.desired_routes(planned, self_owned, "self")? == [
    "100.64.0.2/32", "100.64.0.3/32", "fd00::2/128", "fd00::3/128",
  ]
  assert apply.desired_routes(planned, self_owned, "alpha")? == [
    "100.64.0.2/32", "100.64.0.3/32", "fd00::2/128", "fd00::3/128",
  ]
  assert apply.desired_routes([], [], "self")? == []
}

test route_filtering_drops_absent_inactive_and_invalid_routes {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 15000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let map = make_map([alpha, beta], 1000, 60000)?
  let route_list = [
    routes.Route(prefix: "10.20.0.0/16", device: "alpha"),
    routes.Route(prefix: "10.20.5.0/24", device: "beta"),
    routes.Route(prefix: "10.21.0.0/16", device: "ghost"),
    routes.Route(prefix: "0.0.0.0/0", device: "beta"),
    routes.Route(prefix: "100.64.0.0/10", device: "beta"),
    routes.Route(prefix: "not-a-cidr", device: "beta"),
  ]
  let addresses = ["100.64.0.1", "fd00::1", "100.64.0.2", "fd00::2", "100.64.0.3", "fd00::3"]
  let active = ["self", "alpha", "beta"]
  let selection = apply.filter_routes(route_list, addresses, active)
  assert selection.routes == [routes.Route(prefix: "10.20.0.0/16", device: "alpha")]
  assert selection.dropped == 5
  let planned = apply.desired_peers(map, 2000, route_list, {}, 52831, 52822, true)?
  assert planned[0].allowed_ips == ["100.64.0.2/32", "fd00::2/128", "10.20.0.0/16"]
  assert planned[1].allowed_ips == ["100.64.0.3/32", "fd00::3/128"]
  assert apply.desired_routes(planned, route_list, "self")? == [
    "10.20.0.0/16", "100.64.0.2/32", "100.64.0.3/32", "fd00::2/128", "fd00::3/128",
  ]
  let expired_selection = apply.filter_routes(route_list, addresses, ["self", "beta"])
  assert expired_selection.routes == [routes.Route(prefix: "10.20.5.0/24", device: "beta")]
  assert expired_selection.dropped == 5
}

test self_keys_match_binds_map_self_to_local_keys {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let control = id.key_from_text(vector("alpha").public)?
  let wg = id.key_from_text(vector("alpha").wg)?
  assert apply.self_keys_match(alpha, "alpha", control, wg) is Ok(_)
  assert apply.self_keys_match(alpha, "beta", control, wg) is Err(_)
  assert apply.self_keys_match(alpha, "alpha", id.key_from_text(vector("beta").public)?, wg) is Err(_)
  assert apply.self_keys_match(alpha, "alpha", control, id.key_from_text(vector("beta").wg)?) is Err(_)
  assert apply.self_keys_match(alpha, "alpha", bytes.zero(32)?, wg) is Err(_)
}

test stale_self_addresses_and_port_ranges {
  let current = ["100.64.0.1/32", "100.64.0.2/32", "fd00::1/128", "10.99.1.1/24", "127.64.0.1/32"]
  let desired = ["100.64.0.2/32", "fd00::2/128"]
  assert apply.stale_self_addresses(current, desired)? == ["100.64.0.1/32", "fd00::1/128"]
  assert apply.stale_self_addresses(desired, desired)? == []
  assert apply.desired_self_addresses(peer("alpha", "100.64.0.2", "fd00::2", 50000)?) == [
    "100.64.0.2/32", "fd00::2/128",
  ]
  assert apply.port_ranges_ok(52830, 53840, 51820) is Ok(_)
  assert apply.port_ranges_ok(51830, 51840, 51820) is Err(_)
  assert apply.port_ranges_ok(52830, 53840, 52840) is Err(_)
  assert apply.port_ranges_ok(52830, 53840, 53850) is Err(_)
  assert apply.port_ranges_ok(1024, 1040, 51820) is Err(_)
  assert apply.port_ranges_ok(65500, 53840, 51820) is Err(_)
}

test route_diff_adds_removes_and_canonicalizes {
  let current = ["100.64.0.2/32", "fd00::2/128", "10.20.1.9/16"]
  let desired = ["100.64.0.2/32", "fd00::2/128", "10.30.0.0/24"]
  let diff = apply.route_diff(current, desired)?
  assert diff.adds == ["10.30.0.0/24"]
  assert diff.removes == ["10.20.0.0/16"]
  let stable = apply.route_diff(desired, desired)?
  assert stable.adds == [] and stable.removes == []
  assert apply.route_diff(["not-a-cidr"], []) is Err(_)
}

test wg_specs_and_firewall_devices {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 15000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let map = make_map([alpha, beta], 1000, 60000)?
  let route_list = [routes.Route(prefix: "10.20.0.0/16", device: "beta")]
  let planned = apply.desired_peers(map, 2000, route_list, {}, 52831, 52822, true)?
  let specs = apply.wg_peer_specs(planned)
  assert specs.len() == 2
  assert specs[0].public_key == vector("alpha").wg
  assert specs[0].endpoint == "127.0.0.1:52831"
  assert specs[1].allowed_ips == ["100.64.0.3/32", "fd00::3/128", "10.20.0.0/16"]
  let devices = apply.devices_from_map(map, 2000)
  assert devices == [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "self", v4: "100.64.0.1", v6: "fd00::1", active: true),
  ]
  let late = apply.devices_from_map(map, 15000)
  assert late == [
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "self", v4: "100.64.0.1", v6: "fd00::1", active: true),
  ]
  assert apply.devices_from_map(map, 60000) == []
  assert apply.devices_from_map(null, 0) == []
}

test port_bases_are_deterministic_across_orders {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 50000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let one = make_map([beta, alpha], 1000, 60000)?
  let two = make_map([alpha, beta], 1000, 60000)?
  let first = apply.desired_peers(one, 2000, [], {}, 52831, 52822, true)?
  let second = apply.desired_peers(two, 2000, [], {}, 52831, 52822, true)?
  assert first.len() == second.len()
  var index = 0
  while index < first.len() {
    assert first[index] == second[index]
    index += 1
  }
  assert apply.map_path("/run/xnet") == "/run/xnet/map.bin"
  assert apply.adapter_state_path("/run/xnet", "beta") == "/run/xnet/adapter-beta.state"
  assert apply.relay_grant_path("/run/xnet") == "/run/xnet/relay.grant"
  assert apply.routes_state_path("/run/xnet") == "/run/xnet/routes.state"
}

proc synthetic_peers(count: Int) -> Result[Map[ctl.Peer]] {
  var peers: Map[ctl.Peer] = {}
  var index = 0
  while index < count {
    let name = f"peer-{index}"
    let control = bytes.from_ints([index, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])?
    let wire = bytes.from_ints([index, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32])?
    peers[name] = ctl.Peer(
      device: name, control_key: control, wg_key: wire, binding: bytes.zero(64)?,
      v4: f"100.64.1.{index + 1}", v6: f"fd00::1:{index + 1}", endpoints: [], expires_ms: 50000,
    )
    index += 1
  }
  Ok(peers)
}

test desired_peers_caps_active_peers_at_adapter_range {
  let self = peer("self", "100.64.0.1", "fd00::1", 60000)?
  let over = ctl.PeerMap(
    generation: 1, issued_ms: 1000, expires_ms: 60000, high_water_ms: 1000, self:,
    peers: synthetic_peers(65)?, retired_control: {}, retired_wg: {},
  )
  assert apply.desired_peers(over, 2000, [], {}, 52831, 52822, true) is Err(_)
  let exact = ctl.PeerMap(
    generation: 1, issued_ms: 1000, expires_ms: 60000, high_water_ms: 1000, self:,
    peers: synthetic_peers(64)?, retired_control: {}, retired_wg: {},
  )
  let planned = apply.desired_peers(exact, 2000, [], {}, 52831, 52822, true)?
  assert planned.len() == 64
  assert planned[63].wg_bind_port == 52831 + 63
  assert planned[63].underlay_bind_port == 52822 + 63
  assert apply.port_ranges_ok(52831, 53840, 51820) is Ok(_)
  assert apply.port_ranges_ok(65473, 53840, 51820) is Err(_)
}

test adapter_mode_and_launch_argv {
  assert apply.adapter_is_xsh(null) == false
  assert !apply.adapter_is_xsh("c")
  assert apply.adapter_is_xsh("xsh")
  let tokens: List[Str] = [
    "xnet-adapter", "--wg-bind", "127.0.0.1:51830", "--wg-upstream", "127.0.0.1:51820",
    "--underlay-bind", "0.0.0.0:52840", "--underlay-peer", "10.99.1.2:52840",
    "--state", "/run/xnet/adapter-beta.state",
  ]
  let native = apply.adapter_launch(null, "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens)
  assert lib.same_tokens(native.argv, tokens)
  let native_c = apply.adapter_launch("c", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens)
  assert lib.same_tokens(native_c.argv, tokens)
  let xsh = apply.adapter_launch("xsh", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens)
  assert xsh.program == "/usr/bin/xsh"
  assert xsh.argv.len() == tokens.len() + 2
  assert xsh.argv[0] == "/usr/bin/xsh" and xsh.argv[1] == "/xnet/src/adapter/loop.xsh"
  assert xsh.argv[2] == "xnet-adapter" and xsh.argv[3] == "--wg-bind"
  assert xsh.argv[-1] == "/run/xnet/adapter-beta.state"
  if let parsed = lib.adapter_argv_tokens(xsh.argv) {
    assert lib.same_tokens(parsed, tokens)
  }
  let compiled = apply.adapter_launch("xsh", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens, "/opt/xnet-adapter-hybrid")
  assert compiled.program == "/opt/xnet-adapter-hybrid"
  assert lib.same_tokens(compiled.argv, tokens)
  let empty_compiled = apply.adapter_launch("xsh", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens, "")
  assert empty_compiled.program == "/usr/bin/xsh" and empty_compiled.argv.len() == tokens.len() + 2
  let native_compiled = apply.adapter_launch("c", "/usr/bin/xsh", "/xnet/src/adapter/loop.xsh", tokens, "/opt/xnet-adapter-hybrid")
  assert lib.same_tokens(native_compiled.argv, tokens)
}
