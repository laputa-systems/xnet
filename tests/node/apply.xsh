##! Pure tests for node-agent peer planning, route reconciliation, WireGuard
##! specs and firewall device lists. No filesystem, process or network access.

use contracts.control as ctl
use contracts.identity as id
use contracts.policy as pol
use contracts.routes as routes
use node.apply as apply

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
    self: peer("self", "100.64.0.1", "fd00::1", expires_ms)?, peers:,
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
  assert apply.desired_routes(planned, self_owned, "alpha") is Err(_)
  assert apply.desired_routes([], [], "self")? == []
}

test routes_owned_by_absent_or_inactive_device_refused {
  let alpha = peer("alpha", "100.64.0.2", "fd00::2", 15000)?
  let beta = peer("beta", "100.64.0.3", "fd00::3", 50000)?
  let map = make_map([alpha, beta], 1000, 60000)?
  let unknown = [routes.Route(prefix: "10.20.0.0/16", device: "ghost")]
  assert apply.desired_peers(map, 2000, unknown, {}, 52831, 52822, true) is Err(_)
  let inactive = [routes.Route(prefix: "10.20.0.0/16", device: "alpha")]
  assert apply.desired_peers(map, 15000, inactive, {}, 52831, 52822, true) is Err(_)
  let default = [routes.Route(prefix: "0.0.0.0/0", device: "beta")]
  assert apply.desired_peers(map, 2000, default, {}, 52831, 52822, true) is Err(_)
  let shadow = [routes.Route(prefix: "100.64.0.0/10", device: "beta")]
  assert apply.desired_peers(map, 2000, shadow, {}, 52831, 52822, true) is Err(_)
  let planned = apply.desired_peers(map, 2000, [], {}, 52831, 52822, true)?
  let absent = [routes.Route(prefix: "10.20.0.0/16", device: "gamma")]
  assert apply.desired_routes(planned, absent, "self") is Err(_)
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
