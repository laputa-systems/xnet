##! Node configuration validation for the N1 static mesh slice.

use contracts.error as xerr
use contracts.identity as id
use contracts.node as node

pure sample_peer(device: Str, wg_port: Int, underlay_port: Int) -> node.NodePeer {
  let key = if device == "gamma" { "6BMdfl0nl3b6FQ/sCjkIWHuxongDn8cDIEwPn9f6gqQ=" } else { "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=" }
  let v4 = if device == "gamma" { "100.64.0.3/32" } else { "100.64.0.2/32" }
  let v6 = if device == "gamma" { "fd00::3/128" } else { "fd00::2/128" }
  node.NodePeer(
    device: device,
    public_key: key,
    allowed_ips: [v4, v6],
    adapter: node.AdapterConfig(
      wg_bind: f"127.0.0.1:{wg_port}",
      underlay_bind: f"0.0.0.0:{underlay_port}",
      underlay_peer: "10.99.1.2:51822",
    ),
  )
}

pure sample_config() -> node.NodeConfig {
  node.NodeConfig(
    device: "alpha",
    interface: "wg0",
    private_key: "qvJhAuLueoSZQof0zD5gfzovDfnrjZ5tT9Xsb16rGFY=",
    listen_port: 51820,
    addresses: ["100.64.0.1/32", "fd00::1/128"],
    routes: ["100.64.0.2/32", "fd00::2/128", "100.64.0.3/32", "fd00::3/128"],
    peers: [sample_peer("beta", 51831, 51822), sample_peer("gamma", 51832, 51823)],
    adapter_binary: "/n1/xnet-adapter",
    state_dir: "/run/xnet",
  )
}

test host_port_parsing {
  let ok = node.parse_host_port("10.99.1.2:51822")?
  assert ok.host == "10.99.1.2" and ok.port == 51822
  assert node.parse_host_port("127.0.0.1:1")?.host == "127.0.0.1"
  assert node.parse_host_port("10.99.1.2") is Err(_)
  assert node.parse_host_port(":51822") is Err(_)
  assert node.parse_host_port("10.99.1.2:0") is Err(_)
  assert node.parse_host_port("10.99.1.2:65536") is Err(_)
  assert node.parse_host_port("10.99.1.2:051822") is Err(_)
  assert node.parse_host_port("host.example:51822") is Err(_)
}

test node_config_validates {
  let config = sample_config()
  assert node.validate_node(config) is Ok(_)
  let same_port = node.NodeConfig(
    device: "alpha", interface: "wg0", private_key: config.private_key, listen_port: 51820,
    addresses: config.addresses, routes: config.routes,
    peers: [sample_peer("beta", 51820, 51822)], adapter_binary: config.adapter_binary, state_dir: config.state_dir,
  )
  assert node.validate_node(same_port) is Err(_)
  let shared_bind = node.NodeConfig(
    device: "alpha", interface: "wg0", private_key: config.private_key, listen_port: 51820,
    addresses: config.addresses, routes: config.routes,
    peers: [sample_peer("beta", 51831, 51822), sample_peer("gamma", 51832, 51822)],
    adapter_binary: config.adapter_binary, state_dir: config.state_dir,
  )
  assert node.validate_node(shared_bind) is Err(_)
}

test node_config_refuses_bad_fields {
  let good = sample_config()
  let bad_device = node.NodeConfig(device: "Alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(bad_device) is Err(_)
  let bad_interface = node.NodeConfig(device: "alpha", interface: "wg0;rm", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(bad_interface) is Err(_)
  let long_interface = node.NodeConfig(device: "alpha", interface: "abcdefghijklmnopq", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(long_interface) is Err(_)
  let bad_key = node.NodeConfig(device: "alpha", interface: "wg0", private_key: "AAAA", listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(bad_key) is Err(_)
  let bad_port = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 0, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(bad_port) is Err(_)
  let public_address = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: ["1.2.3.4/32"], routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(public_address) is Err(_)
  let wide_address = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: ["100.64.0.1/24"], routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(wide_address) is Err(_)
  let default_route = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: ["0.0.0.0/0"], peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(default_route) is Err(_)
  let self_peer = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [sample_peer("alpha", 51831, 51822)], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(self_peer) is Err(_)
  let duplicate_peer = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [sample_peer("beta", 51831, 51822), sample_peer("beta", 51832, 51823)], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(duplicate_peer) is Err(_)
  let duplicate_route = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: ["100.64.0.2/32", "100.64.0.2/32"], peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(duplicate_route) is Err(_)
  let loopback_wg = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.2/32"], adapter: node.AdapterConfig(wg_bind: "10.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822"))
  assert node.validate_peer(loopback_wg) is Err(_)
  let loopback_underlay = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.2/32"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "127.0.0.1:51822"))
  assert node.validate_peer(loopback_underlay) is Err(_)
  let _ = xerr.XnetError.Invalid("unused")
  let _ = id.NAME_BYTES
}

test route_isolation_and_allowed_ip_bounds {
  let good = sample_config()
  let bad_peer = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["0.0.0.0/0"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822"))
  assert node.validate_peer(bad_peer) is Err(_)
  let supernet_peer = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.0/24"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822"))
  assert node.validate_peer(supernet_peer) is Err(_)
  let public_peer = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["1.2.3.4/32"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822"))
  assert node.validate_peer(public_peer) is Err(_)
  let supernet_routes = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: ["100.64.0.0/24", "fd00::/64"], peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(supernet_routes) is Err(_)
  let missing_route = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: ["100.64.0.2/32"], peers: good.peers, adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(missing_route) is Err(_)
  let orphan_route = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [good.peers[0]], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(orphan_route) is Err(_)
  let shared_allowed = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [good.peers[0], node.NodePeer(device: "gamma", public_key: "6BMdfl0nl3b6FQ/sCjkIWHuxongDn8cDIEwPn9f6gqQ=", allowed_ips: ["100.64.0.2/32", "fd00::2/128"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51832", underlay_bind: "0.0.0.0:51823", underlay_peer: "10.99.1.3:51822"))], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(shared_allowed) is Err(_)
  let self_shadow = node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.1/32", "100.64.0.2/32"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822"))
  assert node.validate_peer(self_shadow) is Ok(_)
  let shadow_route = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.1/32", "100.64.0.2/32", "fd00::2/128", "fd00::3/128"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51822", underlay_peer: "10.99.1.2:51822")), good.peers[1]], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(shadow_route) is Err(_)
}

test adapter_and_path_validation {
  let good = sample_config()
  let relative_dir = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: "run/xnet")
  assert node.validate_node(relative_dir) is Err(_)
  let traversal = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: "/run/../etc")
  assert node.validate_node(traversal) is Err(_)
  let root_dir = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: good.adapter_binary, state_dir: "/")
  assert node.validate_node(root_dir) is Err(_)
  let relative_binary = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: "xnet-adapter", state_dir: good.state_dir)
  assert node.validate_node(relative_binary) is Err(_)
  let space_binary = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: good.peers, adapter_binary: "/bin/xnet adapter", state_dir: good.state_dir)
  assert node.validate_node(space_binary) is Err(_)
  let loopback_bind = node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "127.0.0.2:51822", underlay_peer: "10.99.1.2:51822")
  assert node.validate_adapter(loopback_bind) is Err(_)
  let multicast_bind = node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "224.0.0.1:51822", underlay_peer: "10.99.1.2:51822")
  assert node.validate_adapter(multicast_bind) is Err(_)
  let same_port_bind = node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51820", underlay_peer: "10.99.1.2:51822")
  assert node.validate_adapter(same_port_bind) is Ok(_)
  let conflict = node.NodeConfig(device: "alpha", interface: "wg0", private_key: good.private_key, listen_port: 51820, addresses: good.addresses, routes: good.routes, peers: [node.NodePeer(device: "beta", public_key: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=", allowed_ips: ["100.64.0.2/32", "fd00::2/128"], adapter: node.AdapterConfig(wg_bind: "127.0.0.1:51831", underlay_bind: "0.0.0.0:51820", underlay_peer: "10.99.1.2:51822")), good.peers[1]], adapter_binary: good.adapter_binary, state_dir: good.state_dir)
  assert node.validate_node(conflict) is Err(_)
}

test agent_config_validation {
  let controller = node.ControllerConfig(address: "10.99.9.1", port: 8443, server_name: "ctrl", ca_file: "/run/xnet/ca.pem", ca_sha256: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=")
  let draft = node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "",
    controller: controller, adapter_binary: "/n2/xnet-adapter",
    state_dir: "/run/xnet", wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000,
    underlay_peers: {["beta"]: "10.99.1.2:52822"}, relay_ca_file: null,
  )
  assert node.validate_agent(draft) is Ok(_)
  assert node.validate_agent_keys(draft) is Err(_)
  let enrolled = node.AgentConfig(
    device: "alpha", interface: "wg0", listen_port: 51820,
    wg_private_key: "qvJhAuLueoSZQof0zD5gfzovDfnrjZ5tT9Xsb16rGFY=",
    control_seed: "uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=",
    controller: controller, adapter_binary: "/n2/xnet-adapter",
    state_dir: "/run/xnet", wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000,
    underlay_peers: {["beta"]: "10.99.1.2:52822"}, relay_ca_file: "/run/xnet/relay-ca.pem",
  )
  assert node.validate_agent_keys(enrolled) is Ok(_)
  let bad_controller = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: node.ControllerConfig(address: "127.0.0.1", port: 0, server_name: "ctrl", ca_file: "/run/xnet/ca.pem", ca_sha256: enrolled.controller.ca_sha256), adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(bad_controller) is Err(_)
  let bad_server = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: node.ControllerConfig(address: "10.99.9.1", port: 8443, server_name: "Bad.Name", ca_file: "/run/xnet/ca.pem", ca_sha256: enrolled.controller.ca_sha256), adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(bad_server) is Err(_)
  let bad_lease = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: controller, adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 0, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(bad_lease) is Err(_)
  let bad_peer = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: controller, adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000, underlay_peers: {["alpha"]: "10.99.1.2:52822"}, relay_ca_file: null)
  assert node.validate_agent(bad_peer) is Err(_)
  let bad_ports = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: controller, adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 65530, underlay_bind_base: 52822, lease_ms: 3600000, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(bad_ports) is Err(_)
  let overlap = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 51820, wg_private_key: "", control_seed: "", controller: controller, adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 51830, underlay_bind_base: 51840, lease_ms: 3600000, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(overlap) is Err(_)
  let listen_conflict = node.AgentConfig(device: "alpha", interface: "wg0", listen_port: 52835, wg_private_key: "", control_seed: "", controller: controller, adapter_binary: enrolled.adapter_binary, state_dir: enrolled.state_dir, wg_bind_base: 52831, underlay_bind_base: 53822, lease_ms: 3600000, underlay_peers: {}, relay_ca_file: null)
  assert node.validate_agent(listen_conflict) is Err(_)
  assert node.validate_agent({...draft, adapter_mode: null}) is Ok(_)
  assert node.validate_agent({...draft, adapter_mode: "c"}) is Ok(_)
  assert node.validate_agent({...draft, adapter_mode: "xsh"}) is Ok(_)
  assert node.validate_agent({...draft, adapter_mode: ""}) is Err(_)
  assert node.validate_agent({...draft, adapter_mode: "rust"}) is Err(_)
  assert node.validate_agent({...draft, adapter_mode: "XSH"}) is Err(_)
}
