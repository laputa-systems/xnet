##! Reads Linux links, addresses and routes through rtnetlink and resolves the
##! WireGuard generic-netlink family id.

use linux

let dumped = linux.network_dump()
match dumped {
  Ok(state) => print f"netlink-dump links={state.links.len()} addresses={state.addresses.len()} routes={state.routes.len()}"
  Err(failure) => print f"netlink-dump-failed {failure.message}"
}
match linux.genl_family_id("wireguard") {
  Ok(id) => print f"wireguard-genl-id={id}"
  Err(failure) => print f"wireguard-genl-absent {failure.message}"
}
