##! Updates `path_candidates[peer]` and `path_direct_peers[peer]` in an enrolled
##! AgentConfig JSON, preserving key material, underlay peers and all optional
##! fields. Used by the N6-E-UNIT-001 soak to advertise new NAT-mapped endpoints
##! during a rebind event.
##!
##! Usage:
##!   XNET_AGENT_PATH=<agent.json> XNET_SOAK_PEER=<name> \
##!   XNET_SOAK_PROBE_ENDPOINT=host:port XNET_SOAK_DIRECT_ENDPOINT=host:port \
##!   xsh dev/n6/soak/set_ports.xsh
##!
##! Prints the updated pretty JSON to stdout after `contracts.node` validation;
##! the caller writes it back atomically with mode 0600.

use contracts.node as node
use json

proc usage() {
  eprint "usage: XNET_AGENT_PATH=<agent.json> XNET_SOAK_PEER=<peer> XNET_SOAK_PROBE_ENDPOINT=host:port XNET_SOAK_DIRECT_ENDPOINT=host:port xsh dev/n6/soak/set_ports.xsh"
  exit 2
}

let path = e"XNET_AGENT_PATH" ?? ""
let peer = e"XNET_SOAK_PEER" ?? ""
let probe_endpoint = e"XNET_SOAK_PROBE_ENDPOINT" ?? ""
let direct_endpoint = e"XNET_SOAK_DIRECT_ENDPOINT" ?? ""
if path == "" or peer == "" or probe_endpoint == "" or direct_endpoint == "" { usage() }

let raw = json.read(fp"{path}")?
let config = raw.require(node.AgentConfig)?
var candidates: Map[List[Str]] = {}
if let existing = config.path_candidates { candidates = existing }
candidates[peer] = [probe_endpoint]
var direct_peers: Map[Str] = {}
if let existing = config.path_direct_peers { direct_peers = existing }
direct_peers[peer] = direct_endpoint
let updated = node.AgentConfig(
  device: config.device,
  interface: config.interface,
  listen_port: config.listen_port,
  wg_private_key: config.wg_private_key,
  control_seed: config.control_seed,
  controller: config.controller,
  adapter_binary: config.adapter_binary,
  state_dir: config.state_dir,
  wg_bind_base: config.wg_bind_base,
  underlay_bind_base: config.underlay_bind_base,
  lease_ms: config.lease_ms,
  underlay_peers: config.underlay_peers,
  relay_ca_file: config.relay_ca_file,
  sync_interval_ms: config.sync_interval_ms,
  path_probe_bind: config.path_probe_bind,
  path_probe_interval_ms: config.path_probe_interval_ms,
  path_candidates: candidates,
  path_direct_peers: direct_peers,
  path_fallback_mode: config.path_fallback_mode,
  rotate_before_ms: config.rotate_before_ms,
  stun_server: config.stun_server,
  adapter_mode: config.adapter_mode,
)
let checked = node.validate_agent(updated)?
let encoded = json.encode(checked, pretty: true)?
print $encoded
