##! Static mesh node CLI for the N1 Linux vertical slice.
##!
##! `up` validates a `contracts.node.NodeConfig`, reconciles the kernel
##! WireGuard interface, addresses, routes and peers through the platform
##! netlink modules, and starts one detached adapter per peer. `down` stops the
##! adapters and removes the interface and state files. `status` verifies
##! convergence and exits non-zero with diagnostics on stderr otherwise.

use bytes
use contracts.identity as id
use contracts.node as node
use contracts.routes as routes
use json
use platform.linux.rtnetlink as rtnetlink
use platform.linux.wg as wg
use process
use time

const STATE_SCHEMA = "xnet-node-state-v1"
const RT_TABLE_MAIN = 254
const RTN_UNICAST = 1
const ADAPTER_PREFIX = "xnet-adapter"

type AdapterRecord = {
  device: Str,
  pid: Int,
  state_file: Str,
  wg_bind: Str,
  underlay_bind: Str,
  underlay_peer: Str,
}

type NodeRecord = {
  schema: Str,
  device: Str,
  interface: Str,
  adapters: List[AdapterRecord],
}

pure adapter_state_text(config: node.NodeConfig, device: Str) -> Str {
  f"{config.state_dir}/adapter-{device}.state"
}

pure adapter_log_text(config: node.NodeConfig, device: Str) -> Str {
  f"{config.state_dir}/adapter-{device}.log"
}

pure node_state_text(config: node.NodeConfig) -> Str {
  f"{config.state_dir}/node-{config.device}.json"
}

proc load_config(path_text: Str) -> Result[node.NodeConfig, Error] {
  let path = fp"{path_text}"
  let raw = json.read(path)?
  let config = raw.require(node.NodeConfig)?
  node.validate_node(config)
}

proc read_node_state(config: node.NodeConfig) -> Result[NodeRecord?, Error] {
  let path = fp"{node_state_text(config)}"
  if !(path.exists()?) {
    let missing: NodeRecord? = null
    return Ok(missing)
  }
  let raw = json.read(path)?
  let state = raw.require(NodeRecord)?
  if state.schema != STATE_SCHEMA {
    fail f"node state schema {state.schema} is not {STATE_SCHEMA}"
  }
  Ok(state)
}

pure writable(text: Str) -> Bool {
  !text.is_empty()
}

pure masked_prefix_text(prefix: routes.Prefix) -> Result[Str, Error] {
  guard routes.prefix_ok(prefix) else { fail "invalid CIDR prefix" }
  var values: List[Int] = []
  for index in range(prefix.bytes.len()) {
    let byte = prefix.bytes.byte_at(index) ?? 0
    let bit_start = index * 8
    var value = 0
    if bit_start + 8 <= prefix.bits {
      value = byte
    } else if bit_start < prefix.bits {
      let remaining = prefix.bits - bit_start
      var step = 256
      var count = 0
      while count < remaining {
        step = step / 2
        count += 1
      }
      value = byte / step * step
    }
    values = [@values, value]
  }
  let raw = bytes.from_ints(values)?
  match prefix.family {
    id.V4 => id.ipv4_text(raw)
    id.V6 => id.canonical_ipv6(raw)
  }
}

pure route_key(text: Str) -> Result[Str, Error] {
  let prefix = routes.parse_prefix(text)?
  let destination = masked_prefix_text(prefix)?
  let family = match prefix.family {
    id.V4 => "v4"
    id.V6 => "v6"
  }
  Ok(f"{family}:{destination}/{prefix.bits}")
}

pure address_matches(
  entries: List[rtnetlink.AddressState],
  ifindex: Int,
  cidr: Str,
) -> Result[Bool, Error] {
  let prefix = routes.parse_prefix(cidr)?
  guard routes.prefix_ok(prefix) else { fail f"invalid address {cidr}" }
  let expected = match prefix.family {
    id.V4 => id.ipv4_text(prefix.bytes)?
    id.V6 => id.canonical_ipv6(prefix.bytes)?
  }
  for entry in entries {
    if entry.ifindex == ifindex and entry.family == prefix.family
      and entry.prefix_length == prefix.bits and entry.address == expected {
      return Ok(true)
    }
  }
  Ok(false)
}

proc adapter_process_alive(record: AdapterRecord) -> Result[Bool, Error] {
  let entries = process.list()?
  for entry in entries {
    if entry.pid == record.pid {
      if entry.status == "Z" or entry.status == "X" {
        return Ok(false)
      }
      let argv = entry.argv
      if argv.find(ADAPTER_PREFIX) != null and argv.find(record.state_file) != null
        and argv.find(record.wg_bind) != null and argv.find(record.underlay_peer) != null {
        return Ok(true)
      }
      return Ok(false)
    }
  }
  Ok(false)
}

proc adapter_pids(state_file: Str) -> Result[List[Int], Error] {
  let entries = process.list()?
  var pids: List[Int] = []
  for entry in entries {
    if entry.status != "Z" and entry.status != "X" {
      let argv = entry.argv
      if argv.find(ADAPTER_PREFIX) != null and argv.find(state_file) != null {
        pids = [@pids, entry.pid]
      }
    }
  }
  Ok(pids)
}

proc stop_adapter_state_file(state_file: Str) -> Result[Unit, Error] {
  let initial = adapter_pids(state_file)?
  for pid in initial {
    let _ = try { process.kill(pid, signal: "SIGTERM") }
  }
  var attempts = 0
  while attempts < 100 {
    if (adapter_pids(state_file)?).is_empty() { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  let remaining = adapter_pids(state_file)?
  for pid in remaining {
    let _ = try { process.kill(pid, signal: "SIGKILL") }
  }
  attempts = 0
  while attempts < 50 {
    if (adapter_pids(state_file)?).is_empty() { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  let stubborn = adapter_pids(state_file)?
  if !stubborn.is_empty() { fail f"adapter for {state_file} did not stop" }
  Ok(())
}

proc wait_adapter_ready(pid: Int, state_file: Str, state_path: Path) -> Result[Bool, Error] {
  var attempt = 0
  while attempt < 100 {
    let alive = (adapter_pids(state_file)?) |> any { |candidate| candidate == pid }
    if alive {
      if state_path.exists()? { return Ok(true) }
    } else {
      return Ok(false)
    }
    let _ = time.sleep(20ms)?
    attempt += 1
  }
  Ok(false)
}

proc write_node_state(config: node.NodeConfig, adapters: List[AdapterRecord]) -> Result[Unit, Error] {
  let state = NodeRecord(
    schema: STATE_SCHEMA, device: config.device, interface: config.interface, adapters: adapters,
  )
  let text = json.encode(state, pretty: true)?
  let path = fp"{node_state_text(config)}"
  path.write_atomic(f"{text}\n")
}

proc up_node(config: node.NodeConfig) -> Result[Unit, Error] {
  let state_dir = fp"{config.state_dir}"
  state_dir.mkdir()?
  let _ = wg.ensure_interface(config.interface)?
  wg.configure_device(config.interface, config.private_key, config.listen_port)?
  for address in config.addresses {
    rtnetlink.address_add(config.interface, address)?
  }
  rtnetlink.link_up(config.interface)?
  for route in config.routes {
    rtnetlink.route_add(config.interface, route)?
  }
  for peer in config.peers {
    let wg_port = node.parse_host_port(peer.adapter.wg_bind)?.port
    wg.add_peer(
      config.interface, peer.public_key, f"127.0.0.1:{wg_port}", peer.allowed_ips,
    )?
  }
  let existing = read_node_state(config)?
  var adapters: List[AdapterRecord] = []
  for peer in config.peers {
    let state_text = adapter_state_text(config, peer.device)
    let state_path = fp"{state_text}"
    let log_text = adapter_log_text(config, peer.device)
    let log_path = fp"{log_text}"
    var pid = 0
    var reused = false
    if let prior_state = existing {
      for prior in prior_state.adapters {
        if prior.device == peer.device and prior.state_file == state_text
          and prior.wg_bind == peer.adapter.wg_bind
          and prior.underlay_bind == peer.adapter.underlay_bind
          and prior.underlay_peer == peer.adapter.underlay_peer {
          if adapter_process_alive(prior)? {
            pid = prior.pid
            reused = true
          }
        }
      }
    }
    if !reused {
      state_path.remove()?
      let command = process.command_argv(
        config.adapter_binary,
        [
          ADAPTER_PREFIX, "--wg-bind", peer.adapter.wg_bind,
          "--wg-upstream", f"127.0.0.1:{config.listen_port}",
          "--underlay-bind", peer.adapter.underlay_bind,
          "--underlay-peer", peer.adapter.underlay_peer,
          "--state", state_text,
        ],
        detach: true,
        new_session: true,
        ignore_hup: true,
        stdout: log_path,
        stderr: log_path,
        stdout_append: true,
        stderr_append: true,
      )
      let spawned = process.spawn(command)?
      pid = spawned.pid
      let ready = wait_adapter_ready(pid, state_text, state_path)?
      if !ready {
        let _ = try { process.kill(pid, signal: "SIGKILL") }
        if log_path.exists()? {
          let text = log_path.read_text() ?? ""
          if writable(text) { eprint text.trim() }
        }
        fail f"adapter for {peer.device} did not become ready"
      }
    }
    adapters = [@adapters, AdapterRecord(
      device: peer.device, pid:, state_file: state_text, wg_bind: peer.adapter.wg_bind,
      underlay_bind: peer.adapter.underlay_bind, underlay_peer: peer.adapter.underlay_peer,
    )]
  }
  write_node_state(config, adapters)?
  print f"up device={config.device} interface={config.interface} peers={config.peers.len()}"
  Ok(())
}

proc down_node(config: node.NodeConfig) -> Result[Unit, Error] {
  let existing = read_node_state(config)?
  let state_path = fp"{node_state_text(config)}"
  if let state = existing {
    for adapter in state.adapters {
      stop_adapter_state_file(adapter.state_file)?
      let path = fp"{adapter.state_file}"
      path.remove()?
    }
    state_path.remove()?
  }
  for peer in config.peers {
    let state_text = adapter_state_text(config, peer.device)
    stop_adapter_state_file(state_text)?
    let path = fp"{state_text}"
    path.remove()?
  }
  wg.delete_interface(config.interface)?
  print f"down device={config.device} interface={config.interface}"
  Ok(())
}

proc status_node(config: node.NodeConfig) -> Result[Unit, Error] {
  var failures: List[Str] = []
  let link_found = rtnetlink.link_named(config.interface)?
  var ifindex = -1
  if let link = link_found {
    ifindex = link.ifindex
    if link.kind != "wireguard" {
      failures = [@failures, f"interface {config.interface} has kind '{link.kind}', expected wireguard"]
    }
    if !rtnetlink.is_link_up(link.flags) {
      failures = [@failures, f"interface {config.interface} is not up"]
    }
  } else {
    failures = [@failures, f"interface {config.interface} is missing"]
  }
  if ifindex >= 0 {
    let address_rows = rtnetlink.addresses()?
    for address in config.addresses {
      if !(address_matches(address_rows, ifindex, address)?) {
        failures = [@failures, f"address {address} is missing on {config.interface}"]
      }
    }
    let route_rows = rtnetlink.routes()?
    var actual_keys: List[Str] = []
    for route in route_rows {
      if route.ifindex == ifindex and route.table == RT_TABLE_MAIN and route.route_type == RTN_UNICAST {
        let family = match route.family {
          id.V4 => "v4"
          id.V6 => "v6"
        }
        actual_keys = [@actual_keys, f"{family}:{route.destination}/{route.prefix_length}"]
      }
    }
    var expected: Map[Bool] = {}
    for route in config.routes {
      let key = route_key(route)?
      expected[key] = true
      if !(key in actual_keys) {
        failures = [@failures, f"route {route} is missing on {config.interface}"]
      }
    }
    for address in config.addresses {
      expected[route_key(address)?] = true
    }
    for key in actual_keys {
      if !(key in expected) {
        failures = [@failures, f"unexpected route {key} on {config.interface}"]
      }
    }
  }
  let read = try { wg.get_device(config.interface)? }
  match read {
    Ok(device) => {
      if device.listen_port != config.listen_port {
        failures = [@failures, f"wireguard listen port is {device.listen_port}, expected {config.listen_port}"]
      }
      let expected_key = id.key_from_text(config.private_key)?
      if let actual_key = device.private_key {
        if actual_key != expected_key {
          failures = [@failures, "wireguard private key does not match the config"]
        }
      } else {
        failures = [@failures, "wireguard private key is not configured"]
      }
      if device.peers.len() != config.peers.len() {
        failures = [@failures, f"wireguard has {device.peers.len()} peers, expected {config.peers.len()}"]
      }
      for peer in config.peers {
        let peer_key = id.key_from_text(peer.public_key)?
        let wg_port = node.parse_host_port(peer.adapter.wg_bind)?.port
        let expected_endpoint = f"127.0.0.1:{wg_port}"
        var matched = false
        for actual in device.peers {
          if actual.public_key == peer_key {
            matched = true
            if (actual.endpoint ?? "") != expected_endpoint {
              failures = [@failures, f"peer {peer.device} endpoint is {actual.endpoint ?? "unset"}, expected {expected_endpoint}"]
            }
            if (actual.allowed_ips |> sort()) != (peer.allowed_ips |> sort()) {
              failures = [@failures, f"peer {peer.device} allowed IPs do not match the config"]
            }
          }
        }
        if !matched {
          failures = [@failures, f"peer {peer.device} is missing from wireguard"]
        }
      }
    }
    Err(problem) => {
      failures = [@failures, f"wireguard readback failed: {problem.message}"]
    }
  }
  let state = read_node_state(config)?
  if let recorded = state {
    if recorded.device != config.device or recorded.interface != config.interface {
      failures = [@failures, "node state file does not match this device and interface"]
    }
    for peer in config.peers {
      let state_text = adapter_state_text(config, peer.device)
      var found_record = false
      for adapter in recorded.adapters {
        if adapter.device == peer.device {
          found_record = true
          if adapter.state_file != state_text {
            failures = [@failures, f"adapter {peer.device} state file path does not match"]
          }
          if !(adapter_process_alive(adapter)?) {
            failures = [@failures, f"adapter {peer.device} pid {adapter.pid} is not running"]
          }
          let adapter_path = fp"{state_text}"
          if !(adapter_path.exists()?) {
            failures = [@failures, f"adapter {peer.device} state file is missing"]
          } else {
            let text = adapter_path.read_text() ?? ""
            if text.find("from_wg_pkts=") == null {
              failures = [@failures, f"adapter {peer.device} state file is malformed"]
            }
          }
        }
      }
      if !found_record {
        failures = [@failures, f"adapter {peer.device} is missing from node state"]
      }
    }
  } else {
    failures = [@failures, f"node state file {node_state_text(config)} is missing"]
  }
  if !failures.is_empty() {
    for line in failures {
      eprint f"status: {line}"
    }
    fail f"node {config.device} is not converged ({failures.len()} mismatches)"
  }
  print f"converged device={config.device} interface={config.interface} addresses={config.addresses.len()} routes={config.routes.len()} peers={config.peers.len()} adapters={config.peers.len()}"
  Ok(())
}

proc usage() {
  eprint "usage: xsh src/node/node.xsh up|down|status --config PATH"
  exit 2
}

var command = ""
var config_path = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "up" or argument == "down" or argument == "status" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--config" {
    if arg_index + 1 >= args.len() { usage() }
    config_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/node/node.xsh up|down|status --config PATH"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() or config_path.is_empty() { usage() }

let loaded = try { load_config(config_path)? }
let config = match loaded {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"config error: {problem.message}"
    exit 2
  }
}

match command {
  "up" => match (try { up_node(config)? }) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"up failed: {problem.message}"
      exit 1
    }
  }
  "down" => match (try { down_node(config)? }) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"down failed: {problem.message}"
      exit 1
    }
  }
  "status" => match (try { status_node(config)? }) {
    Ok(_) => ()
    Err(problem) => {
      eprint f"status failed: {problem.message}"
      exit 1
    }
  }
  else => usage()
}
