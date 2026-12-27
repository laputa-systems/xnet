##! Static mesh node CLI for the N1 Linux vertical slice.
##!
##! `up` validates a `contracts.node.NodeConfig` and its config file, adapter
##! binary and state directory, reconciles the kernel WireGuard interface,
##! addresses, routes and peers through the platform netlink modules, and
##! starts one detached adapter per peer. `down` stops adapters, removes state
##! files whose derived path is a regular file inside the state directory, and
##! deletes the interface. `status` verifies convergence and exits non-zero with
##! diagnostics on stderr otherwise.
##!
##! Config files must be a regular non-symlink file owned by root or the
##! effective uid with no group or world permission bits (mode 0600).
##! State directory checks: state_dir is created mode 0700 and an existing one
##! must be a real directory owned by the effective uid (tightened to 0700).
##! Adapter state files are always derived as `<state_dir>/adapter-<device>.state`;
##! arbitrary paths from the node state JSON are never deleted. Adapter process
##! identity uses exact argv token equality: `process.list()` exposes argv as a
##! space-joined string, and every token of a valid adapter invocation is
##! space-free (config validation restricts paths to `[A-Za-z0-9._/-]` and
##! endpoints to `host:port`), so splitting on spaces recovers the exact argv.

use contracts.identity as id
use contracts.node as node
use contracts.routes as routes
use fs
use json
use platform.linux.rtnetlink as rtnetlink
use platform.linux.wg as wg
use process
use time
use unix

const STATE_SCHEMA = "xnet-node-state-v2"
const RT_TABLE_MAIN = 254
const RTN_UNICAST = 1
const ADAPTER_ARGV_LEN = 11
const ADAPTER_PREFIX = "xnet-adapter"

type AdapterRecord = {
  device: Str,
  pid: Int,
  state_file: Str,
  wg_bind: Str,
  wg_upstream: Str,
  underlay_bind: Str,
  underlay_peer: Str,
}

type NodeRecord = {
  schema: Str,
  device: Str,
  interface: Str,
  adapters: List[AdapterRecord],
}

pure adapter_state_name(device: Str) -> Str {
  f"adapter-{device}.state"
}

pure adapter_state_text(config: node.NodeConfig, device: Str) -> Str {
  f"{config.state_dir}/{adapter_state_name(device)}"
}

pure adapter_log_text(config: node.NodeConfig, device: Str) -> Str {
  f"{config.state_dir}/adapter-{device}.log"
}

pure node_state_name(config: node.NodeConfig) -> Str {
  f"node-{config.device}.json"
}

pure node_state_text(config: node.NodeConfig) -> Str {
  f"{config.state_dir}/{node_state_name(config)}"
}

pure adapter_upstream(config: node.NodeConfig) -> Str {
  f"127.0.0.1:{config.listen_port}"
}

pure permission_bits(mode: Int) -> Int {
  mode % 4096
}

pure group_write_set(perm: Int) -> Bool {
  (perm / 16) % 2 == 1
}

pure adapter_tokens(config: node.NodeConfig, peer: node.NodePeer) -> List[Str] {
  [
    ADAPTER_PREFIX, "--wg-bind", peer.adapter.wg_bind, "--wg-upstream",
    adapter_upstream(config), "--underlay-bind", peer.adapter.underlay_bind,
    "--underlay-peer", peer.adapter.underlay_peer, "--state",
    adapter_state_text(config, peer.device),
  ]
}

pure adapter_record(config: node.NodeConfig, peer: node.NodePeer, pid: Int) -> AdapterRecord {
  AdapterRecord(
    device: peer.device, pid:, state_file: adapter_state_text(config, peer.device),
    wg_bind: peer.adapter.wg_bind, wg_upstream: adapter_upstream(config),
    underlay_bind: peer.adapter.underlay_bind, underlay_peer: peer.adapter.underlay_peer,
  )
}

pure adapter_matches(config: node.NodeConfig, peer: node.NodePeer, running: AdapterRecord) -> Bool {
  running.device == peer.device
    and running.state_file == adapter_state_text(config, peer.device)
    and running.wg_bind == peer.adapter.wg_bind
    and running.wg_upstream == adapter_upstream(config)
    and running.underlay_bind == peer.adapter.underlay_bind
    and running.underlay_peer == peer.adapter.underlay_peer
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

proc load_config(path_text: Str) -> Result[node.NodeConfig, Error] {
  let path = fp"{path_text}"
  let meta = path.metadata()?
  if meta.kind != "file" { fail f"config {path_text} is a {meta.kind}, not a regular file" }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    fail f"config {path_text} is owned by uid {meta.uid}, expected root or {euid}"
  }
  let perm = permission_bits(meta.mode)
  if perm % 64 != 0 {
    fail f"config {path_text} is group or world accessible; use mode 0600"
  }
  let raw = json.read(path)?
  let config = raw.require(node.NodeConfig)?
  node.validate_node(config)
}

proc validate_adapter_binary(text: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let meta = path.metadata()?
  if meta.kind != "file" { fail f"adapter_binary {text} is a {meta.kind}, not a regular file" }
  let euid = (unix.id()?).euid
  if meta.uid != euid and meta.uid != 0 {
    fail f"adapter_binary {text} is owned by uid {meta.uid}, expected root or {euid}"
  }
  if meta.world_writable or group_write_set(permission_bits(meta.mode)) {
    fail f"adapter_binary {text} is group or world writable"
  }
  if !meta.owner_executable { fail f"adapter_binary {text} is not executable" }
  Ok(())
}

proc ensure_state_dir(text: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let euid = (unix.id()?).euid
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  if permission_bits(meta.mode) != 448 {
    path.chmod(0o700)?
    let tightened = path.metadata()?
    if tightened.kind != "dir" or permission_bits(tightened.mode) != 448 {
      fail f"state_dir {text} could not be tightened to mode 0700"
    }
  }
  Ok(())
}

proc check_state_dir(text: Str) -> Result[Unit, Error] {
  let path = fp"{text}"
  let kind = path.kind()?
  if kind == null { fail f"state_dir {text} does not exist" }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  let euid = (unix.id()?).euid
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  if permission_bits(meta.mode) != 448 { fail f"state_dir {text} is not mode 0700" }
  Ok(())
}

proc state_dir_usable(text: Str) -> Result[Bool, Error] {
  let path = fp"{text}"
  let kind = path.kind()?
  if kind == null { return Ok(false) }
  let meta = path.metadata()?
  if meta.kind != "dir" { fail f"state_dir {text} is a {meta.kind}, not a directory" }
  let euid = (unix.id()?).euid
  if meta.uid != euid { fail f"state_dir {text} is owned by uid {meta.uid}, expected {euid}" }
  Ok(true)
}

proc remove_state_file(state_dir: Str, name: Str) -> Result[Unit, Error] {
  if name.is_empty() or name == "." or name == ".." or "/" in name {
    fail f"refusing to remove unsafe state file name {name}"
  }
  if !(state_dir_usable(state_dir)?) { return Ok(()) }
  let path = fp"{state_dir}/{name}"
  let kind = path.kind()?
  if kind == null { return Ok(()) }
  let meta = path.metadata()?
  if meta.kind != "file" {
    fail f"refusing to remove {state_dir}/{name} because it is a {meta.kind}, not a regular file"
  }
  path.remove()
}

proc read_node_state(config: node.NodeConfig) -> Result[NodeRecord?, Error] {
  let path = fp"{node_state_text(config)}"
  let kind = path.kind()?
  if kind == null {
    let missing: NodeRecord? = null
    return Ok(missing)
  }
  let meta = path.metadata()?
  if meta.kind != "file" {
    fail f"node state {node_state_text(config)} is a {meta.kind}, not a regular file"
  }
  let raw = json.read(path)?
  let state = raw.require(NodeRecord)?
  if state.schema != STATE_SCHEMA {
    fail f"node state schema {state.schema} is not {STATE_SCHEMA}"
  }
  let found: NodeRecord? = state
  Ok(found)
}

proc write_node_state(config: node.NodeConfig, adapters: List[AdapterRecord]) -> Result[Unit, Error] {
  let state = NodeRecord(
    schema: STATE_SCHEMA, device: config.device, interface: config.interface, adapters:,
  )
  let text = json.encode(state, pretty: true)?
  let path = fp"{node_state_text(config)}"
  path.write_atomic(f"{text}\n")?
  path.chmod(0o600)
}

proc pid_alive(pid: Int) -> Result[Bool, Error] {
  let listed = process.list()?
  for entry in listed {
    if entry.pid == pid {
      if entry.status == "Z" or entry.status == "X" { return Ok(false) }
      return Ok(true)
    }
  }
  Ok(false)
}

proc adapter_processes(config: node.NodeConfig) -> Result[List[AdapterRecord], Error] {
  let listed = process.list()?
  let prefix = f"{config.state_dir}/adapter-"
  var found: List[AdapterRecord] = []
  for entry in listed {
    if entry.status == "Z" or entry.status == "X" { continue }
    let tokens = entry.argv.split(" ")
    if tokens.len() != ADAPTER_ARGV_LEN { continue }
    if tokens[0] != ADAPTER_PREFIX { continue }
    if tokens[1] != "--wg-bind" or tokens[3] != "--wg-upstream" or tokens[5] != "--underlay-bind"
      or tokens[7] != "--underlay-peer" or tokens[9] != "--state" { continue }
    let state_text = tokens[10]
    if !state_text.starts_with(prefix) or !state_text.ends_with(".state") { continue }
    let rest = state_text[prefix.byte_len()..state_text.byte_len() - 6]
    if rest.is_empty() or "/" in rest or !id.name_ok(rest) { continue }
    found = [@found, AdapterRecord(
      device: rest, pid: entry.pid, state_file: state_text, wg_bind: tokens[2],
      wg_upstream: tokens[4], underlay_bind: tokens[6], underlay_peer: tokens[8],
    )]
  }
  Ok(found)
}

proc stop_pid(pid: Int) -> Result[Unit, Error] {
  let _ = try { process.kill(pid, signal: "SIGTERM") }
  var attempts = 0
  while attempts < 100 {
    if !(pid_alive(pid)?) { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  let _ = try { process.kill(pid, signal: "SIGKILL") }
  attempts = 0
  while attempts < 50 {
    if !(pid_alive(pid)?) { return Ok(()) }
    let _ = time.sleep(20ms)?
    attempts += 1
  }
  fail f"process {pid} did not stop"
}

proc cleanup_spawned(config: node.NodeConfig, records: List[AdapterRecord]) {
  for record in records {
    let _ = try { stop_pid(record.pid)? }
    let _ = try { remove_state_file(config.state_dir, adapter_state_name(record.device)) }
  }
}

proc stop_stale_adapters(config: node.NodeConfig) -> Result[Unit, Error] {
  let processes = adapter_processes(config)?
  var kept: Map[Bool] = {}
  for running in processes {
    var matched = false
    for peer in config.peers {
      if adapter_matches(config, peer, running) and !(peer.device in kept) {
        matched = true
        kept[peer.device] = true
      }
    }
    if matched { continue }
    stop_pid(running.pid)?
    if id.name_ok(running.device) {
      remove_state_file(config.state_dir, adapter_state_name(running.device))?
    }
  }
  Ok(())
}

proc remove_stale_state_files(config: node.NodeConfig) -> Result[Unit, Error] {
  if !(state_dir_usable(config.state_dir)?) { return Ok(()) }
  let children = fs.children(fp"{config.state_dir}")?
  for child in children {
    let name = child.name
    if !name.starts_with("adapter-") { continue }
    if !name.ends_with(".state") and name.find(".state.tmp.") == null { continue }
    var device = ""
    if name.ends_with(".state") {
      if name.byte_len() > 14 { device = name[8..name.byte_len() - 6] }
    } else {
      let marker = name.find(".state.tmp.") ?? -1
      if marker > 8 { device = name[8..marker] }
    }
    var current = false
    for peer in config.peers {
      if adapter_state_name(peer.device) == name or (device != "" and peer.device == device) {
        current = true
      }
    }
    if current { continue }
    remove_state_file(config.state_dir, name)?
  }
  Ok(())
}

proc wait_adapter_ready(
  config: node.NodeConfig,
  peer: node.NodePeer,
  pid: Int,
  state_path: Path,
) -> Result[Unit, Error] {
  var attempt = 0
  while attempt < 100 {
    if !(pid_alive(pid)?) {
      let log_path = fp"{adapter_log_text(config, peer.device)}"
      let logged = (try { log_path.read_text()? }) ?? ""
      if !logged.is_empty() { eprint logged.trim() }
      fail f"adapter for {peer.device} exited before becoming ready"
    }
    let kind = state_path.kind()?
    if let found = kind {
      if found == "file" { return Ok(()) }
    }
    let _ = time.sleep(20ms)?
    attempt += 1
  }
  fail f"adapter for {peer.device} did not write its state file"
}

proc spawn_missing_adapters(
  config: node.NodeConfig,
  running: List[AdapterRecord],
) -> Result[List[AdapterRecord], Error] {
  var adapters: List[AdapterRecord] = []
  var spawned: List[AdapterRecord] = []
  let outcome = try {
    for peer in config.peers {
      var reused: Int? = null
      for active in running {
        if adapter_matches(config, peer, active) { reused = active.pid }
      }
      if let pid = reused {
        adapters = [@adapters, adapter_record(config, peer, pid)]
      } else {
        remove_state_file(config.state_dir, adapter_state_name(peer.device))?
        let state_text = adapter_state_text(config, peer.device)
        let log_path = fp"{adapter_log_text(config, peer.device)}"
        let command = process.command_argv(
          config.adapter_binary,
          adapter_tokens(config, peer),
          detach: true, new_session: true, ignore_hup: true,
          stdout: log_path, stderr: log_path, stdout_append: true, stderr_append: true,
        )
        let child = process.spawn(command)?
        let record = adapter_record(config, peer, child.pid)
        spawned = [@spawned, record]
        wait_adapter_ready(config, peer, child.pid, fp"{state_text}")?
        adapters = [@adapters, record]
      }
    }
    Ok(adapters)
  }
  match outcome {
    Ok(inner) => match inner {
      Ok(values) => Ok(values)
      Err(problem) => {
        cleanup_spawned(config, spawned)
        Err(problem)
      }
    }
    Err(problem) => {
      cleanup_spawned(config, spawned)
      Err(problem)
    }
  }
}

proc up_node(config: node.NodeConfig) -> Result[Unit, Error] {
  validate_adapter_binary(config.adapter_binary)?
  ensure_state_dir(config.state_dir)?
  stop_stale_adapters(config)?
  remove_stale_state_files(config)?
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
    wg.add_peer(config.interface, peer.public_key, f"127.0.0.1:{wg_port}", peer.allowed_ips)?
  }
  var desired_keys: Map[Bool] = {}
  for peer in config.peers {
    desired_keys[(id.key_from_text(peer.public_key)?).hex()] = true
  }
  let device = wg.get_device(config.interface)?
  for actual in device.peers {
    if !(actual.public_key.hex() in desired_keys) {
      wg.remove_peer(config.interface, id.key_text(actual.public_key)?)?
    }
  }
  var expected_routes: Map[Bool] = {}
  for route in config.routes {
    expected_routes[route_key(route)?] = true
  }
  for address in config.addresses {
    expected_routes[route_key(address)?] = true
  }
  let link = rtnetlink.link_named(config.interface)?
  guard let link_state = link else { fail f"interface {config.interface} is missing after configuration" }
  for row in rtnetlink.routes()? {
    if row.ifindex == link_state.ifindex and row.table == RT_TABLE_MAIN
      and row.route_type == RTN_UNICAST {
      let family = match row.family {
        id.V4 => "v4"
        id.V6 => "v6"
      }
      let key = f"{family}:{row.destination}/{row.prefix_length}"
      if !(key in expected_routes) {
        rtnetlink.route_delete(config.interface, f"{row.destination}/{row.prefix_length}")?
      }
    }
  }
  let running = adapter_processes(config)?
  let adapters = spawn_missing_adapters(config, running)?
  write_node_state(config, adapters)?
  print f"up device={config.device} interface={config.interface} peers={config.peers.len()}"
  Ok(())
}

proc down_node(config: node.NodeConfig) -> Result[Unit, Error] {
  var failures: List[Str] = []
  let scan = try { adapter_processes(config)? }
  match scan {
    Ok(found) => {
      for running in found {
        match (try { stop_pid(running.pid)? }) {
          Ok(_) => ()
          Err(problem) => { failures = [@failures, f"stop adapter {running.device}: {problem.message}"] }
        }
        if id.name_ok(running.device) {
          match (try { remove_state_file(config.state_dir, adapter_state_name(running.device))? }) {
            Ok(_) => ()
            Err(problem) => { failures = [@failures, problem.message] }
          }
        }
      }
    }
    Err(problem) => { failures = [@failures, f"adapter scan failed: {problem.message}"] }
  }
  let recorded = try { read_node_state(config)? }
  match recorded {
    Ok(state_opt) => {
      if let state = state_opt {
        for record in state.adapters {
          if id.name_ok(record.device) {
            match (try { remove_state_file(config.state_dir, adapter_state_name(record.device))? }) {
              Ok(_) => ()
              Err(problem) => { failures = [@failures, problem.message] }
            }
          }
        }
      }
    }
    Err(_) => ()
  }
  for peer in config.peers {
    match (try { remove_state_file(config.state_dir, adapter_state_name(peer.device))? }) {
      Ok(_) => ()
      Err(problem) => { failures = [@failures, problem.message] }
    }
  }
  match (try { remove_state_file(config.state_dir, node_state_name(config))? }) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  match (try { wg.delete_interface(config.interface)? }) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, f"delete interface {config.interface}: {problem.message}"] }
  }
  if !failures.is_empty() {
    for line in failures {
      eprint f"down: {line}"
    }
    fail f"down {config.device} reported {failures.len()} errors"
  }
  print f"down device={config.device} interface={config.interface}"
  Ok(())
}

proc status_node(config: node.NodeConfig) -> Result[Unit, Error] {
  var failures: List[Str] = []
  match (try { validate_adapter_binary(config.adapter_binary)? }) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
  match (try { check_state_dir(config.state_dir)? }) {
    Ok(_) => ()
    Err(problem) => { failures = [@failures, problem.message] }
  }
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
      for actual in device.peers {
        var known = false
        for peer in config.peers {
          if id.key_from_text(peer.public_key)? == actual.public_key { known = true }
        }
        if !known {
          failures = [@failures, f"wireguard has an unexpected peer {actual.public_key.hex()}"]
        }
      }
    }
    Err(problem) => {
      failures = [@failures, f"wireguard readback failed: {problem.message}"]
    }
  }
  let scan = try { adapter_processes(config)? }
  var running: List[AdapterRecord] = []
  match scan {
    Ok(found) => { running = found }
    Err(problem) => { failures = [@failures, f"adapter scan failed: {problem.message}"] }
  }
  for peer in config.peers {
    var matched = false
    var named = false
    for active in running {
      if active.device == peer.device { named = true }
      if adapter_matches(config, peer, active) { matched = true }
    }
    if !matched {
      if named {
        failures = [@failures, f"adapter for {peer.device} is running with arguments that do not match the config"]
      } else {
        failures = [@failures, f"adapter for {peer.device} is not running"]
      }
    }
    let state_text = adapter_state_text(config, peer.device)
    let state_path = fp"{state_text}"
    match (try { state_path.kind()? }) {
      Ok(kind_opt) => {
        if let kind = kind_opt {
          if kind != "file" {
            failures = [@failures, f"adapter state {state_text} is a {kind}, not a regular file"]
          } else {
            match (try { state_path.read_text()? }) {
              Ok(text) => {
                if text.find("from_wg_pkts=") == null or text.find("from_underlay_pkts=") == null {
                  failures = [@failures, f"adapter state file {state_text} is malformed"]
                }
              }
              Err(problem) => { failures = [@failures, f"adapter state {state_text}: {problem.message}"] }
            }
          }
        } else {
          failures = [@failures, f"adapter state file {state_text} is missing"]
        }
      }
      Err(problem) => { failures = [@failures, f"adapter state {state_text}: {problem.message}"] }
    }
  }
  for active in running {
    var expected = false
    for peer in config.peers {
      if adapter_matches(config, peer, active) { expected = true }
    }
    if !expected {
      failures = [@failures, f"unexpected adapter process pid {active.pid} for device {active.device}"]
    }
  }
  let state_attempt = try { read_node_state(config)? }
  match state_attempt {
    Ok(state_opt) => {
      if let state = state_opt {
        if state.device != config.device or state.interface != config.interface {
          failures = [@failures, "node state file does not match this device and interface"]
        }
        if state.adapters.len() != config.peers.len() {
          failures = [@failures, f"node state records {state.adapters.len()} adapters, config has {config.peers.len()} peers"]
        }
        for peer in config.peers {
          var found = false
          for record in state.adapters {
            if record.device == peer.device {
              found = true
              if record.state_file != adapter_state_text(config, peer.device) {
                failures = [@failures, f"node state adapter {peer.device} has an unexpected state file path"]
              }
              if record.wg_bind != peer.adapter.wg_bind or record.wg_upstream != adapter_upstream(config)
                or record.underlay_bind != peer.adapter.underlay_bind
                or record.underlay_peer != peer.adapter.underlay_peer {
                failures = [@failures, f"node state adapter {peer.device} does not match the config"]
              }
              if !(pid_alive(record.pid)?) {
                failures = [@failures, f"node state adapter {peer.device} pid {record.pid} is not running"]
              }
            }
          }
          if !found {
            failures = [@failures, f"node state has no adapter record for {peer.device}"]
          }
        }
        for record in state.adapters {
          var in_config = false
          for peer in config.peers {
            if peer.device == record.device { in_config = true }
          }
          if !in_config {
            failures = [@failures, f"node state records a stale adapter for unknown peer {record.device}"]
          }
        }
      } else {
        failures = [@failures, f"node state file {node_state_text(config)} is missing"]
      }
    }
    Err(problem) => {
      failures = [@failures, f"node state file is invalid: {problem.message}"]
    }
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
