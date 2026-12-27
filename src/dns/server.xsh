##! Bounded UDP DNS daemon CLI for the mesh zone, split DNS and upstream
##! forwarding.
##!
##! Usage: xsh src/dns/server.xsh --zone zone.json --split split.json
##!   --listen 127.0.0.1:5353 [--upstream HOST:PORT] [--max-queries N]
##!   [--stop-file PATH]

use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use dns.udp as udp
use json

const MAX_JSON_BYTES = 4194304

proc error_text(failure: Error) -> Str {
  match failure {
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Bounds { limit, received } => f"bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"stale generation {generation}, current {current}"
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"expired at {deadline_ms} before {now_ms}"
    else => failure.message
  }
}

proc usage() {
  eprint "usage: xsh src/dns/server.xsh --zone FILE --split FILE --listen HOST:PORT [--upstream HOST:PORT] [--max-queries N] [--stop-file PATH]"
  exit 2
}

proc parse_host_port(text: Str) -> Result[ctl.Endpoint, Error] {
  let parts = text.split(":")
  if parts.len() != 2 { return Err(xerr.XnetError.Invalid(f"endpoint {text} is not host:port")) }
  let host = parts[0]
  guard id.ipv4_ok(host) and id.canonical_ipv4(host)? == host else {
    return Err(xerr.XnetError.Invalid(f"endpoint host {host} is not canonical IPv4"))
  }
  let port_text = parts[1]
  let port = port_text.parse_int() ?? -1
  if port < 1 or port > 65535 or port_text != f"{port}" {
    return Err(xerr.XnetError.Invalid(f"endpoint port {port_text} is invalid"))
  }
  Ok(ctl.Endpoint(address: host, port:, family: .V4))
}

proc read_json(path_text: Str, label: Str) -> Result[Any, Error] {
  if path_text.is_empty() { return Err(xerr.XnetError.Invalid(f"--{label} is required")) }
  let path = fp"{path_text}"
  let meta = path.metadata()?
  if meta.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"{label} {path_text} is a {meta.kind}, not a regular file"))
  }
  if meta.size < 0 or meta.size > MAX_JSON_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_JSON_BYTES, received: meta.size))
  }
  json.read(path)
}

var zone_path = ""
var split_path = ""
var listen_text = ""
var upstream_text = ""
var stop_file = ""
var ready_file = ""
var max_queries = 0
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--zone" or argument == "--split" or argument == "--listen" or argument == "--upstream"
    or argument == "--max-queries" or argument == "--stop-file" or argument == "--ready-file" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--zone" { zone_path = value }
    if argument == "--split" { split_path = value }
    if argument == "--listen" { listen_text = value }
    if argument == "--upstream" { upstream_text = value }
    if argument == "--stop-file" { stop_file = value }
    if argument == "--ready-file" { ready_file = value }
    if argument == "--max-queries" {
      let parsed = value.parse_int() ?? -1
      if parsed < 0 {
        eprint f"invalid --max-queries {value}"
        exit 2
      }
      max_queries = parsed
    }
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if zone_path.is_empty() or split_path.is_empty() or listen_text.is_empty() { usage() }

let loaded = try {
  let zone_doc = read_json(zone_path, "zone")?
  let zone = zone_doc.require(dnsx.Zone)?
  let _ = dnsx.validate_zone(zone)?
  let split_doc = read_json(split_path, "split")?
  let split = split_doc.require(List[dnsx.SplitRule])?
  let _ = dnsx.validate_split(split, zone)?
  let listen = parse_host_port(listen_text)?
  var upstream: ctl.Endpoint? = null
  if !upstream_text.is_empty() {
    upstream = parse_host_port(upstream_text)?
  }
  let stop: Str? = if stop_file.is_empty() { null } else { stop_file }
  let ready: Str? = if ready_file.is_empty() { null } else { ready_file }
  let config = udp.ServerConfig(
    zone:, split:, listen_host: listen.address, listen_port: listen.port, upstream:,
    stop_file: stop, ready_file: ready, max_queries:, handle_signals: true,
  )
  udp.validate_config(config)?
}
match loaded {
  Ok(config) => {
    match udp.serve(config) {
      Ok(_) => ()
      Err(failure) => {
        eprint f"dns server failed: {error_text(failure)}"
        exit 1
      }
    }
  }
  Err(failure) => {
    eprint f"dns config error: {error_text(failure)}"
    exit 2
  }
}
