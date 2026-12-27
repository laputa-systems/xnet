##! Relay service CLI: `xsh src/relay/relay.xsh --config relay.json [--stop-file PATH]`.
##!
##! Validates the relay config, opens the TLS listener with `tls_accept`, serves
##! relay sessions with wall-clock binding expiry and token-bucket quotas until
##! the stop file appears or the process is signalled, and prints a statistics
##! summary. Frame-header logging never includes payload bytes.

use io
use net
use relay.config as config
use relay.queue as queue
use relay.server as server
use time
use unix

proc usage() {
  eprint "usage: xsh src/relay/relay.xsh --config PATH [--stop-file PATH]"
  exit 2
}

var config_path = ""
var stop_file = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--config" {
    if arg_index + 1 >= args.len() { usage() }
    config_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--stop-file" {
    if arg_index + 1 >= args.len() { usage() }
    stop_file = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/relay/relay.xsh --config PATH [--stop-file PATH]"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if config_path.is_empty() { usage() }

let loaded = try { config.load_config(fp"{config_path}")? }
let relay_config = match loaded {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"relay config error: {problem.message}"
    exit 2
  }
}

let listener = match (try { net.listen(relay_config.listen_host, relay_config.listen_port)? }) {
  Ok(bound) => bound
  Err(problem) => {
    eprint f"relay listen failed: {problem.message}"
    exit 1
  }
}
defer { let _ = listener.close() }
let port = listener.port
let server_config = server.ServerConfig(
  key: relay_config.grant_key,
  relay: relay_config.relay,
  now_ms: 0,
  capacity: relay_config.quota_capacity,
  per_second: relay_config.quota_per_second,
  queue_limit_bytes: queue.DEFAULT_LIMIT_BYTES,
  endpoints: relay_config.endpoints,
  cert_chain: relay_config.cert_chain,
  key_file: relay_config.key_file,
  connections: 1,
  max_connections: relay_config.max_connections,
  handshake_timeout_ms: relay_config.handshake_timeout_ms,
  idle_timeout_ms: relay_config.idle_timeout_ms,
  deadline_ms: 0,
  binding_ms: relay_config.binding_ms,
)
var stop_path: Path? = null
if !stop_file.is_empty() { stop_path = fp"{stop_file}" }
let _ = unix.signal_setup(["INT", "TERM"])?
print f"relay listening={relay_config.listen_host}:{port} relay={relay_config.relay}"
let _ = io.flush_stdout()
let outcome = try { server.serve_live(listener, server_config, stop_path, 0, 0, true, true)? }
match outcome {
  Ok(summary) => {
    print f"relay summary accepted={summary.accepted} binds={summary.binds} rejections={summary.rejections} forwarded_frames={summary.forwarded_frames} forwarded_bytes={summary.forwarded_bytes} backpressure={summary.backpressure}"
  }
  Err(problem) => {
    eprint f"relay failed: {problem.message}"
    exit 1
  }
}
