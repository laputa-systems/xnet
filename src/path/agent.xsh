##! Path agent CLI: `xsh src/path/agent.xsh --config path-agent.json [--stop-file PATH]`.
##!
##! Optional flags: `--listen HOST:PORT` (default `0.0.0.0:0`), `--once` (one
##! probe round) and `--max-ticks N` (N probe rounds; 0 is unlimited). Exits
##! cleanly when the stop file appears, a captured signal arrives or the
##! configured adapter pid disappears, and prints a summary.

use contracts.error as xerr
use contracts.identity as id
use fs
use io
use net
use path.agentlib as agent
use random
use unix

proc usage() {
  eprint "usage: xsh src/path/agent.xsh --config PATH [--stop-file PATH] [--listen HOST:PORT] [--once] [--max-ticks N]"
  exit 2
}

type ListenAddr = {host: Str, port: Int}

proc parse_listen(text: Str) -> Result[ListenAddr, Error] {
  let parts = text.split(":")
  if parts.len() != 2 or !id.ipv4_ok(parts[0]) {
    return Err(xerr.XnetError.Invalid(f"invalid listen address {text}"))
  }
  let port = parts[1].parse_int() ?? -1
  if port < 0 or port > 65535 { return Err(xerr.XnetError.Invalid(f"invalid listen port in {text}")) }
  Ok({host: parts[0], port: port})
}

var config_path = ""
var stop_file = ""
var listen_text = "0.0.0.0:0"
var once = false
var max_ticks = 0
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
  } else if argument == "--listen" {
    if arg_index + 1 >= args.len() { usage() }
    listen_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--once" {
    once = true
    arg_index += 1
  } else if argument == "--max-ticks" {
    if arg_index + 1 >= args.len() { usage() }
    max_ticks = args[arg_index + 1].parse_int() ?? -1
    if max_ticks < 0 { usage() }
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/path/agent.xsh --config PATH [--stop-file PATH] [--listen HOST:PORT] [--once] [--max-ticks N]"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if config_path.is_empty() { usage() }
let loaded = try { agent.load_config(fp"{config_path}")? }
let config = match loaded {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"path-agent config error: {problem.message}"
    exit 2
  }
}
let listen_parts = match (try { parse_listen(listen_text)? }) {
  Ok(parsed) => parsed
  Err(problem) => {
    eprint f"path-agent listen error: {problem.message}"
    exit 2
  }
}
let keytool_check = try { agent.validate_keytool_binary(config.keytool_binary)? }
match keytool_check {
  Ok(_) => ()
  Err(problem) => {
    eprint f"path-agent keytool error: {problem.message}"
    exit 2
  }
}
let tmp_name = f".xnet-path-{(random.secure_bytes(8)?).hex()}"
let tmp_dir = config.path_file.parent() / tmp_name
match (try { tmp_dir.mkdir(parents: false)? }) {
  Ok(_) => ()
  Err(problem) => {
    eprint f"path-agent temp dir failed: {problem.message}"
    exit 2
  }
}
tmp_dir.chmod(0o700)?
defer { let _ = tmp_dir.remove() }
let _ = unix.signal_setup(["INT", "TERM"])?
let sock = match (try { net.udp_bind(listen_parts.host, listen_parts.port)? }) {
  Ok(bound) => bound
  Err(problem) => {
    eprint f"path-agent bind failed: {problem.message}"
    exit 1
  }
}
defer { let _ = sock.close() }
var rounds = max_ticks
if once { rounds = 1 }
var stop_path: Path? = null
if !stop_file.is_empty() { stop_path = fp"{stop_file}" }
let listen_port = sock.port
print f"path-agent listening={listen_parts.host}:{listen_port} device={config.device} peer={config.peer}"
let _ = io.flush_stdout()
let outcome = try {
  agent.run_agent(config, sock, tmp_dir, rounds, stop_path, true, true, true)?
}
match outcome {
  Ok(summary) => {
    print f"path-agent done mode={summary.mode} endpoint={summary.endpoint} rounds={summary.rounds} probes_sent={summary.probes_sent} answers_received={summary.answers_received} answers_sent={summary.answers_sent} path_writes={summary.path_writes}"
  }
  Err(problem) => {
    eprint f"path-agent failed: {problem.message}"
    exit 1
  }
}
