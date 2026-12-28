##! Managed node agent CLI for N2/N3: enrollment, authenticated map sync,
##! key rotation and convergence status. Dataplane configuration uses only
##! platform netlink modules and the policy firewall; no ip/wg/nft shell-outs.
##! A long-running supervised node is `xsh src/node/daemon.xsh --agent PATH`.

use contracts.error as xerr
use contracts.node as node
use node.agentlib as agentlib
use time

proc status_command(config: node.AgentConfig, now_ms: Int, force_relay: Bool) -> Result[Unit, Error] {
  let report = agentlib.status_report(config, now_ms, force_relay)?
  print f"status device={config.device} generation={report.generation} expires_ms={report.expires_ms} active_peers={report.active_peers} converged={report.failures.is_empty()}"
  if !report.failures.is_empty() {
    for line in report.failures { eprint f"status: {line}" }
    fail f"node {config.device} is not converged ({report.failures.len()} mismatches)"
  }
  Ok(())
}

proc usage() {
  eprint "usage: xsh src/node/agent.xsh enroll|sync|rotate|status --agent PATH [--invitation PATH] [--now-ms N] [--mode direct|relay]"
  exit 2
}

var command = ""
var agent_path = ""
var invitation_path = ""
var now_text = ""
var mode_text = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "enroll" or argument == "sync" or argument == "rotate" or argument == "status" {
    if !command.is_empty() { usage() }
    command = argument
    arg_index += 1
  } else if argument == "--agent" {
    if arg_index + 1 >= args.len() { usage() }
    agent_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--invitation" {
    if arg_index + 1 >= args.len() { usage() }
    invitation_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--now-ms" {
    if arg_index + 1 >= args.len() { usage() }
    now_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--mode" {
    if arg_index + 1 >= args.len() { usage() }
    mode_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    eprint "usage: xsh src/node/agent.xsh enroll|sync|rotate|status --agent PATH [--invitation PATH] [--now-ms N] [--mode direct|relay]"
    eprint "       xsh src/node/daemon.xsh --agent PATH [--stop-file PATH] [--reload-file PATH] [--once] [--max-ticks N] [--tick-ms N]"
    exit 0
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() or agent_path.is_empty() { usage() }
if mode_text != "" and mode_text != "direct" and mode_text != "relay" {
  eprint f"invalid mode {mode_text}"
  usage()
}
if command == "enroll" and invitation_path.is_empty() { usage() }
if command != "enroll" and !invitation_path.is_empty() { usage() }
if (command == "enroll" or command == "rotate") and (now_text != "" or mode_text != "") { usage() }
var parsed_now = -1
if now_text != "" {
  parsed_now = now_text.parse_int() ?? -1
  if parsed_now < 0 {
    eprint f"invalid --now-ms {now_text}"
    usage()
  }
}
let force_relay = mode_text == "relay"
let require_keys = command != "enroll"
let loaded = agentlib.load_agent_config(agent_path, require_keys)
let config = match loaded {
  Ok(checked) => checked
  Err(problem) => {
    eprint f"config error: {problem.message}"
    exit 2
  }
}
match command {
  "enroll" => match agentlib.enroll_device(agent_path, invitation_path, config) {
    Ok(result) => print f"enrolled device={result.device} v4={result.v4} v6={result.v6}"
    Err(problem) => {
      eprint f"enroll failed: {agentlib.describe_error(problem)}"
      exit 1
    }
  }
  "rotate" => match agentlib.rotate_config(agent_path, config) {
    Ok(_) => print f"rotated device={config.device}"
    Err(problem) => {
      eprint f"rotate failed: {agentlib.describe_error(problem)}"
      exit 1
    }
  }
  "sync" => {
    let now_ms = if parsed_now >= 0 { parsed_now } else { time.now() }
    match agentlib.sync_dataplane(config, now_ms, force_relay, {}, true) {
      Ok(result) => {
        if result.dropped > 0 {
          eprint f"sync: filtered {result.dropped} invalid or inactive routes"
        }
        if result.live {
          print f"sync device={config.device} generation={result.generation} peers={result.peers} active={result.active}"
        } else {
          print f"sync device={config.device} lease-expired"
        }
      }
      Err(problem) => {
        eprint f"sync failed: {agentlib.describe_error(problem)}"
        exit 1
      }
    }
  }
  "status" => {
    let now_ms = if parsed_now >= 0 { parsed_now } else { time.now() }
    match status_command(config, now_ms, force_relay) {
      Ok(_) => ()
      Err(problem) => {
        eprint f"status failed: {agentlib.describe_error(problem)}"
        exit 1
      }
    }
  }
  else => usage()
}
