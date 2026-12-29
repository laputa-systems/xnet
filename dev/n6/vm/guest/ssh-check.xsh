##! One XSH-over-xnet SSH round trip for the N6 installed-VM drill.
##!
##! Runs under the staged pinned XSH runtime (the drill itself uses only
##! modules the installed image XSH on the image ensures). Connects to the
##! peer's mesh address with the pinned host-key fingerprint, runs one XSH
##! source command through the operator login shell and checks the marker in
##! stdout.
##!
##! Usage: xsh ssh-check.xsh <host> <port> <user> <key_path> <host_key> <marker>
##! Prints `SSH_OK marker=<marker>` and exits 0, or `SSH_FAIL <reason>` and
##! exits 1.

use io
use ssh

proc usage() {
  eprint "usage: ssh-check.xsh <host> <port> <user> <key_path> <host_key> <marker>"
  exit 2
}

if args.len() != 6 { usage() }
let host = args[0]
let port = args[1].parse_int() ?? -1
let user = args[2]
let key_text = args[3]
let host_key = args[4]
let marker = args[5]
if host.is_empty() or port < 1 or user.is_empty() or key_text.is_empty() or marker.is_empty() {
  usage()
}

pure short_text(text: Str) -> Str {
  let joined = text.fields() |> join("_")
  if joined.is_empty() {
    "unknown"
  } else if joined.byte_len() > 160 {
    joined[0..160]
  } else {
    joined
  }
}

proc attempt() -> Result[Str, Str] {
  if !host_key.starts_with("SHA256:") {
    return Err("alpha-fingerprint-invalid")
  }
  let options = {
    host: host,
    port: port,
    user: user,
    key: fp"{key_text}",
    host_key: host_key,
    timeout_ms: 15000,
  }
  let session = match ssh.connect(options) {
    Ok(value) => value,
    Err(problem) => { return Err(f"connect:{problem.message}") },
  }
  let command_source = f"print \"{marker}\""
  let outcome = match ssh.exec(session, command_source, {timeout_ms: 10000}) {
    Ok(result) => {
      if result.missing or result.exit_code != 0 {
        f"exec:exit={result.exit_code}"
      } else {
        match result.stdout.utf8() {
          Ok(text) => {
            if text.find(marker) != null { "" } else { "exec:marker-missing" }
          }
          Err(_) => "exec:stdout-not-utf8",
        }
      }
    }
    Err(problem) => f"exec:{problem.message}",
  }
  let _ = ssh.close(session)
  if outcome.is_empty() { Ok(marker) } else { Err(outcome) }
}

match attempt() {
  Ok(found) => {
    print f"SSH_OK marker={found}"
    let _ = io.flush_stdout()
    exit 0
  }
  Err(problem) => {
    print f"SSH_FAIL {short_text(problem)}"
    let _ = io.flush_stdout()
    exit 1
  }
}
