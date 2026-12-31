##! Select and exec a relay for netns and goodput qualification.
use process
use unix

let root = e"XNET_ROOT" ?? "/xnet"
let xsh = e"XNET_XSH" ?? "/xsh"
let check = !args.is_empty() and args[0] == "--check"

if let Ok(selected) = e"XNET_RELAY_BIN" {
  guard selected.starts_with("/") else {
    eprint f"XNET_RELAY_BIN must be an absolute path: {selected}"
    exit 1
  }
  let regular = run.status test -f $selected
  let executable = run.status test -x $selected
  if !regular.ok or !executable.ok {
    eprint f"invalid XNET_RELAY_BIN: {selected}"
    exit 1
  }
  if check {
    let digest = run.capture --text sha256sum $selected
    if !digest.status.ok {
      eprint f"cannot hash XNET_RELAY_BIN: {selected}"
      exit 1
    }
    let hash = digest.stdout.split(" ")[0]
    print f"relay-mode=compiled relay-bin={selected} sha256={hash}"
    exit 0
  }
  unix.exec(process.command_argv(selected, [selected, @args]))
} else {
  let executable = run.status test -x $xsh
  let regular = run.status test -f $xsh
  if !regular.ok or !executable.ok {
    eprint f"invalid XNET_XSH: {xsh}"
    exit 1
  }
  let primary = f"{root}/src/relay/relay.xsh"
  let fallback = f"{root}/src/relay/server.xsh"
  let primary_status = run.status test -f $primary
  let fallback_status = run.status test -f $fallback
  let entry = if primary_status.ok { primary } else if fallback_status.ok { fallback } else { "" }
  if entry.is_empty() {
    eprint "missing interpreted relay entrypoint"
    exit 1
  }
  if check {
    print f"relay-mode=interpreted relay-entry={entry}"
    exit 0
  }
  unix.exec(process.command_argv(xsh, [xsh, entry, @args]))
}
