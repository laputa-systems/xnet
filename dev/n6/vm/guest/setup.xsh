##! N6-F-UNIT-003 proof-disk setup script (run as root by the Laputa CI boot
##! hook `04-workstation-proof.boot` through `/usr/bin/xsh`).
##!
##! Copies the trusted payload from the read-only proof disk
##! (`/run/laputa-proof/payload/`) to `/tmp/xnet-lab` (root-only), applies the
##! lab file modes (0700 directories, 0755 `bin/*` and `tools/*`, 0600
##! everything else including sources, certs, configs, invitations and SSH
##! keys), and installs the self-contained drill script to
##! `/usr/lib/laputa/xnet-drill.xsh` (0755) so the hook can spawn it detached.
##!
##! Only `/tmp/xnet-lab` and `/usr/lib/laputa/xnet-drill.xsh` are touched on
##! the installed system; nothing else is modified. The drill itself backs up,
##! temporarily edits and restores `/etc/oxish/accounts` for the peer-to-guest
##! SSH check.
##!
##! Prints `XNET_SETUP_OK payload=<n>` on success and exits 0; prints
##! `XNET_SETUP_FAILED <reason>` and exits 1 on any failure.

use fs
use io
use unix

const PROOF_DIR = "/run/laputa-proof"
const PAYLOAD_DIR = "/run/laputa-proof/payload"
const LAB_DIR = "/tmp/xnet-lab"
const DRILL_SOURCE = "/tmp/xnet-lab/guest/xnet-drill.xsh"
const DRILL_INSTALL_DIR = "/usr/lib/laputa"
const DRILL_DEST = "/usr/lib/laputa/xnet-drill.xsh"

type RequiredEntry = {path: Str, kind: Str}

const REQUIRED_ENTRIES: List[RequiredEntry] = [
  RequiredEntry(path: "lab.env", kind: "file"),
  RequiredEntry(path: "bin/xsh", kind: "file"),
  RequiredEntry(path: "bin/xnet-adapter", kind: "file"),
  RequiredEntry(path: "src", kind: "dir"),
  RequiredEntry(path: "tools/probe", kind: "file"),
  RequiredEntry(path: "tools/dns_client", kind: "file"),
  RequiredEntry(path: "tools/dns_stub", kind: "file"),
  RequiredEntry(path: "certs/ca.pem", kind: "file"),
  RequiredEntry(path: "config/agent.json", kind: "file"),
  RequiredEntry(path: "invite.bin", kind: "file"),
  RequiredEntry(path: "guest/xnet-drill.xsh", kind: "file"),
  RequiredEntry(path: "guest/labnet.xsh", kind: "file"),
  RequiredEntry(path: "guest/echo-servers.xsh", kind: "file"),
  RequiredEntry(path: "guest/lan-serve.xsh", kind: "file"),
  RequiredEntry(path: "guest/ssh-check.xsh", kind: "file"),
]

proc require_root() -> Result[Unit, Error] {
  let identity = unix.id()?
  if identity.euid != 0 { fail f"must run as root (euid {identity.euid})" }
  Ok(())
}

proc check_payload() -> Result[Unit, Error] {
  let payload = fp"{PAYLOAD_DIR}"
  let payload_kind = payload.kind()?
  if payload_kind == null { fail f"missing proof payload directory {PAYLOAD_DIR}" }
  if payload_kind != "dir" { fail f"{PAYLOAD_DIR} is not a directory" }
  for entry in REQUIRED_ENTRIES {
    let path = payload / entry.path
    let kind = path.kind()?
    if kind == null { fail f"missing payload/{entry.path}" }
    if kind != entry.kind { fail f"payload/{entry.path} is a {kind}, expected {entry.kind}" }
  }
  Ok(())
}

proc apply_lab_modes(lab: Path) -> Result[Int, Error] {
  var files = 0
  for entry in fs.walk(lab, gitignore: false, hidden: true)? {
    let relative = entry.path.relative_to(lab).display()
    if entry.kind == "dir" {
      if relative != "." {
        entry.path.chmod(0o700)?
      }
      continue
    }
    if entry.kind == "file" {
      files += 1
      let mode = if relative.starts_with("bin/") or relative.starts_with("tools/") {
        0o755
      } else {
        0o600
      }
      entry.path.chmod(mode)?
      continue
    }
    if entry.kind == "symlink" { continue }
    fail f"unexpected payload entry kind {entry.kind} at {relative}"
  }
  lab.chmod(0o700)?
  Ok(files)
}

proc install_drill() -> Result[Unit, Error] {
  let source = fp"{DRILL_SOURCE}"
  let source_kind = source.kind()?
  if source_kind != "file" { fail f"{DRILL_SOURCE} is not a regular file" }
  let install_dir = fp"{DRILL_INSTALL_DIR}"
  let dir_kind = install_dir.kind()?
  if dir_kind == null {
    install_dir.mkdir(parents: true)?
    install_dir.chmod(0o755)?
  } else if dir_kind != "dir" {
    fail f"{DRILL_INSTALL_DIR} is a {dir_kind}, not a directory"
  }
  let _ = fs.install(source, fp"{DRILL_DEST}", mode: 0o755, parents: true, overwrite: true)?
  let dest = fp"{DRILL_DEST}"
  let dest_kind = dest.kind()?
  if dest_kind != "file" { fail f"{DRILL_DEST} was not installed as a regular file" }
  let meta = dest.metadata()?
  if meta.mode % 4096 != 0o755 { fail f"{DRILL_DEST} mode is {meta.mode % 4096}, expected 755" }
  Ok(())
}

proc run_setup() -> Result[Int, Error] {
  let _ = require_root()?
  let _ = check_payload()?
  let lab = fp"{LAB_DIR}"
  let lab_kind = lab.kind()?
  if lab_kind != null and lab_kind != "dir" {
    fail f"{LAB_DIR} exists as a {lab_kind}, not a directory"
  }
  if lab_kind == null {
    lab.mkdir(parents: true)?
  }
  lab.chmod(0o700)?
  let payload = fp"{PAYLOAD_DIR}"
  let _ = fs.copy_tree(payload, lab, parents: true, overwrite: true, follow_symlinks: false)?
  let files = apply_lab_modes(lab)?
  let state = lab / "state"
  let state_kind = state.kind()?
  if state_kind == null {
    state.mkdir(parents: true)?
  } else if state_kind != "dir" {
    fail f"{LAB_DIR}/state is a {state_kind}, not a directory"
  }
  state.chmod(0o700)?
  let _ = install_drill()?
  Ok(files)
}

let outcome = try { run_setup()? }
match outcome {
  Ok(count) => {
    print f"XNET_SETUP_OK payload={count}"
    let _ = io.flush_stdout()
    exit 0
  }
  Err(problem) => {
    let reason = problem.message.fields() |> join("_")
    print f"XNET_SETUP_FAILED {reason}"
    let _ = io.flush_stdout()
    eprint f"setup: {problem.message}"
    let _ = io.flush_stderr()
    exit 1
  }
}
