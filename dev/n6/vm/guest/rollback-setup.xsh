##! N6-F-UNIT-002 installed Laputa generation rollback proof-disk setup script
##! (run as root during `rc.boot` by the Laputa CI proof hook
##! `04-workstation-proof.boot` through `/usr/bin/xsh`, after the generation
##! hook `02-installed-generation-proof.boot` settled this boot's
##! `LAPUTA_GENERATION_PROOF` action).
##!
##! Stages the read-only proof payload to `/tmp/xnet-lab` (tmpfs) and installs
##! the rollback drill to `/usr/lib/laputa/rollback-drill.xsh`; the drill
##! removes its own root-filesystem copy when it finishes so the next
##! generation activate/rollback saved-file check sees an untouched root.
##!
##! Maintains the persistent boot counter `/var/tmp/xnet-lab/boot` (the
##! installed STATE partition binds `/var`, so it is shared by both
##! generations); boot 1 writes the lab `/etc/xnet/agent.json` (0600) and keeps
##! the one-time invitation staged, later boots keep the config untouched and
##! stage no invitation. The xnet daemon is the image's packaged xinit service
##! `xnet`; this script only refuses when the running generation has no
##! packaged xnet.
##!
##! Prints `XNET_SETUP_OK <fields>` on success and exits 0; prints
##! `XNET_SETUP_FAILED <reason>` and exits 1 on any failure.

use fs
use io
use json
use unix

const PROOF_DIR = "/run/laputa-proof"
const PAYLOAD_DIR = "/run/laputa-proof/payload"
const LAB_DIR = "/tmp/xnet-lab"
const PERSIST_DIR = "/var/tmp/xnet-lab"
const DRILL_SOURCE = "/tmp/xnet-lab/guest/rollback-drill.xsh"
const DRILL_DEST = "/usr/lib/laputa/rollback-drill.xsh"
const PACKAGE_ROOT = "/usr/lib/xnet"
const CONFIG_DIR = "/etc/xnet"
const CONFIG_PATH = "/etc/xnet/agent.json"
const STATE_DIR = "/var/lib/xnet"
const RUN_DIR = "/run/xnet"
const UNIT_PATH = "/usr/lib/xinit/services/xnet.xsh"
## Same lab-only trust-policy regularization as stage 2: the shipped image
## already reads /var/lib/laputa/trust so the installed symlink is left alone.
const TRUST_POLICY_PATH = "/etc/laputa/trust-policy"
const UNIT_READ_NEEDLE = "read: [\"/usr\", \"/etc\", \"/proc\", \"/var/lib/xnet\""
const UNIT_READ_REPLACEMENT = "read: [\"/usr\", \"/etc\", \"/proc\", \"/var/lib/xnet\", \"/dev/null\""
const UNIT_TICK_NEEDLE = "tick_ms = 500,"
const UNIT_TICK_REPLACEMENT = "tick_ms = 200,"

type RequiredEntry = {path: Str, kind: Str}

const REQUIRED_ENTRIES: List[RequiredEntry] = [
  RequiredEntry(path: "lab.env", kind: "file"),
  RequiredEntry(path: "certs/ca.pem", kind: "file"),
  RequiredEntry(path: "config/agent.json", kind: "file"),
  RequiredEntry(path: "invite.bin", kind: "file"),
  RequiredEntry(path: "tools/probe", kind: "file"),
  RequiredEntry(path: "guest/rollback-drill.xsh", kind: "file"),
  RequiredEntry(path: "guest/labnet.xsh", kind: "file"),
  RequiredEntry(path: "guest/echo-servers.xsh", kind: "file"),
  RequiredEntry(path: "guest/lan-serve-udp.xsh", kind: "file"),
  RequiredEntry(path: "guest/digest.xsh", kind: "file"),
  RequiredEntry(path: "guest/wgprobe.xsh", kind: "file"),
  RequiredEntry(path: "guest/wgdiag.xsh", kind: "file"),
]

proc require_root() -> Result[Unit, Error] {
  let identity = unix.id()?
  if identity.euid != 0 { fail f"must run as root (euid {identity.euid})" }
  Ok(())
}

proc check_payload(entries: List[RequiredEntry]) -> Result[Unit, Error] {
  let payload = fp"{PAYLOAD_DIR}"
  let payload_kind = payload.kind()?
  if payload_kind == null { fail f"missing proof payload directory {PAYLOAD_DIR}" }
  if payload_kind != "dir" { fail f"{PAYLOAD_DIR} is not a directory" }
  for entry in entries {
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
      let mode = if relative.starts_with("tools/") { 0o755 } else { 0o600 }
      entry.path.chmod(mode)?
      continue
    }
    if entry.kind == "symlink" { continue }
    fail f"unexpected payload entry kind {entry.kind} at {relative}"
  }
  lab.chmod(0o700)?
  Ok(files)
}

proc ensure_dir_tracked(path_text: Str, mode: Int) -> Result[Bool, Error] {
  let path = fp"{path_text}"
  let kind = path.kind()?
  if kind == null {
    path.mkdir(parents: true)?
    path.chmod(mode)?
    return Ok(true)
  }
  if kind != "dir" { fail f"{path_text} is a {kind}, not a directory" }
  Ok(false)
}

proc dir_word(created: Bool) -> Str {
  if created { "created" } else { "present" }
}

proc read_boot_counter() -> Result[Int, Error] {
  let path = fp"{PERSIST_DIR}/boot"
  let kind = path.kind()?
  if kind == null { return Ok(0) }
  if kind != "file" { fail f"{PERSIST_DIR}/boot is a {kind}, not a regular file" }
  let text = path.read_text()?
  let parsed = text.trim().parse_int() ?? -1
  if parsed < 0 { fail f"{PERSIST_DIR}/boot does not hold a boot number" }
  Ok(parsed)
}

proc package_present() -> Result[Bool, Error] {
  let required = [
    "/usr/lib/xnet/bin/xsh",
    "/usr/lib/xnet/bin/xnet-adapter",
    "/usr/lib/xnet/src/node/daemon.xsh",
    UNIT_PATH,
  ]
  for path_text in required {
    let kind = fp"{path_text}".kind()?
    if kind != "file" { return Ok(false) }
  }
  Ok(true)
}

proc enable_ipv6_sysctl() -> Result[Str, Error] {
  ## Same runtime IPv6 sysctl as stage 2: laputa-net ships disable_ipv6=1 and
  ## the qemu-workstation profile omits laputa-net-ipv6, so wg0's fd00::/128
  ## addresses need it re-enabled for this disposable boot.
  let all_path = fp"/proc/sys/net/ipv6/conf/all/disable_ipv6"
  let default_path = fp"/proc/sys/net/ipv6/conf/default/disable_ipv6"
  let kind = all_path.kind()?
  if kind != "file" { return Ok("absent") }
  let before = all_path.read_text()?.trim()
  let _ = all_path.write("0")?
  if default_path.kind()? == "file" {
    let _ = default_path.write("0")?
  }
  let after = all_path.read_text()?.trim()
  if after == "0" and before == "0" { return Ok("already-enabled") }
  Ok(f"enabled was={before} now={after}")
}

proc install_drill() -> Result[Str, Error] {
  let source = fp"{DRILL_SOURCE}"
  let source_kind = source.kind()?
  if source_kind != "file" { fail f"{DRILL_SOURCE} is not a regular file" }
  let install_dir = fp"/usr/lib/laputa"
  let dir_kind = install_dir.kind()?
  var created = "existing"
  if dir_kind == null {
    install_dir.mkdir(parents: true)?
    install_dir.chmod(0o755)?
    created = "created"
  } else if dir_kind != "dir" {
    fail f"/usr/lib/laputa is a {dir_kind}, not a directory"
  }
  let _ = fs.install(source, fp"{DRILL_DEST}", mode: 0o755, parents: true, overwrite: true)?
  let dest = fp"{DRILL_DEST}"
  let dest_kind = dest.kind()?
  if dest_kind != "file" { fail f"{DRILL_DEST} was not installed as a regular file" }
  ## staged on tmpfs so the drill knows to remove the directory with its own
  ## file: a new directory in the root filesystem would count as a saved file
  ## at the next activate/rollback check.
  if created == "created" {
    let _ = fp"{LAB_DIR}/laputa-dir-created".write("created\n", mode: 0o600)?
  }
  Ok(created)
}

proc regularize_trust_policy() -> Result[Str, Error] {
  let unit_text = match fp"{UNIT_PATH}".read_text() {
    Ok(value) => value,
    Err(_) => "",
  }
  if unit_text.find("/var/lib/laputa/trust") != null {
    return Ok("not-needed unit-reads-trust")
  }
  let path_text = TRUST_POLICY_PATH
  let kind = fp"{path_text}".kind()?
  if kind == null { return Ok("absent") }
  if kind == "file" { return Ok("regular-file") }
  if kind != "symlink" { return Ok(f"other-{kind}") }
  let raw = match fp"{path_text}".read_bytes() {
    Ok(value) => value,
    Err(_) => { return Ok("symlink-unreadable") },
  }
  let target = match fp"{path_text}".readlink() {
    Ok(value) => value.display(),
    Err(_) => "unknown",
  }
  let _ = fp"{PERSIST_DIR}/trust-policy.orig".write(raw, mode: 0o600)?
  let _ = fp"{PERSIST_DIR}/trust-policy.link".write(target + "\n", mode: 0o600)?
  let _ = fp"{path_text}".remove()?
  let _ = fp"{path_text}".write(raw, mode: 0o644)?
  let after = fp"{path_text}".kind()?
  if after != "file" { fail f"{path_text} is not a regular file after regularization ({after ?? "absent"})" }
  Ok(f"regularized link_target={target}")
}

proc patch_xnet_unit() -> Result[Str, Error] {
  let path_text = UNIT_PATH
  let kind = fp"{path_text}".kind()?
  if kind == null { return Ok("absent") }
  if kind != "file" { fail f"{path_text} is a {kind}, not a regular file" }
  let original = fp"{path_text}".read_text()?
  let has_null = original.find(UNIT_READ_REPLACEMENT) != null or original.find("\"/dev/null\"") != null
  let has_tick = original.find(UNIT_TICK_REPLACEMENT) != null or original.find(UNIT_TICK_NEEDLE) == null
  if has_null and has_tick {
    return Ok("none shipped-unit-ok")
  }
  var patched = original
  var applied: List[Str] = []
  if !has_null {
    if patched.find(UNIT_READ_NEEDLE) == null {
      return Ok("unmatched confine-read")
    }
    patched = patched.replace(UNIT_READ_NEEDLE, with: UNIT_READ_REPLACEMENT)
    applied = [@applied, "confine-read+dev-null"]
  }
  if !has_tick {
    if patched.find(UNIT_TICK_NEEDLE) == null {
      return Ok("unmatched tick")
    }
    patched = patched.replace(UNIT_TICK_NEEDLE, with: UNIT_TICK_REPLACEMENT)
    applied = [@applied, "tick-ms=200"]
  }
  let backup = fp"{PERSIST_DIR}/xnet-unit.orig"
  if backup.kind()? == null {
    let _ = backup.write(original, mode: 0o600)?
  }
  let meta = fp"{path_text}".metadata()?
  let mode = meta.mode % 4096
  let _ = fp"{path_text}".write(patched, mode: mode)?
  Ok(f"applied={applied |> join(",")} backup={PERSIST_DIR}/xnet-unit.orig")
}

proc short_line(text: Str) -> Str {
  let joined = text.fields() |> join("_")
  if joined.byte_len() > 120 { joined[0..120] } else { joined }
}

proc run_setup() -> Result[Str, Error] {
  let _ = require_root()?
  let _ = check_payload(REQUIRED_ENTRIES)?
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
  let previous_boot = read_boot_counter()?
  let boot = previous_boot + 1
  let _ = ensure_dir_tracked(PERSIST_DIR, 0o700)?
  let _ = fp"{PERSIST_DIR}/boot".write(f"{boot}\n", mode: 0o600)?
  if !package_present()? {
    fail f"boot {boot}: the running generation ships no packaged xnet under {PACKAGE_ROOT}"
  }
  let run_created = ensure_dir_tracked(RUN_DIR, 0o700)?
  let etc_created = ensure_dir_tracked(CONFIG_DIR, 0o755)?
  let _ = fs.install(fp"{LAB_DIR}/certs/ca.pem", fp"{CONFIG_DIR}/ca.pem", mode: 0o600, parents: true, overwrite: true)?
  var config_action = "preserved"
  if boot == 1 {
    let _ = fs.install(fp"{LAB_DIR}/config/agent.json", fp"{CONFIG_PATH}", mode: 0o600, parents: true, overwrite: true)?
    config_action = "written"
  } else {
    let cfg_kind = fp"{CONFIG_PATH}".kind()?
    if cfg_kind != "file" { fail f"boot {boot}: {CONFIG_PATH} is missing; enrollment state was not preserved" }
    let _ = fp"{LAB_DIR}/invite.bin".remove(missing_ok: true)?
  }
  let invite_action = if boot == 1 { "staged" } else { "absent" }
  let trust_action = regularize_trust_policy()?
  let ipv6_action = enable_ipv6_sysctl()?
  let state_created = ensure_dir_tracked(STATE_DIR, 0o700)?
  let drill_dir = install_drill()?
  let unit_patch = patch_xnet_unit()?
  let _ = fp"{LAB_DIR}/boot".write(f"{boot}\n", mode: 0o600)?
  let _ = fp"{LAB_DIR}/install-mode".write("packaged\n", mode: 0o600)?
  var profile_text = "unknown"
  match fp"/run/laputa-running-generation.json".read_text() {
    Ok(value) => {
      match json.decode(value) {
        Ok(doc) => {
          match (json.get(doc, ["profile"], "")).require(Str) {
            Ok(found) => { if !found.is_empty() { profile_text = found } },
            Err(_) => (),
          }
        },
        Err(_) => (),
      }
    }
    Err(_) => (),
  }
  Ok(f"payload={files} boot={boot} install=packaged profile={profile_text} drill_dir={drill_dir} config={config_action} invite={invite_action} ca=staged trust_policy={trust_action} ipv6_sysctl={ipv6_action} unit_patch={unit_patch} etc_xnet={dir_word(etc_created)} state_dir={dir_word(state_created)} run_dir={dir_word(run_created)}")
}

let outcome = try { run_setup()? }
match outcome {
  Ok(summary) => {
    print f"XNET_SETUP_OK {summary}"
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
