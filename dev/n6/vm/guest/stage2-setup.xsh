##! N6-F-UNIT-005 stage-2 proof-disk setup script (run as root during
##! `rc.boot` by the Laputa CI proof hook `04-workstation-proof.boot` through
##! `/usr/bin/xsh`). This is the only thing the proof hook is used for on
##! stage 2: staging the guest drill and lab inputs. The xnet daemon itself is
##! started by the image's `xinit` service `xnet` (packaged, or the
##! provisional lab unit this script writes only when the image does not ship
##! the laputa package).
##!
##! Steps:
##!   - copy the read-only proof payload to `/tmp/xnet-lab` (root-only);
##!   - maintain the persistent boot counter `/var/tmp/xnet-lab/boot` (the
##!     installed STATE partition binds `/var`, so it survives the reboot);
##!   - boot 1 only: write the lab AgentConfig `/etc/xnet/agent.json` (0600)
##!     and stage the one-time invitation `/tmp/xnet-lab/invite.bin`; later
##!     boots leave `/etc/xnet/agent.json` untouched and stage no invitation;
##!   - ensure `/run/xnet` (tmpfs) exists for the service's stop/reload files;
##!   - if the image ships the laputa xnet package, use it as installed
##!     (`install=packaged`); otherwise install the staged payload into
##!     `/usr/lib/xnet` and write a provisional lab xinit unit
##!     `/usr/lib/xinit/services/xnet.xsh` (`install=provisional-lab`);
##!   - install the drill to `/usr/lib/laputa/stage2-drill.xsh` (0755).
##!
##! Prints `XNET_SETUP_OK <fields>` on success and exits 0; prints
##! `XNET_SETUP_FAILED <reason>` and exits 1 on any failure.

use bytes
use fs
use hash
use io
use unix

const PROOF_DIR = "/run/laputa-proof"
const PAYLOAD_DIR = "/run/laputa-proof/payload"
const LAB_DIR = "/tmp/xnet-lab"
const PERSIST_DIR = "/var/tmp/xnet-lab"
const DRILL_SOURCE = "/tmp/xnet-lab/guest/stage2-drill.xsh"
const DRILL_DEST = "/usr/lib/laputa/stage2-drill.xsh"
const PACKAGE_ROOT = "/usr/lib/xnet"
const CONFIG_DIR = "/etc/xnet"
const CONFIG_PATH = "/etc/xnet/agent.json"
const STATE_DIR = "/var/lib/xnet"
const RUN_DIR = "/run/xnet"
const UNIT_DIR = "/usr/lib/xinit/services"
const UNIT_PATH = "/usr/lib/xinit/services/xnet.xsh"
## Laputa installs the XSH TLS trust policy as a symlink to the active trust
## tree under /var/lib/laputa/trust, which the packaged xnet unit's read
## confinement does not cover. The lab replaces the symlink with a regular file
## of the same bytes (same path, under the admitted /etc) so the confined
## daemon can run its TLS handshake. Remove once the unit reads
## /var/lib/laputa/trust.
const TRUST_POLICY_PATH = "/etc/laputa/trust-policy"
## Lab-side, recorded, disposable-overlay patch of the installed xnet xinit
## unit pending laputa's rebuilt image:
##   (a) the unit's Landlock read list lacks /dev/null, so the daemon's
##       detached adapter spawn (stdin -> /dev/null) fails with EACCES;
##   (b) the unit's `--tick-ms 500` exceeds the daemon's probe RTT budget
##       (contracts.path.DIRECT_RTT_MS = 300; the daemon measures probe RTT at
##       tick granularity), so the direct path never upgrades. Stage 1 and
##       n3-daemon run the daemon at 200 ms.
## Original bytes are kept under the persistent lab dir; idempotent across
## boots (boot 2 sees the patched file). Remove once laputa ships both fixes.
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
  RequiredEntry(path: "ssh/id_ed25519", kind: "file"),
  RequiredEntry(path: "tools/probe", kind: "file"),
  RequiredEntry(path: "tools/dns_client", kind: "file"),
  RequiredEntry(path: "tools/dns_stub", kind: "file"),
  RequiredEntry(path: "guest/stage2-drill.xsh", kind: "file"),
  RequiredEntry(path: "guest/labnet.xsh", kind: "file"),
  RequiredEntry(path: "guest/echo-servers.xsh", kind: "file"),
  RequiredEntry(path: "guest/lan-serve-udp.xsh", kind: "file"),
  RequiredEntry(path: "guest/ssh-check.xsh", kind: "file"),
  RequiredEntry(path: "guest/digest.xsh", kind: "file"),
  RequiredEntry(path: "guest/wgprobe.xsh", kind: "file"),
  RequiredEntry(path: "guest/wgdiag.xsh", kind: "file"),
]

const PROVISIONAL_ENTRIES: List[RequiredEntry] = [
  RequiredEntry(path: "package/xsh", kind: "file"),
  RequiredEntry(path: "package/xnet-adapter", kind: "file"),
  RequiredEntry(path: "package/src", kind: "dir"),
]

proc provisional_unit_text() -> Str {
  """##! Provisional lab xinit service for xnet (written by the stage-2 lab when
##! the installed image does not yet ship the laputa xnet package).
## xinit service for the xnet node daemon.
export let service = {
  name: "xnet",
  kind: "longrun",
  command: process.command_argv(
    p"/usr/lib/xnet/bin/xsh",
    [
      "xsh",
      "/usr/lib/xnet/src/node/daemon.xsh",
      "--agent",
      "/etc/xnet/agent.json",
      "--stop-file",
      "/run/xnet/stop",
      "--reload-file",
      "/run/xnet/reload",
      "--tick-ms",
      "200",
    ],
    env: {XSH_MODULE_PATH: "/usr/lib/xnet/src", PATH: "/usr/bin:/bin"},
  ),
  targets: ["boot"],
  dependencies: {need: ["firewall", "net"]},
  restart: {mode: "always", delay_ms: 1000, max_delay_ms: 30000, stable_after_ms: 10000},
  logging: "append",
  confine: {
    read: ["/usr", "/etc", "/proc", "/var/lib/xnet", "/var/lib/laputa/trust", "/dev/null"],
    write: ["/etc/xnet", "/var/lib/xnet", "/run/xnet"],
    network: true,
  },
}
"""
}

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
      let mode = if relative.starts_with("bin/") or relative.starts_with("tools/")
        or relative == "package/xsh" or relative == "package/xnet-adapter" {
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
    "/usr/lib/xinit/services/xnet.xsh",
  ]
  for path_text in required {
    let kind = fp"{path_text}".kind()?
    if kind != "file" { return Ok(false) }
  }
  Ok(true)
}

proc install_provisional() -> Result[Unit, Error] {
  let pkg = fp"{LAB_DIR}/package"
  let _ = ensure_dir_tracked(PACKAGE_ROOT, 0o755)?
  let _ = ensure_dir_tracked(f"{PACKAGE_ROOT}/bin", 0o755)?
  let _ = fs.install(pkg / "xsh", fp"{PACKAGE_ROOT}/bin/xsh", mode: 0o755, parents: true, overwrite: true)?
  let _ = fs.install(pkg / "xnet-adapter", fp"{PACKAGE_ROOT}/bin/xnet-adapter", mode: 0o755, parents: true, overwrite: true)?
  let src_dest = fp"{PACKAGE_ROOT}/src"
  let src_kind = src_dest.kind()?
  if src_kind != null and src_kind != "dir" { fail f"{PACKAGE_ROOT}/src is a {src_kind}, not a directory" }
  let _ = fs.copy_tree(pkg / "src", src_dest, parents: true, overwrite: true, follow_symlinks: false)?
  for entry in fs.walk(src_dest, gitignore: false, hidden: true)? {
    if entry.kind == "dir" {
      entry.path.chmod(0o755)?
    } else if entry.kind == "file" {
      entry.path.chmod(0o644)?
    }
  }
  let _ = ensure_dir_tracked(CONFIG_DIR, 0o755)?
  let _ = ensure_dir_tracked(STATE_DIR, 0o700)?
  let _ = ensure_dir_tracked(UNIT_DIR, 0o755)?
  let unit = fp"{UNIT_PATH}"
  let unit_kind = unit.kind()?
  if unit_kind != null and unit_kind != "file" { fail f"{UNIT_PATH} is a {unit_kind}, not a regular file" }
  let _ = unit.write(provisional_unit_text(), mode: 0o644)?
  Ok(())
}

proc enable_ipv6_sysctl() -> Result[Str, Error] {
  ## laputa-net turns IPv6 off (disable_ipv6=1) and the qemu-workstation
  ## profile (composed from qemu-developer) omits laputa-net-ipv6, so the xnet
  ## daemon's fd00::/128 mesh addresses on wg0 fail with EACCES. The lab turns
  ## IPv6 back on for this disposable boot (runtime sysctl only); remove once
  ## laputa composes laputa-net-ipv6 into qemu-developer/qemu-workstation.
  let all_path = fp"/proc/sys/net/ipv6/conf/all/disable_ipv6"
  let default_path = fp"/proc/sys/net/ipv6/conf/default/disable_ipv6"
  let kind = all_path.kind()?
  if kind != "file" { return Ok("absent") }
  let before = all_path.read_text()?.trim()
  ## procfs rejects chmod, so write without a mode (a bare open/write).
  let _ = all_path.write("0")?
  if default_path.kind()? == "file" {
    let _ = default_path.write("0")?
  }
  let after = all_path.read_text()?.trim()
  if after == "0" and before == "0" { return Ok("already-enabled") }
  Ok(f"enabled was={before} now={after}")
}

proc install_optional_proof() -> Result[Str, Error] {
  ## The stage-2b lab may stage laputa's desktop proof (qemu-workstation-proof.xsh)
  ## so the drill can start it and the host can record LAPUTA_WORKSTATION_READY.
  let source = fp"{LAB_DIR}/guest/workstation-proof.xsh"
  let kind = source.kind()?
  if kind == null { return Ok("absent") }
  if kind != "file" { fail f"{LAB_DIR}/guest/workstation-proof.xsh is a {kind}, not a file" }
  let _ = fs.install(source, fp"/usr/lib/laputa/qemu-workstation-proof.xsh", mode: 0o755, parents: true, overwrite: true)?
  Ok("installed")
}

proc install_drill() -> Result[Unit, Error] {
  let source = fp"{DRILL_SOURCE}"
  let source_kind = source.kind()?
  if source_kind != "file" { fail f"{DRILL_SOURCE} is not a regular file" }
  let install_dir = fp"/usr/lib/laputa"
  let dir_kind = install_dir.kind()?
  if dir_kind == null {
    install_dir.mkdir(parents: true)?
    install_dir.chmod(0o755)?
  } else if dir_kind != "dir" {
    fail f"/usr/lib/laputa is a {dir_kind}, not a directory"
  }
  let _ = fs.install(source, fp"{DRILL_DEST}", mode: 0o755, parents: true, overwrite: true)?
  let dest = fp"{DRILL_DEST}"
  let dest_kind = dest.kind()?
  if dest_kind != "file" { fail f"{DRILL_DEST} was not installed as a regular file" }
  let meta = dest.metadata()?
  if meta.mode % 4096 != 0o755 { fail f"{DRILL_DEST} mode is {meta.mode % 4096}, expected 755" }
  Ok(())
}

proc regularize_trust_policy() -> Result[Str, Error] {
  ## A unit whose confine.read already covers the trust-policy symlink target
  ## needs no lab step; leave the installed symlink untouched.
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
  if kind == "file" {
    let raw = match fp"{path_text}".read_bytes() {
      Ok(value) => value,
      Err(_) => { return Ok("regular-file-unreadable") },
    }
    let digest = match hash.sha256(raw) {
      Ok(value) => value.hex(),
      Err(_) => "unknown",
    }
    return Ok(f"regular-file sha256={digest}")
  }
  if kind != "symlink" { return Ok(f"other-{kind}") }
  let raw = match fp"{path_text}".read_bytes() {
    Ok(value) => value,
    Err(_) => { return Ok("symlink-unreadable") },
  }
  let target = match fp"{path_text}".readlink() {
    Ok(value) => value.display(),
    Err(_) => "unknown",
  }
  let digest = match hash.sha256(raw) {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  let _ = fp"{PERSIST_DIR}/trust-policy.orig".write(raw, mode: 0o600)?
  let _ = fp"{PERSIST_DIR}/trust-policy.link".write(target + "\n", mode: 0o600)?
  let _ = fp"{path_text}".remove()?
  let _ = fp"{path_text}".write(raw, mode: 0o644)?
  let after = fp"{path_text}".kind()?
  if after != "file" { fail f"{path_text} is not a regular file after regularization ({after ?? "absent"})" }
  Ok(f"regularized sha256={digest} link_target={target}")
}

proc patch_xnet_unit() -> Result[Str, Error] {
  let path_text = UNIT_PATH
  let kind = fp"{path_text}".kind()?
  if kind == null { return Ok("absent") }
  if kind != "file" { fail f"{path_text} is a {kind}, not a regular file" }
  let original = fp"{path_text}".read_text()?
  let has_null = original.find(UNIT_READ_REPLACEMENT) != null or original.find("\"/dev/null\"") != null
  let has_tick = original.find(UNIT_TICK_REPLACEMENT) != null or original.find(UNIT_TICK_NEEDLE) == null
  let before_sha = match hash.sha256(bytes.from_text(original)) {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  if has_null and has_tick {
    return Ok(f"none shipped-unit-ok sha256={before_sha}")
  }
  var patched = original
  var applied: List[Str] = []
  if !has_null {
    if patched.find(UNIT_READ_NEEDLE) == null {
      return Ok(f"unmatched confine-read sha256={before_sha}")
    }
    patched = patched.replace(UNIT_READ_NEEDLE, with: UNIT_READ_REPLACEMENT)
    applied = [@applied, "confine-read+dev-null"]
  }
  if !has_tick {
    if patched.find(UNIT_TICK_NEEDLE) == null {
      return Ok(f"unmatched tick sha256={before_sha}")
    }
    patched = patched.replace(UNIT_TICK_NEEDLE, with: UNIT_TICK_REPLACEMENT)
    applied = [@applied, "tick-ms=200"]
  }
  let backup = fp"{PERSIST_DIR}/xnet-unit.orig"
  if backup.kind()? == null {
    match backup.write(original, mode: 0o600) {
      Ok(_) => (),
      Err(problem) => {
        eprint f"setup: unit backup failed: {problem.message}"
        return Ok(f"failed backup {short_line(problem.message)} sha256={before_sha}")
      },
    }
  }
  let meta = fp"{path_text}".metadata()?
  let mode = meta.mode % 4096
  match fp"{path_text}".write(patched, mode: mode) {
    Ok(_) => (),
    Err(problem) => {
      eprint f"setup: unit patch write failed: {problem.message}"
      return Ok(f"failed write {short_line(problem.message)} sha256={before_sha}")
    },
  }
  let after_sha = match hash.sha256(bytes.from_text(patched)) {
    Ok(value) => value.hex(),
    Err(_) => "unknown",
  }
  Ok(f"applied={applied |> join(",")} sha256={after_sha} orig_sha256={before_sha} backup={PERSIST_DIR}/xnet-unit.orig")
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
  let packaged = package_present()?
  var mode = "packaged"
  if !packaged {
    let _ = check_payload(PROVISIONAL_ENTRIES)?
    let _ = install_provisional()?
    mode = "provisional-lab"
  }
  let run_created = ensure_dir_tracked(RUN_DIR, 0o700)?
  let etc_created = ensure_dir_tracked(CONFIG_DIR, 0o755)?
  ## The packaged xinit unit confines the daemon to read /usr, /etc, /proc and
  ## /var/lib/xnet, so the lab CA the config names lives in /etc/xnet (lab
  ## file; re-staged each boot with identical bytes).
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
  let _ = install_drill()?
  let proof_action = install_optional_proof()?
  let unit_patch = patch_xnet_unit()?
  let _ = fp"{LAB_DIR}/boot".write(f"{boot}\n", mode: 0o600)?
  let _ = fp"{LAB_DIR}/install-mode".write(f"{mode}\n", mode: 0o600)?
  Ok(f"payload={files} boot={boot} install={mode} config={config_action} invite={invite_action} ca=staged trust_policy={trust_action} ipv6_sysctl={ipv6_action} unit_patch={unit_patch} etc_xnet={dir_word(etc_created)} state_dir={dir_word(state_created)} run_dir={dir_word(run_created)} workstation_proof={proof_action}")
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
