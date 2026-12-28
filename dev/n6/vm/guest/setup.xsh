#!/bin/xsh
##! N6-F-UNIT-003 proof-disk setup (runs as root from laputa's CI boot hook via
##! /usr/bin/xsh before the drill is spawned). Stages the read-only proof
##! payload to /tmp/xnet-lab and installs the drill to /usr/lib/laputa/.
use fs

const PROOF = "/run/laputa-proof"
const LAB = "/tmp/xnet-lab"
const DRILL = "/usr/lib/laputa/xnet-drill.xsh"

proc stage() -> Result[Unit, Error] {
  let lab = fp"{LAB}"
  lab.mkdir(parents: true)?
  let stats = fs.copy_tree(fp"{PROOF}/payload", lab, parents: true, overwrite: true)?
  (lab / "bin/xsh").chmod(0o755)?
  (lab / "bin/xnet-adapter").chmod(0o755)?
  for sec in ["config/agent.json", "invite.bin", "lab.env", "ssh/id_ed25519"] {
    let p = lab / sec
    if p.exists()? { p.chmod(0o600)? }
  }
  for priv in ["config", "certs", "ssh", "state", "tmp", "guest", "tools"] {
    let p = lab / priv
    if p.exists()? { p.chmod(0o700)? }
  }
  let guest = lab / "guest"
  for name in ["xnet-drill.xsh", "echo_loop.xsh", "net_serve.xsh", "net_fetch.xsh", "ssh_check.xsh"] {
    let p = guest / name
    if p.exists()? { p.chmod(0o755)? }
  }
  (lab / "tools/probe").chmod(0o755)?
  let dst = fp"{DRILL}"
  dst.parent().mkdir(parents: true)?
  fs.install(guest / "xnet-drill.xsh", dst, 0o755, overwrite: true)?
  print f"XNET_SETUP staged files={stats.files} dirs={stats.dirs} drill={DRILL}"
  Ok(())
}

match stage() {
  Ok(_) => print "XNET_SETUP_OK"
  Err(problem) => {
    eprint f"XNET_SETUP_FAILED {problem.message}"
    exit 1
  }
}
