##! Kernel WireGuard readiness probe for the N6 installed-VM drill.
##!
##! Runs under the staged xnet XSH runtime and resolves the `wireguard`
##! generic-netlink family, which is present exactly when the kernel carries
##! built-in (or module) WireGuard. Prints `wg_family_id=<id>` and exits 0 on
##! success; prints the error to stderr and exits 1 otherwise.

use io
use linux

let found = linux.genl_family_id("wireguard")
match found {
  Ok(family_id) => {
    print f"wg_family_id={family_id}"
    let _ = io.flush_stdout()
  }
  Err(problem) => {
    eprint f"wgprobe: {problem.message}"
    exit 1
  }
}
