##! Reference checker for xnet's reachable-closure manifest (case N6-B-UNIT-002,
##! XSH-733): recomputes the reachable `use` module set from the declared
##! entrypoints over src/ and compares it with the committed
##! dev/n6/native-compile/closure.json.
##!
##! Usage (run from the repository root with the pinned XSH runtime):
##!   xsh dev/n6/native-compile/closure-check.xsh --check
##!   xsh dev/n6/native-compile/closure-check.xsh --write
##!   xsh dev/n6/native-compile/closure-check.xsh [--entry PATH]...
##!
##! The default entrypoints are src/node/daemon.xsh, src/node/agent.xsh,
##! src/node/node.xsh, src/path/agent.xsh, src/control/controller.xsh and
##! src/relay/relay.xsh. `--check` compares the recomputed manifest byte for
##! byte with the committed copy, prints its SHA-256 (the digest XSH pins as
##! the specialization input) and exits 1 on drift. `--write` regenerates the
##! committed manifest deterministically (sorted keys and lists, one trailing
##! newline) and prints its SHA-256; it accepts only the default entrypoints.
##! `--entry PATH` runs the same walk for a custom entrypoint set and prints
##! the manifest on stdout.
##!
##! Exit status: 0 success or matching `--check`; 1 stale or missing committed
##! manifest, or a missing default entrypoint; 2 invalid usage or an `--entry`
##! path that is not a module under src/.

use closure_lib

closure_lib.run_cli(args)
