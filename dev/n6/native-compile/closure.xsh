##! Reachable-closure manifest for xnet's XSH native-compilation input (case N6-B-UNIT-002).
##!
##! Statically walks top-level `use` imports from a set of entrypoints under src/
##! and emits a deterministic JSON manifest: entrypoints, reachable and
##! unreachable modules with line and byte counts, transitively required XSH
##! standard modules and their discovered API calls, discovered method calls on
##! XSH values, and totals. Tests, dev harnesses and integrations are excluded:
##! they are not part of a shipped client.
##!
##! Usage (run from the repository root with the pinned XSH runtime):
##!   xsh dev/n6/native-compile/closure.xsh [--entry PATH]...
##!   xsh dev/n6/native-compile/closure.xsh --check
##!   xsh dev/n6/native-compile/closure.xsh --write
##!
##! `--entry PATH` replaces the default entrypoint set; PATH is repository
##! relative (for example src/node/agent.xsh). `--check` compares the emitted
##! manifest byte for byte with dev/n6/native-compile/closure.json, prints the
##! manifest SHA-256 and exits non-zero when the committed copy is stale.
##! `--write` regenerates dev/n6/native-compile/closure.json in its
##! deterministic sorted format (sorted keys and lists, trailing newline) and
##! prints its SHA-256. Only the default entrypoint set may be written, so a
##! partial manifest cannot replace the committed input XSH pins as the
##! specialization input.
##!
##! `closure-check.xsh` is the same CLI under the reference-checker name XSH-733
##! expects; both delegate to `closure_lib.xsh`.
##!
##! Exit status: 0 success or matching `--check`; 1 stale or missing committed
##! manifest, or a missing default entrypoint; 2 invalid usage or an `--entry`
##! path that is not a module under src/.
##!
##! Manifest compatibility: schema_version is 1. Readers must reject any other
##! schema_version; unknown fields are ignored, and new fields are additive.

use closure_lib

closure_lib.run_cli(args)
