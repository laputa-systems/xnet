# N6 native-compilation receipts (`N6-B-UNIT-002`)

Receipts for the compiled XSH artifacts and the `N6-B-UNIT-002` gates
(spec: [docs/n6-native-compilation.md](../../../../docs/n6-native-compilation.md)).
No receipt exists for a compiled binary yet; the XSH compiler side has not
delivered one. Until then `N6-B-UNIT-002` stays `planned`.

Every receipt is plain text with `key=value` lines and observed command output,
and follows the repository evidence rules (`docs/acceptance.md`): exact source
commit, pinned XSH release and artifact digests, host/OS/kernel, commands,
observed output, and no estimates presented as measurements. A gate receipt
prints one line per target/process:

```text
target_compare ... bytes=<N> target_bytes=<N> ratio_to_target=<R>x gap_bytes=<G> status=PASS|OVER-TARGET|UNRUN
GATE <name>=PASS|FAIL|UNRUN
```

`qualification_claim=false` marks a measurement-only run; a gate receipt only
claims its gate when every target row passes. A skipped/unrun gate is recorded
as `UNRUN`, never as PASS.

## Files

| File | Content |
| --- | --- |
| `closure-manifest.txt` | Reachable-closure manifest evidence: pinned XSH pair digest, `closure.xsh --check` output (`tests/bootstrap/native_closure.xsh` runs the same check under `xsht test`), totals/capabilities summary, and the independent `xsht module-graph` cross-check (same reachable module set) |
| `compile-<target>.txt` | Compiled artifact receipt for one target: build command, XSH commit/release, xnet source commit + manifest SHA-256, artifact path/digest/bytes, static/no-dynamic-dependency check (`file`, `ldd`), reproducibility check (build twice, digest equality), compiler closure report vs manifest, size breakdown, interpreted/refused function report, size gate vs 2,097,152 B |
| `idle-memory-<target>.txt` | Running compiled daemon idle private memory: command, config/state, isolation (`--network none` container or fresh netns, loopback only), settle/sampling window, `/proc/<pid>/smaps_rollup` and `/proc/<pid>/status` samples (`Pss`, `Private_Clean`, `Private_Dirty`, `VmRSS`, `VmHWM`), loadavg context, median/last vs 5,242,880 B; kernel WireGuard memory recorded as not measured |
| `direct-throughput-<host>.txt` | Matched-condition throughput: host/image/kernel, load/uncontended evidence, MTU 1420 on veth and both `wg0`, inner 100.64.0.1/.2, baseline kernel WireGuard alone vs xnet compiled client direct path, paced workloads (1200 B×2000, 1200 B×20000) **and** the added unpaced/line-rate workload, repeats, offered/sink goodput, packet counts/loss, RTT p50/p95, ratio vs ≥95% gate |
| `functional-<target>.txt` | Namespace/soak parity run with compiled binaries substituted for `xsh src/...`: command, binary digests, the same n2/n3/daemon-soak PASS lines and zero-plaintext checks as the interpreted run |

## Required fields (all gate receipts)

```text
case=N6-B-UNIT-002
qualification_claim=false|true
date=<RFC3339 UTC>
source_commit=<xnet commit>
xsh_release=<release tag>
xsh_commit=<40-digit commit>
xsh_sha256=<artifact digest>
manifest_sha256=<sha256 of dev/n6/native-compile/closure.json>
manifest_check=closure-check ok ... (output)
target=<x86_64-linux-musl|aarch64-linux-musl|aarch64-apple-darwin>
host=<name> uname=<...> kernel=<...> loadavg=<...>
artifact=<path> sha256=<digest> bytes=<N> file=<...>
ldd=<"not a dynamic executable" or dependency list; Linux gate requires static>
build_twice_identical=PASS|FAIL|NA
compiler_closure_matches_manifest=PASS|FAIL
interpreted_or_refused_functions=<count and list or "none">
```

Suggested drivers (to be added/extended by the xnet native-compile lane when a
compiled artifact exists): reuse `dev/n5/closure/closure-size.sh` for size,
`dev/n5/closure/idle-memory.sh` for memory, and
`dev/n5/closure/direct-throughput.sh` for throughput with the unpaced blast
mode added. Run targets on the pinned environment (sentry macOS arm64 for the
reference row; threadripper x86_64 and local aarch64 Alpine containers for the
Linux gate rows).
