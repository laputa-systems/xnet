# N6 native-compilation receipts (`N6-B-UNIT-002`)

Receipts for the compiled XSH artifacts and the `N6-B-UNIT-002` gates
(spec: [docs/n6-native-compilation.md](../../../../docs/n6-native-compilation.md)).
No compiled artifact exists yet; the XSH compiler side has not delivered one.
XSH-733 is now **P1** (elevated 2026-12-29, owner review `82dd243e`; the XSH
captain is raising it and planning xnet native compilation as a flagship
consumer alongside xld), and the closure checker (`closure-check.xsh`) and
gate harness (`measure.xsh`) are in place. The interpreted baseline has been
measured with them:

```sh
D=.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565
# closure manifest: --check fails on drift; --write regenerates deterministically
"$D/xsh" dev/n6/native-compile/closure-check.xsh --check
"$D/xsh" dev/n6/native-compile/closure.xsh --write
# interpreted baseline (size + idle memory + receipt throughput gate)
"$D/xsh" dev/n6/native-compile/measure.xsh --mode interpreted-baseline \
  --runtime "$D/xsh" --target x86_64-linux-musl --spawn \
  --throughput-receipt dev/n5/closure/receipts/direct-throughput.txt
# compiled candidate once XSH produces an artifact
"$D/xsh" dev/n6/native-compile/measure.xsh --mode compiled-candidate \
  --binary PATH [--adapter PATH] [--pid N | --spawn --spawn-arg V] \
  [--throughput-receipt receipt.txt] --out receipt.txt
```

Until a compiled artifact exists `N6-B-UNIT-002` stays `planned`. The
committed manifest SHA-256 is
`2d1ae3e0b42d95350fb9cb6e999b0b06974e564d36d98f2ecec74e4626516458`
(44 reachable modules, 18,137 lines, 701,383 B at `0787714`, after
`src/adapter/loop.xsh` joined the default entrypoints for `N6-B-UNIT-003`;
`closure-check.xsh --check` prints it and `closure-manifest.txt` below records
the earlier 42-module run).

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
| `closure-manifest.txt` | Reachable-closure manifest evidence: pinned XSH pair digest, `closure-check.xsh`/`closure.xsh --check` and `--write` output (same SHA), `tests/bootstrap/native_closure.xsh` coverage (7 tests), totals/capabilities summary, and the independent six-entry `xsht module-graph` cross-check (same reachable module set) |
| `baseline-interpreted.txt` | Interpreted-baseline harness proof (`measure.xsh --mode interpreted-baseline`, 2026-12-29, threadripper x86_64-linux-musl, source `13dd8c74`): size 31,960,612 B = pinned runtime 31,262,568 + src tree 698,044 (15.24× the 2 MiB target; adapter excluded and noted; recorded N5 closure with adapter 52,277,612 B), idle Pss 23,375,872 B (4.46× the 5 MiB target; distinct-inode runtime copy so PSS is not split with the harness), throughput receipt parsed `PASS` paced but `UNRUN` because the N5 receipt has no unpaced measurement; `GATE size=FAIL`, `GATE idle_memory=FAIL`, `GATE direct_throughput=UNRUN` |
| `m0-probe.txt` | M0 readiness probe: XSH captain status (no M0 artifact), XSH-733 reference, prebuilt `native-lex package` smoke on hello (2/3 functions compiled) and xnet modules (wire 9/36, codec 21/100, node 44/181, relay 36/130; daemon/agent/controller fail on the stale Dec 27 binary), static pure/proc counts, what is missing for a whole-program daemon, build-skip reason, and the concrete M0 ask to XSH; addendum records XSH-733 elevated to P1 (2026-12-29, owner review `82dd243e`) and points to the refreshed M0a/M0b asks and effectful surface in `docs/n6-native-compilation.md` §4.4/§8 |
| `m0b-hybrid-probe.txt` (+ `m0b-hybrid-probe/`) | M0b step-2 measurement-only probe: XSH debug `native-lex` (commit `ab9d4b64f`, sha256 `9b45048d…`, 190,322,944 B) `package` strict and `--hybrid` over all 7 closure entrypoints at xnet `0787714` (manifest sha256 `2d1ae3e0…`, 44 modules, 18,137 lines, 701,383 B); driver `dev/n6/native-compile/hybrid-probe.xsh`; per-entrypoint hybrid/strict compiled/total and boundary sites/functions; union 817 functions seen (812 closure + 5 embedded sqlite) = 482 compiled / 335 interpreted, 494 shared in ≥2 entrypoints (23 in all 7), 194 deduplicated boundary sites in 121 functions; 44 reachable modules (43 with functions: 5 fully compiled, 3 fully interpreted, 35 partly compiled; `src/contracts/error.xsh` has no functions) plus `<xsh-stdlib:sqlite>` 5 interpreted; 58 refusal constructs / 556 construct mentions; 185/330 closure interpreted functions capability-effectful vs 115 pure untranslatable, 16 captured state, 14 print/exit; raw normalized hybrid stdout per entrypoint in `m0b-hybrid-probe/`; measurement-only, no M0 artifact, no size/perf/gate claim |
| `m0b-hybrid-probe-step3a.txt` (+ `m0b-hybrid-probe-step3a/`) | M0b step-2 follow-up with XSH-733 step 3a (`xsh#1833`, head `5824e7ece`): XSH debug `native-lex` (sha256 `8bc81c37…`, 190,792,496 B) strict and `--hybrid` over the 7 closure entrypoints at xnet `8aef9f0` (manifest SHA-256 `370ea606…`; reachable 44 modules / 18,137 lines / 701,383 B unchanged); hybrid 1,358/1,819 (74.7%, was 1,172), strict 829/1,819 (45.6%, was 693), union 817 = 566 compiled / 251 interpreted (was 482/335), 494 shared (23 in all seven), boundary sites 220 in 113 functions deduplicated (per-entrypoint sum 552 → 527), compiled.rs `BOUNDARIES_N` cross-checked 7/7; measurement-only, no M0 artifact, `N6-B-UNIT-002` stays `planned` |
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

Drivers: `dev/n6/native-compile/measure.xsh` measures shipped size, samples idle
private memory (`/proc/<pid>/smaps_rollup` Pss/Private on Linux, RSS via
`process.stats` on the macOS reference), and parses the direct-throughput
`GATE` lines from a `dev/n5/closure/direct-throughput.sh`-style receipt (it
does not rerun the bench; an unpaced/line-rate measurement must be present in
the receipt for `GATE direct_throughput=PASS`). The bench drivers stay
`dev/n5/closure/closure-size.sh`, `idle-memory.sh` and `direct-throughput.sh`
with the unpaced blast mode added for a compiled client. For the interpreted
runtime floor on Linux, run the harness from a different XSH binary inode than
the measured runtime copy (or measure an external `--pid` from a non-XSH
driver): PSS splits pages shared with another process mapping the same
executable inode. Run targets on the pinned environment (sentry macOS arm64
for the reference row; threadripper x86_64 and local aarch64 Alpine containers
for the Linux gate rows).
