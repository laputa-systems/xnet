# xnet qualification matrix

This directory freezes the qualification case IDs and the N0 baseline before N1.

| File | Purpose |
| --- | --- |
| `cases.json` | Machine-readable cases: one record per qualification case |
| `frozen-ids.txt` | Every case ID frozen at the N0 checkpoint, one per line |
| `tests/model/conformance_test.xsh` | Matrix schema and freeze validator run by `xsht test` |

The freeze checkpoint was lane-e commit `2b0e720` based on `0f53288` on `main`.
After that checkpoint, case IDs are fixed: additions are allowed, while
removals and renames need coordinator approval. The matrix was revalidated
after `main` advanced to `7474124` (contract revision `cb5b626`, N0 contract
review and acceptance docs); `N0-A-UNIT-011`, `N0-A-UNIT-012` and
`N0-E-MODEL-008` were added without changing existing IDs. The validator fails
if any ID in `frozen-ids.txt` is missing from `cases.json`.

## Case fields

Each object in `cases.json.cases` has these fields:

| Field | Meaning |
| --- | --- |
| `id` | Frozen case ID, `N<0-7>-<lane>-<method-code>-<seq3>` |
| `milestone` | Roadmap milestone `N0` through `N7` |
| `lane` | Owning lane letter: `A` coordinator, `B` packet/OS, `C` controller, `D` connectivity, `E` independent qualification, `F` SDK/consumers |
| `title` | Short case title |
| `requirement` | The roadmap or threat-model requirement this case qualifies, quoted or closely paraphrased from `docs/roadmap.md` exit evidence or `docs/threat-model.md` |
| `method` | One of the method labels below |
| `evidence` | Repo-relative paths, `path::test_name` selectors, placeholder receipt paths, or documents |
| `status` | Baseline status: `planned`, `implemented`, `failing` or `passing` |
| `notes` | Baseline facts, counts, seeds, gaps, or pending receipt names |

Method labels:

- `xsht contract/unit`
- `model/property`
- `netns real-kernel`
- `relay/TLS`
- `fuzz/parser`
- `negative/security`
- `benchmark`
- `manual review`

State after installed-VM rollback drill and daemon soak (2026-12-29): N0 (32/32), N1 (6/6), N2 (9/9), N4 (7/7) are `passing`; N3 has 10/11 `passing` with `N3-E-BENCH-001` `implemented` (accepted-bounded, rerun at matched MTU recorded). N5 has 5/5 frozen cases `passing` (`N5-B-UNIT-001`, `N5-E-FUZZ-001`, `N5-E-MODEL-001`, `N5-E-BENCH-001`, `N5-E-REVIEW-001` — the second independent review of frozen candidate `055a508` returned fit for N5 close); `N5-E-BENCH-002` (owner steering closure gates) is `planned` because the 2 MiB size and 5 MiB idle-memory targets are unmet with the current XSH-runtime architecture (direct throughput passes at 101.06%/100.24%; tradeoff options in `docs/n5-n6-plan.md`). N6 has 8 `passing` cases (long-running daemon reliability soak `N6-E-UNIT-001`: real-time `n3-soak` harness `dev/n6/soak/` with `run.xsh`/`run-host.xsh`/`set_ports.xsh`, chaos NAT rebinding/controller outage/relay restart/suspend-resume, bounded PSS/RSS/fd/threads/CPU; qualification receipt `dev/n6/soak/receipts/n6-daemon-soak.txt` `N6_SOAK PASS duration_s=14403 events=115 failures=0 pss_final_kb=9160 rss_max_kb=38256 fd_max=9 cpu_ms_per_s_mean=26` (xnet `5ebec4a`, seed `20261229`, 12 NAT + 29 controller + 45 relay + 29 suspend events, all bounds met, 927 samples, key fingerprints unchanged); smoke receipts `dev/n6/soak/receipts/smoke/` and `smoke-fix/`, failed qualification attempts with fixes `0e32f63`/`da38f81` in `dev/n6/soak/receipts/qualification-failed-run{1,2}/`; keytool convergence `N6-B-UNIT-001`; installed-VM integration `N6-F-UNIT-003` stage 1 with its limitations recorded, receipt `dev/n6/vm/receipts/laputa-desktop-vm.txt`; installed Laputa stage 2 `N6-F-UNIT-005` with both receipts `dev/n6/vm/receipts/laputa-stage2a-qemu-maintained.txt` (headless aarch64 `qemu-maintained`) and `dev/n6/vm/receipts/laputa-workstation-stage2-x86_64.txt` (x86_64 `qemu-workstation` desktop session exercised); rootless named-service streams `N6-F-UNIT-001` and `N6-F-NEG-001`, design `docs/n6-sdk.md`, tests `tests/sdk/` 46 tests, container receipt `dev/n6/sdk/receipts/n6-sdk.txt` 43 PASS / 0 FAIL / 10 SETUP at harness commit `30248ec`, independent review `docs/reviews/n6-sdk-review.md` APPROVE WITH NOTES on `ca75f36` after the MUST-FIX remediation; Iroh workload comparison `N6-E-BENCH-001`, `dev/bench/receipts/n6-iroh-comparison.{json,md}` — Iroh 1.4.1 direct UDP vs xnet receipts + same-window direct/relay C reruns, workload-level only with `qualification_claim=false`; consumer fixtures with rollback `N6-F-UNIT-002` — `docs/n6-consumer-fixtures.md`, `integrations/n6/`, receipts `dev/n6/consumers/receipts/n6-consumers.txt` (stats binary batches over the real SDK named stream + Laputa generation-record model), `dev/n6/consumers/receipts/n6-consumer-boxes.txt` (real `boxes` box provision/stream/revoke/rollback) and `dev/n6/consumers/receipts/laputa-vm-rollback.txt` — installed-VM Laputa generation rollback on the x86_64 `qemu-workstation` installed disk (laputa 354b1774 / PR #300 64c2ae9a, gen-1 disk 2e9a3de2… + gen-2 bundle 3556f9a1…, threadripper KVM QEMU 11.1.4): six alpha boots A–F (activate gen-1 fffb5cae… → gen-2 candidate 969e0c66… attempt 1 → `LAPUTA_GENERATION_FELL_BACK` → activate → `confirm,rollback` attempt 2 → confirm attempt 3, gen-1 current fallback gen-2, pending none) with persistent OVMF vars, bundle read-only `/dev/vdc`, xnet daemon pin 835038f9… (0.1.0-1) ↔ 6fa2a9df… (0.1.0-2) matching each running generation under xinit, sync generation 2 peers 1 path direct, UDP+TCP echo and enrollment-persist on boots B–F; 73 PASS / 0 FAIL drill + 7/7 host marker checks; the same drill also passed on the `qemu-maintained` x86_64 rollback pair, receipt `dev/n6/consumers/receipts/laputa-vm-rollback-maintained.txt` (gen-1 `fc107de3…` disk `46f9be72…` ↔ gen-2 `a9bbdaa9…` bundle `8da3d731…`, 73 PASS / 0 FAIL + 7/7 host); driver `dev/n6/vm/run.sh lab3-run` + `dev/n6/vm/guest/{rollback-setup,rollback-drill}.xsh`), 4 `implemented` cases (adapter convergence `N6-B-UNIT-003`: the XSH adapter transport loop runs under the daemon with `adapter_mode: "xsh"`, n6-adapter-xsh 7 PASS and relay/direct parity receipts in `dev/n6/adapter/receipts/` and `docs/n6-adapter.md`, C-adapter retirement A3 deferred by CoS decision 2026-12-29 13:18Z pending native compilation, XSH-729 remains open — not a pass; unified node daemon `N6-F-UNIT-004`: implemented and qualified in netns (`tests/netns/receipts/n3-daemon.txt` 8/8) and installed VM under `xinit` (`dev/n6/vm/receipts/` stage 1/2a/2b); daemon soak/stats gap now covered by `N6-E-UNIT-001` (`dev/n6/soak/`), remaining to passing is the idle-memory gate over 5 MiB (PSS 22–27 MB interpreted in the VM) — not a pass; sustainable low-loss throughput curves `N6-E-BENCH-002`: paced `dev/n6/goodput` `blast --rate-mbps` token bucket, `sink --wait-for-one`, sweep phases in `measure.xsh`, `run-host.xsh --only sweep`, `sweep-summary.xsh`, reduced five-path sweep receipts in `dev/n6/goodput/receipts/sweep/` with `summary.md`, full 5-repeat/full-point five-path sweep receipts in `dev/n6/goodput/receipts/sweep-full/sweep/` with `summary.md`, and the debug-hybrid compiled-relay relay sweep under `dev/n6/goodput/receipts/compiled-relay/`, documented in `docs/n6-goodput.md` — implemented, not passing: a release static-musl compiled relay row and the owner gate confirmations remain; compiled relay server `N6-B-UNIT-004`: harness staged (`measure.xsh --mode compiled-relay`, `--relay-bin` staging in netns/soak/goodput host drivers) and first gate receipt `dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt` for the CoS debug hybrid relay (`2bbf0d5f…`, XSH `3765de693`, xnet `cf2ce3ae`; not a release artifact, not static-musl, TLS accept interpreted, XSH-729 open): size OVER-TARGET vs the proposed 2 MiB target (185,766,144 B), idle Pss 80,670,720 B FAIL, `relay_throughput=FAIL` (saturation compiled/interpreted C 29.910/105.130 Mbps, XSH 24.370/98.770; relay CPU 3.9–4.5× interpreted), 7 netns sections + n3-bench PASS with the compiled relay (`tests/netns/receipts/compiled-relay/`), n3-soak unrun → `relay_functional=UNRUN` — implemented, not passing), and 1 `planned` case (`N6-B-UNIT-002`); N7 has 4 planned owner-gated cases. N6-B-UNIT-005 optimized hybrid execution-efficiency baseline (optimized vs debug hybrid vs interpreted relay; measurement-only, no gate claim; receipts `dev/n6/goodput/receipts/opt-baseline/`, `docs/n6-execution-efficiency.md`) is `implemented`. N6-B-UNIT-006 hybrid-compiled XSH adapter and dual-optimized configuration (principal review 2026-12-31T23:26Z; measurement-only, no gate claim; **measured 2027-01-01**: rebuilt optimized relay `527d28cc…` + compiled XSH adapter `55aecd1e…` 63,421,800 B, 48/77 functions — relay-xsh saturation 275.92 Mbps vs 203.49 interpreted (+35.6% / 1.36×) and 375.77 C control (73.4%); sweep ≤1% 200 → ≥250 Mbps; idle PSS compiled 35,405,824 B vs interpreted 21,743,616 B vs C 1,085,440 B; sampler 353/16,384 attributed, 100% in compiled functions, interpreted loop 97.8% unattributed; receipts `dev/n6/goodput/receipts/xsh-adapter/summary.md`, `dev/n6/native-compile/receipts/xsh-adapter-hybrid-measured.txt`, `docs/n6-execution-efficiency.md`) is `implemented`. Matrix totals: 90 cases — 77 passing, 7 implemented (`N3-E-BENCH-001` accepted-bounded; `N6-B-UNIT-003`; `N6-F-UNIT-004`; `N6-E-BENCH-002`; `N6-B-UNIT-004`; `N6-B-UNIT-005`; `N6-B-UNIT-006`), 6 planned (`N5-E-BENCH-002`, `N6-B-UNIT-002`, N7 4).

## Status semantics

- `passing`: the case has committed evidence in this repository (test
  selector, harness receipt or document) from a recorded reproducible run.
  Only `passing` counts as qualified.
- `implemented`: code or harness exists, but the acceptance evidence or
  independent verification is not complete. This is not a pass.
- `failing`: committed evidence shows the checked behavior fails. This blocks
  its gate.
- `planned`: no qualifying implementation or evidence exists yet. This blocks
  its gate.

A skipped, missing, placeholder or unreviewed case is never `passing`.
Evidence entries containing `placeholder` or `pending` are pointers to
receipts that do not exist yet and cannot back a `passing` case; the validator
enforces this.

## Denominator rules

1. The full matrix denominator is every case in `cases.json`.
2. Each milestone gate denominator is every case with that milestone. The N0
   gate is not met until every N0 case is `passing`; the same holds for N1,
   N2 and N3.
3. The N0-N3 required denominator is every case with milestone `N0`, `N1`,
   `N2` or `N3`. N4-N7 entries are skeletons: they stay in the full matrix
   denominator but are excluded from N0-N3 progress arithmetic.
4. Each case counts once. Several cases may cite one receipt, but no case is
   waived because another passes. There is no partial credit and no weighted
   score that can hide a missing case.
5. A milestone gate report names the denominator and every non-passing case:
   `milestone <N>: passing <P> / <D> (planned <a>, implemented <b>, failing <c>)`.
   A gate passes only when `P == D` and no failing case exists.
6. N4-N6 execution requires their roadmap gates and consumer-owner
   coordination; N7 requires explicit owner approval. Skeleton entries never
   authorize that work.
7. Removing or renaming a frozen case needs coordinator approval. A case
   judged unsupported is recorded in `notes` and remains in the denominator
   until the coordinator approves a removal; it is reported separately and
   never counted as passing.

Report categories stay separate: proven cases are `passing` with committed
evidence; untested-in-progress cases are `implemented`; broken cases are
`failing`; unimplemented or unverified cases are `planned`; unsupported cases
are named in notes with their owner decision.

## N1 completion (main `1db26eb`)

- Independent security review recorded in `docs/reviews/n1-review.md`; must-fix
  findings resolved in `6aa9e28` (node routes/allowed-ip/path validation) and
  lane B `bdc232c` (state/config/binary safety, adapter lifecycle, adapter C
  robustness), lane C `24c5d84` (firewall batching, unknown names, input
  files, IPv6 negatives).
- All six N1 receipts refreshed after the fixes: `dev/n1/receipts/n1-two-peers.txt`
  (22 PASS), `n1-applications.txt` (13 PASS), `n1-stock-wireguard.txt` (17 PASS)
  at `b7f85a7`; `tests/policy/receipts/n1-default-deny.txt` (62 PASS) at
  `24c5d84`; `tests/netns/receipts/n1-teardown-restart.txt` (6 PASS) and
  `n1-zero-plaintext.txt` (3 PASS) at `e73c35a`, with `n1-selfcheck.txt`.
- `xsht check .` clean (79 files); `xsht test` 174 passed.

## N1 progress at `1c955de`

- `N1-B-NETNS-001` (`dev/n1/receipts/n1-two-peers.txt`, 15 PASS), `N1-B-NETNS-002`
  (`dev/n1/receipts/n1-applications.txt`, 13 PASS) and `N1-B-NETNS-003`
  (`dev/n1/receipts/n1-stock-wireguard.txt`, 17 PASS) are `passing` from lane B's
  receipts at `a3557a0`/`934a0a9`.
- `N1-C-NEG-001` (`tests/policy/receipts/n1-default-deny.txt`, 37 PASS) is
  `passing` from lane C's receipt at `a5d9779`.
- `N1-E-NETNS-004` (`tests/netns/receipts/n1-teardown-restart.txt`, 6 PASS) and
  `N1-E-NEG-001` (`tests/netns/receipts/n1-zero-plaintext.txt`, 3 PASS) are
  `passing` from lane E's independent run at `95e142f` (`tests/netns/run-n1.sh`),
  which also produced `n1-selfcheck.txt`.
- All six N1 cases are `passing` at the N1 freeze commit; `xsht check .` clean
  (79 files); `xsht test` 168 passed.

## Baseline facts at the N0 freeze

- Contract and interface tests at `7474124`: `xsht test tests/contracts tests/bootstrap/lock.xsh`
  reports `64 passed; 0 failed; 0 skipped` across 63 contract tests in
  `tests/contracts/` plus one lock-check test in `tests/bootstrap/lock.xsh`.
- Merged tree at the N0 freeze (`xsht check .` clean, 69 files): `xsht test`
  reports 148 passed, 0 failed, 0 skipped (64 interface/lock, 26 lane C
  controller store/control/policy/DNS, 26 lane D relay/path/discovery,
  2 fuzz corpus, 28 lane E model/matrix, plus `dev/bench/run.xsh` self-test
  outside `xsht test`).
- `docs/reviews/n0-contract-review.md` records the independent contract review;
  must-fix findings are resolved in contract revision `cb5b626`. `docs/acceptance.md`
  records the acceptance and denominator rules.
- `docs/backend-decision.md` (commit `44012ba`) records the tested packet
  backend decision: local UDP packet adapter with kernel WireGuard on Linux and
  vetted userspace WireGuard (boringtun `6dcc889a`) on macOS. Measured
  comparison receipts are under `dev/spike/receipts/`; `N0-A-REVIEW-002` and
  `N0-B-BENCH-001` are `passing` against them. Host load was 19–24 on 32 CPUs,
  so numbers are comparative, not uncontended performance claims.
- `N0-B-UNIT-001` is `passing` against `dev/spike/receipts/reproducible-build.txt`
  (commit `a77d816`): four dev-only C tools rebuilt twice in fresh pinned
  Alpine containers are byte-identical, and boringtun at the pinned commit
  rebuilds to the same binary SHA-256 (`03cae4f5…`, 1,598,896 bytes).
- `tests/model/fuzz.xsh` adds the deterministic mutation corpus for boundary
  decoders (fixed seeds, 2 tests); `N0-E-FUZZ-001` is `passing`. A long fuzz
  campaign remains `N5-E-FUZZ-001`.
- Lane E artifacts: the deterministic virtual-clock simulator under
  `tests/model`, the namespace/NAT harness and threadripper receipt under
  `tests/netns`, and the benchmark driver self-test receipt under `dev/bench`.
  The benchmark self-test is a driver sanity check only, not a product
  performance claim.
- The lane E model covers the revised `src/contracts` behavior (`ctl.Endpoint`,
  `relay_ok`, `RelayLost`, timestamped path events, grant-bound relay binds,
  trust anchors, enrollment and continuity proofs, canonical mesh addresses,
  high-water clock-rollback protection). It does not establish any real-kernel
  or TLS integration result beyond the committed namespace harness receipt.

## Validation

```sh
path=$(sh dev/acquire)
export PATH="$path:$PATH"
xsht test
```

The validator is `tests/model/conformance_test.xsh`. It checks schema, unique
IDs, allowed lanes/methods/statuses, the frozen ID set, that `passing` cases
have existing evidence paths and no placeholder evidence, and N4-N7 skeleton
statuses.

At the N0 freeze commit, `xsht check .` is clean and `xsht test` passes all
tests with no failures. `xsht lint` exits 1 only for warnings (style hints in
`src/contracts` and earlier code), with no lint errors in tree. The earlier
`dev/probe/tun_real.xsh` check error is gone. N0 baseline: 32 N0 cases
passing of 75 matrix cases; N1-N7 remain planned (N4-N7 skeletons).
