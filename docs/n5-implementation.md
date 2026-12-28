# N5 implementation contract — native platform and security qualification

Status: N5 opened by the owner decision `8f1c8947` (2026-12-28, relayed by the Chief of Staff): "Open N5 with that scope (lab-only; N7 stays owner-gated)". Scope as described by the captain and approved: the five frozen cases `N5-B-UNIT-001`, `N5-E-FUZZ-001`, `N5-E-MODEL-001`, `N5-E-BENCH-001`, `N5-E-REVIEW-001`; lab-only, no production defaults, scripted providers only, no live host enrollment/routes/DNS; N7 stays owner-gated. Candidate frozen at gate start: `main` at `1340268` (N5 work branches from it; the final candidate is fixed before `N5-E-REVIEW-001`).

## Cases and evidence map

| Case | Scope | Primary evidence |
| --- | --- | --- |
| N5-B-UNIT-001 | Native Alpine x86_64 and aarch64 and macOS arm64 qualification: full pinned-toolchain `xsht check .` and `xsht test` on each native target, native adapter builds and self-tests (plus keytool pre-N6), recorded unsupported cases; macOS never stalls Linux lanes | `dev/n5/native/receipts/native-platforms.md` (+ per-target `.txt` receipts: `threadripper-alpine-x86_64.txt`, `local-alpine-aarch64.txt`, `sentry-macos-arm64.txt`) |
| N5-E-FUZZ-001 | Long deterministic mutation fuzz campaign over the boundary decoders and wire/contract parsers (control wire, relay wire/frames, snapshot/delta/invitation codecs, payloads, identity keys/names, node config, path/routes/dns/acl, N4 pairing/tokens/frames/report parsers); fixed seeds, bounded wall-clock budget, recorded budget/counters/digest; crash/corruption corpus for durable stores (registry/sqlite, ticket state, continuation/report JSON) | `dev/n5/fuzz/receipts/fuzz-campaign.txt`, `tests/model/fuzz.xsh` (extended), `tests/model/fuzz_campaign.xsh`, `dev/n5/fuzz/run.sh` |
| N5-E-MODEL-001 | Soak and model gates: virtual-clock simulator soak (controller registry/enrollment/revoke/rotate, map versions, expiry, restart/crash-safety; ACL/DNS/routes invariants; path/relay/adapter impairment and migration), a bounded netns soak on threadripper, explicit unsupported-cases list | `dev/n5/soak/receipts/soak-model.txt` (+ netns soak receipt), `tests/model/soak.xsh`, `dev/n5/soak/` |
| N5-E-BENCH-001 | Uncontended native performance qualification on a quiet host: xnet relay RTT/goodput, native loopback/contract driver self-tests per target, and the parked matched-MTU DERP/Tailscale rerun that closes the `N3-E-BENCH-001` caveat and investigates the relay sink-delivery gap (73.69 vs 171.84 Mbps in the loaded run) | `dev/bench/receipts/n5-native-performance.json`, `dev/bench/receipts/n3-derp-tailscale-mtu-matched.md` (+ `.json`), `dev/n5/bench/` |
| N5-E-REVIEW-001 | Independent security review of the exact final candidate (controller trust, ACL/revocation, key lifecycle, relay authentication, native adapter memory safety, platform privileges, N4/N4B boundaries), remediation cycle, review of the exact commit | `docs/reviews/n5-security-review.md` |

## Targets and tools

| Target | Host | Toolchain |
| --- | --- | --- |
| Alpine x86_64 (kernel WireGuard tested) | `threadripper` (linux x86_64, Alpine 3.25 container `xnet-netns:alpine3.25-n3` or `alpine:3.25`) | pinned XSH/XSHT `release-12ec751eb…` x86_64-linux-musl (`b45f096f…`/`611766be…`) |
| Alpine aarch64 | local `docker` (ctrs engine, linux/aarch64 VM) | pinned XSH/XSHT `release-12ec751eb…` aarch64-linux-musl (`bdf6f05f…`/`bb43e7e6…`) |
| macOS arm64 | `sentry` (this host, Darwin 27.3.0 arm64) | pinned XSH/XSHT `release-12ec751eb…` aarch64-apple-darwin (`e8b9e337…`/`4cbf6c90…`) |

Known expected unsupported / residual items to record explicitly (not hidden, not counted as passing where they cannot be tested):
- macOS: no kernel WireGuard/utun dataplane adapter exists in xnet (`src/platform` is Linux-only); macOS qualification covers the pure XSH modules, controller/relay/store logic, native adapter (keytool pre-N6) C builds and self-tests, and records the macOS userspace WireGuard/utun runtime and TUN-based N1/N3 namespace harnesses as unsupported on macOS (Linux-only) with the roadmap scope note.
- Linux namespace/NAT harnesses (`tests/netns/*.sh`) require `--privileged` and kernel WireGuard; they run on `threadripper` only.
- XSH-719/722 (`tun_open`, TLS client certs) remain pending upstream; the in-session Ed25519 challenge stays in use. (XSH-720/721 shipped in `release-34d13701` and the N6 migration replaced the keytool with in-process crypto; see docs/n5-n6-plan.md.)
- `N3-E-BENCH-001` accepted-bounded caveats: the matched-MTU rerun needs a tsnet MTU knob (`dev/n3-bench/tsudp.go` / bench harness) and a quiet host; if the knob cannot be set, the rerun records the remaining caveat rather than inventing parity.

## Lanes (disjoint owned paths; main is 1340268 at start)

| Lane | Owns | Deliverable |
| --- | --- | --- |
| Coordinator | `docs/`, `conformance/`, `docs/owner-decisions.md`, `docs/n5-*.md`, merges, matrix/acceptance, final candidate freeze | Contract, evidence records, matrix/acceptance, receipts integration, report |
| Lane F (fuzz) | `tests/model/fuzz.xsh` (extend), `tests/model/fuzz_campaign.xsh` (new), `dev/n5/fuzz/` | `N5-E-FUZZ-001` campaign + receipt |
| Lane G (soak/model) | `tests/model/soak.xsh` (new), `dev/n5/soak/` | `N5-E-MODEL-001` soak + receipt + unsupported list |
| Lane B (native platforms) | `dev/n5/native/`, `tests/platform/` if a small Darwin guard test is warranted | `N5-B-UNIT-001` per-target receipts |
| Lane E (bench) | `dev/n5/bench/`, `dev/bench/run.xsh`, `dev/n3-bench/tsudp.go`, `tests/netns/tailscale_bench*.sh` | `N5-E-BENCH-001` harness prep now; measurement on a quiet window |
| Reviewer | none (read-only) | `N5-E-REVIEW-001` after fuzz/soak/bench remediation, on the frozen candidate |

## Sequence

1. Record the N5 opening (this document, `docs/owner-decisions.md`), frozen cases as `planned` until receipts.
2. Start lane F (fuzz) and lane B (native platforms) in parallel; Linux targets first (threadripper x86_64, local aarch64), macOS arm64 native on `sentry` when the host is free (must not stall Linux lanes).
3. Lane G (soak/model) in parallel on the virtual-clock simulator (local) and a short netns soak on threadripper.
4. Lane E bench prepares the matched-MTU/uncontended driver; the actual measurement runs only on a quiet host window requested through the Chief of Staff.
5. Merge lanes, fix findings, freeze the exact candidate commit, then `N5-E-REVIEW-001` (independent read-only review; remediation and review of the exact final commit).
6. Update matrix (`N5-*` cases), `docs/acceptance.md` N5 baseline, unsupported-cases record; full `xsht check .`/`xsht test`; push; report.

## Boundaries

Lab-only; no production defaults; scripted providers only; no live host enrollment, route or DNS changes; no public Tailnet auth; no usr admission bypass; consumer repositories untouched; no benchmark numbers invented or inferred from load; receipts record host, commit, digests, seeds and budget.

## Status (post-bench; independent review remediation in progress)

Case status: N5-B-UNIT-001, N5-E-FUZZ-001, N5-E-MODEL-001, N5-E-BENCH-001 passing; N5-E-REVIEW-001 review recorded at `docs/reviews/n5-security-review.md` with all six MUST-FIX items resolved (see its Resolution status) and the final candidate re-review pending; N5-E-BENCH-002 (owner steering closure gates) planned. Receipts were refreshed on the review-fixed tree (commits `8c5ccb0`..`26079a5`; source `44f5ebc` tree): fuzz same counters/digests (ok=114048/refused=255552/digest=293335030, corpus 8/25 digest=940705726, macOS identical), native 152 files/351 tests PASS on 3 targets, closure size 68,388,224 B (32.61×) x86_64 / 52,262,344 without keytool, idle memory adapter Pss 2,027,520 PASS (XSH 21,114,880, relay 28,016,640, controller 33,619,968), soak local digests unchanged and netns 38 PASS under the pinned 12ec751eb tools (image `6d7891db`), direct-throughput 101.06% / 100.24% (uncontended, image `b8111068`). Bench/matched-MTU receipts remain the committed uncontended run at source `5d5e692` (a refresh attempt at `d79b03f` came back contended, threadripper 8.38 > 8.00, and was discarded).

| Case | Status | Evidence |
| --- | --- | --- |
| N5-B-UNIT-001 | passing | `dev/n5/native/receipts/{sentry-macos-arm64,local-alpine-aarch64,threadripper-alpine-x86_64}.txt`, `native-platforms.md`, driver `dev/n5/native/{run.sh,inside.sh}` (source a8c8569; 3 targets, 7/7 gates each: `xsht check .` 147 files exit 0, `xsht test` 328 passed, keytool selftest, adapter selftest/build+help, check-lock/check-runtime) |
| N5-E-FUZZ-001 | passing | `dev/n5/fuzz/receipts/fuzz-campaign.txt` (+ `-macos.txt`), `tests/model/fuzz.xsh` (24 decoder groups), `tests/model/fuzz_campaign.xsh` (default 2×16; 33-case corruption corpus), `dev/n5/fuzz/{run.sh,inside.sh}` (receipt source commit 18373003; 8 seeds × 600 rounds = 115,200 group-rounds, 31 s: ok=114048 refused=255552 digest=293335030; corpus 8/25 digest=940705726; macOS identical) |
| N5-E-MODEL-001 | passing | `dev/n5/soak/receipts/soak-model.txt` (+ `-macos.txt`), `tests/model/soak.xsh` (5 tests), `tests/model/properties.xsh`, `tests/model/path_properties_test.xsh`, `dev/n5/soak/run.sh` (source 3a5884dd; 1500 cycles: contract 527516746, registry 999117757 with 60,198 checks/24 reopens, mixed sim 543156624 with 1125 mixed cycles/9,444 kind changes/1,229 resets; netns soak 2 iter × 3 sections = 38 PASS on threadripper under the pinned 12ec751eb tools, source 108cfb1, image b8111068, load 9.2–10.1) |
| N5-E-BENCH-001 | passing | quiet-window run 2026-12-28 09:27:42–09:29:32Z (source 5d5e692; `uncontended=true`; matched MTU 1420 effective): `dev/bench/receipts/n5-native-performance.{json,md}`, `n5-native-*.json`, `n3-derp-tailscale-mtu-matched.{md,json}`, `dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt`; DERP RTT p50 64.5 µs/sink 170.44 Mbps vs xnet relay p50 360.7 µs/sink 79.61 Mbps; sink gap persists (relay bounded queue 262144 B overflow drops supported by probe). Caveats: stacks differ, loopback; not a parity claim |
| N5-E-REVIEW-001 | planned | independent review of the frozen candidate after the bench measurement |

Findings so far:
- `dev/n4/xd-pin-probe-{imports,smoke}.xsh` import external `xd.*` modules and broke raw `xsht check .` on every host once `module_path` gained the repo root; fixed at `b05af32` with `dev/n4/xsht-config.ini` `exclude = xd-pin-probe-*.xsh` (probe scripts remain dev-only and need `XSH_MODULE_PATH=/xd` when run explicitly).
- `tests/model/properties.xsh` relay checks were stale against `src/contracts/path.xsh` `moved()` (a kind change resets `answers`/`failures` to 0 and sets `changed_ms = at_ms`, including `Relay↔None`); the contract is right, properties + regression fixtures were fixed in `3a5884dd`, and the soak now runs mixed relay-outage + impaired cycles by default. No `src/` change.
- Relay sink-delivery gap (N5 exploratory finding; **fixed on main `2e73a81`, N6 relay lane, re-measure pending**; see docs/n6-relay.md): the relay outbound queue was bounded at `DEFAULT_LIMIT_BYTES = 262144` (~212 frames of 1200 B) and drops on overflow (`backpressure` increments): unpaced 2000×1200 B delivered ~715–719/2000 with backpressure ~1281–1285 (sum = 2000), unpaced 200 fits 200/200, paced 1 pkt/2 ms 2000/2000 with backpressure 0. Matches burst/queue overflow; adapter/kernel coalescing not ruled out. Quiet-window receipt will include the probe output and exploratory tsnet narrow/paced blasts; no parity claim.
- Arm64 target note: default-concurrency `xsht test` on the shared ctrs arm64 VM under host load 27–43 hit the suite's 3 s TLS handshake timeouts; `xsht test -j 4` passed 328/0/0 and is recorded as such. Same suite passes literal `xsht test` on macOS and Alpine x86_64.
- Unsupported items recorded per target in the receipts (macOS WG/utun dataplane absent; netns harnesses Linux-only; macOS adapter selftest is build+help; XSH-719/720/722 pending; aarch64 image build needs network for pinned apk; real WAN, multi-hour real-time soak, live host enrollment/routes/DNS, multi-relay/HA, external xd store open not covered by fuzz).
