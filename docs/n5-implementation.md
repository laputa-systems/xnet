# N5 implementation contract — native platform and security qualification

Status: N5 opened by the owner decision `8f1c8947` (2026-12-28, relayed by the Chief of Staff): "Open N5 with that scope (lab-only; N7 stays owner-gated)". Scope as described by the captain and approved: the five frozen cases `N5-B-UNIT-001`, `N5-E-FUZZ-001`, `N5-E-MODEL-001`, `N5-E-BENCH-001`, `N5-E-REVIEW-001`; lab-only, no production defaults, scripted providers only, no live host enrollment/routes/DNS; N7 stays owner-gated. Candidate frozen at gate start: `main` at `1340268` (N5 work branches from it; the final candidate is fixed before `N5-E-REVIEW-001`).

## Cases and evidence map

| Case | Scope | Primary evidence |
| --- | --- | --- |
| N5-B-UNIT-001 | Native Alpine x86_64 and aarch64 and macOS arm64 qualification: full pinned-toolchain `xsht check .` and `xsht test` on each native target, native keytool/adapter builds and self-tests, recorded unsupported cases; macOS never stalls Linux lanes | `dev/n5/native/receipts/native-platforms.md` (+ per-target `.txt` receipts: `threadripper-alpine-x86_64.txt`, `local-alpine-aarch64.txt`, `sentry-macos-arm64.txt`) |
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
- macOS: no kernel WireGuard/utun dataplane adapter exists in xnet (`src/platform` is Linux-only); macOS qualification covers the pure XSH modules, controller/relay/store logic, native keytool/adapter C builds and self-tests, and records the macOS userspace WireGuard/utun runtime and TUN-based N1/N3 namespace harnesses as unsupported on macOS (Linux-only) with the roadmap scope note.
- Linux namespace/NAT harnesses (`tests/netns/*.sh`) require `--privileged` and kernel WireGuard; they run on `threadripper` only.
- XSH-719/720/722 (`tun_open`, Ed25519 sign, TLS client certs) remain pending upstream; native keytool and the in-session Ed25519 challenge stay in use.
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
