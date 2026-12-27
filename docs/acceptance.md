# xnet acceptance and qualification denominator

[conformance/cases.json](../conformance/cases.json) is the frozen qualification matrix: every case has an ID, a milestone (N0–N7), a lane (A–F), the requirement it evidences from [docs/roadmap.md](roadmap.md), its method, the evidence path, and a baseline status. Case IDs are frozen at the N0 checkpoint; additions are allowed, removals or renames need coordinator approval.

## Report classes

Every report separates four classes and never treats one as another:

- **Proven**: a mechanical check or formal model establishes the property under the stated assumptions, with the command and output committed as evidence.
- **Tested**: an executable test or real-environment run demonstrates the behavior; the receipt names the environment, version pins and seed or fixture.
- **Unverified**: implemented or planned but not run, or run only outside the stated environment; carries the exact blocker.
- **Unsupported**: outside the promised scope or impossible on the stated target; recorded with the reason and the roadmap scope boundary it falls under.

A skipped required gate is never reported as passing. A baseline entry that only names a planned case is not evidence.

## Denominators

- The denominator for a milestone is the set of cases tagged with that milestone in `conformance/cases.json`, grouped by method (contract/unit, model/property, namespace/real-kernel, relay/TLS, fuzz/parser, negative/security, benchmark, review).
- A milestone gate passes only when every case for it is `passing` or explicitly `unsupported` with an owner-approved scope note; `planned`, `implemented` without a receipt, and `failing` count as not passed.
- Tests not listed in the matrix are supporting evidence, not denominator entries. The denominator is never reduced after a milestone is declared; new cases are added as `planned` and gated by the same rules.
- Default-deny claims require a negative test for each admission path (control enrollment, peer map application, relay bind/route, policy evaluation, DNS scoping, subnet routes); absence of a positive test is not evidence of denial.

## Evidence rules

- Every receipt records the exact commit, the binaries or container images used (with digests), host and kernel or OS version, seed where randomness is involved, and the observed output. Numbers in the matrix or docs are copied from committed receipts, never estimated silently; estimates are labeled.
- Development-only tools and reference sources are pinned in `sources.lock.json` (inputs, references, devtools) and never enter the shipped Linux closure.
- Performance numbers follow the roadmap's comparison rules: identical hardware, MTU, payload, concurrency, path and impairment; uncontended hosts; baseline retained; misses explained.
- Security-sensitive changes (controller trust, ACL/revocation, key lifecycle, relay authentication, memory safety, platform privileges) carry an independent review record under `docs/reviews/` before merge or before the relevant gate.

## N0 baseline at freeze

The N0 freeze checkpoint is the commit that moved `N0-B-UNIT-001` to `passing` after the reproducible-build receipt (`a77d816`), merged with the lane B/C/D/E spikes. At that commit:

- All 32 N0 cases in `conformance/cases.json` are `passing`; 75 cases total, 35 `passing`, 40 `planned` (N1–N7, with N4–N7 skeletons).
- `xsht check .` is clean and `xsht test` passes 148 tests with no failures.
- Contract boundary tests at `7474124`: 64 tests; the fuzz corpus adds 2 under `tests/model`.
- Backend decision and measurements: `docs/backend-decision.md` with receipts under `dev/spike/receipts/`, reproducible build at `dev/spike/receipts/reproducible-build.txt`.
- Independent contract review: `docs/reviews/n0-contract-review.md`, must-fix findings resolved in `cb5b626`.
- Simulator, namespace harness and bench skeleton: `tests/model/`, `tests/netns/receipts/threadripper-N0.txt`, `dev/bench/`.
- Items that require N1–N7 implementation remain `planned` with their frozen IDs.

## N1 baseline

N1 complete (code at `1db26eb`, records finalized in the following docs commit): all six N1 cases passing after the independent review follow-ups; 41 of 75 matrix cases passing (32 N0 + 6 N1 + 3 earlier). Receipts refreshed after review fixes; `xsht check .` clean and 174 tests pass. Residual unverified items remain as recorded in `docs/backend-decision.md` and `docs/reviews/n1-review.md` (macOS userspace WireGuard, NAT traversal and TLS relay are N3, hostile relay, uncontended performance, privilege-separated helper in N2/N5).

## N2 baseline

N2 complete: all nine N2 cases are `passing` (controller receipts under `dev/n2/controller/receipts/`: enrollment 15 PASS, map versions 18 PASS, registry crash 1 PASS, DNS 17 PASS, routes 13 PASS, ACL 17 PASS; independent lane E netns receipts under `tests/netns/receipts/`: enrollment lifecycle 7 PASS, ACL 19 PASS, DNS 4 PASS, routes 3 PASS, expiry/outage 9 PASS; property models in `tests/model/acl_dns_routes_test.xsh`). Independent review `docs/reviews/n2-review.md`; must-fix findings resolved at `a94c0d6`/`1e4705d`/`6c09dea`/`a7926aa`. `xsht check .` clean (123 files) and 264 tests pass at the N2/N3 close commit.

## N3 baseline

N3 close: ten of eleven N3 cases `passing`; `N3-E-BENCH-001` is `implemented`, not passing. Measured and committed: relay opaque forwarding 18 PASS (`dev/n3/relay/receipts/n3-relay-opaque.txt`), TLS relay admission/expiry/quota/backpressure 15 PASS (`n3-relay-tls.txt`), adapter selftest 117 PASS (`dev/native/receipts/adapter-selftest.txt`), keytool selftest 39 PASS Linux / 35 macOS (`dev/native/receipts/keytool-selftest.txt`), lane D netns receipts (`dev/n3/netns/receipts/`: adapter relay 22 PASS, relay 11 PASS, STUN/path 7 PASS), and independent lane E receipts (`tests/netns/receipts/`: direct-relay 3 PASS, discovery-migration 5 PASS, impairment 5 PASS, zero-plaintext 2 PASS, outage 9 PASS, bench 1 PASS). Independent review `docs/reviews/n3-relay-review.md`; must-fix findings resolved at `c550a66`/`a7926aa`/`4b572a0`. `N3-E-BENCH-001` measured xnet relay RTT/goodput (`dev/bench/receipts/n3-bench.md`). A bounded local self-hosted comparison (pinned Headscale 69349bdc + Tailscale/derper b3c6c817, userspace networking, `--network none`, no TUN/routes/public control plane) ran on threadripper and is recorded in `dev/bench/receipts/n3-derp-tailscale.md`: Tailscale DERP RTT p50 100.4us (p95 164.8) and sink 171.84 Mbps vs xnet relay RTT p50 545.2us (p95 1163.7) and sink 73.69 Mbps under the same container/kernel and workload shape; recorded caveats are userspace netstack MTU 1280 vs kernel WireGuard 1420, WG-go vs kernel WG, single-host loopback, and loaded hosts, so the receipt is marked `qualification_claim=false`. The case status is `implemented` (accepted-bounded): the Chief of Staff/owner accepted the bounded comparison as closing the case with those caveats and it is not labelled `passing` under the strict identical-MTU/uncontended rule. Noted finding for the performance lane: xnet relay sink delivery under the 1200B x2000 blast was lower than DERP (73.69 Mbps / 275 of 2000 received vs 171.84 Mbps / 1997 of 2000) while offered rates matched; candidate causes (relay queue/backpressure, adapter/kernel burst coalescing) are not established here. An optional low-priority matched-MTU rerun on an uncontended host is parked (driver `tests/netns/tailscale_bench_host.sh`, `XNET_REMEASURE_XNET=1`; needs a tsnet MTU knob and a quiet host). Residual items are recorded in `docs/reviews/n3-relay-review.md` (relay nonce table is in-memory until restart; single-relay lab; keepalive does not extend bindings; IPv4 underlay; node agent does not launch path agents outside harnesses).

## N4-A baseline

N4-A (in-repo synthetic remote-execution consumer) complete under the owner gate answers recorded in [owner-decisions.md](owner-decisions.md): all four N4 cases passing (`N4-F-UNIT-001` pairing/revoke, `N4-F-UNIT-002` file/terminal/session + reconnect + durable continuation, `N4-F-NEG-001` separate execution privileges without bypassing admission, `N4-E-REVIEW-001` independent fixture review in [docs/reviews/n4-fixture-review.md](reviews/n4-fixture-review.md)). Evidence: `dev/n4/synthetic/receipts/n4-pairing-revoke.txt` (38 PASS), `n4-session-ops.txt` (38 PASS), `n4-privileges.txt` (32 PASS), independent lane E run on threadripper in the pinned Alpine container (`xnet-netns:alpine3.25-n3`, `--network none --cap-drop ALL --no-new-privileges`, `/xnet` read-only, kernel 7.3.9, XSH `release-7ba9a973…`), source commits `d8b4f5d`/review `6433bd1`/harness `f730ef3`, recorded in receipts; pure tests `tests/integrations/n4_*.xsh` (45 tests, total 312). N4-0 record and contract: [n4-0-gate-record.md](n4-0-gate-record.md), [n4-implementation.md](n4-implementation.md); XSH/XSHT pin moved to `release-7ba9a973…` after the compatibility probe (`dev/n4/receipts/xsh-pin-probe.txt`; `release-12ec751eb` not yet published). N4-A is lab-only: scripted providers only, loopback transport, synthetic admission/continuation models of the pinned usr/XD contracts (not real consumer integration), no production defaults, no live host enrollment/routes/DNS, no public Tailnet auth, no usr admission bypass. **N4-B** (isolated opt-in integration on pinned XD/usr interfaces) remains parked until consumer-owner sign-off and a new owner decision; usr sign-off conditions and the draft N4-B gate record (admission contract at usr `0fea5af0`, same-uid honesty boundary, pins to re-freeze, scope/rollback, interface boundary) are recorded in [n4-0-gate-record.md](n4-0-gate-record.md). Residuals from the review: single-connection synchronous host, no multi-process state locking, check-then-open symlink checks, duplicated atomic-write helper, bounded ticket-state maps.

## N4-B baseline

N4-B (isolated opt-in integration on pinned usr/XD interfaces) complete under owner approval `a0bf793d` and the usr `0fea5af0` / XD `5a118420` (frozen pin `bc72b4ba`, modules byte-identical) sign-off conditions: all three N4-B cases passing (`N4-F-UNIT-003`, `N4-F-NEG-002`, `N4-E-REVIEW-002`). Evidence: `dev/n4b/receipts/n4b-xd-session.txt` (63 PASS) and `dev/n4b/receipts/n4b-invariants.txt` (135 PASS: container 108, host admission=real 12, host-tree 12, driver fingerprint PASS) recorded on threadripper (pinned Alpine container `--network none --cap-drop ALL --no-new-privileges`, `/xnet,/xd,/usr-stage,/tools` read-only, kernel 7.3.9, XSH `release-12ec751eb` digests, XD `5a118420` (receipt run; frozen pin later `bc72b4ba`, xd modules byte-identical — module digest `cb07afe6…`; probe `dev/n4/receipts/xd-pin-probe-bc72b4ba.txt`), usr `0fea5af0` agent-admit); review record [docs/reviews/n4b-fixture-review.md](reviews/n4b-fixture-review.md) (must-fix M1/M2/M3 and should-fixes resolved at `fdbb0ca`; receipts rerun on `c7e0e26`); contract [docs/n4-b-implementation.md](n4-b-implementation.md). xnet's XSH/XSHT pin is `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` (all six targets; probe `dev/n4/receipts/xsh-pin-probe-12ec.txt`). Contract facts: one session per state dir; owner task kind `xnet.session` driven by an `OWNER_SCRIPT`-shaped owner process that loads `xd.model`/`xd.runtime` from the pinned checkout via `XSH_MODULE_PATH` (no copies, no xd edits); the xd store is the only durable ledger; checkpoints 230 B with ids/digests only; real usr `agent-admit` wraps both init and drive; default-off without `--enable-n4b`. Honesty boundary: usr admission is a same-uid cgroup leaf (or its documented direct path on treeless hosts); no distinct execution Unix account is created or claimed; the logical `exec-<session>` identity stays in xnet. Residuals recorded in the review: exit 75 not reachable through host flags in the treeless container (exercised via wrapper override); treeless container uses agent-admit's direct path while host sections record real cgroup leaves; secret scan excludes the secret-bearing source files and the XSH module cache. Lab-only, opt-in, scripted providers only; no consumer repository edits; no production defaults, live enrollment/routes/DNS or public Tailnet auth. XD's own XSH `12ec751eb` lock bump landed after close: frozen XD pin `bc72b4ba6e2b842d1fdd7fd5672104277c23b642`, xd modules byte-identical to `5a118420` (probe `dev/n4/receipts/xd-pin-probe-bc72b4ba.txt`); XFX frozen at `912f626` (src identical to `c165696`), superseding `73ff183`. N5/N6 remain unstarted.

## Residuals and unverified items at N2/N3 close (4550aa6)

These are carried forward explicitly; none is a hidden pass:

- `N3-E-BENCH-001` DERP/Tailscale matched comparison: originally UNVERIFIED at close (no pinned offline DERP/Tailscale environment). The owner authorized a bounded local self-hosted attempt (pinned Headscale `69349bdc`, pinned Tailscale/DERP `b3c6c817`, userspace-networking mode, throwaway containers, no TUN/routes/public control plane); it succeeded and is recorded in `dev/bench/receipts/n3-derp-tailscale.md` (caveats: MTU 1280 vs 1420, userspace WG-go vs kernel WG, single-host loopback, loaded hosts, `qualification_claim=false`). The case status is `implemented` (accepted-bounded by the CoS/owner on 2026-12-27 with the recorded caveats); it is not labelled `passing` under the strict rule. Performance-lane finding recorded: xnet relay sink delivery under the blast was below DERP (73.69 vs 171.84 Mbps) while offered rates matched. An optional matched-MTU/uncontended rerun is parked (not blocking). No numbers are inferred.
- Relay used-nonce table is in-memory and resets on relay restart; single-relay lab scope only. Multi-relay/HA needs a persisted nonce cache or relay-instance epoch.
- Relay `Keepalive` is accepted but does not extend a binding; clients reconnect with a fresh grant.
- Underlay transports (relay, probe, STUN) are IPv4-only.
- The node agent does not launch path agents or pass `--path-file` outside harness configuration; path-agent integration is harness-driven.
- Controller `serve` handles one TLS connection synchronously with 10 s timeouts (availability only, single-node lab).
- XSH-719 (`tun_open`) and XSH-720 (Ed25519 signing) are pending upstream; the reviewed native `xnet-keytool` (OpenSSL Ed25519/X25519, static PIE, file-based secret inputs) is used for N2/N3. XSH-722 (TLS client certificates, P2) is pending; device authentication uses the in-session Ed25519 challenge over the pinned CA/`server_name` TLS channel.
- macOS userspace WireGuard/utun runtime is unverified; Linux x86_64 kernel WireGuard + adapter was tested, macOS adapter/keytool builds and help were verified only.
- Uncontended host performance is unverified: spike and benchmark hosts were loaded and baseline conditions differ (recorded in `dev/bench/receipts/n3-bench.md`); numbers are comparative, not parity claims.
- Firewall table readback is not exposed by the current firewall module; `status` infers convergence from the absence of a sync-error marker and verifies map/lease, WireGuard peers/addresses, routes and adapters.
- N4 gate proposal is recorded at [docs/n4-gate-proposal.md](n4-gate-proposal.md) and awaits the owner gate and consumer coordination; N4 cases remain planned.

## Revision discipline

The matrix is data, not prose: edits change entries and their evidence pointers. The freeze commit and its SHA are recorded in the message that announces the checkpoint; later additions are new entries with their own evidence, and existing IDs keep their meaning.
