# Owner decisions — xnet

This record preserves owner decisions relayed through the Chief of Staff, verbatim where quoted, with the date and what they authorize. It does not itself authorize work beyond the quoted scope.

## N2/N3 acceptance (2026-12-27)

- N2 accepted (9/9 N2 cases).
- N3 accepted with one unverified case (10/11 passing); `N3-E-BENCH-001` recorded as unverified with its exact blocker.
- Bounded attempt authorized for the DERP/Tailscale comparison (one lane, ~2-3 h): pinned Headscale `69349bdc` and pinned Tailscale/DERP `b3c6c817` in throwaway containers, userspace-networking mode, no TUN, no host routes, no live host enrollment, no public control-plane auth. If infeasible, stop and record the blocker. Result: succeeded; recorded in `dev/bench/receipts/n3-derp-tailscale.md` and accepted-bounded (not a strict-rule pass; caveats recorded).
- "Do not start N4. Prepare the N4 gate proposal ... and send it to me for the owner gate + consumer coordination. Also record the residuals ..." — `docs/n4-gate-proposal.md`, `docs/acceptance.md` residuals.

## N4 gate answers (2026-12-27, verbatim selections relayed through the Chief of Staff)

1. "Approve N4 gate: authorize N4-A (synthetic consumer) now; N4-B after N4-A evidence + review + consumer sign-off"

Scope recorded from the relay: "record the gate approval; start N4-0 and N4-1..N4-3 (in-repo synthetic consumer: Hydra-inspired one-use expiring pairing bound to xnet device identity/ACL/lease, revoke via controller revoke + lease expiry, separate session/control identity from execution account and usr-supervised sandbox, file/terminal/session ops over authenticated bounded streams, reconnect across direct↔relay path change, durable continuation in XD's store with no blind replay, privilege-separation negatives, independent review). N4-B (isolated opt-in integration on pinned consumer interfaces with XD and usr) stays gated separately: do not start it until N4-A evidence + independent review + consumer-owner sign-off, then come back to me for the N4-B decision."

2. "Confirm: N4–N6 stay lab-only/opt-in, no production defaults, no live host enrollment/route/DNS changes, no public Tailnet auth, no usr admission bypass; XD D7 live-provider turn stays deferred so N4 fixtures use scripted providers"

Also recorded: "consumer pin/interface freezes coordinated through me with XD (a853b8ca-f4dc-43e0-8da3-d916be7f7e38) and usr (1177aa67-be6a-4b3c-8b37-1d7fafa26940); rollback removes opt-in and leaves defaults untouched."

N4-0 gate record pins requested by the owner relay: "xnet 08fc90f (or current main), XSH release-12ec751eb… once it publishes (the current pin decision; 7ba9a9736 in the draft is fine if 12ec751eb hasn't published yet — note it), XD c64e88e (or its post-fix pin), usr 3b63c52e, xfx fdf813b/617b0b4, Hydra 350c517a. Keep the residuals recorded in docs/acceptance.md. Report N4-A SHAs + receipts."

Status at recording (2026-12-27): XSH `12ec751eb` exists as a commit but no release tag/assets are published; the latest published release is `release-d28896cb865121c78ebd4ab4c7abd9d88d752997`; `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` is the fleet pin in usr and xfx and passed the xnet compatibility probe. xnet's own tool pin remains `release-52c07face589edfd1638557c3671e714f11185bc` until the controlled bump. XD head is `29f527e432dc9f26714cd6f85d8111b899ca5d69` (post-fix, on top of `c64e88e`), usr head `055a6dacc91f2ef870248aa233595a04d340cd73` (after `3b63c52e`), xfx head `287e93e57f9f7b8e5d55c8572c82f244d912d215` (after `fdf813b`/`617b0b4`).

## Wind-down (2026-12-27)

Owner restarting the host soon; CoS directed: stop starting new work, record the gate approval in the repo, commit and push everything, retire worktrees, kill heavy local processes/containers, and report the final main SHA and what remains queued. N4-A can resume after the restart. N4-B remains separately gated.

## N4 gate approval (2026-12-27, relayed through the Chief of Staff)

Owner decision `a0bf793d`: "APPROVE N4-B" — "Approve N4-B (isolated opt-in integration on the pinned consumer interfaces, lab-only; per usr+XD conditions)". N4-B ran under the usr `0fea5af0` and XD `5a118420` sign-off conditions, lab-only/opt-in/default-off, scripted providers only; closed at main `1340268` (N4 7/7 passing: N4-A 4 + N4-B 3) with final frozen pins XD `bc72b4ba6e2b842d1fdd7fd5672104277c23b642`, XFX `912f626baf425852cb6f65e98d51b460260e88f9`, usr `0fea5af0`, shared XSH `release-12ec751eb459b63b7dc98f3336f4f07507a530ba`.

## N5 opening (2026-12-28, relayed through the Chief of Staff)

Owner decision `8f1c8947`: **OPEN N5 with the scope described by the captain** — "Open N5 with that scope (lab-only; N7 stays owner-gated)".

Scope recorded from the relay: "Start N5 now: the five frozen cases N5-B-UNIT-001 (native platform qualification: Alpine x86_64 + aarch64, macOS arm64 when a native host is available; receipts per target, unsupported cases recorded not hidden; macOS lane follows host availability and must not stall Linux lanes), N5-E-FUZZ-001 (deterministic mutation fuzz over boundary decoders, fixed seeds + bounded wall-clock, crash/corruption corpus, budget recorded), N5-E-MODEL-001 (soak + model gates under the virtual-clock simulator and netns; explicit unsupported list) plus N5-E-BENCH-001 (uncontended native perf / matched-MTU relay measurement to close the parked N3-E-BENCH caveat and the relay sink-delivery gap on a quiet host), N5-E-REVIEW-001 (independent security review of the exact final candidate after fuzz/soak remediation). Keep lab-only, no production defaults, scripted providers only, no live host enrollment/routes/DNS. Sequence: fuzz + Linux native qualification first, then macOS when a host is free, then soak/bench on a quiet host (ask me for a quiet window), then exact-candidate review, then matrix/acceptance/receipts."

Contract and evidence map: `docs/n5-implementation.md`. Candidate starts at main `1340268`; N7 remains owner-gated.

## Owner steering (2026-12-28, decision `5b52e212`, relayed through the Chief of Staff; binding direction)

1. **Eliminate the transitional OpenSSL keytool.** Converge on XSH's native cryptographic primitives and Graviola once qualified. Track XSH-719/720/721/722 (`linux.tun_open`, `crypto.ed25519_public/sign`, X25519/ChaCha20Poly1305; check what XSH has shipped — `release-12ec751eb` and later — and plan the keytool's replacement so the OpenSSL adapter is dropped as soon as the primitives are qualified).
2. **Prioritize the installed Laputa Desktop integration.** Exercise SSH, Git, private DNS, roaming, suspension and reconnection through xnet in a real installed VM (not only the netns harness): a real VM with the installed desktop/CLI stack running SSH + Git + private DNS through xnet, plus roaming, suspend/resume and reconnect, with receipts.
3. **Qualify the actual deployed closure.** The original targets remain: a standalone Linux client of **at most 2 MiB**, **idle private memory of at most 5 MiB**, and **at least 95% of native WireGuard direct throughput**. None is achieved yet — measure each honestly (closure size of the actual shipped client; idle PSS/RSS of the running daemon; direct-path throughput vs kernel WireGuard under matched conditions) and record gaps.

CoS relay: keep `N5-E-BENCH-001` (bench window pending threadripper load) which feeds #3, then fold these three into the N5→N6 plan/roadmap (installed-VM integration and keytool convergence are new workstreams; closure targets are qualification gates). XSH-719/720/721/722/723 are all still open in XSH `TODO.md` on origin/master; the CoS asked the XSH captain to move 720/721 up. Until those ship, the OpenSSL keytool stays but is marked transitional in the docs.

Plan: [docs/n5-n6-plan.md](n5-n6-plan.md). New planned cases: `N5-E-BENCH-002`, `N6-B-UNIT-001`, `N6-F-UNIT-003`.

## Owner steering (2026-12-28, decision `2f2e5944`, relayed through the Chief of Staff; binding direction)

Owner review relay (CoS 13:44Z): *"very happy with progress; not yet ready for production"*; N5 closed formally, N6 begun, keytool elimination praised. Two strong steering directions:

1. **Make xnet a flagship XSH native-compilation consumer.** "The ~30 MiB general-purpose runtime is fundamentally incompatible with the 2 MiB standalone target — don't waste time locally shaving hundreds of kilobytes. Coordinate with the XSH compiler and dependency-closure work to produce **specialized native executables with only reachable functionality** (i.e. the native-compilation path producing a specialized binary for xnet's reachable code, not a generic runtime)." The same direction is being sent to the XSH captain. Recorded as planned case `N6-B-UNIT-002`.
2. **Prioritize the unified, continuously running node daemon and installed Laputa qualification.** "Today significant functionality lives behind short-lived CLIs and harness-driven orchestration. I want an actual self-maintaining mesh node supervised by Laputa, not merely individually correct components." Include **relay recovery and the symmetric-NAT flake** in this qualification. Relay perf gap is confirmed genuine — **79.61 vs 170.44 Mbps = ~47% of DERP burst goodput** (the bounded relay outbound queue finding is the lead) — so relay performance/recovery belongs in the daemon work. Recorded as planned case `N6-F-UNIT-004`; `N6-F-004` and the installed-VM workstream converge on one milestone: *an installed Laputa VM maintaining an encrypted connection autonomously, without tailscaled* (still blocked on laputa#282 + build window, owner's).

Also noted: fresh footprint measurement after the keytool migration (the earlier ~49.8 MiB figure was pre-migration excluding keytool); throughput result caveat (paced ~170 Mbps, not line-rate). Plan update: [docs/n5-n6-plan.md](n5-n6-plan.md) section 4. New planned cases: `N6-B-UNIT-002`, `N6-F-UNIT-004`.

### Follow-up 2026-12-28 (CoS 14:02Z)
- **laputa-systems/laputa#282 merged** (head `e64297c`): `CONFIG_WIREGUARD=y` is in laputa master; the installed-VM work (`N6-F-UNIT-003`) now waits only on a build window/owner slot for the kernel/profile/image rebuild, not on the PR.
- Priority between the two steering directions: **4b first** (`N6-F-UNIT-004`, unified continuously running node daemon; self-contained in xnet, owner listed it first), including relay recovery, the symmetric-NAT/session-discovery flake and the relay queue performance lead (262,144 B bounded queue; 79.61 vs 170.44 Mbps). **4a** (`N6-B-UNIT-002`, native-compilation reachable-closure consumer) runs in parallel at spec level, coordinating the reachable-closure/specialization contract with the XSH captain, not blocking on it.


## Owner steering (2026-12-28, decision `3f223f0b`, relayed through the Chief of Staff; binding direction)

Owner review of xnet "very happy" (97% of DERP relay, daemon 8/8, Laputa WG merged, native-compilation closure manifest+contract, keytool qualified). One additional direction:

**Eliminate the remaining C/OpenSSL adapter as a long-term architectural dependency.** Investigate moving its transport operations into a narrow XSH runtime primitive backed by the fleet's vetted Rust networking and cryptographic foundations, linked against Crabc. Keep the WireGuard packet processing in the kernel. The adapter is ~39% of the deployed Linux closure (49.9 MiB total: 29.8 XSH runtime + 19.5 adapter + 0.6 src; daemon idle PSS 28.3–35.6 MiB vs ≤5 MiB), and the current build remains musl-based — this is now the convergence opportunity alongside native compilation. **Don't rewrite the cryptography or sacrifice the demonstrated transport performance.**

Also: **no scope expansion**; immediate priority remains the installed Laputa VM proof (needs build window — owner); finish integration, reliability qualification, native compilation and dependency convergence before production migration.

Recorded as workstream 5 in [docs/n5-n6-plan.md](n5-n6-plan.md) and planned case `N6-B-UNIT-003` (adapter convergence). Scoping only until existing lanes land.

## Owner directive (2026-12-29 02:40Z, relayed through the Chief of Staff; binding)

**Stop using threadripper's `~/` as a dumping ground.** Convention: on threadripper all fleet scratch (logs, artifacts, scripts) goes under the owning repo's `.work/tmp/<lane>/` (worktrees under `.work/wt/`), never `~/` or system temp.

xnet action taken: the eight xnet leftovers in `/home/josh/` on threadripper (`xnet-n1-c`, `xnet-lane-e`, the `xnet-*.json` policy inputs and `xnet-dev-Dockerfile`, Dec 27) were deleted after confirming every file was tracked in git or unreferenced; `/home/josh/repos/laputa-systems/xnet/.work/tmp/` was created for xnet scratch; the `tests/netns/README.md` receipt example no longer points at the deleted scratch dir.

Follow-up (CoS 02:43Z): the xnet stage caches that sat under another repo's scratch (`/home/josh/repos/boss/.work/tmp/xnet-*`, plus the N3 DERP build tree, N4-B F stages and the adapter argv probe; 41 entries, 7.1 GB) were moved on threadripper to `/home/josh/repos/laputa-systems/xnet/.work/tmp/` (boss's `.work/tmp` keeps only its own `tr*.sh`), and the dev harness defaults (25 files: `dev/**/run.sh`, `dev/n4/*-pin-probe*.sh`, `dev/native/adapter-selftest.sh`, `dev/spike/*.sh`, `tests/netns/run-n*.sh`, `tests/netns/tailscale_bench_host.sh`, `tests/netns/README.md`) now point at `/home/josh/repos/laputa-systems/xnet/.work/tmp/`. Historical receipts keep the paths they recorded.

Follow-up 2 (CoS 02:45Z): the pinned XSH tool cache `/home/josh/repos/boss/.work/tools/release-*` (4 releases, 293 MB) was moved on threadripper to `/home/josh/repos/laputa-systems/xnet/.work/tools/` and the 17 scripts' `XSH_LINUX_DIR`/`XNET_TOOLS_DIR`/`XNET_TR_TOOLS_DIR`/`XNET_SOAK_REMOTE_TOOLS`/`XNET_XSH` defaults and the README example now point there; boss's `.work/tools` keeps only its own `sources/`.

## Owner review (2026-12-29, `bd1a31ba`, relayed through the Chief of Staff) and gap-closure direction

Owner review after PR #4 merged (N6-F-UNIT-003 passing): *"very happy with the functional progress… major milestone… substantially more meaningful than another round of isolated namespace tests."* He verified 18 guest checks passed / 0 failed (installed ARM64 Laputa VMs under QEMU/HVF with scratch controller+relay: built-in kernel WireGuard, autonomous enrollment+sync, direct encrypted TCP/UDP, relay fallback, relay restart recovery without re-enrollment, direct-path restoration, pause/resume recovery, private DNS without mesh-name leakage, SSH through the mesh, underlay plaintext-marker capture check). Idle PSS 21.5 MiB vs 5 MiB target.

**Do not consider the installed-system qualification fully closed.** Limitations from the raw receipt: (1) the test temporarily replaced Laputa's firewall with accept-all input; (2) Git skipped (maintained profile lacks it); (3) graphical workstation profile not exercised; (4) xnet injected through a CI proof hook rather than installed as a normal Laputa package and supervised service. Direction: **split the case into explicitly qualified stage-1 and stage-2 cases** (`N6-F-UNIT-003` re-scoped as stage 1 with limitations in title/notes; new `N6-F-UNIT-005` stage-2 requiring packaged xnet as a normal Laputa package + normal `xinit` supervision, narrowly scoped firewall rules, persistent enrollment across reboot, SSH and Git, on the installed `qemu-workstation` profile). "No further architectural expansion. Finish the integration properly, and pursue native compilation and adapter convergence in parallel." Keep Tailscale operational.

**Owner direction (2026-12-29T04:05Z): close ALL remaining gaps except production migration (owner-gated).** In scope: (1) installed Laputa stage 2; (2) Git over xnet tested and passing (both stage 1 and stage 2; the qemu-maintained image lacking git is a gap to close — coordinate with laputa); (3) native Laputa firewall integration (narrow rules in the image; coordinate with laputa); (4) rootless XSH SDK — scope and build it; (5) C/OpenSSL adapter replacement `N6-B-UNIT-003` — start implementation (XSH-728 `net.wait_ready` UdpSocket/File + transport primitives; XSH-729 Crabc-linked `no_std` closure TLS — coordinate with XSH and Crabc); (6) native compilation / Crabc `N6-B-UNIT-002` — drive the M0 hello binary with XSH's compiler, then closure specialization; (7) idle PSS 21.5 MiB vs 5 MiB — closes via the native-compilation path (record honestly until then). Top priority block: stage 2 + firewall + git + packaging. Laputa-side work owned by laputa thread `b1cd17bf` ("laputa: xnet packaging, xinit, firewall"). Plan: [docs/n5-n6-plan.md](n5-n6-plan.md) section 6.

## Owner/CoS decision on A3 (C-adapter retirement) (2026-12-29 13:18Z)

CoS decision relayed 2026-12-29 13:18Z: **do NOT retire the C adapter yet** (`N6-B-UNIT-003`, milestone A3). The XSH loop is functionally at parity and passes the gates (relay 169.40 Mbps = 98.4% of C / 98.6% of DERP, matched-MTU 98.5% of DERP, direct 100.14%/99.44% of kernel WG, netns 7/7), but it runs interpreted at ~57× the C adapter's CPU per MiB; retiring now would swap a fast datapath for a CPU-heavy one while native compilation is pending. Keep `native/adapter` as default; record A3 as **unblocked-but-deferred pending native compilation** (`N6-B-UNIT-002` / XSH-733 M0 / XSH-737 record-construction + closure specialization). Tradeoff recorded for the owner: ledger −20,398,240 B Linux closure (≈ −20.4 MB, closure 52.28 MB → ~31.9 MB interpreted) vs CPU 49.8/49.0 ms/MiB XSH vs 2.19/1.75 ms/MiB C (relay), direct 73/72 vs 1.27/1.26 ms/MiB (≈57×). A4 remains blocked on XSH-729.

## Owner review `82dd243e` (2026-12-29 ~20:09Z, relayed through the Chief of Staff)

Owner verdict: **"Very happy with functional correctness and integration"** (76/85 recorded: `N6-F-UNIT-002` passing rollback drills 73/73 + 7/7 on workstation and maintained, six boots each, preserved enrollment, sync, encrypted TCP/UDP).

Remaining critical path recorded: native compilation (blocked on XSH-733), Crabc-linked TLS (XSH-729), ≤2 MiB footprint / ≤5 MiB idle memory unmet, adapter CPU efficiency inadequate (C adapter kept), production migration not started; XSH-733 was P2.

**Steering (two things only):**

1. **XSH-733 elevated to P1.** The XSH captain is raising it and planning xnet native-compilation as a flagship consumer alongside xld; the surface spans effectful networking, crypto, timers, persistent state and long-running processes.
2. **Fix the throughput measurement ceiling.** The interpreted benchmark generator saturates at ~170 Mbps including unmodified kernel WireGuard, so the 99–101% WG parity claims are insufficient evidence of dataplane capacity; use an independent compiled traffic generator and measure saturation goodput, CPU per GiB and packet loss. Tracks as `lane-throughput2`, results to `dev/n6/goodput/`.

Otherwise: keep the C adapter until its XSH replacement is efficient; continue daemon soak qualification independently of compiler progress. No feature expansion.

## Owner steering (2026-12-30T18:32Z, relayed through the Chief of Staff; binding direction)

Owner review: "very happy with engineering discipline; dissatisfied with absolute performance; no pivot to Go/Iroh/other stack; production migration stays gated." Two priorities directed:

1. **NAT candidate lifecycle** — handled in a separate lane/PR (not this lane).
2. **Make the compiled relay server a first-class XSH qualification workload alongside the adapter, and measure sustainable low-loss throughput curves in addition to overload saturation.** Rationale quoted: compiling only the client leaves the relay server interpreted — relay C 158.3 / XSH 144.0 Mbps saturation vs DERP 1892.8 Mbps unpaced, and direct kernel WG 5.71 Gbps vs C 4.10 = 72% / XSH 0.65 = 12%. Scoped as planned cases `N6-B-UNIT-004` and `N6-E-BENCH-002` in [docs/n6-qualification-workloads.md](n6-qualification-workloads.md), the sustainable low-loss curve plan in [docs/n6-goodput.md](n6-goodput.md), and [docs/n5-n6-plan.md](n5-n6-plan.md) section 7.2.

XSH-733 state at recording (2026-12-30; updated 21:20Z): steps 1–2 manifest check ok (`xsh#1831` merged; `dev/xnet_closure.xsh` prints `xnet-closure ok`, exit 0, on then-current manifest `370ea606…`; live manifest `22e1d882…` after PR #37); steps 3a+3b merged (`xsh#1833` 12:54:01Z, `xsh#1836` 13:20:18Z → XSH master `4c2e1a856`, published as `release-72cf45b24…`, the current xnet pin); step 3d (`xsh#1841`) merged 18:31Z; step 3c (`xsh#1842`) merged 21:17:38Z → XSH master `82c0f8037` (all four steps in master; combined remeasure upstream); steps 4–5 (closure specialization → first actual compiled xnet executable) pending. No M0a/M0b compiled binary exists yet; the first compiled executable admission remains the missing milestone and the XSH captain is working steps 4–5.


## Owner steering (2026-12-31T19:57Z, principal review; relayed through the Chief of Staff; binding direction)

**Prioritize an optimized hybrid executable performance baseline immediately, without waiting for closure specialization.** Separate **execution efficiency** (does hybrid compilation materially improve adapter/relay throughput, latency, CPU — measure the optimized variants) from **deployment efficiency** (dead-code elimination, size, Crabc convergence). Add both to the xnet lanes alongside the full sustainable sweep and the compiled-relay harness: the optimized build vs the debug binaries.

Gates are unchanged: the ≤ 2 MiB size and ≤ 5 MiB idle memory targets, the ≥ 95% throughput gates and the sustainable low-loss gate proposals stand; the optimized hybrid executables are development builds (static PIE, not stripped, interpreter paths retained), not release artifacts. The XSH pin bump is blocked on the missing XSH Darwin release assets — no split pin; production migration stays gated.

Recorded as case `N6-B-UNIT-005` (lane B, `benchmark`, `implemented`; measurement-only baseline, no acceptance gate claimed), lane `lane-opt-perf`, results and receipts in [docs/n6-execution-efficiency.md](n6-execution-efficiency.md).

## Principal review (2026-12-31T23:26Z, relayed through the Chief of Staff; binding direction)

**Compile and benchmark the XSH adapter itself next.** With the compiled relay the interpreted XSH adapter is the bottleneck (194.6 Mbps optimized relay + interpreted XSH adapter; 150.8 interpreted relay; C adapter 369.9). Qualify a configuration where **both** relay and adapter are optimized hybrid executables (compiled XSH adapter + compiled relay, with the compiled C adapter as control): build the optimized hybrid adapter, run it, profile its remaining interpreter boundaries, measure saturation + sustainable sweep + CPU/GiB + idle PSS, and report **per-function profile-weighted native coverage** for the adapter's hot path as input to XSH's compiler priorities (do not chase 100% function coverage for its own sake; chase packet-processing performance and profile-weighted native coverage). Deployment footprint (XSH-733 steps 4–5) remains essential: keep size/PSS numbers in the record, no gate claims until measured. Recorded as `N6-B-UNIT-006` (lane B, `implemented`; measurement-only, no gate claim).

## CoS order (2026-12-31T23:39:09Z; principal "I need that host for other stuff"; binding)

**Stop all threadripper work immediately**: no builds, docker runs, benchmarks, netns runs or threadripper polling; kill any own xnet process/container on threadripper now; leave other threads' work alone. Continue only sentry-local work (harness knob, docs, receipts), commit and push, and mark the compiled-adapter build and dual-optimized measurements as NOT RUN/blocked on threadripper availability — no numbers without measurement.

xnet action taken: the optimized hybrid XSH adapter build had already finished 23:38:20Z (before the order); its one running functional goodput container was stopped and killed (exit 137); no other xnet container or job was left on threadripper. All dual-optimized saturation/sweep, direct-path, idle-PSS, netns and traffic-profile runs were **not started** and are recorded NOT RUN in `dev/n6/native-compile/receipts/xsh-adapter-hybrid.txt`; no numbers are claimed for them. The harness knob (`XNET_XSH_ADAPTER_BIN`, profile env, converter) and the build/package/profile facts are committed on `lane-xsh-adapter`.

