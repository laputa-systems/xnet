# N5 → N6 plan under owner steering `5b52e212` (2026-12-28)

Owner steering relayed by the Chief of Staff (binding direction, lab-only boundaries unchanged; N7 stays owner-gated):

1. **Eliminate the transitional OpenSSL keytool** — converge on XSH native cryptographic primitives and Graviola once qualified (track XSH-719/720/721/722: `linux.tun_open`, `crypto.ed25519_public/sign`, X25519/ChaCha20Poly1305; check what shipped; plan the keytool's replacement so the OpenSSL adapter is dropped as soon as the primitives are qualified).
2. **Prioritize the installed Laputa Desktop integration** — exercise SSH, Git, private DNS, roaming, suspension and reconnection through xnet in a real installed VM (not only the netns harness), with receipts.
3. **Qualify the actual deployed closure** — original targets remain: a standalone Linux client of **at most 2 MiB** including required runtime, **idle private memory at most 5 MiB**, **at least 95% of native WireGuard direct throughput**. None is achieved yet; measure each honestly (closure size of the actual shipped client; idle PSS/RSS of the running daemon; direct-path throughput vs kernel WireGuard under matched conditions) and record gaps.

`N5-E-BENCH-001` stays as the pending-quiet-window measurement (feeds item 3). N5's other cases are as recorded in `docs/n5-implementation.md` and `docs/acceptance.md`.

## 1. Keytool convergence workstream (new; case `N6-B-UNIT-001`)

Current state (verified in the repos, 2026-12-28):
- `native/keytool/keytool.c` (432 lines, OpenSSL 3/4 EVP) is the only C crypto in xnet; commands: `wg-keygen`, `wg-public` (X25519), `ed-keygen`, `ed-public`, `ed-sign` (Ed25519). Built by `native/keytool/build.sh`; Linux static PIE with static OpenSSL (`openssl-dev`/`openssl-libs-static`), macOS dynamic with Homebrew OpenSSL.
- Callers (grep): `src/control/keys.xsh` (`ed-keygen`/`ed-public`/`ed-sign`, `wg-keygen`), `src/control/client.xsh`, `src/path/agentlib.xsh` (`ed-sign`), `src/node/{lib,agent}.xsh`, `src/contracts/node.xsh`, `src/node/agent.xsh`; harnesses `tests/netns/{n2,n3}.sh`, `tests/path/agent.xsh`, `tests/contracts/node.xsh`, `integrations/n4/*`, `integrations/n4b/*`, `dev/n3/netns/*`, `dev/n4b/*`.
- XSH 12ec751eb (xnet's pinned release) exposes only `crypto.ed25519_verify` (plus P-256, AES-GCM, HMAC, HKDF, RSA verify); `crypto.ed25519_public/sign`, X25519 and ChaCha20-Poly1305 are **not** exposed. XSH-719/720/721/722/723 are all still open in XSH `TODO.md` on origin/master (CoS asked the XSH captain to move 720/721 up).

What xnet needs from XSH (tranches, in dependency order):

| Tranche | XSH ticket | xnet callers replaced | Keytool commands made obsolete |
| --- | --- | --- | --- |
| T1 | XSH-720 Ed25519 `crypto.ed25519_public(seed)` + `crypto.ed25519_sign(seed, message)` | `src/control/keys.xsh` ed helpers, `src/control/client.xsh`, `src/path/agentlib.xsh`, `src/node/*`, `integrations/n4/*`, `integrations/n4b/*` | `ed-keygen`, `ed-public`, `ed-sign` |
| T2 | XSH-721 X25519 (`crypto.x25519_public`, agreement) + ChaCha20-Poly1305 | `src/control/keys.xsh` `wg-keygen`/`wg-public`; later the userspace WireGuard/netstack path on macOS (crypto for the userspace adapter) | `wg-keygen`, `wg-public` → **keytool has zero callers** |
| T3 | XSH-722 TLS client certificates in `tls_accept` | `src/control/server.xsh` in-session Ed25519 challenge workaround (keep the challenge only as long as the pin lacks 722) | — |
| T4 | XSH-719 `linux.tun_open` (and XSH-723 IPv6 helper) | macOS/rootless TUN path; netlink IPv6 address helper | — |

Plan:
- **T0 (now)**: mark the OpenSSL keytool **transitional** in docs (`docs/n2-n3-implementation.md`, `docs/xsh-capabilities.md`, `docs/acceptance.md`, `docs/n5-implementation.md`); add planned case `N6-B-UNIT-001`. Add `dev/n6/keytool-convergence/feature-probe.xsh` (runs under a candidate XSH release and reports which `crypto.*` functions exist and round-trip against known vectors + the existing keytool outputs), so when an XSH release publishes the tranche can be qualified in one command.
- **T1/T2 (when XSH ships a pinned release with 720 and 721)**: switch callers to `crypto.*`; keep keytool only for whatever tranche is missing; update tests/vectors (keytool cross-check retained as a dev-only oracle until deletion); receipts for N6-B-UNIT-001; re-run closure size.
- **Removal condition for `native/keytool/`**: (a) a pinned XSH release provides the primitives xnet uses (`crypto.ed25519_public/sign`, `crypto.x25519_public`, and the AEAD/agreement path for the userspace adapter when that exists); (b) `rg keytool src integrations tests/netns` shows no production or harness caller (dev-only cross-check probes deleted with it); (c) tests + receipts pass without building it; (d) OpenSSL is no longer in the build closure (`dev/native/adapter` static OpenSSL stays only if the adapter still needs it; keytool's `openssl-dev`/`openssl-libs-static` dependency drops); (e) closure-size receipt re-run. Then `native/keytool/` and its selftest are deleted; `docs/xsh-capabilities.md` records the pin that removed it.
- Until then the OpenSSL keytool stays and is labelled transitional; no new features are added to it.

## 2. Installed Laputa Desktop VM integration (new workstream; case `N6-F-UNIT-003`)

Goal: a real installed VM (not the netns harness) with the installed desktop/CLI stack exercising xnet end to end, with receipts.

Prerequisite found by the design lane: Laputa's base kernel config fragments at `64cb803d`/`0ea4ceef` have `# CONFIG_WIREGUARD is not set` (and `CONFIG_MODULES` off), so a stock installed Laputa VM cannot run the xnet node (kernel WireGuard generic netlink, no userspace fallback). Patch prepared for the owner as [laputa-systems/laputa#282](https://github.com/laputa-systems/laputa/pull/282) (branch `feat/kernel-wireguard` `cbc019de` on `0ea4ceef`: `CONFIG_WIREGUARD=y` in both base fragments; prerequisites verified; not built here). Design + skeleton: `dev/n6/vm/{README.md,run.sh,guest-checks.sh}` (the harness records a `boot-wireguard FAIL` blocker witness on stock images). Remaining asks for laputa/owner: pin the laputa commit (sentry `64cb803d` vs origin/master `0ea4ceef` + #282 merge), a laputa build window for stage-1 `qemu-maintained` aarch64/HVF (sentry) and later stage-2 `qemu-workstation` x86_64/KVM (threadripper; LAP-164 outstanding), the proof-hook contract, stage-1 profile (`qemu-maintained` vs `qemu-developer`) and a static `epsh` digest, desktop GUI scope for stage 2, host topology, and the usr/boxes fallback root channel. No images built yet (hosts loaded, no laputa slot).

Environment options (to pick in the first lane):
- **Laputa** (installed disk, QEMU harness): `~/repos/laputa-systems/laputa` has `make installer-qemu-manual` / `installer-qemu-test` (aarch64/x86_64) and a workstation desktop profile (`docs/TINYLAND.md` "Workstation desktop", user `laputa`, Tinyland desktop); images build under `target/laputa-installer-<arch>/`. QEMU 10 on sentry supports HVF aarch64; `xvmm` and `boxes/image` are alternatives for microVM/control-host images. Coordinate with laputa/usr owners through the CoS for the installed image + xnet client install path (XSH runtime + xnet src in guest, no production defaults).
- If building a full Laputa desktop image is too heavy for the window, start with the installed Laputa CLI/disk image and add the desktop profile after; record what was actually installed.

Planned checks (each with receipt lines; real installed system, scripted/no live enrollment of hosts, scratch controller/relay on the host network reachable from the VM):
- boot installed VM; install/enable xnet node + CLI (opt-in lab config), join the lab controller (scratch, not production);
- **SSH**: `ssh` from the VM to a lab peer over xnet (TCP session, interactive command + file copy), and from a peer into the VM;
- **Git**: clone/push over xnet to a local bare repository (SSH transport), commit round-trip;
- **private DNS**: resolve `*.xnet` names through the xnet resolver in the VM; verify no leak to the VM's upstream resolver/host DNS (query capture);
- **roaming**: change the VM's underlay path while a session is open (endpoint change / interface flap / NAT remap via a second user-mode network or `ip` change) — path re-establishes, SSH/Git session resumes, reconnect time recorded;
- **suspend/resume**: QEMU `stop`/`cont` (and, if the guest supports it, guest suspend) while idle and with an open session; on resume the node re-establishes paths, reconnects within a recorded bound, DNS and SSH work again;
- **reconnect**: restart the lab relay or controller (or drop connectivity) — bounded automatic reconnect and session recovery, no manual re-enrollment;
- zero-plaintext check on the underlay (tcpdump in the VM's host-side bridge/tap shows no plaintext for SSH/Git payload markers); route/interface evidence shows traffic going through xnet (not the default route).

Deliverables: `dev/n6/vm/` harness (QEMU runner + guest script; reuse laputa installer-qemu or boxes image), receipts under `dev/n6/vm/receipts/laputa-desktop-vm.txt` (+ raw logs), a short `dev/n6/vm/README.md` with exact commands and image/commit digests. Record unsupported/not-run items explicitly (e.g. if the desktop session itself is not exercised, say so).

## 3. Deployed-closure qualification gates (new case `N5-E-BENCH-002`; feeds `N5-E-BENCH-001`)

Targets (roadmap "Initial ambitions (not claims)"): standalone Linux client **≤ 2 MiB** including required runtime; idle private userspace memory **≤ 5 MiB**; **≥ 95%** of native WireGuard direct throughput. **None is achieved today; measure and record gaps.**

**Measured** (receipts `dev/n5/closure/receipts/closure-size.txt` and `idle-memory.txt`, source `1555321`, `qualification_claim=false`, independent lane run; see `docs/acceptance.md` for the full table):
- **Closure size** (vs 2,097,152 B): x86_64-linux-musl deployable closure **68,372,509 B (32.60×)** with keytool and **52,246,629 B (24.91×)** without; aarch64 **60,400,045 B (28.80×)** / 44,999,949 B; macOS reference 24,500,253 B + 5,953,072 B OpenSSL dylibs. Only the source closure (612,957 B, 48 files, gzip 134,489 B) and macOS keytool/adapter pass individually; the XSH runtime alone (31,235,432 B x86_64 / 24,582,216 B arm64) is 11–15× the target.
- **Idle private memory** (Pss vs 5,242,880 B): native `xnet-adapter` **1,925,120 B PASS** (x86_64), 1,766,400 B PASS (arm64), 2,211,840 B RSS PASS (macOS); XSH runtime idle loop 22,843,392 B (4.36×), relay server 29,032,448 B, controller server 33,632,256 B, one-shot XSH CLI peaks ~66 MB (x86_64). No unified long-running node daemon exists yet; the 5 MiB gate is met only by the adapter proxy.
- **Direct throughput** (≥95% native WireGuard) — **PASS in the lab condition** (receipt `dev/n5/closure/receipts/direct-throughput.txt`; refreshed on the review-fixed tree at source `44f5ebc`/commit `8c5ccb0`, `uncontended=true` load1 8.00/7.81 ≤ 8.00, MTU 1420 matched on veth and both `wg0`, 3 repeats, image `b8111068`; baseline kernel WireGuard alone vs xnet direct path = kernel `wg0` + one `xnet-adapter` per side, controller enrollment + `agent.xsh sync`, relay disabled): median sink goodput 166.57→168.34 Mbps (1200 B×2000, **101.06%**) and 167.57→167.97 Mbps (1200 B×20000, **100.24%**); RTT p50 87.60→119.20 µs, p95 2705.70→2875.60 µs; all packets delivered; `GATE direct_throughput=PASS` (first run at `5f6a178`: 98.28%/100.64%, RTT p50 42.30 vs 58.10 µs). Caveats: single-host in-container veth/bridge; `net_bench` blast paced (~170 Mbps offered), so matched-offered-rate goodput not line rate; kernel memory not measured; unpaced/line-rate unmeasured; relay sink gap separate (relay not used).

Earlier piece measurements (from N5 native receipts, 12ec751eb builds):
- XSH runtime alone: 31,235,432 B (x86_64-linux-musl), 24,582,216 B (aarch64-linux-musl), 23,814,880 B (aarch64-apple-darwin).
- Transitional keytool: 16,125,880 B static PIE (x86_64 Linux), 15,400,096 B (aarch64 Linux), 35,056 B dynamic (macOS).
- Adapter: 20,398,240 B static (x86_64 Linux), 19,804,776 B (aarch64 Linux), 37,360 B (macOS build+help only).
- The xnet source tree (`src/`, ~14.8k lines) and node daemon are XSH scripts run by the XSH runtime.
- Gap: the pinned XSH runtime alone is ~15× the 2 MiB target before keytool/adapter/xnet are added; the measured Linux x86_64 deployable closure is 68,372,509 B (32.60× the target; 52,246,629 B once keytool is removed) — 24–33× the 2 MiB target. Meeting ≤2 MiB requires a different shape, which is an explicit owner tradeoff decision (roadmap: "Record an explicit tradeoff decision before relaxing targets"). xnet does not relax any target.

### Tradeoff options for the ≤ 2 MiB standalone Linux client (owner decision; measured facts, not yet decided)

| Option | Shape | Evidence needed before commitment | Cost / risk |
| --- | --- | --- | --- |
| A. Status quo (XSH runtime + xnet scripts + keytool + adapter) | current | closure-size + idle-memory receipts (done: 68,372,509 B x86_64; XSH idle 22.8 MB Pss; adapter 1.93 MB Pss PASS); direct-throughput receipt pending | 68,372,509 B closure today (32.60×; 52,246,629 B without keytool) → misses 2 MiB by ~24–33×; idle 4.4–6.4× over 5 MiB for XSH processes; cannot pass the targets without relaxing them (owner decision) |
| B. Lean/runtime-only XSH build for the node | an XSH runtime built without the package/test/tooling surfaces xnet does not use (single-purpose `xnet-node` binary embedding the xnet modules), replacing stdlib-only dependencies with native primitives as XSH-719..722 land | XSH producer estimate of achievable stripped size for a node-only build (a stripped runtime-only build is still expected to be multiple MiB; would not reach 2 MiB without a substantially smaller runtime footprint); closure receipt per build | Needs XSH producer work (not an xnet change) and a tradeoff decision; runtime memory may also drop (helps ≤ 5 MiB idle) |
| C. Native client | a small static musl binary (Rust/C) or a minimal native harness that runs the node/agent logic without the XSH interpreter, keeping XSH for tests/tooling | design + independent review; per-target size measurement (a stripped static Rust/ C client with kernel WG + netlink can plausibly fit in the low single-digit MiB; sub-2 MiB is not demonstrated and would need measurement) | A second implementation path to review/maintain; N0–N5 evidence is on the XSH implementation; large scope decision |
| D. Relax the 2 MiB target | keep the XSH architecture, record the measured closure (~68 MB now; minus keytool when deleted) and set a realistic target | owner decision, recorded with these numbers | Only the owner can relax a target; roadmap requires the tradeoff decision to be recorded |

None of B/C is started: this section records the options and the facts for the owner's morning decision. The closure-size and idle-memory receipts run now; the direct-throughput gate joins the quiet bench window.

Measurements to run (receipts under `dev/n5/closure/`):
- **Closure size** (`closure-size.txt`): exact bytes of the actual shipped Linux client pieces: pinned XSH runtime (x86_64/aarch64), xnet source closure (`tar` bytes + file list), keytool if present at the time, adapter, any libc/runtime libs (`ldd`/static check); totals per target and vs 2 MiB. Re-run after keytool removal and after any runtime change.
- **Idle private memory** (`idle-memory.txt`): start the real xnet node daemon/agent in a fresh netns/container (with keytool binary present as the node expects, no traffic), wait for steady state, record `VmRSS`, `VmHWM`, `Pss`/`Private_*` from `/proc/<pid>/smaps_rollup` (and peak during startup) over a sampling window; note kernel memory separately (kernel WG peer state is not userspace). Gap vs ≤5 MiB.
- **Direct throughput** (`direct-throughput.txt`, DONE — see above): matched-condition benchmark on threadripper (kernel WireGuard direct vs xnet direct path over veth, MTU 1420, 3 repeats, no relay): refreshed sink goodput ratio 101.06% (1200 B×2000) and 100.24% (1200 B×20000) (first run 98.28%/100.64%) vs the ≥95% gate. Same-host virtual veth is the lab condition; paced blast (~170 Mbps offered); kernel memory and unpaced/line-rate throughput unmeasured.

Status: closure-size, idle-memory and direct-throughput receipts are all measured (`dev/n5/closure/receipts/`). Direct throughput passes the ≥95% gate in the lab condition; the 2 MiB and 5 MiB targets are not met with the current XSH-runtime architecture (structural gap); the 2 MiB question needs the owner tradeoff decision recorded before any relaxation or runtime work. `N5-E-BENCH-002` stays `planned` (two of three gates unmet / one partial).

## Case additions (planned) in `conformance/cases.json`

- `N5-E-BENCH-002` — Deployed closure gates: standalone Linux client ≤2 MiB, idle private memory ≤5 MiB, ≥95% native WG direct throughput (measure honestly; record gaps).
- `N6-B-UNIT-001` — Keytool convergence: XSH native crypto primitives replace the transitional OpenSSL keytool; OpenSSL adapter removed when qualified.
- `N6-F-UNIT-003` — Installed Laputa Desktop VM integration through xnet (SSH, Git, private DNS, roaming, suspend/resume, reconnect).

## Boundaries

Lab-only; no production defaults; scripted providers only; no live host enrollment/routes/DNS; no public Tailnet auth; no usr admission bypass; consumer repositories untouched except coordination through the Chief of Staff; N7 stays owner-gated.
