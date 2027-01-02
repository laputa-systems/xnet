# N6 qualification workloads: compiled relay server and sustainable low-loss curves (plan)

Status: 2026-12-31. `N6-B-UNIT-004` (compiled relay server, method
`xsht contract/unit` per matrix conventions) is now `implemented` (not
passing): the harness is staged (`--relay-bin` in the netns, soak and goodput
host drivers; `measure.xsh --mode compiled-relay`) and a first compiled-relay
gate receipt is recorded for the CoS-built debug hybrid executable
(`dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`): size
OVER-TARGET against the proposed 2 MiB relay target, idle PSS FAIL,
`relay_throughput` FAIL, `relay_functional` UNRUN (7 netns sections plus
n3-bench PASS with the compiled relay; n3-soak and n6-adapter-xsh unrun).
`N6-E-BENCH-002` (sustainable low-loss throughput curves, `benchmark`) stays
`implemented` (not passing): the full 5-repeat / 8-point relay sweeps for the
interpreted and debug-hybrid compiled relay (C and XSH adapters) are recorded
in `dev/n6/goodput/receipts/compiled-relay/` (see [docs/n6-goodput.md](n6-goodput.md)),
while the full sweep for the remaining paths and a release compiled relay
remain.

The owner directed two priorities: the NAT candidate lifecycle (separate lane)
and making the compiled relay server a first-class XSH qualification workload
alongside the adapter, plus measuring sustainable low-loss throughput curves
in addition to overload saturation.

**Rebuild for the `RouteError` fix (2026-12-31):** xnet `48864c2` (PR #52)
changed `src/contracts/relay.xsh`, `src/relay/server.xsh`,
`src/adapter/loop.xsh` and `native/adapter/adapter.c`, so the compiled-relay
binaries behind the receipts below (`2bbf0d5f…` debug relay, `721aab4a…`
optimized relay, `289099b2…` adapter, built from `cf2ce3ae`) are stale. Debug
and optimized hybrid relays and the C adapter were rebuilt from xnet
`48864c2` and XSH `3765de693` (debug relay `323dfd7b…`, 185,789,656 B;
optimized relay `98c85743…`, 65,226,984 B; adapter `829ad19a…`, 42,536 B) and
the quick loopback checks passed (`tests/relay/launch.xsh`,
`daemon-parity.xsh`, `session.xsh`, `tls_relay.xsh`, `hardening.xsh`: 32
passed, 0 failed with each rebuilt relay; receipt
`dev/n6/native-compile/receipts/compiled-relay-rebuild-48864c2.txt`).
Re-qualification (size, idle-memory, throughput, n3 parity) of the rebuilt
binaries is pending; the receipts below remain valid only for the earlier
binaries.

## 1. Compiled relay server as a first-class XSH-733 workload (`N6-B-UNIT-004`)

### Why

Compiling only the client leaves the server side interpreted. Current
measurements (receipts under `dev/n6/goodput/receipts/`, summarized in
[docs/n6-goodput.md](n6-goodput.md); owner-quoted numbers in parentheses):

- Relay saturation is **158.26 Mbps (C adapter) and 143.96 Mbps (XSH adapter)**
  in the quiet confirmation run (owner: 158.3 / XSH 144.0), and 146.49 /
  135.23 Mbps in the standard-gate run (XSH = 92.3% of C), while unpaced
  matched-MTU DERP delivered **1892.83 Mbps** median at 1.15% loss in a
  separate session.
- Direct kernel WireGuard is **5714.22 Mbps** in the quiet run (owner: 5.71
  Gbps) vs xnet direct C **4097.85 Mbps = 71.7%** (owner: 4.10 = 72%) and
  xnet direct XSH **654.07 Mbps = 12.0%** (owner: 0.65 = 12%).
- The relay process (`src/relay/relay.xsh`) is interpreted XSH and
  single-core CPU-bound at ~54–58 s CPU/GiB delivered (≈15–17k frames/s at
  1276 B/frame) with `rejections=0 backpressure=0`; both relay variants are
  bounded by interpreted XSH CPU, not by the transport adapters' capacity.

The compiled relay server must therefore be admitted as a peer workload of
`N6-B-UNIT-002`, not an afterthought: same closure-specialization ask to XSH,
its own gates, receipts and planned case.

### Workload definition

- **Entrypoint**: `src/relay/relay.xsh` — already one of the seven committed
  `closure.json` entrypoints (`dev/n6/native-compile/closure.json`; relay
  service role: 12 reachable modules, 2,896 lines, 128,989 B in the recorded
  six-entry manifest; the current 44-module manifest adds
  `src/adapter/loop.xsh` as the seventh entrypoint).
- **Relay stack modules**: `src/relay/{config,engine,frames,queue,relay,server,session}.xsh`
  plus `src/contracts/relay.xsh` and the shared
  `contracts/{control,error,identity,wire}` modules.
- **Combined 3a–3d probe** (`dev/n6/native-compile/receipts/m0b-hybrid-probe-step3c.txt`,
  measurement-only, local debug `native-lex` built from XSH master
  `82c0f8037` = steps 3a+3b+3c+3d, sha256 `c2e36022…`, xnet `2f511d1`,
  manifest `22e1d882…`): relay entrypoint **113/130 compiled** (10 boundary
  sites in 8 functions), strict **85/130**. Per-module union rows:
  `relay/engine` 4/4, `relay/frames` 8/8, `relay/queue` 5/5, `relay/relay`
  1/1, `relay/session` 5/5 (1 boundary site in 1 function), `relay/config`
  6/7 (2 in 2), `relay/server` 15/19 (4 interpreted; strict 14/19),
  `contracts/relay` 8/10 (2 interpreted) — 52/59 compiled, 7 interpreted.
  Step 3a was 106/130 (18 sites in 12), strict 79/130; the 3a+3b release
  commit `72cf45b24` reproduced the step-3a numbers
  (`m0b-hybrid-probe-step3a-release.txt`). These are admission counts from the
  probe, not a compiled-artifact claim.
- **Build**: a standalone native executable from the reachable closure (same
  closure specialization ask to XSH as the client, M0b-style): static
  `x86_64-linux-musl` and `aarch64-linux-musl`, single binary `xnet-relay`
  (naming already used in [docs/n6-native-compilation.md](n6-native-compilation.md)
  section 5.1), no interpreter, no prepared image/source reads and no OpenSSL
  at runtime; TLS via embedded rustls-graviola, Crabc-linked when XSH-729 lands.

### Gates (mirroring the client gates; no numbers claimed until measured)

(a) **Functional parity**: the relay CLI contract
(`xnet-relay --config relay.json [--stop-file PATH]`) and the existing relay
behavior over the compiled binary: unit/model tests (`tests/relay`,
`tests/contracts`) are only a proxy; the real-kernel netns relay sections
must pass with the compiled relay binary substituted through a planned knob
(`XNET_RELAY_BIN`, see harness plan). Coverage required: `n3-direct-relay`,
`n3-relay-zero-plaintext`, `n3-outage-expiry`, `n3-impairment`,
`n3-discovery-migration`, `n3-daemon`, `n3-soak`, and the `n3-bench` relay
stages — forwarding, quotas/quota-before-routing, binding expiry, TLS
termination, backpressure/queue bounds, relay restart churn and recovery,
keepalive semantics, zero plaintext. Receipts name the compiled binary digest
and show the same PASS lines as the interpreted run.

(b) **Throughput**: the sustainable low-loss throughput curve and saturation
goodput, compiled relay vs interpreted relay server, both with the C adapter
and the XSH adapter, same session and workload shape (4 flows × 1200 B ×
2000 ms, 5 repeats; see [docs/n6-goodput.md](n6-goodput.md) "Sustainable
low-loss throughput (offered-rate sweep) — measured"). Reported: offered rate,
sink goodput, loss %, knee shape, RTT p50/p95.

(c) **CPU per GiB**: relay process CPU ms/GiB (`/proc/<pid>/task/*/schedstat`),
adapter per side and total, generator CPU (offered- and delivered-normalized),
total measured userspace CPU and container cgroup CPU — same method as
`dev/n6/goodput/measure.xsh`. Gate proposal: compiled relay process CPU/GiB
is below the interpreted relay reference in the same session (ratio recorded)
with no regression in end-to-end total userspace CPU/GiB; a fixed numeric
target is frozen with the owner after the first compiled receipt.

(d) **Memory**: idle PSS ≤ **5,242,880 B (5 MiB)** on Linux, measured with the
same method as `dev/n6/native-compile/measure.xsh` idle-memory (fresh
config/state, `--network none`, settle ≥ 1 s, ≥ 3 samples of
`/proc/<pid>/smaps_rollup` Pss/Private_Clean/Private_Dirty and
`/proc/<pid>/status` VmRSS/VmHWM; macOS RSS reference). Under-load PSS and
VmHWM are also sampled during the saturation and sustainable-knee runs; the
under-load numeric bound is proposed from the first receipt and confirmed
with the owner before it is frozen (recorded, not invented here).

(e) **Size**: report `xnet-relay` static binary bytes per target, `file`/`ldd`
static check, reproducible digest (build twice), compiler closure report vs
manifest and interpreted/refused function list. **Proposal to confirm with the
owner**: the frozen ≤ 2 MiB (2,097,152 B) target in
[docs/n6-native-compilation.md](n6-native-compilation.md) section 6 and
section 5.3 names the standalone Linux client; apply the same ≤ 2 MiB target
per binary to `xnet-relay` if feasible (its reachable closure is a subset of
the union: 12 modules / 128,989 B in the six-entry manifest, vs the node
daemon's 26 modules / 442,393 B) and always report its size. Until confirmed,
the relay size gate is reported against 2,097,152 B but marked proposed, not
frozen.

(f) **XSH asks**: closure specialization for the relay entrypoint
(`src/relay/relay.xsh` is already in `closure.json`; the compiler emits the
per-binary subset); native-lex hybrid admission for the relay modules (mostly
compiled at step 3a: engine/frames/queue/relay/session fully compiled, config
5/7, server 15/19, contracts/relay 7/10); effectful surface used by the relay:
`net.listen`, `TcpListener.accept`, `TcpConnection.send`/`recv`/`shutdown`/
`tls_accept`, `net.wait_ready`, `time.*`, `fs`/`json` config, `io`/`unix`,
`crypto.ed25519_verify`/`hmac_sha256_verify`. **XSH-729** (Crabc-linked
`no_std` closure TLS) remains the open dependency for a fully Crabc-linked
compiled relay's TLS accept path: what already works interpreted is
`tls_accept` via rustls-graviola in the pinned runtime; what a compiled relay
retains depends on XSH's specialization — the gate receipt must record any
functions left interpreted/refused and fails if a retained interpreter/runtime
breaks the size or memory gates.

### First compiled-relay receipt (2026-12-31, debug hybrid; pre-`RouteError` binaries)

Gate receipt `dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`
(`measure.xsh --mode compiled-relay --binary /relay-bin`, target
`x86_64-linux-musl`, source commit `cf2ce3ae`, manifest sha256 `af295101…`,
threadripper container `--privileged --network none`, pinned xsh `a0a332d4…`,
loadavg 9.96 9.34 10.93). Candidate:
`/home/josh/repos/laputa-systems/xnet/.work/tmp/relay-qual-hybrid/xnet-relay-bin`
— the CoS-built **debug hybrid** executable, 185,766,144 B, sha256
`2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4`, built from
XSH `3765de693b1452436b02618079cadfa9dc3aa82f` and xnet `cf2ce3ae` (no
`src/`/`native/` change to the harness commit). It is unoptimized and
unstripped, not a release artifact, not static-musl-delivered, retains
interpreter paths, and its TLS accept path is the retained interpreted
runtime (XSH-729 open).

- **Size**: 185,766,144 B = 88.58× the proposed 2,097,152 B relay target
  (`target_compare kind=relay_size ... proposed=true`); `GATE relay_size=FAIL
  (proposed)` and `GATE size=FAIL (proposed)` — the relay size target is
  reported as proposed (gate (e)), never frozen.
- **Idle memory** (`--spawn --spawn-arg --config … --spawn-arg --stop-file …`,
  fresh config and self-signed TLS certs, listener 127.0.0.1:28760, settle
  1500 ms, 5 samples of `/proc/<pid>/smaps_rollup`): median Pss
  **80,670,720 B** = 15.39× 5,242,880 B (all five samples 78,780 kB;
  Private_Clean+Private_Dirty 80,666,624 B, VmRSS 80,683,008 B, VmHWM
  84,439,040 B). A preliminary identical run measured 84,926,464 B. The
  harness terminated the relay after sampling. `GATE idle_memory=FAIL`.
- **Throughput / CPU per GiB** (`--relay-throughput-receipt
  dev/n6/goodput/receipts/compiled-relay/throughput-summary.txt`, same-session
  interpreted vs compiled, 4 flows × 1200 B × 2000 ms, 5 repeats, 8 offered
  rates 50–250 Mbps; receipts and `provenance.txt` under
  `dev/n6/goodput/receipts/compiled-relay/`):

  | Adapter | Sustainable ≤1% loss compiled / interpreted (Mbps) | Ratio | Saturation median compiled / interpreted (Mbps) | Ratio | Relay CPU ms/GiB compiled / interpreted | Ratio | Total userspace CPU ms/GiB compiled / interpreted | Ratio |
  | --- | --- | --- | --- | --- | --- | --- | --- | --- |
  | C | 150.000 / 200.000 | 0.750 | 29.910 / 105.130 | 0.285 | 293,208.049 / 75,579.008 | 3.879× | 841,056.274 / 325,644.434 | 2.583× |
  | XSH | 125.000 / 200.000 | 0.625 | 24.370 / 98.770 | 0.247 | 341,978.348 / 76,745.610 | 4.456× | 1,572,015.358 / 469,391.374 | 3.349× |

  Interpreted knee: C 200 Mbps at 0% median loss (250 Mbps next: 1.263%),
  XSH 200 Mbps at 0.034% median loss (250 Mbps next: 17.080%). The compiled
  hybrid's knee is **non-monotonic** (median loss 0.000% at 150 Mbps offered
  for C with 32.72 Mbps delivered — the sink's first-to-last window stretches
  under relay backpressure — and 21–36% at several lower rates); the recorded
  compiled sustainable points are repeat-median artifacts, not a capacity
  claim. The meaningful measured numbers are the saturation medians and CPU
  per GiB above; the debug hybrid is ~3.5–4× slower and ~3.9–4.5× more
  expensive per GiB than the interpreted relay. Load: interpreted relay-c
  saturation started contended (load1 15.05→21.05, quiet=false); every other
  stage started quiet (load1 6.7–8.0 → 9.2–20.1, uncontended=false
  everywhere); the compiled sweep overlapped another lane's goodput sweep
  around 20:47Z. `GATE relay_throughput=FAIL` (compiled sustainable below
  interpreted and compiled relay CPU/GiB not below interpreted, both adapters).
- **Functional parity** (`--functional-receipt
  dev/n6/native-compile/receipts/compiled-relay-functional-summary.txt`;
  receipts under `tests/netns/receipts/compiled-relay/`): the six-section
  subset plus `n3-bench` passed with the compiled relay substituted through
  `--relay-bin` (relay-selection logged as `relay-mode=compiled
  relay-bin=/xnet-relay sha256=2bbf0d5f…`): `n3-direct-relay`,
  `n3-relay-zero-plaintext`, `n3-outage-expiry`, `n3-impairment`,
  `n3-discovery-migration`, `n3-daemon`, `n3-bench`, 0 failures. `n3-bench`
  delivered 2000/2000 datagrams with relay `forwarded_frames=3004
  backpressure=0 rejections=0` but a stretched 593 ms sink window (32.35 Mbps
  vs the interpreted 143.24 Mbps reference); RTT p50 2250.5 µs. `n3-soak` and
  `n6-adapter-xsh` were not run, so `GATE relay_functional=UNRUN`
  (partial-coverage, digest match true).
- **Gates**: `GATE relay_size=FAIL (proposed)`, `GATE size=FAIL (proposed)`,
  `GATE idle_memory=FAIL`, `GATE relay_throughput=FAIL`,
  `GATE relay_functional=UNRUN`, `GATE native_compile=FAIL`, `overall=FAIL`,
  `qualification_claim=false`.

Open for a pass: a release compiled `xnet-relay` (static musl, no retained
interpreter; XSH-733 steps 4–5 closure specialization and XSH-729 Crabc TLS),
which must meet the proposed ≤ 2 MiB size, ≤ 5 MiB idle PSS, and beat the
interpreted relay's sustainable throughput and relay CPU/GiB in the same
session; the remaining functional coverage (`n3-soak`, `n6-adapter-xsh`, and
installed VM without a relay override) and the owner confirmations (relay size
target, under-load PSS bound, frozen CPU/GiB target).

### Harness plan (concrete steps; implementation is a later lane)

`dev/n6/native-compile/measure.xsh` measures shipped size vs 2,097,152 B and
the recorded interpreted closure, samples idle private memory
(Pss/Private/VmRSS/VmHWM on Linux, RSS on the macOS reference), and parses
throughput receipts; modes are `interpreted-baseline`, `compiled-candidate`
and `compiled-relay` (landed below), and it never claims a bench it did not
run.

1. **`--mode compiled-relay --binary PATH` (landed)** in `measure.xsh`:
   options `[--adapter PATH] [--asset PATH]... [--target LABEL]
   [--source-commit SHA] [--settle-ms N] [--samples N] [--interval-ms N]
   [--pid N | --spawn --spawn-arg V]... [--relay-throughput-receipt PATH]
   [--functional-receipt PATH] [--out PATH]`; `--runtime`,
   `--throughput-receipt`, `--idle-script` and `--interpreted-baseline-bytes`
   are rejected in this mode, and the two relay receipt options are rejected
   in the other modes. Size: the supplied pieces vs 2,097,152 B,
   `target_compare kind=relay_size ... proposed=true` and
   `GATE relay_size`/`GATE size` annotated `(proposed; ... not frozen)` with
   a `gate_size_note=` explaining the proposal. Idle memory: same sampling
   as compiled-candidate (`--spawn` with the relay CLI arguments in
   `--spawn-arg`, e.g. `--config relay.json [--stop-file PATH]`; the spawned
   relay is terminated after sampling; default memory label
   `compiled_xnet_relay`). Relay throughput (`--relay-throughput-receipt`):
   key=value summary with per adapter `c` and `xsh` keys
   `relay_sustainable_mbps_loss1_{compiled,interpreted}_<a>`,
   `relay_saturation_mbps_{compiled,interpreted}_<a>`,
   `relay_cpu_ms_per_gib_{compiled,interpreted}_<a>` and optional
   `relay_total_cpu_ms_per_gib_{compiled,interpreted}_<a>` plus optional
   `session=`; `GATE relay_throughput` passes when compiled sustainable Mbps
   at ≤1% loss is ≥ interpreted same-session (and > 0), compiled relay
   process CPU ms/GiB is below interpreted, and both optional totals present
   show no regression; missing keys stay `UNRUN` and a measured comparison
   failure is `FAIL`. Relay functional (`--functional-receipt`): key=value
   summary with `relay_functional_sections` (sections run and passed with
   the compiled relay), `relay_functional_failures`, optional
   `relay_functional_unrun`, `relay_functional_expected` and
   `relay_functional_relay_sha256` (checked against the candidate digest);
   partial coverage or missing keys stay `UNRUN`, recorded failures or a
   digest mismatch are `FAIL`. The receipt header records
   `case=N6-B-UNIT-004`, mode, binary path/sha256/bytes, target, source
   commit, manifest sha256, host/kernel/machine, loadavg and pinned xsh
   runtime sha256; `GATE native_compile` is the conjunction of the four gates
   following compiled-candidate. Tests: `tests/relay/qualification-harness.xsh`.
2. **Substitution knob `XNET_RELAY_BIN`**: the netns and goodput launch sites
   use `dev/n6/relay-launch.xsh`, which executes the selected binary with
   the existing config and stop-file arguments. An unset variable selects the
   interpreter; a relative, empty, missing or non-executable selection fails closed.
   Selection logs include the binary SHA-256. All three host drivers accept
   `--relay-bin HOST_PATH` (goodput also `XNET_RELAY_BIN`; netns
   `tests/netns/run-n3.sh` and soak `dev/n6/soak/run-host.xsh` also
   `XNET_RELAY_BIN_HOST`), reject a relative, empty, missing, symlinked or
   non-executable host path (and dot components or unsupported characters)
   before touching the stage, copy the binary to `$stage/relay-bin`, verify
   the staged sha256 against the source, chmod 0755 it, log
   `relay-bin-sha256=` and mount it read-only at `/xnet-relay` with
   `XNET_RELAY_BIN=/xnet-relay`. Goodput requires a new `--stage` whose parent
   exists; netns and soak fail if `$stage/relay-bin` already exists from a
   previous run and must use their own fresh stage (soak's default stage is
   per-name). Netns receipts name the relay digest through `relay-launch
   --check` (`relay-selection: relay-mode=compiled relay-bin=/xnet-relay
   sha256=...`). The installed-VM driver still uses the installed package and
   does not stage a relay override.
3. **Receipts (landed)**: gate receipt
   `dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`;
   throughput summary `dev/n6/goodput/receipts/compiled-relay/throughput-summary.txt`
   (generated by `dev/n6/goodput/compiled-relay-summary.xsh`) with raw receipts
   under `dev/n6/goodput/receipts/compiled-relay/{interpreted,compiled}/`
   (`relay-c`/`relay-xsh` saturation and `sweep/sweep-relay-{c,xsh}`), plus
   `provenance.txt`; functional summary
   `dev/n6/native-compile/receipts/compiled-relay-functional-summary.txt` with
   netns receipts under `tests/netns/receipts/compiled-relay/` naming the
   relay binary digest; CPU-per-GiB columns in the throughput receipts.
4. **Admission order**: debug hybrid daemon and relay executables now exist;
   see `docs/handoff.md` for their narrow scratch proof and limitations.
   Qualifying the relay remains open; synchronize with the XSH captain, run
   `measure.xsh --mode compiled-candidate --binary PATH` on the client, then
   the same for `xnet-relay` and the relay compiled path. Steps 1–2 manifest
   check is ok (`xnet-closure ok` on `370ea606…`; live manifest `e96fcd7a…`
   after PR #56); 3a+3b+3c+3d all merged into XSH master `82c0f8037` (3d
   `xsh#1841` 18:31Z, 3c `xsh#1842` 21:17:38Z) and shipped in the pinned
   `release-07c42cdad…` (published 2027-01-02T00:11:20Z, 19 assets, 168
   commits after M3 `9dd90cb10` — 39 after `8303f25fb`, 329 after
   `82c0f8037`); combined
   3a–3d probe measured on the closure
   of `2f511d1` (`22e1d882…`): hybrid
   1,560/1,824 (85.5%), union 684/822 compiled / 138 interpreted, relay
   113/130 (`m0b-hybrid-probe-step3c.txt`); steps 4–5 pending as of
   2026-12-30.

### Case `N6-B-UNIT-004` (implemented)

"Compiled relay server from the reachable closure passes relay functional
parity and the sustainable-throughput/idle-memory gates." Method
`xsht contract/unit` (with netns real-kernel evidence on the receipt).
Evidence pointers: this document, `docs/n6-native-compilation.md`,
`docs/n6-goodput.md`, `dev/n6/native-compile/closure.json`,
`dev/n6/native-compile/measure.xsh`,
`dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`,
`dev/n6/native-compile/receipts/compiled-relay-functional-summary.txt`,
`dev/n6/native-compile/receipts/m0b-hybrid-probe-step3c.txt`,
`dev/n6/goodput/compiled-relay-summary.xsh`,
`dev/n6/goodput/receipts/compiled-relay/throughput-summary.txt`,
`dev/n6/goodput/receipts/compiled-relay/provenance.txt`,
`tests/netns/receipts/compiled-relay/`, `tests/relay/qualification-harness.xsh`,
`tests/netns/n3.sh`. Notes: `implemented` (not passing) 2026-12-31. The
harness is staged (`measure.xsh --mode compiled-relay --binary PATH`;
`--relay-bin HOST_PATH`/`XNET_RELAY_BIN_HOST` in `tests/netns/run-n3.sh`,
`dev/n6/soak/run-host.xsh` and `dev/n6/goodput/run-host.xsh`). First receipt
is for the CoS-built debug hybrid relay (185,766,144 B, sha256 `2bbf0d5f…`,
XSH `3765de693`, xnet `cf2ce3ae`; not a release artifact, not static-musl,
retains interpreter paths, TLS accept interpreted, XSH-729 open): size
OVER-TARGET vs the proposed 2,097,152 B target (88.58×; never frozen); idle
Pss 80,670,720 B (15.39× 5,242,880 B; 5 samples, VmHWM 84,439,040 B) FAIL;
relay throughput FAIL (saturation medians compiled/interpreted C 29.910 /
105.130 Mbps, XSH 24.370 / 98.770; relay CPU ms/GiB 293,208 / 75,579 and
341,978 / 76,746; total userspace CPU ms/GiB 841,056 / 325,644 and
1,572,015 / 469,391; compiled sweep knee non-monotonic, recorded sustainable
points 150/125 vs interpreted 200/200 Mbps are repeat-median artifacts);
functional parity: 7 sections passed with the compiled relay (n3-direct-relay,
n3-relay-zero-plaintext, n3-outage-expiry, n3-impairment,
n3-discovery-migration, n3-daemon, n3-bench; 0 failures, digest match),
n3-soak and n6-adapter-xsh unrun → `GATE relay_functional=UNRUN`;
`GATE native_compile=FAIL`; `qualification_claim=false`. Remaining to passing:
a release static-musl compiled `xnet-relay` meeting size, idle PSS and beating
the interpreted relay throughput/CPU per GiB; n3-soak (and installed-VM)
parity; owner confirmation of the relay size target, under-load PSS bound and
frozen CPU/GiB target.

## 2. Sustainable low-loss throughput curves (`N6-E-BENCH-002`)

Tooling landed and first reduced sweep measured in
[docs/n6-goodput.md](n6-goodput.md), section "Sustainable low-loss throughput
(offered-rate sweep) — measured": `dev/n6/goodput` `blast --rate-mbps F`
token-bucket pacing (3 ms burst window), `sink --wait-for-one` for paced
runs, sweep phases in `measure.xsh` (`sweep-baseline`, `sweep-direct`,
`sweep-relay`, `XNET_SWEEP_RATES_MBPS`), `run-host.xsh --only sweep`
(five stages, receipts under `dev/n6/goodput/receipts/sweep/`, wrapper per
path with the existing load gate) and `sweep-summary.xsh` (medians per
offered rate, knee shape, `sustainable_mbps_loss1` / `sustainable_mbps_loss01`).
The reduced sweep (3 repeats, 5 offered-rate points per path, 2 s per point;
`reduced=true`) and the full sweep (2026-12-31: 5 repeats, 9 points for
kernel WG and direct C/XSH, 8 for relay C/XSH, 2 s per point; `reduced=false`)
cover kernel WG direct, xnet direct C/XSH and relay C/XSH; `summary.md` in
`dev/n6/goodput/receipts/sweep/` and
`dev/n6/goodput/receipts/sweep-full/sweep/` carries the numbers and caveats.
Remaining: the compiled relay row (once `N6-B-UNIT-004` exists); DERP paced
reference optional.

## 3. Optimized hybrid executable execution-efficiency baseline (`N6-B-UNIT-005`)

Owner steering 2026-12-31T19:57Z ([docs/owner-decisions.md](owner-decisions.md))
separated execution efficiency from deployment efficiency and directed an
optimized hybrid executable baseline immediately, without waiting for closure
specialization. The measurement-only baseline (interpreted vs debug hybrid vs
optimized hybrid relay with C and XSH adapters, saturation and offered-rate
sweep, daemon loopback parity, idle PSS, sizes) is recorded in
[docs/n6-execution-efficiency.md](n6-execution-efficiency.md); receipts under
`dev/n6/goodput/receipts/opt-baseline/` and
`dev/n6/native-compile/receipts/optimized-hybrid-{idle,parity}.txt`. No
gate is claimed by `N6-B-UNIT-005`; `N6-B-UNIT-004` and `N6-E-BENCH-002`
stay as recorded below.

## 4. Hybrid-compiled XSH adapter and dual-optimized configuration (`N6-B-UNIT-006`)

Owner/principal steering 2026-12-31T23:26Z: compile the XSH adapter
(`src/adapter/loop.xsh`) as an optimized hybrid executable and qualify the
dual-optimized configuration — optimized hybrid relay **and** optimized hybrid
adapter (`XNET_XSH_ADAPTER_BIN`), with the C adapter control and interpreted
XSH reference — plus per-function profile-weighted native coverage of the
adapter hot path for XSH compiler priorities. Measurement-only; no gate claim;
2 MiB / 5 MiB / ≥95% gates stay as recorded.

- Build: `native-lex package --hybrid /xnet/src/adapter/loop.xsh <outdir>` then
  `cargo build --locked --offline --release --features native-lex --bin
  native-program` with `XSH_NATIVE_PROGRAM=<outdir>`. xnet `d21efec3` +
  XSH `3765de693`: compiled 48 of 77 functions, 2 boundary sites in 2
  functions, artifact `xnet-adapter-hybrid-optimized` sha256 `528876f0…`
  63,421,800 B (optimized relay `98c85743…` 65,226,984 B; C adapter `829ad19a…`
  42,536 B). Receipt `dev/n6/native-compile/receipts/xsh-adapter-hybrid.txt`.
- Knob: `XNET_XSH_ADAPTER_BIN=<absolute executable>` with `adapter_mode:
  "xsh"`. The agent/daemon launches `<binary> xnet-adapter --wg-bind …` (same
  plan tokens; the daemon's `adapter_processes` token matcher and `loop.xsh`'s
  argv0 skip keep working); unset keeps the default byte-identical. Optional
  `XNET_XSH_ADAPTER_PROFILE_DIR`/`XNET_XSH_ADAPTER_PROFILE_HZ` pass
  `XSH_NATIVE_PROFILE`/`_MODE=hybrid`/`_HZ` to the compiled child (one
  document per device). `run-host.xsh --adapter-bin HOST_PATH` (env
  `XNET_XSH_ADAPTER_BIN`) stages the binary, records its sha256 in the wrapper
  (`xsh_adapter_bin`, `xsh_adapter_sha256`), mounts it read-only at
  `/xnet-adapter-xsh` and sets `XNET_XSH_ADAPTER_BIN=/xnet-adapter-xsh` for
  `adapter_mode=xsh` stages only; C stages stay on the C adapter.
  `measure.xsh` validates the env, matches compiled adapters by their
  `xnet-adapter ` cmdline, records the adapter digest in the receipt
  environment, and supports `--check`.
- Profile-weighted coverage: `dev/n6/native-compile/adapter-profile.xsh
  --profile RAW [--profile RAW …] --out-sites FILE --out-table FILE` converts
  `xsht-native-profile/1` sampler documents into a ranked per-function table
  and an `xsht-profile/1` sites document for `native-lex coverage --profile`.
  The sampler is built into the optimized binary; the traffic run only needs
  the profile env and a graceful SIGTERM.
- Commands (when a host is available again):
  `dev/n6/goodput/run-host.xsh --only relay-c,relay-xsh --repeats 5
  --duration-ms 2000 --relay-bin <rebuilt>/xnet-relay-optimized
  [--adapter-bin <...>/xnet-adapter-hybrid-optimized] --receipt-dest
  dev/n6/goodput/receipts/xsh-adapter/<set>`, the same for
  `--only sweep-relay-c,sweep-relay-xsh --sweep-rates
  50,75,100,125,150,175,200,250`, and
  `dev/n6/native-compile/measure.xsh --mode compiled-candidate --binary
  <xnet-adapter-hybrid-optimized> --spawn --spawn-arg xnet-adapter --spawn-arg
  --wg-bind --spawn-arg 127.0.0.1:<p1> … --state <file>` for idle PSS.
- Status: **measured 2027-01-01 (release window).** The build landed
  2026-12-31T23:33Z–23:38:20Z (before the 23:39:09Z stop order); on
  2027-01-01 the optimized relay (`527d28cc…` 65,226,856 B) and XSH adapter
  (`55aecd1e…` 63,421,800 B, 48/77) were rebuilt at `7154e6e` (XSH M3 pin;
  rebuild receipt `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-7154e6e.txt`)
  and the bench ran (summary `dev/n6/goodput/receipts/xsh-adapter/summary.md`,
  receipts under `c-adapter/`, `compiled-xsh-adapter/`, `sampler/`):
  - saturation (5 repeats, median): relay-c C control **375.77 Mbps**,
    relay-xsh interpreted 203.49 Mbps, **relay-xsh compiled 275.92 Mbps
    (+35.6% / 1.36×)**; adapter CPU 54,282 vs 71,855 ms/GiB (−24.5%); relay
    27,741 vs 35,868 ms/GiB; RTT p50 427 vs 412 µs; 73.4% of C control;
  - sweep 50–250 Mbps: sweep-relay-c ≥250 Mbps ≤1% (both sets);
    sweep-relay-xsh interpreted ≤1% 200 Mbps (250 → 9.787%), **compiled
    ≥250 Mbps (250 → 0.587%)**, ≤0.1% 200 Mbps (0.058%);
  - idle PSS: compiled adapter **35,405,824 B** vs interpreted 21,743,616 B
    (+62.8%) vs C 1,085,440 B (`dev/n6/native-compile/receipts/xsh-adapter-idle-*.txt`);
  - traffic sampler (1 kHz, relay-xsh compiled): 16,384 samples, 353
    attributed (2.2%), **100% of attributed in compiled functions**
    (`identity.name_ok` 46.2%, `wire.encode_relay` 20.4% + 618.6 MB alloc,
    `wire.decode_relay` 9.9%, `looplib.decode_stream` 9.6%, `looplib.encode_send`
    4.5%); 16,031 unattributed (interpreted loop); boundary calls
    `encode_send` 213,298 / 610.5 ms and `decode_stream` 217,740 / 525.9 ms
    (~10% of wall, 2.4–2.9 µs/call). XSH compiler priorities: captured
    top-level variables, module handles as params/results, boundary cost,
    allocations, `native-lex coverage --hybrid`.
  - Rebuilt-relay n3 parity (`--relay-bin` `527d28cc…`, receipts
    `tests/netns/receipts/compiled-relay-rebuild/`, receipt file
    `dev/n6/native-compile/receipts/compiled-relay-rebuild-n3-7154e6e.txt`):
    all 7 sections PASS (`n3-direct-relay`, `n3-relay-zero-plaintext`,
    `n3-outage-expiry`, `n3-impairment`, `n3-discovery-migration`,
    `n3-daemon`, `n3-bench`; `relay-mode=compiled` logged).
  - Not re-run: direct-xsh with the compiled adapter, netns `n6-adapter-xsh`
    with the knob; a same-session interpreted-relay gate receipt. Details in
    [n6-execution-efficiency.md](n6-execution-efficiency.md),
    `dev/n6/native-compile/receipts/xsh-adapter-hybrid-measured.txt`.
  - **Re-qualified 2027-01-02 under XSH pin `release-07c42cdad` (main
    `f7f2393`)**: rebuilt relay `7cbf6f23…` 65,870,944 B (119/131) and adapter
    `0a721944…` 64,593,344 B (73/77) with the tag's native-lex `fe309e30…`
    (receipt `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-f7f2393.txt`);
    summary `dev/n6/goodput/receipts/xsh-adapter-07c4/summary.md`:
    saturation relay-c C control 343.39 (set 1) / 383.73 (set 2), interpreted
    183.55, **compiled 346.00 Mbps (+88.5% / 1.885×; 90.2% of C)**; adapter
    CPU 41,370 vs 78,735 ms/GiB; sweep relay-xsh compiled **≥250 Mbps**
    (0.092%), interpreted 175 Mbps (0.406%); idle PSS compiled **29,450,240 B**
    vs interpreted 22,274,048 B vs C 1,094,656 B
    (`dev/n6/native-compile/receipts/xsh-adapter-idle-07c4-*.txt`); traffic
    sampler **attributed 15,364/16,384 (93.8%)**, 73/77 functions compiled,
    compiled share 100%, top `wait_event` 66.36% then `relay_flush_tx` 6.31%,
    `relay_process_rx` 5.65%, drain sites 5.42/4.60/3.44% with 42/34/31 GB
    allocation; rebuilt-relay n3 parity `tests/netns/receipts/compiled-relay-rebuild-07c4/`.

## Boundaries

Lab-only; no production defaults; no live host enrollment/routes/DNS;
`qualification_claim=false` in every sweep receipt, in
`receipts/sweep/summary.md`, `receipts/sweep-full/sweep/summary.md` and in
the compiled-relay gate receipt; `N6-B-UNIT-004` is `implemented` (not
passing) on a debug hybrid candidate with no gate passing; `N6-E-BENCH-002`
is `implemented` with the full five-path sweep recorded and a release
compiled relay still open; no release-artifact size, memory or throughput
claim is made.
