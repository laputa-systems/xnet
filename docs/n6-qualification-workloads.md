# N6 qualification workloads: compiled relay server and sustainable low-loss curves (plan)

Status: 2026-12-30 (owner steering 18:32Z in
[docs/owner-decisions.md](owner-decisions.md)). `N6-B-UNIT-004` (compiled
relay server, method `xsht contract/unit` per matrix conventions) stays
`planned`, blocked on XSH-733 steps 4–5. `N6-E-BENCH-002` (sustainable
low-loss throughput curves, `benchmark`) is `implemented` (not passing): the
tooling landed in `dev/n6/goodput` and a reduced five-path sweep is recorded
in `dev/n6/goodput/receipts/sweep/` (summary `summary.md`, see
[docs/n6-goodput.md](n6-goodput.md)); the full-repeat/full-point sweep and
the compiled-relay row remain.

The owner directed two priorities: the NAT candidate lifecycle (separate lane)
and making the compiled relay server a first-class XSH qualification workload
alongside the adapter, plus measuring sustainable low-loss throughput curves
in addition to overload saturation.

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
3. **Receipts**: gate receipt
   `dev/n6/native-compile/receipts/compiled-relay-<target>.txt` (format per
   `dev/n6/native-compile/receipts/README.md`); raw throughput receipts under
   `dev/n6/goodput/receipts/compiled-relay-<path>-<adapter>-<offered|sustain>.*`;
   netns parity receipts under `tests/netns/receipts/` naming the relay binary
   digest; CPU-per-GiB columns in the throughput receipts.
4. **Admission order**: debug hybrid daemon and relay executables now exist;
   see `docs/handoff.md` for their narrow scratch proof and limitations.
   Qualifying the relay remains open; synchronize with the XSH captain, run
   `measure.xsh --mode compiled-candidate --binary PATH` on the client, then
   the same for `xnet-relay` and the relay compiled path. Steps 1–2 manifest
   check is ok (`xnet-closure ok` on `370ea606…`; live manifest `22e1d882…`
   after PR #37); 3a+3b merged (`release-72cf45b24…` pinned), 3d
   (`xsh#1841`) merged 18:31Z, 3c (`xsh#1842`) merged 21:17:38Z → XSH master
   `82c0f8037`; combined 3a–3d probe measured on the current closure: hybrid
   1,560/1,824 (85.5%), union 684/822 compiled / 138 interpreted, relay
   113/130 (`m0b-hybrid-probe-step3c.txt`); steps 4–5 pending as of
   2026-12-30.

### Case `N6-B-UNIT-004` (planned)

"Compiled relay server from the reachable closure passes relay functional
parity and the sustainable-throughput/idle-memory gates." Method
`xsht contract/unit` (with netns real-kernel evidence on the receipt).
Evidence pointers: this document, `docs/n6-native-compilation.md`,
`docs/n6-goodput.md`, `dev/n6/native-compile/closure.json`,
`dev/n6/native-compile/measure.xsh`,
`dev/n6/native-compile/receipts/m0b-hybrid-probe-step3c.txt`,
`tests/netns/n3.sh`. Notes: planned; blocked on XSH-733 steps 4–5 closure
specialization and the first compiled xnet executable; `src/relay/relay.xsh`
is already a closure entrypoint and 113/130 hybrid-compiled (10 boundary sites
in 8 functions) in the combined 3a–3d probe (step 3a: 106/130, 18 in 12),
strict 85/130; no compiled relay receipt exists
yet.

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
`reduced=true`) covers kernel WG direct, xnet direct C/XSH and relay C/XSH;
`summary.md` in `dev/n6/goodput/receipts/sweep/` carries the numbers and
caveats. Remaining: full 5-repeat/full-point sweep (5–8 points per path)
and the compiled relay row (once `N6-B-UNIT-004` exists); DERP paced
reference optional.

## Boundaries

Lab-only; no production defaults; no live host enrollment/routes/DNS;
`qualification_claim=false` in every sweep receipt and in
`receipts/sweep/summary.md`; `N6-B-UNIT-004` stays `planned`;
`N6-E-BENCH-002` is `implemented` on the reduced sweep receipts with the
full sweep and compiled-relay row open; no compiled-relay throughput or size
numbers are claimed before receipts exist.
