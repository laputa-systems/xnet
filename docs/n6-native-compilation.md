# N6 native compilation: reachable closure and XSH contract (`N6-B-UNIT-002`)

Specification for xnet's side of owner steering `2f2e5944` direction 1
([docs/n5-n6-plan.md](n5-n6-plan.md) section 4a): XSH native compilation must
produce specialized native executables carrying only the functionality xnet's
reachable code needs, rather than shipping the generic ~31 MB XSH runtime.
This document defines the reachable closure, the XSH capabilities the compiled
binaries require, the specialization contract xnet asks of XSH, the gates (the
`N5-E-BENCH-002` numbers, not relaxed) and the verification/measurement plan.

Status: **spec + closure manifest + measurement harness + M0 readiness probe
(2026-12-29) + M0b step-2 hybrid probe over the xnet closure (2026-12-30), its
step-3a follow-up (XSH-733 step 3a, `xsh#1833`, 2026-12-30), the combined
step 3a+3b probe on XSH master `4c2e1a856` (`xsh#1836` merged 2026-12-30
13:20:18Z; published as `release-72cf45b24…`, 56 commits after `4c2e1a856`)
and the combined 3a–3d probe on XSH master `82c0f8037` (3c `xsh#1842` and 3d
`xsh#1841` merged 2026-12-30; measurement-only); M0 asks
refreshed for the elevated XSH-733 lane (owner review `82dd243e`,
2026-12-29 ~20:09Z); compiled relay server scoped as a first-class
qualification workload (`N6-B-UNIT-004`) and sustainable low-loss throughput
curves tooled with a reduced sweep measured (`N6-E-BENCH-002`) under owner
steering 2026-12-30T18:32Z (section 9,
[docs/n6-qualification-workloads.md](n6-qualification-workloads.md))**.
XSH-733 M0 steps 1-2 landed (`xsh#1831` merged 2026-12-30 09:13:43Z:
`dev/xnet_closure.xsh` exits 0, `xnet-closure ok`, on the manifest of that
time `370ea606…`; current committed manifest `e96fcd7a…`, 44 modules /
18,396 lines / 711,976 B; regenerated after PR #55's adapter knob changed
`src/node/{agentlib,apply,lib}.xsh`; was `eb45e164…` after PR #52, `22e1d882…`
before); steps 3a+3b+3c+3d all merged into XSH master
(`82c0f8037` at 2026-12-30 21:17:38Z; 3a `xsh#1833` 12:54Z, 3b `xsh#1836`
13:20Z, 3d `xsh#1841` 18:31Z, 3c `xsh#1842` 21:17Z); combined 3a–3d probe
recorded in `receipts/m0b-hybrid-probe-step3c.txt` on the current closure:
hybrid 1,560/1,824 (85.5%), strict 902/1,824 (49.5%), union 684/822 compiled
/ 138 interpreted, boundaries 206 sites in 116 functions, relay 113/130, but
XSH-733 still needs the M0
artifact: closure specialization/runtime trimming and the first compiled xnet
executable (steps 4–5). No compiled xnet binary exists yet;
`N6-B-UNIT-002` remains `planned` until the XSH compiler side delivers an
artifact that passes the gates. xnet does not edit XSH; asks are recorded in
[XSH asks to relay](#xsh-asks-to-relay) and the lane report.

**Owner review `82dd243e` (2026-12-29 ~20:09Z, relayed via the Chief of
Staff):** "Very happy with functional correctness and integration". XSH-733
was P2 and is now **P1** (elevated 2026-12-29): the XSH captain is raising it
and planning xnet native compilation as a flagship consumer alongside xld,
covering effectful networking, crypto, timers, persistent state and
long-running processes. XSH-729 (Crabc-linked TLS measurement) stays blocked
on closure specialization. The owner also directed a throughput-measurement
correction: the interpreted generator saturates at ~170 Mbps including
unmodified kernel WireGuard, so the earlier 99–101% WG parity claims are
insufficient evidence of dataplane capacity; an independent compiled traffic
generator measures saturation goodput, CPU per GiB and packet loss
(`lane-throughput2`, results to `dev/n6/goodput/`, in progress — no numbers
yet).

XSH captain status at probe time (2026-12-29T03:58Z, verbatim): "**no M0
artifact exists yet**; the native compiler is the opt-in
`experiments/native-lex` feature (`native-lex package SCRIPT DIR` ->
compiled.rs of covered pure/hybrid functions + `native-program` binary
embedding the generic runtime; xld's compiled native-program ~108 MB; hybrid
boundaries landed 03:04Z #1793 lift coverage to 92.66% functions / 98.99%
profile-weighted on xld). Whole-program effectful compilation, closure
specialization/runtime trimming, `compile --explain`, static single binaries =
roadmap work not started; XSH-729 (TLS stack in Crabc closure) blocked on
it." XSH recorded the xnet ask as `XSH-733` P2 at probe time (on xsh branch
`docs/todo-xnet-m0`; see `dev/n6/native-compile/receipts/m0-probe.txt`); it is
P1 now. The xnet side is ready: committed manifest (`closure.json`; the
recorded M0b manifest SHA-256 is
`a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`; current
committed SHA-256 is
`e96fcd7a04effb0fa417e20ea4b249f3ff446ef233db94ad5770f2adef7f30dd`
(regenerated after PR #55's adapter knob; was `eb45e164…` after PR #52,
`22e1d882…` after PR #37 NAT candidate lifecycle, `370ea606…` after the
PR #32 SDK rx-counter fix and `2d1ae3e0…` at `0787714`; reachable 44
modules, 18,307 lines, 707,509 B, printed by `closure-check.xsh --check`),
`closure-check.xsh` (`--check`/`--write`), gate
harness `measure.xsh`, and the interpreted-baseline receipt.

Boundaries: lab-only; no production defaults; no live host enrollment, routes
or DNS; no consumer repository edits.

## 1. Measured baseline (interpreted closure)

From the N5 deployed-closure receipts (`dev/n5/closure/receipts/`, pinned XSH
`release-34d13701b43f9850420efc98e68b0f87bec74565`, keytool removed in
`N6-B-UNIT-001`):

| Target | Deployable closure | vs 2 MiB target (2,097,152 B) | Runtime only | Source (`src/`) | Adapter |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86_64-linux-musl | **52,277,612 B** | **24.93×** | 31,262,568 B | 616,804 B | 20,398,240 B |
| aarch64-linux-musl | **45,041,428 B** | **21.48×** | 24,619,848 B | 616,804 B | 19,804,776 B |
| macOS arm64 (reference) | 24,502,068 B (+5,953,072 B OpenSSL dylibs) | 11.68× (14.52×) | 23,847,904 B | 616,804 B | 37,360 B |

- **Idle private memory** (`idle-memory.txt`, target 5,242,880 B): adapter
  **PASS** (2,031,616 B Pss x86_64; 1,761,280 B arm64; 2,228,224 B RSS macOS);
  XSH runtime idle loop 25,272,320 B (4.82×), relay 30,707,712 B, controller
  35,184,640 B, node daemon 37,347,328 B (x86_64), all over target; arm64 node
  daemon 29,634,560 B, macOS RSS node daemon 94,535,680 B.
- **Harness baseline (2026-12-29,
  `dev/n6/native-compile/receipts/baseline-interpreted.txt`)**:
  `measure.xsh --mode interpreted-baseline` on threadripper x86_64-linux-musl
  measured size **31,960,612 B** (15.24× the 2 MiB target; pinned runtime
  31,262,568 B + current src tree 698,044 B; no adapter passed; the recorded
  52,277,612 B closure includes the 20,398,240 B adapter), idle Pss
  **23,375,872 B** (4.46× the 5 MiB target; 3 samples on a distinct-inode copy
  of the pinned runtime, kernel 7.3.9), and direct-throughput `UNRUN` from the
  N5 receipt (paced PASS 100.24%, unpaced measurement absent; the paced PASS
  is generator-limited — compiled-generator saturation in `docs/n6-goodput.md`
  gives kernel WireGuard 4.79–5.33 Gbps, C direct 81.0%, XSH direct 12.0%).
  `GATE size=FAIL`, `GATE idle_memory=FAIL`, `GATE direct_throughput=UNRUN`.
- **Direct throughput** (`direct-throughput.txt`, target ≥95% of kernel
  WireGuard direct): PASS in the lab condition at matched offered rate
  (1200 B×2000 101.06%, 1200 B×20000 100.24%, single-host in-container
  veth/bridge, paced at ~170 Mbps offered; generator-limited per owner review
  `82dd243e` — compiled-generator saturation in `docs/n6-goodput.md` gives C
  direct 81.0% and XSH direct 12.0% of kernel WG). Unpaced/line-rate
  throughput is unmeasured and is added to the N6 gate below.
- **Adapter** (`native/adapter/adapter.c`, 1,125 lines + `relay_frame.h`, 152
  lines): C program providing direct UDP forwarding and a TLS relay client
  (`SSL_connect`/`SSL_read`/`SSL_write`), spawned per peer by the node; it does
  not open a TUN device (kernel WireGuard owns `wg0`). On Linux it is built
  `-static` with static OpenSSL (`build.sh`), which accounts for nearly all of
  its 20.4 MB; on macOS it is 37,360 B dynamic plus Homebrew OpenSSL dylibs.
  The static adapter alone is 9.7× the 2 MiB budget.

## 2. What XSH provides today (read-only survey, 2026-12-28)

Surveyed the local XSH checkout at `34d13701b43f9850420efc98e68b0f87bec74565`
(equal to xnet's pin) and the pinned release pair via `xsht api` / help.

### 2.1 Existing native compilation path

- **Command**: `cargo dev native PROGRAM.xsh [--out FILE]` (`dev/main.xsh` line
  212 "native" dispatch; `dev/native.xsh`). It builds one static executable of
  one XSH program; no product enables the feature (`Cargo.toml`: feature
  `native-lex` off by default; the comment at `Cargo.toml:124` says "The native
  compilation experiment; no product enables its feature").
- **Build steps** (`docs/roadmap.md` "The first native program" starting line
  2026; `dev/native.xsh`):
  1. `native-lex package PROGRAM work` (`experiments/native-lex/main.rs`
     `package`; `start.rs` `package`) prepares the program with the real
     loader/checker/lowering/full verifier, using `CliLowering::EveryEntry`, and
     writes the prepared image, the source map and the translated Rust.
     `Evaluator::native_parts` (`experiments/native-lex/runtime.rs:1388`)
     refuses a partial image: the image is `PreparedImageSelection::WholeEntry`.
  2. `cargo build --features native-lex --bin native-program` compiles
     `experiments/native-lex/program.rs` with `XSH_NATIVE_PROGRAM=work`; the
     executable embeds `compiled.rs`, the image bytes and the full sources
     (`Embedded` in `experiments/native-lex/start.rs`), and links the **whole**
     `xsh` runtime crate with default features (`allocator-bun`, `native-tests`,
     `net`, `ssh`, `tools`).
  3. At run time the executable starts like `xsh`, restores the embedded source
     map, verifies the image in full, and interprets it; functions with
     translated natives run in place of their bodies.
- **Translator coverage** (`experiments/native-lex/translate.rs`, 2,724 lines):
  pure functions only. A function is native only if the translator covers it
  and everything it calls; a function that performs an effect is refused so the
  interpreter performs all effects in order; recursion, module-level captured
  variables, `UInt` parameters/results/fields and rest parameters are refused
  (`docs/roadmap.md` lines 2054-2064; refusal list in `translate.rs`). The
  entry point and module bodies stay interpreted. Compiling xnet therefore
  yields no native main loop, no effectful socket/TLS/fs/sqlite code, and no
  runtime size reduction.
- **Reachability pruning that exists**: `src/runtime/eval/lower/reachable_imports.rs`
  prunes unreachable imported functions for the selected CLI entry during
  lowering/verification (roadmap line 1411, landed `44ca3cb0c`..`f78486b08`).
  That is semantic lowering/verification pruning, not link/runtime trimming:
  the native package uses `CliLowering::EveryEntry` and the whole-entry image.
- **Runtime composition**: `src/modules/mod.rs` compiles every standard module
  unconditionally; `src/stdlib.rs` embeds XSH stdlib sources compiled into the
  binary (`hash`, `json`, `process`, `sqlite`, `template`, `tui`, `unix`, plus
  `stdlib.git`/`stdlib.redact` libraries). Cargo features only cover
  `allocator-bun`, `native-tests`, `net`, `ssh`, `tools`, `benchmark`,
  `native-lex` (`Cargo.toml:35-42`); there is no per-program module trimming or
  deployment-only build profile.
- **Tooling surface detected on the pinned release**:
  - `xsh --help` has only `xsh SCRIPT`, `--startup`, `--version`; no compile or
    build subcommand.
  - `xsht --help` has `check`, `fmt`, `lint`, `ast`, `module-graph`, `surface`,
    `highlight`, `desugar`, `grammar`, `profile`, `trace`, `api`, `ir-tags`,
    `test`, `grep`, `refactor`; no compile/build command.
  - `xsht api summary` (pinned): 45 standard modules, 587 module functions,
    299 methods (30 receivers), 111 records, 1,189 queryable items.
  - `xsht api search:compile` returns only `regex.compile` and
    `sqlite.check`; `xsht api search:native` returns test/inventory language
    items, no compiler API.
  - `xsht module-graph --root DIR --entry MODULE...` resolves the import graph
    of entry modules to JSON (`standard`/`library`/`file` resolution). It is an
    import-graph tool only: no function reachability, capabilities or binary.
- **Roadmap position** (`docs/roadmap.md`): campaign "native compilation" at
  line 1744; native `lex` results at line 1919; first native program at line
  2026; translator next steps at lines 2165-2176 (four constructs, proof beside
  the embedded image, recursion); sequence step 6 "Expand deployment: complex
  resources, dynamic modules, standalone binaries and runtime trimming" at
  line 2189. `xsht compile --explain` is listed as a desired diagnostic (line
  ~2208) but does not exist.
- **XSH tickets relevant to xnet** (`TODO.md`): `XSH-719` P1 line 24
  `linux.tun_open`; `XSH-722` P2 line 35 TLS client certificates in
  `tls_accept`; `XSH-723` P3 line 45 IPv6 address helper. `XSH-720`
  (Ed25519 public/sign) and `XSH-721` (X25519, ChaCha20-Poly1305, XChaCha) are
  not in `TODO.md`: they shipped in `release-34d13701` and xnet qualified them
  in `dev/n6/keytool-convergence/receipts/probe-34d13701.txt`.

### 2.2 What the XSH captain must add for xnet

1. Whole-program compilation of effectful code: entrypoint and module bodies,
   effectful calls (`net`, `fs`, `sqlite`, `process`, `linux`, `tls_*`,
   `unix.*`), loops, recursion, errors/`Result`, `defer`, deadlines/signals.
2. Dependency-closure specialization: link only the reachable xnet modules (or
   the per-binary subset) plus their transitive XSH standard modules, embedded
   stdlib sources and runtime services; omit everything else.
3. Runtime trimming: drop tooling (`xsht`/checker/linter/fmt/profile/trace/api/
   codec/archive/tui/ssh/tools), unreachable standard modules, unused embedded
   stdlib, and (where feasible) the interpreter/image verifier/prepared cache
   from the shipped binary, to meet the 2 MiB and 5 MiB gates.
4. A manifest/entrypoint-driven build interface with size and closure reports,
   deterministic reproducible output, and cross-target Linux static musl
   builds (x86_64/aarch64; optionally macOS) without OpenSSL.

### 2.3 M0 readiness probe (2026-12-29; `receipts/m0-probe.txt`)

- The native compiler remains the opt-in `experiments/native-lex` experiment:
  no M0 artifact exists. A prebuilt `target/debug/native-lex` from 2026-12-27
  (read-only xsh checkout; not modified) packaged a hello XSH script (`2 of 3`
  functions compiled; `main` interpreted: `StmtPrint`; image 4,041 B, sources
  261 B, compiled.rs 1,001 B) and xnet modules: `src/node/node.xsh` 44/181,
  `src/relay/relay.xsh` 36/130, `src/contracts/codec.xsh` 21/100,
  `src/contracts/wire.xsh` 9/36. `daemon.xsh`, `agent.xsh` and
  `controller.xsh` fail lowering under that prebuilt binary because it predates
  the pinned `34d13701` runtime API (`crypto.ed25519_sign` unknown) and current
  source; a fresh build at current xsh master is required for authoritative
  coverage.
- Static inventory: reachable xnet closure has 508 `pure` / 251 `proc`
  definitions (all src: 532/284; contracts: 180 pure, 0 proc). Pure functions
  still call standard modules (`bytes.*`, `hash.*`, `crypto.*`, `json.*`) that
  the translator refuses as `ExprModuleCall`; pure is necessary but not
  sufficient.
- Missing for a whole-program daemon: entrypoint/module bodies stay
  interpreted; effectful functions (`net`, `fs`, `sqlite`, `process`, `linux`,
  `tls_*`, `unix.*`, `io`, `time`, `random`) are refused; the generic ~31 MB
  runtime is embedded (xld's compiled `native-program` is ~108 MB per the XSH
  captain); closure specialization/runtime trimming has not started. Latest
  xsh master adds hybrid boundaries (`#1793`) and translator leaves
  (`4daa523b6`); xnet coverage under those is unmeasured.
- No `native-program` binary was linked: the shared xsh checkout is read-only
  for xnet, and threadripper has no xsh `target/` with a loadavg >40, so a
  from-scratch `cargo build --features native-lex` would exceed the ~20 minute
  bound. `m0-probe.txt` records the exact probe commands, outputs and skip
  reason, plus the concrete M0 ask to XSH.

### 2.4 M0b step-2 hybrid probe over the xnet closure (2026-12-30; `receipts/m0b-hybrid-probe.txt`)

- Measurement-only `native-lex package` probe (strict and `--hybrid`) over the
  seven `closure.json` entrypoints with the XSH debug binary at commit
  `ab9d4b64f` (sha256 `9b45048d…`, 190,322,944 B); no `native-program` was
  linked or run. Driver: `dev/n6/native-compile/hybrid-probe.xsh`; raw hybrid
  stdout per entrypoint is under
  `dev/n6/native-compile/receipts/m0b-hybrid-probe/`.
- Per-entrypoint `--hybrid` compiled/total (boundary sites in functions):
  `src/adapter/loop.xsh` 38/77 (7 in 6), `src/control/controller.xsh` 184/326
  (95 in 50), `src/node/agent.xsh` 288/437 (157 in 93), `src/node/daemon.xsh`
  366/553 (168 in 103), `src/node/node.xsh` 122/181 (68 in 40),
  `src/path/agent.xsh` 79/115 (28 in 17), `src/relay/relay.xsh` 95/130 (29 in
  18). Strict (no `--hybrid`) compiled 29, 112, 156, 213, 71, 47, 65 of the
  same totals. All 7 hybrid and 7 strict runs exited 0; hybrid compiled more
  than strict in every entrypoint.
- Union by qualified function across the seven entrypoints: 817 functions
  seen (812 closure + 5 embedded `<xsh-stdlib:sqlite>`), **482 compiled / 335
  interpreted** (0 mixed); 494 functions appear in ≥2 entrypoints (23 in all
  seven); 194 deduplicated boundary sites in 121 functions across 30 modules
  (per-entrypoint totals sum to 552 sites in 327 function occurrences).
- 44 reachable modules: 43 have functions, `src/contracts/error.xsh` has none
  (type declaration only); 5 fully compiled (`contracts/path`,
  `path/machine`, `relay/engine`, `relay/frames`, `relay/session`), 3 fully
  interpreted (`control/keys`, `node/agent`, `relay/relay`), 35 partly
  compiled; embedded sqlite is 5/5 interpreted. Refusal constructs: 58
  unique, 556 mentions; top `ExprModuleCall` 153, `ExprListBuild` 96,
  `a parameter of SqliteDb` 59, `ExprPathFmtString` 37, `StmtDefer` 28,
  `StmtPrint` 27. Effectful-vs-pure split of the 330 closure interpreted
  functions: 185 capability-effectful (56.1%), 115 untranslatable pure
  constructs or pure stdlib calls (34.8%), 16 captured module variables, 14
  print/exit only (plus 5 sqlite stdlib functions).
- Still measurement-only: no M0a/M0b binary exists, entrypoints and module
  bodies stay interpreted, no size/link/runtime/performance claim; XSH-733 is
  P1 in progress upstream (XSH's own M0 lane is running the same probe; rerun
  `xsh dev/n6/native-compile/hybrid-probe.xsh --native-lex PATH` for a future
  binary). M0a/M0b asks in section 8 remain intact.

#### 2.4.1 Step-3a follow-up (XSH-733 step 3a `xsh#1833`, 2026-12-30; `receipts/m0b-hybrid-probe-step3a.txt`)

- Same driver and probe, re-run with XSH's rebuilt `native-lex` from the
  committed step-3a head `5824e7ece` (master `3ca7c711d` + `xsh#1833`
  `feat(native-lex): admit generic M0b refusals`; debug, sha256
  `8bc81c37…`, 190,792,496 B, copied to xnet scratch before rebuild), on
  xnet source `8aef9f0` (closure manifest SHA-256 `370ea606…` after the #32
  SDK rx-counter fix; reachable set unchanged 44 modules / 18,137 lines /
  701,383 B); raw hybrid logs under `receipts/m0b-hybrid-probe-step3a/`.
- Per-entrypoint `--hybrid` compiled/total (boundary sites in functions):
  `src/adapter/loop.xsh` 45/77 (2 in 2), `src/control/controller.xsh` 207/326
  (71 in 36), `src/node/agent.xsh` 346/437 (172 in 84), `src/node/daemon.xsh`
  431/553 (184 in 95), `src/node/node.xsh` 135/181 (62 in 30),
  `src/path/agent.xsh` 88/115 (18 in 12), `src/relay/relay.xsh` 106/130 (18 in
  12) — **1,358/1,819 (74.7%)**, up from 1,172/1,819 (64.4%). Strict 38, 127,
  183, 251, 87, 64, 79 — **829/1,819 (45.6%)**, up from 693 (38.1%). All 14
  runs exited 0.
- Union by qualified function: 817 seen (812 closure + 5 sqlite) = **566
  compiled / 251 interpreted** (was 482/335; 0 mixed); 494 shared (23 in all
  seven) unchanged; deduplicated boundary sites 220 in 113 functions (was 194
  in 121; per-entrypoint sum 552 → 527 sites — some compiled functions now
  call into the remaining interpreted helpers; every printed boundaries line
  is cross-checked against `compiled.rs` `BOUNDARIES_N`).
- Step 3a admitted to zero: `ExprListBuild`, `ExprPathFmtString`, `StmtDefer`,
  `StmtPrint`, `ExprCapture`/try, `Path` parameter, `ExprAbort`, `Error`
  parameter (plus pure `Path` methods/literals, `Error` fields). Still
  refused: `ExprModuleCall` 155, `SqliteDb` parameter 59, `ExprPathMetadata`
  15, captured variables (module-level mutable + module-binding class → step
  3b; top `config` 6, `session` 6), `TcpConnection` parameter 5, error leaving
  a function without a `Result` 5, `Duration` constructs, `Path` read/remove,
  `Bytes.base64`/`Str.base64_decode`, `TcpListener`, `UdpSocket`, etc.
- Still measurement-only: no M0a/M0b binary exists; entrypoints and module
  bodies stay interpreted; no size/link/runtime/performance claim;
  `N6-B-UNIT-002` remains `planned`; XSH's own step-3a numbers (relayed
  06:17:55Z) match this independent re-run.

#### 2.4.2 Combined step 3a+3b on XSH master `4c2e1a856`, released as `release-72cf45b24` (2026-12-30; `receipts/m0b-hybrid-probe-step3a-release.txt`)

- XSH `xsh#1833` (step 3a) merged 2026-12-30T12:54:01Z and `xsh#1836` (step
  3b: modules whose every binding read is a qualified call or record
  constructor no longer capture the module binding) merged 2026-12-30T13:20:18Z;
  master was `4c2e1a856572b73655a03d9818036d832f6c4a87` at that merge.
  `release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2` (published 15:31:13Z, 19
  assets, commit `72cf45b24…`) is the first published release containing
  `4c2e1a856` (56 commits after it: the delta is `xsh#1827` obs-local btop
  process view and workload trace/cgroup scope bounds, and `xsh#1838`
  work-ticket renumber); the release runs for `4c2e1a856` and `b9ae9cf7f` were
  cancelled as superseded in the release concurrency group before starting, and
  `release-cf94a1530` (13:54:59Z) predates 3a+3b. The release ships `xsh`/`xsht`
  only (no `native-lex` binary) and also carries `xsh#1829` (XSH-741 hybrid
  link memory, merged 11:35:32Z), `xsh#1835` (ground-check wall fix, merged
  12:05:39Z) and `xsh#1810` (merged 2026-12-29 14:01:08Z).
- `xsh#1831` (XSH-733 M0 steps 1-2) merged 2026-12-30T09:13:43Z; its
  `dev/xnet_closure.xsh` from `4c2e1a856` prints `xnet-closure ok` and exits 0
  (`pending_entrypoints: none`, 8 non-failing surface notes) on the committed
  manifest `370ea606…` (44 modules / 18,137 lines / 701,383 B).
- A local debug `native-lex` built from the release commit `72cf45b24`
  (`cargo build --locked --features native-lex --bin native-lex` in a scratch
  clone; sha256 `36823633…`, 190,971,760 B; the `4c2e1a856` build `f1414807…`,
  190,947,536 B gives the same result) over the 7 closure entrypoints
  reproduces the step-3a numbers exactly: hybrid **1,358/1,819 (74.7%)**,
  strict **829/1,819 (45.6%)**, union 817 = **566 compiled / 251
  interpreted**, boundary sites 220 in 113 functions; the driver output and
  raw hybrid logs are identical to `receipts/m0b-hybrid-probe-step3a/`. No
  regression from step 3b: the remaining captured variables are xnet's
  module-level mutable state (`var session`, `var counters`, `var live_path`,
  ...), refused by design (fail-closed).
- Still measurement-only: no M0a/M0b binary exists; XSH-733 still needs the M0
  artifact — closure specialization/runtime trimming and the first compiled
  xnet binary; `N6-B-UNIT-002` remains `planned`.

#### 2.4.3 Combined 3a–3d probe on XSH master `82c0f8037` (2026-12-30; `receipts/m0b-hybrid-probe-step3c.txt`)

- XSH-733 step 3c (`xsh#1842`, `feat(native-lex): admit pure and gated module
  calls`) merged 2026-12-30T21:17:38Z and step 3d (`xsh#1841`,
  `feat(native-lex): admit SqliteDb handles and sqlite operations`) merged
  18:31:58Z; with steps 3a (`xsh#1833`) and 3b (`xsh#1836`) XSH master is
  `82c0f8037fe2991fd9175463bff5958a47241e33` (26 commits after the
  `release-72cf45b24` release commit).
- Probe run on xnet `2f511d1` (manifest SHA-256 `22e1d882…`, 44 reachable
  modules / 18,307 lines / 707,509 B; the closure grew by xnet #37 `b8c1f26`:
  `src/node/daemonlib.xsh` +5 functions, daemon entrypoint 553→558, union
  817→822) with a local debug `native-lex` built from `82c0f8037` (sha256
  `c2e36022…`, 191,811,440 B; the XSH captain's Linux build of the same
  commit is `5c42cfe7…` at the same size); raw hybrid logs under
  `receipts/m0b-hybrid-probe-step3c/`. All 14 runs exited 0.
- Per-entrypoint `--hybrid` compiled/total (boundary sites in functions):
  `src/adapter/loop.xsh` 48/77 (2 in 2), `src/control/controller.xsh` 292/326
  (79 in 51), `src/node/agent.xsh` 382/437 (119 in 62), `src/node/daemon.xsh`
  478/558 (129 in 71), `src/node/node.xsh` 150/181 (43 in 23),
  `src/path/agent.xsh` 97/115 (12 in 9), `src/relay/relay.xsh` 113/130 (10 in
  8) — **1,560/1,824 (85.5%)**, up from 1,358/1,819 (74.7%). Strict 41, 143,
  197, 274, 90, 72, 85 — **902/1,824 (49.5%)**, up from 829 (45.6%).
- Union by qualified function: 822 seen (817 closure + 5 embedded
  `<xsh-stdlib:sqlite>`, the 5 outside the manifest's `reachable_modules`; the
  sqlite functions went from 5 interpreted to 2 compiled / 3 interpreted) =
  **684 compiled / 138 interpreted** (was 566/251; 0 mixed, 0 boundary
  conflicts); closure-only 682 compiled / 135 interpreted of 817; 494
  functions shared in ≥2 entrypoints (23 in all seven) unchanged;
  deduplicated boundary sites 206 in 116 functions (was 220 in 113;
  per-entrypoint sum 527→394 sites; each run's printed boundaries
  cross-checked against `compiled.rs` `BOUNDARIES_N`).
- Modules: 16 of 44 reachable modules fully compiled
  (`contracts/{codec,path,payloads,wire}`, `control/enroll`,
  `node/{agent,daemonlib}`, `path/{agent,machine}`,
  `platform/linux/{rtnetlink,wg}`, `relay/{engine,frames,queue,relay,session}`),
  0 fully interpreted, 27 partly compiled, `contracts/error.xsh` has no
  functions; `<xsh-stdlib:sqlite>` 2 compiled / 3 interpreted. Notables:
  `store/registry` 19/54→53/54 compiled, `control/keys` 0/6→2/6,
  `discovery/stun` 5/10→6/10, `node/daemon` 4/22→5/22; `control/client`
  3/11, `node/node` 17/34 and `adapter/loop` 5/28 unchanged.
- Admitted by the steps since the step-3a receipt:
  - 3b (`xsh#1836`, merge `4c2e1a856`): module-binding captures — unbinds
    modules whose every binding read is a qualified call or record
    constructor; on xnet's closure 3a+3b equals 3a (remaining captured
    variables are xnet module-level mutable state refused by design; see
    2.4.2).
  - 3c (`xsh#1842`, merge `82c0f8037`): `ExprModuleCall` — pure module calls
    in both modes, effectful calls only in hybrid mode when the caller's
    finite effect contract covers the operation's effects; refuses Stream,
    Set, capability handles, Float and Union results. Per XSH at 3c-alone
    (earlier closure revision, 817 functions): hybrid instances
    1,358→1,685/1,819, union 566→615/817 compiled, strict union 354→375/817,
    `ExprModuleCall` refusals 155→64 hybrid / 114 strict.
  - 3d (`xsh#1841`, merge `7090295ae`): `SqliteDb` — opaque capability handle
    through compiled functions, native-to-interpreted boundaries and returns;
    sqlite connection operations (execute, query, begin, commit, rollback,
    in_transaction, close) run from compiled code through a typed facade;
    union value types for sqlite cells. Connections are still opened and
    released by interpreted code (`sqlite.open`, `sqlite.memory`, with-cleanup
    releases refused, as are unions in parameter/result positions). Per XSH at
    3d-alone: hybrid →1,416/1,819, union →624/817.
- Relay entrypoint (`N6-B-UNIT-004` admission data): `src/relay/relay.xsh`
  **113/130** hybrid (was 106/130; 10 boundary sites in 8 functions, was 18 in
  12), strict **85/130**; relay stack union: `contracts/relay` 8/10,
  `relay/config` 6/7, `relay/engine` 4/4, `relay/frames` 8/8, `relay/queue`
  5/5, `relay/relay` 1/1, `relay/server` 15/19 (strict 14/19),
  `relay/session` 5/5 — 52/59 compiled, 7 interpreted. Admission counts only;
  no compiled relay artifact exists.
- What remains for steps 4–5 (refusal shape on the current closure): 88
  unique constructs / 224 mentions (was 65 / 345). Top: `ExprPathMetadata`
  15, `ExprModuleCall[TcpListener.close]` 13, `ExprModuleCall[UdpSocket.send_to]`
  10, `method base64 … on Bytes` 10, `ExprModuleCall[UdpSocket.recv_from]`
  9, `ExprDuration` 8, `ExprModuleCall[process.list]: a result of Stream` 6,
  captured variables `config` 6 / `session` 6, `a parameter of TcpConnection`
  5, `an error that leaves a function without a Result` 5, `method base64 …
  on Other("Digest")` 5, `ExprModuleCall[net.udp_bind]: a result of
  UdpSocket` 4, `ExprPathRemove` 4, `constant Duration` 4. The remaining
  refusals are the effectful runtime handles (`TcpListener`/`TcpConnection`/
  `UdpSocket`/`FsRoot`/`FsFile`/`Command`/Stream), `Path` metadata and
  mutators, `Bytes.base64`/`Digest`, `Duration`, module-level mutable captured
  variables and errors leaving functions without a `Result` — the
  whole-program effectful surface plus closure specialization/runtime
  trimming (steps 4–5), not pure-code translation. Every per-entrypoint row
  and the union 822 = 684/138 / 206-in-116 agree with the XSH captain's
  combined table; the driver reports the 5 embedded sqlite functions as
  `stdlib_seen=5` and counts `union_shared=494` (functions in ≥2
  entrypoints; XSH's internal "545 shared" is not a driver metric).
- Still measurement-only: no M0a/M0b binary exists; entrypoints and module
  bodies stay interpreted; no size/link/runtime/performance claim;
  `N6-B-UNIT-002` remains `planned`.

## 3. Reachable-closure manifest (xnet deliverable)

Generator: `dev/n6/native-compile/closure.xsh`; reference checker:
`dev/n6/native-compile/closure-check.xsh` (the XSH-733 reference name; both
scripts delegate to the shared `closure_lib.xsh` so the walk and
`--check`/`--write` behavior have one implementation). Committed manifest:
`dev/n6/native-compile/closure.json`, SHA-256
`a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`.

```sh
D=.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565
"$D/xsh" dev/n6/native-compile/closure.xsh                  # manifest on stdout
"$D/xsh" dev/n6/native-compile/closure.xsh --check          # compare committed copy + print SHA
"$D/xsh" dev/n6/native-compile/closure.xsh --write          # regenerate deterministically + print SHA
"$D/xsh" dev/n6/native-compile/closure-check.xsh --check    # reference checker (same CLI)
"$D/xsh" dev/n6/native-compile/closure.xsh --entry PATH...  # custom entrypoints
```

- Run from the repository root. It statically walks column-0 `use` statements
  across `src/**/*.xsh` (51 modules), resolves dotted xnet names to
  `src/<path>.xsh`, and reports every non-xnet module as an XSH capability.
  Tests, `dev/`, `integrations/` are excluded (not shipped).
- The default entrypoint set is `src/node/daemon.xsh`, `src/node/agent.xsh`,
  `src/node/node.xsh`, `src/path/agent.xsh`, `src/control/controller.xsh`,
  `src/relay/relay.xsh`. All six entrypoints are present (`pending_entrypoints`
  is empty since the unified daemon landed on main `f20a5cd`). When an entry or
  a reachable module changes, `--check` fails until `closure.json` is
  regenerated and reviewed.
- Output is deterministic: keys and lists sorted, `json.encode(..., pretty:
  true)` sorts object keys; module lines are newline counts (matching
  `wc -l`), bytes are file sizes on disk. Manifest fields: `schema_version`
  (1), `generator`, `entrypoints`, `pending_entrypoints`,
  `reachable_modules` and `unreachable_modules` (each `{path, lines, bytes}`),
  `xsh_modules` (`{name, used_by, symbols}`), `xsh_method_calls` (`{name,
  used_by}`), and `totals` (`{reachable, unreachable, all}`, each `{modules,
  lines, bytes}`). Compatibility rule: readers reject any `schema_version`
  other than 1; unknown fields are ignored; new fields are additive.
- Exit status: 0 success or matching `--check`; 1 stale or missing committed
  manifest, or a missing default entrypoint; 2 invalid usage or an `--entry`
  path that is not a module under `src/`.
- `--check` is the anti-rot self-check: it compares the emitted manifest byte
  for byte with the committed `closure.json`, prints `manifest_sha256=<hex>`
  and exits non-zero when stale. `--write` regenerates the committed manifest
  atomically in the same deterministic sorted format (sorted keys/lists, one
  trailing newline) and prints `closure-write ok ... sha256=<hex>`; it refuses
  `--entry` so a partial manifest cannot replace the committed specialization
  input, and `--check`/`--write` are mutually exclusive. The SHA-256 is the
  digest XSH pins as the specialization input.
- Tests: `tests/bootstrap/native_closure.xsh` (7 tests) covers the committed
  check, stale rejection, SHA reporting and agreement between `closure.xsh`
  and `closure-check.xsh`, manifest totals and sorted module rows,
  reachable-use walk from a single entry (`src/contracts/wire.xsh` -> error,
  identity, wire), and `--write`/`--check` round trip + drift detection in a
  temporary fixture repository (plus rejection of partial/conflicting usage).
- Cross-check: the pinned `xsht module-graph --root src --entry node/agent.xsh
  --entry node/node.xsh --entry path/agent.xsh --entry control/controller.xsh
  --entry relay/relay.xsh` matched the five-entry manifest (38 modules at the
  time of recording; the six-entry manifest adds `src/node/daemon.xsh`,
  `src/node/daemonlib.xsh`, `src/node/agentlib.xsh`, `src/discovery/probe.xsh`
  and resolves all 13 non-file imports as `standard` modules).

### 3.1 Current manifest summary

- Total `src/` universe: **51 modules, 17,935 lines, 698,044 B**.
- Reachable from the default entrypoints: **42 modules, 16,693 lines,
  653,502 B** (93.6% of source bytes; manifest SHA-256
  `a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`).
- Unreachable from the default entrypoints: **9 modules, 1,242 lines,
  44,542 B**.
- XSH capabilities: **13 standard modules**, **17 receiver method names**
  discovered textually (see section 4).

Update 2026-12-30 (current committed manifest at `2f511d1`): total
**62 modules, 24,049 lines, 924,106 B**, reachable **44 modules, 18,307
lines, 707,509 B** (manifest SHA-256
`22e1d8821bf82f6658335496cfcf42d40537d9db394ae9347cf17da2cdb345d1`,
regenerated by the PR #37 NAT candidate lifecycle after `370ea606…` (PR #32)
and `2d1ae3e0…` at `0787714`; `src/adapter/loop.xsh` joined the default
entrypoints for `N6-B-UNIT-003`), unreachable **18 modules, 5,742 lines,
216,597 B**. The manifest also carries
an `adapter_retirement` ledger: retiring the native adapter removes
20,398,240 B (x86_64) / 19,804,776 B (aarch64) from the Linux closure once
XSH adapter parity is accepted; the macOS adapter stays for its separate utun
work.

### 3.2 Entrypoints, shipped binaries and reachable sets

Per-entrypoint closure (from `closure.xsh --entry <path>`). The unified node
daemon (`src/node/daemon.xsh`) folds the node agent CLI, node static CLI and path
agent logic into one process; the controller and relay remain separate services.
`src/policy/apply_firewall.xsh`, `src/dns/server.xsh`, `src/discovery/stun_service.xsh` are
harness/dev services, not shipped binaries, and are not default entrypoints.

| Entrypoint | Binary role | Reachable modules | Lines | Bytes | XSH modules (manifest) |
| --- | --- | ---: | ---: | ---: | --- |
| `src/node/daemon.xsh` | **node daemon** (continuous supervisor: sync, rotation, relay, path discovery, adapters) | 26 | 11,341 | 442,393 | bytes, crypto, fs, hash, io, json, linux, net, process, random, time, unix |
| `src/node/agent.xsh` | node agent CLI (enroll/sync/rotate/status) | 20 | 8,242 | 324,614 | bytes, crypto, fs, hash, json, linux, net, process, random, time, unix |
| `src/node/node.xsh` | static node CLI (up/down/status) | 8 | 3,458 | 140,459 | bytes, crypto, fs, json, linux, process, time, unix |
| `src/path/agent.xsh` | path agent CLI | 9 | 2,483 | 105,079 | bytes, crypto, fs, io, json, net, process, random, time, unix |
| `src/control/controller.xsh` | controller admin + serve service | 17 | 6,340 | 259,822 | bytes, crypto, fs, hash, json, net, random, sqlite, time, unix |
| `src/relay/relay.xsh` | relay service | 12 | 2,896 | 128,989 | bytes, crypto, fs, io, json, net, time, unix |
| **Default union (all six)** | all shipped binaries from one manifest | **42** | **16,693** | **653,502** | 13 modules (union) |

Notes:
- All six entrypoints are present; `pending_entrypoints` is empty.
- The 9 currently unreachable modules are `src/contracts/packet.xsh`, `src/discovery/stun_service.xsh`, `src/dns/resolver.xsh`, `src/dns/server.xsh`, `src/dns/udp.xsh`, `src/dns/zone.xsh`, `src/policy/apply_firewall.xsh`, `src/policy/engine.xsh`, `src/relay/client.xsh`.
  A specialized build must omit them.

### 3.3 Per-module reachable set (lines, bytes, entrypoints)

Entries: `daemon` = `src/node/daemon.xsh`, `agent` = `src/node/agent.xsh`, `node` = `src/node/node.xsh`, `path` = `src/path/agent.xsh`, `controller` = `src/control/controller.xsh`, `relay` = `src/relay/relay.xsh`.

| Module | Lines | Bytes | Reached by |
| --- | ---: | ---: | --- |
| `src/contracts/codec.xsh` | 485 | 20,175 | daemon, agent, controller |
| `src/contracts/control.xsh` | 824 | 40,277 | daemon, agent, node, path, controller, relay |
| `src/contracts/dns.xsh` | 167 | 7,158 | daemon, agent, controller |
| `src/contracts/error.xsh` | 8 | 530 | daemon, agent, node, path, controller, relay |
| `src/contracts/identity.xsh` | 311 | 11,243 | daemon, agent, node, path, controller, relay |
| `src/contracts/node.xsh` | 400 | 19,080 | daemon, agent, node |
| `src/contracts/path.xsh` | 146 | 6,772 | daemon, path |
| `src/contracts/payloads.xsh` | 81 | 3,038 | daemon, agent, controller |
| `src/contracts/policy.xsh` | 192 | 8,207 | daemon, agent, controller |
| `src/contracts/relay.xsh` | 223 | 12,374 | controller, relay |
| `src/contracts/routes.xsh` | 146 | 5,937 | daemon, agent, node, controller |
| `src/contracts/wire.xsh` | 231 | 9,713 | daemon, agent, controller, relay |
| `src/control/client.xsh` | 266 | 9,274 | daemon, agent |
| `src/control/config.xsh` | 252 | 9,600 | controller |
| `src/control/controller.xsh` | 326 | 10,973 | controller |
| `src/control/enroll.xsh` | 456 | 16,398 | controller |
| `src/control/keys.xsh` | 88 | 3,581 | daemon, agent, path, controller |
| `src/control/protocol.xsh` | 867 | 32,164 | daemon, agent, controller |
| `src/control/server.xsh` | 595 | 20,797 | controller |
| `src/discovery/probe.xsh` | 279 | 12,069 | daemon, path |
| `src/discovery/stun.xsh` | 216 | 8,185 | daemon |
| `src/node/agent.xsh` | 134 | 4,803 | agent |
| `src/node/agentlib.xsh` | 1,363 | 53,045 | daemon, agent |
| `src/node/apply.xsh` | 531 | 20,075 | daemon, agent |
| `src/node/daemon.xsh` | 1,286 | 49,574 | daemon |
| `src/node/daemonlib.xsh` | 590 | 19,034 | daemon |
| `src/node/lib.xsh` | 339 | 11,590 | daemon, agent |
| `src/node/node.xsh` | 868 | 29,996 | node |
| `src/path/agent.xsh` | 111 | 3,659 | path |
| `src/path/agentlib.xsh` | 597 | 22,628 | daemon, path |
| `src/path/machine.xsh` | 119 | 4,320 | daemon, path |
| `src/platform/linux/rtnetlink.xsh` | 430 | 15,493 | daemon, agent, node |
| `src/platform/linux/wg.xsh` | 471 | 17,903 | daemon, agent, node |
| `src/policy/firewall.xsh` | 908 | 31,328 | daemon, agent |
| `src/relay/config.xsh` | 261 | 10,355 | relay |
| `src/relay/engine.xsh` | 59 | 3,634 | relay |
| `src/relay/frames.xsh` | 66 | 2,761 | relay |
| `src/relay/queue.xsh` | 79 | 3,234 | relay |
| `src/relay/relay.xsh` | 93 | 3,023 | relay |
| `src/relay/server.xsh` | 647 | 28,008 | relay |
| `src/relay/session.xsh` | 94 | 3,837 | relay |
| `src/store/registry.xsh` | 1,088 | 47,657 | controller |

Unreachable (omitted from specialized binaries):

| Module | Lines | Bytes |
| --- | ---: | ---: |
| `src/contracts/packet.xsh` | 105 | 4,479 |
| `src/discovery/stun_service.xsh` | 64 | 2,127 |
| `src/dns/resolver.xsh` | 308 | 10,403 |
| `src/dns/server.xsh` | 134 | 4,698 |
| `src/dns/udp.xsh` | 250 | 8,645 |
| `src/dns/zone.xsh` | 93 | 3,809 |
| `src/policy/apply_firewall.xsh` | 112 | 3,427 |
| `src/policy/engine.xsh` | 62 | 2,286 |
| `src/relay/client.xsh` | 114 | 4,668 |

## 4. XSH capabilities the compiled binaries need

The manifest lists the top-level XSH modules (with discovered symbols) and
receiver method calls reachable from the default entrypoints. Grouped by
capability:

### 4.1 Standard modules (13)

| Module | Discovered symbols (qualified `module.function`) | Used by modules |
| --- | --- | ---: |
| `bytes` | `bytes.concat`, `bytes.from_ints`, `bytes.from_text`, `bytes.pack_be`, `bytes.pack_le`, `bytes.unpack_be`, `bytes.unpack_le`, `bytes.zero` (plus `Bytes` value methods `hex`, `byte_at`, `len`, `slice`, `base64`, …) | 25 |
| `crypto` | `crypto.ed25519_public`, `crypto.ed25519_sign`, `crypto.ed25519_verify`, `crypto.hmac_sha256`, `crypto.hmac_sha256_verify`, `crypto.x25519_public` | 4 |
| `fs` | `fs.children`, `fs.fsync`, `fs.mknod`, `fs.open_file`, `fs.open_root`, `fs.temp_sibling` | 5 |
| `hash` | `hash.sha256` | 3 |
| `io` | `io.flush_stdout` | 3 |
| `json` | `json.decode`, `json.encode`, `json.read` | 8 |
| `linux` | `linux.genl_family_id`, `linux.getsockname`, `linux.net_constants`, `linux.netlink_open`, `linux.netlink_request`, `linux.netlink_route_request`, `linux.network_dump`, `linux.recvfrom`, `linux.sendto`, `linux.set_socket_timeout`, `linux.setsockopt_int` | 3 |
| `net` | `net.connect`, `net.listen`, `net.udp_bind`, `net.wait_ready` | 8 |
| `process` | `process.command_argv`, `process.kill`, `process.list`, `process.spawn` | 4 |
| `random` | `random.secure_bytes` | 5 |
| `sqlite` | `sqlite.migrate`, `sqlite.open`, `sqlite.rows` | 4 (controller only) |
| `time` | `time.millis`, `time.monotonic`, `time.now`, `time.sleep` | 8 |
| `unix` | `unix.close_fd`, `unix.fd_stat`, `unix.id`, `unix.open_fd`, `unix.read_fd`, `unix.signal_setup`, `unix.take_signals` | 11 |

In the pinned runtime `json`, `process`, `unix`, `sqlite` and `hash` are
standard modules whose implementation source is embedded XSH stdlib
(`src/stdlib.rs`); the others are native runtime modules. `xsht module-graph`
resolves all 13 as `standard`.

### 4.2 Receiver method calls discovered (17)

`accept`, `chmod`, `connect`, `listen`, `metadata`, `mkdir`, `read_text`,
`recv`, `recv_from`, `rename`, `send`, `send_to`, `shutdown`, `tls_accept`,
`tls_connect`, `write`, `write_atomic`.

These matter because XSH hides whole capability families behind methods rather
than module functions: TLS is reached only through `TcpConnection.tls_accept`
(server, controller/relay) and `TcpConnection.tls_connect` (client, node
agent); `Path` methods perform filesystem operations in modules that never
`use fs`.

### 4.3 Capability requirements by area

| Area | Required by xnet | Notes |
| --- | --- | --- |
| TCP sockets | `net.listen`, `net.connect`, `TcpListener.accept`, `TcpConnection.send`/`recv`/`close`/`shutdown`, timeouts via `time.millis` | controller/relay servers, node agent control client |
| UDP sockets | `net.udp_bind`, `UdpSocket.send_to`/`recv_from`, `net.wait_ready` | path agent probes, discovery, relay client, adapter-facing sockets |
| TLS | `tls_accept(cert_chain, key, timeout)`, `tls_connect(server_name, ca_certificate, timeout)` | TLS 1.2/1.3 via rustls-graviola; xnet pins CA PEM bytes with `ca_sha256` (`hash.sha256`) and `server_name`; no system trust store; no client certificates (XSH-722 pending) — device auth is an in-session Ed25519 challenge (`crypto.ed25519_verify`) |
| Crypto | `crypto.ed25519_public`/`sign`/`verify`, `crypto.x25519_public`, `crypto.hmac_sha256`/`hmac_sha256_verify`, `random.secure_bytes` | `x25519_shared`, `chacha20poly1305_seal/open`, `xchacha20poly1305_seal/open` shipped in `34d13701` and qualified, but **not called** by reachable xnet today; they are the primitives for a future userspace WireGuard adapter |
| Filesystem/state | `fs.children`, `fs.open_root`, `fs.temp_sibling`, `fs.mknod`, `fs.open_file`, `fs.fsync`; Path `chmod`, `metadata`, `mkdir`, `read_text`, `write_atomic`, `rename`; `unix.fd_stat`/`open_fd`/`read_fd`/`close_fd`; `unix.id` | node agent state, peer map, adapter state/path files, controller config/DB paths, relay config, atomic 0600 writes, 0700 dirs |
| SQLite | `sqlite.open`, `sqlite.migrate`, `sqlite.rows` | controller registry (`src/store/registry.xsh`, 1,088 lines); not needed by node daemon or relay |
| Process supervision | `process.command_argv`, `process.spawn`, `process.kill`, `process.list` | node agent/node spawn and supervise one `xnet-adapter` per peer and detect reused PIDs; `process.list()` exposes space-joined argv and xnet relies on exact token equality |
| Crypto RNG/timers | `random.secure_bytes`; `time.now`, `time.monotonic`, `time.millis`, `time.sleep`; deadlines in `recv_from`/`accept`/`tls_*` | leases, rotations, timeouts, probe scheduling, backoff |
| Linux netlink/WireGuard | `linux.genl_family_id`, `linux.netlink_open`, `linux.netlink_request`, `linux.netlink_route_request`, `linux.network_dump`, `linux.net_constants`, `linux.getsockname`, `linux.setsockopt_int`, `linux.set_socket_timeout`, `linux.sendto`, `linux.recvfrom` | kernel WireGuard generic netlink, addresses/routes, nftables via `NETLINK_NETFILTER` (`src/policy/firewall.xsh`); raw `unix.*_fd` + `linux.sendto/recvfrom` for ancillary data |
| Signals/IO | `unix.signal_setup`, `unix.take_signals`, `io.flush_stdout`, stdout/stderr buffering, exit codes | graceful stop files/signals, ready files, CLI output |
| JSON/config | `json.decode`, `json.encode`, `json.read` | configs, peer maps, state, agent/controller responses |
| Regex (implicit) | `rx"..."` literals | reachable modules `contracts/{dns,identity,node}`, `control/config`, `node/apply` use `rx` literals; the binary needs the regex engine even without `use regex` |
| Language/runtime semantics | records, ordered maps, lists, UTF-8 `Str` and `Bytes` methods (`hex`, `base64_decode`, `pack_*`, `unpack_*`, `slice`, `find`, …), `Result`/error families, `defer` cleanup, checked arithmetic, deadlines/signals, `sort-by`, formatting, file-relative error text | all reachable modules |

Capabilities by binary:
- **Node daemon (`src/node/daemon.xsh`, 26 modules, 11,341 lines, 442,393 B)**: all of
  the above except `sqlite`, `tls_accept`, and `accept`/`listen`/`shutdown`/
  `write` (`write` appears only in `src/control/server.xsh`); it needs
  `tls_connect`, `process.*` for adapter supervision,
  `linux.*` netlink for kernel WireGuard/routes/nftables, `fs`/`unix` state,
  crypto Ed25519/X25519/HMAC, random, time, json, regex, net UDP/TCP.
  (`src/node/agent.xsh` + `src/node/node.xsh` + `src/path/agent.xsh` = 26
  modules, 10,362 lines, 404,058 B source.)
- **Controller**: adds `sqlite.*`, `tls_accept`, `accept`, `listen`, and
  controller-side `net.*`; no `process.spawn` supervision of adapters.
- **Relay**: `tls_accept`, `accept`, `listen`, `recv`/`send`/`shutdown`, time,
  io, unix, fs/json config, contracts crypto verify.
- **XSH-719 (`linux.tun_open`)**: not required by the current Linux daemon or
  adapter — kernel WireGuard owns the interface via netlink, and
  `native/adapter/adapter.c` does not open TUN. It matters only if xnet adds a
  rootless/macOS utun path or a daemon-owned userspace TUN. **XSH-722 (TLS
  client certs)** is optional (removes the in-session challenge). **XSH-723
  (IPv6 helper)** is optional; xnet already configures IPv6 through raw
  rtnetlink payloads.

### 4.4 Effectful surface for the whole-program daemon (owner-named XSH-733 lane)

The owner elevated XSH-733 to P1 for effectful networking, crypto, timers,
persistent state and long-running processes. The surface the compiled
whole-program daemon needs, grouped (the reachable-closure manifest's
`xsh_modules` list — `bytes`, `crypto`, `fs`, `hash`, `io`, `json`, `linux`,
`net`, `process`, `random`, `sqlite`, `time`, `unix`; 13 standard modules at
the M0 ask, plus `path` in the current 44-module manifest — remains the
reachable surface):

- **Networking**: `net.listen`, `net.connect`, `net.udp_bind`, `net.wait_any`
  (multiplexing; shipped in XSH-728 / `release-74558946…`); UDP
  `recv_from`/`send_to`; `TcpListener.accept`, `TcpConnection.send`/`recv`/
  `shutdown`; TLS with a pinned CA: `TcpConnection.tls_connect(server_name,
  ca_certificate, timeout)` (client, node/relay) and `tls_accept`
  (controller/relay server), relay TLS frames; xnet pins CA PEM bytes with
  `ca_sha256` (`hash.sha256`), no system trust store.
- **Crypto**: Ed25519 sign/verify (`crypto.ed25519_public`/`sign`/`verify`),
  X25519 (`crypto.x25519_public`/`shared`), ChaCha20-Poly1305 and
  XChaCha20-Poly1305 (`crypto.chacha20poly1305_seal`/`open`,
  `crypto.xchacha20poly1305_seal`/`open`), SHA-256 (`hash.sha256`, reachable
  today) and BLAKE2s (named for the userspace adapter surface; not present in
  the pinned XSH `crypto`/`hash` API — XSH needs to expose it or record it as
  unavailable), HMAC-SHA256 (`crypto.hmac_sha256`/`hmac_sha256_verify`),
  `random.secure_bytes`.
- **Timers**: `time.now`, `time.monotonic`, `time.millis`, `time.sleep`;
  deadlines on `recv_from`/`accept`/`tls_*`; lease/rotation/backoff/probe
  scheduling.
- **Persistent state**: `fs` read/write/rename/mkdir/chmod (Path
  `read_text`/`write`/`write_atomic`/`rename`/`mkdir`/`chmod`/`metadata`;
  `fs.open_root`/`open_file`/`temp_sibling`/`fsync`/`mknod`), atomic write
  temp-sibling + rename and 0600/0700 modes; filesystem lock (`fs.lock`/
  `unlock`/`rewrite_locked` exist in the pinned API; xnet's reachable code
  uses atomic writes and single-writer state, and the compiled daemon needs
  them available for state locking where used).
- **Long-running process lifecycle**: `process.spawn` (detached adapter
  supervision; `process.new_session`/`spawn_duplex` if detached sessions are
  required), `process.command_argv`, `process.list`, `process.kill`/
  `kill_group`, process wait (`process.wait_timeout`/`wait_any` for child
  reaping; not called by reachable xnet today), signals
  (`unix.signal_setup`/`unix.take_signals`,
  `process.signal`/`set_signal_action`), and explicit exit/exit codes.
- **XSH stdlib modules**: the 13 modules in `closure.json`'s `xsh_modules`
  list (section 4.1) are the reachable surface; `sqlite` is controller-only.

Anything left interpreted in the binary keeps the runtime/interpreter and its
idle memory (gates in section 6), so this surface must compile natively for
the whole-program daemon.

## 5. Specialization contract xnet asks of XSH

### 5.1 Inputs and outputs

- **Input**: the committed manifest `dev/n6/native-compile/closure.json` (or
  the same entrypoint list, resolved by the XSH compiler) plus the xnet source
  tree at the pinned commit. The manifest is the contract: entrypoints,
  reachable xnet modules, transitive XSH standard modules/capabilities, and
  discovered method calls.
- **Outputs** (one static executable per target per binary):
  - `xnet-node` (`src/node/daemon.xsh`, the continuous supervisor; the node
    agent/node static/path agent CLIs remain separate shipped entrypoints in
    the manifest unless folded into the daemon),
  - `xnet-controller`,
  - `xnet-relay`.
  - xnet does not ask for one binary containing the controller/relay/client
    union; per-binary closures are subsets of the union manifest.
- **Targets**: `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`
  (static musl single binaries; the 2 MiB gate is stated for the standalone
  Linux client and is measured on both), optionally
  `aarch64-apple-darwin` as a reference (macOS has no kernel WireGuard; the
  reference target is not the gate).
- **Closure**: emit/link only reachable xnet modules and the XSH standard
  modules, embedded stdlib sources and runtime services they transitively use
  (section 4), plus no unreachable xnet module (9 currently). The compiler
  must reject or flag drift (a module or XSH capability used outside the
  manifest) until the manifest is regenerated and reviewed (`closure-check.xsh
  --check`, manifest SHA-256
  `a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`).

### 5.2 Dynamic inputs and determinism

- **No dynamic code or runtime dependencies on Linux**: one static executable
  per binary, no shared libraries (in particular no OpenSSL, no dynamic libc,
  no shared SQLite), no dynamic module loading, no reading `.xsh` sources or
  prepared-cache files, no interpreter/prepared image verification at run time
  when code is fully compiled. XSH must state what remains if it retains an
  interpreter for refused functions; a retained interpreter/runtime that keeps
  the binary over 2 MiB or idle memory over 5 MiB does not satisfy the gate.
- **Dynamic inputs that remain** are deployment data only: config JSON, state
  directory files (mode 0700/0600), SQLite registry DB for the controller,
  TLS cert/key files, and adapter path/grant files. xnet does not use the
  system CA store; the CA PEM path and SHA-256 pin (`ca_sha256`) are explicit
  config fields. For a self-contained Linux client the compiler should support
  embedding configured TLS root/CA pins (or compiling the CA bytes into the
  binary from build inputs) so no CA file lookup is required unless the
  deployment config overrides it; device seeds/private keys stay in config or
  state files and are never compiled in or passed in argv.
- **Determinism**: the manifest is byte-deterministic and enforced by
  `closure-check.xsh --check`/`closure.xsh --check` (same CLI; `--write`
  regenerates and prints the SHA-256) plus `tests/bootstrap/native_closure.xsh`
  (7 tests) in the ordinary `xsht test` suite. The compiled artifact should be reproducible for the
  same (xnet commit, XSH revision, toolchain, target, manifest digest): no
  build paths, timestamps or nondeterministic iteration in the binary; report
  artifact SHA-256, byte size, target, XSH commit, xnet manifest SHA-256 and
  toolchain identity, plus a size breakdown by component and a report of any
  function left interpreted/refused. xnet's verification compares repeated
  builds (same input → same digest) and records the result.

### 5.3 How xnet verifies the artifact

1. **Closure match**: `closure-check.xsh --check` (same CLI as `closure.xsh
   --check`) passes; the compiler's emitted
   reachable module/capability report equals the manifest (or a documented
   per-binary subset); unreachable modules are absent (e.g. `strings`/symbol
   checks and size report).
2. **Artifact shape**: `file`/`ldd` show a static executable with no dynamic
   dependencies; digest/size recorded; build repeated for reproducibility;
   manifest digest embedded/reported.
3. **Behavioral parity**: xnet's existing namespace harnesses
   (`tests/netns/n2.sh`, `tests/netns/n3.sh`, `dev/n3/netns`,
   `dev/n5/soak`) run with the compiled binary substituted for `xsh src/...`
   (same assertions, same zero-plaintext check); daemon soak
   (`N6-F-UNIT-004`) once the daemon exists; CLI error/exit behavior matches
   the interpreted reference on representative cases; `xsht test` stays green
   for the interpreted source reference.
4. **Size gate**: total shipped standalone Linux client bytes (compiled binary
   + adapter if separate + any required assets/libs) ≤ 2,097,152 B.
5. **Idle memory gate**: compiled daemon idle private memory ≤ 5,242,880 B
   (PSS / Private_Clean+Private_Dirty on Linux; RSS on macOS reference).
6. **Throughput gate**: compiled client direct path ≥95% of kernel WireGuard
   direct throughput under matched conditions, including the unpaced/line-rate
   measurement added below.
7. **Receipts and review**: committed receipts under
   `dev/n6/native-compile/receipts/`; independent review of the compiled
   artifact/build chain and behavior (new trust boundary: generated code,
   stripped runtime, no dynamic deps, secret handling unchanged); then the
   coordinator updates `conformance/cases.json` and `docs/acceptance.md`.

## 6. Gates (same numbers as `N5-E-BENCH-002`; not relaxed)

| Gate | Target | Current interpreted baseline |
| --- | ---: | --- |
| Standalone Linux client size | **≤ 2 MiB (2,097,152 B)**, including required runtime and all shipped pieces (binary + adapter if separate) | 52,277,612 B x86_64 (24.93×; N5 receipt, includes 20,398,240 B adapter); 45,041,428 B arm64 (21.48×); harness baseline without adapter 31,960,612 B (15.24×; runtime 31,262,568 + src 698,044) |
| Idle private memory of running compiled daemon | **≤ 5 MiB (5,242,880 B)** PSS/RSS after steady state, no traffic | N5 x86_64: XSH idle 25,272,320 B, relay 30,707,712 B, controller 35,184,640 B, node daemon 37,347,328 B, adapter 2,031,616 B PASS; harness baseline XSH idle Pss 23,375,872 B (4.46×); no compiled daemon |
| Direct throughput vs kernel WireGuard | **≥ 95%** of kernel WireGuard direct, matched conditions (MTU 1420, same payload/host), **including unpaced/line-rate** measurement | PASS in paced lab condition (101.06%/100.24%, ~170 Mbps offered — generator-limited); compiled-generator saturation (`docs/n6-goodput.md`): C direct 81.0%, XSH direct 12.0% of kernel WireGuard — not met; harness parses receipt as `UNRUN` until unpaced exists |

Size-gate implication for the adapter: because the static C adapter with
static OpenSSL is 20.4 MB, the 2 MiB gate cannot pass with a separate
OpenSSL-linked adapter. Meeting the gate requires the adapter path to be
folded into the compiled XSH binary (XSH already has TLS/crypto/UDP primitives)
or built as a separate specialized binary without static OpenSSL — and XSH
native compilation must shrink the ~31 MB runtime itself well below 2 MiB.
xnet does not relax these numbers; `N5-E-BENCH-002` and `N6-B-UNIT-002` stay
unmet until receipts show all three gates.

**Throughput-measurement correction (owner review `82dd243e`, 2026-12-29
~20:09Z; in progress):** the interpreted benchmark generator saturates at
~170 Mbps including unmodified kernel WireGuard, so the 99–101% WG parity
results above are insufficient evidence of dataplane capacity.
`lane-throughput2` is replacing the generator with an independent compiled
traffic generator and recording saturation goodput, CPU per GiB and packet
loss under `dev/n6/goodput/`; until those receipts land, no compiled-binary
throughput gate result is claimed and the gate requires that saturation
measurement (in progress — no numbers yet).

## 7. Measurement method and receipt format

Receipts live in `dev/n6/native-compile/receipts/`; the format and required
fields are defined in `dev/n6/native-compile/receipts/README.md`. The xnet
measuring harness is `dev/n6/native-compile/measure.xsh`:

```sh
D=.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565
"$D/xsh" dev/n6/native-compile/measure.xsh --mode interpreted-baseline \
  --runtime "$D/xsh" --target x86_64-linux-musl --spawn \
  --throughput-receipt dev/n5/closure/receipts/direct-throughput.txt
"$D/xsh" dev/n6/native-compile/measure.xsh --mode compiled-candidate \
  --binary PATH [--adapter PATH] [--pid N | --spawn --spawn-arg V] \
  [--throughput-receipt receipt.txt] --out receipt.txt
```

It measures shipped size (binary + optional adapter/assets, vs 2,097,152 B
and the recorded 52,277,612 B closure), idle memory (3 samples after settle:
`/proc/<pid>/smaps_rollup` Pss/Private + `/proc/<pid>/status` VmRSS/VmHWM on
Linux; RSS via `process.stats` on the macOS reference), and parses the direct
throughput receipt (paced + unpaced required for PASS). `baseline-interpreted.txt`
proves it against the interpreted closure. The bench drivers stay N5's
(`dev/n5/closure/{closure-size,idle-memory,direct-throughput}.sh`) and are
reused/extended when a compiled artifact exists:

- **Size** (method from `dev/n5/closure/closure-size.sh` /
  `inside-size-*.sh`): build the compiled binaries from the committed manifest
  on the target, record `sha256`, byte size, `file`, `ldd`/static check, build
  twice for digest equality, sum all shipped pieces, compare with 2,097,152 B
  (`gap_bytes`, `ratio_to_target`, PASS/FAIL). Record manifest SHA-256, XSH
  commit/release and xnet commit; list any assets, dylibs or data files shipped
  with the binary.
- **Idle memory** (method from `dev/n5/closure/idle-memory.sh` /
  `inside-memory-*.sh`): run the compiled daemon under a fresh state/config in
  an isolated Linux netns/container (`--network none`, loopback only, no
  traffic), wait for steady state (≥1 s), sample `/proc/<pid>/smaps_rollup`
  (`Pss`, `Private_Clean`, `Private_Dirty`) and `/proc/<pid>/status`
  (`VmRSS`, `VmHWM`) at 1 s intervals over a 5 s window; record kernel/OS,
  loadavg for context, command, config, PSS timeline and median/last; compare
  with 5,242,880 B. Kernel WireGuard kernel memory is recorded as not measured
  (separate).
- **Direct throughput** (extend `dev/n5/closure/direct-throughput.sh` /
  `inside-direct-throughput.sh`): same nested namespaces and veth/bridge, MTU
  1420 matched on veth and both `wg0`, inner `100.64.0.1/.2`, same host and
  image, baseline kernel WireGuard alone vs xnet compiled client direct path
  (controller enrollment + `agent sync`/daemon, kernel `wg0`, adapter direct;
  relay disabled). The interpreted generator is superseded per owner review
  `82dd243e`: use an independent compiled traffic generator (`lane-throughput2`,
  results to `dev/n6/goodput/`) to measure **saturation goodput**, **CPU per
  GiB** and **packet loss**; keep paced runs for matched-rate comparison where
  useful but do not claim dataplane capacity from the ~170 Mbps generator
  ceiling. Record offered and sink goodput, packet counts/loss, elapsed CPU
  per GiB, RTT p50/p95, load/uncontended evidence; require ≥95% of the kernel
  WireGuard baseline under the corrected saturation measurement. Record
  host/image/kernel, exact commands, digests, and caveats (same-host virtual
  link vs physical NIC).
- **Functional**: netns n2/n3 and daemon soak receipts naming the compiled
  binary digests and showing the same PASS lines and zero-plaintext checks as
  the interpreted runs.

Acceptance checklist for `N6-B-UNIT-002`:

- [ ] `closure-check.xsh --check` green in the tree used to build (manifest
      matches committed `closure.json`; all six entrypoints including the daemon present).
- [ ] XSH release/pin provides the compiler + specialization; XSH commit,
      toolchain, and build command recorded.
- [ ] `xnet-node` (daemon), `xnet-controller`, `xnet-relay` compiled from the
      manifest entrypoints for Linux x86_64 and aarch64 musl (macOS reference
      optional); unreachable modules absent; compiler closure report matches
      manifest; no dynamic dependencies on Linux; reproducible digest recorded.
- [ ] Size receipt: total shipped standalone Linux client ≤ 2,097,152 B per
      target, all pieces counted (including adapter approach).
- [ ] Functional receipts: namespace n2/n3 + daemon soak with compiled
      binaries PASS with zero plaintext; behavior/exit diagnostics match.
- [ ] Idle-memory receipt: compiled daemon PSS (`Private_*`) ≤ 5,242,880 B.
- [ ] Direct-throughput receipt: ≥95% of kernel WireGuard direct under the
      corrected measurement (independent compiled traffic generator;
      saturation goodput, CPU per GiB and packet loss; `lane-throughput2`,
      results to `dev/n6/goodput/`, in progress).
- [ ] Independent review of the compiled artifact/build chain and behavior;
      receipts committed; coordinator updates cases/acceptance (`N6-B-UNIT-002`
      → passing only when all gates pass).
- [ ] Interpreted XSH runtime remains test/tooling/dev path only; no regression
      in `xsht check .`/`xsht test` and the dev harnesses.

## 8. xnet vs XSH responsibilities and the first milestone

| xnet delivers | XSH delivers |
| --- | --- |
| Committed reachable-closure manifest + checker/writer (`dev/n6/native-compile/closure-check.xsh`, `closure.xsh`, `closure_lib.xsh`, `closure.json`; SHA-256 pinned in receipts) | Compiler/specialization pipeline consuming the entrypoints/manifest |
| Per-binary entrypoints and closure sets, capabilities spec (this document) | Whole-program native compilation of effectful reachable code and entrypoints |
| Verification harness: `dev/n6/native-compile/measure.xsh` (size/idle memory/throughput receipt parser), substituted compiled binaries in netns/soak, receipt format, independent review request | Runtime/stdlib/tooling pruning by reachable closure; static single binary per target; TLS/crypto without OpenSSL; deterministic reproducible build |
| Interpreted baseline + M0 readiness probe receipts (`baseline-interpreted.txt`, `m0-probe.txt`) and exact M0 ask | Closure/size report, interpreted-function report, implementation of XSH-719/722/723 as needed (none block the Linux client except optional mTLS/IPv6 helpers) |
| Gate evaluation and evidence receipts; no relaxation of 2 MiB / 5 MiB / 95% | No xnet edits; coordinates through the CoS |
| No XSH edits; asks relayed through the CoS | — |

xnet-side prerequisites are in place: manifest 42 modules / 16,693 lines /
653,502 B (SHA-256 `a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`),
checker (`closure-check.xsh --check` fails on drift; `--write` deterministic
with SHA; 7 tests), gate harness `measure.xsh` with interpreted-baseline
receipt, and the M0 probe (`receipts/m0-probe.txt`). XSH-733 is now **P1**
(elevated 2026-12-29, owner review `82dd243e`): the XSH captain is raising it
and planning xnet native compilation as a flagship consumer alongside xld.
Blocked on XSH: whole-program effectful compilation of the surface in
section 4.4, closure specialization/runtime trimming, and the compiler
interface; no xnet edit can produce the compiled binary.

**First milestone (M0) — size measurement:** a compiled
hello/daemon binary of the reachable closure to measure size. XSH
builds a static `x86_64-unknown-linux-musl` executable from the committed
manifest (default union: 42 modules, 16,693 lines, 653,502 B source; node
daemon entry: 26 modules, 11,341 lines, 442,393 B; node CLI: 8 modules,
3,458 lines, 140,459 B) that at least loads/runs a minimal entry (for example
`xnet-node --help`), reports its byte size against the 31,262,568 B generic
runtime and the 2,097,152 B gate, its size breakdown (runtime/stdlib/compiled
code/data), and the list of reachable functions left interpreted or refused
by the translator. Concrete M0 asks for the elevated XSH-733 lane (recorded
in `receipts/m0-probe.txt` and restated here for XSH planning):

1. **M0a hello** — package, link and run a compiled hello program at current
   xsh master: `pure add(a: Int, b: Int) -> Int { a + b }`, `pure greet(name:
   Str) -> Str { f"hello {name}" }`, `proc main() { print greet("xnet"); print
   f"sum={add(2, 3)}" }`; expected stdout `hello xnet` / `sum=5`, exit 0;
   report the static binary bytes and compiled/interpreted function counts.
2. **M0b xnet** — build static `x86_64-linux-musl` and `aarch64-linux-musl`
   executables from the manifest (recorded M0 ask SHA-256
   `a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`;
   42 reachable modules, 653,502 B) for at least `src/node/node.xsh`
   (8 modules, 140,459 B) — `xnet-node --help` prints its usage
   (`usage: xsh src/node/node.xsh up|down|status --config PATH`) and exits 0 —
   or `src/node/daemon.xsh` (26 modules, 442,393 B) with its three usage
   lines. Receipt fields: artifact sha256/bytes, `file`/`ldd` static check,
   target, xsh commit/toolchain, manifest SHA, component size breakdown,
   closure report vs manifest, and refused/interpreted function list.

   The committed manifest has since grown to 44 modules for
   `N6-B-UNIT-003`; `closure-check.xsh --check` prints the current manifest
   SHA-256 and is the build-time authority. xnet keeps `closure.json` stable
   and will tell XSH before changing it.

   Hybrid probe record (2026-12-30,
   `receipts/m0b-hybrid-probe.txt`): the measurement-only `native-lex package
   --hybrid` probe over all seven entrypoints (XSH commit `ab9d4b64f`, debug
   binary) reports 482 of 817 union functions compiled, 335 interpreted, and
   194 boundary sites in 121 functions; per-entrypoint counts are in the
   receipt and section 2.4. This is M0b step-2 data only — still no M0a/M0b
   binary; the M0a/M0b asks above remain intact.

The effectful surface the whole-program daemon needs is section 4.4
(networking, crypto, timers, persistent state, long-running process
lifecycle, plus the XSH stdlib modules in `closure.json`'s `xsh_modules`
list — 13 at the M0 ask, plus `path` in the current 44-module manifest).
XSH-729 (Crabc-linked TLS measurement) stays blocked on closure
specialization.

**What xnet can do to help:** keep `closure.json` stable; provide the
compiled-candidate gate command
`dev/n6/native-compile/measure.xsh --mode compiled-candidate --binary PATH`;
be ready to run the candidate on the netns harness and the installed-VM
harness as soon as an M0b binary exists.

This is a measurement-only receipt (`qualification_claim=false`); current
`cargo dev native` can already produce a ~runtime-sized static binary with
pure functions compilable, so M0 measures how far closure pruning and
effectful compilation move the size. M1 = fully compiled daemon + controller
+ relay with functional parity and size gate; M2 = idle-memory gate; M3 =
corrected throughput gate (independent compiled traffic generator,
saturation goodput, CPU per GiB and packet loss; `lane-throughput2`, results
to `dev/n6/goodput/`, in progress).

## 9. Qualification workloads: node daemon/adapter and relay server

The client gate (`N6-B-UNIT-002`, node daemon/adapter) is not the only shipped
workload: the relay service (`src/relay/relay.xsh`) is interpreted XSH and is
the bottleneck for relayed traffic — relay C 158.3 / XSH 144.0 Mbps saturation
vs DERP 1892.8 Mbps unpaced; direct kernel WireGuard 5.71 Gbps, C 4.10 = 72%,
XSH 0.65 = 12% (owner steering 2026-12-30T18:32Z,
[docs/owner-decisions.md](owner-decisions.md)). The compiled relay server is
therefore a first-class qualification workload alongside the client
(`N6-B-UNIT-004`, planned), with its own gates and harness mode, not an
afterthought.

- **Entrypoint**: `src/relay/relay.xsh` is already one of the seven
  `closure.json` entrypoints; combined 3a–3d probe 113/130 compiled (10
  boundary sites in 8 functions), strict 85/130 (step 3a was 106/130, 18 sites
  in 12, strict 79/130); relay stack modules
  `relay/{config,engine,frames,queue,relay,server,session}` +
  `contracts/relay` are mostly compiled already (engine/frames/queue/relay/
  session fully; server 15/19, config 6/7, contracts/relay 8/10; 52/59).
- **Build**: standalone static `x86_64-linux-musl` and `aarch64-linux-musl`
  binary `xnet-relay` from the reachable closure (same closure specialization
  ask as the client, M0b-style), no interpreter or OpenSSL at runtime.
- **Gates**: (a) functional parity on the relay CLI
  (`--config relay.json [--stop-file PATH]`) and the netns relay sections
  with the compiled binary substituted (`XNET_RELAY_BIN`); (b) saturation
  goodput and sustainable low-loss curve (compiled vs interpreted relay, C
  and XSH adapters, same session); (c) CPU per GiB (relay/adapter/generator/
  container); (d) idle PSS ≤ 5 MiB with under-load PSS/VmHWM recorded; (e)
  binary size reported and **proposal to confirm with owner**: the ≤ 2 MiB
  target applies per binary to `xnet-relay` too if feasible (its closure is a
  small subset); (f) XSH asks: per-binary closure specialization for the
  relay entrypoint and XSH-729 (Crabc-linked TLS) for the compiled TLS accept
  path.
- **Harness**: `dev/n6/native-compile/measure.xsh` gains
  `--mode compiled-relay --binary PATH` (size, idle memory, relay throughput
  and functional receipt gates); receipts under
  `dev/n6/native-compile/receipts/compiled-relay-<target>.txt`.
- Full plan, gate detail, harness steps and case notes:
  [docs/n6-qualification-workloads.md](n6-qualification-workloads.md) section 1.
- **Sustainable low-loss throughput curves**: saturation overload measures
  capacity, not the usable operating point; the offered-rate sweep tooling,
  reduced receipts and case `N6-E-BENCH-002` (`implemented`) are in
  [docs/n6-goodput.md](n6-goodput.md) ("Sustainable low-loss throughput
  (offered-rate sweep) — measured"), receipts under
  `dev/n6/goodput/receipts/sweep/`; paced `blast --rate-mbps` landed in
  `dev/n6/goodput`.
- **Admission status (2026-12-30)**: XSH-733 steps 1–2 manifest check ok
  (`xnet-closure ok` on `370ea606…`; current committed manifest `e96fcd7a…`
  after PR #37); 3a+3b+3c+3d all merged into XSH master `82c0f8037` (3c
  `xsh#1842` 21:17:38Z); pinned release `release-72cf45b24…` carries 3a+3b;
  combined 3a–3d probe on the current closure: hybrid 1,560/1,824 (85.5%),
  strict 902/1,824 (49.5%), union 684/822 compiled / 138 interpreted,
  boundaries 206 sites in 116 functions, relay 113/130 (receipt
  `dev/n6/native-compile/receipts/m0b-hybrid-probe-step3c.txt`); steps 4–5
  closure specialization → first compiled xnet executable pending. Ready to
  run `measure.xsh --mode compiled-candidate --binary PATH` and the relay
  compiled path as soon as the first compiled binary exists.

## XSH asks to relay

Concrete asks for the XSH captain, with references to what exists today:

1. **Whole-program effectful native compilation.** Translate entrypoints,
   module bodies, effects (`net`/`fs`/`sqlite`/`process`/`linux`/`tls_*`/
   `unix.*`), recursion, errors/`Result`, `defer` and deadlines/signals, not
   only pure functions (`experiments/native-lex/translate.rs` currently
   refuses effects and recursion; `docs/roadmap.md` lines 2026-2085).
2. **Closure-driven specialization and runtime trimming.** Use the committed
   manifest (`dev/n6/native-compile/closure.json`) or entrypoints to include
   only reachable xnet modules + their transitive XSH standard modules
   (`json`, `process`, `unix`, `sqlite`, `hash` embedded sources in
   `src/stdlib.rs`; native modules in `src/modules/mod.rs`) and omit tooling
   (`xsht`/checker/verifier/profile/trace/api/codec/archive/tui/ssh/tools),
   unused stdlib and the ~31 MB generic runtime surface. Roadmap sequence step
   6 ("standalone binaries and runtime trimming", `docs/roadmap.md:2189`).
3. **Compiler interface + reports.** A command taking entrypoints/manifest,
   emitting one static binary per target per binary, reporting reachable
   modules/capabilities vs the manifest (fail on drift), per-component size
   breakdown, and functions left interpreted/refused (the roadmap's
   `xsht compile --explain` idea, `docs/roadmap.md:2212`). Deterministic,
   reproducible output embedding/reporting XSH commit, xnet manifest SHA-256,
   target and toolchain identity.
4. **Static single binaries per target.** `x86_64-linux-musl` and
   `aarch64-linux-musl` (static, no OpenSSL/shared libs, no runtime module
   loading or prepared-cache/source reads), optionally `aarch64-apple-darwin`
   reference. TLS via embedded rustls-graviola; CA pins embeddable/compiled
   (xnet config carries `ca_file` + `ca_sha256`, no system trust store).
5. **Memory and performance.** Compiled daemon idle private memory ≤ 5 MiB
   (drop interpreter/image verification for fully compiled paths); compiled
   direct path ≥ 95% of kernel WireGuard direct under the corrected
   measurement — independent compiled traffic generator, saturation goodput,
   CPU per GiB and packet loss (`lane-throughput2`, results to
   `dev/n6/goodput/`, in progress; the interpreted generator ceiling makes
   the earlier parity ratios insufficient evidence).
6. **Capability coverage.** All 13 standard modules and 17 receiver method
   calls in section 4 plus the effectful surface in section 4.4 with
   xnet-relevant semantics preserved (`process.list`
   space-joined argv contract, fd/signal/buffered-IO, TLS `tls_accept`/
   `tls_connect` CA pin and timeouts, SQLite for controller, JSON key order,
   regex literals, checked arithmetic/errors). Already shipped in `34d13701`:
   `crypto.ed25519_public/sign/verify`, `crypto.x25519_public/shared`,
   `chacha20poly1305`/`xchacha20poly1305`, `random.secure_bytes`,
   `linux.netlink_*`/`genl_family_id`/`sendto`/`recvfrom`,
   `tls_accept`/`tls_connect` without client certs. Open tickets affecting
   xnet: `XSH-719` (TUN; only future/rootless/macOS TUN — current Linux daemon
   and adapter use kernel WireGuard netlink and no TUN), `XSH-722` (TLS client
   certs; optional, replaces the in-session Ed25519 challenge), `XSH-723`
   (IPv6 helper; optional, xnet uses raw rtnetlink).
7. **Adapter path (20.4 MB static C with OpenSSL).** XSH should report whether
   the adapter's UDP/TLS datapath can be compiled from XSH (using
   `net.udp_bind`/`send_to`/`recv_from`, `tls_connect`, timers, `process`
   supervision or in-process loop) and meet the throughput/memory/size gates;
   the earlier XSH relay prototype cost ~5× the C relay CPU per MiB
   (`docs/backend-decision.md`), so a measured compiled-XSH adapter comparison
   is required. Until measured, the adapter stays a separate reviewed native
   piece; note its static OpenSSL link alone is 20.4 MB, so the 2 MiB client
   gate requires either folding the adapter into the compiled XSH daemon (no
   OpenSSL) or a separate adapter that fits the budget. Linux daemon does not
   need TUN; macOS userspace WireGuard/utun remains the XSH-719/separate-native
   path.
8. **Close the contract — first milestone M0 (XSH-733, now P1).** Produce the
   compiled hello/node-CLI size-measurement binary from the manifest
   (recorded M0 manifest SHA-256
   `a77b859a299c34117e6c156b70e2c276ce1dc0e9e20b297d23bc4573d25bab1c`; 42
   reachable modules, 653,502 B) and report size/breakdown/coverage
   (section 8, concrete M0a/M0b in `receipts/m0-probe.txt`) so xnet can
   verify manifest matching and record the first `compile-<target>.txt`
   receipt. XSH-733 was P2 and is now **P1** (elevated 2026-12-29, owner
   review `82dd243e`): the XSH captain is raising it and planning xnet
   native compilation as a flagship consumer alongside xld, requiring the
   effectful surface in section 4.4 (networking, crypto, timers, persistent
   state, long-running processes) plus the 13 stdlib modules. At probe time
   (2026-12-29T03:58Z) no M0 artifact existed (the opt-in `native-lex`
   package + `native-program` experiment embeds the generic runtime;
   whole-program effectful compilation and closure specialization/runtime
   trimming are not started). XSH-729 (Crabc-linked TLS measurement) stays
   blocked on closure specialization.
