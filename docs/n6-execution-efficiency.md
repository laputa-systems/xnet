# N6 optimized hybrid executable execution-efficiency baseline (`N6-B-UNIT-005`)

Status: measured baseline (2026-12-31, threadripper, pinned container image
`xnet-netns:alpine3.25-n3`, `qualification_claim=false`, measurement-only).
Execution efficiency is recorded separately from deployment efficiency per
owner steering 2026-12-31T19:57Z ([docs/owner-decisions.md](owner-decisions.md)).

Receipts: `dev/n6/goodput/receipts/opt-baseline/` (cross-variant summary
[`summary.md`](../dev/n6/goodput/receipts/opt-baseline/summary.md), raw
`{interpreted,debug,optimized}/relay-*.{json,txt}` and `sweep/`),
`dev/n6/native-compile/receipts/optimized-hybrid-idle.txt` (idle PSS) and
`dev/n6/native-compile/receipts/optimized-hybrid-parity.txt` (daemon loopback
parity).

## Why this exists (owner steering 2026-12-31T19:57Z)

Principal review steering: **prioritize an optimized hybrid executable
performance baseline immediately, without waiting for closure specialization.
Separate execution efficiency (does hybrid compilation materially improve
adapter/relay throughput, latency, CPU — measure the optimized variants) from
deployment efficiency (dead-code elimination, size, Crabc convergence).**

This document answers the execution-efficiency half: how the optimized hybrid
relay/daemon builds compare with the interpreted and debug hybrid builds on
the same host and workload in one session. Deployment efficiency (size) is
recorded only as context. Gate targets are unchanged (≤ 2 MiB size, ≤ 5 MiB
idle PSS, ≥ 95% throughput gates); the optimized builds here are development
builds (static PIE x86-64, not stripped, interpreter paths retained), not
release artifacts, and no acceptance gate is claimed by `N6-B-UNIT-005`.

## Artifacts

Both hybrid builds were produced from XSH
`3765de693b1452436b02618079cadfa9dc3aa82f` and xnet
`cf2ce3ae9ad10f813da1aeba3aaa99d444b56f12`; `git diff cf2ce3ae..3ed976e --stat
-- src native` is empty (only `tests/netns/n3.sh`,
`tests/relay/daemon-parity.xsh`, `tests/relay/launch.xsh` and
`tests/relay/stage-host.xsh` changed), so the daemon/relay source is identical
to main `3ed976e`, the commit the harness and receipts record. The optimized
build is `cargo build --release` with `--features native-lex --bin
native-program`; the debug build is the unoptimized `native-program` build.
Neither is a release artifact.

| Artifact | Build | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `xnet-relay-bin` | debug hybrid | 185,766,144 | `2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4` |
| `xnet-relay-bin` | optimized hybrid | 65,208,240 | `721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446` |
| `xnet-daemon-bin` | debug hybrid | 192,455,512 | `ee5f733d9522103e406ad87f32c3b4b98e39f6be60cf9cac522603f29df6ed34` |
| `xnet-daemon-bin` | optimized hybrid | 74,949,176 | `910ba25f87bfbea10c5f299eba2784a6240994e9bab919cada9df9e3c28dcee8` |

C adapter: scratch `xnet-adapter` SHA-256
`289099b2aaae2ac3beff3e991c0857901e93d977c84e30b4dd0116324fe5e8c6`
(42,536 B, dynamically linked musl against the host OpenSSL). Goodput
generator: `ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886`
(`dev/n6/goodput`, rustc 1.99.1). Pinned XSH pair
`release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2` (Linux xsh `a0a332d4…`,
xsht `3c94380c…`).

The measurements in this document were taken on the pre-`RouteError` builds
(xnet `cf2ce3ae`): debug relay `2bbf0d5f…`, optimized relay `721aab4a…`,
adapter `289099b2…`. PR #52 (xnet `48864c2`) changed
`src/contracts/relay.xsh`, `src/relay/server.xsh`, `src/adapter/loop.xsh`
and `native/adapter/adapter.c`; the debug and optimized relays and the adapter
were rebuilt from `48864c2` and XSH `3765de693` (debug `323dfd7b…`,
185,789,656 B; optimized `98c85743…`, 65,226,984 B; adapter `829ad19a…`,
42,536 B; receipt
`dev/n6/native-compile/receipts/compiled-relay-rebuild-48864c2.txt`), with
quick loopback checks passing. Re-measurement of the execution-efficiency
baseline on the rebuilt optimized binary is pending; the numbers below remain
valid only for the earlier binaries.

## Method (relay execution efficiency)

`dev/n6/goodput/run-host.xsh` staged the worktree at `3ed976e` to threadripper
and ran `dev/n6/goodput/measure.xsh` inside the pinned image
(`xnet-netns:alpine3.25-n3`, `--privileged --network none`, kernel 7.3.9,
image id `sha256:58b01ad75542a4b23efb9964fd3547316a6a02f143fffb2233eeb2e5987b836e`
for the final interpreted and optimized receipts; the debug receipts use the
earlier `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`
build — the tag was rebuilt by another lane mid-session from the unchanged
`tests/netns/Dockerfile`; see the summary's wrapper index for every stage).
Three relay variants — **interpreted** (no
`XNET_RELAY_BIN`; the interpreter runs `src/relay/relay.xsh`), **debug hybrid**
relay and **optimized hybrid** relay — were each measured with the C and XSH
adapters:

- saturation: `--only relay-c,relay-xsh --repeats 5 --duration-ms 2000`
  (4 flows × 1200-byte UDP, offered ~20–27 Gbps, sink-received goodput, loss,
  CPU per GiB, RTT 64 B echo × 500 at 1 ms spacing);
- sustainable sweep: `--only sweep-relay-c,sweep-relay-xsh --repeats 5
  --duration-ms 2000 --sweep-rates 50,75,100,125,150,175,200,250` (paced
  offered-rate points; ≤1%/≤0.1% loss points by `sweep-summary.xsh`);
- each variant used fresh stage dirs `n6-goodput-opt-<variant>` and receipt
  dirs `dev/n6/goodput/receipts/opt-baseline/<variant>/` (plus `sweep/`).

CPU per GiB: relay process and adapter per-side `/proc/<pid>/task/*/schedstat`
running ns, generator `getrusage`, container cgroup `cpu.stat` `usage_usec`
delta, normalized to sink-delivered GiB. Wrappers record threadripper load1
before → after, the load gate (default cpus/4 = 8), `quiet` (load1 before ≤ 8)
and `uncontended` (before and after ≤ 8; the after value includes the stage's
own CPU).

## Saturation results

| Variant | Adapter | Sink median Mbps (range) | Loss % | Relay CPU ms/GiB | Adapter CPU ms/GiB α/β/total | Container CPU ms/GiB | Generator CPU ms/GiB | Total userspace ms/GiB | RTT p50/p95 µs | Wrapper load1 before→after (quiet/uncontended) |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: | ---: | --- | --- |
| interpreted | C | 150.76 (148.64–151.68) | 99.15 | 52627.5 | 1193.0/1448.3/2643.7 | 236338.8 | 179721.3 | 234893.9 | 232.1/443.9 | 2.28→3.67 (true/true) |
| interpreted | XSH | 134.95 (132.21–137.17) | 99.23 | 58446.7 | 52764.7/52143.6/104908.2 | 374847.0 | 210240.7 | 372963.2 | 448.4/1072.8 | 3.37→4.53 (true/true) |
| debug hybrid | C | 26.30 (23.97–26.87) | 99.77 | 338070.7 | 1724.3/1992.5/3525.2 | 933009.4 | 592555.9 | 926375.9 | 2878.7/4412.4 | 7.23→7.41 (true/true) |
| debug hybrid | XSH | 21.96 (20.13–22.10) | 99.82 | 381899.2 | 225756.4/76553.3/307623.0 | 1566916.1 | 833715.2 | 1554107.9 | 3823.5/5752.0 | 7.41→11.51 (true/false) |
| optimized hybrid | C | 369.92 (349.82–372.36) | 98.46 | 21129.4 | 1411.3/1561.9/2952.5 | 105133.5 | 80342.5 | 104397.9 | 212.6/838.8 | 7.36→6.42 (true/true) |
| optimized hybrid | XSH | 194.56 (181.65–203.78) | 99.15 | 37668.4 | 37889.7/37708.6/75598.3 | 270120.6 | 155247.5 | 268514.2 | 478.5/1715.5 | 6.42→7.42 (true/true) |

Saturation RTT is the median across the 3 echo repeats per receipt (p50/p95
µs). Adapter drops: 0 on every variant/adapter; relay summaries show
`rejections=0 backpressure=0`.

## Sustainable sweep results (offered 50–250 Mbps, 5 repeats)

`<=1%`/`<=0.1%` are the `sweep-summary.xsh` loss-only points (highest offered
rate with median loss ≤ 1% / ≤ 0.1%); `knee` adds the requirement that median
delivered goodput is ≥ 99% of offered (a path that cannot sustain the offered
rate stretches its sink window and can show 0% sequence loss with delivered
below offered). CPU columns are medians at the ≤ 1% rate point.

| Variant | Adapter | ≤1% Mbps | ≤0.1% Mbps | Delivered knee Mbps | Delivered at ≤1% rate Mbps (range) | Loss % at ≤1% rate | Relay CPU ms/GiB | Adapter CPU ms/GiB α/β/total | Container CPU ms/GiB | Sweep RTT p50/p95 µs | Wrapper load1 before→after (quiet/uncontended) |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |
| interpreted | C | 250 | 250 | 175 | 160.19 (158.50–178.18) | 0.000 | 52703.1 | 2008.4/1339.3/3296.7 | 59844.5 | 270.3/444.3 | 4.53→3.72 (true/true) |
| interpreted | XSH | 200 | 200 | 100 | 149.65 (147.68–151.57) | 0.000 | 57040.0 | 42511.7/51584.2/94100.9 | 156305.1 | 708.8/2042.0 | 3.72→11.68 (true/false) |
| debug hybrid | C | 150 | 150 | none | 34.29 (29.22–35.00) | 0.000 | 249419.3 | 2403.3/1430.5/3833.8 | 258077.3 | 2742.9/4524.9 | 6.72→10.43 (true/false) |
| debug hybrid | XSH | none | none | none | – | – | – | – | – | 2478.0/3631.9 | 6.89→9.91 (true/false) |
| optimized hybrid | C | 250 | 250 | 250 | 250.43 (250.28–250.46) | 0.000 | 21946.7 | 2043.5/1476.8/3520.3 | 29257.5 | 255.2/907.0 | 7.42→5.36 (true/true) |
| optimized hybrid | XSH | 250 | 200 | 250 | 248.95 (247.03–250.12) | 0.499 | 33494.3 | 33977.4/33373.5/67350.9 | 106146.6 | 560.3/1740.8 | 5.36→9.9 (true/false) |

Per-rate medians and ranges for all 8 rates are in each variant's
tool-written `sweep/summary.md` and the JSON receipts (`points[]`).

## Findings

Numbers below are from the same receipts as the tables above.

- **Optimized hybrid relay materially improves execution efficiency.** Saturation relay-c: 369.92 Mbps vs interpreted 150.76 Mbps (2.45x), relay CPU 21129.4 vs 52627.5 ms/GiB (2.49x less per delivered GiB); relay-xsh: 194.56 vs 134.95 Mbps (1.44x), relay CPU 37668.4 vs 58446.7 ms/GiB.

- **With the XSH adapter the interpreted XSH adapter loop is now the bottleneck, not the relay.** Optimized relay-xsh: adapter 37889.7/37708.6 ms/GiB per side (total 75598.3) vs relay 37668.4 ms/GiB; the XSH adapter remains the interpreted `src/adapter/loop.xsh` in every row. Total userspace CPU/GiB 268514.2 (optimized) vs 372963.2 (interpreted); container CPU 270120.6 vs 374847.0 ms/GiB.

- **Debug hybrid is slower than the interpreted relay and is not a performance baseline.** Saturation relay-c: debug 26.30 Mbps, relay CPU 338070.7 ms/GiB (16.0x optimized, 6.4x interpreted); RTT p50/p95 2878.7/4412.4 us vs 212.6/838.8 (optimized) and 232.1/443.9 (interpreted). The unoptimized native-program build runs its runtime (interpreter/TLS paths) at debug opt-level, so the hybrid gains appear only with the optimized build. Debug proves functional parity, not performance.

- **Latency at saturation.** 64 B echo RTT p50/p95 us: interpreted C 232.1/443.9, XSH 448.4/1072.8; optimized C 212.6/838.8, XSH 478.5/1715.5; debug C 2878.7/4412.4, XSH 3823.5/5752.0. These are saturation-time RTTs under drop-tail overload, indicative only.

- **Sustainable sweep.** Optimized relay-c holds 0% loss and delivered >= 99% of offered through 250 Mbps (delivered 250.43 Mbps at 250 Mbps offered, relay 21946.7 ms/GiB, knee 250); interpreted relay-c keeps 0% sequence loss through 250 Mbps but its delivered knee is 175 Mbps (delivered 160.19 Mbps at 250 offered - the sink window stretches as the relay cannot keep up). Optimized relay-xsh: <=1% at 250 Mbps and <=0.1% at 200 Mbps, knee 250 Mbps; interpreted relay-xsh <=1% at 200 Mbps, knee 100 Mbps. Debug sweep delivered stays <= ~35.68 Mbps at every offered rate (knee none).

## Daemon execution efficiency and compatibility

- **Loopback parity** (`tests/relay/daemon-parity.xsh` +
  `tests/relay/launch.xsh`, unprivileged `--network none --cap-drop ALL --user
  uid:gid --memory 1g --cpus 1` container, image
  `oci.17166969.xyz/xsh/test@sha256:b95d844cc19c1534c80a0ee1908537fca29b9f972cf1dce8d36491669491d80f`,
  `XNET_TEST_DAEMON_BIN` + `XNET_TEST_RELAY_BIN`): interpreted control plus
  hybrid with the **optimized** daemon and relay passed 4/4 tests
  (`daemon_relay_loopback_parity ok 2.1s`, `loopback_modes_match ok 712ms`);
  the same run with the **debug** binaries also passed 4/4
  (`daemon_relay_loopback_parity ok 2.3s`, `loopback_modes_match ok 831ms`).
  Receipt `dev/n6/native-compile/receipts/optimized-hybrid-parity.txt`.
- **Daemon CPU per tick / probe RTT / n3-daemon sync time**: not measured.
  `tests/netns/n3.sh` launches the daemon as `$XSH $ROOT/src/node/daemon.xsh`;
  there is no `XNET_DAEMON_BIN` substitution knob (only the relay has
  `dev/n6/relay-launch.xsh` / `XNET_RELAY_BIN`). Adding one is a harness change
  and remains open.
- **Idle PSS** (`dev/n6/native-compile/measure.xsh --mode compiled-candidate
  --spawn`, fresh config/state, settle 1000 ms, 3 samples): optimized daemon
  43,245,568 B median (8.25x the 5 MiB target) vs debug daemon 94,081,024 B
  (17.94x, optimized −54.0%); optimized relay 33,067,008 B (6.31x) vs debug
  relay 82,010,112 B (15.64x, optimized −59.7%). The 5 MiB gate is still unmet
  by both hybrid builds; closure specialization remains the path
  (`N6-B-UNIT-002` / `N6-B-UNIT-004`). Receipt
  `dev/n6/native-compile/receipts/optimized-hybrid-idle.txt`.

## Deployment efficiency context (not this baseline's metric)

Size only, for context: debug → optimized relay 185,766,144 → 65,208,240 B
(−64.9%, 31.1× the 2 MiB target); daemon 192,455,512 → 74,949,176 B (−61.1%,
35.7× the 2 MiB target). Both remain far over the ≤ 2 MiB gate; dead-code
elimination and Crabc convergence (closure specialization and XSH-729) are
the deployment-efficiency path, not part of this measurement.

## Hybrid-compiled XSH adapter and dual-optimized configuration (`N6-B-UNIT-006`)

Owner/principal steering 2026-12-31T23:26Z ([owner-decisions.md](owner-decisions.md)):
with the compiled relay the interpreted XSH adapter is the bottleneck (194.56
Mbps optimized relay + interpreted XSH adapter vs 150.76 interpreted and
369.92 C adapter), so the XSH adapter itself is compiled as an optimized hybrid
executable and the dual-optimized configuration (compiled XSH adapter +
optimized hybrid relay, C adapter control) is qualified. Measurement-only, no
gate claim; this section records the build, the profile and the measured
dual-optimized results (2027-01-01 release window).

**Status (2027-01-01 release window): measured.** The build landed before the
2026-12-31T23:39:09Z stop order (provenance and package report:
`dev/n6/native-compile/receipts/xsh-adapter-hybrid.txt`); threadripper was
released on 2027-01-01 and the optimized hybrid relay and XSH adapter were
rebuilt at main `7154e6e` (XSH M3 pin; receipt
`dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-7154e6e.txt`:
relay `527d28cc…` 65,226,856 B, adapter `55aecd1e…` 63,421,800 B, C adapter
`829ad19a…`), and the dual-optimized saturation, sweep, idle PSS and traffic
sampler profile were measured (receipt
`dev/n6/native-compile/receipts/xsh-adapter-hybrid-measured.txt`; summary
`dev/n6/goodput/receipts/xsh-adapter/summary.md`). Numbers below. The compiled
XSH adapter improves relay saturation 1.36× over interpreted and moves the
sustainable ≤1% point from 200 to ≥250 Mbps, but idle PSS is larger than
interpreted and the hot path is still interpreted (profile below).

### Build (done)

- Source: xnet `d21efec3` (`git diff 48864c2..d21efec --stat -- src native`
  empty: #53 was receipts/docs only), XSH `3765de693`, native-lex sha256
  `378bb1d2…`, container `oci.17166969.xyz/xsh/test@sha256:b95d844c…`.
- `native-lex package --hybrid /xnet/src/adapter/loop.xsh`: **compiled 48 of 77
  functions; boundaries 2 sites in 2 functions**.
  - `src/adapter/loop.xsh`: 5 compiled / 23 interpreted; `src/adapter/looplib.xsh`:
    12 / 1; `src/contracts/identity.xsh`: 18 / 5; `src/contracts/wire.xsh`: 13 / 0.
  - Compiled loop procs: `usage`, `parse_endpoint_or_exit`, `is_timeout`,
    `same_peer`, `positions_has`. The two boundary sites are in
    `contracts/identity.xsh` (`ipv4_text` → `bytes_text`,
    `endpoint_ok` → `host_address_ok`), not on the datagram loop.
- `cargo build --locked --offline --jobs 4 --release --features native-lex --bin
  native-program` finished 23:38:20Z (4m 37s, agent-admit peak 2 MiB of 9 GiB):
  `xnet-adapter-hybrid-optimized` sha256
  `528876f0a54cfeb6afad9a34a5f18ccadd3f85f2461383dc6f431ca4703a2ccf`, 63,421,800 B,
  `ELF 64-bit LSB pie executable, x86-64, static-pie linked, not stripped`
  (development build, interpreter paths retained; 30.2× the proposed 2 MiB
  target — size for context only, no gate claimed). Optimized relay for the
  dual config is the rebuilt `98c85743…` 65,226,984 B; C adapter control
  `829ad19a…` 42,536 B.

### Profile-weighted native coverage of the adapter hot path

- **Measured samples for a traffic run: measured 2027-01-01** (relay-xsh
  saturation with the compiled adapter and sampler at 1 kHz; see "Traffic
  sampler profile" below; `dev/n6/goodput/receipts/xsh-adapter/sampler/`).
  Earlier, the compiled adapter's `xnet-adapter --help` sampler document
  (`XSH_NATIVE_PROFILE`, 23:38:40Z: 15,689 B, mode hybrid, 77 functions, 0
  periodic samples, 1 interpreted→native boundary call into compiled `usage`
  4,088 ns) is kept as `dev/n6/native-compile/receipts/xsh-adapter-help-profile.json`.
- **Static coverage from the package report and source (measured build
  facts, not time-weighted):** raw function coverage is 48/77 = 62.3%, but
  **0% of the per-datagram hot path is compiled**: every one of the 23
  interpreted `loop.xsh` procs is on the transport loop (`wait_event`,
  `wait_dispatch`, `drain_wg_nonblocking`, `drain_underlay_nonblocking`,
  `relay_io_nonblocking`, `relay_process_rx`, `handle_wg_datagram`,
  `handle_underlay_datagram`, `relay_queue_send`, `relay_flush_tx`,
  `relay_fail`, `relay_begin`, `relay_active`, `idle_slice_ms`, `dump_state`,
  `count_drop`, `count_oversized`, `mark_dirty`, `mono_ms`, `read_path_file`,
  `read_grant_file`, `read_private_file`, `atomic_write_private`). The
  top-level loop is interpreted as well. Compiled hot helpers (`is_timeout`,
  `positions_has`, `same_peer`, and looplib `encode_send`, `decode_stream`,
  `frame_decision`, `state_text`, `mode_text`, `parse_path_text`, `encode_bind`,
  `backoff_bound`) are called from interpreted loop procs, so each call
  crosses an interpreted→native boundary. Measured outcome (2027-01-01):
  the loop procs remain interpreted (97.8% of sampler samples unattributed),
  all 353 attributed samples are in the compiled helpers, and the compiled
  adapter is nevertheless **1.36× the interpreted adapter at relay
  saturation** (275.92 vs 203.49 Mbps) with −24.5% adapter CPU — the compiled
  helpers (`name_ok`, `encode_relay`, `decode_relay`, `decode_stream`,
  `encode_send`) replace enough per-frame interpreted work to matter, while
  the boundary still costs ~2.4–2.9 µs per call.
- **Weighting method:** the XSH sampler is compiled into every native-program
  (`XSH_NATIVE_PROFILE=<path>`, `XSH_NATIVE_PROFILE_MODE=hybrid`,
  `XSH_NATIVE_PROFILE_HZ` ≤ 10,000; SIGPROF sampling with frame-pointer
  unwinding plus per-function calls/allocation/cow/boundary counters).
  `dev/n6/native-compile/adapter-profile.xsh` aggregates per-device documents
  into a ranked per-function table and an `xsht-profile/1` sites document for
  `native-lex coverage --profile`. A traffic run needs only the env knob
  (`XNET_XSH_ADAPTER_PROFILE_DIR`, `XNET_XSH_ADAPTER_PROFILE_HZ`) and a
  graceful SIGTERM (wired into `measure.xsh`); it ran 2027-01-01 via a
  direct in-container `measure.xsh` invocation (the `run-host.xsh` driver
  does not forward the sampler env).
  `native-lex coverage` currently ranks with strict (non-hybrid) translate (41
  of 77 covered vs 48 hybrid), so a `--hybrid` mode is a tooling priority.
- **Profile-weighted blockers / top interpreter-boundary functions for XSH
  compiler priorities** (function-count weights, hot-path roles, not samples):
  1. **Captured mutable top-level variables** (`counters`, `session`,
     `live_path`, `dirty`, `stopping`, `relay_config`, `path_file_arg`,
     `idle_rounds`, `started_ns`, `underlay_sock`, `euid`) — blocks 11 of the 23
     loop procs directly and most of the rest; the single largest unlock.
  2. **Module handles as parameters/results** (`UdpSocket.recv_from`/`send_to`,
     `net.wait_any`, `TcpConnection.recv`/`send_some`/`send`/`tls_connect`,
     `net.connect`, `TcpListener.close`, `fs.open_root`/FsRoot) — blocks
     `drain_*`, `handle_*`, `relay_*`, `wait_event`, `atomic_write_private`.
  3. Remaining non-loop blockers: `assignment Mul to Int` (looplib
     `backoff_failed`, 1 fn), `a pipeline stage Map` (8 identity functions),
     `an error that leaves a function without a Result` (3), `method base64` /
     `base64_decode` (2), `ExprModuleCall[fs.open_root]`/FsRoot params (2).

### Measured (2027-01-01 release window; rebuilt optimized relay `527d28cc…`)

Saturation (4×1200 B×2000 ms, 5 repeats, median; receipts under
`dev/n6/goodput/receipts/xsh-adapter/{c-adapter,compiled-xsh-adapter}/`):

| Configuration | Adapter | Saturation Mbps | RTT p50/p95 µs | Adapter CPU ms/GiB | Relay CPU ms/GiB | Container ms/GiB | load1 before→after |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| relay-c control | C `829ad19a…` | **375.77** (365.4–380.0) | 166.4/413.0 | 3,066 | 20,425 | 103,694 | 6.74→6.86 (uncontended) |
| relay-xsh reference | interpreted `loop.xsh` | 203.49 (191.3–211.8) | 411.5/1,367.4 | 71,855 | 35,868 | 257,914 | 6.86→8.38 |
| relay-c control (compiled set) | C `829ad19a…` | 348.56 (335.5–361.4) | 197.1/649.5 | 3,252 | 21,920 | 109,663 | 7.50→11.10 |
| relay-xsh dual-optimized | **compiled `55aecd1e…`** | **275.92** (262.6–288.1) | 426.7/1,018.0 | **54,282** | **27,741** | 187,386 | 7.62→10.02 |

- **Compiled vs interpreted XSH adapter: 275.92 vs 203.49 Mbps = +35.6% (1.36×)**;
  adapter CPU 71,855 → 54,282 ms/GiB (−24.5%), relay CPU 35,868 → 27,741
  ms/GiB (−22.7%); RTT p50 412 → 427 µs, p95 1,367 → 1,018 µs.
- **73.4% of the C adapter control** at saturation (interpreted: 54.1%). The C
  control itself differs 7.3% between the two sets (host load: uncontended in
  the first, load1 7.5→11.1 in the second), so sub-10% differences are noise.
- Sustainable sweep (8 rates 50–250 Mbps, 5 repeats, `reduced=false`):
  `sweep-relay-c` ≥250 Mbps ≤1% in both sets; `sweep-relay-xsh` interpreted
  **200 Mbps** (250 → 9.787% loss, 225.81 delivered), compiled **≥250 Mbps**
  (250 → 0.587% loss, 248.94 delivered; ≤0.1% 200 Mbps 0.058%). The compiled
  adapter moves the relay-XSH sustainable ≤1% point to the top of the bracket,
  matching the C-adapter relay path. Per-point tables in
  `dev/n6/goodput/receipts/xsh-adapter/{c-adapter,compiled-xsh-adapter}/sweep/summary.md`.
- Idle PSS (Linux, 3 samples; receipts `dev/n6/native-compile/receipts/xsh-adapter-idle-*.txt`):
  compiled XSH adapter **35,405,824 B** (34,576 kB; VmHWM 37,616 kB) —
  **larger than interpreted 21,743,616 B (+62.8%)** and C 1,085,440 B; 6.75×
  the 5 MiB target (interpreted 4.15×). The static PIE image (63,421,800 B,
  30.2× the 2 MiB proposal) dominates.
- Not re-run in this window: direct paths with the compiled adapter
  (`direct-xsh`), netns `n6-adapter-xsh` with the compiled adapter, full
  rebuilt-relay n3 parity (separate receipt under
  `tests/netns/receipts/compiled-relay-rebuild/`).
- All stages except the first `c-adapter/relay-c` recorded
  `uncontended=false` (shared host; load1 before ≤8 in most); record the
  wrappers' `load1 before→after` with any reuse of these numbers.

### Traffic sampler profile (measured 2027-01-01; relay-xsh, compiled adapter)

- Run: `dev/n6/goodput/receipts/xsh-adapter/sampler/profile-receipt.json`
  (container, `XNET_PHASE=relay`, compiled adapter + sampler
  `XNET_XSH_ADAPTER_PROFILE_DIR=/scratch`, `_HZ=1000`): sink median 182.37
  Mbps under the sampler and host load 8.88→6.44 (a profiling run, not a
  throughput claim); relay forwarded 213,298 frames, backpressure 0.
  Documents `sampler/alpha.json` + `sampler/beta.json` → converted with
  `dev/n6/native-compile/adapter-profile.xsh` into
  `sampler/profile-table.txt` / `profile-table.json` / `profile-sites.json`.
- **Samples**: 16,384 captured (400 dropped) → **353 attributed (2.2%),
  16,031 unattributed (97.8%)**. All 353 attributed samples are in **compiled**
  functions (compiled share of attributed samples = 100%); the unattributed
  remainder is the interpreted loop (interpreter frames cannot be unwound into
  functions). Top attributed functions: `identity.name_ok` 163 samples
  (46.2%; 853,200 calls; 20.5 MB alloc), `wire.encode_relay` 72 (20.4%;
  213,300 calls; 618.6 MB alloc), `wire.decode_relay` 35 (9.9%; 213,300 calls;
  73.4 MB alloc), `looplib.decode_stream` 34 (9.6%; 217,740 calls; boundary
  525.9 ms), `looplib.encode_send` 16 (4.5%; 213,298 calls; boundary
  610.5 ms), `wire.relay_name_field/value/shape_ok/relay_kind` 7 each,
  `wire.relay_code` 4, `loop.positions_has` 1 (17,404 calls; boundary
  1.5 ms).
- **Boundary cost**: interpreted→compiled `encode_send` 213,298 calls /
  610.5 ms and `decode_stream` 217,740 calls / 525.9 ms — ≈1.14 s of the
  ~11.5 s run (~10%), ~2.4–2.9 µs per boundary call; `state_text` 36 calls /
  0.27 ms, `parse_endpoint_or_exit` 8 calls / 0.15 ms; native→interpreted
  `identity.bytes_text` 8 calls / 0.10 ms.
- **Profile-weighted native coverage**: raw function coverage is 48/77
  (62.3%), but by samples the interpreted loop still dominates (97.8%
  unattributed) and the compiled helpers on the path are a small attributed
  share (2.2%), reached through per-frame boundary calls. `encode_relay`
  allocates ~2.9 kB per call (618.6 MB over 213,300 calls).
- **XSH compiler priorities (from measured profile + static blockers)**:
  1. **Compile the loop procs**: captured mutable top-level variables
     (`counters`, `session`, `live_path`, `dirty`, `stopping`, `relay_config`,
     `path_file_arg`, `idle_rounds`, `started_ns`, `underlay_sock`, `euid`) —
     the single largest unlock (blocks 11 of 23 loop procs directly).
  2. **Module handles as parameters/results** (`UdpSocket.recv_from`/`send_to`,
     `net.wait_any`, `TcpConnection.recv`/`send_some`/`send`/`tls_connect`,
     `net.connect`, `TcpListener.close`, `fs.open_root`/FsRoot).
  3. **Boundary overhead**: interpreted→compiled calls cost ~2.4–2.9 µs each
     on the hot `encode_send`/`decode_stream` path (~10% of wall); inline or
     fuse compiled helpers into compiled callers once the callers compile.
  4. Allocation in `wire.encode_relay` (2.9 kB/call) and `identity.name_ok`
     (`name_ok` is 46% of attributed samples).
  5. `native-lex coverage --hybrid` so coverage output matches hybrid
     admission (still strict translate: 41/77 vs 48 hybrid).

### Requalification under XSH pin `release-07c42cdad` (rebuilt 2027-01-02, main `f7f2393`)

After the pin bump to `release-07c42cdad` (PR #62) the relay and XSH adapter
were rebuilt with the tag's native-lex (`fe309e30…`, kit run 53221253073;
receipt `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-f7f2393.txt`):
relay `7cbf6f23…` 65,870,944 B (**119/131** functions, M3: 114), adapter
`0a721944…` 64,593,344 B (**73/77** functions, M3: 48), C adapter `829ad19a…`
unchanged. Source digests are identical to `7154e6e`. Receipts under
`dev/n6/goodput/receipts/xsh-adapter-07c4/` (summary `summary.md`), idle PSS
`dev/n6/native-compile/receipts/xsh-adapter-idle-07c4-*.txt`, rebuilt-relay
n3 `tests/netns/receipts/compiled-relay-rebuild-07c4/`.

Saturation (same workload; load1 6.8–10.4, gate 8.0):

| Configuration | Adapter | Saturation Mbps | RTT p50/p95 µs | Adapter CPU ms/GiB | Relay CPU ms/GiB | load1 before→after |
| --- | --- | ---: | --- | ---: | ---: | --- |
| relay-c control (set 1) | C `829ad19a…` | **343.39** (336.5–354.0) | 217.8/352.2 | 3,181 | 22,132 | 7.77→10.36 |
| relay-xsh reference | interpreted `loop.xsh` | 183.55 (177.6–190.2) | 535.4/1,816.4 | 78,735 | 39,719 | 6.80→8.49 |
| relay-c control (set 2) | C `829ad19a…` | **383.73** (339.3–413.3) | 183.3/363.5 | 2,603 | 19,913 | 7.19→7.04 (uncontended) |
| relay-xsh dual-optimized | **compiled `0a721944…`** | **346.00** (341.1–385.8) | 374.8/1,579.7 | **41,370** | **21,699** | 7.04→9.20 |

- **Compiled vs interpreted XSH adapter: 346.00 vs 183.55 Mbps = +88.5%
  (1.885×)**; adapter CPU 78,735 → 41,370 ms/GiB (−47.5%), relay CPU 39,719 →
  21,699 ms/GiB (−45.4%); RTT p50 535 → 375 µs. Under the M3 compiler the
  paired numbers were 275.92 vs 203.49 Mbps (1.36×).
- **90.2% of the C control** in the same set (383.73 Mbps; the C control
  differed 11.7% between sets, so sub-15% differences are noise).
- Sweep: `sweep-relay-c` ≥250 Mbps ≤1% in both sets; `sweep-relay-xsh`
  interpreted **175 Mbps** (0.406%; 200 → 1.379%; 250 → 14.027%), ≤0.1% at 150;
  compiled **≥250 Mbps** (0.092% at 250; ≤0.1% 250; all points ≤0.092%).
- Idle PSS: compiled **29,450,240 B** (28.1 MiB; 5.62× the 5 MiB target, FAIL;
  M3 build 35,405,824 B), interpreted 22,274,048 B, C 1,094,656 B. Still
  larger than interpreted (+32.2%).
- **Traffic sampler profile** (relay-xsh, compiled adapter, 1 kHz; sink
  223.21 Mbps median under the sampler, load1 9.03→11.09; documents under
  `xsh-adapter-07c4/sampler/`): **attributed 15,364 of 16,384 (93.8%)** (was
  2.2%), 1,020 unattributed, 354 dropped; 73 of 77 functions compiled (4
  interpreted, ≈0 samples); compiled share of attributed 100%. Top functions:
  `wait_event` 66.36% (10,195 samples; 3,560 calls), `relay_flush_tx` 6.31%
  (377,107 calls; 1.62 GB alloc), `relay_process_rx` 5.65% (22,224 calls; 693
  MB), `drain_wg_nonblocking` 5.42% (458,873 calls; 42.36 GB alloc),
  `relay_io_nonblocking` 4.60% (459,345 calls; 33.97 GB), `drain_underlay_nonblocking`
  3.44% (458,832 calls; 31.26 GB), `identity.name_ok` 1.85% (1,088,584 calls),
  `handle_wg_datagram` 1.50%, `relay_queue_send` 1.39%, `is_timeout` 1.18%
  (1,373,015 calls; 972 MB), `wire.encode_relay` 0.46% (272,146 calls; 476
  MB), `wire.decode_relay` 0.32%. Boundary sites: 1,621,872 calls / 40.1 s
  recorded, dominated by `wait_dispatch` 3,560 calls / 22.88 s (the native
  event wait, 6.4 ms/call) and the three per-frame `drain_*` sites (each
  458,832 calls; 7.43 / 6.57 / 2.41 s = 16.2 / 14.3 / 5.3 µs per call,
  including the socket work); `dump_state` 36 calls / 0.57 s; `mono_ms`
  238,190 calls / 0.23 s. **Remaining cost after the recursive compiler: per-
  datagram allocation in the drain/flush path (≈108 GB total over the run)
  and the drain-site boundary time — allocation reuse and inline/fused
  boundaries are the next compiler asks.**

## Caveats

- Development builds, not release artifacts: static PIE, not stripped,
  interpreter paths retained; no reproducibility or provenance claim.
- One shared host (threadripper) with other lanes; wrapper load1, `quiet` and
  `uncontended` are recorded per stage and in the summary's wrapper index;
  the per-stage exceptions (`uncontended=false` where another lane spiked the
  load after/during a stage, e.g. sweep-relay-xsh for interpreted and
  optimized) are recorded rather than hidden.
- The `xnet-netns:alpine3.25-n3` tag was rebuilt by another lane mid-session
  (image id `a3314604…` → `58b01ad7…`; same unchanged `tests/netns/Dockerfile`
  at 3ed976e with pinned alpine/apk versions; only image build timestamps
  differ). Interpreted and optimized receipts use `58b01ad7…` (re-run in a
  quiet window); debug receipts are from the earlier `a3314604…` build. A
  debug re-run on the new image was attempted at 21:16–21:19Z but other-lane
  load rose to 11–13 after the first two stages; those stages were discarded
  and the earlier debug set kept. Each stage's image id is in the summary's
  wrapper index and every wrapper/JSON receipt.
- Daemon-side execution efficiency (CPU per tick, probe RTT, n3-daemon sync
  time) is not measured: no netns daemon substitution knob exists yet; the
  daemon results here are functional parity (PASS) and idle PSS.
- In the 2026-12-31 baseline the adapters were interpreted (XSH loop) or
  native C, so its relay-xsh numbers were bounded by the interpreted XSH
  adapter; the 2027-01-01 "Measured" section above adds the compiled XSH
  adapter (dual-optimized) configuration. Binaries rebuilt for that window
  differ slightly from the earlier build (`527d28cc…` / `55aecd1e…` vs
  `98c85743…` / `528876f0…`; same closures, package outdir path differs).
- Sweep rates 50–250 Mbps bracket the relay knee; the C/XSH relay saturation
  goodput is measured separately.
- Stage load caveats: interpreted sweep-relay-xsh ran at load1 3.72→11.68
  (other-lane load spike mid-run; rates 125–175 affected, so its delivered
  knee is a lower bound — the earlier contended pass measured ≤1% at 175 Mbps
  and knee 125 Mbps); optimized sweep-relay-xsh ran at 5.36→9.9 with a spike
  near the end (one 125 Mbps repeat lost 26.3%); debug stages ran at load1
  6.7–7.2 before with after 9.9–11.5 on the earlier image.
- No gate claim: `N6-B-UNIT-005` is a measurement-only baseline;
  `N6-B-UNIT-002`/`N6-B-UNIT-004` gates and `N6-E-BENCH-002` remain as
  recorded.

## What remains

- Closure specialization (XSH-733 steps 4–5) for the ≤ 2 MiB size and ≤ 5 MiB
  idle-PSS gates; `N6-B-UNIT-002` and `N6-B-UNIT-004` stay open.
- XSH-729 (Crabc-linked `no_std` closure TLS) and release provenance for any
  shipped binary.
- Optional netns daemon substitution (`XNET_DAEMON_BIN` / daemon-launch
  helper) for daemon CPU-per-tick, probe-RTT and n3-daemon sync time, and a
  quiet-host rerun when threadripper is uncontended.
