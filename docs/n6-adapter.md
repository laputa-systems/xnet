# N6 adapter convergence: XSH adapter transport loop (`N6-B-UNIT-003`)

Status: the XSH adapter transport loop is implemented (`src/adapter/loop.xsh` +
`src/adapter/looplib.xsh`), selectable in the node daemon and agent CLI with
`AgentConfig.adapter_mode: "xsh"`, and passes unit/integration tests plus the
`n6-adapter-xsh` netns section in the pinned Alpine container on threadripper
(receipt `dev/n6/adapter/receipts/n6-adapter-xsh-pinned.txt`, 7 PASS) with
readiness on XSH-728 `net.wait_any`. `native/adapter/` is **not** deleted and
the native `xnet-adapter` stays the default: the C/OpenSSL adapter is retired
(milestone A3) only after the XSH path meets the bar (relay at ≥95% of the C
adapter, direct at ≥95% of kernel WireGuard, no unacceptable latency or CPU) or
native compilation lands — A3 was deferred by the 2026-12-29 decision below.
The measured parity numbers are in [Parity benches](#parity-benches).

Status by milestone (`docs/n5-n6-plan.md` §5.4): **A0** done; **A1** done (the
temporary `wait_event` fallback on `release-34d13701…`, then swapped to XSH-728
`net.wait_any`); **A2** in progress — the loop uses `net.wait_any` and the pin
now carries it: `release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb`
(2027-01-02, commit `07c42cdad`, 168 commits after M3 `9dd90cb10` = 39
after `8303f25fb`, which is 329 commits after XSH master `82c0f8037` =
XSH-733 3a+3b+3c+3d; includes M3's `darwin.hv`, the verified
executable-byte cache and Darwin test fix, plus XSH-777 recursive
native-lex, residual frames, XSH-784 stream facts and xsht impact phases) is
pinned; the
`n6-adapter-xsh` netns section (7 PASS), check/test (204 files clean, 432
passed) and the relay/direct/matched-MTU benches were measured under the
previous pinned `release-74558946` pair (below), and the suite re-checks clean
under the new pair (`dev/check-runtime.xsh`/`dev/check-lock.xsh` pass, `xsht
check .` 236 files clean, `xsht test` 458 passed / 3 failed / 1 skipped — the repository grew since; the three failures are pre-existing on main under the previous pin on this host);
**A3** unblocked-but-deferred pending native
compilation (CoS decision 2026-12-29 13:18Z, below; `native/adapter/` stays the
default); **A4** blocked on XSH-729 (unmeasured).

The owner/captain direction for this lane (2026-12-29): land the fallback first
and do not hold the branch for `net.wait_any`; when an XSH release carrying
XSH-728 is pinned, switch `wait_event` (the one readiness helper) to
`net.wait_any` and re-measure. That swap is done and the pin landed:
`release-7455894643bc47e87b0b9a108772652d0dbc5203` (published 12:09:46Z,
carries `1ecebe825`; the earlier-planned `release-554579b72` never got a tag)
landed in `sources.lock.json` and the script defaults (the pin then moved to
`release-72cf45b24…` on 2026-12-30, to `release-8303f25fb…` on 2027-01-01
`release-9dd90cb10…` (M3) on 2027-01-01 and to `release-07c42cdad…` on
2027-01-02, which contain it). Measurements below
are under the pinned pair (the earlier `1ecebe825` local-build row stays for
history). The interpreted CPU per MiB (≈20–55× the C
adapter) is expected and recorded as the case for native compilation
(`N6-B-UNIT-002`).

## Hybrid-compiled XSH adapter (`XNET_XSH_ADAPTER_BIN`, `N6-B-UNIT-006`)

The XSH adapter loop can run as a hybrid-compiled native executable (XSH 3765de693
`native-lex package --hybrid src/adapter/loop.xsh` + `cargo build --release
--features native-lex --bin native-program`) instead of the interpreter. It is
selected per process environment, **only with `adapter_mode: "xsh"`**:

- `XNET_XSH_ADAPTER_BIN=<absolute executable>`: validated by
  `lib.validate_mounted_executable` (absolute, no dot components, regular,
  executable, not group/world writable; owner may differ so a read-only mount
  works). When set, `agentlib.adapter_command` launches
  `<binary> xnet-adapter --wg-bind …` with the same plan tokens as the
  interpreted path, so the daemon's `lib.adapter_processes` token matcher and
  `loop.xsh`'s `args[0] == "xnet-adapter"` skip both keep working; `sync` and
  `status` validate the variable. Unset (or empty) is byte-identical to before:
  `runtime script tokens…`. `apply.adapter_launch` returns the `AdapterLaunch`
  program and argv; `apply.adapter_is_xsh` is unchanged.
- `XNET_XSH_ADAPTER_PROFILE_DIR=<absolute directory>` (optional, compiled
  adapter only): the agent passes `XSH_NATIVE_PROFILE=<dir>/<device>.json`,
  `XSH_NATIVE_PROFILE_MODE=hybrid` and optional `XNET_XSH_ADAPTER_PROFILE_HZ`
  to the child, so the in-binary XSH sampler writes one
  `xsht-native-profile/1` document per adapter on graceful exit.
- Harness: `dev/n6/goodput/measure.xsh` (`--check` validates the env, records
  `xsh_adapter_bin`/`xsh_adapter_sha256` in the receipt environment, matches
  compiled adapters by their `xnet-adapter ` cmdline in `/proc`, stops profiled
  adapters with SIGTERM so the sampler document is written) and
  `dev/n6/goodput/run-host.xsh --adapter-bin HOST_PATH` (env
  `XNET_XSH_ADAPTER_BIN` on the host; stages the binary to
  `<stage>/adapter-bin`, verifies and records its sha256 in the wrapper as
  `xsh_adapter_bin`/`xsh_adapter_sha256`, mounts it read-only at
  `/xnet-adapter-xsh`, sets `XNET_XSH_ADAPTER_BIN=/xnet-adapter-xsh` for
  `adapter_mode=xsh` stages only; C stages stay on the C adapter).
  `dev/n6/native-compile/adapter-profile.xsh` converts sampler documents into
  a ranked per-function table and an `xsht-profile/1` sites document for
  `native-lex coverage --profile`.
- Built artifact: package compiled 48 of 77 functions, 2 boundary sites in 2
  functions (`dev/n6/native-compile/receipts/xsh-adapter-hybrid.txt`, built
  2026-12-31T23:38:20Z from xnet `d21efec3`, XSH `3765de693`, sha256
  `528876f0…`, 63,421,800 B). All 23 loop transport procs are interpreted
  (captured top-level variables and module handles as parameters), so the
  compiled share of the per-datagram hot path is 0% by construction.
- **Measured 2027-01-01 (release window; rebuilt at main `7154e6e`/XSH M3 pin:
  adapter `55aecd1e…` 63,421,800 B, optimized relay `527d28cc…`
  65,226,856 B; receipt `compiled-relay-adapter-rebuild-7154e6e.txt`, summary
  `dev/n6/goodput/receipts/xsh-adapter/summary.md`):**
  - relay-xsh saturation with the compiled adapter: **275.92 Mbps** (262.6–288.1)
    vs **203.49 Mbps** interpreted (+35.6% / 1.36×) and 375.77 Mbps C adapter
    control (73.4% of C; interpreted 54.1%); adapter CPU 54,282 vs 71,855
    ms/GiB (−24.5%); relay CPU 27,741 vs 35,868 ms/GiB (−22.7%); RTT p50/p95
    426.7/1,018.0 µs vs 411.5/1,367.4;
  - sustainable sweep 50–250 Mbps: `sweep-relay-xsh` ≤1% **200 → ≥250 Mbps**
    (250 Mbps point: 0.587% loss vs 9.787% interpreted; ≤0.1% 200 Mbps
    0.058%), matching the C-adapter relay path (≥250 Mbps); sweep-relay-c
    ≥250 Mbps in both sets;
  - idle PSS: compiled **35,405,824 B** vs interpreted 21,743,616 B (+62.8%:
    the 63.4 MB static PIE image dominates) vs C 1,085,440 B — 6.75× the
    5 MiB target;
  - traffic sampler (1 kHz): 353 attributed samples (2.2% of 16,384), **all in
    compiled functions** (`identity.name_ok` 46.2%, `wire.encode_relay` 20.4%
    with 618.6 MB alloc, `wire.decode_relay` 9.9%, `looplib.decode_stream`
    9.6%, `looplib.encode_send` 4.5%); 97.8% unattributed (interpreted loop);
    interpreted→compiled boundary `encode_send` 610.5 ms + `decode_stream`
    525.9 ms over ~11.5 s (~10%, 2.4–2.9 µs/call).
  - Not re-run: `direct-xsh` with the compiled adapter, netns `n6-adapter-xsh`
    with the knob. Deferred A3 decision below is unchanged (the C adapter
    stays the default; the compiled XSH adapter still trails C at saturation
    and uses more idle PSS than the interpreted loop).
  - **Re-qualified 2027-01-02 under XSH pin `release-07c42cdad` (main
    `f7f2393`)** — rebuilt with the tag's native-lex (`fe309e30…`): adapter
    `0a721944…` 64,593,344 B (**73 of 77** functions compiled; M3: 48/77),
    relay `7cbf6f23…` 65,870,944 B (119/131); receipt
    `compiled-relay-adapter-rebuild-f7f2393.txt`, summary
    `dev/n6/goodput/receipts/xsh-adapter-07c4/summary.md`:
    - saturation: **346.00 Mbps** compiled (341.1–385.8) vs 183.55 Mbps
      interpreted (+88.5% / 1.885×), C control 343.39 (set 1) / 383.73 (set 2)
      → **90.2% of C**; adapter CPU 41,370 vs 78,735 ms/GiB (−47.5%), relay CPU
      21,699 vs 39,719 ms/GiB; RTT p50/p95 374.8/1,579.7 vs 535.4/1,816.4 µs;
    - sweep: compiled relay-xsh **≥250 Mbps** ≤1% (0.092% at 250; ≤0.1% 250),
      interpreted 175 Mbps (0.406%; 200 → 1.379%; 250 → 14.027%); relay-c
      ≥250 Mbps both sets;
    - idle PSS: compiled **29,450,240 B** (28.1 MiB; 5.62× the 5 MiB target,
      FAIL) vs interpreted 22,274,048 B vs C 1,094,656 B
      (`dev/n6/native-compile/receipts/xsh-adapter-idle-07c4-*.txt`);
    - traffic sampler (1 kHz): **15,364 of 16,384 attributed (93.8%)** (was
      2.2%), 73/77 compiled, compiled share of attributed 100%; `wait_event`
      66.36% (3,560 calls), `relay_flush_tx` 6.31% (377,107 calls, 1.62 GB
      alloc), `relay_process_rx` 5.65%, `drain_wg_nonblocking` 5.42% (42.4 GB
      alloc), `relay_io_nonblocking` 4.60% (34.0 GB), `drain_underlay_nonblocking`
      3.44% (31.3 GB); boundary sites 1.62M calls / 40.1 s (dominated by
      `wait_dispatch` 22.88 s over 3,560 calls and the three drain sites at
      16.2/14.3/5.3 µs per call);
    - rebuilt-relay n3 parity receipts `tests/netns/receipts/compiled-relay-rebuild-07c4/`.

## Decision (2026-12-29): A3 deferred

Owner/CoS decision relayed 2026-12-29 13:18Z ([owner-decisions.md](owner-decisions.md)):
**do NOT retire the C adapter yet**. The XSH loop is functionally at parity and
passes the gates — relay 169.40 Mbps = 98.4% of C / 98.6% of DERP, matched-MTU
98.5% of DERP, direct 100.14%/99.44% of kernel WireGuard, netns 7/7 (these
parity numbers are generator-limited: the interpreted probe paces at ~170 Mbps
offered, so they do not establish saturation capacity; the compiled-generator
re-measurement in [n6-goodput.md](n6-goodput.md) gives C direct 81.0% of
kernel WireGuard, XSH direct 12.0%, XSH relay 92.3% of C) — but it
runs interpreted at ~57× the C adapter's CPU per MiB; retiring now would swap a
fast datapath for a CPU-heavy one while native compilation is pending. A3 is
**unblocked-but-deferred pending native compilation** (`N6-B-UNIT-002` /
XSH-733 M0 / XSH-737 record-construction + closure specialization).
`native/adapter` stays the default (`adapter_mode` absent or `"c"`). Recorded
tradeoff for the owner: ledger −20,398,240 B Linux closure (≈ −20.4 MB,
closure 52.28 MB → ~31.9 MB interpreted) vs CPU 49.8/49.0 ms/MiB XSH vs
2.19/1.75 ms/MiB C (relay), direct 73/72 vs 1.27/1.26 ms/MiB (≈57×). A4 stays
blocked on XSH-729.

## What the XSH loop does

`src/adapter/loop.xsh` is one single-threaded event loop per mesh peer with the
same CLI, files and counters as `native/adapter/adapter.c`:

```text
xsh src/adapter/loop.xsh xnet-adapter --wg-bind HOST:PORT --wg-upstream HOST:PORT
  --underlay-bind HOST:PORT [--underlay-peer HOST:PORT] --state PATH
  [--peer-device NAME --relay HOST:PORT --relay-ca PEM --relay-name NAME
   --relay-device NAME --grant-file PATH] [--mode direct|relay] [--path-file PATH]
```

| Contract | Native `xnet-adapter` | XSH loop |
| --- | --- | --- |
| Direct path | two UDP sockets bound at `--wg-bind`/`--underlay-bind`, opaque datagrams forwarded between `--wg-upstream` and the path peer with source checks; `mode=none` drops both directions | same, `net.udp_bind`/`recv_from`/`send_to`, same source checks and counters |
| Relay path | nonblocking TLS client to `--relay` with pinned CA file and server name, grant file re-read per handshake, `Bind`/`BindAck`/`Send`/`Deliver`/`Keepalive`/`Rejected` | same frames through `contracts.wire` (`encode_relay`/`decode_relay`, streaming decode around the four-byte length prefix); a bound `Rejected` is an advisory drop, a pre-bind `Rejected` is fatal; reconnect 200 ms doubling to 2000 ms, reset on `BindAck` |
| Path file | owner-only regular file, `mode=direct|relay|none` and `peer=host:port` tokens, 200 ms poll; an existing relay session stays open when the mode leaves `relay` | same tokens and ownership checks, 100 ms poll |
| Grant file | owner-only regular 1..1024 bytes, re-read on every reconnect; startup check exits 2 | same checks; same startup failure |
| State file | atomic 0600 write (`<state>.tmp.<pid>.<n>` rename); keys `from_wg_pkts/bytes`, `from_underlay_pkts/bytes`, `drops`, `oversized`, `relay_connects`, `relay_errors`, `relay_frames_tx/rx`, `mode`, `peer`; initial write, dirty writes at most every 5 s, immediate write on relay `BindAck` and relay failure, HUP dump, exit write | same keys in the same order, atomic `fs.write_atomic` 0600, same cadence (initial, 5 s dirty, immediate relay `BindAck`/failure, HUP, exit) |
| Signals | TERM/INT stop cleanly on the next poll, HUP dumps state | `unix.signal_setup(["INT","TERM","HUP"])`; TERM/INT stop, HUP dumps; caught between short slices |
| Tx semantics | one pending `Send` frame at a time: while a `Send` is not fully accepted, new WireGuard datagrams are dropped (`drops++`); `from_wg_*` advances when the frame is flushed | same single pending frame; `send_some` nonblocking, counters advance when the frame is fully taken; `drops++` on failure |
| Relay timeouts | 5 s connect/handshake/bind deadline | bind deadline 5 s; `net.connect` and `tls_connect` bounded at 1.5 s each because they are blocking calls (see [Readiness](#readiness-and-xsh-728)) |

`src/adapter/looplib.xsh` holds the pure pieces: endpoint parsing/formatting,
path token mapping, state text, retry backoff, streaming frame decode over
`contracts.wire` and the per-frame decision table (which kinds count drops,
`relay_frames_rx` or fail the session in each relay phase).

Deliberate differences from the native adapter:

- path-file poll is 100 ms instead of 200 ms;
- `net.udp_bind` cannot set `SO_RCVBUF`/`SO_SNDBUF` (the native adapter sets
  4 MiB; the pinned runtime leaves the kernel default), so a burst larger than
  the socket buffer can drop before the loop reads it;
- relay connect and TLS handshake are blocking calls in the pinned runtime, so
  during a reconnect attempt the loop cannot service UDP sockets or signals for
  up to 1.5 s + 1.5 s.

## Readiness and XSH-728

The loop's only readiness helper is
`wait_event(slice_ms) -> ReadyEvent(wg_ready, underlay_ready, tls_readable,
tls_writable)` in `src/adapter/loop.xsh`. It calls XSH-728 `net.wait_any`
(merged in XSH master `1ecebe82515a8f483e75d4bdb7fb4f747d8c51d9`, PR #1804; in
the pinned `release-74558946`):

```text
net.wait_any(
  udp: [wg_sock, underlay_sock],
  tls_readable: [conn],
  tls_writable: [conn when a relay Send frame is pending],
  timeout: time.millis(slice_ms),
)
```

Positions index back into the lists passed: `0`/`1` of `udp_readable` are the
wg and underlay sockets, and `0` of `readable`/`writable` is the relay TLS
connection. On readiness the loop drains each reported UDP socket with
`recv_from(timeout: 0ms)` until a timeout (`drain_wg_nonblocking` /
`drain_underlay_nonblocking`), runs the existing TLS receive path for `readable`,
and flushes the pending Send frame for `writable`. A timeout returns empty
lists. `Err(NetError.Io)` (closed or foreign handle) stops the loop and exits
cleanly.

`tls_writable` is passed only while a relay Send frame is pending:
`net.wait_any` reports a writable TCP socket immediately, so including it on
every wait would spin; TLS records left queued by `send_some` are flushed by
`wait_any` itself for any connection in `tls_readable`. The idle slice (1, 2, 4,
8 ms as `idle_rounds` grows) remains only as the wait timeout so path-file
(100 ms), state-write (5 s), relay bind-deadline (5 s) and captured-signal
checks keep running.

The preference heuristic, channel alternation and 1 ms slice are gone. A short
bounded nonblocking drain spin (`SPIN_BUDGET_US = 1200`) remains after activity
(`idle_rounds == 1`): with only blocking `wait_any`, a paced 2000-datagram burst
pays a poll wake per datagram and leaves a 10–30 ms delivery tail on
threadripper (same-window interleaved runs under co-tenant load: sink 122 Mbps
without the spin vs 138 Mbps with it, and RTT p50 637–650 vs 562–626 µs); idle
still blocks in `wait_any`.

History: the fallback used before XSH-728 was available drained UDP/TLS
nonblockingly, hot-spun 1.2 ms after a single event and then blocked on one
preferred channel for a 1–8 ms slice. It measured relay RTT p50 461.3 µs,
CPU 51.14/52.01 ms/MiB and sink 164.42 Mbps (96.1% of C) on threadripper. The
exact XSH-728 shape the loop was written for was confirmed by the XSH captain
2026-12-29T03:59Z and shipped as:

```text
net.wait_any(
  udp: List[UdpSocket],
  udp_writable: List[UdpSocket] = [],
  tls_readable: List[TcpConnection] = [],
  tls_writable: List[TcpConnection] = [],
  listeners: List[TcpListener] = [],
  files: List[FsFile] = [],
  timeout: Duration = wait-until-ready,
) -> Result[{
  files: List[Int], listeners: List[Int], readable: List[Int],
  udp_readable: List[Int], udp_writable: List[Int], writable: List[Int],
}, NetError]
```

`udp` is the one required list; indices position back into the passed lists;
timeout returns `Ok` with empty lists, `Duration.ZERO` is one nonblocking poll,
and closed/foreign handles return `Err(NetError.Io)`.

Further XSH gaps this loop surfaced (for XSH-728 and XSH-729):

1. `net.wait_any` — **done and pinned** in XSH master `1ecebe825` (XSH-728, PR
   #1804), released in the pinned `release-7455894643bc47e87b0b9a108772652d0dbc5203`
   (the earlier-planned `release-554579b72` never got a tag).
2. Nonblocking connect/handshake: `net.connect` and `TcpConnection.tls_connect`
   are blocking deadline loops; the adapter cannot keep UDP forwarding alive
   during a relay reconnect. A nonblocking state (or readiness on a connecting
   connection) would remove the 1.5 s stalls and the signal-response bound.
3. Socket buffers: `net.udp_bind(..., recv_buffer: Int, send_buffer: Int)` (or a
   documented runtime default) so the adapter can match the native 4 MiB
   buffers.
4. `TcpConnection.recv` allocates `vec![0; max_bytes]` per call; a reused buffer
   or `recv_into` would cut per-frame allocations in the relay receive loop.
5. A `flush()`/`wants_write` accessor on `TcpConnection` would let the loop poll
   writability only when TLS records are actually queued.
6. XSH-729: the TLS client stack inside a Crabc-linked `no_std` closure remains
   unmeasured; the 49.86 MiB interpreted closure only becomes ≤ 2 MiB through
   native compilation.

## Parity benches

All numbers on threadripper (32 vCPU, Alpine 3.25 container
`xnet-netns:alpine3.25-n3`, XSH x86_64), receipts in `dev/n6/adapter/receipts/`.
`qualification_claim=false`: these are lab measurements on one host, not a
qualification claim. The pinned rows (`*-pinned`) are under
`release-7455894643bc47e87b0b9a108772652d0dbc5203` (xsh sha256 `59f9f345…`,
xsht `bb4d5744…`); the C and stage-1 XSH rows used pinned XSH release
`34d13701…`; the `wait-any` row used a local release build of XSH master
`1ecebe825` (xsh sha256 `559c4e22…`, xsht `b4740736…`) because no published
release carried `net.wait_any` at measurement time.

> **Generator-limited annotation (owner review `82dd243e`, 2026-12-29).**
> Every number in this section was produced with the interpreted
> `tests/netns/net_bench` probe, whose `blast` sleeps 1 ms every 20 packets and
> therefore paces every run at ~170 Mbps offered — including unmodified kernel
> WireGuard. These are matched-offered-rate comparisons at the probe's ceiling,
> not datapath saturation. The compiled-generator re-measurement
> (`dev/n6/goodput/receipts/`, [n6-goodput.md](n6-goodput.md)) measures
> saturation: kernel WireGuard 4.79–5.33 Gbps; xnet direct C adapter
> 3.88 Gbps = **81.0%** of kernel WireGuard; xnet direct XSH adapter
> 637 Mbps = **12.0%**; xnet relay C 146.5 Mbps; xnet relay XSH 135.2 Mbps =
> **92.3%** of C (relay bounded by the interpreted relay server process).
> Under saturation the ≥95% direct and relay parity claims below do **not**
> hold. The earlier receipts stay as historical paced measurements.

### Relay path (`tests/netns/n3-bench`, pinned `xnet-netns:alpine3.25-n3`)

| Run | Receipt | RTT p50 (µs) | RTT p95 (µs) | Blast offered (Mbps) | Sink (Mbps) | Sink / 2000 | Adapter CPU (ms/MiB, α/β) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C adapter | `n3-bench-c.md` (source `d910aac`, commit `718b409`) | 289.5 | 880.4 | 168.79 | 171.14 | 2000/2000 | 2.62 / 1.31 |
| XSH adapter, fallback | `n3-bench-xsh.md` (commit `63513c6`) | 461.3 | 1051.7 | 166.57 | 164.42 | 2000/2000 | 51.14 / 52.01 |
| XSH adapter, `net.wait_any` | `n3-bench-xsh-wait-any.md` (commit `2bd28a1`, XSH `1ecebe825`) | 620.5 | 1274.0 | 166.23 | 139.75 | 2000/2000 | 50.26 / 54.20 |
| C adapter (pinned) | `n3-bench-c-pinned.md` (image `17ab00c1…`, load 2.89/3.10/6.18) | 361.3 | 725.8 | 169.57 | 172.20 | 2000/2000 | 2.19 / 1.75 |
| XSH adapter, `net.wait_any` (pinned) | `n3-bench-xsh-pinned.md` (commit `a6d821e`, image `645de493…`, load 1.17/2.89/6.23) | 408.5 | 621.3 | 169.09 | 169.40 | 2000/2000 | 49.83 / 48.95 |

- Pinned-pair quiet-window relay: XSH sink **169.40 Mbps vs C 172.20 Mbps in
  the same window = 98.4% of C** (the ≥95% gate of C is 163.59 Mbps) and 98.6%
  of the recorded DERP 171.81 Mbps (the ≥95% DERP gate is 163.22 Mbps): above
  the gate. Zero drops, `relay_errors=0`, one bind, `backpressure=0`, 3004
  forwarded frames in both runs. RTT p50 408.5 µs vs 361.3 µs for C; CPU
  49.83/48.95 ms/MiB vs 2.19/1.75 (≈23×). **Generator-limited**: at ~170 Mbps
  offered both adapters were below the probe ceiling; compiled-generator
  saturation gives C relay 146.5 Mbps and XSH relay 135.2 Mbps = 92.3% of C
  (`dev/n6/goodput/receipts/`, [n6-goodput.md](n6-goodput.md)). Run-to-run spread on this host is
  real: four pinned XSH samples ranged 161.96–170.19 Mbps (the lowest at load
  4.15/5.37/7.87, the quiet-window pair above at load 1.17/2.89/6.23) and
  three C samples ranged 154.54–172.33 Mbps (one 154.54 sink-tail outlier at
  load 1.36); single-run differences under ~5% are host noise. The matched-MTU
  session's same-session XSH comparison measured 169.23 Mbps (below),
  consistent with the quiet pair.

- The stage-1 fallback relay sink was 164.42 Mbps = **96.1% of the C adapter's
  171.14 Mbps** in the same container class and 95.8% of the then-recorded
  DERP 171.65 Mbps; the pinned-pair 98.4% above supersedes it. Zero drops,
  `relay_errors=0`, one bind, `backpressure=0` in every run; frame counts match
  exactly (3004 forwarded frames).
- RTT p50 408.5 µs (pinned XSH) vs 361.3 µs (pinned C) and 461.3 µs
  (stage-1 fallback) vs 289.5 µs (older C): the interpreter loop adds latency
  the C `poll()` loop does not pay.
- CPU per MiB is 49.8–54.2 ms/MiB vs 1.3–2.6 ms/MiB (≈20–40×): the interpreted
  loop cost per frame, matching the earlier XSH relay-server finding that the
  interpreter costs multiples of C per MiB. The CPU line is the sum of
  `/proc/<pid>/task/*/schedstat` over the blast window (2.288 MiB payload).
- The earlier `wait_any` row (139.75 Mbps) ran while co-tenant lanes on
  threadripper kept 4+ cores at 100% (load 4.71/6.97/11.77); interleaved
  same-window runs under that load gave 157.5 vs 153.5 and 151.5 vs 138.6 Mbps
  sink with identical CPU, while the loop without its active-drain spin fell to
  122 Mbps with a 156–157 ms delivery tail. That row was host-load-bound and is
  superseded by the pinned quiet-window reruns above.

### Direct path (`dev/n5/closure/direct-throughput.sh`)

Re-measured under the pinned pair on a quiet window (`uncontended=true` on both
runs: XSH load1 2.69 before / 2.12 after; C 1.73 / 1.32 against the 8.00 gate),
same pinned container (`xnet-netns:alpine3.25-n3`, image `0205a063…`), veth
bridge MTU 1420, kernel WireGuard inside the container, 3 repeats per
workload, 2.288 MiB payload per 1200x2000 blast and 22.88 MiB per
1200x20000 blast. `qualification_claim=false`.

| Run | Receipt | 1200x2000 sink (Mbps) | 1200x20000 sink (Mbps) | vs kernel WG | RTT p50 (µs) | CPU α/β (ms/MiB) |
| --- | --- | --- | --- | --- | --- | --- |
| C adapter | `direct-throughput-c.txt` (commit `f83cca8`) | 169.25 (baseline 158.72) | 168.88 (baseline 158.03) | 106.63% / 106.87% | 118.6 (baseline 315.3; xnet p95 337.3) | 1.68 / 1.60 |
| XSH adapter | `direct-throughput-xsh.txt` (commit `fc051e2`, image `e9ab4f60…`) | 168.38 (baseline 168.90) | 166.55 (baseline 166.59) | 99.69% / 99.98% | 215.4 (baseline 117.9; xnet p95 672.5) | 80.69 / 80.09 |
| C adapter (pinned) | `direct-throughput-c-pinned.txt` (commit `a6d821e`, image `0205a063…`, load 1.73→1.32) | 172.89 (baseline 171.55) | 171.42 (baseline 171.62) | 100.78% / 99.88% | 61.3 (baseline 50.3; xnet p95 101.6) | 1.27 / 1.26 |
| XSH adapter (pinned) | `direct-throughput-xsh-pinned.txt` (commit `a6d821e`, image `0205a063…`, load 2.69→2.12) | 171.81 (baseline 171.56) | 169.01 (baseline 169.95) | 100.14% / 99.44% | 109.7 (baseline 44.3; xnet p95 342.7) | 73.09 / 72.45 |

The earlier rows were measured `uncontended=false` (load1 6.45→13.05 for C,
15.50→12.32 for XSH); each run compares against its own same-run baseline. The
pinned XSH adapter passes the ≥95% direct-throughput gate at **100.14%**
(1200x2000) and **99.44%** (1200x20000) of kernel WireGuard **in this paced
(~170 Mbps offered) probe condition** — the compiled-generator saturation
re-measurement gives XSH direct 637 Mbps = 12.0% of kernel WireGuard and C
direct 3.88 Gbps = 81.0% ([n6-goodput.md](n6-goodput.md)), so the ≥95% gate
does not hold at saturation — with RTT p50
109.7 µs vs 44.3 µs baseline (+65.4 µs; p95 342.7 vs 82.0) and CPU
73.09/72.45 ms/MiB vs 1.27/1.26 for the C adapter (≈57×, the interpreter cost
per datagram). One 1200x20000 XSH repeat delivered 19857/20000 packets (0.7%
loss — the recorded default socket-buffer limit: `net.udp_bind` cannot set
buffers); the other repeats and all C repeats delivered every packet, and
drops stayed 0 in the adapter state (`xnet-adapter-state-alpha-post`
`drops=0`, `from_wg_pkts=67504`). The earlier C-direct pinned figure
(100.78%/99.88%) is generator-limited the same way; at saturation the C
adapter delivers 81.0% of kernel WireGuard and XSH delivers 12.0%
([n6-goodput.md](n6-goodput.md)).

### Matched-MTU relay (`dev/n5/bench/run.sh --only matched-mtu`)

Measured 2026-12-29 13:09–13:11Z with the pinned pair, receipts
`dev/bench/receipts/n6-adapter-xsh-mtu-matched.{md,json}` (copy
`dev/n6/adapter/receipts/n6-adapter-xsh-mtu-matched.md`), queue probe
`dev/n5/bench/receipts/n6-adapter-xsh-mtu-matched-relay-queue-probe.txt`. Both
legs ran inside the pinned container on quiet threadripper (Tailscale leg host
load 0.90/3.11/6.45; xnet comparison leg 1.14/3.77/6.93). Both legs ran
in-container on quiet threadripper and the XSH run passed the ≥95% DERP gate
(169.23 vs DERP 171.81 Mbps = 98.5%). The outer `dev/n5/bench/run.sh` summary
says `status=contended` only because its sentry orchestrator host's load1 was
14.13 after the run (3.05 before) against the 4.50 sentry gate (co-tenant lanes
on sentry; `--allow-contended` was not used); the measured hosts themselves
were quiet. An uncontended outer receipt can be re-run when sentry load1 ≤ 4.5
(`uptime`) with the command below; sentry load1 was 20.68 at 2026-12-29 13:20Z
so the outer receipt stays contended-caveated.

| Leg (same session, MTU 1420) | RTT p50 (µs) | RTT p95 (µs) | Offered (Mbps) | Sink (Mbps) | Delivered |
| --- | --- | --- | --- | --- | --- |
| Tailscale DERP (`tsnet` userspace, matched MTU 1420) | 74.0 | 141.3 | 168.27 | 171.81 | 2000/2000 |
| xnet relay, XSH adapter (`net.wait_any`, pinned `74558946`) | 438.4 | 738.8 | 169.01 | 169.23 | 2000/2000 |

- xnet relay sink 169.23 Mbps is **98.5% of DERP 171.81 Mbps** (above the ≥95%
  DERP gate 163.22 Mbps) and RTT p50 438.4 µs vs DERP 74.0 µs (the interpreter
  loop cost; the C-adapter matched-MTU run recorded 166.47 Mbps and 282.6 µs at
  load 6.36/7.28). **Generator-limited**: both legs were paced at ~168–170 Mbps
  offered (net_bench 1 ms per 20 packets; tsudp batch 20 per 1 ms), so this is
  a matched-offered-rate comparison at the probe ceiling. The compiled-
  generator saturation relay numbers are C 146.5 Mbps and XSH 135.2 Mbps
  (92.3% of C); unpaced matched-MTU DERP saturation is 1892.83 Mbps median at
  1.15% loss with the compiled Go `tsudp` (separate session, not the Rust
  generator; [n6-goodput.md](n6-goodput.md)). Queue probe: `queue_limit_bytes=1048576`, `unpaced-2000`
  2000/2000 forwarded and received, `rejections=0 backpressure=0`.
- The matched-MTU run also re-ran `tests/netns/n3.sh n3-bench` in the same
  session for the xnet side (169.23 Mbps sink, RTT p50 438.4 µs, host load
  1.14/3.77/6.93), consistent with the quiet-window pinned pair above.

Exact command (from the repository root, clean tree, ~1.5 min with the
threadripper Go/tailscale/headscale build caches present):

```sh
XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched \
  sh dev/n5/bench/run.sh --only matched-mtu --out-dir .work/tmp/xsh-mtu
```

It needs sentry load1 ≤ cpus/4 (4.50) before and after and threadripper load1
≤ cpus/4 (8.00); without a quiet sentry window it refuses with exit 3 unless
`--allow-contended` is passed. Outputs: `dev/bench/receipts/n6-adapter-xsh-mtu-matched.{md,json}`,
`dev/n5/bench/receipts/n6-adapter-xsh-mtu-matched-relay-queue-probe.txt`,
`.work/tmp/xsh-mtu/n5-native-performance.{json,md}`. NOTE: the matched-MTU
driver also runs `tests/netns/n3.sh n3-bench` in a container on threadripper
for the XSH relay side, so the threadripper load gate (≤8.00) must be quiet at
the same time; with a custom receipt prefix the `n5-native-performance` summary
block still looks up the default `n3-derp-tailscale-mtu-matched` receipt name,
so read the `n6-adapter-xsh-mtu-matched` receipts directly.

## Daemon and agent integration

`AgentConfig` gains one additive optional field, `adapter_mode: Str?` with
values `"c"` (or absent) and `"xsh"`:

- absent or `"c"`: the daemon and `agent.xsh sync` spawn `adapter_binary`
  with the plan tokens exactly as before (the native adapter stays the default);
- `"xsh"`: `agentlib.adapter_command` builds `runtime script tokens...` where
  `runtime` is the executable the daemon itself runs under
  (`lib.current_runtime_path`) and `script` is `src/adapter/loop.xsh` beside the
  running node script (`lib.adapter_loop_path`), so the loop receives the same
  tokens as script arguments. `lib.adapter_processes` recognises both
  `xnet-adapter ...` (native) and `runtime .../adapter/loop.xsh xnet-adapter ...`
  (XSH) process argvs and returns the identical `xnet-adapter ...` tokens, so
  `plan_adapter_action`, `same_tokens`, adapter reuse and the adapters state
  file are unchanged. Binary validation is skipped in `xsh` mode.

`src/node/apply.xsh` holds the pure pieces (`adapter_is_xsh`,
`adapter_launch_argv`); `src/node/lib.xsh` holds `adapter_argv_tokens`,
`current_runtime_path`, `adapter_loop_path`. The `--wg-bind`, `--state`,
`--path-file`, `--peer-device`, `--relay*` and `--grant-file` flags and the
state keys are unchanged, so daemon status, relay health counters
(`relay_connects`/`relay_errors`), path files and `agent.xsh status` work for
either adapter without changes.

Harness switches: `tests/netns/n3.sh` reads `XNET_ADAPTER_MODE` (`c` default,
`xsh` for the new `n6-adapter-xsh` section), writes `"adapter_mode": "xsh"` into
the agent configs and recognises XSH loop processes. `run-n3.sh` passes the
mode into the container; `tailscale_bench_host.sh`/`dev/n5/bench/run.sh` pass it
to the matched-MTU `n3-bench` remeasure; `direct-throughput.sh` accepts
`XNET_ADAPTER_MODE` and `XNET_RECEIPT_NAME`; `n3-bench` and the direct replay
record an `xnet-relay-adapter-cpu`/`xnet-adapter-cpu` line from
`/proc/<pid>/task/*/schedstat`.

## Tests

- `tests/adapter/looplib.xsh` (7 tests): endpoint parse/format, state text key
  order and all-zero/busy counters, path token mapping (modes, peer tokens,
  CRLF, tabs, length bound, relay-disabled relay mode), backoff doubling
  200→2000 ms and reset, stream decode complete/incomplete/bad-length/bad-frame
  and trailing partial frames, frame decisions per relay phase (BindAck,
  Deliver, Keepalive, Rejected bound vs binding, Bind/Send inbound), contract
  bounds.
- `tests/adapter/loop.xsh` (2 process tests): direct loop over loopback UDP —
  forwarding both directions, source checks dropping a stray sender, path-file
  `mode=none` dropping and `mode=direct` resuming, HUP state dump counters and
  SIGTERM exit; relay loop against `src/relay/relay.xsh` with the real TLS
  fixture — Bind, Deliver to the WireGuard socket, Send from WireGuard, exact
  counters, relay restart with the same unexpired grant reconnecting
  (`relay_connects=2`, `relay_errors>=1`), delivery resuming.
- `tests/node/apply.xsh`, `tests/node/daemon.xsh`, `tests/contracts/node.xsh`:
  `adapter_mode` validation (null, `c`, `xsh`; refuses empty/unknown/case
  variants), `adapter_launch_argv`, `adapter_argv_tokens` (native, XSH,
  macOS-style argv with an empty leading field, unrelated scripts), plans with
  `adapter_mode: "xsh"`.
- Full suite under the pinned `release-74558946` pair: `dev/check-runtime.xsh`
  and `dev/check-lock.xsh` pass, `xsht check .` 204 files clean, `xsht test`
  **432 passed, 0 failed, 0 skipped** (`-j 2` on a co-tenant-loaded host; the
  default-concurrency full runs flaked only
  `tests/store/crash.xsh::kill_child_writer_and_reopen_integrity` on its
  progress-timing assertion, which passed 3/3 alone); `tests/adapter` 9/9. The
  earlier `1ecebe825` local-build run also passed (204 / 432). The pinned-pair
  keytool feature probe (`dev/n6/keytool-convergence/receipts/probe-74558946.txt`)
  reports all 9 crypto features present and the RFC 8032/7748/8439 checks
  passing (keytool cross-checks skipped: keytool deleted). The closure manifest
  check passes at 44 reachable modules.
- `tests/netns/n3.sh n6-adapter-xsh` (threadripper pinned container, receipt
  `dev/n6/adapter/receipts/n6-adapter-xsh-pinned.txt`): daemons spawn XSH
  adapter loops (`adapter-start`, cmdline contains `/src/adapter/loop.xsh`),
  direct path UDP/TCP with advancing counters, direct-drop fallback to relay
  over TLS, relay restart recovery without re-enrollment, direct recovery after
  the drop is removed, stop-file clean exit with zero XSH adapters left in
  both namespaces. 7 PASS / 0 FAIL under the pinned `release-74558946` pair
  (xsh `59f9f345…`); receipt records `xsh-version: xsh 0.0.1 (74558946…)`.

## Limits and open gaps

The XSH loop is implemented and selectable, but `N6-B-UNIT-003` is **not
passing** and `native/adapter/` is not retired:

1. **Wait multiplexing (XSH-728).** Resolved and pinned: `net.wait_any` is in
   `release-74558946` and used by `wait_event`; `xsht check`/`test` and the
   `n6-adapter-xsh` netns section pass with it.
2. **Blocking connect/handshake.** `net.connect` and `TcpConnection.tls_connect`
   are blocking with 1.5 s deadlines in the loop; during a relay reconnect the
   loop cannot service UDP or signals for up to 3 s. The native adapter is
   nonblocking throughout.
3. **Socket buffers.** `net.udp_bind` leaves the kernel default buffers; the
   native adapter sets 4 MiB. Bursts larger than the default buffer can drop
   before the loop reads; one 1200x20000 direct-throughput XSH repeat delivered
   19857/20000 packets (the only loss in the pinned direct runs).
4. **CPU per MiB.** ≈23× the C adapter on the relay path (49.83/48.95 vs
   2.19/1.75 ms/MiB pinned quiet pair; 48.95–54.20 across XSH runs) and ≈57× on
   the direct path (73.09/72.45 vs 1.27/1.26 ms/MiB pinned; 80.69/80.09 in the
   earlier run). This is the interpreted loop cost per frame/datagram; the
   specialized native-compilation closure (N6-B-UNIT-002) is the path to close
   it, and the CPU lines are recorded so the gap stays visible.
5. **Relay path throughput.** Pinned quiet-window n3-bench: 169.40 Mbps vs
   172.20 Mbps C = **98.4% of C** (above the ≥95% gate; 98.6% of DERP 171.81 in
   the matched-MTU session: 169.23 vs 171.81 = 98.5%); stage-1 fallback was
   96.1% — all **generator-limited** at ~170 Mbps offered; compiled-generator
   saturation gives C relay 146.5 Mbps, XSH relay 135.2 Mbps = 92.3% of C
   ([n6-goodput.md](n6-goodput.md)); the `wait_any` row measured 139.75 Mbps under co-tenant contention
   and is superseded by the pinned quiet runs (162.0–170.2 Mbps across four
   pinned XSH runs).
6. **XSH-729.** The TLS client stack inside a Crabc-linked `no_std` closure is
   still unmeasured, so the 49.86 MiB interpreted closure (29.8 runtime + 19.45
   adapter + 0.59 src) only falls toward ≤ 2 MiB once `native/adapter/` is
   retired and the closure is compiled.
7. **Closure.** `dev/n6/native-compile/closure.json` now includes
   `src/adapter/loop.xsh` as an entrypoint (reachable 44 modules, 699,551 B) and
   an `adapter_retirement` ledger: native adapter 20,398,240 B (x86_64) /
   19,804,776 B (aarch64), expected reduction −20,398,240 B on Linux when
   retired; macOS adapter retained for its separate utun work.

Next steps: the pin landed and the quiet-window runs above are recorded; the
remaining asks to XSH are nonblocking connect/handshake and socket-buffer
options. A3 is deferred by the 2026-12-29 decision above (`native/adapter/`
stays the default; the pinned parity — relay 98.4% of C, matched-MTU 98.5% of
DERP, direct 100.14%/99.44% of kernel WireGuard, RTT and CPU numbers above —
is recorded **as a paced (~170 Mbps offered) comparison only; the compiled-
generator saturation re-measurement ([n6-goodput.md](n6-goodput.md)) shows
the ≥95% gates do not hold at saturation (C direct 81.0%, XSH direct 12.0%,
XSH relay of C 92.3%)**, and the interpreted ≈57× CPU cost is the case for
native compilation). When native compilation lands (`N6-B-UNIT-002` / XSH-733 M0 /
XSH-737 record-construction + closure specialization), revisit A3: retire
`native/adapter/` and re-measure the closure; then A4 Crabc link, still blocked
on XSH-729.
