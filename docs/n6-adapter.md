# N6 adapter convergence: XSH adapter transport loop (`N6-B-UNIT-003`)

Status: the XSH adapter transport loop is implemented (`src/adapter/loop.xsh` +
`src/adapter/looplib.xsh`), selectable in the node daemon and agent CLI with
`AgentConfig.adapter_mode: "xsh"`, and passes unit/integration tests plus the
`n6-adapter-xsh` netns section in the pinned Alpine container on threadripper
(receipt `dev/n6/adapter/receipts/n6-adapter-xsh-wait-any.txt`, 7 PASS) with
readiness on XSH-728 `net.wait_any`. `native/adapter/` is **not** deleted and
the native `xnet-adapter` stays the default: the C/OpenSSL adapter is retired
(milestone A3) only after the XSH path meets the bar (relay at ≥95% of the C
adapter, direct at ≥95% of kernel WireGuard, no unacceptable latency or CPU) or
native compilation lands. The measured parity numbers are in
[Parity benches](#parity-benches).

Status by milestone (`docs/n5-n6-plan.md` §5.4): **A0** done; **A1** done (the
temporary `wait_event` fallback on `release-34d13701…`, then swapped to XSH-728
`net.wait_any`); **A2** in progress (the loop uses `net.wait_any`, validated
with a local release build of XSH master `1ecebe825…`; the pinned
`release-34d13701` predates it and the planned pin `release-554579b72` had not
published when this was measured, so the pinned pair's `xsht check` reports
`unknown module API net.wait_any` until the pin advances; the matched-MTU XSH
relay bench is UNRUN while sentry is held); **A3** not started
(`native/adapter/` kept); **A4** not started (XSH-729 unmeasured).

The owner/captain direction for this lane (2026-12-29): land the fallback first
and do not hold the branch for `net.wait_any`; when an XSH release carrying
XSH-728 is pinned, switch `wait_event` (the one readiness helper) to
`net.wait_any` and re-measure. That swap is done; measurements below use a
local release build of XSH master `1ecebe82515a8f483e75d4bdb7fb4f747d8c51d9`
(xsh sha256 `559c4e22…`, xsht `b4740736…`) because no published tag contained
`net.wait_any` at measurement time. The interpreted CPU per MiB (≈20–42× the C
adapter) is expected and recorded as the case for native compilation
(`N6-B-UNIT-002`).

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
| State file | atomic 0600 write (`<state>.tmp.<pid>.<n>` rename); keys `from_wg_pkts/bytes`, `from_underlay_pkts/bytes`, `drops`, `oversized`, `relay_connects`, `relay_errors`, `relay_frames_tx/rx`, `mode`, `peer`; initial write, dirty writes at most every 5 s, HUP dump, exit write | same keys in the same order, atomic `fs.write_atomic` 0600, same cadence (initial, 5 s dirty, HUP, exit) |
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
(merged in XSH master `1ecebe82515a8f483e75d4bdb7fb4f747d8c51d9`, PR #1804; not
in the pinned `release-34d13701`):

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

1. `net.wait_any` — **done** in XSH master `1ecebe825` (XSH-728, PR #1804);
   planned pin `release-554579b72` (master head `554579b72`, same
   `net.wait_any`), not yet published/pinned at measurement time.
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
qualification claim. The C and stage-1 XSH rows used pinned XSH release
`34d13701…`; the `net.wait_any` XSH row used a local release build of XSH master
`1ecebe825` (xsh sha256 `559c4e22…`, xsht `b4740736…`) because no published
release carried `net.wait_any` at measurement time.

### Relay path (`tests/netns/n3-bench`, pinned `xnet-netns:alpine3.25-n3`)

| Run | Receipt | RTT p50 (µs) | RTT p95 (µs) | Blast offered (Mbps) | Sink (Mbps) | Sink / 2000 | Adapter CPU (ms/MiB, α/β) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C adapter | `n3-bench-c.md` (source `d910aac`, commit `718b409`) | 289.5 | 880.4 | 168.79 | 171.14 | 2000/2000 | 2.62 / 1.31 |
| XSH adapter, fallback | `n3-bench-xsh.md` (commit `63513c6`) | 461.3 | 1051.7 | 166.57 | 164.42 | 2000/2000 | 51.14 / 52.01 |
| XSH adapter, `net.wait_any` | `n3-bench-xsh-wait-any.md` (commit `2bd28a1`, XSH `1ecebe825`) | 620.5 | 1274.0 | 166.23 | 139.75 | 2000/2000 | 50.26 / 54.20 |

- Stage-1 fallback relay sink 164.42 Mbps is **96.1% of the C adapter's 171.14
  Mbps** in the same container class and 95.8% of the recorded DERP 171.65 Mbps
  (the ≥95% DERP gate is 163.07 Mbps). Zero drops, `relay_errors=0`, one bind,
  `backpressure=0` in every run; frame counts match exactly (3004 forwarded
  frames).
- RTT p50 461.3 µs (fallback) and 620.5 µs (`wait_any` run) vs 289.5 µs for C:
  the interpreter loop adds latency the C `poll()` loop does not pay.
- CPU per MiB is 51–55 ms/MiB vs 1.3–2.6 ms/MiB (≈20–42×): the interpreted
  loop cost per frame, matching the earlier XSH relay-server finding that the
  interpreter costs multiples of C per MiB. The CPU line is the sum of
  `/proc/<pid>/task/*/schedstat` over the blast window (2.288 MiB payload).
- The `net.wait_any` row ran while co-tenant lanes on threadripper kept 4+
  cores at 100%; the final HEAD run (load 4.71/6.97/11.77) measured sink 139.75
  Mbps, RTT p50 620.5 µs, CPU 50.26/54.20 ms/MiB, and earlier repeats measured
  138.94/138.80 Mbps, RTT p50 534.7/569.7 µs, CPU 51.6/55.1 and 51.1/54.2
  ms/MiB. Interleaved same-window baseline-vs-`wait_any` runs under that load
  measured 157.5 vs 153.5 and 151.5 vs 138.6 Mbps sink with identical CPU
  (50.7/51.6–52.5 ms/MiB), while the `wait_any` loop without its active-drain
  spin fell to 122 Mbps with a 156–157 ms delivery tail in both interleaved
  pairs. The 139.75 Mbps figure is therefore host-load-bound and not a parity
  verdict; the ≥95% relay gate needs a quiet-host rerun when the release
  carrying XSH-728 is pinned.

### Direct path (`dev/n5/closure/direct-throughput.sh`)

Not re-measured after the `net.wait_any` swap (the stage-1 XSH row below is the
recorded direct evidence; the portal harness pins the `34d13701` tool digests
and the host was contended during this lane). Same pinned container
(`xnet-netns:alpine3.25-n3`, image `4701ff64…`), veth
bridge MTU 1420, kernel WireGuard inside the container, 3 repeats per
workload, 2.288 MiB payload per 1200x2000 blast and 22.88 MiB per
1200x20000 blast. `qualification_claim=false`, `uncontended=false` on the C
run (load1 6.45 before, 13.05 after against the 8.00 gate; the host was busy
with other work).

| Run | Receipt | 1200x2000 sink (Mbps) | 1200x20000 sink (Mbps) | vs kernel WG | RTT p50 (µs) | CPU α/β (ms/MiB) |
| --- | --- | --- | --- | --- | --- | --- |
| C adapter | `direct-throughput-c.txt` (commit `f83cca8`) | 169.25 (baseline 158.72) | 168.88 (baseline 158.03) | 106.63% / 106.87% | 118.6 (baseline 315.3; xnet p95 337.3) | 1.68 / 1.60 |
| XSH adapter | `direct-throughput-xsh.txt` (commit `fc051e2`, image `e9ab4f60…`) | 168.38 (baseline 168.90) | 166.55 (baseline 166.59) | 99.69% / 99.98% | 215.4 (baseline 117.9; xnet p95 672.5) | 80.69 / 80.09 |

Both runs were on the same pinned container class and `uncontended=false` on
the host load gate (C: load1 6.45 before, 13.05 after; XSH: polls 40 while load1
stayed 15–20, before 15.50, after 12.32, against the 8.00 threshold), so the
absolute Mbps differ between runs (baselines 158.72/158.03 vs 168.90/166.59);
each run compares against its own same-run baseline. The XSH adapter passes the
≥95% direct-throughput gate at **99.69%** (1200x2000) and **99.98%**
(1200x20000) of kernel WireGuard, with RTT p50 215.4 µs vs 117.9 µs baseline
(+97.5 µs) and CPU 80.69/80.09 ms/MiB vs 1.68/1.60 for the C adapter (≈48×,
the interpreter cost per datagram). Zero drops and all packets delivered
(`xnet-adapter-state-alpha-post` `drops=0`, `from_wg_pkts=67187`).

### Matched-MTU relay (`dev/n5/bench/run.sh --only matched-mtu`)

**UNRUN.** The sentry host (macOS arm64, cpus/4.5 load gate) is held for
Transfusion and was not available for this lane's window; the threadripper relay
n3-bench above (same container class, unpaced 1200 B burst, 2000 frames,
2000/2000 delivered) and the n6-adapter-xsh netns section are the recorded
relay evidence for the XSH adapter. The matched-MTU comparison is the
DERP/Tailscale run (`tailscale_bench_host.sh`), which needs sentry plus a Go
build; the lane did not run it with `--allow-contended` to avoid presenting a
contended run as a parity number.

Exact command (from the repository root, clean tree, ~10–15 min with the
threadripper Go/tailscale/headscale build caches present, ~3–4 min of that the
Go build):

```sh
XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched \
  sh dev/n5/bench/run.sh --only matched-mtu --out-dir .work/tmp/xsh-mtu
```

It needs sentry load1 ≤ cpus/4 (4.50) before and after; without a quiet sentry
window it refuses with exit 3 unless `--allow-contended` is passed. Outputs:
`dev/bench/receipts/n6-adapter-xsh-mtu-matched.{md,json}`,
`dev/n5/bench/receipts/n6-adapter-xsh-mtu-matched-relay-queue-probe.txt`,
`.work/tmp/xsh-mtu/n5-native-performance.{json,md}`. NOTE: the matched-MTU
driver also runs `tests/netns/n3.sh n3-bench` in a container on threadripper
for the XSH relay side, so the threadripper load gate (≤8.00) must be quiet at
the same time.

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
- Full suite with the XSH master `1ecebe825` pair (used for the `net.wait_any`
  swap): `xsht check .` 204 files clean, `xsht test` **432 passed, 0 failed, 0
  skipped**; `tests/adapter` 9/9. The pinned `release-34d13701` pair cannot
  check the swapped file until the pin advances: `xsht check .` reports
  `err[check.unknown-module-api]: unknown module API net.wait_any` (the API
  registry and checker are compiled into `xsht`; there is no registry path
  override). The closure manifest check passes at 44 reachable modules.
- `tests/netns/n3.sh n6-adapter-xsh` (threadripper pinned container, receipt
  `dev/n6/adapter/receipts/n6-adapter-xsh-wait-any.txt`): daemons spawn XSH
  adapter loops (`adapter-start`, cmdline contains `/src/adapter/loop.xsh`),
  direct path UDP/TCP with advancing counters, direct-drop fallback to relay
  over TLS, relay restart recovery without re-enrollment, direct recovery after
  the drop is removed, stop-file clean exit with zero XSH adapters left in
  both namespaces. 7 PASS / 0 FAIL with XSH master `1ecebe825`.

## Limits and open gaps

The XSH loop is implemented and selectable, but `N6-B-UNIT-003` is **not
passing** and `native/adapter/` is not retired:

1. **Wait multiplexing (XSH-728).** Resolved in XSH master `1ecebe825` (PR
   #1804) and used by `wait_event`; the swap still needs the pin to advance to
   a release carrying it (`release-554579b72` planned; `release-34d13701`
   predates it and fails `xsht check` on `net.wait_any`).
2. **Blocking connect/handshake.** `net.connect` and `TcpConnection.tls_connect`
   are blocking with 1.5 s deadlines in the loop; during a relay reconnect the
   loop cannot service UDP or signals for up to 3 s. The native adapter is
   nonblocking throughout.
3. **Socket buffers.** `net.udp_bind` leaves the kernel default buffers; the
   native adapter sets 4 MiB. Bursts larger than the default buffer can drop
   before the loop reads.
4. **CPU per MiB.** ≈20–42× the C adapter on the relay path (51.6/55.1 vs
   2.6/1.3 ms/MiB in the `wait_any` run; the non-spin `wait_any` loop used
   41.5/32.8–43.3/32.3 ms/MiB) and ≈48× on the direct path (80.7 vs
   1.68 ms/MiB). This is the interpreted loop cost per frame/datagram; the
   specialized native-compilation closure (N6-B-UNIT-002) is the path to close
   it, and the CPU lines are recorded so the gap stays visible.
5. **Relay path throughput** was 96.1% of the C adapter at n3-bench with the
   stage-1 fallback (164.42 vs 171.14 Mbps, above 95% of DERP); the `wait_any`
   rerun measured 139.75 Mbps under co-tenant host contention (see the relay
   table note) and needs a quiet-host rerun to re-establish the gate.
6. **XSH-729.** The TLS client stack inside a Crabc-linked `no_std` closure is
   still unmeasured, so the 49.86 MiB interpreted closure (29.8 runtime + 19.45
   adapter + 0.59 src) only falls toward ≤ 2 MiB once `native/adapter/` is
   retired and the closure is compiled.
7. **Closure.** `dev/n6/native-compile/closure.json` now includes
   `src/adapter/loop.xsh` as an entrypoint (reachable 44 modules, 699,551 B) and
   an `adapter_retirement` ledger: native adapter 20,398,240 B (x86_64) /
   19,804,776 B (aarch64), expected reduction −20,398,240 B on Linux when
   retired; macOS adapter retained for its separate utun work.

Next steps for A2/A3: when `release-554579b72` (or another release carrying
XSH-728) publishes, pin xsh/xsht and re-run `xsht check`/`test`, the
`n6-adapter-xsh` netns section and the relay/direct benches under the pinned
pair on a quiet threadripper; ask XSH for nonblocking connect and socket buffer
options; if parity holds, retire `native/adapter/` (A3) and re-measure the
closure; then A4 Crabc link.
