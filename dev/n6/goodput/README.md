# Compiled goodput generator (`N5-E-BENCH-002` / `N6-B-UNIT-003`)

Dev-only compiled UDP saturation traffic generator and measurement driver for
the throughput re-measurement requested by the owner review `82dd243e`
(2026-12-29). The interpreted XSH `tests/netns/net_bench` probe is paced at
1 ms per 20 packets (~170 Mbps offered), so every earlier parity number
(99–101% kernel WireGuard direct, 98.4% relay-of-C, 98.5% matched-MTU of DERP)
was measured at the old generator's own ceiling, not at datapath saturation.

`goodput` is a std-only Rust crate (no dependencies, committed `Cargo.lock`)
with a tight `sendmmsg`/`recvmmsg` batched loop (up to 64 datagrams per syscall on Linux IPv4; single-packet `sendto`/`recvfrom` capped at ~0.5–0.7 Mpps ≈ 5–6 Gbps, too close to the measured kernel WireGuard capacity):

- `sink --bind HOST:PORT [--count N] [--idle-ms N] [--max-ms N]
  [--wait-for-one]` — receives datagrams whose first 8 bytes are a
  little-endian sequence number; reports sink-received payload goodput over
  the first-to-last packet window, sequence-gap loss, reordering, duplicates
  and its own CPU from `getrusage`. By default `recvmmsg` runs without
  `MSG_WAITFORONE`, so a call blocks until a full 64-datagram batch or the
  200 ms read timeout; a partial tail (a low-rate or short paced run) then
  adds up to 200 ms to the first-to-last read window and understates
  delivered goodput. `--wait-for-one` passes `MSG_WAITFORONE` (return as soon
  as one datagram is available) so the window tracks arrivals; the paced
  sweep driver passes it for paced points, while unpaced saturation receipts
  keep the default sink behavior unchanged.
- `blast --dst HOST:PORT [--local HOST] [--payload 1200] [--count N |
  --duration-ms N] [--rate-mbps F]` — sends as fast as possible (saturation)
  or for a bounded duration; reports offered goodput, send errors and its own
  CPU. `--rate-mbps F` paces the offered payload rate at `F` Mbps (payload
  bits = payload bytes × 8, matching sink/blast Mbps accounting) with a
  token-bucket pacer over the batched `sendmmsg` sends: wall time from a
  monotonic `Instant` refills the bucket, whole datagrams are released in
  bursts of about 3 ms of offered payload per wake-up (at least one datagram,
  split into 64-datagram `sendmmsg` batches when the rate is high enough),
  with one extra millisecond of credit so timer overshoot is spent on the
  next burst instead of lowering the rate, and the blast sleeps to the
  deadline instead of spinning. The 3 ms burst window matters for the
  measurement: a blocked sink pays a scheduler wake-up per burst, so shorter
  inter-burst gaps let a paced blast outrun the sink and stretch its
  first-to-last read window (understating delivered goodput); 3 ms keeps the
  sink ahead with a small burst size. Paced
  mode is intended with `--duration-ms` (both `--count` and `--duration-ms`
  are still accepted). A paced blast line appends `rate_target_mbps=`,
  `rate_actual_mbps=` (payload bits over the actual first-to-last sent
  window), `rate_error_percent=` and `sent_window_ms=`; offered_mbps is over
  the first-to-last sent window when paced. Without `--rate-mbps` the blast
  is the unchanged unpaced saturation mode and its output line is unchanged.
  With `XNET_FLOWS` parallel flows the sweep driver paces each flow at
  `offered_rate / flows`.
- `echo-server` / `echo-client` — 64-byte request/response RTT probe in the
  shape of `net_bench` `rtt64x500` (500 samples at 1 ms spacing).
- `selftest` — in-process loopback accounting check (a deliberate skipped
  sequence must show `seq_gaps=1`, plus an echo round-trip), plus a paced
  loopback blast at 50 Mbps for 500 ms that must offer 50 Mbps ±10% over its
  sent window; it prints a `paced_selftest=ok` line (`paced_selftest=FAIL`
  with the reason on failure). `cargo test --offline --locked` also runs
  unit tests for the pacer and a 100 Mbps/300 ms loopback paced blast.

The socket buffers request 16 MiB through `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`
(CAP_NET_ADMIN in the privileged container; `/proc/sys` is read-only in the
image, `net.core.rmem_max` is 7,500,000).

## Build

The crate builds offline with the pinned stable Rust toolchain on the Linux
host (rustc 1.99.1; artifacts under `.work/tmp`, never `~`):

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad
"$D/xsh" dev/n6/goodput/build.xsh
# target: /home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-target/release/goodput
```

`build.xsh` stages `Cargo.toml`, `Cargo.lock` and `src/` to
`/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput/crate`, runs
`rustup run stable cargo build --release --offline --locked` with
`CARGO_TARGET_DIR=/home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-target`
and prints the binary digest and toolchain. The digest is recorded in every
receipt (`goodput_sha256`).

## Measurement

`dev/n6/goodput/measure.xsh` is the in-container driver (runs as root inside
`xnet-netns:alpine3.25-n3` with `--privileged --network none`, repository at
`/xnet` read-only, `goodput` at `/bin/goodput`, pinned xsh at `/xsh`). Phases:

| Phase | What it measures |
| --- | --- |
| `ceiling` | generator `selftest`, two-process loopback ceiling and raw veth/bridge ceiling (no WireGuard) |
| `direct` | kernel WireGuard baseline alone (a/b `wg0` MTU 1420, inner `100.64.0.1/.2`), then the xnet direct path (`XNET_ADAPTER_MODE=c|xsh`, controller enrollment + `agent.xsh sync`, relay disabled); with `XNET_NET_BENCH=1` also the interpreted `net_bench` paced blast on the kernel WireGuard baseline |
| `relay` | xnet relay path (`XNET_ADAPTER_MODE=c|xsh`, TLS relay server in `svc`, adapters in `relay` mode) |
| `sweep-baseline` | kernel WireGuard baseline offered-rate sweep (paced `blast --rate-mbps`) |
| `sweep-direct` | xnet direct path offered-rate sweep (`XNET_ADAPTER_MODE=c|xsh`) |
| `sweep-relay` | xnet relay path offered-rate sweep (`XNET_ADAPTER_MODE=c|xsh`) |

Each saturation repeat runs `XNET_FLOWS` (default 4) parallel 1200-byte UDP
flows, each blasting uncapped for `XNET_DURATION_MS` (default 2000 ms) in `a`
to its own `goodput sink` port in `b` (four independent blast + sink
processes; aggregate delivered rate is the sum of per-flow sink goodput,
offered rate is total blast bytes over the longest blast window). It records: sink-received goodput (Mbps), offered goodput, sequence-gap loss
percent, generator CPU (`getrusage` in both generator processes), adapter
process CPU per side (`/proc/<pid>/task/*/schedstat`), relay process CPU, the
container cgroup `cpu.stat` `usage_usec` delta, and adapter `drops` /
relay summary counters. `measure.xsh` runs the generator `selftest` at the
start of every phase.

### Offered-rate sweep (`N6-E-BENCH-002`)

The sweep phases reuse the same topology, daemon, adapter, relay and load-gate
setup as the saturation phases and pace `XNET_FLOWS` parallel flows per point:
each flow runs `blast --rate-mbps offered_rate/flows --duration-ms
XNET_DURATION_MS` into its own sink for `XNET_REPEATS` repeats. Offered-rate
points come from `XNET_SWEEP_RATES_MBPS` (comma-separated Mbps, e.g.
`50,100,125,150,200`); without it the phase defaults are relay
`50,100,125,150,200` Mbps and baseline/direct `1000,2500,3500,4500,5500` Mbps.
Each path runs one 64-byte echo RTT (`measure_rtt`) after its points. For each
point the sweep records the same metrics as saturation plus the paced
per-flow actual-vs-target rate: offered Mbps (aggregate blast bytes over the
longest blast window), paced actual Mbps (sum over flows of payload bits over
each flow's first-to-last sent window) and rate error %, sink-received
goodput, loss % (`1 - sink unique / blast sent`), sequence gaps/reordering/
duplicates, generator CPU, adapter CPU per side, relay CPU, container cgroup
CPU per GiB and adapter drops. The JSON receipt (schema
`xnet-goodput-sweep-v1`) carries `path`, `rates_mbps`, `points[]` (one row per
path/rate/repeat), `rtt[]`, `reduced`/`reduced_reason` (`reduced=true` when
repeats < 5 or fewer than 5 rate points, i.e. below the plan's 5 repeats and
5–8 points), and `paced_selftest`.

Summarize with `xsh dev/n6/goodput/sweep-summary.xsh [--dir DIR] [--out
PATH]` (run automatically by `run-host.xsh --only sweep`): it groups points
per path and offered rate across repeats and writes `summary.md` with median
delivered goodput, loss %, sink arrival window median (`sink_elapsed_ms`),
RTT p50/p95 and CPU per GiB per rate, the knee shape and the sustainable
operating points `sustainable_mbps_loss1` (highest offered rate whose median
loss over repeats is ≤ 1%) and `sustainable_mbps_loss01` (≤ 0.1%). Both are
loss-only thresholds: when socket buffers absorb the excess, packets queue
and drain after the blast, the arrival window stretches past `duration_ms`
and the delivered median falls below the offered rate; such sustainable
points are annotated `loss-only` with the median window and delivered median.

Reduced sweep receipts (2026-12-30, 3 repeats, 5 offered-rate points per path,
`reduced=true`, host contended — see wrappers) are in
`dev/n6/goodput/receipts/sweep/` with `summary.md`; numbers and caveats are
in [`docs/n6-goodput.md`](../../docs/n6-goodput.md) section "Sustainable
low-loss throughput (offered-rate sweep) — measured".

Full sweep receipts (2026-12-31, 5 repeats, 2 s points, 9 offered points per
path for kernel WG and direct C/XSH and 8 for relay C/XSH, `reduced=false`)
are in `dev/n6/goodput/receipts/sweep-full/sweep/` with `summary.md`; same
doc section:

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only sweep-kernel-wg,sweep-direct-c,sweep-direct-xsh --repeats 5 --duration-ms 2000 \
  --sweep-rates 250,500,750,1000,1500,2500,3500,4500,5500 \
  --receipt-dest dev/n6/goodput/receipts/sweep-full \
  --stage /home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-full --max-wait-secs 1500
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only sweep-relay-c,sweep-relay-xsh --repeats 5 --duration-ms 2000 \
  --sweep-rates 50,75,100,125,150,175,200,250 \
  --receipt-dest dev/n6/goodput/receipts/sweep-full \
  --stage /home/josh/repos/laputa-systems/xnet/.work/tmp/n6-goodput-full-relay --max-wait-secs 1500
```

Host driver (stages the worktree, verifies the pinned xsh digest, waits for
the quiet window `load1 <= cpus/4` with up to 10 minutes of polling, runs the
container, copies raw `.json` plus a wrapper `.txt` receipt per stage):

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad
"$D/xsh" dev/n6/goodput/run-host.xsh
# individual stages: --only ceiling|direct-c|direct-xsh|relay-c|relay-xsh
# knobs: --repeats 5 --duration-ms 2000 --rtt-repeats 3 --max-wait-secs 600
# stricter quiet run: --load-gate 1.5 (env XNET_GOODPUT_LOAD_GATE)
# offered-rate sweep (all five sweep stages): --only sweep
#   sweep knobs: --repeats 3 --duration-ms 2000 --flows 4
#   rate override: --sweep-rates 50,100,125,150,200 (env XNET_SWEEP_RATES_MBPS)
#   single sweep stage: --only sweep-kernel-wg|sweep-direct-c|sweep-direct-xsh|
#                            sweep-relay-c|sweep-relay-xsh
"$D/xsh" dev/n6/goodput/run-host.xsh --only sweep --repeats 3
# sweep receipts go to <receipt-dest>/sweep (dev/n6/goodput/receipts/sweep by default)
```
`--only all` (the default) runs the five saturation stages; `--only sweep` runs
the five sweep stages (one container and one wrapper per path, receipts under
`<receipt-dest>/sweep/`, i.e. `dev/n6/goodput/receipts/sweep/` by default);
`--only all,sweep` runs both. Each sweep stage still waits for the load gate
and records `load_gate`, `load1_before`/`load1_after`, `quiet=` and
`uncontended=` in its wrapper, and the JSON `environment` records the load
inside the container before/after. After sweep stages complete, `run-host.xsh`
runs `sweep-summary.xsh` over the sweep receipts directory to write
`summary.md`.

`--load-gate N` replaces the default `load1 <= cpus/4` threshold for that run;
the wrapper records `load_gate`, `gate_source`, `load1_before`/`load1_after`,
`quiet=` (`true` when load1 before the stage <= gate; `load1_after` includes
the stage's own CPU) and `uncontended=` (load1 <= gate before and after), and
the gate is passed into `measure.xsh` so the JSON `environment.load_gate`
records it too. The quiet-host confirmation run (load1 <= 1.5, 7 repeats) is:

```sh
"$D/xsh" dev/n6/goodput/run-host.xsh --load-gate 1.5 --repeats 7 \
  --receipt-dest dev/n6/goodput/receipts/quiet --max-wait-secs 600
```

On the shared host the 1.5 gate was not reached in that run (load1 floor
~2.7–3.0 while other lanes built and tested); each stage was launched at a
local load1 dip with the actual load recorded in its wrapper
(`quiet=false`, `uncontended=false`), see `receipts/quiet/summary.md`. The
multi-flow scaling receipts use the same driver with `--flows N
--rtt-repeats 0` (`receipts/quiet/scaling-flows<N>-<stage>.{json,txt}`).

Receipts land in `dev/n6/goodput/receipts/` (quiet-host confirmation run in
`dev/n6/goodput/receipts/quiet/`, same file names plus a summary):

- `ceiling.json` / `ceiling.txt` — generator selftest + loopback and raw veth
  ceilings
- `direct-c.json` / `.txt` — kernel WireGuard baseline + xnet direct C adapter
  (+ interpreted net_bench side-by-side on the kernel WireGuard baseline)
- `direct-xsh.json` / `.txt` — kernel WireGuard baseline + xnet direct XSH adapter
- `relay-c.json` / `.txt` — xnet relay C adapter
- `relay-xsh.json` / `.txt` — xnet relay XSH adapter
- `sweep/` — reduced offered-rate sweep receipts for `N6-E-BENCH-002`
  (3 repeats, 5 points per path, `reduced=true`; `sweep-kernel-wg`,
  `sweep-direct-c`, `sweep-direct-xsh`, `sweep-relay-c`, `sweep-relay-xsh`
  `.json`/`.txt`, plus `sweep/summary.md` from `sweep-summary.xsh`)
- `sweep-full/sweep/` — full offered-rate sweep receipts for
  `N6-E-BENCH-002` (5 repeats, 9 points kernel/direct and 8 relay,
  `reduced=false`; same file names plus `summary.md`)
- `goodput-summary.md` — summary table and conclusions

All receipts carry `qualification_claim=false`; lab-only single-host
in-container veth/bridge measurement.
