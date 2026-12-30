# Compiled goodput generator (`N5-E-BENCH-002` / `N6-B-UNIT-003`)

Dev-only compiled UDP saturation traffic generator and measurement driver for
the throughput re-measurement requested by the owner review `82dd243e`
(2026-12-29). The interpreted XSH `tests/netns/net_bench` probe is paced at
1 ms per 20 packets (~170 Mbps offered), so every earlier parity number
(99–101% kernel WireGuard direct, 98.4% relay-of-C, 98.5% matched-MTU of DERP)
was measured at the old generator's own ceiling, not at datapath saturation.

`goodput` is a std-only Rust crate (no dependencies, committed `Cargo.lock`)
with a tight `sendmmsg`/`recvmmsg` batched loop (up to 64 datagrams per syscall on Linux IPv4; single-packet `sendto`/`recvfrom` capped at ~0.5–0.7 Mpps ≈ 5–6 Gbps, too close to the measured kernel WireGuard capacity):

- `sink --bind HOST:PORT [--count N] [--idle-ms N] [--max-ms N]` — receives
  datagrams whose first 8 bytes are a little-endian sequence number; reports
  sink-received payload goodput over the first-to-last packet window,
  sequence-gap loss, reordering, duplicates and its own CPU from `getrusage`.
- `blast --dst HOST:PORT [--local HOST] [--payload 1200] [--count N |
  --duration-ms N]` — sends as fast as possible (saturation) or for a bounded
  duration; reports offered goodput, send errors and its own CPU.
- `echo-server` / `echo-client` — 64-byte request/response RTT probe in the
  shape of `net_bench` `rtt64x500` (500 samples at 1 ms spacing).
- `selftest` — in-process loopback accounting check (a deliberate skipped
  sequence must show `seq_gaps=1`, plus an echo round-trip).

The socket buffers request 16 MiB through `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`
(CAP_NET_ADMIN in the privileged container; `/proc/sys` is read-only in the
image, `net.core.rmem_max` is 7,500,000).

## Build

The crate builds offline with the pinned stable Rust toolchain on the Linux
host (rustc 1.99.1; artifacts under `.work/tmp`, never `~`):

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-7455894643bc47e87b0b9a108772652d0dbc5203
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

Host driver (stages the worktree, verifies the pinned xsh digest, waits for
the quiet window `load1 <= cpus/4` with up to 10 minutes of polling, runs the
container, copies raw `.json` plus a wrapper `.txt` receipt per stage):

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-7455894643bc47e87b0b9a108772652d0dbc5203
"$D/xsh" dev/n6/goodput/run-host.xsh
# individual stages: --only ceiling|direct-c|direct-xsh|relay-c|relay-xsh
# knobs: --repeats 5 --duration-ms 2000 --rtt-repeats 3 --max-wait-secs 600
# stricter quiet run: --load-gate 1.5 (env XNET_GOODPUT_LOAD_GATE)
```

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
- `goodput-summary.md` — summary table and conclusions

All receipts carry `qualification_claim=false`; lab-only single-host
in-container veth/bridge measurement.
