# N5-E-BENCH-001 bench lane (harness)

`dev/n5/bench/run.sh` is the uncontended performance driver for
N5-E-BENCH-001. It runs from sentry (macOS arm64) and orchestrates:

| Stage | What it runs | Receipt |
| --- | --- | --- |
| `native-sentry` | pinned 12ec `dev/bench/run.xsh --scenario loopback-udp` on sentry macOS arm64 | `dev/bench/receipts/n5-native-sentry-macos-arm64.json` |
| `native-local-aarch64` | the same driver self-test in the local ctrs Alpine aarch64 container | `dev/bench/receipts/n5-native-local-alpine-aarch64.json` |
| `native-threadripper` | the same driver self-test in the pinned Alpine x86_64 container on threadripper | `dev/bench/receipts/n5-native-threadripper-alpine-x86_64.json` |
| `matched-mtu` | `tests/netns/tailscale_bench_host.sh` with `XNET_REMEASURE_XNET=1`, `XNET_TSNET_MTU=1420`, `XNET_RELAY_PROBE=1`, `XNET_EXPLORATORY=1` | `dev/bench/receipts/n3-derp-tailscale-mtu-matched.{md,json}` and `dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt` |

The driver always writes `dev/bench/receipts/n5-native-performance.{json,md}`
with the recorded host load values, per-target environments/digests, the xnet
relay RTT/goodput lines from the same-session `n3-bench` run and
`qualification_claim=false`. Loopback receipts stay `kind=selftest`; the relay
comparison is a local loopback comparative measurement, not a parity claim.

> **Generator-limited (owner review `82dd243e`, 2026-12-29):** the relay
> RTT/goodput lines this driver records come from the interpreted
> `tests/netns/net_bench` probe, which paces blasts at 1 ms per 20 packets
> (~170 Mbps offered, including on unmodified kernel WireGuard); the matched-MTU
> DERP leg `tsudp.go` is also paced (batch 20 per 1 ms). The relay/derp numbers
> in this lane are matched-offered-rate comparisons at the probe ceiling, not
> saturation. The compiled-generator saturation re-measurement is in
> `dev/n6/goodput/receipts/` and [docs/n6-goodput.md](../../../docs/n6-goodput.md)
> (kernel WireGuard 4.79–5.33 Gbps, direct C 81.0% of kernel WG, direct XSH
> 12.0%, relay C 146.5 Mbps, relay XSH 135.2 Mbps = 92.3% of C).

## Load gate

Before measurement the driver records `nproc`, `load1/load5/load15` and
`uptime` on sentry, threadripper and the local ctrs VM. A host is uncontended
when `load1 <= cpus / 4.0` (1.0 per 4 cores). If any measured host fails before
the run, the driver exits 3 without running measurements unless
`--allow-contended` is passed; then it proceeds and records `uncontended=false`
and the measured values. The after snapshots are recorded as well and can
also mark the run contended.

## Quiet window (exact command)

From the repo root on sentry, on a clean commit (worktree clean):

```sh
sh dev/n5/bench/run.sh
```

Expected runtime on a quiet host: sentry self-test ~2 s; local aarch64 container
~10-20 s; threadripper self-test ~20-40 s (stage tar + container); matched-MTU
rerun ~3-6 min (Go build of the pinned tools, xnet `n3.sh n3-bench` container
run, tailscale DERP bench, exploratory blasts, relay queue probe). Total ~5-8
min. Hosts used: sentry, local ctrs docker, threadripper (ssh).

Individual stages can be run for preparation or re-checks with
`--only native-sentry|native-local-aarch64|native-threadripper|matched-mtu`;
a partial run rewrites `n5-native-performance.json` with only the selected
stages, so run all stages once for the committed summary.

## Functional smoke (non-qualification)

```sh
sh dev/n5/bench/run.sh --smoke --allow-contended --only native-sentry
sh dev/n5/bench/run.sh --smoke --allow-contended --only native-local-aarch64
sh dev/n5/bench/run.sh --smoke --allow-contended --only native-threadripper
```

`--smoke` uses 4 loopback samples under `.work/tmp/n5-bench-smoke` and is only
a functional check of the driver; it is not a measurement and writes no
committed receipt. The tiny matched-MTU/DERP smoke (non-qualification: 3 echo
samples, 5-packet blasts, relay probe, no xnet remeasure) is:

```sh
sh dev/n5/bench/run.sh --smoke --allow-contended --only matched-mtu
```

It writes untracked `dev/bench/receipts/smoke-n5-mtu.{md,json}` and
`dev/n5/bench/receipts/smoke-n5-mtu-relay-queue-probe.txt` for inspection;
delete them after the smoke. The equivalent direct host driver call is the
`XNET_ALLOW_DIRTY=1 XNET_RECEIPT_PREFIX=smoke-n5-mtu ... sh
tests/netns/tailscale_bench_host.sh` invocation with tiny `XNET_ECHO_SAMPLES`,
`XNET_BLAST_COUNT` and `XNET_EXPL_*` values.

## Matched-MTU knob

`dev/n3-bench/tsudp.go` gained `--mtu N`, which sets `TS_DEBUG_MTU` before
tsnet starts; `tstun.DefaultTUNMTU()` reads it when the netstack link endpoint
is created. `tsudp` prints `mtu effective=<value> requested=<value>` and
`tests/netns/tailscale_bench.sh` fails if the requested non-zero MTU is not
observed. `--blast-batch`/`--blast-spacing-us` make the tsnet blast pacing
configurable for the exploratory runs. The matched rerun uses MTU 1420 on both
sides; stacks still differ (kernel WireGuard vs gVisor netstack/WireGuard-go),
so the receipt records `qualification_claim=false`.

## Relay sink-delivery hypothesis (exploratory, no parity claim)

`dev/n5/bench/relay_queue_probe.xsh` runs a loopback TLS relay in-process and
sends 1200-byte payloads to one bound connection while recording the relay's
`backpressure` counter. On macOS arm64 with the pinned 12ec xsh:

- unpaced 2000 frames: `forwarded_frames=716`, `backpressure=1284`,
  receiver `716/2000` (queue overflows; 716 + 1284 = 2000 accounted);
- unpaced 200 frames: `200/200`, `backpressure=0` (fits the 262144-byte queue:
  about 212 frames of this size);
- paced 1 packet per 2 ms, 2000 frames: `2000/2000`, `backpressure=0`;
- paced 1 packet per 1 ms, 200 frames: `200/200`, `backpressure=0`.

This supports the relay bounded outbound queue (`src/relay/queue.xsh`
`DEFAULT_LIMIT_BYTES = 262144`, drained one frame per loop tick with (historical probe; the bound is now 1048576 with batched drain — docs/n6-relay.md)
`send_some(head)`) as the burst-drop cause of the 73.69 vs 171.84 Mbps sink
shortfall; `src/` is not changed in this lane. The full output is included in
`dev/bench/receipts/n3-derp-tailscale-mtu-matched.md` and
`dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt`
when the matched stage runs with the probe enabled.
