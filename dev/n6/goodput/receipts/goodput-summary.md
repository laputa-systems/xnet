# Compiled-generator goodput receipts (summary)

Offered-rate sweep for `N6-E-BENCH-002` (sustainable low-loss throughput
curves, paced `blast --rate-mbps`): the reduced sweep (3 repeats, 5 points
per path, contended, `reduced=true`) is in [`sweep/summary.md`](sweep/summary.md)
and the full sweep (5 repeats, 9 points kernel/direct and 8 points relay,
`reduced=false`) is in [`sweep-full/sweep/summary.md`](sweep-full/sweep/summary.md)
(raw `sweep-*.json` / `.txt` receipts beside each summary; tooling and
caveats in [`../../../docs/n6-goodput.md`](../../../docs/n6-goodput.md)).
This file covers the unpaced saturation measurement.

Measurement requested by owner review `82dd243e` (2026-12-29): the interpreted
`tests/netns/net_bench` generator saturates at ~170 Mbps, so earlier parity
claims (99–101% kernel WireGuard direct, 98.4%/98.6% relay, 98.5%/96.99%
matched-MTU DERP) are generator-limited. This directory holds the
re-measurement with the compiled generator in `dev/n6/goodput/`.
`qualification_claim=false`; lab single-host in-container veth/bridge.

## Inputs

- Generator: `dev/n6/goodput` (std-only Rust crate, committed `Cargo.lock`,
  no dependencies; batched `sendmmsg`/`recvmmsg`, `SO_RCVBUFFORCE` 16 MiB),
  built on threadripper with pinned stable Rust `rustc 1.99.1 (58cf8f9c3
  2026-10-13)`, binary sha256
  `d8b35f0bd3854865e7334498c596bfec0849bdfe4bf8551ba0bfd8f22bbc137d`
  (same binary in every receipt).
- Container: `xnet-netns:alpine3.25-n3`, image id
  `sha256:63eaa9562112946147646bb5c8993aa029c623b726e4d0b86666870c514f964e`,
  kernel `7.3.9-0-stable`, `--privileged --network none`, hub bridge +
  namespaces a/b/svc, MTU 1420, inner `wg0` 100.64.0.1/.2 MTU 1420.
- Workload: 4 parallel UDP flows, 1200-byte payloads (first 8 bytes =
  little-endian sequence number), uncapped blast for 2000 ms, 5 repeats per
  path (ceiling: 3 repeats 4-flow plus one single-flow run). Sink-received
  goodput over each flow's first-to-last received packet window; loss =
  `1 - unique/sent`; generator CPU = `getrusage` of blast+sink processes;
  adapter/relay CPU = `/proc/<pid>/task/*/schedstat` running ns; container
  CPU = `/sys/fs/cgroup/cpu.stat` `usage_usec` delta.
- Source commits: `f0b9fff` (ceiling, direct-c, relay-c, relay-xsh) and
  `f1448de` (direct-xsh; the only difference is the relay CA `chmod 0600`
  fix, which does not affect direct or ceiling phases).
- Quiet window: all five wrappers record `uncontended=true` (threadripper
  load1 before/after ≤ 8.00 = 32/4): ceiling 6.39→5.93, direct-c 6.76→7.07,
  direct-xsh 7.73→6.86, relay-c 4.70→5.71, relay-xsh 7.07→7.55.
  (A contended direct-xsh rerun at 5.93→9.95 was discarded; the
  uncontended f1448de receipt stands.)

## Generator ceiling (`ceiling.json` / `ceiling.txt`)

| Path | Flows | Sink goodput median Mbps (range) | Sink Mpps | Loss % | Offered Mbps | Generator CPU ms/GiB | Container CPU ms/GiB |
| --- | --- | --- | --- | --- | --- | --- | --- |
| loopback (same ns) | 1 | 11269.61 | 1.17 | 0 | 11269.01 | 755.30 | 758.78 |
| loopback (same ns) | 4 | 36917.96 (36643.64–36934.48) | 3.85 | 0 | 36915.55 | 986.02 | 988.81 |
| raw veth/bridge (a→b, no WG) | 4 | 28726.70 (28666.50–28971.51) | 2.99 | 0 | 28724.43 | 1094.06 | 1098.00 |

The generator saturates at ≥28.7 Gbps over the same raw veth/bridge path and
≥36.6 Gbps on loopback (4 flows) at ~1.0–1.1 s CPU per GiB, i.e. more than 5×
every measured datapath below. Generator selftest PASS in every phase
(`result mode=selftest status=PASS blast_sent=19999 sink_unique=19999
sink_seq_gaps=1 sink_duplicates=0 sink_out_of_order=0 echo_received=100`).

## Saturation goodput (`direct-c.json`, `direct-xsh.json`, `relay-c.json`, `relay-xsh.json`)

All runs offer 25–34 Gbps into the datapath, far above its capacity, so the
recorded loss is drop-tail at saturation (offered ≫ capacity); goodput is
sink-received, not offered. CPU columns are medians: generator ms/GiB of
delivered payload (and, in parentheses, normalized to the bytes it offered,
i.e. its own cost ~1.1–1.4 s/GiB); adapter per-side and total
(`alpha`/`beta`/total); relay process; total measured userspace = generator +
adapter both sides + relay; container = cgroup `cpu.stat` delta. Kernel
softirq work is not separable (host `ksoftirqd` is outside the container
cgroup).

| Path | Adapter | Repeats | Sink goodput median Mbps (range) | Loss % (median) | Offered Mbps | Gen CPU ms/GiB (offered-norm) | Adapter CPU ms/GiB α/β/total | Relay CPU ms/GiB | Total userspace ms/GiB | Container ms/GiB | vs kernel WG |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard alone | – | 5 | 4784.74 (4688.50–4821.49) | 82.58 | 30256 | 7106 (1239) | – | – | 7106 | 7132 | 100% |
| xnet direct | C | 5 | 3875.95 (3843.12–4012.48) | 83.89 | 26694 | 8743 (1406) | 1219/1050/2268 | – | 11004 | 11047 | 81.0% |
| kernel WireGuard alone | – | 5 | 5330.95 (5260.01–5527.53) | 82.65 | 34068 | 6546 (1134) | – | – | 6546 | 6567 | 100% |
| xnet direct | XSH | 5 | 637.38 (630.58–648.27) | 97.32 | 26410 | 48196 (1282) | 11143/10927/22089 | – | 70285 | 70498 | 12.0% |
| xnet relay | C | 5 | 146.49 (107.85–148.76) | 99.36 | 27794 | 186538 (1190) | 1300/1548/2836 | 53961 | 242967 | 243967 | reference |
| xnet relay | XSH | 5 | 135.23 (130.11–135.59) | 99.38 | 25442 | 211348 (1305) | 53060/51707/104767 | 58167 | 373126 | 374085 | 92.3% of C relay |

The kernel WireGuard baselines differ between the two direct receipts
(4.78 vs 5.33 Gbps) because they were run in different quiet windows (the
XSH receipt's window was quieter); each direct adapter is compared with its
own same-receipt baseline.

RTT (64 B echo, 500 samples at 1 ms spacing, median p50/p95 µs):
kernel WG 49.5/114.5 and 46.2/72.1; xnet direct C 65.6/113.5; xnet direct XSH
123.3/349.2; xnet relay C 640.4/1440.4; xnet relay XSH 516.5/1344.4.

## Quiet-host confirmation (`quiet/`)

Re-run 2026-12-30T00:17–00:55Z at `--repeats 7` with `--load-gate 1.5`
(summary [`quiet/summary.md`](quiet/summary.md), receipts `quiet/{ceiling,
direct-c,direct-xsh,relay-c,relay-xsh}.{json,txt}`, same binary sha256
`d8b35f0b…`, image `sha256:63eaa956…`). Threadripper is shared with other
lanes and load1 never reached 1.5 (floor 2.78 across 591 5-second polls);
each stage launched at a local dip and the wrappers record the actual load1
before → after: ceiling 3.09→4.45, direct-c 2.73→7.20, direct-xsh
3.13→5.85, relay-c 2.73→3.07, relay-xsh 3.90→14.48 (`load_gate=1.5`,
`quiet=false`, `uncontended=false` in every wrapper; the before-load is
lower than the standard-gate run's 4.70–7.73). Medians vs the standard-gate
receipts: kernel WireGuard 5714.22 vs 4784.74 Mbps (+19.4%) and 5463.62 vs
5330.95 (+2.5%); xnet direct C 4097.85 vs 3875.95 (+5.7%; 71.7% of its
same-receipt kernel WireGuard); xnet direct XSH 654.07 vs 637.38 (+2.6%;
12.0% of its baseline); xnet relay C 158.26 vs 146.49 (+8.0%); xnet relay
XSH 143.96 vs 135.23 (+6.5%; 91.0% of C, below the ≥95% gate). Generator
ceiling 10651.51 / 33665.60 / 24562.92 Mbps loopback 1-flow / loopback
4-flow / raw veth 4-flow (-5.5% / -8.8% / -14.5%). The ordering and every
≥95% gate verdict are unchanged; C direct 4097.85 is 75.0% of the other
quiet kernel-WG baseline (5463.62). Quiet relay XSH repeats 6–7 dropped to
77.26/96.5 Mbps after load1 rose to 14.48 (median 143.96 is from repeats
1–5); quiet direct-c kernel-WG RTT p95 was 637.5 µs after its after-load1
rose to 7.20. The quiet run is the lower-load reference for the same
conclusion, not a ≤ 1.5 run. Multi-flow scaling on the same quiet window
(`quiet/scaling-flows{1,2,8}-direct-c`, `scaling-flows1-{relay-c,relay-xsh}`,
3 repeats): kernel WireGuard 5309.29 / 6023.55 / 5714.22 / 5632.46 Mbps at
1 / 2 / 4 / 8 flows (flat, no scaling beyond 4 flows; 1 flow offered only
5.84 Gbps at 0.40% loss), C direct 4371.97 / 4239.35 / 4097.85 / 3633.16
Mbps (declining with flow count; 8-flow rows carry generator fan-out
overhead, offered-norm generator CPU 2412 vs 1398 ms/GiB at 4 flows), relay
C 159.12 Mbps and relay XSH 149.42 Mbps at 1 flow (unchanged vs 4 flows).

## Interpreted `net_bench` side-by-side on the same kernel WireGuard baseline

In the direct-c phase, `tests/netns/net_bench` 1200 B × 20000 on the kernel
WireGuard baseline (3 repeats) delivered sink 169.59 / 170.09 / 170.91 Mbps
(median 170.09, offered 169.42–170.73). The compiled generator on the same
baseline delivered 4784.74 Mbps median — **28.1×** the interpreted probe.
The old ~170 Mbps number was the probe's own paced ceiling (1 ms per 20
packets), not the datapath.

## What the earlier claims actually measured, and what holds at saturation

| Earlier claim (receipts in `dev/n6/adapter/receipts/`, `dev/bench/receipts/`) | Measured with | At saturation (this receipt set) |
| --- | --- | --- |
| direct XSH 100.14% / 99.44% of kernel WG | paced net_bench, ~170 Mbps offered | XSH 637.38 vs kernel WG 5330.95 Mbps = **12.0%** — gate not met |
| direct C 100.78% / 99.88% of kernel WG | paced net_bench, ~170 Mbps offered | C 3875.95 vs kernel WG 4784.74 Mbps = **81.0%** — gate not met |
| relay XSH 169.40 vs C 172.20 = 98.4% of C | paced net_bench, ~170 Mbps offered | XSH 135.23 vs C 146.49 Mbps = **92.3% of C** — gate not met |
| relay 98.6% of DERP / matched-MTU 98.5% / 96.99% of DERP | paced net_bench + paced tsudp (~168 Mbps) | xnet relay saturation is 135–146 Mbps, bounded by the interpreted relay server process (~54–58 s CPU/GiB ≈ 15–17k frames/s at 1276 B/frame); unpaced matched-MTU DERP saturation is 1892.83 Mbps median (1.15% loss, Go tsudp, cross-session; see [`docs/n6-goodput.md`](../../../../docs/n6-goodput.md)) |

Relative order at saturation: kernel WireGuard (4.8–5.3 Gbps) > C adapter
direct (3.9 Gbps, 81%) ≫ XSH adapter direct (0.64 Gbps, 12%); relay: C
adapter 146.5 Mbps > XSH adapter 135.2 Mbps (92.3%), both bounded by the XSH
relay server's single-core per-frame cost, with the XSH adapter's own
interpreted loop also near one core per side (~53/52 s CPU/GiB). The XSH
adapter's CPU cost per GiB of delivered payload at saturation is ~10× the C
adapter's on the direct path and ~37× on the relay path.

Unmeasured remains: cross-host/WAN, kernel WireGuard crypto/softirq CPU per
GiB (not separable from the container cgroup), DERP saturation beyond one
unpaced tsnet UDP flow (measured: 1892.83 Mbps median delivered at 1.15% loss
with the compiled Go `tsudp`, matched MTU 1420, receipts
`dev/bench/receipts/n6-derp-saturation-unpaced*.{json,md}`; cross-session, not
the Rust generator), multi-flow scaling beyond 4 flows, and a tuned
socket-buffer XSH adapter variant.

## DERP/Tailscale saturation (unpaced tsudp, matched MTU 1420)

Receipts `dev/bench/receipts/n6-derp-saturation-unpaced{,-r2,-r3}.{json,md}`,
3 repeats, 1200 B × 50000 unpaced (`XNET_TS_BLAST_BATCH=0
XNET_TS_BLAST_SPACING_US=0`), tsnet MTU 1420, pinned image `sha256:63eaa956…`,
pinned Tailscale/derper `b3c6c817` (1.107.0), Headscale `69349bdc`, Go 1.27.5:
offered 1978.32 Mbps median (1826.30–1981.07), sink received 49424/50000
(1.15% loss) at **1892.83 Mbps** (1787.74–1971.69) over its arrival window,
RTT p50/p95 183.2/246.6 µs. Host load1 before → after 7.46 → 7.97, 7.97 → 8.59,
8.59 → 9.08 (`contended=false`; not a quiet-window run). The DERP leg is
Tailscale's Go `tsnet` userspace netstack + WireGuard-go + DERP TLS framing
(compiled Go `tsudp`), not the Rust `goodput` generator and not xnet. A single
1200 B × 10000 probe under a higher load (load1 9.14 → 12.46) delivered
8544/10000 at 1225.15 Mbps (14.56% loss) and does not show a lower-count
knee. A 1200 B × 100000 probe (load1 11.36 → 12.52; `n6-derp-saturation-count100000`)
completed: offered 1690.08 Mbps, sink 98103/100000 (1.90% loss) at 1604.94
Mbps over 586 ms, RTT p50/p95 231.8/306.3 µs. An unpaced 200000-packet
attempt (240 MB) stalled the tsnet sender (`conn.Write` blocked after ~27k
packets; sink received 26937/200000 over a 271 ms window at 952.74 Mbps and
idled out); the harness now bounds the blast with `timeout 180` (commit
`ebbce38`).

Cross-session comparison with the Rust-generator xnet relay saturation
(separate sessions, different generators/stacks, not a parity claim): DERP
1892.83 Mbps vs xnet relay C 146.49 Mbps (quiet 158.26) and XSH 135.23 Mbps
(quiet 143.96) — unpaced DERP delivered ~12–13× the xnet relay saturation.
The paced matched-MTU DERP leg (batch 20 per 1 ms) delivered 171.65 Mbps in
its own receipt. Full detail and caveats: [`docs/n6-goodput.md`](../../../../docs/n6-goodput.md).
