# Quiet-host goodput confirmation (summary)

Re-run of the compiled-generator saturation measurement with a stricter quiet
gate (`--load-gate 1.5`, 7 repeats per saturation path) requested 2026-12-29
23:22Z while threadripper was expected to be quiet. `qualification_claim=false`;
lab single-host in-container veth/bridge, same generator binary, image and
topology as [`../goodput-summary.md`](../goodput-summary.md).

## Inputs

- Receipts: `ceiling`, `direct-c`, `direct-xsh`, `relay-c`, `relay-xsh`
  (`.<json>` raw rows, `.txt` wrapper with load before/after) in this
  directory, plus `scaling-flows<N>-<direct-c|relay-c|relay-xsh>` for the
  multi-flow scaling runs.
- Generator: same binary sha256
  `d8b35f0bd3854865e7334498c596bfec0849bdfe4bf8551ba0bfd8f22bbc137d`
  (rustc 1.99.1, Cargo.lock `d7969f18…`), mounted at `/bin/goodput`.
- Container: `xnet-netns:alpine3.25-n3`, image id `sha256:63eaa956…`,
  kernel 7.3.9-0-stable, `--privileged --network none`, MTU 1420, inner `wg0`
  100.64.0.1/.2 MTU 1420.
- Harness source: `13c445c6f978dca65cbc86d4ac554403a03064fa` (the
  `--load-gate` harness commit on `lane-goodput-quiet`, based on main
  `50ff64a`); `dev/n6/goodput/src`, `src/adapter` and `src/relay` are
  byte-identical to the standard-gate receipts (`f0b9fff`/`f1448de`).
- Workload: 4 flows × 1200 B × 2000 ms, 7 repeats per saturation path
  (the ceiling loopback/veth paths are fixed at 3 repeats in `measure.xsh`),
  1200 B echo RTT 3 repeats; generator selftest PASS in every phase.
- Run command: `xsh dev/n6/goodput/run-host.xsh --only <stage> --load-gate
  1.5 --repeats 7 --receipt-dest dev/n6/goodput/receipts/quiet`, each stage
  launched when load1 dipped to the shared host's floor.

## Load: the 1.5 gate was not reached

`run-host.xsh --load-gate 1.5` starts a stage only when load1 ≤ 1.5.
Threadripper is shared with other lanes: builds and test runs pushed load1 to
59 while the run was being set up, and across 591 5-second polls from 23:54Z
to 00:55Z load1 never dropped below 2.78 (min 2.78, p10 4.56, median 11.60,
p90 33.76, max 56.59); a 25-minute pre-check window (23:23–23:47Z) saw the
same floor (~2.7) and spikes to 59.5.

Each stage therefore launched at a local load1 dip (driver saw 2.78–2.96) and
the wrapper recorded the actual load:

| Stage | Date (UTC) | load1 before → after | load_gate | quiet | uncontended |
| --- | --- | --- | --- | --- | --- |
| ceiling | 2026-12-30T00:17:33Z | 3.09 → 4.45 | 1.5 | false | false |
| direct-c | 2026-12-30T00:27:08Z | 2.73 → 7.20 | 1.5 | false | false |
| direct-xsh | 2026-12-30T00:51:05Z | 3.13 → 5.85 | 1.5 | false | false |
| relay-c | 2026-12-30T00:54:29Z | 2.73 → 3.07 | 1.5 | false | false |
| relay-xsh | 2026-12-30T00:55:38Z | 3.90 → 14.48 | 1.5 | false | false |

`quiet` is load1 before the stage ≤ gate; `uncontended` is load1 ≤ gate
before and after; both are false in every wrapper because the actual
before-load (2.73–3.90) is above 1.5 (each JSON `environment` also records
`load_gate=1.5` and `load1_before`/`load1_after`). The before-load is lower
than the standard-gate run (4.70–7.73 before, 5.71–7.55 after), so this is
the lower-load reference run; it is not a ≤ 1.5 quiet-host run.

## Saturation comparison (quiet vs standard-gate run)

Quiet run (7 repeats; medians, range in parentheses; same columns as
[`../goodput-summary.md`](../goodput-summary.md)):

| Path | Adapter | Repeats | Sink goodput median Mbps (range) | Loss % (median) | Offered Mbps | Gen CPU ms/GiB (offered-norm) | Adapter CPU ms/GiB α/β/total | Relay CPU ms/GiB | Total userspace ms/GiB | Container ms/GiB | vs kernel WG |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard alone | – | 7 | 5714.22 (5026.52–5791.61) | 81.29 | 33691 | 6122 (1140) | – | – | 6122 | 6142 | 100% |
| xnet direct | C | 7 | 4097.85 (4001.04–4409.61) | 83.04 | 26918 | 8278 (1398) | 1126/961/2090 | – | 10359 | 10400 | 71.7% |
| kernel WireGuard alone | – | 7 | 5463.62 (5337.37–5531.86) | 83.45 | 36376 | 6310 (1050) | – | – | 6310 | 6327 | 100% |
| xnet direct | XSH | 7 | 654.07 (625.89–676.62) | 97.36 | 27285 | 47193 (1252) | 10836/10610/21446 | – | 68640 | 68827 | 12.0% |
| xnet relay | C | 7 | 158.26 (157.73–162.25) | 99.29 | 27553 | 171795 (1217) | 1185/1456/2642 | 50024 | 224230 | 225050 | reference |
| xnet relay | XSH | 7 | 143.96 (77.26–145.93) | 99.30 | 24154 | 197851 (1381) | 49590/49589/99104 | 54116 | 350900 | 351842 | 91.0% of C relay |

Delta vs the standard-gate receipts (`../{direct-c,direct-xsh,relay-c,relay-xsh}.json`,
5 repeats):

| Path | Adapter | Previous median Mbps | Quiet median Mbps | Delta | Previous vs WG | Quiet vs WG |
| --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard alone | – | 4784.74 | 5714.22 | +19.4% | 100% | 100% |
| xnet direct | C | 3875.95 | 4097.85 | +5.7% | 81.0% | 71.7% |
| kernel WireGuard alone | – | 5330.95 | 5463.62 | +2.5% | 100% | 100% |
| xnet direct | XSH | 637.38 | 654.07 | +2.6% | 12.0% | 12.0% |
| xnet relay | C | 146.49 | 158.26 | +8.0% | reference | reference |
| xnet relay | XSH | 135.23 | 143.96 | +6.5% | 92.3% of C | 91.0% of C |

CPU per GiB (delivered) moved with goodput: kernel WireGuard direct-c
6122 vs 7106 ms/GiB (offered-norm 1140 vs 1239), C adapter 1126/961/2090 vs
1219/1050/2268, XSH adapter 10836/10610/21446 vs 11143/10927/22089, relay C
50024 vs 53961, relay XSH 54116 vs 58167; total measured userspace kernel
WireGuard 6122 vs 7106, C 10359 vs 11004, XSH 68640 vs 70285, relay C 224230
vs 242967, relay XSH 350900 vs 373126; container 6142 vs 7132, 10400 vs
11047, 68827 vs 70498, 225050 vs 243967, 351842 vs 374085. Loss medians:
81.29 / 83.04 / 83.45 / 97.36 / 99.29 / 99.30 vs 82.58 / 83.89 / 82.65 /
97.32 / 99.36 / 99.38 (unchanged; offered 24–36 Gbps ≫ capacity).

## Generator ceiling

| Path | Flows | Previous median Mbps (range) | Quiet median Mbps (range) | Delta | Sink Mpps | Gen CPU ms/GiB |
| --- | --- | --- | --- | --- | --- | --- |
| loopback (same ns) | 1 | 11269.61 | 10651.51 | -5.5% | 1.11 | 812.69 |
| loopback (same ns) | 4 | 36917.96 (36643.64–36934.48) | 33665.60 (32674.70–35405.11) | -8.8% | 3.51 | 1101.25 |
| raw veth/bridge (a→b, no WG) | 4 | 28726.70 (28666.50–28971.51) | 24562.92 (23288.17–24593.99) | -14.5% | 2.56 | 1294.08 |

The generator ceiling moved down 5.5–14.5% with generator CPU/GiB up
7.6–18.3% (755→813, 986→1101, 1094→1294 ms/GiB). It still delivers
≥24.6 Gbps raw veth and ≥32.7 Gbps loopback 4-flow — ≥4.3× the fastest
datapath below (kernel WireGuard 5714 Mbps), so it is not the ceiling in any
row. Generator selftest PASS in every phase.

## RTT (64 B echo, 500 samples at 1 ms spacing, median p50/p95 µs)

| Path | Previous | Quiet |
| --- | --- | --- |
| kernel WireGuard (direct-c receipt) | 49.5 / 114.5 | 52.5 / 637.5 |
| xnet direct C | 65.6 / 113.5 | 69.4 / 242.8 |
| kernel WireGuard (direct-xsh receipt) | 46.2 / 72.1 | 49.2 / 74.8 |
| xnet direct XSH | 123.3 / 349.2 | 107.6 / 186.2 |
| xnet relay C | 640.4 / 1440.4 | 228.9 / 445.5 |
| xnet relay XSH | 516.5 / 1344.4 | 1245.0 / 2612.4 |

## Multi-flow scaling (quiet low-load window)

`scaling-flows{1,2,8}-direct-c.{json,txt}` and
`scaling-flows1-{relay-c,relay-xsh}.{json,txt}`: 3 repeats each,
1200 B × 2000 ms, `--load-gate 1.5`, same binary/image/source; wrapper load1
before → after 2.42→3.43 (flows 1), 3.75→5.05 (flows 2), 2.55→4.50 (flows 8),
3.22→3.38 (relay-c 1), 2.86→3.12 (relay-xsh 1). The 4-flow column is the
quiet confirmation run above.

| Flows | kernel WireGuard Mbps (range) | WG offered / loss | C direct Mbps (range) | C offered / loss | C vs WG | relay C Mbps | relay XSH Mbps | Gen CPU offered-norm ms/GiB (WG/C) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 5309.29 (5181.90–5836.50) | 5836 / 0.40% | 4371.97 (4057.40–4401.80) | 6995 / 30.73% | 82.3% | 159.12 (159.0–159.6) | 149.42 (149.3–151.0) | 1775/1512 |
| 2 | 6023.55 (5885.30–6106.00) | 18051 / 63.72% | 4239.35 (4090.50–4327.00) | 11372 / 58.58% | 70.4% | – | – | 1125/1780 |
| 4 | 5714.22 (5026.52–5791.61) | 33691 / 81.29% | 4097.85 (4001.04–4409.61) | 26918 / 83.04% | 71.7% | 158.26 (157.73–162.25) | 143.96 (77.26–145.93) | 1140/1398 |
| 8 | 5632.46 (5588.30–5666.20) | 29115 / 78.60% | 3633.16 (3559.10–3671.20) | 28936 / 85.96% | 64.5% | – | – | 2411/2412 |

- Kernel WireGuard does not scale beyond 4 flows: 5.31–6.02 Gbps across 1,
  2, 4 and 8 flows (1-flow offered is 5.8 Gbps at 0.40% loss — one blast
  process only just reaches kernel WireGuard capacity; 2, 4 and 8 flows
  offer 18–34 Gbps and all land at 5.6–6.0 Gbps).
- C direct declines from 4.37 Gbps at 1 flow to 3.63 Gbps at 8 flows (-17%);
  the 8-flow rows carry generator fan-out overhead (offered-normalized
  generator CPU doubles at 8 flows: 1140→2411 ms/GiB kernel WG, 1398→2412 C).
- Relay C and XSH are unchanged between 1 and 4 flows (159.12 vs 158.26,
  149.42 vs 143.96 Mbps): bounded by the single-threaded interpreted relay
  server, not by flow count.
- DERP/Tailscale saturation with the compiled generator remains unmeasured
  (`tests/netns/tailscale_bench*` uses `net_bench` inside; not modified).

## What reproduced, and what moved

- Ordering and gate verdicts are unchanged: kernel WireGuard (4.8–5.7 Gbps)
  > C direct (3.9–4.1 Gbps) ≫ XSH direct (0.64–0.65 Gbps); relay C
  (146–158 Mbps) > relay XSH (135–144 Mbps = 91–92% of C, below the ≥95%
  gate); direct C is 72–81% of its same-receipt kernel WireGuard, below the
  ≥95% gate. Every ≥95% gate still fails at saturation.
- Absolute rates reproduce within run-to-run noise: C direct +5.7%, XSH
  direct +2.6%, relay C +8.0%, relay XSH +6.5%; the quiet medians are the
  higher ones in each pair (the quiet run is the lower-load reference).
- The kernel WireGuard baseline is the noisiest number: four medians 4784.74
  (prev direct-c), 5330.95 (prev direct-xsh), 5714.22 (quiet direct-c),
  5463.62 (quiet direct-xsh); full repeat range 4688.50–5791.61. The quiet
  direct-c baseline (+19.4% vs previous) is the highest measured, so the
  C-direct ratio to its same-receipt baseline moved 81.0% → 71.7% (against
  the quiet direct-xsh baseline 5463.62 it would be 75.0%); the ≥95% direct
  gate fails by a wide margin either way. XSH direct stays 12.0% of its
  baseline in both runs.
- Contention still reached two stages after their start: direct-c after
  load1 7.20 (its kernel-WG RTT p95 637.5 µs vs 114.5 previously) and
  relay-xsh after load1 14.48 (repeats 6–7 dropped to 77.26 and 96.5 Mbps;
  the median 143.96 is from repeats 1–5 at 143.9–145.9, and its RTT p50
  1245.0 µs vs 516.5 previously). Relay C was clean before and after
  (2.73→3.07): 157.7–162.2 Mbps and RTT p50 228.9 µs; the previous relay-C
  median 146.49 included two contended tail repeats (110.1, 107.9) and its
  RTT 640.4 µs was measured in that tail.
- Largest material moves (>10%): the quiet direct-c kernel-WG baseline
  (+19.4%), the generator ceiling (-5.5% to -14.5%), and consequently the
  C-direct percentage of its same-receipt baseline (81.0% → 71.7%).
- Unmeasured still: DERP/Tailscale saturation with the compiled generator
  (the bench uses `net_bench` inside), cross-host/WAN, kernel softirq CPU.
