# N6 compiled-generator goodput re-measurement (`N5-E-BENCH-002` / `N6-B-UNIT-003`)

Status: measured with an independent compiled generator on threadripper
(`qualification_claim=false`, lab single-host in-container veth/bridge).
Receipts: `dev/n6/goodput/receipts/` (summary:
[`goodput-summary.md`](../dev/n6/goodput/receipts/goodput-summary.md));
quiet-host confirmation run in `dev/n6/goodput/receipts/quiet/` (summary:
[`quiet/summary.md`](../dev/n6/goodput/receipts/quiet/summary.md));
DERP/Tailscale unpaced saturation receipts in `dev/bench/receipts/`
(`n6-derp-saturation-unpaced`, `-r2`, `-r3`, `count10000`, `count100000`);
generator and drivers: `dev/n6/goodput/`.

## Why this exists (owner review `82dd243e`, 2026-12-29)

Every earlier throughput parity claim in this repository — direct 100.14% /
99.44% of kernel WireGuard (XSH adapter), 100.78% / 99.88% (C adapter), relay
169.40 vs 172.20 Mbps = 98.4% of C, matched-MTU 169.23 vs 171.81 Mbps = 98.5%
of DERP, 96.99% of DERP — was produced with `tests/netns/net_bench`, an
interpreted XSH UDP probe whose `blast` sleeps 1 ms every 20 packets. That
probe paces every blast at about 165–172 Mbps offered regardless of the
datapath behind it, including unmodified kernel WireGuard. The reported ratios
therefore measured two datapaths at the generator's own ~170 Mbps ceiling; they
are not evidence of datapath capacity.

The owner review directed an independent compiled traffic generator and a
re-measurement of saturation goodput, CPU per GiB and packet loss for kernel
WireGuard, the C adapter and the XSH adapter (direct and relay), plus the
generator's own ceiling, and honest re-qualification of the earlier claims.

## Generator (`dev/n6/goodput/`)

`goodput` is a std-only Rust crate (no dependencies, committed `Cargo.lock`),
built on threadripper with pinned stable Rust `rustc 1.99.1 (58cf8f9c3
2026-10-13)`, static musl; the binary sha256 is
`d8b35f0bd3854865e7334498c596bfec0849bdfe4bf8551ba0bfd8f22bbc137d` in every
receipt. It uses batched `sendmmsg`/`recvmmsg` (up to 64 datagrams per syscall)
on Linux IPv4 sockets and requests 16 MiB socket buffers through
`SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (the container `/proc/sys` is read-only and
`net.core.rmem_max` is 7,500,000).

- `sink --bind HOST:PORT`: receives datagrams whose first 8 bytes are a
  little-endian sequence number; reports sink-received payload goodput over the
  first-to-last received packet window, sequence-gap loss, reordering,
  duplicates and its own CPU (`getrusage`).
- `blast --dst HOST:PORT --payload 1200 --duration-ms 2000`: sends datagrams
  uncapped for the duration (saturation); reports offered goodput, send errors
  and its own CPU.
- `echo-server` / `echo-client`: 64-byte request/response RTT probe (500
  samples at 1 ms spacing, the shape of `net_bench` `rtt64x500`).
- `selftest`: in-process loopback accounting check (deliberate skipped sequence
  must yield `seq_gaps=1`, plus an echo round-trip). It runs at the start of
  every measurement phase.

Measurement topology is the same in-container lab condition as the earlier
receipts: `xnet-netns:alpine3.25-n3` on threadripper (32 vCPU, kernel 7.3.9,
image `sha256:63eaa9562112946147646bb5c8993aa029c623b726e4d0b86666870c514f964e`),
`--network none --privileged`, hub bridge with namespaces `a` (10.99.1.1/24),
`b` (10.99.1.2/24), `svc` (10.99.1.3/24), MTU 1420, inner `wg0`
100.64.0.1/.2 MTU 1420. Each saturation repeat runs `XNET_FLOWS` (default 4)
parallel flows of 1200-byte UDP payloads: four independent blast processes in
`a` and four sink processes in `b`, uncapped for `XNET_DURATION_MS` (default
2000 ms), 5 repeats per path.

Recorded per repeat: sink-received goodput Mbps (aggregate = sum of the
per-flow sink goodput over each flow's first-to-last received window), offered
Mbps (total blast bytes over the longest blast window), packet loss %
(`1 - sink unique / blast sent`, with per-flow sequence gaps), generator CPU
ms/GiB (sum of blast+sink `getrusage` over received GiB, and normalized to
offered bytes), adapter process CPU ms/GiB per side
(`/proc/<pid>/task/*/schedstat` running ns over the whole run window), relay
process CPU ms/GiB (`schedstat`), total measured userspace CPU ms/GiB
(generator + adapter both sides + relay), and container cgroup CPU from
`/sys/fs/cgroup/cpu.stat` `usage_usec` delta. Kernel softirq work is not
separable: the container cgroup covers container tasks and whatever kernel work
is charged to them, but not host `ksoftirqd` threads outside the container
cgroup; no claim attributes kernel WireGuard crypto to a CPU number.

## Generator ceiling

Receipts `dev/n6/goodput/receipts/ceiling.{json,txt}` (uncontended load1
6.39→5.93 ≤ 8.00):

| Path | Flows | Sink goodput median Mbps (range) | Sink Mpps | Loss % | Offered Mbps | Generator CPU ms/GiB | Container CPU ms/GiB |
| --- | --- | --- | --- | --- | --- | --- | --- |
| loopback (same ns) | 1 | 11269.61 | 1.17 | 0 | 11269.01 | 755.30 | 758.78 |
| loopback (same ns) | 4 | 36917.96 (36643.64–36934.48) | 3.85 | 0 | 36915.55 | 986.02 | 988.81 |
| raw veth/bridge (a→b, no WG) | 4 | 28726.70 (28666.50–28971.51) | 2.99 | 0 | 28724.43 | 1094.06 | 1098.00 |

The generator saturates at ≥28.7 Gbps over the same raw veth/bridge path and
≥36.6 Gbps on loopback (4 flows) at ~1.0–1.1 s CPU per GiB — more than 5×
every measured datapath below, so it is not the ceiling in any row.

## Saturation results

All runs offer 25–34 Gbps into the datapath, far above capacity, so the
recorded loss is drop-tail at saturation (offered ≫ capacity); goodput is
sink-received, not offered. Kernel WireGuard and xnet-direct rows come from
the stage that ran them; C and XSH direct started from separate kernel
WireGuard baselines in different quiet windows (4.78 vs 5.33 Gbps median).

| Path | Adapter | Repeats | Sink goodput median Mbps (range) | Loss % (median) | Offered Mbps | Gen CPU ms/GiB (offered-norm) | Adapter CPU ms/GiB α/β/total | Relay CPU ms/GiB | Total userspace ms/GiB | Container ms/GiB | vs kernel WG |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard alone | – | 5 | 4784.74 (4688.50–4821.49) | 82.58 | 30256 | 7106 (1239) | – | – | 7106 | 7132 | 100% |
| xnet direct | C | 5 | 3875.95 (3843.12–4012.48) | 83.89 | 26694 | 8743 (1406) | 1219/1050/2268 | – | 11004 | 11047 | 81.0% |
| kernel WireGuard alone | – | 5 | 5330.95 (5260.01–5527.53) | 82.65 | 34068 | 6546 (1134) | – | – | 6546 | 6567 | 100% |
| xnet direct | XSH | 5 | 637.38 (630.58–648.27) | 97.32 | 26410 | 48196 (1282) | 11143/10927/22089 | – | 70285 | 70498 | 12.0% |
| xnet relay | C | 5 | 146.49 (107.85–148.76) | 99.36 | 27794 | 186538 (1190) | 1300/1548/2836 | 53961 | 242967 | 243967 | reference |
| xnet relay | XSH | 5 | 135.23 (130.11–135.59) | 99.38 | 25442 | 211348 (1305) | 53060/51707/104767 | 58167 | 373126 | 374085 | 92.3% of C relay |

Receipts: `direct-c`, `direct-xsh`, `relay-c`, `relay-xsh`
(`.json` raw rows and `measure` lines, `.txt` wrapper with container output
and load before/after). All five wrappers record `uncontended=true`:
ceiling 6.39→5.93, direct-c 6.76→7.07, direct-xsh 7.73→6.86, relay-c
4.70→5.71, relay-xsh 7.07→7.55 (threshold 8.00 = 32/4). Source commits:
`f0b9fff` for ceiling/direct-c/relay-c/relay-xsh, `f1448de` for direct-xsh
(the only change is the relay CA `chmod 0600` fix, irrelevant to direct
traffic; a contended direct-xsh rerun at 5.93→9.95 was discarded).

RTT (64 B echo, 500 samples at 1 ms spacing, median p50/p95 µs): kernel WG
49.5/114.5 and 46.2/72.1; xnet direct C 65.6/113.5; xnet direct XSH
123.3/349.2; xnet relay C 640.4/1440.4; xnet relay XSH 516.5/1344.4.

Findings:

- **Kernel WireGuard direct saturation** is **4.79–5.33 Gbps** (medians of
  the two baseline receipts; range 4.69–5.53 Gbps), about 30× the old
  ~170 Mbps number.
- **C adapter direct** delivers **3.88 Gbps = 81.0% of its same-receipt kernel
  WireGuard baseline** (3.84–4.01 Gbps). Adapter CPU is ~1.2/1.05 s per GiB
  (≈1.2 ms/MiB, consistent with the earlier 1.27/1.26 ms/MiB figure); the
  83.9% loss is drop-tail before the adapter (adapter `drops=0`), i.e. offered
  load far above capacity.
- **XSH adapter direct** delivers **637 Mbps = 12.0% of its same-receipt
  kernel WireGuard baseline** (631–648 Mbps). The interpreted loop is
  CPU-bound on one core per side (adapter α/β 11.1/10.9 s per GiB delivered,
  ~10× the C adapter): it keeps up at ~170 Mbps paced load but its own
  per-datagram cost caps it near 0.64 Gbps at saturation.
- **Relay** saturation is **146.5 Mbps (C adapter) and 135.2 Mbps (XSH
  adapter = 92.3% of C)**. The relay process (`src/relay/relay.xsh`) is
  single-core CPU-bound at ~54–58 s CPU/GiB delivered (≈15–17k frames/s at
  1276 B/frame) with `rejections=0 backpressure=0`; the C adapter throttle is
  upstream kernel UDP drops, not adapter `drops`. The XSH adapter's relay
  path additionally costs ~53/52 s CPU/GiB per side (each adapter near a full
  core), so both relay variants are bounded by interpreted XSH CPU, not by the
  transport adapters' capacity.

## Quiet-host confirmation (load1 ≤ 1.5 gate)

Receipts `dev/n6/goodput/receipts/quiet/` (summary
[`quiet/summary.md`](../dev/n6/goodput/receipts/quiet/summary.md)); run
requested 2026-12-29T23:22Z while threadripper was expected to be quiet.
Harness `dev/n6/goodput/run-host.xsh --load-gate 1.5 --repeats 7`
(`--load-gate N` / `XNET_GOODPUT_LOAD_GATE` replaces the default
`load1 <= cpus/4` threshold for one run; wrappers record `load_gate`,
`load1_before`/`load1_after`, `quiet` and `uncontended`, and the JSON
`environment.load_gate`), same binary sha256 `d8b35f0b…`, image
`sha256:63eaa956…`, kernel 7.3.9, source `13c445c` (the load-gate harness
commit; generator, adapter and relay code byte-identical to the
standard-gate receipts). 4 flows × 1200 B × 2000 ms, 7 repeats per
saturation path (the ceiling loopback/veth paths stay at 3 repeats in
`measure.xsh`).

Load: the 1.5 gate was **not** reached. Threadripper was shared with other
lanes building and testing: across 591 5-second polls (23:54–00:55Z) load1
ranged 2.78–56.59 (min 2.78, p10 4.56, median 11.60, p90 33.76); a
pre-check window (23:23–23:47Z) saw the same floor (~2.7) and spikes to
59.5. Each stage launched at a local dip; the wrappers record load1
before → after: ceiling 3.09→4.45, direct-c 2.73→7.20, direct-xsh
3.13→5.85, relay-c 2.73→3.07, relay-xsh 3.90→14.48. Every wrapper records
`load_gate=1.5`, `quiet=false` and `uncontended=false` (load1 before, and
before/after, above 1.5); the before-load is lower than the standard-gate
receipts (4.70–7.73 before, 5.71–7.55 after), so this is the lower-load
reference, not a ≤ 1.5 quiet-host run.

| Path | Adapter | Repeats | Sink goodput median Mbps (range) | Previous median → delta | Loss % (median) | Offered Mbps | Gen CPU ms/GiB (offered-norm) | Adapter CPU ms/GiB α/β/total | Relay CPU ms/GiB | Total userspace ms/GiB | Container ms/GiB | vs kernel WG |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard alone | – | 7 | 5714.22 (5026.52–5791.61) | 4784.74 → +19.4% | 81.29 | 33691 | 6122 (1140) | – | – | 6122 | 6142 | 100% |
| xnet direct | C | 7 | 4097.85 (4001.04–4409.61) | 3875.95 → +5.7% | 83.04 | 26918 | 8278 (1398) | 1126/961/2090 | – | 10359 | 10400 | 71.7% |
| kernel WireGuard alone | – | 7 | 5463.62 (5337.37–5531.86) | 5330.95 → +2.5% | 83.45 | 36376 | 6310 (1050) | – | – | 6310 | 6327 | 100% |
| xnet direct | XSH | 7 | 654.07 (625.89–676.62) | 637.38 → +2.6% | 97.36 | 27285 | 47193 (1252) | 10836/10610/21446 | – | 68640 | 68827 | 12.0% |
| xnet relay | C | 7 | 158.26 (157.73–162.25) | 146.49 → +8.0% | 99.29 | 27553 | 171795 (1217) | 1185/1456/2642 | 50024 | 224230 | 225050 | reference |
| xnet relay | XSH | 7 | 143.96 (77.26–145.93) | 135.23 → +6.5% | 99.30 | 24154 | 197851 (1381) | 49590/49589/99104 | 54116 | 350900 | 351842 | 91.0% of C relay |

Generator ceiling in the same run: loopback 1-flow 10651.51 Mbps (previous
11269.61, -5.5%), loopback 4-flow 33665.60 (32674.70–35405.11; 36917.96,
-8.8%), raw veth/bridge 4-flow 24562.92 (23288.17–24593.99; 28726.70,
-14.5%), with generator CPU/GiB up 7.6–18.3% (755→813, 986→1101,
1094→1294 ms/GiB); still ≥24.6 Gbps raw veth and ≥32.7 Gbps loopback,
≥4.3× the fastest datapath (kernel WireGuard 5714 Mbps).

RTT p50/p95 µs, quiet vs previous: kernel WireGuard 52.5/637.5 vs
49.5/114.5 (direct-c receipt) and 49.2/74.8 vs 46.2/72.1 (direct-xsh
receipt); xnet direct C 69.4/242.8 vs 65.6/113.5; xnet direct XSH
107.6/186.2 vs 123.3/349.2; xnet relay C 228.9/445.5 vs 640.4/1440.4;
xnet relay XSH 1245.0/2612.4 vs 516.5/1344.4.

Findings:

- The numbers reproduce within host noise: C direct 4097.85 vs 3875.95 Mbps
  (+5.7%), XSH direct 654.07 vs 637.38 (+2.6%), relay C 158.26 vs 146.49
  (+8.0%), relay XSH 143.96 vs 135.23 (+6.5%); ordering and every ≥95% gate
  verdict are unchanged.
- The kernel WireGuard baseline is the noisiest number across runs: its
  four medians are 4784.74, 5330.95, 5714.22 and 5463.62 Mbps (full repeat
  range 4688.50–5791.61). The quiet direct-c baseline is the highest
  measured, so C direct over its own same-receipt baseline moved 81.0% →
  71.7% (75.0% against the quiet direct-xsh baseline) — the ≥95% direct gate
  still fails by a wide margin; XSH direct is 12.0% in both runs.
- Relay XSH/C moved 92.3% → 91.0% (below ≥95% in both). Quiet relay C was
  clean (157.7–162.2 Mbps, load1 2.73→3.07) and its RTT p50 is 228.9 µs
  (previous 640.4 µs; the previous relay-C median included two contended
  tail repeats at 110.1/107.9 and its RTT was measured in that tail). Quiet
  relay-XSH repeats 6–7 dropped to 77.26/96.5 Mbps after load1 rose to
  14.48 and its RTT p50 is 1245.0 µs, so the relay-XSH tail is contended
  (the median 143.96 is from repeats 1–5).
- Direct-c's after-load1 rose to 7.20 and its kernel-WG RTT p95 is 637.5 µs
  (596.2–923.4 per repeat vs 83.8–194.6 previously); the saturation rows
  are stable except one kernel-WG repeat at 5026.52 Mbps.
- Generator ceiling moved down 5.5–14.5% (generator CPU/GiB up 7.6–18.3%)
  while the kernel-WG baseline moved up; both are consistent with run-to-run
  host frequency/noise differences — nothing in the harness or generator
  changed between the two runs.

The quiet run does not replace the standard-gate receipts; it is the
lower-load confirmation of the same conclusion.

### Multi-flow scaling (quiet low-load window)

Receipts `dev/n6/goodput/receipts/quiet/scaling-flows{1,2,8}-direct-c.{json,txt}`
and `scaling-flows1-{relay-c,relay-xsh}.{json,txt}` (3 repeats each,
1200 B × 2000 ms, `--load-gate 1.5`; wrapper load1 before → after
2.42→3.43, 3.75→5.05, 2.55→4.50, 3.22→3.38, 2.86→3.12); the 4-flow column
is the quiet confirmation run above.

| Flows | kernel WireGuard Mbps (range) | WG offered / loss | C direct Mbps (range) | C offered / loss | C vs WG | relay C Mbps | relay XSH Mbps | Gen CPU offered-norm ms/GiB (WG/C) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 5309.29 (5181.90–5836.50) | 5836 / 0.40% | 4371.97 (4057.40–4401.80) | 6995 / 30.73% | 82.3% | 159.12 (159.0–159.6) | 149.42 (149.3–151.0) | 1775/1512 |
| 2 | 6023.55 (5885.30–6106.00) | 18051 / 63.72% | 4239.35 (4090.50–4327.00) | 11372 / 58.58% | 70.4% | – | – | 1125/1780 |
| 4 | 5714.22 (5026.52–5791.61) | 33691 / 81.29% | 4097.85 (4001.04–4409.61) | 26918 / 83.04% | 71.7% | 158.26 (157.73–162.25) | 143.96 (77.26–145.93) | 1140/1398 |
| 8 | 5632.46 (5588.30–5666.20) | 29115 / 78.60% | 3633.16 (3559.10–3671.20) | 28936 / 85.96% | 64.5% | – | – | 2411/2412 |

- Kernel WireGuard does not scale beyond 4 flows: 5.31–6.02 Gbps across 1,
  2, 4 and 8 flows. The 1-flow offered load is 5.8 Gbps at 0.40% loss (one
  blast process only just reaches kernel WireGuard capacity); 2, 4 and 8
  flows offer 18–34 Gbps and all land at 5.6–6.0 Gbps. The datapath is
  capacity-bound at ~5–6 Gbps, not flow-count bound.
- C direct declines from 4.37 Gbps at 1 flow to 3.63 Gbps at 8 flows
  (-17%): 1 flow offers 7.0 Gbps at 30.7% loss (near-saturated), 2/4/8 flows
  offer 11–29 Gbps. The 8-flow rows carry generator fan-out overhead — the
  generator's offered-normalized CPU/GiB doubles from 1140→2411 ms/GiB
  (kernel WireGuard) and 1398→2412 ms/GiB (C) at 8 flows (16 generator
  processes) — so the 8-flow C decline bounds what extra flows buy (nothing)
  rather than proving a low-flow datapath win.
- Relay C and XSH are unchanged between 1 and 4 flows (159.12 vs 158.26,
  149.42 vs 143.96 Mbps): bounded by the single-threaded interpreted relay
  server, not by flow count.

## DERP/Tailscale saturation (unpaced tsudp, matched MTU 1420)

Receipts `dev/bench/receipts/n6-derp-saturation-unpaced{,-r2,-r3}.{json,md}`
(3 repeats, 2026-12-30T05:58:39–06:01:13Z) plus the smaller-count probe
`n6-derp-saturation-count10000.{json,md}` (06:01:22–06:02:08Z) and the larger
`n6-derp-saturation-count100000.{json,md}` (06:04:08–06:04:59Z). Same pinned container image
`sha256:63eaa956…`, kernel 7.3.9, Alpine 3.25.1, pinned Tailscale/derper
`b3c6c817` (1.107.0) and Headscale `69349bdc`, Go 1.27.5, tsnet userspace
netstack MTU 1420 (matched to the xnet kernel WireGuard MTU 1420 and observed
as `tstun.DefaultTUNMTU()`=1420 on both ends), DERP-only enforcement over the
same a/b/svc veth bridge. Workload: unpaced one-way blast
(`XNET_BLAST_COUNT=50000`, `XNET_BLAST_PAYLOAD=1200`, `XNET_TS_BLAST_BATCH=0`,
`XNET_TS_BLAST_SPACING_US=0`), `XNET_REMEASURE_XNET=0`; ECHO RTT 64 B × 500 at
1 ms spacing in the same receipt. Command: `sh tests/netns/tailscale_bench_host.sh`
with `XNET_RECEIPT_PREFIX=n6-derp-saturation-unpaced XNET_TSNET_MTU=1420
XNET_BLAST_COUNT=50000 XNET_TS_BLAST_BATCH=0 XNET_TS_BLAST_SPACING_US=0
XNET_REMEASURE_XNET=0`.

The DERP measurement leg is Tailscale's Go `tsnet` userspace netstack +
WireGuard-go + DERP TLS framing driven by the compiled Go `tsudp` binary
(sha256 `1c0f3c0b…`, built from pinned tailscale `b3c6c817`); it is **not** the
Rust `goodput` generator and not xnet.

| Repeat | Container | Host load1 before → after (receipt load1) | Offered Mbps | Sink received/requested | Loss % | Sink Mbps | Sink window ms | RTT p50/p95 µs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `900776467701` | 7.46 → 7.97 (7.88) | 1978.32 | 49424/50000 | 1.15 | 1892.83 | 250 | 208.9/292.1 |
| 2 | `cd1c9c378931` | 7.97 → 8.59 (8.64) | 1826.30 | 48819/50000 | 2.36 | 1787.74 | 262 | 183.2/239.4 |
| 3 | `c62a0c653cb5` | 8.59 → 9.08 (8.39) | 1981.07 | 49571/50000 | 0.86 | 1971.69 | 241 | 137.4/246.6 |
| median | – | – | 1978.32 | 49424/50000 | 1.15 | 1892.83 | – | 183.2/246.6 |

A single smaller-count run (`n6-derp-saturation-count10000`, 1200 B × 10000) ran
under a higher host load (load1 9.14 → 12.46, receipt 12.46): offered 1409.71
Mbps, sink 8544/10000 = 1225.15 Mbps over 66 ms, loss 14.56%, RTT p50/p95
294.9/670.6 µs. Its loss is higher than the three 50000 repeats (0.86–2.36%)
and coincides with the higher load, so it does not show the expected
lower-count knee and is not used for the saturation number. A larger
1200 B × 100000 probe (`n6-derp-saturation-count100000`, 120 MB, load1
11.36 → 12.52) completed: offered 1690.08 Mbps, sink 98103/100000 (1.90% loss)
at 1604.94 Mbps over a 586 ms window, RTT p50/p95 231.8/306.3 µs. An unpaced
200000-packet attempt (240 MB) stalled: the tsnet blast's
`conn.Write` blocked after ~27k packets (sink window 271 ms, 26937/200000 at
952.74 Mbps), the sink exited on its 5 s idle timeout and the run had to be
abandoned; `tests/netns/tailscale_bench.sh` now runs the blast under
`timeout 180` so that a stalled path fails the harness instead of hanging it
(commit `ebbce38`), and the saturated count chosen is 50000 (60 MB).

Comparison (cross-session; different generators, stacks and offered rates, no
same-session claim):

| Leg | Generator | Session | Sink Mbps median (range) | Offered Mbps |
| --- | --- | --- | --- | --- |
| Tailscale DERP, tsnet userspace, MTU 1420, unpaced | Go `tsudp` (compiled, 3 repeats) | 2026-12-30T05:58–06:01Z | 1892.83 (1787.74–1971.69) | 1978.32 (1826.30–1981.07) |
| Tailscale DERP, tsnet userspace, MTU 1420, paced batch 20/1 ms | Go `tsudp` | committed `n3-derp-tailscale-mtu-matched` | 171.65 (2000/2000) | 168.08 |
| xnet relay, C adapter | Rust `goodput`, 4 flows | standard-gate receipts | 146.49 (107.85–148.76) | 27794 |
| xnet relay, XSH adapter | Rust `goodput`, 4 flows | standard-gate receipts | 135.23 (130.11–135.59) | 25442 |
| xnet relay, C adapter | Rust `goodput`, 4 flows | quiet-window receipts | 158.26 (157.73–162.25) | 27553 |
| xnet relay, XSH adapter | Rust `goodput`, 4 flows | quiet-window receipts | 143.96 (77.26–145.93) | 24154 |

Unpaced DERP delivered 1892.83 Mbps median at 1.15% loss, ~12–13× the xnet
relay saturation (146.49 / 135.23 Mbps; quiet 158.26 / 143.96). This is a
cross-session comparison: the DERP leg is Tailscale's Go userspace stack
offering ~1.8–2.0 Gbps from one tsnet UDP socket (the Go sender's own write
rate over tsnet), while the xnet relay rows come from the Rust `goodput`
generator offering 24–28 Gbps in 4 flows (separate sessions, different
generators and stacks); it is not a same-session parity claim. The receipt's
`xnet_comparison` block compares against the pinned paced `n3-bench.md` and is
not used for the saturation comparison. Host load was 7.46–9.08 (load1 straddled
the 8.00 = 32/4 gate; these are not quiet-window runs) and the receipts record
`contended=false` by their own load1 ≤ cpu_count rule.

## What the old `net_bench` numbers actually measured

In the direct-c phase, `tests/netns/net_bench` 1200 B × 20000 on the kernel
WireGuard baseline (3 repeats) delivered sink **169.59 / 170.09 / 170.91
Mbps** (offered 169.42–170.73). The compiled generator on the same baseline
delivered **4784.74 Mbps** median — **28.1×** the interpreted probe. The old
~170 Mbps ceiling was the probe's pacing (1 ms per 20 packets), not the
datapath. Every earlier parity figure listed above was measured under that
pacing, which is why kernel WireGuard, the C adapter and the XSH adapter all
landed within a few percent of each other: they were all below the probe's
own ceiling. The matched-MTU DERP leg used `tsudp.go` (compiled Go) but was
also paced (batch 20 per 1 ms, ~168 Mbps offered), so its 96.99–98.5% rows are
also paced-load comparisons, not saturation; the unpaced tsudp saturation
measurement is in [DERP/Tailscale saturation](#derptailscale-saturation-unpaced-tsudp-matched-mtu-1420)
above.

## Re-qualified claims and case notes

- **Direct ≥95% gate (`N5-E-BENCH-002`, `N6-B-UNIT-003`)**: does **not** hold
  at saturation. Old 100.14%/99.44% (XSH) and 100.78%/99.88% (C) were
  generator-limited. At saturation: C 81.0% of kernel WireGuard, XSH 12.0%.
  Relative order is kernel WireGuard > C adapter ≫ XSH adapter.
- **Relay ≥95% gates**: the old 98.4% of C / 98.6% of DERP / 98.5% matched-MTU
  and 96.99% of DERP were generator-limited. At saturation XSH relay is 92.3%
  of C (below the ≥95% gate); both are bounded by the interpreted relay
  server at ~135–146 Mbps. Unpaced matched-MTU DERP saturation is now measured
  at 1892.83 Mbps median (1.15% loss) with the compiled Go `tsudp` sender in
  a separate session (not the Rust generator; cross-session), ~12–13× the
  xnet relay saturation; baseline parity was measured against the paced
  171.65 Mbps DERP leg, so no saturation DERP parity claim is made.
- **Statuses**: case statuses are not flipped silently. `N5-E-BENCH-002`
  stays `planned` (size and idle-memory unmet; direct gate now not met at
  saturation); `N6-B-UNIT-003` stays `implemented` with its notes annotated
  that its parity claims are generator-limited and the saturation numbers
  above apply; `N5-E-BENCH-001` stays `passing` as the recorded paced
  comparison with its notes annotated that the ≥95% DERP comparison was
  generator-limited and the compiled re-measurement is in
  `dev/n6/goodput/receipts/`.
- The earlier receipts under `dev/n6/adapter/receipts/`, `dev/n5/closure/receipts/`
  and `dev/bench/receipts/` are retained unchanged as historical paced
  measurements.

## Sustainable low-loss throughput (offered-rate sweep) — plan (`N6-E-BENCH-002`)

Status: **plan only** (owner steering 2026-12-30T18:32Z,
[docs/owner-decisions.md](owner-decisions.md)); no harness change in this
lane. Case `N6-E-BENCH-002` stays `planned`. Companion workload plan:
[docs/n6-qualification-workloads.md](n6-qualification-workloads.md).

### Why

The saturation rows above offer 24–36 Gbps into the datapaths and record
81–99% drop-tail loss: they measure capacity under drop-tail overload, not
the usable operating point. Owners need the loss-vs-offered curve and the
highest offered rate that holds loss ≤ 1% (and a stricter ≤ 0.1%) with stable
RTT, for the interpreted and compiled paths.

### Method (planned change to `dev/n6/goodput`; not in this lane)

- **Paced generator**: add `--rate-mbps N` to `dev/n6/goodput` `blast`
  (token-bucket or inter-packet pacing; keep batched `sendmmsg` up to 64
  datagrams and the existing `--payload`, `--duration-ms`, `--sndbuf`,
  `--local` flags). `--count`/`--duration-ms` without `--rate-mbps` stay the
  unpaced saturation mode used by the current receipts. Rate is the offered
  UDP payload rate (1200 B payloads; the 8-byte little-endian sequence prefix
  is part of the payload, matching blast/sink Mbps accounting); with
  `XNET_FLOWS` parallel flows each flow is paced at `rate / flows` so
  aggregate offered is the requested rate. Pacing must not busy-spin or add
  generator CPU beyond the existing ~1.1–1.4 s/GiB offered-normalized; the
  generator's own CPU per GiB is recorded as today.
- **Offered-rate points**: 5–8 points per path bracketing the knee, e.g.
  25/50/75/90/100/110/125/150% of the path's measured saturation delivered
  rate. Current ranges to bracket: relay paths ≈ 100–250 Mbps (quiet relay C
  158.26, XSH 143.96; standard-gate 146.49/135.23 Mbps), direct paths ≈
  1–5.5 Gbps (kernel WG 4.78–5.71 Gbps medians; C direct 3.88–4.10; XSH
  direct 0.64–0.65); a compiled relay path uses its own measured saturation
  once it exists (initially bracket 100–250 Mbps or wider until measured).
  5 repeats per point, 2–5 s per point (`--duration-ms`, default 3000), same
  container, image, MTU 1420 topology and load gate (`load1 <= cpus/4`;
  `--load-gate 1.5` for quiet runs, recording actual load1 before/after).
- **Paths**: kernel WireGuard direct; xnet direct C; xnet direct XSH; relay C
  + C adapter; relay XSH + XSH adapter; relay compiled + C/XSH adapter (once
  `xnet-relay` exists, `N6-B-UNIT-004`); DERP reference optional and clearly
  labelled — Go `tsudp` is already paced (batch/spacing knobs) and is a paced
  reference point only, not the Rust `goodput` generator and cross-session.
- **Recorded per repeat**: offered Mbps; delivered sink goodput Mbps
  (sink-received over its window and over the run duration); loss %
  (`1 - sink unique / blast sent`), sequence gaps/reordering/duplicates;
  generator send errors; RTT p50/p95 (64 B echo, 500 samples at 1 ms spacing,
  before/after the point on the same path); adapter CPU ms/GiB per side and
  total, relay process CPU ms/GiB, generator CPU ms/GiB (delivered- and
  offered-normalized), total userspace and container cgroup CPU ms/GiB;
  adapter `drops`/`oversized`; relay `rejections`/`backpressure`/`forwarded`
  counters. Host/image/kernel/digests/load recorded as in the existing
  receipts; `qualification_claim=false`.

### Report and gate proposal

Per path, a table of offered rate vs delivered goodput, loss %, RTT p50/p95,
CPU/GiB and knee shape (offered rate where loss leaves ≤ 0.1% / ≤ 1% / climbs
toward saturation), with the **sustainable operating point** defined as the
highest offered rate whose median loss over repeats is ≤ 1% (and the stricter
≤ 0.1% point) with stable RTT (p95 not collapsing/tripling vs the previous
point). Report `sustainable_mbps_loss1` and `sustainable_mbps_loss01` per
path as median (range) across repeats.

Gate proposals (**not frozen**; confirm with owner):

- relay paths: sustainable Mbps at ≤ 1% loss ≥ 95% of the interpreted-relay
  reference in the same session (proposed);
- compiled relay vs interpreted relay: ratio at each offered point and at the
  ≤ 1% operating point recorded; a threshold is frozen with the first
  `xnet-relay` receipt (`N6-B-UNIT-004`);
- direct paths: keep the ≥ 95% of kernel WireGuard direct gate at saturation
  and add the ≤ 1% sustainable point alongside it.

### Case `N6-E-BENCH-002` (planned)

"Sustainable low-loss throughput curves (offered-rate sweep, ≤ 1% loss
operating point) for kernel WG, direct C/XSH, relay C/XSH and compiled
relay." Method `benchmark`. Evidence pointers: this document,
`docs/n6-qualification-workloads.md`, `dev/n6/goodput/README.md`,
`dev/n6/goodput/src/main.rs`, `dev/n6/goodput/measure.xsh`,
`dev/n6/goodput/run-host.xsh`, `dev/n6/goodput/receipts/goodput-summary.md`.
Notes: planned; needs the paced-goodput `--rate-mbps` knob (planned code
change, not in this docs lane); compiled-relay row waits on `N6-B-UNIT-004`.

## What remains unmeasured

- Cross-host / WAN paths: every measurement is single-host in-container
  veth/bridge; no physical NIC, no CPU isolation, no remote peer.
- Kernel WireGuard crypto/softirq CPU: only generator, adapter, relay and
  container cgroup CPU are measured; host `ksoftirqd` work is outside the
  container cgroup and is not attributed. Kernel CPU per GiB for kernel
  WireGuard and for the kernel WG halves of the xnet paths is therefore not
  reported separately.
- DERP/Tailscale saturation beyond one unpaced tsnet UDP flow: the matched-MTU
  DERP leg was measured unpaced at 50000 × 1200 B (1892.83 Mbps sink median,
  1.15% loss) with the compiled Go `tsudp` sender; a 200000-packet unpaced
  blast stalled the tsnet sender (see the DERP saturation section) and no
  multi-flow or Rust-generator DERP saturation exists.
- Adapter socket-buffer limits for the XSH loop (`net.udp_bind` cannot set
  SO_RCVBUF/SO_SNDBUF) still apply; the saturation numbers show the resulting
  capacity, not a tuned buffered variant.
- Multi-flow scaling beyond 4 flows is measured on the quiet low-load window
  (`receipts/quiet/scaling-*`): kernel WireGuard stays at 5.3–6.0 Gbps across
  1, 2, 4 and 8 flows, C direct declines 4.37→3.63 Gbps from 1 to 8 flows, and
  relay C/XSH are unchanged at 1 vs 4 flows. What remains unmeasured is
  beyond 8 flows and a tuned multi-core generator fan-out.
- Sustainable low-loss operating points (loss-vs-offered curves, ≤ 1% and
  ≤ 0.1% loss): unmeasured; the saturation rows above are drop-tail overload.
  Plan and planned case `N6-E-BENCH-002` above.
