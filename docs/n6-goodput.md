# N6 compiled-generator goodput re-measurement (`N5-E-BENCH-002` / `N6-B-UNIT-003`)

Status: measured with an independent compiled generator on threadripper
(`qualification_claim=false`, lab single-host in-container veth/bridge).
Receipts: `dev/n6/goodput/receipts/` (summary:
[`goodput-summary.md`](../dev/n6/goodput/receipts/goodput-summary.md));
quiet-host confirmation run in `dev/n6/goodput/receipts/quiet/` (summary:
[`quiet/summary.md`](../dev/n6/goodput/receipts/quiet/summary.md));
offered-rate sweep (`N6-E-BENCH-002`) reduced receipts in
`dev/n6/goodput/receipts/sweep/` (summary:
[`sweep/summary.md`](../dev/n6/goodput/receipts/sweep/summary.md)) and full
5-repeat receipts in `dev/n6/goodput/receipts/sweep-full/sweep/` (summary:
[`sweep-full/sweep/summary.md`](../dev/n6/goodput/receipts/sweep-full/sweep/summary.md));
DERP/Tailscale unpaced saturation receipts in `dev/bench/receipts/`
(`n6-derp-saturation-unpaced`, `-r2`, `-r3`, `count10000`, `count100000`);
optimized hybrid relay execution-efficiency baseline (`N6-B-UNIT-005`) in
`dev/n6/goodput/receipts/opt-baseline/` (summary:
[`opt-baseline/summary.md`](../dev/n6/goodput/receipts/opt-baseline/summary.md),
[docs/n6-execution-efficiency.md](n6-execution-efficiency.md));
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

## Sustainable low-loss throughput (offered-rate sweep) — measured (`N6-E-BENCH-002`)

Status: **full interpreted-path sweep measured 2026-12-31** (reduced sweep
2026-12-30; owner steering 2026-12-30T18:32Z,
[docs/owner-decisions.md](owner-decisions.md)). Case `N6-E-BENCH-002` is
`implemented` (not passing): the paced generator, sweep driver, summarizer,
a reduced five-path receipt set and a full 5-repeat full-points receipt set
for the interpreted paths (kernel WG, xnet direct C/XSH, relay C/XSH) exist;
the compiled-relay row (waiting on `N6-B-UNIT-004`) remains. Companion
workload plan: [docs/n6-qualification-workloads.md](n6-qualification-workloads.md).

### Why

The saturation rows above offer 24–36 Gbps into the datapaths and record
81–99% drop-tail loss: they measure capacity under drop-tail overload, not
the usable operating point. Owners need the loss-vs-offered curve and the
highest offered rate that holds loss ≤ 1% (and a stricter ≤ 0.1%) with stable
RTT, for the interpreted and compiled paths.

### Tooling (landed)

- **Paced generator** (`dev/n6/goodput/src/main.rs`, std-only, no
  dependencies, `Cargo.lock` unchanged): `blast --rate-mbps F` paces the
  offered payload rate at `F` Mbps (payload bits = payload bytes × 8) with a
  token bucket over the existing batched `sendmmsg` sends. Wall time from a
  monotonic `Instant` refills the bucket; whole datagrams are released in
  bursts of about 3 ms of offered payload per wake-up (at least one datagram;
  split into 64-datagram `sendmmsg` batches when the rate is high enough),
  with 1 ms of extra credit so timer overshoot is spent on the next burst
  instead of lowering the rate, and the blast sleeps to the deadline instead
  of spinning. The paced output line appends `rate_target_mbps`,
  `rate_actual_mbps` (payload bits over the actual first-to-last sent
  window), `rate_error_percent` and `sent_window_ms`; `offered_mbps` is over
  that sent window when paced. Without `--rate-mbps` the blast is the
  unchanged unpaced saturation mode and output line. With `XNET_FLOWS`
  parallel flows the sweep paces each flow at `offered_rate / flows`.
  `selftest` adds a 50 Mbps / 500 ms loopback paced blast (±10% tolerance,
  `paced_selftest=ok` line; ~1.5 s total selftest) and `cargo test --offline
  --locked` runs pacer unit tests (50/5000 Mbps batch sizing and a
  100 Mbps / 300 ms loopback paced blast).
- **Sink `--wait-for-one`** (`dev/n6/goodput`): `run_sink` without
  `MSG_WAITFORONE` blocks in `recvmmsg` until a full 64-datagram batch or the
  200 ms socket timeout; a low-rate or short paced run's partial tail then
  waits out the timeout and stretches the sink's first-to-last read window
  (e.g. 100 Mbps offered over 500 ms read as 74 Mbps at 0% loss). The sweep
  passes `sink --wait-for-one` (MSG_WAITFORONE: return as soon as one
  datagram is available) so the window tracks arrivals; unpaced saturation
  receipts keep the default sink behavior unchanged. The paced 3 ms burst
  window also keeps the sink ahead of the sender.
- **Sweep driver** (`dev/n6/goodput/measure.xsh`): phases `sweep-baseline`
  (kernel WireGuard baseline), `sweep-direct` and `sweep-relay` reuse the
  existing topology, WireGuard, controller, daemon/adapter and relay setup;
  `XNET_SWEEP_RATES_MBPS` gives the offered-rate points (defaults: baseline
  and direct `1000,2500,3500,4500,5500` Mbps; relay `50,100,125,150,200`
  Mbps), `XNET_REPEATS` repeats per point and `XNET_DURATION_MS` per point.
  Each point runs `XNET_FLOWS` parallel paced blasts + sinks and records
  offered Mbps, paced actual Mbps and error %, sink goodput, loss %
  (`1 - sink unique / blast sent`), sequence gaps/reordering/duplicates, send
  errors, generator CPU, adapter CPU per side and drops, relay CPU, container
  cgroup CPU per GiB; one 64-byte echo RTT (500 samples at 1 ms) runs per
  path. The JSON receipt (`schema=xnet-goodput-sweep-v1`) carries `path`,
  `rates_mbps`, `points[]`, `rtt[]`, `paced_selftest`, and
  `reduced`/`reduced_reason` (`reduced=true` when repeats < 5 or fewer than
  5 points, the plan's minimums). One receipt set goes to
  `$XNET_RECEIPT_DIR/$XNET_RECEIPT_NAME`.
- **Host driver** (`dev/n6/goodput/run-host.xsh --only sweep`): five sweep
  stages (`sweep-kernel-wg`, `sweep-direct-c`, `sweep-direct-xsh`,
  `sweep-relay-c`, `sweep-relay-xsh`), each with its own container, load gate
  (`load1 <= cpus/4`; `--load-gate` override), wrapper `.txt` and JSON
  receipt under `<receipt-dest>/sweep/` (`dev/n6/goodput/receipts/sweep/` by
  default). `--sweep-rates` (env `XNET_SWEEP_RATES_MBPS`) overrides the
  points; `--only all` still runs only the saturation stages. After the sweep
  stages it runs `dev/n6/goodput/sweep-summary.xsh` over the sweep receipts.
- **Summarizer** (`dev/n6/goodput/sweep-summary.xsh`): groups points per path
  and offered rate across repeats and writes `summary.md` with median/range
  delivered goodput, loss %, sink arrival window median (`sink_elapsed_ms`),
  RTT p50/p95, CPU per GiB and the sustainable operating points:
  `sustainable_mbps_loss1` = highest offered rate whose median loss over
  repeats is ≤ 1%, `sustainable_mbps_loss01` the same at ≤ 0.1%, with the
  next tested point and the knee shape. Both are packet-loss thresholds
  only: when socket buffers absorb the excess, loss stays near zero while
  packets queue and drain after the blast, so the sink arrival window
  stretches past the blast duration and the delivered median falls below
  the offered rate; such sustainable points are annotated `loss-only` with
  the median window and delivered median.

### Reduced sweep results (2026-12-30)

Receipts: `dev/n6/goodput/receipts/sweep/sweep-{kernel-wg,direct-c,direct-xsh,relay-c,relay-xsh}.{json,txt}`
and the generated [`sweep/summary.md`](../dev/n6/goodput/receipts/sweep/summary.md)
(full per-rate tables with CPU per GiB, RTT and ranges). Run on threadripper:
`xsh dev/n6/goodput/run-host.xsh --only sweep --repeats 3 --duration-ms 2000
--max-wait-secs 120` — 3 repeats, 2 s points, 5 offered-rate points per path
(defaults, `reduced=true`: `repeats=3 below plan 5`), 4 flows × 1200 B
(per-flow offered rate = point / 4), kernel WireGuard baseline and xnet
direct C/XSH and relay C/XSH. Generator `goodput` binary sha256
`ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886` (rustc
1.99.1, Cargo.lock `d7969f18…`, 808,784 B), harness source `b2b93f7` (the
paced generator and sweep driver are from `dd6a8df`; `b2b93f7` changes only
`dev/n6/goodput/receipts/goodput-summary.md`), image
`xnet-netns:alpine3.25-n3` id `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`
(rebuilt since the saturation receipts' `63eaa956…`; same image name, kernel
7.3.9-0-stable, `--privileged --network none`, hub bridge/veth MTU 1420), load
gate 8.00 (`cpus/4`). Every receipt is `status=ok`,
`qualification_claim=false`, every phase `selftest` PASS and
`paced_selftest=ok` (e.g. 50.00 Mbps target, 50.30 offered, 0.60% error).
Threadripper was **contended** (other lanes built and tested during the
run): no stage was uncontended (`load1` above the 8.00 = cpus/4 gate; four
wrappers record `quiet=false uncontended=false`, `sweep-relay-xsh` records
`quiet=true` at load1 8.00 before rising to 13.1 after, `uncontended=false`).
Actual load1 before → after: kernel-wg 12.3→14.1, direct-c 23.7→33.3,
direct-xsh 9.6→8.7, relay-c 11.7→8.7, relay-xsh 8.0→13.1. The reduced
sweep is therefore the contended-state first receipt, not a quiet-host
confirmation; the full sweep should be run in a quiet window.

| Path | Offered Mbps | Delivered median Mbps (range) | Loss % median (range) | Gen / adapter / relay / container CPU ms/GiB |
| --- | --- | --- | --- | --- |
| kernel-wg | 1000 | 1001.4 (1001.4–1001.6) | 0.000 (0.000–0.000) | 3067 / 0 / 0 / 3195 |
| kernel-wg | 2500 | 2503.2 (2501.8–2505.0) | 0.000 (0.000–0.034) | 2884 / 0 / 0 / 2941 |
| kernel-wg | 3500 | 3497.9 (3497.9–3498.7) | 0.166 (0.156–0.207) | 2897 / 0 / 0 / 2943 |
| kernel-wg | 4500 | 4408.9 (4371.4–4481.9) | 2.164 (0.496–2.954) | 2849 / 0 / 0 / 2885 |
| kernel-wg | 5500 | 4400.4 (4165.4–4493.2) | 20.041 (18.344–24.315) | 3385 / 0 / 0 / 3414 |
| xnet-direct-c | 1000 | 1001.0 (1000.1–1001.0) | 0.000 (0.000–0.000) | 3552 / 3387 / 0 / 7608 |
| xnet-direct-c | 2500 | 2463.1 (2238.1–2470.8) | 1.063 (0.847–10.229) | 3422 / 3502 / 0 / 7182 |
| xnet-direct-c | 3500 | 2668.7 (2612.0–2766.6) | 23.174 (20.500–24.926) | 4203 / 3639 / 0 / 8122 |
| xnet-direct-c | 4500 | 2830.4 (2824.3–2902.0) | 36.763 (35.127–36.772) | 5110 / 3462 / 0 / 8806 |
| xnet-direct-c | 5500 | 2899.0 (2877.4–2976.8) | 47.010 (45.473–47.237) | 6004 / 3402 / 0 / 9595 |
| xnet-direct-xsh | 1000 | 565.1 (471.3–624.3) | 43.561 (37.657–52.958) | 4810 / 28211 / 0 / 33529 |
| xnet-direct-xsh | 2500 | 537.9 (517.1–572.8) | 78.499 (77.119–79.349) | 9031 / 29272 / 0 / 38885 |
| xnet-direct-xsh | 3500 | 611.4 (604.0–626.6) | 82.551 (82.121–82.765) | 9619 / 25834 / 0 / 35941 |
| xnet-direct-xsh | 4500 | 654.0 (634.1–659.3) | 85.478 (85.368–85.924) | 11561 / 23932 / 0 / 35946 |
| xnet-direct-xsh | 5500 | 646.1 (643.9–647.1) | 88.266 (88.252–88.306) | 14291 / 24214 / 0 / 39147 |
| xnet-relay-c | 50 | 50.1 (50.0–50.1) | 0.000 (0.000–0.000) | 4120 / 5751 / 82210 / 97887 |
| xnet-relay-c | 100 | 100.2 (100.1–100.2) | 0.000 (0.000–0.000) | 3287 / 4679 / 66813 / 78200 |
| xnet-relay-c | 125 | 125.1 (125.0–125.2) | 0.000 (0.000–0.000) | 2977 / 4292 / 58920 / 68741 |
| xnet-relay-c | 150 | 150.2 (150.2–150.3) | 0.000 (0.000–0.000) | 2812 / 3922 / 53987 / 62592 |
| xnet-relay-c | 200 | 155.1 (150.4–162.0) | 6.011 (0.154–6.177) | 3153 / 3375 / 54574 / 62372 |
| xnet-relay-xsh | 50 | 50.1 (50.1–50.1) | 0.000 (0.000–0.000) | 5756 / 337057 / 109177 / 459383 |
| xnet-relay-xsh | 100 | 100.1 (99.9–100.1) | 0.000 (0.000–0.000) | 6522 / 159817 / 82655 / 251370 |
| xnet-relay-xsh | 125 | 114.7 (106.1–119.7) | 0.069 (0.000–3.387) | 5883 / 130741 / 73904 / 213789 |
| xnet-relay-xsh | 150 | 106.2 (103.9–109.5) | 2.769 (2.577–3.028) | 5120 / 124156 / 79876 / 212454 |
| xnet-relay-xsh | 200 | 113.9 (108.0–123.5) | 12.598 (3.013–13.595) | 5079 / 112050 / 74700 / 194666 |

| Path | Offered points Mbps | sustainable_mbps_loss1 | sustainable_mbps_loss01 | RTT p50/p95 µs | Load1 before→after |
| --- | --- | --- | --- | --- | --- |
| kernel-wg | 1000,2500,3500,4500,5500 | 3500 Mbps (median loss 0.166%; next 4500 Mbps → 2.164%) | 2500 Mbps (median loss 0.000%; next 3500 Mbps → 0.166%) | 75.6/747.1 | 12.3→14.1 (gate 8.0) |
| xnet-direct-c | 1000,2500,3500,4500,5500 | 1000 Mbps (median loss 0.000%; next 2500 Mbps → 1.063%) | 1000 Mbps (median loss 0.000%; next 2500 Mbps → 1.063%) | 361.6/2010.0 | 23.7→33.3 (gate 8.0) |
| xnet-direct-xsh | 1000,2500,3500,4500,5500 | none tested | none tested | 115.4/589.5 | 9.6→8.7 (gate 8.0) |
| xnet-relay-c | 50,100,125,150,200 | 150 Mbps (median loss 0.000%; next 200 Mbps → 6.011%) | 150 Mbps (median loss 0.000%; next 200 Mbps → 6.011%) | 327.1/1017.4 | 11.1→9.0 (gate 8.0) |
| xnet-relay-xsh | 50,100,125,150,200 | 125 Mbps (median loss 0.069%; next 150 Mbps → 2.769%) | 125 Mbps (median loss 0.069%; next 150 Mbps → 2.769%) | 656.3/1813.5 | 8.0→13.1 (gate 8.0) |

Knee shape (median loss vs offered rate; delivered median Mbps):

- kernel-wg: 1000→0.00% loss, 1001 Mbps; 2500→0.00% loss, 2503 Mbps; 3500→0.17% loss, 3498 Mbps; 4500→2.16% loss, 4409 Mbps; 5500→20.04% loss, 4400 Mbps
- xnet-direct-c: 1000→0.00% loss, 1001 Mbps; 2500→1.06% loss, 2463 Mbps; 3500→23.17% loss, 2669 Mbps; 4500→36.76% loss, 2830 Mbps; 5500→47.01% loss, 2899 Mbps
- xnet-direct-xsh: 1000→43.56% loss, 565 Mbps; 2500→78.50% loss, 538 Mbps; 3500→82.55% loss, 611 Mbps; 4500→85.48% loss, 654 Mbps; 5500→88.27% loss, 646 Mbps
- xnet-relay-c: 50→0.00% loss, 50 Mbps; 100→0.00% loss, 100 Mbps; 125→0.00% loss, 125 Mbps; 150→0.00% loss, 150 Mbps; 200→6.01% loss, 155 Mbps
- xnet-relay-xsh: 50→0.00% loss, 50 Mbps; 100→0.00% loss, 100 Mbps; 125→0.07% loss, 115 Mbps; 150→2.77% loss, 106 Mbps; 200→12.60% loss, 114 Mbps

Caveats:

- The direct-C curve is depressed by host contention: saturation there
  offered 24–36 Gbps at 81–84% loss and delivered 3.88–4.10 Gbps in quiet
  windows, while this reduced sweep ran at load1 23.7 → 33.3 and delivered
  2.6–2.9 Gbps at 3500–5500 Mbps offered (loss 20–47%). Its 2500 Mbps point
  had repeats 0.85 / 1.06 / 10.23% loss (median 1.06%); repeat 1 landed on a
  load spike. The 1000 Mbps point (0% loss) is the only ≤ 1% point recorded
  for that path, so `sustainable_mbps_loss1` is conservative.
- xnet direct XSH saturation is 637–654 Mbps, below the 1000 Mbps minimum of
  the direct offered-rate set; the 1000–5500 Mbps points are all overload for
  that path and no ≤ 1% point is bracketed by this run (the full sweep should
  add 250–1000 Mbps points for XSH).
- RTT is one 64-byte echo run (500 samples at 1 ms) per path, taken after
  the sweep points and under the same contended host: kernel WG p50/p95
  75.6/747.1 µs (quiet confirmation 49.5/114.5), direct C 361.6/2010.0,
  direct XSH 115.4/589.5, relay C 327.1/1017.4, relay XSH 656.3/1813.5 µs.
  It is a path-level observation, not a per-rate-point RTT, and the tails
  reflect host contention.
- CPU per GiB at the 50–200 Mbps relay points is a small-delivered-bytes
  ratio: the generator runs the same fixed set of processes per point (its
  CPU is startup-heavy at low rates) and the interpreted relay/adapter cost
  per packet dominates (relay XSH adapter 337 s/GiB at 50 Mbps delivered
  versus 55 / 0.05 s/GiB at 150 / 5500 Mbps on other paths); kernel softirq
  work is not separable from the container cgroup.
- Relay XSH at 125 Mbps: repeats 0.000 / 0.000 / 3.387% loss (median 0.069%)
  and at 150 Mbps 2.577–3.028% (median 2.769%), so the ≤ 1% point is 125 Mbps
  with one repeat above 1%; relay C at 150 Mbps was 0% loss in all three
  repeats and 200 Mbps median 6.011% (0.154–6.177%). The knee is sharp between
  150 and 200 Mbps for relay C and between 125 and 150 Mbps for relay XSH.
- Pacing accuracy: `rate_actual_mbps` over each flow's first-to-last sent
  window was within 0.6% of the offered target across all points (median
  error per point in `summary.md`); sink `--wait-for-one` keeps the delivered
  window tracking arrivals (without it a 100 Mbps / 500 ms point read
  74 Mbps at 0% loss because `recvmmsg` waited out its 200 ms timeout on the
  partial tail).
- `summary.md` computes `sustainable_mbps_loss1` = highest offered rate
  whose median loss over repeats is ≤ 1%, and `sustainable_mbps_loss01` = the
  same at ≤ 0.1%. "None tested" means the lowest offered point already
  exceeded the threshold.

### Full sweep results (2026-12-31)

Receipts: `dev/n6/goodput/receipts/sweep-full/sweep/sweep-{kernel-wg,direct-c,direct-xsh,relay-c,relay-xsh}.{json,txt}`
and the generated [`sweep-full/sweep/summary.md`](../dev/n6/goodput/receipts/sweep-full/sweep/summary.md)
(full per-rate tables with sink window medians, CPU per GiB, RTT and
ranges). Run on threadripper in two `run-host.xsh` invocations with 5
repeats, 2 s points, fresh stage dirs and `--receipt-dest
dev/n6/goodput/receipts/sweep-full`:

- direct/kernel: `--only sweep-kernel-wg,sweep-direct-c,sweep-direct-xsh
  --repeats 5 --duration-ms 2000 --sweep-rates
  250,500,750,1000,1500,2500,3500,4500,5500` (9 offered points per path);
- relay: `--only sweep-relay-c,sweep-relay-xsh --repeats 5 --duration-ms
  2000 --sweep-rates 50,75,100,125,150,175,200,250` (8 offered points per
  path).

Every receipt is `status=ok`, `reduced=false` (repeats=5, 9/8 offered
points), `qualification_claim=false`, with `selftest` PASS and
`paced_selftest=ok`. Generator `goodput` binary sha256
`ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886` (unchanged;
rustc 1.99.1, Cargo.lock `d7969f18…`, 808,784 B), image
`xnet-netns:alpine3.25-n3` id `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`
(same image as the reduced sweep), harness source commit `3ed976e` (worktree
`lane-sweep-full`), load gate 8.00 (`cpus/4`). Host dates
2026-12-31T19:50Z–20:44Z.

| Path | Offered points Mbps | ≤1% loss sustainable | ≤0.1% loss sustainable | Next point / top point (loss %, delivered Mbps) | RTT p50/p95 µs |
| --- | --- | --- | --- | --- | --- |
| kernel-wg | 250,500,750,1000,1500,2500,3500,4500,5500 | 3500 Mbps (median 0.191%, range 0.023–2.034) | 2500 Mbps (0.000%, range 0.000–0.001) | 4500 → 1.124% (4454.5); 5500 → 18.791% (4469.3) | 130.6/1154.7 |
| xnet-direct-c | 250,500,750,1000,1500,2500,3500,4500,5500 | 3500 Mbps (0.639%, range 0.279–0.737) | 2500 Mbps (0.000%, range 0.000–0.004) | 4500 → 8.960% (4095.2); 5500 → 21.781% (4283.6) | 109.7/1786.6 |
| xnet-direct-xsh | 250,500,750,1000,1500,2500,3500,4500,5500 | 250 Mbps (0.000%, range 0.000–0.021) | 250 Mbps (0.000%) | 500 → 7.341% (463.8); 5500 → 87.873% (668.0) | 106.1/366.8 |
| xnet-relay-c | 50,75,100,125,150,175,200,250 | at least 250 Mbps (0.000% at every point; loss-only — queueing, see caveat) | 250 Mbps (0.000%; loss-only) | 250 → 0.000% loss, delivered 152.3, sink window 3291.4 ms; delivered plateau 132.4–152.3 at 150–250 | 372.6/1276.1 |
| xnet-relay-xsh | 50,75,100,125,150,175,200,250 | 250 Mbps (0.651%, range 0.173–2.485; loss-only; non-monotonic — 175 → 3.616%) | 125 Mbps (0.073%, range 0.000–1.761) | 250 → 0.651% loss, delivered 160.0, sink window 3110.1 ms; delivered plateau 147.2–160.0 at 150–250 | 532.1/1450.8 |

| Path | Load1 before→after (gate 8.00) | quiet | uncontended | Container CPU ms/GiB at ≤1% point / top point | Gen / adapter / relay CPU ms/GiB at ≤1% point |
| --- | --- | --- | --- | --- | --- |
| kernel-wg | 4.93→16.56 | true | false | 2678.8 / 3541.6 | 2643.9 / 0.0 / 0.0 |
| xnet-direct-c | 7.54→13.06 | true | false | 4482.0 / 5447.8 | 2380.5 / 2004.1 / 0.0 |
| xnet-direct-xsh | 7.23→13.73 | true | false | 67554.9 / 40081.8 | 3282.8 / 63512.1 / 0.0 |
| xnet-relay-c | 7.58→14.07 | true | false | 64326.4 / 64326.4 (top = 250) | 2954.5 / 4084.9 / 55953.0 |
| xnet-relay-xsh | 7.25→9.94 | true | false | 142262.4 / 142262.4 (top = 250) | 3796.3 / 84024.2 / 53316.1 |

Adapter CPU is the total of both sides; relay CPU is the relay server process;
kernel softirq is not separable from the container cgroup.

Knee shape (median loss vs offered rate, delivered median Mbps, median sink
arrival window ms; blast duration 2000 ms):

- kernel-wg: 250–2500 → 0.000% loss, delivered tracks offered (250.4–2503.3),
  window 1999–2000 ms; 3500 → 0.191%, 3497.2; 4500 → 1.124%, 4454.5;
  5500 → 18.791%, 4469.3 (window 1999–2001 ms at every point).
- xnet-direct-c: 250–2500 → 0.000%, delivered tracks offered (250.4–2503.4);
  3500 → 0.639%, 3482.9; 4500 → 8.960%, 4095.2; 5500 → 21.781%, 4283.6
  (window 1999–2012 ms).
- xnet-direct-xsh: 250 → 0.000%, 250.3; 500 → 7.341%, 463.8; 750 → 32.520%,
  506.8; 1000 → 45.154%, 549.2; 1500 → 63.688%, 545.3; 2500 → 76.747%,
  581.9; 3500 → 82.490%, 613.5; 4500 → 87.930%, 543.8; 5500 → 87.873%,
  668.0 (window 1999–2001 ms).
- xnet-relay-c: 50 / 75 / 100 / 125 → 0.000% loss, delivered 50.1 / 75.1 /
  100.1 / 125.0, window 2000–2003 ms; 150 → 0.000%, 132.5, window 2267.8 ms;
  175 → 0.000%, 133.7, 2619.4 ms; 200 → 0.000%, 140.3, 2854.7 ms; 250 →
  0.000%, 152.3, 3291.4 ms.
- xnet-relay-xsh: 50 / 75 / 100 → 0.000%, 50.1 / 75.1 / 100.0, window
  2000 ms; 125 → 0.073% (0.000–1.761), 124.6, 2000.8 ms; 150 → 0.122%
  (0.003–0.470), 147.2, 2040.3 ms; 175 → 3.616% (0.340–7.034), 149.3,
  2260.4 ms; 200 → 0.218% (0.055–3.860), 147.3, 2647.7 ms; 250 → 0.651%
  (0.173–2.485), 160.0, 3110.1 ms.

Caveats:

- Host load during the run: all five stages were launched inside the 8.00
  gate (`quiet=true` in every wrapper) but none was uncontended
  (`uncontended=false` everywhere) — the stage's own generator/container CPU
  carried `load1_after` to 9.94–16.56, and `load5`/`load15` at launch were
  10.8–12.3, i.e. other fleet work ran on threadripper throughout: the r3
  qualification soak container, other lanes' builds/tests, and other lanes'
  relay goodput stages. Between the kernel-wg stage and the direct-c stage
  the host load1 rose to 23–50 around 20:00–20:25Z (the first invocation's
  1500 s gate wait expired there and was killed before direct-c's receipt
  was fetched; direct-c was then rerun alone and launched at load1 7.54).
  The direct/kernel/relay stages therefore started in load1 4.9–7.6 windows
  on a shared host, not on an idle host; the numbers are a shared-host
  reference.
- XSH-direct bracket: the sweep now includes 250–750 Mbps for XSH direct:
  250 → 0.000% loss (250.3 delivered), 500 → 7.341% (463.8), 750 → 32.520%
  (506.8), so the knee is bracketed between 250 and 500 Mbps and
  `sustainable_mbps_loss1`/`_loss01` = 250 Mbps. This supersedes the reduced
  run's "none tested" (its lowest point was 1000 Mbps at 43.6% loss). The
  3500–5500 Mbps plateau (delivered 543.8–668.0, loss 82.5–87.9%) matches the
  saturation receipts (637–654 Mbps).
- Direct C now matches kernel WG's knee: at a quiet start (load1 7.54) 2500
  Mbps held 0.000% loss (2503.4 delivered), 3500 Mbps 0.639% (3482.9) and
  4500 Mbps 8.960% (4095.2). The reduced run's 1000 Mbps / 1.063%-at-2500
  reading was host contention (its load1 went 23.7→33.3).
- Relay loss-only vs queueing: at 150–250 Mbps the relay paths deliver less
  than offered with little or no loss because the 16 MiB socket buffers
  absorb the excess and the packets drain after the 2 s blast (relay-c:
  `seq_gaps=0`, `sink_unique == blast_sent` at every point), which stretches
  the sink's first-to-last arrival window. relay-c: 0.000% loss through 250
  Mbps, but window 2267.8 / 2619.4 / 2854.7 / 3291.4 ms and delivered 132.5 /
  133.7 / 140.3 / 152.3 at 150 / 175 / 200 / 250. relay-xsh: window 2040.3 /
  2260.4 / 2647.7 / 3110.1 ms and delivered 147.2 / 149.3 / 147.3 / 160.0 at
  150 / 175 / 200 / 250. The loss-only `sustainable_mbps_loss1` lines for
  relay-c ("at least 250 Mbps") and relay-xsh ("250 Mbps") are annotated
  `loss-only` in `summary.md`; in delivered-window terms both relay paths
  track the offered rate without queueing through 125 Mbps and plateau at
  ~150–160 Mbps delivered. relay-xsh loss is non-monotonic (175 → 3.616%
  median vs 200 → 0.218%, 250 → 0.651%) because whether the transient backlog
  overflows a socket buffer varies across repeats (ranges 0.340–7.034% at
  175, 0.055–3.860% at 200).
- Differences vs the reduced sweep (2026-12-30):
  - kernel-wg: same ≤1% (3500) and ≤0.1% (2500) points; delivered at the
    common rates within 2% (e.g. 4500: 4454.5 vs 4408.9, +1.0%; loss 1.124%
    vs 2.164%).
  - direct-c: ≤1% rose from 1000 to 3500 Mbps and 2500 Mbps delivered 2503.4
    (0% loss) vs 2463.1 (1.063%) — the reduced run was heavily contended
    (load1 23.7→33.3); at 3500 / 4500 / 5500 Mbps the full sweep delivers
    +30.5% / +44.7% / +47.8% more (3482.9 vs 2668.7; 4095.2 vs 2830.4;
    4283.6 vs 2899.0).
  - direct-xsh: 1000 Mbps loss 45.154% vs 43.561% (delivered 549.2 vs
    565.1, −2.8%); 4500 Mbps delivered 543.8 vs 654.0 (−16.9%, overload
    plateau noise: reduced range 634.1–659.3, full range 520.3–630.2); the
    other common points are within 10%.
  - relay-c: 150 Mbps delivered 132.5 vs 150.2 (−11.8%) and 200 Mbps 140.3
    vs 155.1 (−9.6%) with loss 0.000% vs 6.011% — the full run queued and
    drained (windows 2267.8 / 2854.7 ms) where the reduced run dropped;
    delivered is lower because other lanes' relay stages ran concurrently
    during the full relay stages (load1 7.58→14.07).
  - relay-xsh: 150 Mbps delivered 147.2 vs 106.2 (+38.5%, loss 0.122% vs
    2.769%), 200 Mbps 147.3 vs 113.9 (+29.2%, loss 0.218% vs 12.598%),
    125 Mbps 124.6 vs 114.7 (+8.7%); the reduced run's relay-xsh arrival
    window was already stretched at 125 Mbps (median 2182.4 ms) and its loss
    higher; the full run started quieter (7.25 vs 8.0→13.1) and queued
    rather than dropped at 150–250 Mbps.
  - CPU/GiB: same ordering; relay-xsh adapter 84–337 s/GiB and relay-c relay
    process 56–86 s/GiB across 50–250 Mbps; low-rate ratios are
    startup-dominated (same fixed ~8 generator processes per point) and
    kernel softirq is not separable from the container cgroup.
- RTT: one 64-byte echo run (500 samples at 1 ms) per path after the sweep
  points, under the same host load: kernel WG 130.6/1154.7 µs, direct C
  109.7/1786.6, direct XSH 106.1/366.8, relay C 372.6/1276.1, relay XSH
  532.1/1450.8 µs. Path-level, not per-rate-point.
- Pacing accuracy: `rate_actual_mbps` was within 0.16% of the offered target
  at every point (median error per point in `summary.md`).

### Plan remaining

- ~~Full sweep~~ measured 2026-12-31 (`receipts/sweep-full/`): 5 repeats per
  point, 9 points (kernel WG, direct C/XSH) and 8 points (relay C/XSH), 2 s
  per point, `reduced=false`; results above. No further interpreted-path
  sweep is scheduled.
- Compiled relay + C/XSH adapters — **partly measured (2026-12-31)**: the
  full 5-repeat / 8-point (50–250 Mbps offered) relay sweeps and 5-repeat
  saturation runs were recorded for the interpreted relay and for the CoS
  debug hybrid compiled relay (sha256 `2bbf0d5f…`, XSH `3765de693`, xnet
  `cf2ce3ae`) in the same session under
  `dev/n6/goodput/receipts/compiled-relay/{interpreted,compiled}/` (summary
  `throughput-summary.txt`, `provenance.txt`; gate receipt
  `dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`,
  `docs/n6-qualification-workloads.md` §1). Interpreted: sustainable ≤1% loss
  C 200 Mbps (0% median loss; 250 Mbps → 1.263%), XSH 200 Mbps (0.034%; 250 →
  17.080%); saturation medians C 105.13 / XSH 98.77 Mbps (relay-c started
  contended at load1 15.05→21.05; prior quiet receipts 158.26 / 143.96), relay
  CPU 75,579 / 76,746 ms/GiB. Debug hybrid compiled: saturation medians C
  29.91 / XSH 24.37 Mbps, relay CPU 293,208 / 341,978 ms/GiB, total userspace
  CPU 841,056 / 1,572,015 vs interpreted 325,644 / 469,391 ms/GiB; the
  compiled sweep knee is non-monotonic (median loss 0.000% at 150 Mbps
  offered for C with 32.72 Mbps delivered — the sink window stretches under
  backpressure; 21–36% at several lower rates), so its recorded ≤1% points
  (C 150, XSH 125 Mbps) are repeat-median artifacts, not a capacity claim.
  The run is an unoptimized debug hybrid, not a release artifact; a release
  static-musl `xnet-relay` sweep remains.
- Optional paced DERP reference (Go `tsudp` batch/spacing knobs; paced
  reference point only, cross-session).
- Per-point RTT (before/after each offered point) and adapter
  `drops`/`oversize` and relay `rejections`/`backpressure`/`forwarded` deltas
  are recorded by the existing counters (adapter drops and relay summary are
  in the receipts; RTT is one run per path in both the reduced and full
  sweeps).
- Gate proposals (**not frozen**; confirm with owner): relay paths
  sustainable Mbps at ≤ 1% loss ≥ 95% of the interpreted-relay reference in
  the same session; compiled relay vs interpreted relay ratio at each offered
  point and at the ≤ 1% operating point; direct paths keep the ≥ 95% of
  kernel WireGuard direct gate at saturation and add the ≤ 1% sustainable
  point alongside it.

### Case `N6-E-BENCH-002` (implemented)

"Sustainable low-loss throughput curves (offered-rate sweep, ≤ 1% loss
operating point) for kernel WG, direct C/XSH, relay C/XSH and compiled
relay." Method `benchmark`. Evidence pointers: this document,
`docs/n6-qualification-workloads.md`, `dev/n6/goodput/README.md`,
`dev/n6/goodput/src/main.rs`, `dev/n6/goodput/measure.xsh`,
`dev/n6/goodput/run-host.xsh`, `dev/n6/goodput/sweep-summary.xsh`,
`dev/n6/goodput/receipts/goodput-summary.md`,
`dev/n6/goodput/receipts/sweep/summary.md` and the
`dev/n6/goodput/receipts/sweep/sweep-*.{json,txt}` receipts,
`dev/n6/goodput/receipts/sweep-full/sweep/summary.md` and the
`dev/n6/goodput/receipts/sweep-full/sweep/sweep-*.{json,txt}` receipts.
Notes: `implemented` (not passing): tooling landed; the reduced five-path
sweep (3 repeats, 5 points per path; `reduced=true`) and the full
5-repeat/full-points sweep (9 points kernel WG and direct C/XSH, 8 points
relay C/XSH; `reduced=false`; all five stages `quiet=true` at load1
4.9–7.6 before, `uncontended=false` after) are recorded; the compiled-relay
row (waiting on `N6-B-UNIT-004`) remains.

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
  ≤ 0.1% loss): reduced (2026-12-30) and full (2026-12-31) five-path sweeps
  measured for kernel WG, xnet direct C/XSH and relay C/XSH
  (`N6-E-BENCH-002` above), and the full 5-repeat / 8-point relay sweep for
  the interpreted relay vs the debug-hybrid compiled relay
  (`dev/n6/goodput/receipts/compiled-relay/`); a release compiled relay and
  per-offered-point RTT remain.
  The optimized hybrid relay
  execution-efficiency baseline (interpreted vs debug hybrid vs optimized
  hybrid relay, C/XSH adapters, saturation + 8-rate sweep, 5 repeats;
  `N6-B-UNIT-005`, measurement-only, no gate claim) is recorded in
  [docs/n6-execution-efficiency.md](n6-execution-efficiency.md) with receipts
  under `dev/n6/goodput/receipts/opt-baseline/`.
