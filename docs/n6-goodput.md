# N6 compiled-generator goodput re-measurement (`N5-E-BENCH-002` / `N6-B-UNIT-003`)

Status: measured with an independent compiled generator on threadripper
(`qualification_claim=false`, lab single-host in-container veth/bridge).
Receipts: `dev/n6/goodput/receipts/` (summary:
[`goodput-summary.md`](../dev/n6/goodput/receipts/goodput-summary.md));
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
also paced-load comparisons, not saturation.

## Re-qualified claims and case notes

- **Direct ≥95% gate (`N5-E-BENCH-002`, `N6-B-UNIT-003`)**: does **not** hold
  at saturation. Old 100.14%/99.44% (XSH) and 100.78%/99.88% (C) were
  generator-limited. At saturation: C 81.0% of kernel WireGuard, XSH 12.0%.
  Relative order is kernel WireGuard > C adapter ≫ XSH adapter.
- **Relay ≥95% gates**: the old 98.4% of C / 98.6% of DERP / 98.5% matched-MTU
  and 96.99% of DERP were generator-limited. At saturation XSH relay is 92.3%
  of C (below the ≥95% gate); both are bounded by the interpreted relay
  server at ~135–146 Mbps. DERP saturation was not measured (the DERP leg is
  also paced), so no saturation DERP parity claim is made.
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

## What remains unmeasured

- Cross-host / WAN paths: every measurement is single-host in-container
  veth/bridge; no physical NIC, no CPU isolation, no remote peer.
- Kernel WireGuard crypto/softirq CPU: only generator, adapter, relay and
  container cgroup CPU are measured; host `ksoftirqd` work is outside the
  container cgroup and is not attributed. Kernel CPU per GiB for kernel
  WireGuard and for the kernel WG halves of the xnet paths is therefore not
  reported separately.
- DERP/Tailscale saturation: the matched-MTU DERP leg (`tsudp.go`, compiled Go)
  was paced at ~168 Mbps offered (batch 20 per 1 ms); no
  compiled-generator-driven DERP saturation comparison exists.
- Adapter socket-buffer limits for the XSH loop (`net.udp_bind` cannot set
  SO_RCVBUF/SO_SNDBUF) still apply; the saturation numbers show the resulting
  capacity, not a tuned buffered variant.
- Multi-flow scaling beyond 4 flows: the four-flow workload raises offered
  load above every datapath measured here; whether kernel WireGuard or the C
  adapter scale further with more flows/cores was not measured.
