# N6-E-BENCH-001 — Iroh workload comparison

status: ok (measured; `qualification_claim=false`)
case: `N6-E-BENCH-001` — "Compare equivalent Iroh workloads without QUIC obligation"
generated_at: 2026-12-29T13:30:23Z
source_commit: `f3ace7a0d6fcb978d0114fa7b3dea8df540a8c7c` (dev-only `dev/n6/iroh-bench/` on base `6d6c6e7`)
json: `dev/bench/receipts/n6-iroh-comparison.json`

This receipt compares measured Iroh application workloads with xnet's
committed lab receipts on the same hardware, and adds same-window xnet reruns
on the current image. Iroh is a compiled Rust userspace QUIC stack; xnet is
kernel WireGuard plus a userspace adapter (C/OpenSSL or XSH) with an XSH TLS
relay for forced-relay paths. The comparison is of equivalent workloads, not
of identical stacks: xnet is not required to use QUIC, and the numbers below
are not a parity or savings claim.

## Environment

| Field | Value |
| --- | --- |
| Host | `threadripper`, 32 CPUs, `Linux 7.3.9-0-stable x86_64` (#1-Alpine SMP PREEMPT_DYNAMIC 2026-12-17 08:40:30) |
| OS / image | `xnet-netns:alpine3.25-n3` (Alpine 3.25.1); Iroh and same-window direct xnet used `sha256:962bf70d4a93ffcabd6c37428d67c358a66a4d0ec34c15a7a658281adfc3dec0`; same-window `n3-bench` rebuilt the image as `sha256:63eaa9562112946147646bb5c8993aa029c623b726e4d0b86666870c514f964e` |
| Topology | `--network none` privileged container; hub bridge + veth pairs; namespaces `a` = 10.99.1.1/24, `b` = 10.99.1.2/24; MTU 1420 (bridge, veth, kernel `wg0`); relay bench adds `svc` = 10.99.1.3/24 |
| Load gate | `load1 <= cpus/4` = 8.00 before and after, as used by the N5/N6 bench drivers |
| Iroh run load | before 5.15/7.98/7.55, after 4.59/7.53/7.41 |
| xnet direct same-window load | before 5.23/7.31/7.34, after 5.34/7.20/7.30 (`uncontended=true`) |
| xnet relay same-window load | 4.61/6.88/7.19 |
| XSH pin | `release-7455894643bc47e87b0b9a108772652d0dbc5203`, `xsh` sha256 `59f9f3455f6f5867a345bd06073fb6c884b74e09ce875e8336069499ccd65b36`, `xsht` sha256 `bb4d5744f94468959338cc2164573a03a9329ab31137c2df6d7147ebd915f689` |

Host load was within the drivers' quiet-window rule, but the host was not
idle (co-tenant processes were running). Numbers are comparative lab
measurements, not qualification-grade parity data.

## Iroh build and tool

- Crate: `iroh = "=1.4.1"` from crates.io (index HTTP 200), `default-features = false`,
  `features = ["tls-ring"]` — no `metrics`, `portmapper` or
  `fast-apple-datapath`. `Cargo.lock` sha256
  `b5ce05bbb6933295476358cdb2181c883640f8c26d29969f30277b983c421c91`,
  resolving `noq 1.7.0`, `iroh-base 1.7.0`, `iroh-relay 1.7.0`,
  `rustls 0.23.49`, `tokio 1.55.1`.
- Built on threadripper with pinned stable Rust:
  `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)`;
  release binary sha256
  `3e6aa489b29224561354659330979eb44683d57f1b868c22aca36896775aadcd`.
- Transport: direct IP/UDP only, `RelayMode::Disabled`, no address-lookup
  services, ALPN `xnet/iroh-bench/1`. Each repeat starts a fresh server
  endpoint in namespace `b` and connects from a client in namespace `a`. One
  unrecorded warmup connection is run first.
- Raw measurement:
  `dev/n6/iroh-bench/receipts/n6-iroh-measured.json` (schema
  `xnet-iroh-bench-v1`, 20 rows, all verified, `status=ok`).

## Workloads

| Workload | Iroh | xnet |
| --- | --- | --- |
| `rtt64x500` | 64 B request/response echo over one bidirectional QUIC stream, 500 samples at 1 ms spacing | `net_bench` 64 B UDP echo, 500 samples at 1 ms spacing (`direct-throughput`, `n3-bench`) |
| `blast1200x2000` | 2000 x 1200 B (2,400,000 B) one-way on one QUIC stream, sink acknowledges received bytes | `net_bench` blast 1200 B x 2000 and sink (`direct-throughput`, `n3-bench`) |
| `echo1m` | 1 MiB write + read-back echo over one bidirectional QUIC stream (verified) | rootless SDK named-service stream: 1 MiB direct echo proven functionally (no committed timing); 4096 B relay echo proven functionally |
| `setup` | 20 fresh `endpoint.connect()` establishments per repeat | not measured for xnet (kernel WireGuard handshakes are pre-established; timestamps are 1 s resolution) |

## Iroh measured results (5 repeats each; medians shown in the repeat list or median column)

| Workload | Metric | Repeats | Median |
| --- | --- | --- | --- |
| `rtt64x500` | RTT p50 µs | 49, 45, 53, 63, 48 | **49** |
| `rtt64x500` | RTT p95 µs | 96, 93, 104, 134, 92 | **96** |
| `rtt64x500` | client CPU ms / 500 RTTs | 21.3, 20.7, 23.1, 28.5, 20.2 | **21.3** |
| `rtt64x500` | server CPU ms / 500 RTTs | 18.912, 17.035, 18.782, 24.056, 17.485 | **18.782** |
| `blast1200x2000` | offered Mbps | 2839.266, 2129.388, 2170.463, 2885.901, 2375.978 | **2375.978** |
| `blast1200x2000` | sink Mbps | 2817.852, 2107.759, 2154.094, 2863.931, 2357.281 | **2357.281** |
| `blast1200x2000` | client CPU ms/MiB | 4.84, 6.045, 6.684, 4.802, 5.412 | **5.412** |
| `blast1200x2000` | server CPU ms/MiB | — | **2.73** (median 6.245 ms / 2.288818 MiB) |
| `echo1m` | Mbps | 2242.169, 260.312, 2846.955, 3154.095, 272.227 | **2242.169** |
| `echo1m` | elapsed ms | 3.741, 32.225, 2.947, 2.66, 30.815 | **3.741** |
| `echo1m` | client CPU ms/MiB | 4.991, 7.661, 5.866, 5.391, 5.649 | **5.649** |
| `setup` | setup p50 µs (20 connections/repeat) | 1362, 1410, 1757, 1372, 1382 | **1382** |
| `setup` | setup p95 µs | 2173, 2196, 2157, 1852, 1805 | **2157** |

All 2500 RTT samples were received and matched (failed=0); all blast and
1 MiB repeats verified byte counts. Two of five 1 MiB repeats had ~30–32 ms
stalls (260 and 272 Mbps). The first connection after server start (the
unrecorded warmup) took 1,016,813 µs, consistent with initial ARP/QUIC PTO;
recorded setup repeats exclude it and use established neighbor state.

## xnet reference results

### Same-window reruns (closest comparison; current image family)

| Receipt | Adapter | Workload | Result | CPU (adapter only) |
| --- | --- | --- | --- | --- |
| `dev/n6/iroh-bench/receipts/n6-xnet-direct-throughput-c-same-window.txt` | C | direct, `rtt64x500` | p50 **68.90** µs, p95 216.40 µs (kernel-WG baseline p50 67.10, p95 945.20) | — |
| same | C | direct, `blast1200x2000` | offered 168.92 Mbps, sink **170.64** Mbps (kernel-WG baseline sink 169.01 Mbps) | 1.31 / 1.36 ms/MiB (alpha/beta; window 75.527 MiB) |
| `dev/n6/iroh-bench/receipts/n6-xnet-n3-bench-c-same-window.md` | C | relay TLS 443, `rtt64x500` | p50 **258.4** µs, p95 437.8 µs | — |
| same | C | relay TLS 443, `blast1200x2000` | offered 169.43 Mbps, sink **167.85** Mbps | 2.19 / 1.75 ms/MiB |

### Previously committed receipts (earlier 2026-12-29 windows, earlier image ids)

| Receipt | Mode | RTT p50 / p95 µs | blast 1200x2000 offered / sink Mbps | Adapter CPU ms/MiB |
| --- | --- | --- | --- | --- |
| `dev/n6/adapter/receipts/direct-throughput-c-pinned.txt` | direct C | 61.30 / 101.60 (kernel WG baseline 50.30 / 90.80) | 171.09 / **172.89** (baseline 169.81 / 171.55) | 1.27 / 1.26 |
| `dev/n6/adapter/receipts/direct-throughput-xsh-pinned.txt` | direct XSH | 109.70 / 342.70 (baseline 44.30 / 82.00) | 170.10 / **171.81** (baseline 169.91 / 171.56) | 73.09 / 72.45 |
| `dev/n6/adapter/receipts/n3-bench-c-pinned.md` | relay C | 361.3 / 725.8 | 169.57 / **172.20** | 2.19 / 1.75 |
| `dev/n6/adapter/receipts/n3-bench-xsh-pinned.md` | relay XSH | 408.5 / 621.3 | 169.09 / **169.40** | 49.83 / 48.95 |
| `dev/bench/receipts/n6-adapter-xsh-mtu-matched.md` | relay XSH + DERP context | xnet 438.4 / 738.8; DERP 74.0 / 141.3 | xnet 169.01 / **169.23**; DERP 168.27 / 171.81 | — |
| `dev/n6/sdk/receipts/n6-sdk.txt` | SDK named stream | — | 1 MiB direct echo `match=true`; 4096 B relay echo `match=true`; no timing | — |

## Comparison

| Workload | Iroh | xnet (same window, C) | Ratio (Iroh / xnet) | What the ratio does and does not mean |
| --- | --- | --- | --- | --- |
| `rtt64x500` p50 | 49 µs | 68.90 µs | 0.711 | Iroh QUIC stream echo vs xnet UDP echo through kernel WG + adapter; different framing and stacks. Pinned xnet direct C is 61.3 µs, direct XSH 109.7 µs, relay C 258.4 µs. |
| `blast1200x2000` sink | 2357.281 Mbps | 170.64 Mbps | 13.814 | Compares a compiled Rust QUIC endpoint pair to kernel WireGuard + adapter measured by the interpreted XSH `net_bench`. The kernel-WireGuard-alone baseline measured with the same `net_bench` in the same harness is also ~169–172 Mbps (169.01 same-window; 171.55/171.56 pinned C/XSH), so ~170 Mbps is the XSH harness ceiling. The ratio is not a dataplane capacity ratio. |
| `echo1m` | 2242.169 Mbps median (260–3154 range) | no timing | — | xnet SDK receipt proves the workload functionally only; no throughput comparison is claimed. |
| `setup` p50 | 1382 µs | not measured | — | Iroh includes TLS/QUIC handshake; xnet has no committed connection-setup latency. |

CPU per MiB is not directly comparable: Iroh reports full client/server
process CPU (`getrusage`: QUIC/TLS/copy, excluding kernel UDP); xnet reports
adapter process CPU only (C 1.27–2.19 ms/MiB, XSH 49–73 ms/MiB), excluding
kernel WireGuard and the interpreted `net_bench` processes.

## Comparability notes

- Same host, kernel, Alpine image family, container isolation
  (`--network none`), namespace topology (hub bridge/veth, MTU 1420),
  single-flow concurrency, payload sizes and counts for `rtt64x500` and
  `blast1200x2000`.
- Same-window xnet reruns (direct C and relay C) are within minutes of the
  Iroh run on the same host; pinned receipts are retained and labelled.
- Iroh is compiled Rust userspace QUIC (noq/rustls-ring) over UDP. xnet is
  kernel WireGuard plus a userspace adapter; its relay path adds an XSH TLS
  relay. Stack, cryptography and framing differences are inherent to the
  comparison; neither side is normalized to the other.
- Iroh direct transport with relay and address lookup disabled is compared to
  xnet direct and relay workload shapes. No Iroh relay/NAT-fallback
  measurement exists here.
- The xnet benchmark clients are interpreted XSH (`tests/netns/net_bench`);
  Iroh's are compiled Rust. The xnet baseline finding (~170 Mbps for kernel
  WireGuard alone) shows the harness ceiling; the xnet side cannot be read as
  the dataplane's maximum throughput.

## Caveats

- `qualification_claim=false`. Lab-only single-host loopback namespaces; no
  WAN, impairment, concurrency >1, kernel memory, power, reconnect or
  keepalive measurements.
- Host load met the `load1 <= cpus/4` rule but was not idle (load1 ~4.6–5.3
  on 32 CPUs with co-tenant processes). The 1 MiB echo had two ~30 ms stalls
  whose cause is not attributed.
- Iroh relay/NAT fallback was not measured: both endpoints used direct IP
  transport with `RelayMode::Disabled` and no address lookup; public n0 relay
  infrastructure was not contacted (lab-only, `--network none`).
- xnet pinned receipts come from earlier windows/image ids; the same-window
  reruns are the closest comparison. No same-tool A/B exists because the
  stacks are different by requirement ("no QUIC obligation").
- CPU per MiB definitions differ (full process CPU for Iroh vs adapter-only
  for xnet) and are not a like-for-like system CPU ratio.
- No xnet setup latency, no xnet 1 MiB SDK timing.

## Reproduction

- Build Iroh bench: stage `dev/n6/iroh-bench/{Cargo.toml,Cargo.lock,src}` to
  threadripper `.work/tmp/iroh-bench`, then
  `PATH=/home/josh/.cargo/bin:$PATH CARGO_TARGET_DIR=/home/josh/repos/laputa-systems/xnet/.work/tmp/iroh-bench-target rustup run stable cargo build --release`.
- Run Iroh bench:
  `xsh dev/n6/iroh-bench/run-host.xsh --host threadripper`
  (writes `dev/n6/iroh-bench/receipts/n6-iroh-measured.json`).
- Run same-window xnet direct C:
  `XNET_X86_IMAGE_SHA=sha256:962bf70d4a93ffcabd6c37428d67c358a66a4d0ec34c15a7a658281adfc3dec0 XNET_RECEIPT_NAME=n6-xnet-direct-throughput-c-same-window.txt XNET_ADAPTER_MODE=c sh dev/n5/closure/direct-throughput.sh`
  (the receipt was moved to `dev/n6/iroh-bench/receipts/`).
- Run same-window xnet relay C:
  `XNET_ALLOW_DIRTY=1 XNET_ADAPTER_MODE=c XNET_RECEIPT_DEST=<dir> XNET_STAGE=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n3-iroh-same-window sh tests/netns/run-n3.sh n3-bench`
  (receipt `n3-bench.{md,json}` copied to
  `dev/n6/iroh-bench/receipts/n6-xnet-n3-bench-c-same-window.{md,json}`).

See also: `dev/n6/iroh-bench/README.md` (harness details), `docs/acceptance.md`,
`conformance/cases.json`, `docs/n5-n6-plan.md` §7.2.
