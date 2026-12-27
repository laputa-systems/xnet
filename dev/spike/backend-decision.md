# N0 packet backend decision (spike recommendation)

Status: N0 dev-only spike recommendation, ready for coordinator merge into
`docs/backend-decision.md` and for the backend freeze. All numbers below are
measured in a throwaway privileged Alpine 3.25 container at
`sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`
on `x86_64` kernel `7.3.9-0-stable` (32 CPUs, cgroup quota `max 100000`),
producing the raw receipts in `dev/spike/receipts/`. Nothing here is shipped
code; the harness is `dev/spike/`.

## Recommendation

**Freeze one unified transport: the xnet local packet adapter exposing a stable
loopback UDP endpoint to a WireGuard backend, carrying opaque WireGuard
datagrams directly over UDP or through the framed TLS relay. On Linux the
WireGuard backend is the kernel WireGuard module (fast path, no user-space
crypto, no extra binary); on macOS, where no kernel WireGuard exists, use the
same adapter/transport contract with a vetted userspace WireGuard backend
(boringtun at the pinned commit).** Do not implement a second, independent
packet transport for macOS, and do not make userspace WireGuard the Linux
default while kernel WireGuard is available.

Why this shape:

- The adapter makes the WireGuard peer endpoint a stable local address
  (`127.0.0.1:<port>`) and owns the underlay: direct UDP or TLS relay, path
  probing, migration and endpoint binding. The WireGuard session therefore
  never sees an endpoint change, which eliminates the unsafe endpoint-race and
  relay-recursion failure modes by construction.
- It is proven with the kernel backend: two kernel WireGuard peers completed a
  TCP/UDP/ICMP exchange through the adapter, and the same handshake timestamp
  survived adapter switches direct -> relay -> direct (0 drops, same
  handshake, relay carried the middle phase) with no plaintext on any link.
- Kernel WireGuard is the measured fast path: 4139 Mbps TCP direct (2.3x
  userspace direct), 976 Mbps TCP through adapter + TLS relay (faster than
  userspace relayed at 869 Mbps), and zero user-space crypto or binary
  footprint on Linux.
- The adapter is workable in XSH primitives (`net.udp_bind`,
  `TcpConnection.tls_connect`, `net.wait_ready`) but the XSH prototype is
  ~5x more CPU per relay byte and far below target throughput, so the adapter
  and relay belong as small native components (or a much faster XSH path
  after measured optimisation). The C dev prototypes are ~35 KB each and serve
  as the size/behaviour reference for the reviewed native adapter.
- macOS has no kernel WireGuard, so a vetted userspace backend is mandatory
  there; boringtun builds cleanly from the pinned commit, runs with the same
  loopback-adapter contract, and measured 1789 Mbps TCP direct / 869 Mbps
  through adapter + relay with 2.4 MB RSS and 1.6 MB binary.

## Measured results

Common conditions for every row below: isolated namespaces `a`, `b` and relay
`r` joined by veth (MTU 1500), wireguard MTU 1420, inner `10.77.0.1/24` and
`10.77.0.2/24`. iperf3 TCP `-P 4 -t 4`, UDP `-u -b 500M -l 1200 -t 4`, 3
trials; RTT via `netmeasure` echo, 500 samples, 64-byte payload, 1 ms spacing,
3 trials. CPU pinning: client 8–9, servers 10–11, adapter A 12, adapter B 13,
relay 14–15, capture 16. Container load average during runs was 19–24 on 32
CPUs (uncontended benchmarking host was not available; these are comparative
numbers under identical conditions, recorded per run in `receipts/*-env.txt`).

| scenario | TCP Mbps | UDP offered / delivered Mbps | UDP loss % | UDP jitter ms | UDP RTT p50 / p95 µs | TCP RTT p50 / p95 µs |
| --- | --- | --- | --- | --- | --- | --- |
| kernel WireGuard direct | 4138.91 | 500 / 497.6 | 0.48 | 0.02 | 128.55 / 1614.24 | 136.79 / 1887.19 |
| kernel WG + adapter direct | 1440.20 | 500 / 498.7 | 0.47 | 0.01 | 174.28 / 1365.14 | 186.70 / 1896.44 |
| kernel WG + adapter + TLS relay | 976.39 | 500 / 496.8 | 0.63 | 0.02 | 605.56 / 3332.45 | 600.82 / 3379.51 |
| boringtun userspace direct | 1788.86 | 500 / 498.5 | 0.28 | 0.01 | 41.91 / 100.19 | 50.10 / 273.05 |
| boringtun + adapter + TLS relay | 869.44 | 500 / 497.8 | 0.44 | 0.04 | 211.46 / 461.73 | 219.90 / 975.10 |
| kernel WG + adapter + XSH relay prototype | 208.71 | 500 / 291.3 | 41.75 | 0.03 | 425.33 / 2434.10 | 453.58 / 2763.68 |

Notes:

- TCP Mbps is the iperf3 receiver sum (`end.sum_received`), mean of 3 trials.
  UDP loss/jitter is `end.sum`; delivered Mbps is offered x (1 - loss).
- The userspace direct RTT is unexpectedly lower than kernel direct RTT under
  the same pinning; it is reported as measured, not explained. Host load was
  19–24 across all runs, so absolute tails are noisy and comparisons must stay
  within the recorded load.
- The XSH relay row is a feasibility datapoint, not a production relay.

### Adapter and relay CPU cost

Adapter counters and `/proc/<pid>/stat` utime+stime deltas over each full trial
set (`summarize.sh` regenerates this table from the receipts):

| path | component | forwarded packets | forwarded MiB | CPU ms | CPU ms/MiB | MiB/s per CPU core | drops | plaintext markers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adapter direct | adapter a | 2,816,942 | 3009.8 | 12,720 | 4.23 | 236.6 | 0 | 0 |
| adapter direct | adapter b | 2,816,942 | 3009.8 | 13,270 | 4.41 | 226.8 | 0 | 0 |
| adapter relay | adapter a | 2,106,164 | 2286.2 | 12,380 | 5.41 | 184.7 | 0 | 0 |
| adapter relay | adapter b | 2,106,165 | 2286.2 | 13,080 | 5.72 | 174.8 | 0 | 0 |
| adapter relay | C TLS relay r | 2,106,165 | 2286.2 | 13,290 | 5.81 | 172.0 | 0 | 0 |
| userspace relay | adapter a | 2,079,145 | 2122.9 | 13,010 | 6.13 | 163.2 | 0 | 0 |
| userspace relay | adapter b | 2,079,145 | 2122.9 | 14,580 | 6.87 | 145.6 | 0 | 0 |
| userspace relay | C TLS relay r | 2,079,145 | 2122.9 | 14,370 | 6.77 | 147.7 | 0 | 0 |
| XSH relay prototype | adapter a | 356,014 | 386.1 | 2,220 | 5.75 | 173.9 | 0 | 0 |
| XSH relay prototype | adapter b | 356,014 | 386.1 | 3,300 | 8.55 | 117.0 | 0 | 0 |
| XSH relay prototype | XSH relay r | 356,030 | 386.1 | 11,030 | 28.57 | 35.0 | 0 | 0 |

Per-MiB figures count only bytes handled by that component in the forwarding
direction it forwards (relay: `bytes_rx` = `bytes_tx`).

Additional CPU results:

- boringtun direct (both peer processes, 3 TCP + 3 UDP + RTT runs): 32.88 s
  CPU for 3278.7 MiB one-way payload, ~9.6 ms CPU per MiB of one-way payload
  across both ends (~4.8 ms/MiB per end); RSS 2.4 MiB, 3 threads, binary
  1,598,896 bytes. The kernel WireGuard kernel-side CPU was not measured.
- boringtun relayed: 16.32 s (two boringtun peers) + 27.59 s (two adapters) +
  14.37 s (relay) = 58.3 s for 1962.6 MiB, ~28.3 ms CPU per MiB of one-way
  payload across all processes, versus ~17.5 ms/MiB across the three
  user-space processes (two adapters + relay) for kernel WireGuard relayed.
- The XSH relay prototype uses ~4.9x the C relay's CPU per MiB (28.57 vs
  5.81) and ~5x less TCP throughput (208.7 vs 976.4 Mbps).

### Copies and syscalls per packet

The local adapter removes the kernel WireGuard peer from the underlay directly:
every datagram crosses the kernel-user boundary twice per adapter (recvfrom
into a user buffer, sendto back to the kernel) and once more through TLS
encryption for the relay path. End-to-end direct through both adapters adds
4 user-kernel copies per WireGuard datagram versus kernel WireGuard direct;
relayed adds the same per-adaptor copies plus TLS record copies in each
adapter and relay. Direction: the adapter must stay small, copy-minimal and
single-thread-per-direction (or use `recvmmsg`/GSO/SO_REUSEPORT) once it is a
reviewed native component.

Syscall count measured with `strace -c` attached to adapter a for one
500-sample UDP echo run (20 warmup; 520 datagrams each direction, 1040
datagrams handled by adapter a at 64-byte payload):

| syscall | calls | errors |
| --- | --- | --- |
| poll | 1045 | 0 |
| sendto | 1040 | 0 |
| recvfrom | 2080 | 1040 (EAGAIN) |
| restart_syscall | 1 | 0 |
| **total** | **4166** | **1040** |

That is ~4.0 syscalls per forwarded datagram (one successful recvfrom, one
sendto, one poll, plus close to one EAGAIN recvfrom from the drain loop). At
1200-byte UDP datagrams a 1 MiB flow is ~734 datagrams, i.e. ~2,900 syscalls
per MiB on this adapter design; at small datagrams the syscall rate scales
with packet rate (4 per packet). See `adapter-direct-strace-a.txt`.

### Stock WireGuard interop and plaintext proof

`interop.txt` and the two captures prove stock interoperability in isolated
namespaces with the stock `wg` tool:

- Two kernel WireGuard peers exchanged 10 ICMP echo pairs, TCP echo and UDP
  echo through `wg0`, and the 30-byte marker
  `XNET-PLAINTEXT-MARKER-2f6a9c1d` round-tripped on both TCP and UDP.
- Underlay capture on `va0`: 362 packets, `wg_init=1`, `wg_response=1`,
  `wg_transport=342` (342 transport messages, 47,680 payload bytes),
  `marker_hits=0` (checked across the entire capture file), `result=PASS`.
- Inner `wg0` capture in namespace b as positive control: `marker_hits=4`,
  `result=PASS`.

Every relayed scenario repeats the proof with the marker round-tripping through
the tunnel while relay-side and underlay captures show `marker_hits=0`
(`adapter-relay-pcap.txt`, `xsh-relay-pcap.txt`,
`userspace-relay-pcap.txt`); the relay stats sample the first 32 bytes of
forwarded frames as WireGuard message headers (`01000000...` init,
`02000000...` response, `04000000...` transport) and never see the marker
(`marker_hits=0`, `malformed=0`, `dropped=0` over 2.1M relayed frames).

### Session survives path changes

`path-change.txt` (`path_change.sh`): kernel WireGuard peers start direct
through the adapter, the adapter switches both ends to relay (`SIGUSR1`), then
back to direct (`SIGUSR2`) while a 300-sample UDP echo runs (`interval 15 ms`).

- Latest handshake timestamp on both peers is identical before and after
  (`1798357615`); no new handshake occurred.
- Adapter a stats: 2 switches, direct 2 datagrams before, 77 direct + 85 relay
  in the relay phase, then 209 direct + 98 relay total; drops 0, marker hits 0.
- Relay forwarded 98 frames in the relay phase; captures: direct1 86
  WG-transport UDP packets (`wg_transport=86`), relay 122 TCP packets only,
  direct2 236 WG-transport UDP packets, all `marker_hits=0`, `result=PASS`.
- The echo run completed 300/300 replies through both switches
  (`p50 934.97 µs`, `p95 3209.75 µs`, `p99 4157.43 µs`).

This is the core proof that the adapter preserves the WireGuard session across
path changes without endpoint races.

### XSH adapter and relay feasibility

Both were prototyped in XSH (`.xsh`, check/lint clean) and run in the same
harness:

- `xsh/relay.xsh`: `net.listen` + two `TcpConnection.tls_accept` with
  generated dev PEMs, `contracts.wire.encode_relay`/`decode_relay` framing.
  Bound `a`/`b`, forwarded 356,030 frames (404,867,264 bytes) with
  `marker_hits=0`, `malformed=0`, forwarded RTT p50 425 µs / p95 2434 µs.
  Feasible functionally, but 208.7 Mbps TCP / 291 Mbps delivered UDP and
  28.6 ms CPU/MiB versus the C relay's 976 Mbps / 5.81 ms per MiB; not the
  production relay implementation today.
- `xsh/adapter_proto.xsh`: `net.udp_bind` loopback + underlay sockets and
  `TcpConnection.tls_connect` to the relay; direct and relay UDP/TCP echo
  round-tripped the marker; 100-sample RTT p50 365 µs direct / 3305 µs relay;
  one-stream iperf3 TCP 17.7 Mbps direct / 9.3 Mbps relay. Workable but slow
  (1 ms recv polling loop, per-datagram bytes copies, no readiness
  multiplexing for UDP sockets). Therefore the **measured adapter is
  `tools/adapter.c`** and the XSH prototype is retained as feasibility
  evidence and a primitives gap list (no `UdpSocket` readiness wait, no shared
  mutable state across `par-map` workers).

## Option comparison against roadmap constraints

| constraint | kernel WG + local UDP adapter | vetted userspace WG (boringtun) | hybrid (kernel Linux + userspace macOS) |
| --- | --- | --- | --- |
| one unified transport preserving peer session across path changes | **proven**: fixed loopback endpoint, same handshake across direct->relay->direct, 0 drops | design supports it (fixed loopback endpoint), but **not yet measured** through direct->relay switch | **recommended shape**: adapter/transport protocol identical on both; backend differs only in who owns the WireGuard crypto + TUN |
| unsafe endpoint races / recursion | adapter owns endpoints; relay carries only WG packets; no recursion | same design; boringtun has connected-UDP socket paths to audit for endpoint races | same adapter owns endpoints on both |
| relay plaintext | kernel WG encrypts end-to-end; relay sees opaque frames; marker absent (`marker_hits=0`) | same; proven marker absent through adapter + relay | same |
| measured adapter copies/syscall cost | ~4.2–4.4 ms CPU/MiB direct, ~5.4–5.7 ms relayed; ~4 syscalls/datagram; 4 extra copies end-to-end | ~9.6 ms CPU/MiB direct across both peers; relayed path ~28 ms/MiB across all processes | kernel Linux keeps the fast path; macOS pays userspace cost only where required |
| measured relay feasibility | 976 Mbps TCP, 0.63% UDP loss at 500M offered with C relay; XSH relay prototype 209 Mbps / 42% loss at 500M offered | 869 Mbps TCP, 0.44% UDP loss through same adapter + C relay | same relay component |
| throughput vs kernel baseline | 1440/4139 = 34.8% direct TCP (1 adapter core), 976/4139 = 23.6% relayed, 99.6% UDP delivered | 1789/4139 = 43.2% direct TCP, 869/4139 = 21.0% relayed | best of both per platform |
| privilege / kernel module | needs root for kernel WG config (generic netlink) + WireGuard module; adapter needs only unprivileged UDP + outbound TLS; narrow helper configures WG | no kernel module; needs TUN + route configuration (helper); daemon holds keys and crypto in user space | Linux keeps module path; macOS uses utun + helper |
| macOS implication | not available (no kernel WireGuard) | boringtun supports utun/kqueue on Darwin; **not built or measured here** | resolves macOS |
| static PIE / footprint | zero user-space crypto/binary on Linux; adapter native ~35 KB dev binary; kernel memory separate | boringtun 1,598,896-byte binary (+ required Rust/musl build), 2.4 MiB RSS, 3 threads on x86_64-musl | Linux avoids the Rust userspace cost; macOS includes it |
| Linux closure rule (no Go/Tokio/etc.) | no Go; adapter is small C/Rust candidate; no runtime | no Go (boringtun is Rust, static musl in spike); adds Rust crate closure and review burden | Linux closure stays minimal |
| not-yet-verified | kernel WG config via XSH generic netlink rather than `wg`; adapter production hardening/review | path migration for userspace backend; macOS build; security review of pinned boringtun | macOS support and cross-platform equivalence bootstrapping |

## What remains unverified / unsupported

Proven and tested (with receipts in `dev/spike/receipts/`):

- Stock kernel WireGuard interop: TCP/UDP/ICMP data, underlay packet
  classification, absent plaintext marker under capture and present on `wg0`.
- Kernel WireGuard direct baseline, kernel WireGuard through local adapter
  direct and through TLS relay, kernel WireGuard session surviving adapter
  direct -> relay -> direct path change without a new handshake.
- Minimal TLS relay (C, OpenSSL) forwarding opaque relay-framed WireGuard
  packets with zero plaintext marker hits over ~2.4 GB; XSH relay equivalent
  over ~386 MB; TLS-only link captures; relay frame bounds / malformed
  rejection paths exercised by only the normal traffic (malformed tests are
  not part of this spike).
- boringtun pinned build (`6dcc889a95ad82400932f785d874421d70308195`, tarball
  `78e479f0e494e77220921ff778a5e26e63f19d6d1af42d2363f8e9f522322cb4`,
  Cargo.lock `e4ef9221cc68b8f0a95a5e24d3ad59f67cd8622fdfb1e90de96ea095ca10583b`,
  binary `03cae4f5f27d090d0f7f94097141105cc53cbb020c5adbb2c562b8a39670b72e`,
  1,598,896 bytes) and measurements direct and through adapter + TLS relay.

Unverified:

- macOS: no macOS build/run of boringtun, utun, or adapter; the macOS half of
  the recommendation is a design extension, not a measurement.
- Userspace WireGuard session survival across adapter path changes (only
  kernel WireGuard was switched direct -> relay -> direct).
- Kernel WireGuard configuration through XSH generic netlink (spike used the
  stock `wg` tool inside the namespaces; `dev/probe/netlink.xsh` only resolves
  the family id).
- NAT traversal / hole punching / STUN / symmetric NAT / CGNAT and IPv6
  underlay paths (not in this spike; lane D).
- Relay admission grants, quotas, backpressure, keepalive, hostile relay
  behaviour, and relay denial-of-service; the dev relay is a 2-client stub.
- Kernel WireGuard CPU footprint in the kernel; only user-space CPU was
  measured.
- Uncontended host performance: host load 19–24, cgroup quota `max 100000`
  (not pinned to a quota), so absolute throughput/RTT tails are noisy.
- Security review of boringtun at the pinned commit and of any native adapter
  implementation; no code from the spike is shipped.
- WireGuard cookie replies / DoS path and handshake rate limiting.
- Large-MTU/fragmentation, loss/reorder impairment, long soak, and memory
  safety/fuzzing of the native adapter.

## Risks and mitigations

- Adapter TCP ceiling of ~1.4 Gbps direct / ~1.0 Gbps relayed on one pinned
  core in an unoptimised single-threaded dev C loop. Mitigation: review a
  lean native adapter with batched syscalls / `recvmmsg` / GSO, or run the
  adapter per direction; re-measure against the kernel direct baseline before
  claiming any throughput target.
- XSH relay prototype is ~5x more CPU per MiB than C; do not freeze XSH as the
  relay implementation without optimisation and admission/abuse work.
- Kernel module dependence: a host without the WireGuard module cannot use the
  fast path. Keep the same adapter contract so a vetted userspace backend can
  be selected where the module is unavailable (the measured boringtun path
  shows this fallback is viable and fast enough for relayed fallback).
- The loopback adapter adds copies and syscalls by design; it is the price for
  endpoint stability and session preservation. Keep the adapter narrow and
  measure copies/syscalls in N1/N3.
- Host contention in this spike: numbers are comparative on the same busy
  container; re-baseline on an uncontended host before setting performance
  gates.

## Receipts index

- Interop: `interop.txt`, `interop-underlay.pcap`, `interop-inner.pcap`.
- Kernel direct: `kernel-direct-*.json`, `kernel-direct-rtt.txt`,
  `kernel-direct-env.txt`.
- Adapter direct: `adapter-direct-*.json`, `adapter-direct-rtt.txt`,
  `adapter-direct-*.txt`, `adapter-direct-strace-a.txt`,
  `adapter-direct-a-strace-*.txt`, `adapter-direct-a/b-*.txt`.
- Adapter relay: `adapter-relay-*.json`, `adapter-relay-rtt.txt`,
  `adapter-relay-*.pcap`, `adapter-relay-pcap.txt`,
  `adapter-relay-a/b-*.txt`, `relay-*.txt`.
- Path change: `path-change.txt`, `path-change-env.txt`, `path-*.txt`,
  `path-*.pcap`, `path-hs-*.txt`, `path-pcap.txt`.
- XSH relay: `xsh-relay.txt`, `xsh-relay-*.json`, `xsh-relay-rtt.txt`,
  `xsh-relay-*.pcap`, `xsh-relay-pcap.txt`, `xsh-relay-*.stats`.
- XSH adapter prototype: `xsh-adapter-direct.txt`,
  `xsh-adapter-relay.txt`, `xsh-adapter-*.json`.
- Userspace: `userspace-direct-*.json/txt`, `userspace-relay-*.json/txt`,
  `userspace-relay-*.pcap`, `userspace-relay-pcap.txt`,
  `userspace-*-procs.txt`, `boringtun-build.txt`.
- Environment: `env.txt`, `cert.txt`.
- Regenerate tables: `sh dev/spike/summarize.sh dev/spike/receipts`.
