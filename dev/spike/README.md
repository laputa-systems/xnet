# N0 packet-backend spike (dev-only)

Dev-only harness measuring the three candidate WireGuard packet paths for the
freezable backend decision: kernel WireGuard, kernel WireGuard behind a local
UDP adapter, and boringtun (vetted userspace WireGuard).

Nothing in this directory is shipped. It shells out to `ip`, `wg`, `tcpdump`,
`iperf3`, `strace`, `openssl`, `gcc` and the pinned XSH binary inside a
throwaway privileged Alpine container at the digest pinned in
`sources.lock.json`; it never changes host routes, firewall rules or Tailscale.

## Layout

- `run.sh`: macOS/Linux host driver. Syncs this directory and the pinned XSH
  binaries to the Linux host, runs `linux/inside.sh` in a throwaway
  `alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`
  container with only `/spike` mounted, and copies receipts back to `receipts/`.
- `build-boringtun.sh`: builds `boringtun-cli` at the pinned commit inside the
  throwaway Alpine container; records digests in `receipts/boringtun-build.txt`.
- `linux/common.sh`: isolated namespace topology (ns a, b and relay r joined by
  veth pairs), WireGuard setup, echo servers, goodput and RTT runs.
- `linux/interop.sh`: stock kernel WireGuard TCP/UDP/ICMP exchange plus
  tcpdump proof that the plaintext marker is on `wg0` but not on the underlay.
- `linux/baseline.sh`: kernel WireGuard direct goodput/RTT baseline.
- `linux/adapter_direct.sh`: kernel WireGuard with peer endpoint pointed at the
  local adapter loopback port, adapters forwarding direct over the underlay.
- `linux/adapter_relay.sh`: same adapter path forced through the TLS relay,
  with relay-side capture and opaque-frame sampling.
- `linux/path_change.sh`: live kernel WireGuard session while the adapters
  switch direct -> relay -> direct; proves no new handshake.
- `linux/xsh_adapter.sh`: functional feasibility run of the XSH adapter
  prototype (`xsh/adapter_proto.xsh`).
- `linux/relay_xsh.sh`: TLS relay implemented in XSH (`xsh/relay.xsh`,
  `net.listen` + `TcpConnection.tls_accept`, generated PEM, `contracts.wire`
  framing).
- `linux/userspace.sh`, `linux/userspace_relay.sh`: boringtun direct and
  forced through the adapter + TLS relay.
- `tools/*.c`: small dev-only measurement helpers (TCP/UDP echo and RTT
  percentile sampler, classic pcap classifier/marker checker, local UDP adapter
  with direct/TLS-relay forwarding and counters, minimal TLS relay).
- `reproducible-build.sh`: host driver for N0-B-UNIT-001. Builds `tools/*.c`
  twice in fresh throwaway containers and rebuilds pinned `boringtun-cli` in a
  fresh container, records the XSH tool SHA-256 pins verified by
  `dev/check-runtime.xsh`, and writes `receipts/reproducible-build.txt`.
  `repro-build-inner.sh` and `repro-boringtun-inner.sh` run inside the
  containers.
- `receipts/`: committed raw outputs used by `docs/backend-decision.md`.

## Running

From the macOS host (XSH binaries are on `PATH` or in the worktree tool dir):

```sh
SECTIONS=interop sh dev/spike/run.sh
SECTIONS="baseline adapter-direct adapter-relay path-change relay-xsh xsh-adapter userspace userspace-relay" sh dev/spike/run.sh
```

`SECTIONS` selects `linux/<name>.sh`; `BUILD_BORINGTUN=1` rebuilds the pinned
binary first. Linux host defaults to `ssh threadripper`; override `XNET_HOST`
and `XNET_STAGE`. All network namespaces and container state are ephemeral.

## Measurement conventions

- Topology: namespaces `a`, `b`, relay `r`; direct underlay `10.99.1.1/24 <->
  10.99.1.2/24`; adapter underlay to relay `10.99.2.1/24 <-> 10.99.2.3/24`
  (a) and `10.99.3.2/24 <-> 10.99.3.3/24` (b); wireguard MTU 1420 on a 1500
  byte veth underlay; inner addresses `10.77.0.1/24` and `10.77.0.2/24`.
- Goodput: iperf3, TCP `-P 4 -t 4`, UDP `-u -b 500M -l 1200 -t 4`, 3 trials.
- RTT: `netmeasure rtt`, 500 samples, 64-byte payload, 1 ms spacing, 20 warmup,
  UDP echo on 9999 and TCP echo on 9998, 3 trials.
- CPU pinning: client `8,9`, servers `10,11`, adapter A `12`, adapter B `13`,
  relay `14,15`, capture `16`; host load and cgroup quota are recorded per run.
- The relay is a minimal two-client dev server bound to "a"/"b" through the
  relay framing contract; payloads stay opaque bytes.
