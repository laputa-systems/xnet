# Linux namespace and NAT harness

This directory holds the N0 Linux namespace/NAT harness. It runs as root inside
a pinned privileged Alpine container with `--network none`, builds nested
network namespaces with veth pairs, nftables NAT/filter rules and kernel
WireGuard links, and never touches the host network namespace.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Pinned Alpine 3.25 base digest plus pinned apk tools |
| `run-host.sh` | Host-side driver: verifies pinned x86_64 xsh, builds the image, runs the container |
| `run.sh` | In-container harness; runs every N0 demonstration and exits nonzero on failure |
| `lib.sh` | Shared POSIX sh helpers reusable by lane B and N3 scripts |
| `udp_probe` | UDP echo server/client used for path, NAT and capture demonstrations |
| `receipts/threadripper-N0.txt` | Receipt from one passing threadripper run |

## Pinned inputs

- Base image: `alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`
  (the `alpine-oci` devtool in `sources.lock.json`)
- apk packages: `iproute2=7.3.0-r0`, `wireguard-tools=1.0.20260223-r1`,
  `nftables=1.1.7-r1`, `tcpdump=4.99.7-r0`
- Pinned x86_64 xsh mounted read-only at `/xsh`:
  `/home/josh/repos/boss/.work/tools/release-52c07face589edfd1638557c3671e714f11185bc/xsh`,
  SHA-256 `405b53f1065022436fc780f93b8eabfd57e85c0abc35fd7c0ad4f6c7e47f9d13`
  (checked by `run-host.sh` before the container starts)
- Host kernel must provide the kernel WireGuard module (`/sys/module/wireguard`
  in the receipt); the image uses the host kernel.

## Exact commands

Run from the repository root on the Linux host (`threadripper` for the
committed receipt):

```sh
sh tests/netns/run-host.sh
```

The driver builds `xnet-netns:alpine3.25-n0` from `tests/netns/Dockerfile`,
prints the host kernel, docker version, pinned xsh digest and built image id,
then runs:

```sh
sudo -n docker run --rm --privileged --network none \
  -v "$root:/xnet:ro" \
  -v "$xsh_path:/xsh:ro" \
  xnet-netns:alpine3.25-n0 sh /xnet/tests/netns/run.sh
```

To capture a receipt exactly as committed:

```sh
ssh -o BatchMode=yes threadripper \
  'cd /home/josh/xnet-lane-e && sh tests/netns/run-host.sh' \
  > tests/netns/receipts/threadripper-N0.txt
```

The harness copies the working tree to a temporary directory on
`threadripper` first; nothing is installed on the host.

## What the harness demonstrates

1. **Namespace isolation**: creates `open-a`, `open-b` and checks that the
   container, `open-a` and `open-b` network namespace inodes differ, that the
   container namespace has no `10.20.0.x` address, and that the container
   cannot route `10.20.0.2`.
2. **Open network path**: direct veth UDP echo `10.20.0.1 -> 10.20.0.2` with
   the server observing the untranslated client address.
3. **Packet capture hook**: `capture_start`/`capture_wait` in `lib.sh` run
   tcpdump with `-c <packets>` and a BPF filter, then assert a pcap exists and
   decodes. The open capture shows the plaintext marker `xnet-probe`, so the
   same hook can be used by lane B/N3 for zero-plaintext checks; the WireGuard
   capture shows the marker absent.
4. **Kernel WireGuard**: creates `wg0 type wireguard` in two namespaces in an
   isolated underlay, configures stock WireGuard keys and endpoints, exchanges
   UDP traffic inside the encrypted tunnel, records a nonzero handshake
   timestamp, and captures the underlay link to verify no plaintext marker
   appears.
5. **Symmetric NAT**: nftables `snat to 203.0.113.1:31000-31999 random` behind
   a forwarding router; two destination servers observe different source
   ports within the range, with clients receiving the echo replies.
6. **CGNAT-style masquerade**: nftables `snat to 100.64.0.1:20000-20009` for
   two clients behind the router; the server observes both clients sharing
   `100.64.0.1` with distinct ports inside the constrained range.
7. **UDP-blocked network**: nftables forward chain dropping UDP; the client
   receives zero replies and the server receives zero datagrams. The N0
   harness demonstrates the UDP-blocked case only; relay-over-TLS on 443 is
   qualified in N3.

The container runs with `--network none`: its own network namespace has only
`lo`, and all routes, NAT rules, veth pairs, captures and namespaces live in
nested netns created by the harness. No host route, firewall, DNS or
Tailscale state is touched.

## Reuse by lane B and N3

- Source `lib.sh` in a new script run inside the same container image. It
  provides `ns_add`, `veth_pair`, `addr_add`, `iface_up`, `nft_load`,
  `start_udp_server`, `finish_udp_server`, `run_udp_client`, `capture_start`,
  `capture_wait`, `line_count`, `log`, `pass`, `fail`.
- `capture_start <netns> <iface> <pcap> <count> <bpf...>` runs tcpdump in a
  namespace with `-c <count>` and the filter words, so it terminates by
  itself after the expected traffic and flushes the pcap. `capture_wait <pcap>`
  reaps it. For a zero-plaintext check, search the pcap for the application
  marker and fail if it appears; see the WireGuard demo.
- `udp_probe` supports `server <host> <port> <count> <wait_ms>` and
  `client <local_host> <local_port> <dst_host> <dst_port> <count> <wait_ms>`;
  it prints `ready`, `recv`/`reply` and `done` lines for assertions.
- Keep all work inside the pinned image and nested namespaces, and keep the
  `--network none` container boundary.
