# Linux namespace, NAT and N1 qualification harness

This directory holds the N0 Linux namespace/NAT harness and the lane E N1
independent qualification harness. It runs as root inside a pinned privileged
Alpine container with `--network none`, builds nested network namespaces with
veth pairs, nftables rules and kernel WireGuard links, and never touches the
host network namespace.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Pinned Alpine 3.25 base digest plus pinned apk tools for N0 and N1 |
| `run-host.sh` | Host-side driver: verifies pinned x86_64 xsh, builds the image, runs the N0 container |
| `run.sh` | In-container N0 harness; runs every N0 demonstration and exits nonzero on failure |
| `n1.sh` | In-container N1 lane E harness (`selfcheck`, `teardown-restart`, `zero-plaintext`) |
| `run-n1.sh` | Host-side N1 driver: stages the worktree to threadripper, verifies pinned xsh/xsht, builds the N1 image, runs the container and copies receipts back |
| `lib.sh` | Shared POSIX sh helpers reusable by lane B and N3 scripts |
| `udp_probe` | UDP echo server/client used for path, NAT and capture demonstrations |
| `../n1/probe` | Marker-carrying UDP/TCP echo probe used by the N1 harness |
| `../n1/http_server` | One-shot HTTP/1.1 GET responder used by the N1 harness |
| `../n1/validate_config` | Validates a generated `NodeConfig` JSON through `contracts.node.validate_node` |
| `receipts/threadripper-N0.txt` | Receipt from one passing threadripper N0 run |

The files under `../n1/` are extensionless XSH scripts like `udp_probe`, run
with the pinned `xsh` and kept out of `xsht test` discovery.

## Pinned inputs

- Base image: `alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`
  (the `alpine-oci` devtool in `sources.lock.json`)
- apk packages: `iproute2=7.3.0-r0`, `iproute2-tc=7.3.0-r0`,
  `iproute2-ss=7.3.0-r0`, `wireguard-tools=1.0.20260223-r1`, `nftables=1.1.7-r1`,
  `conntrack-tools=1.4.9-r0`,
  `tcpdump=4.99.7-r0`, `openssh=10.6_p2-r0`, `busybox=1.38.0-r13`,
  `curl=8.24.0-r0`, `openssl=3.5.10-r0`, `openssl-dev=3.5.10-r0`,
  `openssl-libs-static=3.5.10-r0`, `build-base=0.5-r4`
- Pinned x86_64 xsh mounted read-only at `/xsh`:
  `/home/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad/xsh`,
  SHA-256 `bd0871b64f165c83db5c4ca4f4af838ede26d2018e5605d4c44f3caff44c90de`
  (checked by `run-host.sh` and `run-n1.sh` before the container starts)
- Pinned x86_64 xsht mounted read-only at `/xsht` by `run-n1.sh` (same release,
  SHA-256 `4218a57b2674ce5481bb60469dbd300ffdb4d07b5f82afd78a7442f15435d631`);
  `n1.sh` validates generated fixtures with `/xsh` running
  `tests/n1/validate_config`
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
  'cd ~/repos/laputa-systems/xnet && sh tests/netns/run-host.sh' \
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

## N1 qualification harness (lane E)

`tests/netns/n1.sh` is the in-container N1 acceptance harness for the frozen
interfaces in `docs/n1-implementation.md`. It uses only those interfaces for
xnet state: `xsh src/node/node.xsh up|down|status --config <json>`,
`xsh src/policy/apply_firewall.xsh ...`, the JSON `NodeConfig` schema, and
`native/adapter/build.sh`. Dev-only `ip`, `wg`, `nft`, `tcpdump`, `ssh` and
`curl` are used only for topology, stock peer `c` configuration, inspection,
capture and application traffic.

Run from the repository root on macOS (the driver defaults to `ssh threadripper`)
to stage the current worktree, build the pinned image and run all sections:

```sh
sh tests/netns/run-n1.sh
```

Run selected sections:

```sh
sh tests/netns/run-n1.sh selfcheck
sh tests/netns/run-n1.sh teardown-restart zero-plaintext
XNET_SECTIONS=teardown-restart sh tests/netns/run-n1.sh
```

The driver refuses a dirty worktree unless `XNET_ALLOW_DIRTY=1` (so receipts
name a real commit), verifies the pinned Linux xsh/xsht digests, stages the
worktree minus `.work/` and `.git/` at `XNET_STAGE` (default
`/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n1-e`), builds
`xnet-netns:alpine3.25-n1` from `tests/netns/Dockerfile`, and runs:

```sh
sudo -n docker run --rm --privileged --network none \
  -v "$stage/repo:/xnet:ro" \
  -v "$stage/out:/out" \
  -v "$tools/xsh:/xsh:ro" \
  -v "$tools/xsht:/xsht:ro" \
  -e XNET_XSH=/xsh -e XNET_RECEIPT_DIR=/out \
  -e XNET_COMMIT=... -e XNET_IMAGE_ID=... \
  xnet-netns:alpine3.25-n1 sh /xnet/tests/netns/n1.sh <sections>
```

Receipts are written under `/out` and copied back to
`tests/netns/receipts/` as `n1-selfcheck.txt`,
`n1-teardown-restart.txt` and `n1-zero-plaintext.txt`. Run `n1.sh` directly
only inside the pinned Alpine container with the repo mounted read-only at
`/xnet` and xsh at `/xsh` (or set `XNET_XSH` / `XNET_ROOT`); it needs root for
namespaces, kernel WireGuard, nftables and tcpdump.

### Topology and configuration

- Namespaces keep `hub` (bridge `br0`, STP off) joined by veth pairs to `a`,
  `b` and optionally `c` (stock WireGuard peer). Underlay `10.99.1.1/24`,
  `10.99.1.2/24`, `10.99.1.3/24`; mesh addresses `100.64.0.1/.2/.3` and
  `fd00::1/2/3`.
- WireGuard keys for alpha, beta and gamma are generated inside the container
  with dev-only `wg genkey`/`wg pubkey`, are written only under the disposable
  work directory, and private keys are never printed into receipts.
- `NodeConfig` JSON files are written per node with `adapter_binary` pointing at
  the binary built in the container by `native/adapter/build.sh` (from a
  writable copy of the staged repo) and `state_dir` under the work directory.
  Gamma is a stock kernel WireGuard peer configured with pinned `ip`/`wg`.
- The harness asserts fixture permissions before use: config JSON files are
  root-owned regular files mode 0600, each `state_dir` is a root-owned
  directory mode 0700, and `adapter_binary` is a root-owned regular file that
  is owner-executable and not group or world writable. Routes in each config
  are exactly the union of the peer `allowed_ips`, enforced by
  `contracts.node.validate_node` in `selfcheck`.
- `selfcheck` validates every generated config fixture through
  `contracts.node.validate_node` with `/xsh`, and dry-runs the topology,
  `probe`, HTTP and SSH helpers without needing lanes B/C.

### Sections

- **`selfcheck`**: generates keys/configs (with and without the gamma peer),
  runs `tests/n1/validate_config` on each JSON fixture, builds the hub
  topology and checks underlay UDP/TCP echo, HTTP GET and SSH command output
  helpers.
- **`teardown-restart` (N1-E-NETNS-004)**: two full up/down cycles. Each `up`
  goes through `src/node/node.xsh up --config`, checks `status` exits 0 and
  interface/addresses/routes/adapter processes exist, applies the firewall
  through `src/policy/apply_firewall.xsh` and checks the `xnet` nft table,
  then verifies mesh UDP echo (N0 `udp_probe`) and TCP echo. Each `down`
  verifies `wg0` gone, IPv4/IPv6 addresses and routes gone, adapter processes
  gone (checked per netns inode), adapter `*.state` and node `node-*.json`
  state files removed (adapter logs are left intact and listed in the receipt),
  firewall table cleared
  through `apply_firewall.xsh --clear`, and a stale packet to the mesh address
  gets no reply. It also checks repeat `down` is idempotent, a missing-config
  `down` fails nonzero with no side effects, and a misdirected `down` is safe.
- **`zero-plaintext` (N1-E-NEG-001)**: brings up alpha and beta through the node
  CLI and stock WireGuard gamma; starts tcpdump on `eth0` in each namespace
  (underlay) and on the mesh `wg0` interfaces (inner positive control). It
  generates a unique random marker and sends application traffic containing it
  through UDP echo, TCP echo, HTTP GET (`curl` to the inner HTTP responder) and
  SSH command output (OpenSSH `sshd` in beta, `ssh` from alpha), plus stock
  gamma UDP/TCP flows. Each plaintext marker must appear in the `wg0` inner
  captures; the SSH flow is asserted via client output and `tcp port 2222`
  packets on `wg0` (SSH encrypts its payload above the tunnel, so the SSH
  marker itself is not expected in `wg0` bytes). The marker base must be absent
  from all underlay captures by both raw pcap byte scan and tcpdump decode;
  packet counts, bytes and the marker are recorded in the receipt.

The harness fails closed: missing binaries/files/tools, unexpected commands,
missing markers, visible plaintext, leftover adapters or unconverged status all
exit nonzero and leave the failing section receipt with the exact commands and
outputs. Adding lane B/C scripts later only requires running their receipts
separately; N1-B and N1-C remain owned by their lanes.

## N2 qualification harness (lane E)

`tests/netns/n2.sh` is the in-container N2 acceptance harness against the
frozen interfaces in `docs/n2-n3-implementation.md`: controller TLS service and
`controller.xsh` admin CLI, `agent.xsh` enroll/sync/status/rotate, `native/adapter`
build, `src/dns/server.xsh`, and controller policy/DNS/route
payloads. Dev-only `openssl` generates the CA and `SAN DNS:ctrl` leaf certificate
inside the disposable work directory; the adapter is built from a
writable copy of the staged repo (keys and signatures are generated in-process
by the pinned XSH crypto primitives). Controller configs include relay fields only
for N3 sections. The harness fails closed when a producer file, tool, kernel
module (`/sys/module/wireguard`) or binary is missing.

Sections:

- **`n2-enrollment-lifecycle`** (N2-C-UNIT-001, N2-C-UNIT-003 integration):
  enrolls alpha and beta from one-use invitations, validates draft and enrolled
  `AgentConfig` files through `contracts.node`, verifies `status` convergence,
  mesh UDP/TCP echo over 100.64.0.x and fd00::x, controller `policy-set`,
  `dns-set`, `routes-set`, synced payload files and `nft` table `xnet`, policy
  allow/deny on the dataplane, alpha rotation with generation advance and
  continued traffic, beta revocation dropping peers/routes/adapters and beta
  sync refusal.
- **`n2-acl-dataplane`** (N2-C-NEG-001): enrolls gamma to verify a real
  dataplane path, applies a controller policy with allowed TCP/UDP ports and
  ICMP, checks allowed IPv4/IPv6 TCP/UDP reachability, denied ports, explicit
  deny, default deny, unlisted-source denial, spoofed/unbound-source refusal,
  and revoked-peer denial while alpha traffic continues.
- **`n2-dns`** (N2-C-UNIT-004): controller valid `dns-set` and overlap refusal
  for zone/split and nested split suffixes; synced node zone/split payloads;
  runs `tests/netns/dns_stub` as the split upstream in namespace `u` and
  `src/dns/server.xsh` on `127.0.0.1:5353` in beta; queries with
  `tests/netns/dns_client` verify mesh A/AAAA/TXT, canonical mixed-case/trailing
  dot names, NXDOMAIN, split forwarding and that mesh queries never reach the
  upstream stub.
- **`n2-routes`** (N2-C-UNIT-005): alpha, beta and a LAN host behind beta
  (lab `ip_forward=1`); refuses overlapping, shadowing, default IPv4/IPv6 and
  unknown-device route sets at the controller; installs `10.20.0.0/24 -> beta`,
  checks alpha's route and WireGuard allowed-ips plus beta's LAN address, and
  verifies UDP/TCP echo to the LAN host with alpha mesh source preserved.
- **`n2-expiry-outage`** (N3-E-NEG-001 controller side and N2 lease expiry):
  short lease; stops the controller, verifies traffic persists within the
  lease, then after lease expiry `agent.xsh sync` reports `lease-expired`,
  removes peers/routes/adapters and traffic fails. Restarting the controller
  keeps the expired lease refused (no silent renewal); recovery revokes the
  expired devices, re-enrolls them with fresh invitations and verifies sync
  removes the superseded self addresses on `wg0`, installs the fresh mesh
  addresses, advances the generation and restores unbound UDP/TCP traffic.

Receipts: `n2-enrollment-lifecycle.txt`, `n2-acl.txt`, `n2-dns.txt`,
`n2-routes.txt`, `n2-expiry-outage.txt`. Driver:

```sh
sh tests/netns/run-n2.sh [section ...]
```

## N3 qualification harness (lane E)

`tests/netns/n3.sh` is the in-container N3 acceptance harness against
`docs/n2-n3-implementation.md`: controller and TLS relay with a shared grant key,
`agent.xsh`, adapter relay mode, `src/discovery/stun.xsh`, `src/path/agent.xsh`,
STUN/probe candidates and NAT namespaces. NAT namespaces are created only inside
the `--network none` container with nftables; no host networking is touched.
`tests/netns/agent_set_underlay` updates `underlay_peers` in an enrolled
`AgentConfig` atomically without exposing keys. `tests/netns/agent_path_fields`
derives an enrolled agent's control seed and control public key through the
`control.keys` wrappers for authenticated probe-v2 path-agent configs.
`tests/netns/stun_client` binds a fixed local endpoint so NAT mappings are
deterministic. `tests/netns/net_bench` is the dev UDP echo RTT and blast/sink
goodput probe. If `tc netem` is unavailable, `tests/netns/udp_impair` provides a
deterministic UDP loss/delay forwarder/bounce helper. Agent configs use
disjoint adapter port bases (`wg_bind_base=51830`, `underlay_bind_base=52840`)
and NAT rebinds flush router UDP conntrack entries with pinned
`conntrack-tools`.

Sections:

- **`n3-direct-relay`** (N3-D-NETNS-001): forced relay via nftables dropping
  direct UDP 52840/51820 between a and b while TLS 443 to the relay is open;
  mesh UDP/TCP over IPv4/IPv6 works through relay; captures show TLS relay
  traffic and zero direct UDP; adapters report `mode=relay` and relay frame
  counters. Then direct UDP is allowed, `underlay_peers` is updated and adapters
  switch to direct; captures show UDP 52840, zero relay TLS traffic on the
  direct phase and the WireGuard handshake timestamp unchanged.
- **`n3-discovery-migration`** (N3-D-NETNS-002): public STUN service in `svc`,
  split NAT namespaces for a and b, STUN observation of mapped endpoints,
  authenticated probe-v2 path agents over NAT-published probe candidates,
  direct path upgrade, NAT rebind to new external addresses/ports with conntrack
  flush, failed probes falling back to relay with traffic continuing, new STUN
  observations, and direct recovery on answered probes.
- **`n3-impairment`** (N3-E-NETNS-003): router/NAT topology with loss+reorder
  (`tc netem` 5% loss, 10 ms delay, 25% reorder or the dev UDP forwarder),
  symmetric NAT masquerade ranges with per-destination port changes, CGNAT
  shared `100.64.0.1:20000-20009`, and UDP-blocked forwarding; each profile
  verifies mesh UDP/TCP echo, IPv4 and applicable IPv6, with relay fallback.
- **`n3-relay-zero-plaintext`** (N3-E-RELAY-003): forced relay with unique
  random markers in UDP, TCP and HTTP traffic; inner `wg0` captures must
  contain the markers while underlay and relay-link captures must not (raw
  pcap scan and tcpdump decode).
- **`n3-outage-expiry`** (N3-E-NEG-001): stops relay and verifies direct traffic
  is unaffected; relay-only traffic fails while relay is stopped and recovers
  after restart with a node sync and fresh relay grant; stops controller under a
  short lease, verifies traffic before expiry, lease-expired sync and removal
  after expiry, then verifies controller restart keeps the expired lease
  refused and recovery through revoke plus fresh enrollment (generation advance,
  stale self addresses removed, unbound traffic restored).
- **`n3-daemon`** (N6-F-UNIT-004, light harness section): starts controller and
  relay with the hub topology, and runs `src/node/daemon.xsh --agent ...` on
  both peers as the only node orchestrator (no manual adapter or path-agent
  spawn). Verifies daemon controller sync, in-process authenticated probe path
  upgrade to direct, adapter supervision with `--path-file`, direct UDP/TCP
  traffic and captures, an nftables direct-path drop falling back to relay,
  relay stop/restart recovery without re-enrollment (adapter reconnect with
  daemon-refreshed grant), direct path recovery after dropping the block,
  online key rotation via the reload file (`rotate`) with continued traffic,
  and clean stop-file exit with every supervised adapter stopped and
  `daemon.status.json` in `stopped` state. Writes receipt `n3-daemon.txt`.
- **`n3-soak`** (N6-E-UNIT-001, long-running, not in the default section list):
  real-time daemon soak on the router/NAT topology with `alpha`/`beta` daemons
  as the only node orchestrators (default 500 ms tick, C adapter). Chaos
  events cycle NAT rebinding to fresh external identities (fallback to relay,
  then endpoint advertisement via config reload and direct re-learn),
  controller stop/restart (15–45 s, traffic must keep flowing), relay
  stop/restart on a forced-relay path (10–30 s, then direct recovery), and
  SIGSTOP/SIGCONT of one daemon plus its adapter (10–30 s). A background
  sampler records echo reachability, daemon status fields, PSS/RSS, fd and
  thread counts, schedstat CPU, state-dir size, file modes, key fingerprints
  and event-log counters every 15 s (default). `dev/n6/soak/run.xsh render`
  evaluates the gates and writes `n6-daemon-soak.txt` with the final
  `N6_SOAK PASS|FAIL ...` line; raw `meta.txt`, `events.jsonl` and
  `samples.jsonl` are written under `$XNET_SOAK_RAW_DIR` (default
  `$XNET_RECEIPT_DIR/raw`). Driven by `xsh dev/n6/soak/run-host.xsh`
  (`--smoke`, `--duration 14400`, `--detach`, `--status`, `--collect`).
- **`n3-bench`** (N3-E-BENCH-001): runs `dev/bench/run.xsh` loopback self-test,
  measures relay RTT (64B, 500 samples, 1ms spacing) and UDP goodput
  (1200B blast/sink), writes schema-shaped `n3-bench.json` and `n3-bench.md`,
  references the retained N0 `dev/spike/receipts/` baseline with workload
  caveats, records source commit and container image, and records DERP/Tailscale
  as unverified with the exact blocker.

Receipts: `n3-direct-relay.txt`, `n3-discovery-migration.txt`,
`n3-impairment.txt`, `n3-zero-plaintext.txt`, `n3-outage.txt`, `n3-bench.txt`
plus `n3-bench.md/json` copied to `dev/bench/receipts/`. Driver:

```sh
sh tests/netns/run-n3.sh [section ...]
```
