# N6 rootless XSH SDK: authenticated named-service streams

Status: implemented and tested in lab scope for `N6-F-UNIT-001` (authenticated
named service streams without TUN privileges) and `N6-F-NEG-001` (unauthorized
peers denied with bounded backpressure). Receipts: `dev/n6/sdk/receipts/`.
Design authority: [docs/roadmap.md](roadmap.md) N6 exit evidence and the
"Native API" decision; security boundary: [docs/threat-model.md](threat-model.md).

## What it is and what it is not

- An application-facing **named service stream** layer: a local app connects to
  a per-device Unix stream socket (`sdk connect --socket PATH`), which opens an
  authenticated, encrypted, reliable byte stream to a peer's registered service
  (`sdk listen --name NAME`). The listener proxies authorized streams to a local
  `host:port` target. No TUN device, virtual interface, route, firewall rule,
  netlink call or root privilege is used.
- It is **not WireGuard** and does not replace kernel WireGuard for routed IP
  traffic. The packet path (kernel WG + adapter) remains the dataplane for mesh
  IP addresses, DNS and subnet routes; its encryption and its NAT traversal are
  unchanged.
- It does not implement a new cipher, KDF or signature scheme: device identity
  uses the existing Ed25519 control keys (`crypto.ed25519_public/sign/verify`),
  key agreement uses XSH X25519 (`crypto.x25519_public/shared`), key expansion
  uses `crypto.hkdf_sha256_extract/expand`, and records use ChaCha20-Poly1305
  (`crypto.chacha20poly1305_seal/open`). All primitives are from the pinned XSH
  release `34d13701b43f9850420efc98e68b0f87bec74565`.
- It is not a general-purpose transport: one reliable stream per session, no
  multiplexed substreams, no connection migration, no congestion control beyond
  a fixed retransmit timer and a sliding flow-control window, no QUIC.

## Threat model and authorization

Trust boundaries are the existing xnet ones (threat-model "Local host users and
rootless API clients", "Underlay network", "Controller", "Relay").

- **Identity.** A device's identity is its Ed25519 control key in the
  controller-validated peer map (`state_dir/map.bin`, 0600 in a 0700 directory).
  `sdk refresh` fetches the map over the pinned control TLS channel using the
  same signed-challenge protocol and continuity-verified `contracts.control.apply`
  as the node agent; `sdk.state.load_state` re-checks that the map's self record
  names this device and matches its local control and WireGuard public keys.
  The device signs every Hello with its control seed in process; nothing secret
  is passed in argv, written to logs or sent on the wire.
- **Authorization.** The accepting side evaluates each Hello's requested service
  with `contracts.policy.decide`, the same function the packet-path firewall
  compiles: `Request(peer=authenticated device name, src_addr=peer's map IPv4,
  dst_addr=self map IPv4, protocol=tcp, dst_port=the service's declared port)`
  against `policy.json` and the firewall's own `apply.devices_from_map(map,
  now_ms)` device list. Map, self lease and peer lease liveness and the map
  high-water mark gate the request exactly as on the packet path. First match
  wins, unmatched requests and any evaluation error deny. A locally registered
  service is the pair `(DNS-safe name, declared port, local target host:port)`;
  the name selects the service, and the declared port is what policy matches.
  Authorization happens before the target is connected.
- **Controller and relay.** The controller remains trusted for maps, policy and
  relay grants and never sees device private keys. The relay is untrusted for
  confidentiality: it sees TLS to the relay server and opaque relay frames; the
  SDK handshake and records are opaque payloads inside those frames and are
  end-to-end encrypted and authenticated between the two devices. The relay can
  drop or delay frames (the stream retransmits) but cannot forge or read them.
- **Underlay.** Handshake messages are public keys, names and signatures with no
  application data; every application byte travels only inside ChaCha20-Poly1305
  records. A packet capture on the underlay contains no stream plaintext
  (receipts under `dev/n6/sdk/receipts/`).
- **Local app.** The Unix socket is mode 0600 and owned by the SDK process user;
  any local process that can connect to it can open streams as this device
  (subject to the peer's policy). Peer credential checks on the local socket are
  not implemented (recorded residual below).

## Protocol (`xnet-sdk-v1`)

Handshake (unreliable datagram or relay payload; retried every 250 ms until the
handshake timeout):

1. Client **Hello**: `[u8 version=1][16 sid][32 client ephemeral X25519][u8 devlen][device][u8 svclen][service]`
   followed by a 64-byte Ed25519 signature by the client control key over
   `"xnet-sdk-hello-v1" || 0x00 || HelloBody`.
2. Server **Reply**: `[u8 version=1][16 sid][32 server ephemeral X25519][u8 reason][u8 devlen][device][u8 textlen][text]`
   followed by a 64-byte Ed25519 signature by the server control key over
   `"xnet-sdk-reply-v1" || 0x00 || HelloBody || 0x00 || ReplyBody`. Reason codes
   and stable tokens: `accept=0`, `policy=1`, `unknown-peer=2`,
   `unknown-service=3`, `unauthenticated=4`, `backpressure=5`,
   `map-expired=6`, `bad-request=7`. Denials are signed by the server's control
   key so a legitimate peer sees a stable reason; an unknown device is refused
   as `unknown-peer` without revealing policy details.
3. Both sides compute `shared = X25519(local ephemeral, remote ephemeral)`
   (low-order peer points are rejected by `crypto.x25519_shared`) and
   `transcript = SHA-256(HelloBody || ReplyBody)`. HKDF-SHA256 with salt `sid`
   and info `"xnet-sdk-keys-v1" || 0 || "c2s"/"s2c" || 0 || transcript` derives
   one 32-byte key per direction. The directional keys prevent reflection, and
   the transcript binds keys to the exact handshake and ephemeral keys (forward
   secret).
4. A retried Hello (same bytes) receives the identical signed Reply; the server
   never opens a second session for it.

Record layer: `[u8 version][16 sid][u64 counter BE]` as AAD, nonce
`[4 zero][u64 counter BE]`, ciphertext+tag = ChaCha20-Poly1305 over one encoded
frame. Each direction has its own counter starting at 0; the receiver enforces
a 64-record sliding replay window (old or duplicate counters are refused before
decryption). Records for another session id are refused. Invalid records are
counted and close the session after `MAX_BAD_RECORDS = 64`.

Stream layer (inside records): one reliable bidirectional byte stream.
Frames: `[u8 kind][u64 seq][u64 ack][u32 window][u16 len][data]`; kinds
`data=1`, `ack=2`, `fin=3`, `reset=4`. Application bytes are chunked at
`CHUNK_BYTES = 1024`. `ack` is the cumulative next sequence expected from the
peer; `window` is the free receive buffer. `fin` occupies the next sequence
position after data (`seq = fin_seq`) and is acknowledged like a chunk; `reset`
carries a reason code (`denied=1`, `unknown-service=2`, `map-expired=3`,
`backpressure=4`, `protocol=5`, `closed=6`) and bounded text. Unacknowledged
chunks are retransmitted after `RETRANSMIT_MS = 100` (at most 16 per tick).

Transports:

- **Direct UDP** (preferred when a peer endpoint is configured): each handshake
  message or record is one datagram between the SDK endpoints. The client's
  packet source is its bound UDP socket; the server replies to the observed
  source.
- **Relay fallback**: both endpoints connect TLS to the configured relay,
  verify the pinned CA via `relay.json`'s CA file and bind their single-use
  grant (`state_dir/relay.grant`). Each handshake message or record is the
  opaque payload of a contract `Send`/`Deliver` frame. Relay writes are
  nonblocking and bounded by `RELAY_OUTBOX_BYTES = 262144`; a full outbox
  refuses the payload and counts the drop, and the stream retransmits it.
  In `auto` mode a direct handshake timeout falls back to relay; a signed
  denial Reply never falls back.

## API surface

Library modules under `src/sdk/`:

| Module | Contents |
| --- | --- |
| `wire.xsh` | Bounded handshake, frame and record codecs, enums and limits |
| `handshake.xsh` | Ephemeral keys, signed Hello/Reply, transcript-bound HKDF keys |
| `session.xsh` | Replay window, record seal/open, reliable stream state machine |
| `authz.xsh` | `authorize(map, policy, self, peer, service, now)` and device liveness |
| `state.xsh` | `load_state(agent_path, now)` and `refresh(agent_path, now)` (control TLS only) |
| `transport.xsh` | `relay_connect/queue/pump/close`, bounded relay outbox, `udp_send` |
| `service.xsh` | `run_service(config, state)`, `ingest_payload`, `advance_sessions` |
| `client.xsh` | `run_client(config, state)`, `open_once`, `close_link` |

CLI `xsh src/sdk/sdk.xsh`:

- `refresh --agent PATH [--now-ms N]` — sync map, policy and relay grant over
  the control TLS channel; no netlink, TUN, adapter or root. Prints
  `sdk-refresh generation=... peers=... policy=... relay=... updated=...`.
- `listen --agent PATH --name NAME --port PORT --target HOST:PORT
  [--listen HOST:PORT] [--relay] [--stop-file PATH] [--ready-file PATH]
  [--max-ticks N] [--max-ms N] [--max-sessions N] [--idle-timeout-ms N]`
  — registers the named service (`--port` is the ACL port policy matches,
  `--target` the local `host:port` target), binds direct UDP when `--listen`
  is given, optionally binds the relay (`--relay`, or implied when no direct
  address is given), writes `direct=HOST:PORT relay=NAME|none` to the ready
  file once bound, and prints one `sdk-listen summary ...` line with counters
  and peaks at stop.
- `connect --agent PATH --peer DEVICE --name NAME --socket PATH
  [--peer-addr HOST:PORT] [--transport auto|direct|relay] [--once]
  [--ready-file PATH] [--stop-file PATH] [--max-ticks N] [--max-ms N]
  [--handshake-timeout-ms N]`
  — binds the local app Unix socket (mode 0600) and writes `socket=PATH` to the
  ready file; accepts app connections (one with `--once`, else sequentially
  until stopped), opens an authenticated stream per connection and bridges
  bytes. Prints `sdk-connect summary outcome=... reason=... transport=...
  bytes_tx=... bytes_rx=... max_inbound=... max_outbound=...
  max_local_pending=...`; `outcome=denied` also prints `sdk-denied
  reason=<stable token> ...` and exits 3. Unreachable exits 4, usage 2.

Local app interface: a Unix domain stream socket. The SDK listens on `PATH`;
an application connects, writes request bytes and reads response bytes until
EOF. The socket file is created by `unix.listen_stream` with mode 0600.

## Limits and backpressure

| Bound | Value | Behaviour at the bound |
| --- | --- | --- |
| Receive window / buffer | `RECV_WINDOW_BYTES = 65536` | Window advertised as `RECV_CAP - buffered`; chunks beyond it are dropped and counted; once full the advertised window is 0 and the sender sends no new chunks |
| Outbound buffer (queued + unacked) | `SEND_BUFFER_BYTES = 131072` | `accept_limit` becomes 0; the SDK stops reading the local app/target socket, so kernel socket buffers fill and writer backpressure reaches the application |
| Local pending write buffer | `LOCAL_PENDING_BYTES = 65536` | The SDK stops reading stream data (window shrinks) until the local app/target accepts bytes |
| Out-of-order chunks | `MAX_CHUNKS_AHEAD = 64` | Farther chunks are dropped and counted; retransmission recovers |
| Relay TLS outbox | `RELAY_OUTBOX_BYTES = 262144` | Further relay payloads are refused and counted; the stream retransmits |
| Open sessions per listener | `max_sessions` (default 32) | New verified Hello is answered with signed `backpressure` denial |
| Invalid records per session | `MAX_BAD_RECORDS = 64` | Session is reset with `protocol` |
| Chunk | `CHUNK_BYTES = 1024` | Larger application writes are split; records stay below `MAX_RECORD_BYTES = 1088` |

Counters in `sdk-listen summary` and `sdk-connect summary` expose peaks
(`max_inbound`, `max_outbound`, `max_target_pending`, `max_local_pending`,
`max_sessions_open`), drops, duplicates, retransmits and denials per reason.

## Verified behaviour and evidence

- `tests/sdk/wire.xsh` (4 tests), `tests/sdk/handshake.xsh` (5),
  `tests/sdk/session.xsh` (5), `tests/sdk/authz.xsh` (2) run in-process and on
  every platform: codec bounds and trailing-byte refusal, signature and
  transcript binding, directional key agreement, record replay/tamper refusal,
  flow-control windows, drops and retransmission, FIN/EOF and Reset, and policy
  decisions identical to `contracts.policy` / the firewall device list.
- `tests/sdk/e2e.xsh` (7 tests) runs real loopback UDP and real TLS relay
  sessions in-process: direct named stream without TUN (1 MiB through a stalled
  target), relay fallback stream, policy / unknown-service / unknown-peer /
  unauthenticated / map-expired denials with stable reason tokens and the
  target never reached, session-capacity backpressure denial, and bounded
  buffers (`max_outbound <= 131072`, `max_inbound <= 65536`,
  `max_target_pending <= 65536`, `max_local_pending <= 65536`, blocked app
  writes observed). Full suite on darwin with the pinned pair: `xsht check .`
  clean (186 files), `xsht test` 389 passed, 0 failed, 0 skipped (23 new SDK
  tests).
- `dev/n6/sdk/run.xsh` in the pinned Alpine container on threadripper
  (`dev/n6/sdk/run-host.xsh` drives it; image `xnet-netns:alpine3.25-n3`, kernel
  7.3.9, `--privileged --network none`, four netns hub/alpha/beta/svc, SDK
  processes as uid 65534 via `su nobody`, xsh sha256 `97807843…`): receipt
  `dev/n6/sdk/receipts/n6-sdk.txt` at commit `6292fc8`, **42 PASS / 0 FAIL**.
  It proves end to end with the real CLI: controller serve + invite + enroll
  for alpha and beta over the pinned control TLS channel (uid 65534);
  `sdk refresh` fetching map/policy/relay grant (generation 2, peers 1,
  `policy=true relay=true`) with 0600 private state; direct UDP named-service
  stream of 1 MiB through a 500 ms stalled echo target (app `match=true
  eof=true blocked=8`, service/client `bytes_to_peers=bytes_to_target=1048576`,
  bounds `max_outbound=131072`, `max_inbound=65536`, `max_local_pending=4096`,
  `max_target_pending=4096`); underlay pcap on alpha eth0 2.4 MB with the
  plaintext marker absent, and a plaintext UDP control capture where the marker
  is visible; no wg/tun interface in alpha or beta; relay fallback stream
  (relay `accepted=2 binds=2 forwarded_frames=16 forwarded_bytes=9588
  backpressure=0`, relay TLS pcap marker absent, 4096-byte echo matched); and
  three denials (`policy`, `unknown-service`, `map-expired`) each with the
  stable reason token, `accepted=0`, and `target connections=0`.
- The closure manifest (`dev/n6/native-compile/closure.json`) keeps the 42
  reachable daemon modules unchanged; the 9 `src/sdk/` modules are listed as
  unreachable from the shipped node entrypoints.

## Honest limitations and residuals

- Not WireGuard and not IP: stream payloads are not routed; kernel WireGuard
  remains the dataplane for mesh IP traffic, DNS and routes.
- The relay binding is per device: the SDK uses `state_dir/relay.grant`, the
  same single-use grant the dataplane adapter uses. In the rootless SDK lab no
  adapter runs; running both at once needs either two relays/grants or
  multiplexing SDK frames over the daemon's existing relay connection (future
  integration).
- One stream per session; `connect --socket` in loop mode handles accepted app
  connections sequentially (concurrent app connections need separate `connect`
  processes or future multiplexing).
- No key rotation or rekey mid-session; rotation takes effect on the next
  session. No congestion control, RTT estimation or pacing; retransmission is a
  fixed 100 ms timer with a bounded burst.
- Event-loop multiplexing between UDP, Unix descriptors and TCP relay uses
  5 ms UDP receive timeouts and `unix.poll_fds` because the pinned XSH
  `net.wait_ready` does not yet accept `UdpSocket` or file descriptors
  (XSH-728); throughput is lab-grade, not a performance claim.
- Local socket authorization is filesystem mode 0600 only; peer credentials
  (`SO_PEERCRED`) are not checked.
- All session state is in memory; a listener restart requires a fresh
  handshake and a fresh relay grant because the relay consumes the nonce on
  bind.
- Lab-only: no production defaults, no public endpoints, no live host
  enrolment or routes.
