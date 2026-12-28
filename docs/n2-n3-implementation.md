# N2 controller and N3 traversal/relay — frozen interfaces

This document freezes the module boundaries, wire messages and CLIs for N2 (controller, enrollment, identity, ACL, DNS, subnet routes) and N3 (STUN/rendezvous/probe, path migration, TLS relay) so lanes can work in parallel. Requirements and exit evidence are in [docs/roadmap.md](roadmap.md); the security boundary is [docs/threat-model.md](threat-model.md). N2 and N3 remain lab-only; no live host enrollment or route changes.

## Native key tool (lane B1, `native/keytool/`) — historical, removed in N6

**Removed in the N6 keytool migration (main `d06d3f7` / `9715c33`):** `native/keytool/` is deleted. Key derivation and signing run in-process via XSH `release-34d13701…` crypto (`control.keys`: `wg_keygen()`, `wg_public(private_b64)`, `ed_keygen()`, `ed_public(seed_b64)`, `sign(seed_b64, message)`, `verify_ed25519` unchanged); `keytool_binary` was removed from `AgentConfig` and path-agent config (old JSON keys are ignored); no external keytool process or secret temp files remain. The text below is the historical frozen interface.

Ed25519 signing/key generation and X25519 key generation are XSH producer gaps (XSH-720/721 pending). Until a pinned XSH release provides them, `native/keytool/` is a **transitional** minimal reviewed C helper over OpenSSL 3/4 (vetted crypto, no custom cryptography, no shell-outs in shipped code); it is to be removed once XSH ships `crypto.ed25519_public/sign` (XSH-720) and X25519/ChaCha20-Poly1305 (XSH-721) — see `docs/n5-n6-plan.md` for the convergence tranches and removal condition. No new features are added to it. Built with `native/keytool/build.sh` as static musl on Linux (`openssl-dev openssl-libs-static`) and dynamically linked with Homebrew OpenSSL on macOS for tests. CLI (stdout, one `key=value` per line):

- `xnet-keytool wg-keygen` → `wg_private=<base64 32-byte X25519 private>` and `wg_public=<base64 32-byte public>` (WireGuard key encoding; clamping inside OpenSSL; dev receipt cross-checks with `wg pubkey`).
- `xnet-keytool wg-public <private_key_file>` → `wg_public=<base64>`; the file holds the base64 private key (one line, optional trailing newline), opened `O_NOFOLLOW` and bounded to 128 bytes.
- `xnet-keytool ed-keygen` → `ed_seed=<base64 32-byte seed>` and `ed_public=<base64 32-byte Ed25519 public>`.
- `xnet-keytool ed-public <seed_file>` → `ed_public=<base64>`; bounded as above.
- `xnet-keytool ed-sign <seed_file> <message_file>` → `signature=<base64 64-byte Ed25519 signature>` over the exact message file bytes.

Secrets are never passed in process argv; callers write the base64 secret to a private 0600 regular file (created with `O_NOFOLLOW|O_EXCL` under a private temp directory) and unlink it after the call. The tool opens secret files with `O_NOFOLLOW`, reads at most 128 bytes, and cleanses secret buffers before exit.

Self-tests must verify RFC 8032 test vector 1 (seed `9d61b19d…` → public `d75a9801…`, empty-message signature `e5564300…`) and RFC 7748 X25519 vector, plus a `wg pubkey` cross-check in the Linux container.

## Control protocol (lane C, `src/control/protocol.xsh`)

Transport: TCP with TLS (`TcpConnection.tls_accept(cert_chain, key)` / `net.connect` + `tls_connect(server_name, ca_certificate)`). The controller certificate must carry SAN DNS `<controller name>` where `<controller name>` is `TrustAnchor.controller` (a single lowercase label accepted by `identity.name_ok`). The client pins the controller CA by comparing `hash.sha256` of the exact CA PEM file bytes with `TrustAnchor.ca_sha256` before connecting, passes that file as `ca_certificate`, and passes `server_name: anchor.controller`.

One operation per TLS connection, each connection starting with a fresh server challenge. Every message is one `contracts.wire.ControlFrame` (`encode_control`/`decode_control`, `CONTROL_BYTES` bound). Body layouts are big-endian:

- Server `Hello` body: `[u8 version=1][32-byte challenge]` (random from `random.secure_bytes`).
- Client `Acknowledge` body (authenticated sync request): `[u8 version=1][u8 name_len][device][u8 16][nonce][u8 64][signature][u64 has_generation]`. `signature` is Ed25519 by the device control key over `auth_message(challenge, nonce, device)` = ASCII `xnet-auth-v1`, `0x00`, challenge, `0x00`, nonce, `0x00`, device bytes. `has_generation` is the generation of the node's persisted `PeerMap` or 0.
- Client `Enroll` body: `[u8 version=1][u8 id_len][invitation_id][u8 name_len][device][32 control_key][32 wg_key][64 binding][64 enroll_proof][16 auth_nonce][64 auth_signature]`. `binding` is the Ed25519 signature by the new control key over `contracts.control.binding_message(device, wg_key)`; `enroll_proof` is over `enroll_proof_message(invitation_id, invitation.nonce, device, control_key)`; `auth_signature` is over `auth_message(challenge, auth_nonce, device)` with the new control key. The client obtains the invitation's nonce and trust anchor by decoding the invitation file (`contracts.codec.decode_invitation`).
- Server `EnrollResult` body: `contracts.codec.encode_snapshot(snapshot)`.
- Client `Rotate` body: `[u8 version=1][u8 name_len][device][32 new_control_key][32 new_wg_key][64 new_binding][64 rotation_proof][16 nonce][64 auth_signature]`. `rotation_proof` is the previous control key's signature over `contracts.control.rotation_message(device, old_control, old_wg, new_control, new_wg)`; `auth_signature` is over `auth_message(challenge, nonce, device)` with the **old** control key; `new_binding` is the new control key's binding signature. The controller verifies the old key against the registry and calls `control.enroll.rotate`.
- `Snapshot` carries `continuity: List[PeerUpdate]`: a full snapshot replacing an existing map must include, for every peer (including `self`) whose control or WireGuard key differs from the node's current map, continuity entries that verify under the starting keys. A single `PeerUpdate` covers a one-step rotation; a multi-step history is an ordered per-device chain (adjacent entries rotate both keys, final entry matches the snapshot record, each proof 64 bytes, chain length capped at `MAX_CONTINUITY_CHAIN = 64`). `apply` verifies the chain from the node's base keys and retires every replaced/intermediate key. Keys of peers or self dropped by the snapshot are retired; a snapshot that changes any key without a valid proof/chain, reintroduces a retired key, or changes `self.device` is refused; a change that cannot be bridged (for example a peer revoked and re-enrolled while the node was offline, or a base older than the retained history) is refused with `Denied("map update requires re-enrollment: ...")`. Initial snapshots (no current map) need no continuity entries. The controller retains rotated-key old→new proof rows (bounded 64/device) and a per-device `served_map` history (8 generations) so a restart or cache loss does not lose a node's base map; if a node's base generation is no longer retained, a key-changing update asks for re-enrollment. Recovery contract: a node that receives the re-enrollment error must be revoked and re-enrolled (fresh keys, initial snapshot from null). See `docs/reviews/n5-security-review.md` M1 and `src/control/enroll.xsh` `update_for` / `src/node/agent.xsh` `acquire_map` comments.
- Server `MapSnapshot` / `MapDelta` / `Acknowledge` body (map response, common layout):
  `[u8 status][u64 generation][u32 update_len][update bytes][u32 policy_len][policy][u32 zone_len][zone][u32 split_len][split][u32 routes_len][routes][u32 relay_len][relay]`
  - `status` 0 = snapshot (`kind` must be `MapSnapshot`, update bytes from `contracts.codec.encode_snapshot`), 1 = delta (`MapDelta`, `encode_delta`), 2 = up to date (`Acknowledge`, update_len 0).
  - Payload fields (length 0 = absent): `policy` from `contracts.payloads.encode_policy`, `zone` from `encode_zone`, `split` from `encode_split` (against the sent zone), `routes` from `encode_routes` (against mesh addresses / active devices), `relay` as below. Payloads are sent on every response, including up-to-date, so policy/DNS/route changes propagate without a map generation change.
  - Relay offer binary layout: `[u8 name_len][name][u8 family=4][4-byte IPv4][u16 port][32 ca_sha256][u32 grant_len][grant]`; absent when the controller has no relay configured.
- Server `Refused` body: `[u8 reason_code][u8 text_len][text]`; reason codes: 1 unauthenticated, 2 revoked, 3 expired, 4 stale, 5 malformed, 6 denied, 7 internal.
- Client `Acknowledge` body may also carry a 4-byte big-endian unsigned payload selector? No: keep one layout; the server decides what to send.

Lease behaviour: the controller serves each authenticated sync with `issued_ms = now`, `expires_ms = min(now + lease_ms, lease.expires_ms)` after renewing the device lease when it is expired or less than half its window remains (`control.enroll.renew`, which bumps generation). `control.enroll.update_for` receives the controller's last cached `PeerMap` for that device when `has_generation` equals the cached generation and produces a delta, otherwise a full snapshot; the server updates its cache after each response. A client whose `apply` fails with `Stale` retries once with `has_generation = 0`.

Client module (`src/control/client.xsh`, lane C) exports:
- `auth_message(challenge: Bytes, nonce: Bytes, device: Str) -> Result[Bytes, Error]`
- `sign(seed_b64: Str, message: Bytes) -> Result[Bytes, Error]` (N6: in-process `crypto.ed25519_sign`; pre-N6 took `keytool: Path, seed: Bytes, message, tmp_dir`)
- `connect(anchor: ctl.TrustAnchor, ca_file: Path) -> Result[Session, Error]` with `Session = {conn: TcpConnection, challenge: Bytes}`; verifies the CA hash pin and completes the Hello exchange.
- `enroll(anchor, ca_file, invitation: ctl.Invitation, device, control_key, wg_key, binding, proof) -> Result[ctl.Snapshot, Error]`
- `fetch(anchor, ca_file, seed: Bytes, device, has_generation: Int) -> Result[MapResponse, Error]` with `MapResponse = {update: ctl.Update?, payloads: Payloads, relay: RelayOffer?}` and `Payloads = {policy: pol.Policy?, zone: dns.Zone?, split: List[dns.SplitRule]?, routes: List[routes.Route]?}`.
- `rotate(anchor, ca_file, old_seed: Bytes, device, new_control_key, new_wg_key, new_binding, proof) -> Result[ctl.Snapshot, Error]`.
All controller errors map to `contracts.error.XnetError` variants with useful messages.

Controller service and admin CLI (lane C): `src/control/server.xsh` (`serve(config: ControllerConfig) -> Result[Unit, Error]` accepting connections until a stop file appears or a duration elapses) and `src/control/controller.xsh` CLI:
- `xsh src/control/controller.xsh invite --config ctrl.json --device beta [--ttl-ms N] [--name inv-id] --out invite.bin` (writes raw `contracts.codec.encode_invitation` bytes, mode 0600; prints invitation id and expiry)
- `xsh src/control/controller.xsh serve --config ctrl.json`
- `xsh src/control/controller.xsh revoke --config ctrl.json --device beta [--now-ms N]`
- `xsh src/control/controller.xsh status --config ctrl.json` (prints generation, devices, leases; no secrets)
- `xsh src/control/controller.xsh policy-set --config ctrl.json --policy policy.json`
- `xsh src/control/controller.xsh dns-set --config ctrl.json --zone zone.json --split split.json`
- `xsh src/control/controller.xsh routes-set --config ctrl.json --routes routes.json`
- `xsh src/control/controller.xsh rotate --config ctrl.json --device ...` is not needed; rotation is device-initiated online.

Controller config JSON (`ContractConfig`, validated in `src/control/config.xsh`):
```
{
  "name": "ctrl", "listen_host": "0.0.0.0", "listen_port": 8443,
  "advertise_address": "10.99.9.1", "advertise_port": 8443,
  "cert_chain": "/run/ctrl/chain.pem", "key": "/run/ctrl/srv.key",
  "ca_file": "/run/ctrl/ca.pem",
  "state_db": "/run/ctrl/registry.sqlite",
  "lease_ms": 3600000,
  "relay_name": "relay-a", "relay_address": "10.99.9.2", "relay_port": 443,
  "relay_ca_file": "/run/ctrl/relay-ca.pem", "relay_key": "<base64 32-byte HMAC key>"
}
```
`relay_*` fields may be null/absent; when present the controller issues a relay grant per sync (`contracts.relay.issue_grant(relay_key, relay_name, device, random 16-byte nonce, now, now + GRANT_MAX_MS)`) and sends the relay offer. `ca_sha256` in the trust anchor is `hash.sha256(ca_file bytes)`; the endpoint is `{address: advertise_address, port: advertise_port, family: v4}`. TLS certificates are provisioned out of band by the harness (dev-only `openssl`) for N2; no cert generation in shipped code. Since the N5 review fix (`0bdc2b2`), `src/control/config.xsh` requires the controller config file and the TLS private key to be regular non-symlink files owned by the effective uid (or root) with no group/world permission bits, opened no-follow for the check (`require_private_file`).

Registry additions (lane C, `src/store/registry.xsh`): store/read relay grants are not persisted (issued per sync); everything else (devices, leases, invitations, generation, rotation proofs, policy, DNS zone, split rules, subnet routes) already exists from N0. Add `set_endpoint` only if N3 needs controller-side endpoint distribution; otherwise N3 uses the STUN service directly plus `underlay_peers` in the agent config.

## Node agent (lane B2, `src/node/`)

`AgentConfig` and `ControllerConfig` are frozen in `contracts/node.xsh` (validated by `validate_agent` / `validate_agent_keys`: the 64-port `wg_bind_base` and `underlay_bind_base` ranges must be disjoint and must not contain `listen_port`; since the N5 review fix `0bdc2b2`, at most `MAX_NODE_PEERS = 64` active peers are accepted and `desired_peers` refuses more with `Bounds`). `src/node/agent.xsh` CLI:
- `xsh src/node/agent.xsh enroll --agent agent.json --invitation invite.bin`: verifies the invitation anchor matches the agent controller config (CA PEM hash, server name, endpoint), generates a WireGuard keypair and control seed in-process with XSH crypto since N6 (pre-N6: with `keytool_binary`), computes binding and enrollment proof, calls `control.client.enroll`, persists keys into `agent.json` (atomic, mode 0600) and the returned `PeerMap` into `<state_dir>/map.bin` via `contracts.codec.encode_map`, prints `enrolled device=<name> v4=<addr> v6=<addr>`.
- `xsh src/node/agent.xsh sync --agent agent.json [--now-ms N]`: loads `map.bin` (absent = null), calls `control.client.fetch`, applies the update with `contracts.control.apply(current, update, now_ms)` (high-water via `observe` persisted with the map; retries once with `has_generation = 0` on `Stale`), writes payloads to `<state_dir>/zone.json`, `split.json`, `routes.json`, `policy.json`, `relay.json`, then reconciles the dataplane:
  - WireGuard interface: ensure exists, private key, listen port, addresses `self.v4/32` and `self.v6/128`; peers = active peers from the map (`contracts.control.active_peers(map, now)`); each peer's endpoint `127.0.0.1:<wg_bind_base + index>`, allowed IPs = peer `v4/32`, `v6/128` plus any subnet routes owned by that peer; remove WireGuard peers not in the active set.
  - Routes: main-table routes for active peer host addresses and validated subnet routes through the interface; remove stale mesh routes previously installed by this agent.
  - Adapters: one `xnet-adapter` per active peer (deterministic ports; direct `underlay_peer` from `agent.underlay_peers[peer]` if present; relay mode when `relay.json` exists and either `--mode relay` is requested or no direct underlay peer is configured); stop adapters for removed peers.
  - Firewall: apply `policy.json` with `src/policy/firewall.apply(interface, device, policy, devices)` where `devices` are the active device addresses (self + peers, canonical, active=true); if the map is expired/self lease dead, remove all peers, routes and adapters and skip firewall updates (existing default-deny remains).
  - If `!contracts.control.self_live(map, now)` or `!map_live`: print `sync device=<name> lease-expired` and converge to no peers/routes/adapters.
  - Otherwise print `sync device=<name> generation=<G> peers=<N> active=<M>`.
- `xsh src/node/agent.xsh rotate --agent agent.json`: generates new control seed and WG key in-process (XSH crypto since N6; keytool before), computes new binding and rotation proof from old keys, calls `control.client.rotate`, updates `agent.json` keys atomically and `map.bin` to the returned snapshot, prints `rotated device=<name>`.
- `xsh src/node/agent.xsh status --agent agent.json`: prints generation, lease expiry, active peers and dataplane convergence; exit 0 only when converged.

State files under `state_dir` are mode 0600 in a 0700 directory; `agent.json` and invitation files are 0600 regular files; same path-safety rules as the N1 node CLI. Adapters are started detached like N1 and stopped by exact argv match. `node.xsh up/down/status` (N1 static CLI) remains unchanged.

DNS daemon (lane C, `src/dns/resolver.xsh` + `src/dns/server.xsh`): pure DNS wire codec and resolver (`parse_query`, `answer(query, zone, split, upstream)` with scope from `contracts.dns.scope`: mesh zone answered from zone records A/AAAA/TXT with NXDOMAIN/NODATA, malformed → FORMERR, split/System → forward directive) and `xsh src/dns/server.xsh --zone zone.json --split split.json --listen 127.0.0.1:5353 --upstream <ip:port>` UDP loop that answers mesh queries locally and forwards split/system queries to their configured servers (system uses `--upstream`; if absent, REFUSED). Bounded to 512-byte UDP responses; no recursion loops (upstreams must not be the listener itself).

## N3 relay, discovery and path (lane B1 adapter, lane D connectivity)

Adapter relay mode (lane B1 `native/adapter/`): new flags `--peer-device <name>`, `--relay host:port`, `--relay-ca <pem>`, `--relay-name <server name>`, `--relay-device <self device>`, `--grant-file <path>` (raw grant token bytes), optional `--mode direct|relay|none`, optional `--path-file <path>`. With relay configured and mode relay, the adapter connects TLS to the relay (verifies server cert against `--relay-ca` and `--relay-name`), sends a contract `Bind` frame (`wire.encode_relay(.Bind, device, null, grant_bytes)`), and forwards WG datagrams: kernel→relay as `Send(device=self, peer=peer-device, payload)`, relay→kernel from `Deliver(device=from, peer=self, payload)` frames where `device == peer_device`. Direct mode works as in N1. The adapter ignores `SIGPIPE`; a `Rejected` frame or TLS/transport failure closes the relay session, backs off (200 ms doubling to 2 s) and reconnects with the **freshly re-read** `--grant-file`, so node sync writing a new grant recovers relay transport after rejection or binding expiry. `--path-file` is read at most every 200 ms; lines `mode=direct|relay|none` and `peer=host:port` switch the active path without restarting (invalid lines ignored, unknown keys ignored); `mode=none` drops datagrams in both directions and counts them. Relay TLS failure falls back to whatever path file says direct; if relay-only, packets are dropped and counted. Grant and path files must be regular non-symlink files owned by the adapter's effective uid with no group/world permission bits (mode 0600). State file adds `relay_connects`, `relay_errors`, `relay_frames_tx`, `relay_frames_rx`, `mode`, `peer`. No plaintext inspection; no custom crypto.

Relay service (lane D `src/relay/relay.xsh` or `server.xsh` CLI): `xsh src/relay/relay.xsh --config relay.json` listening with TLS and using `src/relay/session.xsh` + `engine.xsh` for grant admission (`relay.admit`/`relay.bind` with the shared `relay_key`), quotas (charging payload bytes + 16-byte frame overhead per bound Send accepted for routing — since the N5 review fix `e72e008`, including frames dropped because the target's outbound queue is full; `ServerSummary.forwarded_bytes` is charged bytes and `forwarded_frames` counts only queued frames), backpressure (`src/relay/queue.xsh`), binding expiry, `Rejected` responses; exits cleanly on stop file or signal. TLS handshakes are budgeted across loop ticks so a stalled client cannot block existing sessions; connections are bounded by `max_connections` (default 256, max `MAX_BINDINGS`), unauthenticated connections by `handshake_timeout_ms` (default 5000, max 60000) and bound connections by `idle_timeout_ms` (default 120000, max 3600000). A device has at most one bound connection: a second `Bind` for an already-bound device is rejected with a uniform `Rejected` frame, `Deliver` routes only to the binding owner, and teardown disconnects only the owner. Grant verification precedes endpoint lookup and rejection text is uniform (unknown device, missing endpoint, invalid/expired/reused grant). Rejected/backpressure drops do not close a well-behaved sender. Relay config JSON: `{relay, listen_host, listen_port, cert_chain, key, grant_key (base64 32), quota_capacity, quota_per_second, binding_ms, endpoints: {device: "host:port"} (synthetic binding metadata; XSH TcpConnection exposes no peer address), max_connections?, handshake_timeout_ms?, idle_timeout_ms?}`; the config file and TLS key file must be regular, non-symlink and owner-only (0600), bounded to 1 MiB. Controller and relay share `grant_key` and `relay` name.

STUN/rendezvous and path (lane D `src/discovery/stun.xsh`, `src/discovery/stun_service.xsh`, `src/path/agent.xsh`): UDP STUN-like service responding with the observer's IPv4/port for a 16-byte nonce (magic `XNET-STUN-1\0`), client `observe(server)`. Probes are version 2 (`src/discovery/probe.xsh`): every challenge and answer carries a 64-byte Ed25519 signature by the sending device's control key (ASCII `xnet-probe-v2`, `0x00`, kind byte, `0x00`, nonce, `0x00`, payload length-prefixed bytes, `0x00`, optional endpoint bytes); unsigned, malformed or wrong-key probes are ignored. The path agent answers only verified peer challenges, accepts answers only with a verified peer signature whose declared endpoint equals the observed UDP source, and only adds answered observed endpoints (bounded 16) as candidates. It drives `contracts.path` via `src/path/machine.xsh` and writes the adapter path file atomically 0600: `mode=direct peer=<endpoint>` after `UPGRADE_ANSWERS` authenticated answered probes (or `direct_peer` when configured for a separate responder port); `fallback_mode` `relay` writes `mode=relay` when relay ready and no direct path, otherwise `mode=none`; `mode=none` whenever the machine authorizes no path. Path agent config JSON: `{device, peer, adapter_pid, path_file, candidates: ["host:port"], relay_ready: bool, probe_interval_ms, control_seed (base64 Ed25519 seed), peer_control_key (base64 Ed25519 public key), keytool_binary, fallback_mode? ("none"|"relay"), direct_peer? ("host:port")}`; exits when adapter pid is gone or on stop file.

## Frozen case to evidence map

| Case | Evidence |
| --- | --- |
| N2-C-UNIT-001 | `dev/n2/controller/receipts/n2-enrollment.txt`, `tests/netns/receipts/n2-enrollment-lifecycle.txt`, `tests/control/keys.xsh` |
| N2-C-UNIT-002 | `dev/n2/controller/receipts/n2-registry-crash.txt`, `tests/store/crash.xsh` |
| N2-C-UNIT-003 | `dev/n2/controller/receipts/n2-map-versions.txt`, `tests/netns/receipts/n2-expiry-outage.txt` |
| N2-C-NEG-001 | `dev/n2/controller/receipts/n2-acl.txt`, `tests/netns/receipts/n2-acl.txt` |
| N2-C-UNIT-004 | `dev/n2/controller/receipts/n2-dns.txt`, `tests/netns/receipts/n2-dns.txt` |
| N2-C-UNIT-005 | `dev/n2/controller/receipts/n2-routes.txt`, `tests/netns/receipts/n2-routes.txt` |
| N2-C-REVIEW-001 | `docs/reviews/n2-review.md` |
| N2-E-MODEL-001 | `tests/model/expiry_properties_test.xsh`, `tests/model/path_properties_test.xsh`, `tests/model/sim_test.xsh` |
| N2-E-MODEL-002 | `tests/model/acl_dns_routes_test.xsh`, `tests/model/acl_dns_routes_model.xsh` |
| N3-D-NETNS-001 | `tests/netns/receipts/n3-direct-relay.txt`, `dev/n3/netns/receipts/n3-netns-adapter-relay.txt` |
| N3-D-NETNS-002 | `tests/netns/receipts/n3-discovery-migration.txt`, `dev/n3/netns/receipts/n3-netns-stun-path.txt` |
| N3-E-NETNS-003 | `tests/netns/receipts/n3-impairment.txt` |
| N3-D-RELAY-001 | `dev/n3/relay/receipts/n3-relay-opaque.txt` |
| N3-E-RELAY-002 | `dev/n3/relay/receipts/n3-relay-tls.txt` |
| N3-E-RELAY-003 | `tests/netns/receipts/n3-zero-plaintext.txt` |
| N3-E-NEG-001 | `tests/netns/receipts/n3-outage.txt`, `tests/netns/receipts/n2-expiry-outage.txt` |
| N3-D-REVIEW-001 | `docs/reviews/n3-relay-review.md` |
| N3-E-BENCH-001 | `dev/bench/receipts/n3-bench.md` (measured), DERP/Tailscale comparison unverified (blocker recorded) |
| N3-E-MODEL-001/002 | `tests/model/path_properties_test.xsh`, `tests/model/sim_test.xsh`, `tests/model/expiry_properties_test.xsh` |
