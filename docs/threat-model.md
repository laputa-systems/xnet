# xnet threat model

## Scope

This document is the N0 security boundary for xnet: what each component is trusted for, what an attacker can do at each boundary, and which invariants the implementation and qualification cases must hold. It covers the single-owner private mesh promised by [docs/roadmap.md](roadmap.md): controller, node daemon, packet path, relay, policy/ACL, private DNS, subnet routes and the rootless API. Enterprise tenancy, public app sharing, Windows, federation and native iOS are out of scope.

Assumptions:

- The owner controls the controller host, the invitation channel and every enrolled device.
- Standard cryptography only: WireGuard's protocol and primitives for the packet path, TLS 1.2/1.3 for control and relay channels. xnet implements no cipher, KDF, signature scheme or TLS stack of its own.
- Reference sources (Tailscale, Headscale, Iroh, Hydra, wireguard-go) are development oracles, never runtime dependencies.

## Assets

| Asset | Owner | Protection goal |
| --- | --- | --- |
| Device private keys (control signing key, WireGuard static key) | Device | Confidentiality, never leaves the device, never known by the controller or relay |
| Device membership, addresses/leases, subnet routes | Controller | Integrity and bounded validity; no unapproved admission |
| Access policy (ACL) and DNS zone | Controller | Integrity; default deny; no DNS leaks |
| Peer maps (generation, expiry, keys, endpoints) | Controller, verified by nodes | Freshness, rollback resistance, key-binding authenticity |
| Packet plaintext and session keys | Endpoints only | Confidentiality and integrity hop-by-hop across underlay and relay |
| Relay admission grants and quotas | Controller signs, relay verifies | Short-lived admission, bounded abuse |
| Traffic metadata (endpoints, times, sizes, peer names) | Visible to controller, relay, underlay | Minimized where practical; exposure documented below |
| Local daemon state and secrets | Node | Access restricted to the owning account; privileged network helper narrowly scoped |

## Trust boundaries

1. **Underlay network** (hostile): any network path between devices, controller and relay. On-path attackers can read, drop, duplicate, delay, reorder and inject packets. They must never obtain plaintext, bypass ACLs, or redirect traffic into a new path without an authenticated answer.
2. **Controller** (trusted for availability and policy, not for confidentiality of device private keys): authoritative for invitations, leases, ACLs, DNS, peer maps and relay grants. It never receives device private keys and must not be able to silently substitute a device's WireGuard key.
3. **Relay** (untrusted for confidentiality, trusted only to forward): receives opaque WireGuard packets and forwarding metadata; authenticates each device's admission grant; must never decrypt, parse payloads beyond framing bounds, or be able to inject valid WireGuard packets.
4. **Node** (one privileged network-configuration helper plus unprivileged service logic): the unprivileged service holds identity, policy evaluation, peer maps, path state, relay client and diagnostics. Only the narrow helper performs route, address, firewall and WireGuard/TUN configuration. The helper accepts typed requests and never executes shell commands.
5. **Local host users and rootless API clients** (partly trusted): the daemon's local socket is protected by filesystem permissions and peer credentials; clients can request connections for their own identity but never receive private keys or bypass policy.
6. **Build and supply chain**: pinned XSH/Buildlib releases with SHA-256 pins and pinned reference revisions; reference code is never linked into the shipped closure.

## Threats and controls

### Network attacker on physical links

- Packet payloads are end-to-end encrypted by standard WireGuard (Noise_IK handshake, AEAD transport, anti-replay counter). Kernel WireGuard or a vetted userspace WireGuard backend supplies the cryptography; xnet sends only WireGuard packets.
- The control channel and relay channel use TLS 1.2/1.3 provided by the pinned runtime (server identity pinned from the enrollment invitation; no "skip verification" path). Control envelopes are bounded and versioned (`src/contracts/wire.xsh`).
- The relay sees only opaque relay frames. Frame decode enforces `RELAY_BYTES` and exact lengths; payloads are never parsed (`src/contracts/relay.xsh`).
- Direct path selection requires an authenticated answered probe; injected packets cannot set an endpoint or promote a path (`src/contracts/path.xsh`). Relay-first is used when direct connectivity is unproven; failure falls back to relay, never to plaintext or an unapproved interface.
- Malformed input (WireGuard classification, control/relay framing, DNS/routes/policy records) is refused with bounded errors (`src/contracts/*.xsh`, conformance cases).
- **Residual**: traffic volume, timing, endpoint addresses and peer names visible to the underlay and relay; no traffic-analysis resistance is promised.

### Server impersonation and owner trust

- The enrollment invitation carries the controller's identity (X.509 CA or pinned certificate set) and endpoint. The node pins that trust anchor; TLS server verification cannot be disabled by configuration.
- Controller key rotation or migration is an explicit owner action that requires re-issuing the pin; nodes refuse an unexpected controller identity instead of silently trusting a new one.
- Peer maps are accepted only inside the authenticated channel, with strictly increasing generation, bounded issue/expiry windows and bounded clock skew (`src/contracts/control.xsh`).
- **Residual**: the owner controls the invitation channel; an attacker who steals an invitation can enroll one device before it is used (see malicious enrollment). Trust in the controller's pinned key is owner trust.

### Malicious enrollment

- Invitations are one-use, expiring and consumed atomically; an expired or used invitation is refused (`enroll`, `invitation_live`).
- A device generates its keys locally and proves possession of the control key. The WireGuard key is bound to the device identity by an Ed25519 signature over the canonical `xnet-wg-binding-v1` message (`binding_message`, `verify_binding`); the controller and every peer verify this binding. A malicious enrollment therefore cannot register a WireGuard key for a device without that device's control key, and the controller cannot forge or swap a binding.
- Device names, addresses and prefixes are validated and must not collide with existing leases or routes (`validate_peer`, `validate_snapshot`, `validate_routes`).
- Enrollment grants no access by itself: ACL evaluation denies unmatched traffic by default, and an invitation does not create ACL rules.
- **Residual**: a stolen unused invitation can enroll one device named by the attacker within its lifetime; keep invitation lifetimes short and deliver them out of band. The controller bounds outstanding invitations by policy (N2).

### Revocation, key rotation and offline partitions

- Revocation is permanent until explicit re-enrollment; revocation and rotation bump the map generation so stale maps are rejected as `Stale`.
- Rotation replaces both keys and requires a fresh binding under the new control key; the retired WireGuard key is refused (`rotate`).
- Every map, peer lease and relay grant has an explicit expiry (`MAX_LEASE_MS`, peer `expires_ms`, `MAX_TOKEN_MS`). `active_peers` drops peers whose lease or enclosing map expired.
- Controller outage: nodes may keep using paths authorized by their current map only until the map or peer lease expires; there is no new admission while offline, and an expired map authorizes no peers. Revocation reaches online nodes on the next authenticated map update and reaches offline nodes no later than lease expiry; the revocation window is therefore bounded by `MAX_LEASE_MS` plus `MAX_SKEW_MS`.
- **Residual**: an offline node keeps serving existing sessions until its lease expires; the revocation SLA is bounded by lease expiry, not instantaneous.

### Controller compromise

- The controller can deny service, publish policy and ACL changes, allocate or withhold addresses, serve stale maps within the expiry window, and observe metadata (which devices exist, endpoints, timings, policy).
- The controller cannot learn device private keys, decrypt WireGuard traffic, or forge a device's signature. It cannot substitute a WireGuard key in a peer map without a valid device binding (`verify_binding`); a map carrying an unbound key fails `validate_peer` on every node.
- The controller signs relay admission grants (`issue_grant`/`admit_grant`, HMAC with a relay key); a compromised controller can admit rogue devices to the relay but still cannot decrypt their traffic.
- Controller data stores contain public keys, bindings, invitations, leases, ACLs and DNS records; private keys are never stored there. The durable registry is transactionally updated with auditable epochs (N2).
- **Residual**: metadata exposure and denial of service are inherent to a membership controller. Recovery from a compromised controller is an owner action: rotate the controller key, re-pin nodes, revoke and re-enroll devices.

### Relay compromise or hostile relay

- The relay forwards opaque payloads bounded by `wire.RELAY_BYTES` between bound devices; `route` checks both bindings and expiry and never inspects payload bytes.
- Admission uses short-lived HMAC grants (`GRANT_MAX_MS`), verified in constant time; malformed, tampered and expired grants are refused.
- One binding per device, bounded table size (`MAX_BINDINGS`), bounded binding lifetime (`MAX_BINDING_MS`), per-client token-bucket quotas (`quota`/`charge`) and backpressure limit abuse.
- A hostile relay can drop, delay, duplicate or reorder packets and observe metadata, but cannot forge WireGuard packets (AEAD and anti-replay are end-to-end) or read plaintext. Relay recursion is prevented by architecture: relay frames only carry WireGuard packets, not relay control traffic.
- **Residual**: relay learns which devices talk and when, plus their source addresses if direct IPv4/IPv6 is visible; traffic volume is visible.

### Local privilege boundary and rootless API

- Privilege separation: unprivileged service logic performs key lifecycle, policy evaluation, map handling, discovery, relay client and diagnostics. The narrow privileged helper performs only typed network configuration operations (rtnetlink addresses/routes, generic-netlink WireGuard configuration, TUN, firewall primitives) with argument validation, no shell-outs (`ip`/`wg`/`nft`) and no arbitrary ioctl passthrough.
- The rootless API authenticates local clients by peer credentials and applies the same identity and ACL semantics as the virtual interface; unauthorized peers are refused before any stream is opened.
- Secrets are stored with mode 0600 (or platform keystore) owned by the service account and never written to logs or diagnostics. Memory is not promised to be zeroized beyond the guarantees of the underlying vetted code.
- **Residual**: compromise of the owning account (or root) compromises that device's keys and daemon; local users sharing the service account can use its identity. The privileged helper's attack surface is audited as security-sensitive code.

### DNS and routing leaks

- Mesh zone names resolve only from the mesh zone; split-DNS suffixes go only to their configured servers; every other name goes to the system resolver (`scope`). Mesh and split suffixes overlapping each other are refused at configuration time (`validate_split`), so no query can match two scopes.
- Responses and lookups are validated (canonical names, record kinds, TTL bounds). No wildcard catch-all is emitted.
- Subnet routes are explicit, owned by a device, and overlapping routes or routes shadowing a mesh address are refused (`validate_routes`). There is no automatic exit-node or default route.
- **Residual**: the system resolver is trusted for non-mesh names; local stub-resolver behavior is tested in N2/N3 qualification.

### Key lifecycle and cryptography misuse

- Device keys are generated with the operating system CSPRNG on the device; private keys never leave the device or appear in controller state.
- Control and WireGuard keys must differ; key rotation refuses reuse of the retired WireGuard key.
- Only vetted cryptography is used. xnet does not implement X25519, ChaCha20-Poly1305, BLAKE2, Ed25519 signing or TLS; missing primitives are recorded with executable reproducers in [docs/xsh-capabilities.md](xsh-capabilities.md) and supplied by the kernel WireGuard module or a minimal reviewed native adapter using vetted libraries.
- **Residual**: side-channel and memory-disclosure resistance depends on the kernel and vetted userspace crypto/provider; xnet's own parsing and state machines are subject to independent review and fuzzing (N5).

### Rollback, clock skew and resource exhaustion

- Map generations are monotonic; a stale or gapped delta is refused (`Stale`). Snapshots must have a newer generation. Issue times more than `MAX_SKEW_MS` ahead are refused; expired updates are refused.
- Path timers use monotonic milliseconds; wall-clock lease arithmetic is bounded and never extends authority.
- All untrusted structures are bounded: control frames (`CONTROL_BYTES`), relay frames (`RELAY_BYTES`), WireGuard packets (`PACKET_MAX_BYTES`), peers (`MAX_PEERS`), rules (`MAX_RULES`), routes (`MAX_ROUTES`), records (`MAX_RECORDS`), bindings (`MAX_BINDINGS`), invitations (N2), quotas.
- **Residual**: an on-path attacker can still cause loss and delay; bounded keepalives and fallback limit the impact.

## Independent review

Before N7, an independent reviewer must examine controller trust, ACL/revocation semantics, key lifecycle, relay authentication, memory safety of native adapters and platform privilege boundaries, with every must-fix resolved. Security-sensitive changes (controller trust, ACL/revocation, key lifecycle, relay auth, native parsers, privilege separation) require independent review before merge.

## Open N0 decisions

- Control-channel authentication mechanism within TLS 1.3 given the runtime's current lack of client certificates and Ed25519 signing: minimal reviewed native adapter for device signing, or a producer primitive in XSH.
- Privileged helper boundary: which network operations need a native adapter (TUN creation, firewall netlink) and which stay in XSH through rtnetlink/generic netlink.
- Packet backend decision recorded in [docs/backend-decision.md](backend-decision.md).
