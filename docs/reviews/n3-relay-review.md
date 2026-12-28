# N3 independent review — relay authentication, traversal and path security

Reviewer: independent reviewer thread (read-only, no repository edits), 2026-12-27, against `main` at `9e3b31a` (relay/discovery/path/adapter sources unchanged at `b16eebc`). Satisfies frozen case `N3-D-REVIEW-001`.

## Scope

- `src/contracts/relay.xsh`, `src/contracts/path.xsh`, `src/relay/*`, `src/discovery/*`, `src/path/*`, `native/adapter/*` (relay mode, path file, TLS), `native/keytool/*` only as invoked by path/agent code
- `docs/threat-model.md`, `docs/n2-n3-implementation.md` relay/STUN/path sections
- `dev/native/receipts/adapter-selftest.txt`, `dev/n3/relay/receipts/*`, `dev/n3/netns/receipts/*`

## Must-fix findings and resolutions

1. **Probe answers were unauthenticated** (`src/path/agentlib.xsh`, `src/discovery/probe.xsh`, `src/path/machine.xsh`). Any on-path attacker who observed a challenge (or spoofed a STUN observation) could answer with the echoed nonce to promote or rebind a direct path, violating the threat-model guarantee that injected packets cannot set an endpoint or promote a path.
   - Resolution: probe wire format v2 carries a 64-byte Ed25519 signature by the sending device's control key over a domain-separated probe encoding (version, kind, nonce, payload, optional endpoint). The path agent signs challenges and answers with keytool `ed-sign` using private 0600 temp files, verifies peer signatures with the configured peer control key before answering a challenge or adopting an answer, requires the answer's declared endpoint to equal the observed UDP source, and only adds observed endpoints to the candidate set after authenticated answered probes (bounded). Unsigned, malformed and wrong-key probes are ignored. Path agent config gains `control_seed`, `peer_control_key`, `keytool_binary` and `fallback_mode`.
2. **Blocking TLS accept stalled every relay client and live mode was unbounded** (`src/relay/server.xsh`, `src/relay/relay.xsh`). A single stalled TCP handshake froze existing sessions; connections, states, queues and the RX accumulator had no cap; `bytes.concat` per chunk was quadratic for dribbled frames.
   - Resolution: bounded connection cap with excess rejects, non-blocking/budgeted handshakes so stalled clients cannot block the loop, handshake and idle timeouts, bounded pending connection queue, and a bounded RX accumulator that refuses frames above `MAX_BODY`. Accept timeouts are handled without terminating the service.
3. **Duplicate connections and binding ownership** (`src/contracts/relay.xsh`, `src/relay/engine.xsh`, `src/relay/server.xsh`, `src/relay/session.xsh`). A second bind could replace a device's binding while the old connection stayed alive, making Deliver routing ambiguous and letting teardown of a stale connection remove the live binding.
   - Resolution: the relay tracks a single binding owner per device. A second Bind for an already-connected device is refused with a uniform `Rejected` frame; teardown disconnects only when the closing connection owns the binding; Deliver lookup uses the owner connection only.
4. **Adapter could never refresh its grant/binding** (`native/adapter/adapter.c`, `src/node/agent.xsh`, `src/contracts/relay.xsh`). The adapter read `--grant-file` once and retried the spent token after any relay rejection or binding expiry, so relay transport died permanently after `binding_ms`.
   - Resolution: the adapter reads the grant file on every connect attempt, treats `Rejected` and TLS/connection failures as reconnect triggers with bounded backoff, and resets relay state per connection while keeping direct/relay path-file control; node sync writes a fresh `relay.grant` per response and restarts an adapter whose relay grant changed. Selftest proves reconnect with a changed grant after rejection and packet resumption.
5. **Adapter did not ignore SIGPIPE** (`native/adapter/adapter.c`). A relay close during `SSL_write` could kill the adapter instead of failing over.
   - Resolution: adapter ignores SIGPIPE in `main`; selftest covers relay close with a pending datagram (adapter survives, records `relay_errors`, state remains writable).

## Should-fix findings and resolutions

- Backpressure no longer closes a well-behaved sender; the refused frame is dropped and counted while the sender connection stays up.
- Grant verification occurs before endpoint lookup and rejection text is uniform across unknown device/missing endpoint/invalid or expired grant to remove the enumeration oracle.
- Quotas charge at least the encoded frame overhead rather than payload bytes alone, preventing tiny-frame budget amplification; contracts tests updated.
- Used-nonce table is bounded with expiry pruning rather than `MAX_BINDINGS * 16` with full-map copy per bind.
- Relay config and TLS key files enforce owner-only permissions and a bounded config size; endpoints bounded.
- Path machine `None` no longer leaves a stale direct path-file entry: the path agent writes an explicit `mode=none` (or `mode=relay` when configured fallback is relay) and the adapter drops traffic in `none` mode, counting drops; switching back to direct/relay resumes.
- Adapter local file hardening: grant and path files must be owner-only, regular and non-symlink; Deliver frames require both `peer == self` and `device == peer_device`; relay frame name validation matches `id.name_ok` (no embedded NULs, canonical names).
- Relay CA advertised `ca_sha256` is verified against the local relay CA file bytes; grant size bound matches adapter's 1024-byte cap.
- STUN service exposes a CLI and bounded answer path; probe answers only for verified peer challenges (reduces reflection).

## Residual risks (accepted for N3, tracked)

- Relay restart resets the in-memory used-nonce table; grants are short-lived and single-relay-lab scope. A persisted nonce cache or relay-instance key epoch is required for multi-relay/HA deployments (documented constraint).
- Relay binding liveness is bounded by `binding_ms`/grant expiry; `Keepalive` frames are accepted but do not extend bindings (clients reconnect with fresh grants).
- Relay/path agent config `load_config` input size bounds are enforced in the relay service; path agent is a lab component driven by the harness, and node agent does not yet launch path agents or pass `--path-file` (integration is through harness config and map payloads).
- STUN amplification is small (reply 35 vs request 28 bytes) and rate limiting is best-effort; observed loopback/private endpoints remain intentionally allowed for lab NAT testing.
- Underlay transports (relay, probe, STUN) are IPv4-only.
- Grant issuance is controller-scoped; relay and controller clocks may drift within `MAX_SKEW_MS`; backwards clock refuses quota charges fail-closed.
- `N3-E-BENCH-001` DERP/Tailscale comparison has no offline pinned environment in this lab; recorded as unverified with the exact blocker, alongside local xnet relay measurement from the bench schema.

## Verified sound at review

- HMAC-SHA256 grants verified constant-time over exact 32-byte tags, length-prefixed relay name/device/version/window/nonce; tampered, truncated, future-issued beyond skew, expired, other-relay and reused-in-process grants rejected; nonce remembered past disconnect; binding lifetime bounded by min(grant remaining, `binding_ms`, `MAX_BINDING_MS`).
- Send/Deliver identity: Deliver sender is the connection's Bind identity, never a payload field; Send/Keepalive reject a mismatched device; Bind rejects grant/device mismatch and mid-connection device change; adapter verifies BindAck device and Deliver destination (hardened further).
- Quota: overflow-safe cap, negative/backwards time refuses, no charge on failed/oversize/backpressure-dropped frames, per-device quota persists across disconnect, queue byte bound enforced before queueing. **Superseded at N5 (`e72e008`, review M4):** bound Sends accepted for routing are now charged even when the target queue is full (backpressure-dropped frames no longer bypass quota); failed/oversize frames remain uncharged; `forwarded_bytes` now counts charged bytes.
- Adapter TLS: `SSL_VERIFY_PEER` with only the supplied CA, TLS >= 1.2, SNI plus `X509_VERIFY_PARAM_set1_host` and verify-result check, wrong-hostname negative covered; contract framing bounds exact; partial reads/writes and `WANT_READ/WANT_WRITE` handled; bounded rx/tx; atomic 0600 state; clean TERM/HUP handling; no memory-safety defect found.
- STUN: exact request/reply sizes, magic/nonce/source checks client-side, malformed/IPv6/unspecified ignored server-side.
- Probe decoder bounds (`MAX_PROBE_BYTES`, payload 32, trailing refused) and observed-endpoint validation; path agent config validation, 16-candidate bound, probe interval bounds, atomic 0600 path-file writes with safe parent checks and symlink-safe rename; path state model hysteresis/stale-event guards.
- Firewall hooks only the mesh interface input and accepts non-mesh interfaces, so underlay relay/direct traffic is neither opened nor blocked by the mesh table.

## Evidence status after fixes

- Lane D relay receipts refreshed (`dev/n3/relay/receipts/n3-relay-tls.txt`, `n3-relay-opaque.txt`), adapter and keytool selftests refreshed (`dev/native/receipts/`), netns receipts refreshed on the final source commit (`dev/n3/netns/receipts/`).
- Lane E independent N3 receipts: `tests/netns/receipts/n3-*.txt` (direct/forced relay, discovery/migration, impairment matrix, zero plaintext, outage/expiry, bench note).
