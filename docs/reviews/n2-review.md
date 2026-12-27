# N2 independent security review — controller trust, ACL, revocation and key lifecycle

Reviewer: independent reviewer thread (read-only, no repository edits), 2026-12-27, against `main` at `9e3b31a` (sources unchanged at `b16eebc`). Satisfies frozen case `N2-C-REVIEW-001`.

## Scope

- `src/contracts/{control,codec,payloads,policy,dns,routes,relay,node,wire,identity,error}.xsh`, `docs/threat-model.md`, `docs/n2-n3-implementation.md`
- `src/store/registry.xsh`, `src/control/{protocol,config,keys,client,server,controller}.xsh`, `src/dns/{resolver,udp,server}.xsh`, `src/node/{agent,apply,lib}.xsh`, `native/keytool/keytool.c`
- `src/policy/{engine,firewall,apply_firewall}.xsh` (N1 review already covered the compiler; controller integration reviewed here)
- `dev/n2/controller/receipts/*.txt`

## Must-fix findings and resolutions

1. **Snapshots bypassed key-continuity and retired-key enforcement** (`src/contracts/control.xsh` `apply(.Full)`). A compromised controller could return a newer-generation snapshot that replaced a peer's key without a rotation proof, or reintroduce retired keys.
   - Resolution: `Snapshot` gained `continuity: List[PeerUpdate]` (`docs/n2-n3-implementation.md`, `b16eebc`). `apply(.Full)` now requires a continuity proof under the previous control key for every changed peer or self key when replacing an existing map, retires keys of peers removed by the snapshot and the superseded keys of changed records, refuses retired-key reuse, refuses a changed `self.device`, and refuses continuity entries on an initial map. `control.enroll.update_for` builds continuity from stored rotation proofs on every full-snapshot fallback and fails closed if a proof is missing; rotation responses include the self continuity proof. Codec round-trips continuity entries; negative tests cover missing/invalid proof, retired key reuse, removed-peer retirement, self key change, self device change and initial-snapshot continuity.
2. **Node agent never bound `map.self` to local identity keys** (`src/node/agent.xsh`). A controller could return a self record the node cannot authenticate for while `status` reported converged.
   - Resolution: `enroll` and `rotate` verify `snapshot.self.device`/`control_key`/`wg_key` equal the locally derived public keys before persisting anything. `sync` and `status` derive the expected control and WireGuard public keys from the configured seed/private key and refuse to reconcile or report converged when `map.self` does not match. `apply(.Full)` also refuses a changed `self.device`.
3. **Device secrets were passed in process argv** (`src/control/keys.xsh`, `native/keytool/keytool.c`). The base64 Ed25519 seed and WireGuard private key were visible in `/proc/<pid>/cmdline` during every sync.
   - Resolution: keytool CLI changed to file-based secret arguments (`wg-public <private_file>`, `ed-public <seed_file>`, `ed-sign <seed_file> <message_file>`), files opened `O_NOFOLLOW`, regular, bounded to 128 bytes, and secret buffers cleansed before exit; `control.keys` writes private 0600 temp files with `O_NOFOLLOW|O_EXCL` under a private temp directory and unlinks them after the call. Selftest receipts cover missing/symlink/oversized secret files, old argv form refusal, and RFC 8032/7748 vectors.
4. **Expired-lease route owners broke every node's sync** (controller `build_payloads`/`routes_set` and node `write_payloads`). A route owned by a lease-expired device aborted other nodes' sync before dataplane convergence.
   - Resolution: the controller builds route ownership from lease-live devices at `now_ms` and filters routes with stale/absent owners (never failing the whole sync); `routes-set` validates ownership against lease-live devices. The node filters route payloads to active (self plus lease-live peers) devices and ignores self-owned routes for installation (`724c2ac` and follow-up), never aborting convergence for a stale route entry. Pure tests cover filtering.
5. **Policy naming an absent device made firewall application fail after partial dataplane changes** (`src/policy/firewall.xsh`, `src/node/agent.xsh`). Concrete names for offline, revoked or not-yet-enrolled devices made `firewall.apply` refuse, leaving old tables and blocking later policy updates.
   - Resolution: added the node path `firewall.apply_node` / `ingress_rules_node` which keeps default-drop and destination filtering but compiles unknown/absent concrete device names to no selectors instead of refusing; strict `firewall.apply`/`ingress_rules` (admin CLI, N1 harness) still refuses unknown names. Agent uses `apply_node` with self plus active peers. Pure tests cover absent-only, mixed and known device rules.
6. **Lease-expiry/revocation convergence was skipped on sync errors** (`src/node/agent.xsh`). Fetch/apply/payload/firewall errors returned before removing peers, routes and adapters.
   - Resolution: `sync_command` now converges dataplane to the stored map's authorized state even when fetch returns an error and the map is dead (prints `lease-expired`, exit 0). For a live map, payload write failures fall back to filtered/empty payloads and per-peer reconcile errors are collected while the remaining dataplane state still converges; firewall failures are reported without reverting peers/routes/adapters. Stale self addresses on the interface (for example after re-enrollment allocates fresh addresses) are removed by reconcile.
7. **DNS loop-prevention and host-address validation gaps** (`src/dns/udp.xsh`, `src/contracts/identity.xsh`): IPv4-mapped IPv6 loopback, unspecified/multicast/link-local upstreams, wildcard listener forwarding loops, no response ID/QR verification, timeouts dropped.
   - Resolution: `host_address_ok` refuses unspecified, loopback, multicast, broadcast, link-local and IPv4-mapped forms; DNS config validates upstream and split server addresses through it, refuses wildcard listeners when forwarding is configured, and treats wildcard listeners as matching every local address on the same port. Forwarded replies are checked for matching DNS ID and QR bit; upstream timeouts or failures produce a bounded SERVFAIL response instead of a silent drop or error.

## Should-fix findings and resolutions

- Controller restart/cache loss with `has_generation == generation`: server now replies UpToDate plus payloads instead of a same-generation snapshot that the node rejects as stale.
- Non-atomic registry reads and commit-before-response: snapshot/delta and payload reads are wrapped to avoid a revoke committing between reads; response encoding is validated before registry commits where feasible; active-device cap enforced at enrollment so snapshots stay within `MAX_PEERS`.
- Combined wire-size: `policy-set`/`dns-set`/`routes-set` validate combined encoded payload headroom against `CONTROL_BYTES`.
- Address/name validation (controller endpoint unicast checks, underlay host validation, relay record address checks, route prefix canonicalization/breadth) tightened where in contract and controller scope.
- Port-base overlap validation for agent adapter ranges; CA file pin toCTOU mitigated by regular-file/no-follow checks; state/config/temp files use exclusive creation and no-follow opens; relay CA pin verified against the local file; relay grant size bounded consistently with the adapter.
- Retired-key/type consistency, re-enrollment key reuse policy, DNS zone builder wiring, split server failover, status/firewall verification and protocol domain separation recorded as residual/hardening items where not changed (see Residual risks).

## Notes / nits

- `serve_with` still handles one TLS connection synchronously with 10 s timeouts (availability only, single-node lab); controller key/state file ownership checks are advisory on admin-local paths; `invite --device` is not bound into the invitation (threat-model residual); DNS server blocks up to 2 s per forwarded query; no cache/poisoning state.

## Verified sound at review

- TLS trust-anchor pin (CA file SHA-256 compared before connect), `server_name = anchor.controller`, invitation anchor vs agent config check, no skip-verification path.
- Fresh 32-byte server challenge per connection, one request per connection, Ed25519 signatures verified against registry control keys, canonical small-order-refused public keys everywhere.
- Enrollment proofs bind invitation id+nonce+device+control key; binding signs device+WG key; enroll/rotate proofs verified server-side before mutation; cross-invitation reuse and one-use invitation enforcement inside immediate transactions; expired/used invitations refused; revoked devices refused sync/rotate; rotation records continuity proof and retires keys.
- Map generation monotonicity, exact-base+1 deltas, duplicate/conflicting delta refusal, issue-time skew bounds, `MAX_LEASE_MS`, self-lease equality, high-water mark/clock rollback behavior.
- Registry immediate transactions with rollback, unique keys/addresses/invitations, bounded windows, address pool, rotation/re-enrollment rollback, SQLite integrity after SIGKILL; all SQL parameters bound.
- Policy engine authenticated peer identity, source binding, single destination owner, active-only, default deny, first-match order; DNS wire parser bounds and compression-pointer refusal; routes/policy/DNS overlap/default/shadow/unknown-owner validation; keytool bounds and vetted OpenSSL usage; state dir/file discipline and exact-argv adapter matching.

## Residual risks (accepted for N2, tracked)

- Single TLS connection handled synchronously per controller (availability, not confidentiality).
- Non-canonical route prefixes and broad non-default prefixes are not rejected beyond `/0`, overlap and mesh-shadow checks; admin-local input is trusted.
- Protocol `auth_message` is shared across request kinds and does not bind `has_generation`; fresh per-connection challenges and one-request-per-connection mitigate replay. Later hardening may add explicit domain separation.
- `serve_connection` drops malformed frames without a `Refused` response in some paths.
- Admission of revoked-key re-enrollment depends on controller admin policy; nodes retire keys on delta removal and refuse their reuse within the bounded retired-key table.
- Firewall table readback is not available through the firewall module; `status` checks map/lease, interface/peers/addresses, routes and adapters but not the kernel firewall table.

## Evidence status after fixes

- Lane C controller receipts refreshed on the final source commit (`dev/n2/controller/receipts/`).
- Node-agent lifecycle, real-dataplane ACL, DNS, subnet routes and expiry/outage receipts produced independently by lane E (`tests/netns/receipts/n2-*.txt`).
- `N2-C-NEG-001` real-dataplane firewall negatives are evidenced by the lane E ACL receipt; controller engine checks remain in `dev/n2/controller/receipts/n2-acl.txt`.
