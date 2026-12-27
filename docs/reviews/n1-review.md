# N1 independent security review

- Reviewer: independent read-only review thread (94abeb4e-5aa3-4d54-94a3-93558760e07f), dispatched by the xnet captain after main reached 1c955de.
- Scope: docs/n1-implementation.md, src/contracts/node.xsh, native/adapter/adapter.c, src/platform/linux/{wg,rtnetlink}.xsh, src/node/node.xsh, src/policy/{firewall,apply_firewall}.xsh, tests/platform/linux/*, tests/policy/firewall.xsh, dev/n1 receipts, tests/policy receipts.
- Outcome: two must-fix defects and several should-fix gaps; resolutions below. N1 is not declared complete until the must-fix and agreed should-fix follow-ups are merged and lane E re-runs its receipts.

## Must-fix findings and resolutions

| Finding | Resolution |
| --- | --- |
| Node config validation did not enforce route isolation or source binding: `allowed_ips` accepted `0.0.0.0/0`, public ranges, supernets and overlaps; routes were only checked as non-`/0` strings; no bounds on addresses/routes. | `src/contracts/node.xsh` (commit 6aa9e28): each peer `allowed_ips` must be mesh host prefixes (`/32` in 100.64.0.0/10, `/128` in fd00::/8), at most 16 per peer, distinct across peers and never the node's own addresses; `routes` must be exactly the union of peer allowed IPs (no default, supernet, overlap or shadowing), bounded by `routes.MAX_ROUTES`; `addresses` bounded to 16. New tests in `tests/contracts/node.xsh` (`route_isolation_and_allowed_ip_bounds`). |
| Root-owned state paths were configurable without ownership/path checks; node `down` deleted arbitrary `state_file` paths from state JSON; adapter state temp file followed symlinks; `adapter_binary` unvalidated. | `src/contracts/node.xsh` requires absolute normalized safe `state_dir`/`adapter_binary` (no `..`, `.`, `//`, control or whitespace). `docs/n1-implementation.md` states state_dir must be 0700 owned by the effective uid and config files 0600. Lane B follow-up (`src/node/node.xsh`, `native/adapter/adapter.c`): mkdir 0700, refuse symlinked/foreign directories and binaries, adapter writes state with `O_NOFOLLOW|O_CREAT|O_EXCL` mode 0600, node only deletes the config-derived `<state_dir>/adapter-<peer>.state` regular file inside state_dir. |

## Should-fix findings and resolutions

- Adapter lifecycle reconciliation: `up` reuses only when `wg_upstream`/listen_port also matches; stale/changed-peer adapters are stopped; partial failure stops newly spawned adapters; `down` tolerates malformed state JSON and still stops adapters/removes interface; `status` compares recorded adapter config and peers/routes readback. (Lane B follow-up.)
- Pid/argv identity: exact argv token matching for the adapter path and derived state path instead of substring match; documented limitation. (Lane B follow-up.)
- Privilege boundary: `docs/n1-implementation.md` now states N1 is lab-only, node CLI and adapter share namespace privileges with no privilege-separated helper yet (N2/N5), config files must be 0600 root-owned.
- Firewall lifecycle and receipt accuracy: docs corrected — node up/down do not apply/clear the firewall; lane E clears and verifies the table separately; wildcard rules are unit-tested, the firewall receipt covers unlisted/unbound source drops and WireGuard allowed-ips spoof refusal, not firewall-based spoof rejection; `tests/policy/receipts/n1-default-deny.txt` uses stock `ip`/`wg` topology while node-based route isolation is covered by lane B/E receipts.
- Smaller firewall/config gaps: `validate_adapter` now rejects any 127/8 bind, multicast/non-unicast binds and listen-port collisions; `validate_node` rejects shared underlay bind sockets. Lane C follow-up: raise/segment the 64 KiB batch cap; refuse unknown device names in rule sources/destinations instead of compiling to zero selectors; reject symlink/non-regular policy input files; add IPv6 denied-port and unlisted-source kernel negatives.
- C adapter robustness: lane B follow-up adds POLLERR/POLLHUP handling, EINTR retry on send, count-after-send, fair drain, state writes at most every 5 s/on change/on exit.
- Platform nits: lane B follow-up rejects embedded NUL in interface names, requires exactly one WG_CMD_GET_DEVICE message.

## Verified sound at review

- Adapter memory safety: bounded path formatting, NUL-terminated endpoint parsing, `MSG_TRUNC` oversize checks, exact-source validation, CLOEXEC/nonblocking sockets, async-signal-safe handlers, no shell-outs or crypto.
- wg.xsh: all WireGuard UAPI constants and nested attribute layouts match wireguard.h; endianness and bounds correct; kernel errors propagate.
- rtnetlink.xsh: message layouts, attribute alignment, family/flags/scope and errno handling correct; golden-hex tests and receipts confirm IPv4/IPv6 address and route install/readback/delete.
- Firewall encoding: nftables messages, batch begin/end, sequence/port-id/error validation, atomic replace, default drop, interface guard, first-match ordering, source-match offsets and IPv6 offsets correct; no shell-outs.
- Lane E receipts (later commits d6308f9/95e142f): teardown/restart and zero-plaintext evidence present with underlay and inner captures; matrix updated at d50aa8c.

## Follow-up landings

- Coordinator: `6aa9e28` hardened `src/contracts/node.xsh` (route isolation, allowed-ip bounds, safe absolute paths) with tests; `ec5f3cc` recorded this review.
- Lane B: `bdc232c` (node state/config/binary safety, adapter lifecycle reconciliation, adapter C robustness, platform nits), `b7f85a7` refreshed N1-B receipts (22/13/17 PASS).
- Lane C: `24c5d84` (batch split and 4 MiB limit, unknown-name refusal, regular-file bounded inputs, IPv6 kernel negatives), refreshed receipt 62 PASS.
- Lane E: `8870d11` hardened fixture permission assertions, `e73c35a` refreshed selfcheck/teardown-restart/zero-plaintext receipts against hardened main.

## N1 exit-evidence status after review

- N1-B-NETNS-001/002/003, N1-C-NEG-001, N1-E-NETNS-004, N1-E-NEG-001 have committed receipts; lane B/C receipt re-runs after follow-up fixes refresh them.
- Residual gaps carried forward: single peer per node in lane B receipts, no kernel firewall negatives for IPv6 until lane C follow-up lands, no privilege-separated helper until N2/N5, no macOS run (N5), NAT traversal and TLS relay are N3, hostile relay and uncontended performance remain unverified as recorded in docs/backend-decision.md.
