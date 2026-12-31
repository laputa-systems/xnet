# xnet

XSH-native encrypted mesh networking: cryptographic device identity, stable IPv4/IPv6, transparent TCP/UDP, default-deny policy, private DNS, subnet routes, direct UDP NAT traversal and an encrypted TLS relay fallback. The canonical plan and authority gates are in [docs/roadmap.md](docs/roadmap.md).

## Layout

| Path | Contents |
| --- | --- |
| `src/contracts/` | Shared typed boundaries: identity, control map and registry, policy, packet classification, relay, path selection, DNS, subnet routes, wire framing and payload codecs |
| `tests/contracts/` | XSH tests for the boundary contracts |
| `dev/` | Bootstrap (`acquire`, `check-runtime.xsh`), capability probes and harnesses |
| `conformance/` | Frozen qualification case IDs and baseline; see [docs/acceptance.md](docs/acceptance.md) |
| `docs/` | Roadmap, threat model, capability research, backend decision, N0 review record |

## Bootstrap

```sh
path=$(sh dev/acquire)
export PATH="$path:$PATH"
xsh dev/check-runtime.xsh   # exact pinned xsh + xsht pair on PATH
xsht check .
xsht lint .
xsht test
```

XSH is pinned in `sources.lock.json` to `release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2` (published 2026-12-30 15:31:13Z; the first published release containing XSH master `4c2e1a856`, where XSH-733 steps 3a `xsh#1833` and 3b `xsh#1836` merged, 56 commits earlier; carries the XSH-720/721 crypto primitives `crypto.ed25519_public/sign`, `crypto.x25519_public/shared`, `crypto.chacha20poly1305_seal/open`, `crypto.xchacha20poly1305_seal/open`, XSH-728 `net.wait_any`, XSH-733 steps 3a/3b native-lex, `xsh#1829` hybrid-link memory and `xsh#1835` ground-check wall fix; the release ships `xsh`/`xsht` only, no `native-lex` binary); earlier receipts were recorded on `release-7455894643bc47e87b0b9a108772652d0dbc5203`, `release-34d13701b43f9850420efc98e68b0f87bec74565` (N6 keytool migration and N6-B-UNIT-003 stage 1) and `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` (N0–N5); reference revisions and dev-only tool pins live in the same file. The lock keeps one field per line with `target` last in each tool input because `dev/acquire` reads it without a JSON parser.

## Status

N0 (bootstrap, reference locks, threat model, typed boundaries, backend spike, simulator and namespace harness, frozen cases) is in progress. See [docs/roadmap.md](docs/roadmap.md) for milestone gates and authority boundaries.

## License

Xnet is licensed under the [Apache License, Version 2.0](LICENSE). Third-party materials retain their own licenses.
