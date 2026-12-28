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

XSH is pinned in `sources.lock.json` to `release-34d13701b43f9850420efc98e68b0f87bec74565` (the first release carrying XSH-720/721 crypto primitives `crypto.ed25519_public/sign`, `crypto.x25519_public/shared`, `crypto.chacha20poly1305_seal/open`, `crypto.xchacha20poly1305_seal/open`); earlier N0–N5 receipts were recorded on `release-12ec751eb459b63b7dc98f3336f4f07507a530ba`; reference revisions and dev-only tool pins live in the same file. The lock keeps one field per line with `target` last in each tool input because `dev/acquire` reads it without a JSON parser.

## Status

N0 (bootstrap, reference locks, threat model, typed boundaries, backend spike, simulator and namespace harness, frozen cases) is in progress. See [docs/roadmap.md](docs/roadmap.md) for milestone gates and authority boundaries.
