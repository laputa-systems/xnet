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

XSH is pinned in `sources.lock.json` to `release-8303f25fb8bbb90a7e740ec895511c4a959f67ad` (commit `8303f25fb`, published 2027-01-01T00:17:47Z; the first published release with `aarch64-apple-darwin` assets since `release-72cf45b24`; 329 commits after XSH master `82c0f8037`, where XSH-733 steps 3a `xsh#1833`, 3b `xsh#1836`, 3c `xsh#1842` and 3d `xsh#1841` merged; carries the XSH-720/721 crypto primitives `crypto.ed25519_public/sign`, `crypto.x25519_public/shared`, `crypto.chacha20poly1305_seal/open`, `crypto.xchacha20poly1305_seal/open`, XSH-728 `net.wait_any`, XSH-733 steps 3a–3d native-lex, `xsh#1829` hybrid-link memory, `xsh#1835` ground-check wall fix, the Darwin test fixes for APFS raw-byte filenames (`xsh#1896`) and the native-kit tar assertion, and `xsh#1846`/`xsh#1856` native-lex proof embedding and release staging; `release-cca95d9c2` carried 3a–3d but its Darwin job failed at `Test Darwin target` so it stayed Linux-only; the release ships `xsh`/`xsht` only, no `native-lex` binary); earlier receipts were recorded on `release-7455894643bc47e87b0b9a108772652d0dbc5203`, `release-34d13701b43f9850420efc98e68b0f87bec74565` (N6 keytool migration and N6-B-UNIT-003 stage 1) and `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` (N0–N5); reference revisions and dev-only tool pins live in the same file. The lock keeps one field per line with `target` last in each tool input because `dev/acquire` reads it without a JSON parser.

## Status

N0 (bootstrap, reference locks, threat model, typed boundaries, backend spike, simulator and namespace harness, frozen cases) is in progress. See [docs/roadmap.md](docs/roadmap.md) for milestone gates and authority boundaries.

## License

Xnet is licensed under the [Apache License, Version 2.0](LICENSE). Third-party materials retain their own licenses.
