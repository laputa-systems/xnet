# XSH pin and capability research

## Pin decision

Pin bump (2027-01-01) moves the xnet pin to `release-8303f25fb8bbb90a7e740ec895511c4a959f67ad` (commit `8303f25fb`, published 2027-01-01T00:17:47Z, 19 assets). It is the first published release with `aarch64-apple-darwin` assets since `release-72cf45b24`, and its commit contains XSH master `82c0f8037` where XSH-733 steps 3a (`xsh#1833`, 12:54:01Z), 3b (`xsh#1836`, 13:20:18Z), 3c (`xsh#1842`, 21:17:38Z) and 3d (`xsh#1841`, 18:31Z) merged, 329 commits earlier; it also carries the Darwin test fixes that unblocked the Darwin job (raw-byte filename fixtures skipped on Darwin, `xsh#1896` `91c90b4e6`; native-kit Darwin assertion repair, `43ed35631`), `xsh#1846` embedded revision-bound startup proof in `native-lex package`, `xsh#1856` native-kit release stage, `xsh#1852` `bytes.zero` Arc, `xsh#1857` warm-hit decode prep (37→10 ms), `xsh#1849` residual parse (320→224 ms/pass) and the `#1785`/`#1887` native-lex width preservation and call-site analysis reuse. `release-cca95d9c25df1948ff1ee8a12a5005c6baa0d38c` (2026-12-31T17:30:59Z) carried 3a–3d on Linux only: its `Release Darwin` run failed at `Test Darwin target` (17,772 passed / 7 failed: six raw-byte filename tests hitting APFS `EILSEQ` and one native-kit tar test), the `Add the Darwin assets` job was skipped and the release stayed at 14 Linux assets; `release-0110bb2a0…`, `release-6b34db544…` published Linux-only too and their Darwin runs were cancelled/superseded. Translation and admission are unchanged since `82c0f8037`, so the step 3a–3d probe numbers stand. The release ships `xsh`/`xsht` only — no `native-lex` binary; a fresh debug `native-lex` from the release commit would be needed for a package probe. All six assets match their published `.sha256` sidecars and release sizes: xsh darwin `a3fc774f…` 24,443,488 B, xsht darwin `a3fc774f…T` 24,443,488T B, xsh linux arm64 `80bc6b48…` 25,253,320 B, xsht linux arm64 `6ed8da6a…` 36,231,880 B, xsh linux x86_64 `bd0871b6…` 32,056,296 B, xsht linux x86_64 `4218a57b…` 48,280,424 B. Under the pinned pair: `dev/check-runtime.xsh`, `dev/check-lock.xsh`, darwin `xsht check .` 236 files clean and `xsht test` 458 passed / 3 failed / 1 skipped (the three failures — two in tests/relay/launch.xsh, one in tests/relay/stage-host.xsh — reproduce identically on main `13a62d8` under the previous `release-72cf45b24` pair on this host; they assume a Linux host); the closure manifest is `e96fcd7a04effb0fa417e20ea4b249f3ff446ef233db94ad5770f2adef7f30dd` (44 reachable modules / 18,396 lines / 711,976 B at `13a62d8`; totals 62 / 24,138 / 928,573 B).

Pin bump (2026-12-30) moves the xnet pin to `release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2` (commit `72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2`, published 15:31:13Z, 19 assets). XSH-733 stepped up on master: M0 steps 1-2 (`xsh#1831`, `dev/xnet_closure.xsh`, merge `ce683f9df`), step 3a (`xsh#1833`, merge `103a34f55`, 12:54:01Z) and step 3b (`xsh#1836`, merge `4c2e1a856`, 13:20:18Z; `xsh#1829` XSH-741 hybrid-link memory and `xsh#1835` ground-check wall fix merged before them, `xsh#1810` earlier). The release is 56 commits after `4c2e1a856` — its own release run and `b9ae9cf7f`'s were cancelled as superseded in the release concurrency group before starting, `release-cf94a1530` predates 3a+3b — so `72cf45b24` is the first published superset; the delta is `xsh#1827` (obs-local btop process view and workload trace/cgroup scope bounds) and `xsh#1838` (work-ticket renumber). The release ships `xsh`/`xsht` only — no `native-lex` binary; a local debug `native-lex` built from the release commit (`36823633…`, 190,971,760 B; the `4c2e1a856` build `f1414807…` agrees) reproduces step 3a exactly on the committed closure (`dev/n6/native-compile/receipts/m0b-hybrid-probe-step3a-release.txt`: hybrid 1,358/1,819 = 74.7%, strict 829/1,819 = 45.6%, union 566/817), and XSH's `dev/xnet_closure.xsh` prints `xnet-closure ok` exit 0 on manifest `370ea606…`. All six assets match their published `.sha256` sidecars and release sizes: xsh darwin `bce6103e…` 24,310,672 B, xsht darwin `b8b8d1b6…` 34,106,896 B, xsh linux arm64 `5522a8d7…` 25,093,192 B, xsht linux arm64 `d4b7d73f…` 35,904,712 B, xsh linux x86_64 `a0a332d4…` 31,745,000 B, xsht linux x86_64 `3c94380c…` 47,880,808 B. Under the pinned pair: `dev/check-runtime.xsh`, `dev/check-lock.xsh`, darwin `xsht check .` 226 files clean and `xsht test` 443 passed / 0 failed / 0 skipped (the repository grew from 204 files / 432 tests at the 2026-12-29 bump).

Pin bump (2026-12-29) moves the xnet pin to `release-7455894643bc47e87b0b9a108772652d0dbc5203` (commit `7455894643bc47e87b0b9a108772652d0dbc5203`, published 12:09:46Z, 18 assets; carries XSH-728 `net.wait_any` = XSH PR #1804 commit `1ecebe825`, plus XSH-720/721 and everything in `release-34d13701`; the earlier-planned tag `release-554579b72` was superseded and never published — `74558946` is its superset and the CoS/XSH captain confirmed it as the pin). All six assets match their published `.sha256` sidecars and release sizes: xsh darwin `9d2e8cbb…` 24,029,648 B, xsht darwin `c900d553…` 35,525,904 B, xsh linux arm64 `3e9a6335…` 24,828,488 B, xsht linux arm64 `aadbdc0b…` 36,367,176 B, xsh linux x86_64 `59f9f345…` 31,493,864 B, xsht linux x86_64 `bb4d5744…` 45,012,456 B. Under the pinned pair: `dev/check-runtime.xsh`, `dev/check-lock.xsh`, darwin `xsht check .` 204 files clean and `xsht test` 432 passed / 0 failed / 0 skipped (`-j 2` on a co-tenant-loaded host; the default-concurrency full runs flaked only `tests/store/crash.xsh::kill_child_writer_and_reopen_integrity` on its progress-timing assertion, which passed 3/3 alone). The pinned pair's keytool feature probe (`dev/n6/keytool-convergence/receipts/probe-74558946.txt`) reports all nine crypto features present with the RFC 8032/7748/8439 checks passing (keytool cross-checks skipped: the keytool is deleted); `tests/netns/run-n3.sh n6-adapter-xsh` is 7 PASS (`dev/n6/adapter/receipts/n6-adapter-xsh-pinned.txt`), and the pinned parity benches are in `dev/n6/adapter/receipts/` and `docs/n6-adapter.md` (relay 169.40 vs C 172.20 Mbps = 98.4% of C, direct 100.14%/99.44% of kernel WG, matched-MTU 169.23 vs DERP 171.81 = 98.5%).

N6 migration (2026-12-28) moved the xnet pin to `release-34d13701b43f9850420efc98e68b0f87bec74565` (first release with XSH-720 Ed25519 signing/public and XSH-721 X25519/ChaCha20-Poly1305; probe `dev/n6/keytool-convergence/receipts/probe-34d13701.txt` passed all checks; also carries #1773 error patterns and #1768/#1777/#1778; darwin arm64 `xsht check .` 152 files and `xsht test` 351 passed under it; digests from the published sidecars: xsh darwin `6148778b…`, xsht darwin `296f4d24…`, xsh linux arm64 `38eb927f…`, xsht linux arm64 `308e895e…`, xsh linux x86_64 `97807843…`, xsht linux x86_64 `2ef6ee8f…`). Previously N4-B (2026-12-27) moved the pin to the fleet release `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` once all six `xsh`/`xsht` targets published (probe `dev/n4/receipts/xsh-pin-probe-12ec.txt`: darwin arm64 `xsht check .` clean 146 files and `xsht test` 325 passed under 12ec751eb; linux x86_64 threadripper container clean 137 files and 312 tests at commit 0d178ab; xd modules `xd.runtime`/`xd.model` import ok under 12ec751eb; digests from the published `.sha256` sidecars). This release fixes the XD dense all-null `List[T?]` load failure that breaks xd under `7ba9a9736`, so N4-B runs xd only under `12ec751eb`.

History: N4-0 (2026-12-27) had moved the pin to `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` (commit `7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd`) for all six published `xsh`/`xsht` targets in `sources.lock.json`, as a controlled bump after the compatibility probe in `dev/n4/receipts/xsh-pin-probe.txt`:
- darwin arm64: `xsht check .` clean (123 files), `xsht test` 264 passed, 0 failed, 0 skipped; digests match the fleet lock.
- linux x86_64 (threadripper, pinned Alpine container, kernel 7.3.9): `xsht check .` clean (123 files), `xsht test` 264 passed, 0 failed, 0 skipped; digests match the fleet lock.
- linux aarch64: not probed (no native host in this session); digests match `~/usr/bootstrap/xsh-*.lock`.

Verification against the fleet: `~/usr/bootstrap/xsh-runtime.lock`, `xsh-checker.lock` and `xsh-runtime-portable.lock` pin `release-7ba9a973…` for all targets; `~/repos/xfx/sources.lock.json` pins the same release; `~/repos/laputa-systems/xd/sources.lock.json` still pins `release-52c07face…` (consumer coordination via the Chief of Staff). The owner's current pin decision is `release-12ec751eb…` once it publishes; at the bump it had no published release/assets, so per the owner relay `release-7ba9a973…` is used and xnet will bump again when `12ec751eb` publishes.

History (N0): the N0 pin was `release-52c07face589edfd1638557c3671e714f11185bc` for all six targets, verified against the then-current fleet lock; N0–N3 evidence was produced with it. `release-7ba9a973` predates the XSH-719..723 ticket commits (filed after it), so `tun_open`, Ed25519 signing and TLS client certificates remain absent from the runtime and the reviewed native `xnet-keytool` plus the in-session Ed25519 challenge stay in use.

## Verified capabilities (pinned release)

Probe sources live under `dev/probe/` and are runnable with the pinned pair on `PATH`.

| Primitive | Result | Where tested |
| --- | --- | --- |
| `net.udp_bind` / `UdpSocket.send_to` / `recv_from` | present | macOS arm64, Linux x86_64 |
| `linux.socket`, `linux.bind`, `linux.sendto`, `linux.recvfrom` (ancillary control data) | present; `IP_PKTINFO` received as one control message | Linux x86_64 (`linux_udp.xsh`: `sent=20 control=1 first_type=8`) |
| `linux.getsockname`, `linux.getsockopt_*`, `linux.setsockopt_int` | present | Linux x86_64 |
| `linux.netlink_open`, `linux.netlink_request`, `linux.netlink_route_request`, `linux.genl_family_id` | present | Linux x86_64 (`netlink-dump links=7 addresses=11 routes=47`, `wireguard-genl-id=34`) |
| `linux.network_dump` (links, addresses, routes, rules) | present | Linux x86_64 |
| `linux.run_in_namespaces` | present in API catalogue | API query |
| `net.listen`, `net.connect`, `TcpConnection.tls_accept`, `TcpConnection.tls_connect` | present; TLS 1.2/1.3, CA pin via `ca_certificate`, ALPN | API query; loopback TLS relay tests in lane D and merged tests/relay |
| `net.wait_any` (UDP/TLS/listener/file readiness with timeout) | **present since `release-74558946` (XSH-728)**; used by `src/adapter/loop.xsh` `wait_event` | pinned darwin/linux `xsht test`; `n6-adapter-xsh` and parity benches in `dev/n6/adapter/receipts/` |
| `crypto.ed25519_public/sign`, `x25519_public/shared`, `chacha20poly1305_seal/open`, `xchacha20poly1305_seal/open` | **present since `release-34d13701` (XSH-720/721)**; exercised by `dev/n6/keytool-convergence/receipts/probe-34d13701.txt` (RFC 8032/7748/8439 checks pass) and `tests/control/keys.xsh` | Linux aarch64/x86_64 + macOS arm64 via probe; darwin/linux tests in N6 receipts |
| `crypto.hmac_sha256`, `hmac_sha256_verify`, `ed25519_verify`, `pbkdf2_hmac_sha256` | present in API catalogue; HMAC and Ed25519 verification are exercised by contract tests (`pbkdf2_hmac_sha256` only queried) | API query, contract tests |
| `random.secure_bytes` | present | API query |
| `sqlite.open`, `sqlite.migrate`, `sqlite.rows`, `sqlite.memory` | present | API query; store spike tests in lane C and merged tests/store |
| UDP echo over loopback | passes | macOS arm64 (`udp-ok sent=14 …`) |

Exact probe receipts:

- macOS arm64: `xsh dev/probe/udp.xsh` → `udp-ok sent=14 server_port=64043 client_port=64270 from=127.0.0.1:64270`.
- Linux x86_64: `xsh dev/probe/udp.xsh` → `udp-ok sent=14 server_port=43885 client_port=57136 from=127.0.0.1:57136`.
- Linux x86_64: `xsh dev/probe/netlink.xsh` → `netlink-dump links=7 addresses=11 routes=47`, `wireguard-genl-id=34`.
- Linux x86_64: `xsh dev/probe/linux_udp.xsh` → `linux-udp-ok bound=true local=127.0.0.1:53544 sent=20 control=1 first_type=8`.
- Privileged arm64 Alpine 3.25 container: `/dev/net/tun` present (`crw-rw-rw- 10, 200`); `dev/probe/tun_real.xsh` opens it and the guarded `linux.ioctl` refuses `TUNSETIFF` (`0x400454ca is not in the guarded catalogue`).

## Missing primitives and producer gaps

Each is recorded with the failing call so XSH can supply it rather than xnet papering over it.

1. **TUN creation.** `linux.ioctl` admits only `SIOCGIF*`/`SIOCSIF*`/`SIOC*ARP`/`SIOCETHTOOL`/`SIOCGIWNAME` requests; `TUNSETIFF` (`0x400454ca`) returns `invalid-argument` even with `/dev/net/tun` open. Reproducer: `dev/probe/tun_real.xsh` in a privileged Linux context. N0 consequence: TUN creation needs a minimal reviewed native adapter (Linux `TUNSETIFF` with `IFF_TUN|IFF_NO_PI`, macOS utun via `ControlSocket`) or an XSH producer primitive. N1 depends on this adapter or on the kernel WireGuard backend selection.
2. **(Resolved in `release-34d13701`: `crypto.ed25519_public/sign` shipped — XSH-720; historical pre-N6 finding below.) Ed25519 signing and key generation.** `crypto` exposes verification and HMAC only; there is no `ed25519_sign`, `ed25519_keypair` or equivalent. Reproducer: `xsht api api:crypto.ed25519_sign` → `status: missing`. The verifier accepts small-order public keys, so xnet checks canonicality and the torsion list in `identity.ed25519_public_ok`; this is also recorded for XSH. N0 consequence: controller/device authentication envelopes, invitation proofs and WireGuard-key bindings require device-side signing. Options: a minimal reviewed native adapter over a vetted library, or an XSH producer primitive; challenge-response inside TLS does not need mTLS if this exists.
3. **(Resolved in `release-34d13701`: `crypto.x25519_public/shared` + `crypto.chacha20poly1305_seal/open` + `xchacha20poly1305_seal/open` shipped — XSH-721; historical pre-N6 finding below.) WireGuard/X25519 primitives.** No X25519, ChaCha20-Poly1305 or BLAKE2s in the API catalogue (`xsht api search:x25519`, `search:chacha`, `search:aead` return no matches). xnet must not implement WireGuard cryptography in XSH; kernel WireGuard or a vetted userspace backend (boringtun) supplies it behind a narrow adapter, and key generation needs primitive 2 or the backend.
4. **TLS client authentication.** `tls_accept` does not request client certificates and `tls_connect` accepts only a CA pin and server name. Reproducer: `xsht api method:TcpConnection.tls_accept`. N0 consequence: device authentication on the control channel is an application-level signed challenge inside the TLS session (needs primitive 2), not mTLS.
5. **IPv6 address/route configuration through XSH.** `linux.set_ipv4_address` exists; the catalogue has no corresponding IPv6 address/route setter. `linux.netlink_route_request` can express raw rtnetlink messages; xnet will build typed rtnetlink payloads in `src/platform/linux` (lane B) rather than shelling out, verified in N1.
6. **Guarded ioctl breadth.** `linux.ioctl` refuses requests outside its allowlist; firewall primitives (nftables netlink) are reachable through `linux.netlink_request` on `NETLINK_NETFILTER` and need no ioctl.

## Follow-ups to report to XSH

- `TUNSETIFF` (and macOS utun surface, which is a different mechanism) as a guarded ioctl or a dedicated typed TUN open primitive.
- Ed25519 key generation and signing, plus X25519 key agreement or an explicitly vetted WireGuard adapter boundary. Recorded here for the XSH captain; xnet proceeds with a minimal reviewed adapter unless a producer primitive lands before N1.
- TLS client certificate support if mTLS becomes preferable to in-session challenge signing.

## Implications for N0 decisions

- Packet backend comparison (kernel WireGuard vs local UDP adapter vs vetted userspace WireGuard) is in `dev/spike/backend-decision.md` (lane B), resolved into `docs/backend-decision.md` by the coordinator.
- Native adapter boundary (minimal reviewed Rust, vetted crates only): TUN open/read/write (Linux TUNSETIFF, macOS utun), WireGuard key generation/signing if needed, and userspace WireGuard on macOS if selected. No custom cryptography, no TLS stack, no WireGuard protocol implementation in xnet code.

## Keytool convergence (owner steering 2026-12-28, `5b52e212`)

The native OpenSSL `xnet-keytool` was **deleted in the N6 migration (main `d06d3f7`)**: xnet now derives and signs keys in-process with `crypto.ed25519_public/sign`, `crypto.x25519_public` and `random.secure_bytes` (XSH `release-34d13701…`), and `keytool_binary` is gone from node/path-agent config. Earlier record: it was **transitional**. **Update 2026-12-28: `release-34d13701b43f9850420efc98e68b0f87bec74565` ships XSH-720 (`crypto.ed25519_public/sign`) and XSH-721 (`crypto.x25519_public/shared`, `crypto.chacha20poly1305_seal/open`, `crypto.xchacha20poly1305_seal/open`); the keytool convergence probe printed `probe-complete result=ok` on that release with keytool cross-checks equal (`dev/n6/keytool-convergence/receipts/probe-34d13701.txt`).** XSH-719 (`tun_open`), XSH-722 (TLS client certs) and XSH-723 (IPv6 helper) remain open. Migration plan (pin bump + T1/T2 + keytool deletion) in `docs/n5-n6-plan.md`. Tranches: T1 Ed25519 (XSH-720) replaces `ed-keygen`/`ed-public`/`ed-sign` callers (`src/control/keys.xsh`, `src/control/client.xsh`, `src/path/agentlib.xsh`, `src/node/*`, `integrations/n4*`); T2 X25519 + AEAD (XSH-721) replaces `wg-keygen`/`wg-public` and serves the userspace adapter crypto — then keytool has zero callers and is deleted (removal condition in `docs/n5-n6-plan.md`); T3 XSH-722 removes the in-session Ed25519 challenge; T4 XSH-719/723 for the TUN/IPv6 path. A feature probe (`dev/n6/keytool-convergence/feature-probe.xsh`) will qualify a candidate release in one command.

## Adapter convergence asks (owner steering `3f223f0b`, case `N6-B-UNIT-003`)

The XSH adapter transport loop (`src/adapter/loop.xsh`, `docs/n6-adapter.md`)
now uses XSH-728 `net.wait_any` in its one readiness helper `wait_event`.
Status and remaining asks (XSH-729 Crabc-linked TLS closure), concrete
signature in `docs/n6-adapter.md` "Readiness and XSH-728":

- **XSH-728 — done and pinned** (`net.wait_any`, PR #1804, merged in XSH master
  `1ecebe82515a8f483e75d4bdb7fb4f747d8c51d9` on 2026-12-29; published in the
  pinned `release-7455894643bc47e87b0b9a108772652d0dbc5203`; the earlier-planned
  tag `release-554579b72` never published). Signature:
  `net.wait_any(udp: List[UdpSocket], udp_writable: List[UdpSocket] = [],
  tls_readable: List[TcpConnection] = [], tls_writable: List[TcpConnection] = [],
  listeners: List[TcpListener] = [], files: List[FsFile] = [], timeout: Duration =
  wait-until-ready) -> Result[{files, listeners, readable, udp_readable,
  udp_writable, writable: List[Int]}, NetError]`. `udp` is required; indices
  position back into the passed lists; timeout returns `Ok` with empty lists;
  `Duration.ZERO` is one nonblocking poll; closed/foreign handles return
  `Err(NetError.Io)`. xnet swapped `wait_event` to it; under the pinned pair
  darwin `xsht check .` 204 files clean, `xsht test` 432 passed, the
  `n6-adapter-xsh` netns section is 7 PASS
  (`dev/n6/adapter/receipts/n6-adapter-xsh-pinned.txt`), and the relay/direct/
  matched-MTU parity benches are recorded in `dev/n6/adapter/receipts/` and
  `docs/n6-adapter.md`.
- Nonblocking `net.connect` / `TcpConnection.tls_connect` states (or readiness on
  a connecting connection): both are blocking deadline loops today, so the
  adapter stalls UDP forwarding and signals for up to the connect/handshake
  timeout during a relay reconnect.
- `net.udp_bind` socket buffer options (`recv_buffer`, `send_buffer`) to match
  the native adapter's 4 MiB buffers; `TcpConnection.recv` into a reused buffer.
- **XSH-729** measure the TLS client stack inside a Crabc-linked `no_std`
  closure (size, handshake, echo throughput) before the C adapter is retired.
