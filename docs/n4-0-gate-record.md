# N4-0 gate record — draft (executes only when the N4 gate opens)

Status: draft prepared 2026-12-27 while N4 is held by the Chief of Staff pending the owner gate and consumer coordination. No N4 implementation, consumer-repository edit, or pin change has been made. When the gate opens this record is executed as N4-0: pins frozen, interface contract written, evidence map frozen.

## Pins to freeze

| Component | Revision | Notes |
| --- | --- | --- |
| xnet | `08fc90f2ae45d0b7c55d493fa8ee20d33797f42e` (main at drafting; N4-0 freezes the then-current main commit) | N2 accepted, N3 closed except `N3-E-BENCH-001` implemented/accepted-bounded |
| XSH / XSHT | `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` (current fleet pin: usr `bootstrap/xsh-*.lock`, xfx `sources.lock.json`) | xnet and xd still pin `release-52c07face589edfd1638557c3671e714f11185bc`; N4-0 bumps xnet (and coordinates xd) to the current fleet pin after the compatibility probe below. XSH-719 (`tun_open`), XSH-720 (Ed25519 sign), XSH-722 (TLS client certs) remain pending; the native keytool and in-session Ed25519 challenge stay in use. |
| XD | `c64e88e213ade8bb67d68f53c369de588f598167` (main) | xd `sources.lock.json` still pins XSH 52c07fac; consumer owner confirms pin and interface at gate opening |
| usr | `3b63c52eaa287d5d6d19a22352237715db89e709` (main) | pins XSH 7ba9a973; default-off `xfx-worker` route and host admission are the consumer interfaces |
| xfx | `fdf813b6c514e1467323582eedba4c67aee78c33` (main) | pins XSH 7ba9a973; `integrations/xd/src/xd_driver.xsh` is the XD durable driver contract |
| Hydra reference | `350c517a30e46ae2b5d32e2ea994e17448d4b925` (`sources.lock.json` reference, dev-only) | pairing/identity/execution separation reference only; not a runtime dependency |
| XSH digests | xsh darwin-arm64 23814880 B `202f911cdccfd653f95636a51d4e70a3786c0231d686eb706f597d33ac285b79`; xsh linux-musl arm64 24570568 B `8fde68b89140f476abb66123a0372e29a238f6201affd02e568806b1fbbb9b62`; xsh linux-musl x64 31223656 B `b8b146963e9352b51dd0ef9a4614692f1d0005a3624b58816e9d2f2404d55520`; xsht darwin-arm64 35245104 B `a5619e568a46f9a6eda7245457d2900f69f3aed03cb7601d18cef1affb00249c`; xsht linux-musl arm64 36039368 B `35a3367a2066a6431b7ca84eb393191dbb2cf5ac980dd06fc7953ac76dd8c24d`; xsht linux-musl x64 44665320 B `336db172ccc3372d82c4def41620b7ddf20690861082f83c8165a16279150f36`; portable x86_64 31043048 B `7ddb11dab3398638667bc1ae1eb0f537e6705e565862f6d73bd8f1d4875d86fb` | digests from usr `bootstrap/xsh-*.lock`; exact values confirmed against the release during N4-0 |

XSH 7ba9a973 compatibility probe (draft evidence, 2026-12-27 on main `08fc90f`): with the darwin-arm64 pair from release-7ba9a973 (digests match usr's lock: xsh `202f911c…`, xsht `a5619e56…`), `xsht check .` was clean across 123 files and `xsht test` passed 264 tests, 0 failed, 0 skipped. No source change was needed. XSH 7ba9a973 predates the XSH-719..723 ticket commits (released before `docs(todo): file xnet N0 capability gaps`), so `ed25519_sign`, `tun_open` and TLS client certificates are still absent; the native keytool, in-session Ed25519 challenge and netlink IPv6 paths remain in use. N4-0 will run the same probe on both Linux targets in CI/containers before bumping `sources.lock.json`/`buildlib.toml`.

## Contracts to freeze in N4-0 (docs/n4-implementation.md)

1. **Pairing envelope**: one-use, expiring pairing code/ticket bound to the controller-issued device identity (Ed25519 control key + WireGuard key + invitation/lease) and ACL; offers QR/text form; consumed exactly once; expiry and revocation paths; versioned binary/JSON layout (follow the N2 control protocol style, bounded fields).
2. **Session stream framing**: versioned, length-prefixed frames over the authenticated stream (lab transport for N4-A, adapter boundary for N4-B), with op codes for file get/put/list (bounded paths, sizes, checksums), terminal attach/detach/input/resize/output, and session list/attach/resume; framing bounds, backpressure and error frames; identity of the caller is the paired device identity.
3. **Authorization and lease binding**: every operation re-checks device ACL, lease expiry and revocation state; xnet grants connectivity and session authorization only; execution admission, claims, leases, sandboxing and limits are requested from the pinned usr interface and never bypassed.
4. **Continuation handoff to XD**: session state and side-effect accounting are represented with the pinned XD `xfx.turn`/durable-store contract semantics (no second ledger in xnet); reconnect/resume rules and no-blind-replay rules stated; XD remains the durable owner.
5. **Consumer interface map**: exact pinned functions/commands/schemas read from XD `c64e88e`, usr `3b63c52e`, xfx `fdf813b` at gate opening; every mismatch is reported to the coordinator and owners instead of adapted locally.
6. **CLI/API names** for the synthetic consumer, test commands, and the evidence paths for `N4-F-UNIT-001`, `N4-F-UNIT-002`, `N4-F-NEG-001`, `N4-E-REVIEW-001` (no changes to those frozen IDs).

## Entry checks when the gate opens

- Confirm the owner gate answer and consumer-owner coordination via the Chief of Staff (N4-A scope, whether N4-B is a separate decision).
- Re-verify all pins above are current (git fetch/rev-parse, `sources.lock.json`, usr bootstrap locks) and record exact values.
- Run the XSH 7ba9a973 compatibility probe; bump xnet `sources.lock.json`, `buildlib.toml` and `dev/acquire` pin as needed; update `docs/xsh-capabilities.md` if XSH-719/720/722 landed.
- Confirm XD/usr/xfx interfaces at their pinned revisions; if an interface is unavailable, record the blocker and keep N4-B parked.
- Confirm no N4 case becomes `passing` without committed receipts, and no consumer repository is edited without coordinated scope.

## Scope reminder

N4-A (in-repo synthetic consumer) is lab-only: no production changes, no live host enrollment, no host route/DNS changes, no public Tailnet auth, Tailscale left as independent recovery, no usr admission bypass, no scheduler/agent-harness duplication. N4-B requires a separate owner decision and consumer-owner sign-off. N7 remains separately owner-gated.
