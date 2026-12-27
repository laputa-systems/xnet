# N4-0 gate record

Status: **gate opened for N4-A only (owner answers 2026-12-27, see [owner-decisions.md](owner-decisions.md))**. N4-A (in-repo synthetic consumer: N4-0 record + N4-1..N4-3) is authorized; N4-B (isolated opt-in integration on pinned consumer interfaces with XD and usr) remains separately gated until N4-A evidence + independent review + consumer-owner sign-off and a new owner decision.

This record was drafted while N4 was held and updated on gate opening. No N4 implementation, consumer-repository edit, or pin change has been made yet: the host is winding down for an owner restart, so the entry checks below that were not completed before the wind-down remain queued after the restart (recorded under "Queued after restart").

## Pins to freeze

| Component | Revision | Notes |
| --- | --- | --- |
| xnet | `cc52a93` (main at gate opening; gate record updated in the following commit) | N2 accepted, N3 10/11 passing with `N3-E-BENCH-001` implemented/accepted-bounded. N4-A work starts from this main. |
| XSH / XSHT | owner pin decision: `release-12ec751eb…` once it publishes; `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` is fine when `12ec751eb` has not published (explicit owner relay), and is the fleet pin in usr `bootstrap/xsh-*.lock` and xfx `sources.lock.json`. xnet and xd still pin `release-52c07face589edfd1638557c3671e714f11185bc`. | At gate opening `12ec751eb` exists as an XSH commit but has no published release/assets (latest published is `release-d28896cb865121c78ebd4ab4c7abd9d88d752997`). `7ba9a973` passed the xnet compatibility probe on darwin-arm64 (see below); xnet's tool pin stays `52c07fac` until the controlled bump (Linux probes + lock/buildlib update) runs after the restart. XSH-719 (`tun_open`), XSH-720 (Ed25519 sign), XSH-722 (TLS client certs) remain pending; the native keytool and in-session Ed25519 challenge stay in use. |
| XD | owner relay pin `c64e88e213ade8bb67d68f53c369de588f598167`, or its post-fix pin; observed head at gate opening `29f527e432dc9f26714cd6f85d8111b899ca5d69` | xd `sources.lock.json` still pins XSH 52c07fac; consumer owner (XD thread `a853b8ca-f4dc-43e0-8da3-d916be7f7e38`) confirms exact pin/interface freeze at N4-0 execution |
| usr | owner relay pin `3b63c52eaa287d5d6d19a22352237715db89e709`; observed head at gate opening `055a6dacc91f2ef870248aa233595a04d340cd73` | pins XSH 7ba9a973; default-off `xfx-worker` route and host admission are the consumer interfaces; consumer owner (usr thread `1177aa67-be6a-4b3c-8b37-1d7fafa26940`) confirms exact pin/interface freeze at N4-0 execution |
| xfx | owner relay pin `fdf813b6c514e1467323582eedba4c67aee78c33` / `617b0b4`; observed head at gate opening `287e93e57f9f7b8e5d55c8572c82f244d912d215` | pins XSH 7ba9a973; `integrations/xd/src/xd_driver.xsh` is the XD durable driver contract |
| Hydra reference | `350c517a30e46ae2b5d32e2ea994e17448d4b925` (`sources.lock.json` reference, dev-only) | pairing/identity/execution separation reference only; not a runtime dependency |
| XSH digests | xsh darwin-arm64 23814880 B `202f911cdccfd653f95636a51d4e70a3786c0231d686eb706f597d33ac285b79`; xsh linux-musl arm64 24570568 B `8fde68b89140f476abb66123a0372e29a238f6201affd02e568806b1fbbb9b62`; xsh linux-musl x64 31223656 B `b8b146963e9352b51dd0ef9a4614692f1d0005a3624b58816e9d2f2404d55520`; xsht darwin-arm64 35245104 B `a5619e568a46f9a6eda7245457d2900f69f3aed03cb7601d18cef1affb00249c`; xsht linux-musl arm64 36039368 B `35a3367a2066a6431b7ca84eb393191dbb2cf5ac980dd06fc7953ac76dd8c24d`; xsht linux-musl x64 44665320 B `336db172ccc3372d82c4def41620b7ddf20690861082f83c8165a16279150f36`; portable x86_64 31043048 B `7ddb11dab3398638667bc1ae1eb0f537e6705e565862f6d73bd8f1d4875d86fb` | digests from usr `bootstrap/xsh-*.lock`; exact values confirmed against the release during N4-0 |

XSH 7ba9a973 compatibility probe (2026-12-27 on main `08fc90f`): with the darwin-arm64 pair from release-7ba9a973 (digests match usr's lock: xsh `202f911c…`, xsht `a5619e56…`), `xsht check .` was clean across 123 files and `xsht test` passed 264 tests, 0 failed, 0 skipped. No source change was needed. XSH 7ba9a973 predates the XSH-719..723 ticket commits (released before `docs(todo): file xnet N0 capability gaps`), so `ed25519_sign`, `tun_open` and TLS client certificates are still absent; the native keytool, in-session Ed25519 challenge and netlink IPv6 paths remain in use. The Linux-target probes and the controlled `sources.lock.json`/`buildlib.toml` bump to the chosen fleet pin are queued after the restart (also pending `12ec751eb` publishing, if it publishes first).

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

## N4-0 execution status (2026-12-27)

- Pins re-verified with the Chief of Staff relay: XD `29f527e432dc9f26714cd6f85d8111b899ca5d69`, usr `1eb08c0300824f401922693eec532c0d8ce51042`, XFX `287e93e57f9f7b8e5d55c8572c82f244d912d215`; XSH `release-12ec751eb` still unpublished (latest release `release-d28896cb…`), fleet pin remains `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd`; proceed on 7ba9a973 and bump when 12ec751eb publishes.
- XSH 7ba9a973 compatibility probe recorded in `dev/n4/receipts/xsh-pin-probe.txt`: darwin arm64 `xsht check .` clean (123 files), `xsht test` 264 passed; linux x86_64 (threadripper, pinned Alpine container, kernel 7.3.9) clean + 264 passed; digests match the fleet lock; linux aarch64 not probed (no native host).
- Controlled bump done: `sources.lock.json` six xsh/xsht inputs moved to `release-7ba9a973…` (digests from the fleet lock, verified on darwin and linux x86_64); `dev/check-runtime.xsh` and `dev/check-lock.xsh` pass under the new pair; README and `docs/xsh-capabilities.md` updated.
- Interface contract frozen in `docs/n4-implementation.md` (pairing envelope, stream framing/op codes, authorization/lease binding, admission gate, continuation store, session lifecycle, CLI, evidence map, consumer interface map for pinned usr/XD/xfx).
- Conformance validator relaxed so N4 cases may leave `planned` with committed evidence; N5–N7 stay skeleton-planned.

## N4-A completion (2026-12-27)

N4-0..N4-3 done: `docs/n4-implementation.md` frozen and folded with the reviewed consumer contract; `integrations/n4/` synthetic consumer + 45 pure tests (`tests/integrations/n4_*.xsh`); independent lane E harness `dev/n4/synthetic/{run.sh,inside.sh,mkregistry.xsh,boundary.xsh}` and receipts `dev/n4/synthetic/receipts/n4-{pairing-revoke,session-ops,privileges}.txt` (38/38/32 PASS on source `f730ef3`, merge base `d8b4f5d`, pinned Alpine `--network none --cap-drop ALL --no-new-privileges`); independent review `docs/reviews/n4-fixture-review.md` with must-fix and should-fix findings resolved (`8ffd7fe`, `6433bd1`). N4-F-UNIT-001, N4-F-UNIT-002, N4-F-NEG-001 and N4-E-REVIEW-001 are `passing` in `conformance/cases.json`; baseline in `docs/acceptance.md`. **N4-B stays parked** until consumer-owner sign-off (XD `a853b8ca…`, usr `1177aa67…` via the Chief of Staff) and a new owner decision.

## N4-B gate record — DRAFT (usr sign-off recorded 2026-12-27; owner decision pending; no N4-B code started)

Status: usr has signed off on N4-B (isolated/opt-in/lab-only) with the conditions below; XD sign-off is still being collected by the Chief of Staff, and the owner decision gate still applies. **No N4-B work may start from usr or xnet until the owner approves.** This section is a draft record only; nothing here authorizes code or changes in usr, XD, xfx or any consumer repository.

### usr sign-off conditions (verbatim points relayed by the Chief of Staff, 2026-12-27; record in notes/docs, no code yet)

1. **Admission contract frozen**: `dotfiles/base/.local/bin/agent-admit` at usr main `0fea5af0` (`docs/host-admission.md`): flags `--class agent|bench|qualification`, `--name LEAF`, `--memory-max SIZE` (required), `--pids-max N` (default 4096), `--wait DURATION`, `--ready FILE`, `-- cmd args...`; exits 69 (SIZE can never fit), 75 (committed budget full; retry with `--wait`), 78 (host declares limits nothing enforces / unreadable), 2 usage/setup. Leaf names `agent/bridge-<backend>-<id>` for bridge workers; `agent-admit --class bench|qualification` for the rest. usr keeps admission, claims, leases, routing, worker supervision, sandboxing; xnet may authenticate/authorize connectivity but cannot grant execution, raise limits or bypass usr admission.
2. **HONESTY BOUNDARY for N4-B**: usr's admission is a cgroup leaf (memory/pids + leaf naming) under the SAME Unix uid — it does NOT provide a distinct execution Unix account. N4-A's logical `exec-<session>` identity stays in xnet; N4-B must NOT claim OS-level identity separation beyond xnet's logical account + usr's cgroup leaf unless the owner separately approves an OS boundary (macOS `sbx`, Linux distinct worker user — both owner-gated, not in N4-B by default). Recorded residual, same as the xfx-worker/xd-run same-uid residual.
3. **Pins usr wants frozen at N4-B gate start** (the N4-0 pins in docs/n4-implementation.md are stale for usr/xsh — re-freeze):
   - usr `0fea5af0` (has xd-run/xd-drive durable XD lane + host_admission leaves at `tools/subagent-bridge/src/host_admission.xsh:163`; xfx-worker/xfx default off) — not `1eb08c03`.
   - XSH `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` (fixes the XD dense all-null `List[Verdict?]` load failure that breaks xd under `7ba9a9736`; Darwin assets pending, ETA ~17:50–18:00Z at relay time).
   - XD `5a118420` (xd.xsh inspect/steer only; store path explicit `XD_STATE_HOME` else `XDG_STATE_HOME/xd` else `~/.local/state/xd` `fleet.sqlite` 0600/dir 0700; gate `STORE.gate`/`STORE.wake`; xd never reads `XFX_STATE_HOME`; `xd.xsh observe STORE --jsonl` read-only `session.observe/v1`; permission answers as signals under `xd_driver.permission_key(session, request_id) = permit-<sha48>` with JSON `"allow"|"deny"|"stop"|"cancel"`).
   - XFX `73ff183` (driver fixture arity fixed; includes `702f780` acp profile-home context, `94647cf` PI-05 subagent, `a70232d` PI-12 Stop usage) — only relevant if N4-B touches the `xd_driver` path.
4. **Scope/rollback**: N4-B runs in scratch dirs/isolated containers with the production bridge state dir (`.work/worker-bridge`), outer `HOME`, `~/.claude*`, `harnesses.json` and `tools/policy` fingerprinted unchanged; no production defaults changed (`xfx`, `xfx-worker`, `xfx-subscription` stay off); no live host enrollment/route/DNS; scripted providers only (D7 live turn deferred); rollback = delete namespace/container + revert any usr-side diff.
5. **Interface boundary**: xnet stays the connectivity layer and calls usr's existing `agent-admit` and `subagent-bridge xd-run`/`xd-drive`; if it needs state, consume documented `xd.xsh observe --jsonl` / `subagent-bridge status --json`; internal bridge state formats (session schema 5) are not frozen for xnet; any usr-visible remote-execution entrypoint must be proposed first as a separate usr PR.

### N4-B status

- usr sign-off: recorded above (conditions frozen).
- XD sign-off: pending (Chief of Staff collecting).
- Owner decision: pending; the owner's N4 gate answer authorizes only N4-A now, with N4-B after N4-A evidence + review + consumer-owner sign-off and a new owner decision.
- N4-A evidence and review available for the consumers: `dev/n4/synthetic/receipts/n4-*.txt`, `docs/reviews/n4-fixture-review.md`, `docs/n4-implementation.md`.
- On owner approval, N4-B would re-freeze the pins above (and re-probe XSH `12ec751eb` once published, re-running `dev/n4/receipts/xsh-pin-probe.txt`), then run an isolated opt-in fixture on the pinned usr/XD interfaces with the honesty boundary and rollback conditions above. No code started.

## Queued after restart (wind-down 2026-12-27)

- Execute N4-0: re-verify pins via the consumer threads (XD `a853b8ca-f4dc-43e0-8da3-d916be7f7e38`, usr `1177aa67-be6a-4b3c-8b37-1d7fafa26940` through the Chief of Staff), run Linux XSH pin probes, bump xnet tool pin if the chosen release is confirmed, write `docs/n4-implementation.md` (pairing envelope, session stream framing/op codes, authorization/lease binding, XD continuation handoff, consumer interface map, evidence map).
- N4-1: synthetic pairing/revoke/ACL (N4-F-UNIT-001) — Hydra-inspired one-use expiring pairing bound to device identity/ACL/lease, revoke via controller revoke + lease expiry.
- N4-2: file/terminal/session ops over authenticated bounded streams, reconnect across direct↔relay path change, durable continuation in XD's store with no blind replay (N4-F-UNIT-002).
- N4-3: separate execution privileges without bypassing usr admission, negative tests (N4-F-NEG-001), independent review record `docs/reviews/n4-fixture-review.md` (N4-E-REVIEW-001).
- Update `tests/model/conformance_test.xsh` so N4 cases may leave `planned` when evidence is committed (N5-N7 stay skeleton-planned), then `conformance/cases.json` and `docs/acceptance.md` N4 baseline.
- N4-B stays parked until N4-A evidence + review + consumer-owner sign-off and a new owner decision.

## Scope reminder

N4-A (in-repo synthetic consumer) is lab-only: no production changes, no live host enrollment, no host route/DNS changes, no public Tailnet auth, Tailscale left as independent recovery, no usr admission bypass, no scheduler/agent-harness duplication. N4-B requires a separate owner decision and consumer-owner sign-off. N7 remains separately owner-gated.
