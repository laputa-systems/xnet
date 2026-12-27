# N4 gate proposal — Hydra-inspired XD/usr remote-execution pilot

Status: proposal for the owner gate and consumer-owner coordination, 2026-12-27. **Owner answered: N4-A authorized, N4-B separately gated** (verbatim answers in [owner-decisions.md](owner-decisions.md); gate record in [n4-0-gate-record.md](n4-0-gate-record.md)). N4 implementation is queued after the owner host restart; all N4–N7 cases remain `planned` in `conformance/cases.json`. This proposal does not authorize edits or production changes in XD, usr, Laputa, stats, boxes or any other repository.

## Context

N0–N2 are complete and accepted; N3 is accepted with one unverified case (`N3-E-BENCH-001`, DERP/Tailscale matched comparison; exact blocker recorded in `docs/acceptance.md`). The roadmap sequences N4 as a Hydra-inspired XD/usr remote-execution pilot, requires N2 and N3 before N4, and requires consumer-owner coordination for N4–N6 and explicit owner approval for N7. xnet owns identity, connectivity and policy; XD owns durable execution; usr owns admission, claims, leases, routing, worker supervision and sandboxing; stats owns telemetry; Laputa owns generation activation and recovery. xnet must not duplicate a scheduler, SSH/agent harness, or application state.

Relevant consumer state observed read-only at proposal time:

- XD D7 proposal (`docs/d7-proposal.md`): opt-in `xfx-worker` route beside the incumbent, default unchanged; durable store and recovery already qualified in D0–D6; the bounded live-provider turn is deferred by owner decision and stays offline-only unless separately reauthorized.
- usr: host admission (`agent-admit`, cgroup leaves, memory/pids/disk and lane budgets), worker bridge/claims/leases and the default-off `xfx-worker` route (XR-7); exact pins to be frozen at gate start.
- Hydra reference (`rcarmo/pi-roam-plugins` pinned in `sources.lock.json` at `350c517a30e46ae2b5d32e2ea994e17448d4b925`): one-use pairing, separate identity/execution accounts, reconnect, file/terminal/session UX. Its systemd dependency and lack of general TCP forwarding are not adopted.

## What is being requested

1. Owner gate approval to start N4 in the sequence proposed below, with N4-A (synthetic consumer) authorized first and N4-B (isolated opt-in integration on pinned consumer interfaces) gated separately after N4-A evidence, independent review and consumer-owner sign-off.
2. Consumer-owner coordination through the Chief of Staff with XD and usr (and stats/Laputa/boxes only if a fixture needs their interfaces) to:
   - freeze exact consumer revisions and interface contracts at N4 gate start;
   - confirm the default-off opt-in route and rollback ownership;
   - agree any coordinated changes in consumer repositories before they are made.
3. Confirmation that N4–N6 consumer pilots remain lab-only and opt-in: no production default changes, no live host enrollment, no host route/DNS changes, no live Tailnet/public control-plane auth, and no bypass of usr admission.

## Scope and non-goals

In scope, per roadmap N4:

- **Pairing and revoke:** one-use, expiring pairing for a remote-execution session endpoint, bound to xnet device identity (Ed25519 control key, WireGuard key, controller invitation/lease) and ACL policy; revocation through the existing controller revoke + lease expiry bounds, with active sessions torn down.
- **Separate execution privileges:** the session/control identity is distinct from the execution account and sandbox; execution runs only through usr's admission, lease and sandboxing path. xnet may authenticate and authorize connectivity but cannot grant execution, raise limits or bypass usr admission.
- **File, terminal and session operations:** typed, bounded file get/put/list, interactive terminal streams, and session list/attach/detach/resume over an authenticated stream; bounded queues/backpressure and per-device authorization.
- **Reconnect and durable continuation:** sessions survive transport reconnect and path migration (direct↔relay) within xnet's lease/ACL bounds; continuation state and side-effect accounting live in XD's durable store (no blind replay), not in a second ledger in xnet.

Out of scope: production deployment or default changes; replacing FX/Pi/Codex; live provider turns; live Tailnet enrollment or host route changes; native rootless service streams as an N6 qualification claim (N6 remains separate); Windows, iOS, exit nodes; any new general-purpose scheduler or protocol beyond the typed frames needed for these operations.

## Phased plan (work starts only after owner gate)

- **N4-0 — gate record and contracts (coordinator + consumer survey).** Record exact pins for xnet (`4550aa6` at proposal time), XSH `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` (current fleet pin in usr and xfx; xnet and xd still pin `release-52c07face589edfd1638557c3671e714f11185bc` until the N4-0 bump), XD (`c64e88e` at drafting), usr (`3b63c52e`), xfx (`fdf813b`) and the Hydra reference (`350c517a`); draft pins and entry checks are in [n4-0-gate-record.md](n4-0-gate-record.md). Freeze the N4 interface contract (pairing message, session stream framing, file/terminal/session op codes, continuation handoff to XD, admission calls to usr) and the evidence map for the four frozen cases. No consumer repository edits. Exit: committed contract + pins.
- **N4-1 — synthetic consumer pair/revoke/ACL (lane F).** In-repo synthetic consumer in `integrations/` exercises one-use pairing, expiry, revoke, fresh re-pair and ACL/lease denials using xnet lab transport (namespaces / existing N1–N3 mesh; a minimal reviewed local stream adapter is allowed for the synthetic phase but makes no N6 claim). Exit: `N4-F-UNIT-001` receipt with negative tests.
- **N4-2 — file/terminal/session + reconnect + durable continuation (lane F + XD contract).** Synthetic consumer drives file get/put/list, terminal attach/detach, session list/resume, reconnect across path change/relay fallback, and durable continuation handed to the pinned XD store semantics; kill/restart tests prove no duplicate side effects. Exit: `N4-F-UNIT-002` receipt; XD interface used only as pinned and not modified unless separately coordinated.
- **N4-3 — privilege separation negative suite and independent review (lane E).** Prove execution cannot start without usr admission/admit lease, xnet policy cannot override usr limits, revoked/expired devices fail closed, and no root/privileged helper sits in the application path. Independent review of the synthetic consumer and fixtures (isolation, privileges, no production changes). Exit: `N4-F-NEG-001` and `N4-E-REVIEW-001` receipts.
- **N4-B — isolated opt-in integration proposal (gated).** Only after N4-1..N4-3 pass and consumer owners sign off: propose the default-off route in isolated worktrees/scratch homes/containers on pinned XD/usr interfaces with rollback, including exact consumer diffs, owner approvals and no production changes. A separate owner decision is required before any consumer repository change or any real deployment; no live host enrollment or route changes.

## Frozen acceptance (existing skeleton cases; exact commands frozen at N4-0)

| Case | Evidence required |
| --- | --- |
| `N4-F-UNIT-001` | Synthetic consumer pairing and revoke flows: one-use pairing, expiry, reuse refusal, controller revoke, fresh re-pair, ACL/lease denial receipts |
| `N4-F-UNIT-002` | File, terminal and session operations with reconnect and durable continuation: bounded ops, path-change reconnect, XD continuation/resume with no duplicate side effect |
| `N4-F-NEG-001` | Separate execution privileges without bypassing usr admission: denied without admission/lease, policy cannot raise usr limits, revoked/expired denied, no production changes |
| `N4-E-REVIEW-001` | Independent consumer fixture isolation review record under `docs/reviews/` |

Additional cases may be added as `planned` if the gate survey finds uncovered requirements; existing frozen IDs are unchanged.

## Risks and open decisions

- **N4 depends on N3 acceptance** with `N3-E-BENCH-001` unverified. The owner accepted N3 with that one recorded residual; N4 may start on that basis, or the owner may wait for the pending DERP/Tailscale comparison.
- **Rootless application stream is N6 scope.** N4-A will use the qualified lab transport or a minimal reviewed stream adapter without claiming N6; the final rootless API remains N6.
- **Consumer interface churn.** usr admission/leases/sandbox and XD/xfx opt-in routes are live interfaces; exact pins must be frozen and consumer owners must confirm them at gate start. If an interface is unavailable, N4-1..N4-3 still complete with synthetic fixtures and N4-B is parked with the blocker.
- **Live-provider deferral.** XD's D7 notes the live-provider turn was skipped by owner decision; N4 fixtures must not require live model/provider turns.
- **Privilege separation is the main security risk.** Independent review and negative tests precede any opt-in integration; xnet grants no execution authority and no privileged helper is added to the application path.
- **Rollback.** Synthetic fixtures and any opt-in integration are disposable/default-off; removing the opt-in restores the incumbent route and leaves production state untouched.

## Binding constraints restated

No production changes, no usr admission bypass, no live host enrollment or route changes, no public Tailnet auth, keep Tailscale operational as independent recovery, no edits outside xnet without coordinated scope and consumer-owner approval, and N7 remains separately owner-gated.
