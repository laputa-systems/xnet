# N4-B independent fixture review — isolated opt-in integration on pinned usr/XD interfaces

Reviewer: independent reviewer thread (read-only, no repository edits), 2026-12-27, against `main` at `187d637` (integrations and tests unchanged since `f22f87f`; the XSH pin bump `57f1f82` and receipt carriage landed during the review). Satisfies frozen case `N4-E-REVIEW-002`; the N4-B gate was approved by the owner (`a0bf793d`) under the usr and XD sign-off conditions in `docs/n4-0-gate-record.md`.

## Scope

- `docs/n4-b-implementation.md`, `docs/n4-0-gate-record.md` (N4-B gate record), `docs/owner-decisions.md`, `docs/acceptance.md`, `docs/threat-model.md`
- `integrations/n4b/{owner,admit,host,client,host_model,owner_parse,...}.xsh` (with symlinked shared modules from `integrations/n4`)
- `tests/integrations/n4b_*.xsh`, `dev/n4b/{run.sh,inside.sh,probe.xsh}`, receipts `dev/n4b/receipts/*`
- Pinned consumer references: XD `5a118420` (modules, `xd.xsh`, `docs/design.md`, `docs/xfx-boundary.md`, `OWNER_SCRIPT`) and usr `0fea5af0` (`agent-admit`, `hosts.json`, `host-admission.md`)

## Must-fix findings and resolutions

1. **Rejected effect reported as Completed** (`integrations/n4b/owner.xsh` Advance branch). XD keeps the checkpoint when an effect concludes `Rejected` (resolve rejected, or two NotApplied attempts) and hands back `Advance` with wake `Settled(Rejected)`; the owner committed `Finish(Completed)`, so a rejected effect produced a completed session and the host returned `result=ok`.
   - Resolution: the owner decides from `view.wake`/effect status: `Applied` → `Finish(Completed)`; `Rejected` or `NotApplied` → `Finish(Failed)`; `Doubt`/inconsistent state fails closed (no Completed commit). Pure decision helper + tests; contract wording updated; a negative receipt check resolves an effect `rejected` and asserts the session is not completed.
2. **`owner.xsh init` ran outside usr `agent-admit`** (`integrations/n4b/host.xsh`). `ensure_store_identity` spawned the owner program directly with no admit wrapper, contradicting the invariant that the owner process is started through usr's admission script; the "admission is the only path" harness claim was therefore an overclaim.
   - Resolution: the store identity is established through the same admit wrapper path (or created by `xd.runtime.open` with no separate owner invocation — whichever the fix implements), and the harness asserts the admit wrapper log covers every owner invocation.
3. **One store/root `session-task` vs multi-session host** (`host.xsh`, `owner.xsh`). A second session's attach failed with an error text that included the first session's id (cross-session information disclosure) and could never run.
   - Resolution: one session per state dir/store is the documented supported shape; a new `PairRequest` kind 1 when a session record already exists is rejected with a generic error (no ids); the owner error string no longer includes another session id; tests cover the rejection and error text.

## Should-fix findings and resolutions

- **admitted / exit-70 attribution**: host uses the `--ready` file (written just before the command starts) to distinguish wrapper failures from the crash injection; `admitted` is only set when the command actually started; wrapper failures are not reported as "reconcile required".
- **Terminal non-completed verdicts**: `attach_reply` re-checks `report_completed`/verdict so a `Failed`/`Cancelled`/`Faulted` report never becomes a permanent `ok phase=done`.
- **Rollback**: pairing ticket-state moved under `<state>/n4b/` so removing `n4b` removes all host state (including ticket state).
- **Arg validation/exit consistency**: owner `drive` requires all flags; missing required args exit 2; operational errors exit 1.
- **Client diagnostic**: pair failures report the remote error code rather than a generic code 1.
- **Notes**: host sets `USR_ADMISSION=on` and `TMPDIR=<state>/tmp` (0700) for child owner runs so operator env cannot disable admission and keytool temp files stay confined; unused helpers cleaned; `Finish` outcome field naming accurate.
- **Harness (lane E, after the fix)**: export `TMPDIR`; assert isolation facts (CapEff 0, NoNewPrivs 1, only `lo`, `/tools` ro) fail-closed; assert generation grows across reconcile; assert `session_admitted`; strengthen no-blind-repeat (marker inode/mtime unchanged or observe recovery attempts = 1); broaden secret scan targets (session records, report, host log, resources); add missing negatives (unauthenticated/expired/revoked token, token-vs-record mismatch, SessionAttach id mismatch, op-out-of-scope, non-loopback `--listen` exit 2, admission 69/75 through the host, second-session conflict); move the `admission=real` line after the PASS/FAIL evaluation; exercise a host-started owner through the real tree where possible; run a pinned-12ec `xsht check` of `integrations/n4b` with `/xd` on `XSH_MODULE_PATH` so `owner.xsh` is type-checked; rollback evidence includes ticket state.
- **Doc drift** folded into `docs/n4-b-implementation.md`: Advance/decision rules, session record keys (12 keys incl. `operation`), `--idle-ms`, client scenario names and output, `owner.xsh init` (or its removal), one-session-per-state-dir, `continuation.xsh` imported-but-unused wording.

## Verified sound at review

- XD modules loaded from the pinned `/xd` checkout via `XSH_MODULE_PATH` (no copies in the repo); `/xd` tree digest identical before/after; no `.git`.
- The XD store is the only durable ledger on the N4-B path: no `continuation.json` or ledger-like files; session records are the exact contract keys (0600 in 0700 dirs, no token/ticket/seed keys); checkpoint 230 B with 5 ids/digest/state keys; secret scan (40 values: 18 seeds, 8 ticket ids + 8 ticket blobs, 6 tokens) absent from 5 stores, observe/show JSON and sqlite bytes/WAL/SHM.
- Every state change via `xd.runtime`; `Once` reconcile-before-repeat; `Reconcile` never writes; crash → Reconcile with marker sha/content unchanged and one marker → applied; Doubt → `unknown` in `xd.xsh show`/`observe`/`unresolved`, resolved via `xd.xsh resolve applied`, new owner completes with tampered marker untouched; owner generation grows (2→3→4).
- usr admission: real staged `agent-admit` invoked with `--class qualification --name xnet-n4b-<session> --memory-max 64M --ready … -- /tools/xsh …/owner.xsh drive …`; 78 refusal with a limits-declaring registry and no cgroup tree → Error 9 `admission refused: 78`, session stays `ready`, `admitted=false`, no marker/report; threadripper host-side real leaf (`/proc/self/cgroup` names the leaf, `memory.max=67108864`), leaf auto-removed, job under scratch XDG state, over-limit 69 refusal with no job line/leaf, HOME agent-admit state unchanged; same-uid honesty boundary recorded.
- xnet layer: shared N4-A codecs (`ServerChallenge` auth, one-use ticket consumption, per-op scope/lease/revocation/high-water checks, token expiry), loopback-only listen, default-off exit 2 creating nothing, bounded frames, symlink-refusing file checks, validated session/marker names, no secrets in logs/receipts.
- Boundaries: no consumer repository edits (staged usr/XD, HOME, `.claude*`, `.work/worker-bridge`, `harnesses.json`, `tools/policy` fingerprints unchanged); no production defaults; no network/provider/XFX turn; N4-A untouched (325 tests pass); rollback removes the store/markers; honesty boundary recorded.

## Evidence status

- Receipts at the reviewed commit: `dev/n4b/receipts/n4b-xd-session.txt` (62 PASS / 0 FAIL, `N4-F-UNIT-003`), `n4b-invariants.txt` (38 PASS container + 12 PASS host admission + fingerprint PASS, `N4-F-NEG-002`), recorded on threadripper (kernel 7.3.9, pinned Alpine image, XSH `release-12ec751eb` digests, XD `5a118420`, usr `0fea5af0` admit digest).
- The must-fix items above were fixed and the receipts regenerated on the fixed commit; the final receipts are the evidence recorded in `conformance/cases.json` for `N4-F-UNIT-003` and `N4-F-NEG-002` (see the receipt headers for the exact source commit).
- `N4-F-UNIT-003`, `N4-F-NEG-002` and `N4-E-REVIEW-002` move to `passing` only after the re-run receipts and this record are committed.
