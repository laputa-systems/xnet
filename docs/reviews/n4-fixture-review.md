# N4-A independent fixture review — synthetic remote-execution consumer

Reviewer: independent reviewer thread (read-only, no repository edits), 2026-12-27, against `main` at `cb9e988` (integrations and tests identical to `463c35e`/`73c6ff1`; lane E receipts added). Satisfies frozen case `N4-E-REVIEW-001` for the N4-A in-repo synthetic phase; N4-B (isolated opt-in integration on pinned XD/usr interfaces) remains parked and needs its own evidence and consumer-owner sign-off.

## Scope

- `docs/owner-decisions.md`, `docs/n4-0-gate-record.md`, `docs/n4-implementation.md`, `docs/n4-gate-proposal.md`, `docs/threat-model.md`, `docs/acceptance.md`
- `integrations/n4/{pairing,stream,framing,admission,continuation,session,consumer}.xsh`
- `tests/integrations/n4_*.xsh`
- `dev/n4/synthetic/{run.sh,inside.sh,mkregistry.xsh}` and receipts

## Must-fix findings and resolutions

1. **Session-token re-auth replayable for up to `MAX_SKEW_MS`** (`pairing.xsh`, `session.xsh`). The signed auth message used a static ticket/token nonce and a client timestamp, not a server challenge, contradicting the contract's "fresh nonce challenge" claim.
   - Resolution: host sends an unsolicited per-connection `ServerChallenge` frame (op 17, 16 random bytes) on accept; `PairRequest` must sign that challenge as its auth nonce; the host rejects requests signed over another challenge. Replay test: captured `PairRequest` from one connection is refused on a fresh connection. Doc updated.
2. **File ops promised 1 MiB but frames cap at 64 KiB; oversize responses silently dropped the connection** (`stream.xsh`, `session.xsh`, `consumer.xsh`).
   - Resolution: contract limit is `MAX_FILE_BYTES = 60000` (60000 accepted, 60001 → `Error` code 7 on both sides); responses are pre-checked against `MAX_FRAME_BYTES` and replaced by `Error` 7 with the same request id instead of closing the socket; `FileList` capped at `MAX_LIST_ENTRIES = 64` (more → Error 7); `SessionResume` carries only pending entries that fit and leaves the remainder queued for a later resume. Boundary tests added.
3. **Continuation `Applied` proof relied on a marker in the client-writable session workdir** (`continuation.xsh`, `session.xsh`). A client could pre-plant `marker-...` via `FilePut` and have a doubt settled Applied without the task running.
   - Resolution: markers moved to host-only `<state_dir>/host/<session_id>/markers/marker-<effect_key>` (0700, outside the file-op jail) with graded content `<key>|<input_sha256>|<derived_sha>\n`; the expected digest is recorded when the effect starts; reconcile settles Applied only on exact content/digest match, missing → NotApplied, mismatch → Doubt; pre-planted workdir markers are ignored; crash/resume still yields exactly one host marker.

## Should-fix findings and resolutions

- **Wall-clock rollback**: ticket-state and session files persist `high_water_ms`; expiry/lease checks use `max(time.now(), high_water_ms)` and update it (rollback cannot revive expired tickets/tokens/leases).
- **Idle connection starvation**: each connection read has an idle timeout (`--idle-ms`, default 120000); on expiry the host sends `Bye` reason 1 and closes.
- **Pending-response correlation and idempotency**: pending entries carry op and request_id and `SessionResume` honors `from_seq`; the server keeps a bounded processed-request cache (last 64 request ids per session for SessionAttach/FilePut/TerminalInput/TerminalResize) and returns the cached response for duplicate request ids without re-applying. `idempotent` scenario covers duplicate file/terminal ops.
- **Dead session-token revocation**: `revoked_sessions` map (validated `sess-...` ids) persisted and checked in `authorize_token`; new `session-revoke --state --session` CLI; test persists and reloads.
- **`settle` guards**: Applied and Rejected are terminal; Pending/Doubt may transition to any outcome; NotApplied may go to Applied/Doubt/NotApplied; Once/Keyed Applied effects never re-run.
- **Doubt scoped per task**: `next` still returns actions for other tasks while one task has unresolved doubt.
- **Reclamation**: ended/expired sessions pruned oldest-first when over per-device/host limits; expired ticket-state entries pruned on save; pairing recovers after limits are reached.
- **End-to-end admission refusal**: host flags `--memory-max`, `--pids-max`, `--committed-memory`, `--committed-pids`, `--lease-ms`; `SessionAttach` runs admission and returns `Error` code 9 with `admission refused: 69|75|78 ...` (session stays Ready); invalid/zero limits exit 78; non-loopback `--listen` exits 2; class mismatch, expired-lease renew, release clamp refusal and over-host-max lease commit refused; expired execution lease returns Error 9 without auto-renewal. `admission` and `lease-expiry` scenarios cover this end to end.
- **Notes**: loopback-only listen; dead decode removed; UTF-8-safe error truncation; seed files must be regular 0600 non-symlinks; session workdir revalidated under the state dir on load.

## Notes / residuals after fixes

- The host remains single-connection sequential per process (availability only; loopback lab scope); multi-process use of one state dir is unsupported (atomic writes, no locks) — single-host-process is the documented shape.
- Symlink checks remain check-then-open (local-only TOCTOU).
- `write_private_atomic` is duplicated in three modules.
- `ticket-state` maps remain bounded (4096 entries per map with expiry pruning); a long-lived host prunes expired entries but does not compact revoked maps beyond that bound.
- Temp files are chmod 0600 after creation; pre-existing state dirs are not re-chmodded (state dirs are created 0700 by the host).
- Idle-timeout behavior is covered by pure helpers and an end-to-end scenario, not a dedicated xsht unit test.
- No consumer repository was edited; no production defaults, live enrollment/routes/DNS, public Tailnet auth or usr admission bypass exists in N4-A; only loopback networking is used; scripted providers only.

## Verified sound at review

- Ticket codec (exact lengths, trailing refusal, small-order/non-canonical key rejection, control≠wg separation, host signature domain separation, bounded windows, one-use consumption persisted only on success, ticket-revoke, durable 0600 state, corrupt state refused).
- Per-op authorization: op scope, registry device active/not revoked, lease live, token expiry, session owner/phase, stored-token byte equality; revoke tears down the channel.
- Framing/decoder bounds, UTF-8 validation, file path jail, terminal bounds and sequenced history, continuation atomicity (fsync + dir fsync), Pending→Doubt recovery, Once/Keyed dedupe, corrupt JSON refusal, admission arithmetic and 69/75/78 mapping, execution account separation, no secrets in argv/logs/receipts, receipts contain no secrets.

## Evidence status

- Lane E receipts regenerated after the review fixes on the final source commit: `dev/n4/synthetic/receipts/n4-pairing-revoke.txt` (N4-F-UNIT-001), `n4-session-ops.txt` (N4-F-UNIT-002), `n4-privileges.txt` (N4-F-NEG-001), run on threadripper in the pinned Alpine container with `--network none`, read-only repo mount, no `--privileged` (dropped capabilities where recorded), pinned XSH `release-7ba9a973…` digests and keytool digest recorded.
- Pure tests: `tests/integrations/n4_{pairing,stream,admission,continuation,session}.xsh`.
