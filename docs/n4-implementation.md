# N4-A implementation contract — synthetic remote-execution consumer

Status: frozen at N4-0 (2026-12-27) under the owner gate answer in [owner-decisions.md](owner-decisions.md) and [n4-0-gate-record.md](n4-0-gate-record.md). N4-A is the in-repo synthetic consumer only (`integrations/n4/`, `tests/integrations/`, `dev/n4/synthetic/`); N4-B (isolated opt-in integration on pinned XD/usr interfaces) stays parked until N4-A evidence + independent review + consumer-owner sign-off and a new owner decision. Lab-only/opt-in: no production defaults, no live host enrollment/route/DNS changes, no public Tailnet auth, no usr admission bypass, scripted providers only (XD D7 live-provider turn stays deferred).

## Pins (N4-0)

xnet `86d1b94` before this change; XSH/XSHT `release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd` (fleet pin; `release-12ec751eb` not published at bump; owner relay says bump again when it publishes); XD `29f527e432dc9f26714cd6f85d8111b899ca5d69` (owner relay `c64e88e`/post-fix); usr `1eb08c0300824f401922693eec532c0d8ce51042` (owner relay `3b63c52e`); XFX `287e93e57f9f7b8e5d55c8572c82f244d912d215` (owner relay `fdf813b`/`617b0b4`); Hydra reference `350c517a30e46ae2b5d32e2ea994e17448d4b925`. Compatibility probe receipt: `dev/n4/receipts/xsh-pin-probe.txt`.

## Consumer interface map (read from the pinned consumer revisions; reference only for N4-A, used in N4-B)

- **usr admission** (`usr` `1eb08c03`, `dotfiles/base/.local/bin/agent-admit`, `docs/host-admission.md`): CLI `agent-admit [--class agent|bench|qualification] [--name LEAF] [--memory-max SIZE] [--pids-max N] [--wait DURATION] [--ready FILE] -- COMMAND [ARG...]`. Runs the command in its own budgeted cgroup leaf through the Niceforge launcher; on hosts without the tree it runs directly. Refusals: exit 75 when the committed budget has no room (retried with `--wait`), exit 69 when SIZE exceeds what the host can ever hold, exit 78 when the host declares limits nothing enforces or they cannot be read; exit 2 is usage/setup. Leaves are named `agent/bridge-<backend>-<id>` or `agent-admit --class bench|qualification`; `--memory-max` is required; `--pids-max` defaults to 4096. usr keeps admission, claims, leases, routing, worker supervision and sandboxing; `xfx-worker` is the default-off opt-in route (XR-7).
- **XD durable execution** (`xd` `29f527e`, `docs/design.md`, `xd/runtime.xsh`, `xd.xsh` CLI): owner asks `next`, performs effects outside transactions, answers `commit` or `settle`; a crash can only fall between calls. Task identities are paths; phases `ready|sleeping|joining|performing|closing|done`; each effect has a stable key and replay kind `Once|Keyed|Repeatable`; `settle` accepts `Applied|Rejected|NotApplied|Doubt` and `Doubt` fails closed until resolved; a step commits children and its move atomically; cancellation marks the subtree and runs compensation; stale owners are fenced. `xfx` `integrations/xd/src/xd_driver.xsh` is the XD durable driver contract for the XFX turn (`KIND = "xfx.turn"`, `VERSION = 1`, `drive` report line); N4-A models these semantics in-repo, it does not import XD.

## N4-A synthetic consumer layout

`integrations/n4/` (XSH, in-repo, lab-only):

- `pairing.xsh` — pairing tickets bound to device identity, ACL scope and lease.
- `stream.xsh` — session stream framing and op codes.
- `admission.xsh` — synthetic admission gate modelling the usr contract above (separate execution lease, budgets, refusal codes 69/75/78).
- `continuation.xsh` — durable continuation store modelling XD semantics (task/effect/checkpoint journal, keyed replay, `settle`, recovery).
- `session.xsh` — session host and client state machines (authorization per op, file/terminal/session ops, reconnect, resume).
- `consumer.xsh` — CLI: `ticket-create`, `ticket-revoke`, `host`, `client`, `selfcheck`.

### Pairing envelope (`pairing.xsh`)

Hydra-inspired one-use, expiring pairing ticket. Binary layout (big-endian, bounded; all strings length-prefixed u8/u16, no trailing bytes accepted):

`[u8 version=1][u8 ticket_id_len][ticket_id][u8 controller_len][controller_name][u8 host_len][session_host_device][u8 subject_len][subject_device][32 subject_control_key][32 subject_wg_key][u16 ops_len][u16 op_code ...][u64 issued_ms][u64 expires_ms][16 nonce][64 signature]`

- `ticket_id`: `pair-<random 16 hex>` (validated `identity.name_ok`-style token, bounded 64 bytes).
- `ops`: non-empty subset of session op codes the ticket authorizes (ACL scope).
- `signature`: Ed25519 by the session host device's control key over ASCII `xnet-pair-v1` + `0x00` + the ticket bytes before the signature. Verification uses `contracts.identity.verify_ed25519` (small-order rejected) with the host's pinned control public key.
- Redemption (one-use): the subject proves possession of `subject_control_key` and binds the request to the connection's fresh server challenge by signing ASCII `xnet-n4-auth-v1` + `0x00` + kind (1 ticket, 2 session token) + `0x00` + blob (ticket or session token bytes) + `0x00` + 8-byte big-endian u64 `now_ms` + `0x00` + the 16-byte server challenge from `ServerChallenge` op 17 (`keytool ed-sign` via `control.keys.sign`); the host rejects any request whose signed nonce differs from this connection's challenge. It verifies the signature (`control.keys.verify_ed25519`, small-order rejected), the ticket signature, `now_ms` inside `[issued_ms, expires_ms)` with `MAX_SKEW_MS` bound from `contracts.control`, high-water clock (persisted `high_water_ms`; a backwards wall clock cannot revive an expired ticket, token or lease), ticket unused, and the subject's device record active with a live lease at the effective time in the controller registry (`store.registry.open` + `get_device`/`get_lease`; lease expiry also bounds the session). Consumption is recorded once in persisted host state (`consumed_tickets`); a second redemption is refused. Refusals never consume the ticket.
- Revocation: controller `revoke` (registry `revoke_device`, or `control.enroll.revoke`) makes every later authorization check fail for that device; lease expiry (`now_ms >= lease.expires_ms`) likewise. The host re-checks device + lease on every op, not only at pairing.
- Session token: on successful redemption the host issues `SessionToken = {session_id, device, ops, expires_ms = min(ticket.expires_ms, lease.expires_ms), issued_ms}` (deterministic id `sess-<random 16 hex>`), persisted in host state. Re-authentication on a new connection uses kind 2 (`PairRequest`) and must sign the new connection's `ServerChallenge`; a captured `PairRequest` is not replayable on another connection. Session revocation: `session-revoke --state <dir> --session <id>` records the session in `revoked_sessions` (persisted, validated `sess-...` ids); `authorize_token` refuses revoked sessions. Ticket/session state keeps `high_water_ms`, and pruning drops expired ticket entries and Ended/expired sessions oldest-first when over limits so pairing recovers.

### Implementation notes folded from lane F (N4-A as built)

- Ed25519 verification uses `control.keys.verify_ed25519` (which enforces `contracts.identity.ed25519_public_ok`).
- `PairRequest` payload: `[u8 kind][u16 blob_len][blob][u64 now_ms][64 signature]`; `PairResponse`: `[u16 token_len][token][u64 expires_ms]`. The auth message is ASCII `xnet-n4-auth-v1` + `0x00` + kind + `0x00` + blob + `0x00` + u64 BE now_ms + `0x00` + 16-byte nonce, where the nonce is the connection's `ServerChallenge` (op 17) and never the ticket/token nonce; the host rejects any request signed over a different challenge.
- Ticket edition: `ops_len` is a u16 op count. SessionToken edition: `[u8 version][u8 session_id_len][session_id][u8 device_len][device][u16 ops_count][u16 ops...][u64 issued_ms][u64 expires_ms][16 nonce]`.
- Ticket-state schema: `high_water_ms`, `revoked_tickets`/`revoked_sessions` (`{revoked_ms, expires_ms}`), consumed tickets carry `expires_ms`; session files add `high_water_ms` and `processed` (bounded processed-request cache); pending records carry `op` and `request_id`.
- PairRequest carries no command field; sessions use the fixed scripted command `"script"`; `SessionAttach` executes the continuation task.
- Session metadata lives at `<state_dir>/sessions/<id>.json` (0600) beside the workdir `<state_dir>/sessions/<id>` (0700).
- Continuation effect status carries `input_sha256` for Once/Keyed conflict checks; task effect descriptors are `{key, replay, input_sha256}`; effect status `result_sha256` is seeded with the expected marker digest when an effect starts. `XNET_N4_CRASH_AFTER_MARKER=1` makes the host exit 70 after writing the marker and before `settle`.
- Admission `Committed` carries totals, leases, `now_ms`, `session_device`, `session_expires_ms`.
- `integrations/n4/framing.xsh` is a symlink to `stream.xsh` because `stream` is an XSH keyword; imports use `integrations.n4.framing`. `tests/integrations/xsht-config.ini` adds module roots for the tests.
- `revoke` client scenario: if the ticket/device is already revoked it accepts the refusal; otherwise it pairs, revokes the device in the supplied registry DB, then expects `Error` code 4. `continuation-resume` requires the shared host/client `--state` dir and the client-state token saved by the crash run. Seed files must be regular 0600 files (no symlinks); session workdirs are validated under the state dir on load.

### Session stream framing (`stream.xsh`)

Every message on a session channel is one frame:

`[u8 version=1][u8 op][u32 request_id][u32 payload_len][payload]`

Payload <= 65536 bytes (`MAX_FRAME_BYTES` = 10 + 65536); decoders refuse wrong version, unknown op, trailing/oversize input. Before any client request the host sends one unsolicited `ServerChallenge` frame (op 17, payload `[16 random challenge bytes]`); the client uses that challenge as the auth nonce in its `PairRequest`. Payload layouts are big-endian length-prefixed fields (u16 or u32 lengths, strings UTF-8 validated, bounded). Op codes:

| Code | Op | Request payload | Response payload |
| --- | --- | --- | --- |
| 1 | `PairRequest` | `[u8 token_len][token]` where token = edition-encoded session token + auth signature (see `session.xsh`) | `[u16 session_id_len][session_id][u64 expires_ms]` |
| 2 | `SessionList` | empty | `[u16 count]` then per session `[u16 id_len][id][u8 phase][u16 cmd_len][cmd]` (bounded 64, sorted by id) |
| 3 | `SessionAttach` | `[u16 id_len][id]` | `[u16 id_len][id][u8 phase][u32 last_seq]` |
| 4 | `SessionDetach` | `[u16 id_len][id]` | `[u16 id_len][id][u8 phase]` |
| 5 | `SessionResume` | `[u16 id_len][id][u32 from_seq]` | `[u16 id_len][id][u8 phase][u32 next_seq][u16 pending_count][pending entries: u32 seq, u8 op, u32 request_id, u32 payload_len, payload]` (only as many entries as fit in `MAX_FRAME_BYTES`; the remainder stays queued for a later Resume; entries with `seq <= from_seq` are dropped on successful resume) |
| 6 | `FileList` | `[u16 path_len][path]` (empty = workdir root) | `[u16 count]` then `[u16 name_len][name][u64 size]` sorted, bounded 256 entries |
| 7 | `FileGet` | `[u16 path_len][path]` | `[32 sha256][u32 data_len][data]` (<= 1 MiB) |
| 8 | `FilePut` | `[u16 path_len][path][32 sha256][u32 data_len][data]` | `[32 sha256]` |
| 9 | `TerminalAttach` | `[u16 id_len][id]` | `[u16 term_len][term][u32 next_seq]` |
| 10 | `TerminalInput` | `[u16 term_len][term][bytes input <= 4096]` | `[u32 acked_seq]` |
| 11 | `TerminalResize` | `[u16 term_len][term][u16 rows][u16 cols]` | `[u16 term_len][term][u16 rows][u16 cols]` |
| 12 | `TerminalOutput` | `[u16 term_len][term][u32 from_seq]` | `[u32 next_seq][u16 chunk_count][u32 len + bytes ...]` (bounded chunk total 8192) |
| 13 | `TerminalDetach` | `[u16 term_len][term]` | `[u16 term_len][term][u32 next_seq]` |
| 14 | `Ping` | `[32 nonce]` | `[32 nonce]` |
| 15 | `Bye` | `[u8 reason]` | empty |
| 16 | `Error` | `[u8 code][u16 text_len][text]` | — |
| 17 | `ServerChallenge` | — | `[16 challenge]` (sent once by the host on accept before any request) |

Server response rules: every response/error is pre-checked against `MAX_FRAME_BYTES`; a response that would not fit is replaced by `Error` code 7 (bounds) with the same request_id instead of closing the connection. `MAX_FILE_BYTES = 60000` for FileGet/FilePut data (60001+ → Error 7 on both sides). `MAX_LIST_ENTRIES = 64` for FileList (a directory with more entries returns Error 7). String/error truncation is UTF-8 safe. Bounds/invalid input map to Error 7/5 respectively.

Error codes: 1 unauthenticated, 2 forbidden (op not in ticket scope or ACL), 3 expired (lease/session), 4 revoked, 5 malformed, 6 not found, 7 bounds, 8 conflict, 9 admission refused (with subcode 69/75/78 in text), 10 continuation doubt (unresolved effect), 11 internal.

Path safety: file paths are relative to the session workdir, no leading `/`, no `.`/`..` segments, no empty segments, bounded 255 bytes, refused with code 5. Writes are atomic (temp file in the same directory + rename, mode 0600); reads/writes bounded (FileGet <= 1 MiB; FilePut <= 1 MiB; FileList <= 256 entries). Symlinks are refused (`O_NOFOLLOW`/metadata kind checks).

Authorization per op: the channel is bound to a `SessionToken`; the server checks on each frame: token session exists, device still active in the registry, lease live at `now_ms`, `now_ms < token.expires_ms`, op in the ticket ops scope, and the session belongs to that device. Any failure returns `Error` with the mapped code and leaves state unchanged (except a revoke/expiry which detaches the channel).

### Admission gate (`admission.xsh`)

Models the usr `agent-admit` contract for the synthetic phase; no real cgroup/launcher is invoked in N4-A.

- `HostBudget = {memory_max_bytes, pids_max, class}` configured by the host flags (`--memory-max`, `--pids-max`, class fixed `agent`); `Committed` carries totals/leases/`now_ms`/`session_device`/`session_expires_ms` and is seeded by `--committed-memory`/`--committed-pids` (pre-existing committed leaves). Refuse a request larger than the host's max or invalid/zero limits with code 69, refuse when committed + requested exceeds the budget with code 75, refuse invalid host limits at startup with exit 78. `admit` also refuses a request whose class differs from the budget class, `renew` refuses an expired lease, `release` refuses negative/clamped accounting, and `commit_lease` refuses a lease larger than the host max.
- `AdmissionRequest = {session_id, class, name, memory_bytes, pids, command}`; `admit(budget, committed, request) -> Result[ExecLease, Refusal]` where `ExecLease = {lease_id, session_id, class, name, memory_bytes, pids, admitted_ms, expires_ms <= min(session expiry, host --lease-ms)}`. Leases are bumped/committed; `release(lease_id)` returns budget.
- The execution account is a distinct identity (`execution_account = "exec-" + session_id`) from the control/session device identity; an execution request whose account equals the session device is refused. A session command runs only after `admit` returns a live `ExecLease`; the xnet session layer cannot mint or widen a lease. Every execution effect checks the lease and device authorization first. Refusal codes match the pinned usr contract 69/75/78.

### Durable continuation (`continuation.xsh`)

In-repo model of the pinned XD semantics; xnet does not keep a second execution ledger beyond this synthetic continuation store.

- State file `<state_dir>/continuation.json` written atomically (temp 0600 + fsync + rename + fsync dir); schema: `{version: 1, tasks: [{id, kind, phase, input_sha256, steps_completed, effects: [...]}], effects: Map[key -> {state: "pending"|"applied"|"rejected"|"not_applied"|"doubt", attempts, replay: "once"|"keyed"|"repeatable", result_sha256}], next_seq}`. `tasks` bounded 128, `effects` bounded 256, keys bounded 128 bytes.
- Operations: `submit(task)`, `next() -> Action?` (returns next performable step/effect), `commit(step)` (atomic multi-update), `settle(effect_key, outcome)` with `Applied|Rejected|NotApplied|Doubt`; `recover()` on open turns any effect left `pending` by a crash into `doubt` and refuses `next()` for that task until settled (fail closed, no blind replay). `Applied` and `Rejected` are terminal; `Pending`/`Doubt` may go to any outcome; `NotApplied` may go to `Applied`, `Doubt` or `NotApplied`. `Once` effects settled `applied` are never performed again; `Keyed` dedupe on key + input hash; `Repeatable` allowed. Doubt blocks only its own task (`next` still returns actions for other tasks).
- The scripted session task (`session.xsh::task`) writes one marker file per effect attempt into a host-only directory `<state_dir>/host/<session_id>/markers/marker-<effect_key>` (0700, outside the client-writable session workdir), with content `<effect_key>|<input_sha256>|<derived_sha>\n`; the expected marker digest is recorded in the effect status when the effect starts. Recovery/reconcile settles `Applied` only when the marker exists with the exact expected content/digest (missing → `NotApplied`, mismatch → `Doubt`); a pre-planted marker in the session workdir is ignored. The receipt asserts the host-marker count is exactly 1 across crash + recovery even when the crash lands after the write and before `settle`.

### Session lifecycle (`session.xsh`)

- `Session = {id, device, ops, phase: Ready|Running|Detached|Ended, command, workdir, created_ms, expires_ms, task_id, seq}`; sessions bounded (per device 8 total, 32 host-wide), workdirs under `<state_dir>/sessions/<id>` (0700), created 0600/0700.
- `SessionOpen` is implicit in `PairRequest`: the first pairing opens a session with the requested scripted command (request field included in the token payload; or `SessionAttach` starts it if phase Ready). Deterministic: `session_id` from the token.
- Terminal: a scripted terminal emulator (`term-<session_id>`) that echoes input lines as `OUT: <line>` and responds to a bounded `script` command; output sequence numbered from 1; `TerminalOutput from_seq` returns chunks after the cursor; detach keeps the terminal and output history; resume continues without re-running past inputs.
- Reconnect: the lab transport is a `Channel` abstraction over TCP loopback (`127.0.0.1` only; any other `--listen` host is refused with exit 2) with a `path` label `direct|relay`; switching the path reconnects the client, reads the connection's `ServerChallenge` (op 17) and reauthenticates with the session token (kind 2, signing the fresh challenge) — closing the old channel. Pending responses are re-fetched via `SessionResume`/`TerminalOutput from_seq` and carry op/request_id; the server keeps a bounded processed-request cache (last 64 request ids per session for mutating ops SessionAttach/FilePut/TerminalInput/TerminalResize) and returns the cached response for a duplicate request_id without re-applying — no op is applied twice.
- Idle connections: each connection read has an idle timeout (`--idle-ms`, default 120000); on expiry the host sends `Bye` reason 1 and closes, so an idle client cannot block the host indefinitely.
- High-water clock: ticket-state and session files persist `high_water_ms`; every expiry/lease check uses `max(time.now(), high_water_ms)` and updates it, so a backwards wall-clock step cannot revive an expired ticket, token or lease.
- Scripted provider: no network/model calls; session task and terminal responses are deterministic.

### CLI (`consumer.xsh`)

**N6 migration note:** `--host-keytool` and `--keytool` were removed (keys and signing are in-process via `control.keys`); the flags shown below are historical and now exit 2.

- `xsh integrations/n4/consumer.xsh ticket-create --state <dir> --registry <db> --host-device <name> --host-keytool <path> --host-seed-file <file> --subject <name> [--ops 1,3,4,... ] [--ttl-ms N] --out <file>` — checks the subject device/lease in the registry, signs the ticket, prints `ticket id=<id> expires_ms=<n> ops=<list>`; writes raw ticket bytes 0600.
- `xsh integrations/n4/consumer.xsh ticket-revoke --state <dir> --ticket <id>` — marks the ticket revoked (in addition to registry revoke / lease expiry).
- `xsh integrations/n4/consumer.xsh session-revoke --state <dir> --session <id>` — marks a session revoked (persisted `revoked_sessions`).
- `xsh integrations/n4/consumer.xsh host --state <dir> --registry <db> --host-device <name> --host-seed-file <file> --keytool <path> --listen 127.0.0.1:0 [--stop-file PATH] [--ready-file PATH] [--memory-max SIZE] [--pids-max N] [--committed-memory SIZE] [--committed-pids N] [--lease-ms N] [--idle-ms N]` — session host loop; prints `host listening=<addr> port=<n>` once ready (also written to `--ready-file`). Budget defaults: 1 GiB, 4096 pids, committed 0, class fixed `agent`. Invalid/zero limits exit 78; a non-loopback `--listen` host exits 2. `SessionAttach` runs the admission check and returns `Error` code 9 with text `admission refused: 69|75|78 ...` on refusal (session stays Ready); an expired execution lease returns Error 9 without auto-renewal.
- `xsh integrations/n4/consumer.xsh client --state <dir> --registry <db> --device <name> --seed-file <file> --keytool <path> --host-addr <addr> --ticket <file> --scenario <name> --workdir <dir>` — scripted client scenarios used by the receipts: `pair`, `revoke`, `files`, `terminal`, `reconnect`, `continuation-crash`, `continuation-resume`, `privileges`, `scope`, `admission` (optional `--expect-admission 69|75|78`), `idempotent`, `idle`, `lease-expiry`. Prints `scenario=<name> ok` or exits non-zero with a diagnostic.
- `xsh integrations/n4/consumer.xsh selfcheck` — local pure checks.

## Evidence map (frozen N4 cases; no changes to IDs)

| Case | Evidence |
| --- | --- |
| N4-F-UNIT-001 | `dev/n4/synthetic/receipts/n4-pairing-revoke.txt`; pure tests `tests/integrations/n4_pairing.xsh` |
| N4-F-UNIT-002 | `dev/n4/synthetic/receipts/n4-session-ops.txt`; pure tests `tests/integrations/n4_stream.xsh`, `tests/integrations/n4_continuation.xsh` |
| N4-F-NEG-001 | `dev/n4/synthetic/receipts/n4-privileges.txt`; pure tests `tests/integrations/n4_admission.xsh` |
| N4-E-REVIEW-001 | `docs/reviews/n4-fixture-review.md` |

Receipts record the source commit, kernel/container image id, pinned XSH/XSHT digests and PASS/FAIL lines (keytool digest was recorded pre-N6). Harness: `dev/n4/synthetic/run.sh` (host driver staging to threadripper), `dev/n4/synthetic/inside.sh` (in-container scenario driver) and `dev/n4/synthetic/mkregistry.xsh` (registry fixture); pure tests live in `tests/integrations/n4_*.xsh`.

## Boundaries and non-claims

- Lab-only; in-repo synthetic consumer only. N4-A does not integrate with real XD/usr/xfx repositories, does not touch production defaults, does not enroll live hosts, does not change host routes/DNS, does not contact public Tailscale services, and does not invoke systemd/D-Bus/privileged helpers. N4-B remains parked pending the separate owner decision after N4-A evidence + review + consumer-owner sign-off.
- The synthetic admission gate and continuation store model the pinned usr/XD contracts; they are not claims about the real consumers, and no N6 rootless-service-stream claim is made (lab loopback transport only).
- No custom cryptography: Ed25519 signing via XSH `crypto.ed25519_sign` in-process (`control.keys.sign`; pre-N6 via the reviewed `xnet-keytool`, deleted in N6); verification via `contracts.identity.verify_ed25519`; hashing via `hash.sha256`; HMAC/nonce rules reuse `contracts.control` bounds.
