# N6 SDK independent security review (`src/sdk/`, N6-F-UNIT-001 / N6-F-NEG-001)

Reviewer: independent reviewer thread `222995a3-a2a1-45ae-b89e-870399cab9dd` (role reviewer), 2026-12-29.
Subject: rootless XSH SDK merged on main `88f74ef` (PR #9, `lane-gap-sdk`, commit `3da5653`):
`docs/n6-sdk.md`, `src/sdk/{wire,handshake,session,authz,state,transport,service,client,sdk}.xsh`,
`tests/sdk/*` (23 tests), `dev/n6/sdk/*`, receipt `dev/n6/sdk/receipts/n6-sdk.txt` (42 PASS).

**Verdict: NOT AS-IS.** No handshake impersonation, splicing, plaintext leak or nonce/key reuse
found; default-deny policy semantics sound; `tests/sdk` 23/23 pass. Eight MUST-FIX defects and
several SHOULD-FIX notes are to be fixed and the relay evidence re-run before sign-off.

## What holds (reviewer)

- Hello/Reply Ed25519 signatures bind both device identities, sid, ephemerals, names, service and
  reason; Reply binds the exact Hello body; client checks reply sid/device; transcript-bound
  HKDF-SHA256 directional keys prevent reflection; low-order X25519 rejected; device keys are the
  existing control keys with distinct domains (`xnet-sdk-*` vs `xnet-auth/binding/enroll/rotation`).
- Map/self/peer lease + high-water + `contracts.policy.decide` gate Hellos; denials are stable and
  the target is not reached.
- Record AAD/nonce counters, 2^40 cap and the 64-record replay window are correct;
  tamper/duplicate/old/foreign-sid rejected.

## MUST-FIX

1. **Authorized peer crashes the listener** — `src/sdk/service.xsh:442-444`, propagated at
   `service.xsh:843-846`. A policy-authorized peer signs a Hello with a low-order ephemeral (e.g.
   32 zero bytes); verify/authorize pass, `server_keys` returns an `x25519_shared` error,
   `ingest_payload` returns Err, `run_service`'s `?` exits, dropping all sessions/targets
   (reproduced with a scratch probe). Fix: reject/catch ephemeral errors before accept and convert
   to a bounded denial/bad-hello; never propagate per-packet crypto errors; add a regression test.
2. **Established streams outlive map/peer expiry and revocation** — `service.xsh:329-361`,
   `service.xsh:483-631`, `client.xsh:486-694`. Liveness/policy are checked only at Hello.
   `sdk listen` loads state once (`sdk.xsh:118-121`); a running listener does not reload after
   `sdk refresh`, and existing sessions are never re-checked against `now_ms`. An expired/revoked
   peer can keep a stream alive indefinitely with traffic. Fix: revalidate map/self/peer liveness
   per tick/record and reset `MapExpired`/`UnknownPeer`; reload state or document restart; apply
   lease bounds to client streams; test with advancing time.
3. **Unauthenticated Hello drives control-key signing and replies to spoofable UDP sources** —
   `service.xsh:373-411`, `service.xsh:253-258`. Before signature verification, unknown-peer /
   expired-map / bad-signature Hellos cause an Ed25519-signed Reply (~150 B) sent to the packet's
   claimed source (minimal valid Hello ~117 B), with no rate limit, and expose map membership/lease
   state (`unknown-peer` vs `unauthenticated`/`map-expired`); CPU asymmetry and reflection/membership
   oracle. Fix: drop unknown/unauthenticated Hellos silently or require a stateless cookie/proof of
   possession before signing; verify before the `unauthenticated`/policy reply; rate-limit.
4. **Relay-only listener busy-spins at 100% CPU** — `service.xsh:804-859`. With `--relay` (no
   `--listen`), `sock=null`, `relay!=null`: `relay_pump(link, 0)` returns immediately and the
   `else if relay == null { sleep(5ms) }` branch never runs. Fix: give `relay_pump` 5 ms or sleep
   when idle; assert idle CPU/tick rate.
5. **High-water mark never advances, so clock rollback revives expired authority** —
   `state.xsh:105-106` discards `now_ms`; `authz.xsh:62-76` and `state.active_peer` use only the
   persisted `high_water_ms`. After expiry, a wall-clock step backwards re-authorizes expired
   map/peers, violating `docs/threat-model.md:66`. Fix: `observe`/persist at load and advance the
   in-memory high-water every tick (persist periodically/on stop); test rollback.
6. **Relay CA pin is not enforced at load/connect** — `state.xsh:84-100`, `transport.xsh:54-60`.
   `load_relay` ignores `record.ca_sha256` and does not require `record.relay_ca_file ==
   config.relay_ca_file`; `relay_connect` passes that path straight to TLS without private-mode or
   digest checks, unlike the daemon (`agentlib.xsh:1079-1098`). A changed CA file/path makes a
   different CA trusted for relay TLS. Fix: require path match, read private, recompute SHA-256 and
   `apply.verify_relay_ca` at load/connect; test mismatch.
7. **Retransmit ignores peer window and has no backoff** — `session.xsh:334-346`. An authorized peer
   sending tiny `Ack(window=0)` keeps up to 128 unacked 1 KiB chunks retransmitting (16/tick until
   all 128 every ~100 ms, ~1.3 MB/s/session, ~41 MB/s at 32 sessions) while `attempts` is unused and
   `last_rx` stays fresh. Fix: suppress retransmit while `peer_window==0`/over-window, exponential
   backoff with cap from `attempts`; test.
8. **Relay zero-plaintext evidence is vacuous; bounded checks pass on missing fields** —
   `dev/n6/sdk/run.xsh:557-559`, `run.xsh:487-492`. Receipt `relay_tls_no_plaintext pcap_bytes=24`
   is a pcap global header with zero packets, yet passes `pcap_bytes > 0`; docs/acceptance claim
   relay TLS capture marker absent. Bound checks use `field_int(...,-1) <= limit`, so missing
   counters pass; 13/42 PASS are setup checks and container denials cover only
   policy/unknown-service/map-expired. Fix: require packet count/min bytes and diagnose capture;
   require explicit fields/observed peaks; check state dir 0700; re-run and correct stale numbers.

## SHOULD-FIX / notes

- Lost standalone Ack/window update can deadlock at peer window 0: `pump` clears `ack_due` even
  when the send is dropped (`session.xsh:369-376`, `client.xsh:523-529`, `service.xsh:600-609`);
  add reliable/periodic window updates.
- Reset is fire-and-forget (`session.xsh:313-325`, `service.xsh:611-614`): a lost Reset leaves the
  peer/session/target alive to the 300 s idle timeout; bound retransmits.
- Target `net.connect` blocks the single-threaded listener up to 500 ms per accepted Hello
  (`service.xsh:448`); the Hello replay cache is only live-session-scoped (`service.xsh:308-326`);
  a replayed signed Hello after session removal reopens a target connection.
- Dead duplicate `authz.policy_devices` (`authz.xsh:28-42`) diverges from
  `apply.devices_from_map`; delete or reuse.
- Sequential loop-mode relay connections reuse one single-use grant (`client.xsh:730-820`); second
  stream fails bind — document/fix residual.
- Data after FIN is drained into `ready` (`session.xsh:381-403`); ignore post-FIN chunks.
  `MAX_BAD_RECORDS` allows 65 (`>`).
- Update `docs/threat-model.md` (lines 32/90 still claim peercred/planned rootless API; line 83
  says relay carries only WireGuard packets); record mode-0600-only local socket.
- Missing tests: low-order ephemeral; lease expiry mid-session; Hello replay after removal;
  window-0 retransmit; Ack loss; clock rollback; relay CA mismatch; `judge_reply` mismatch;
  transport outbox drops; state permissions; real-transport tamper/replay injection; CLI
  unknown-peer/unauthenticated/backpressure denials.

## Resolution

Fix lane: `lane-sdk-fix` (worktree `.work/wt/sdk-fix`), opened from main `9967455` and rebased on the review-recording main `4072dd6`. Fix commits: `b32da4e` (M1–M8 code, tests, probes and harness), `005c792` and `504357d` (harness directory ownership, section order and probe bind), `8305c79` (threat-model update), `30248ec` (relay pcap flush wait); refreshed receipt committed in `cf2460f`. Verdict history above is kept as recorded; the status below is the resolution.

- **M1 low-order ephemeral / per-packet errors.** `src/sdk/service.xsh` verifies the Hello signature, computes `handshake.server_keys` in a matched branch and answers a low-order peer ephemeral with a signed `bad-request` (`denied_bad_request`) before any target connect; `ingest_payload`, `advance_sessions`, `send_outbound`/`dispatch_outgoing` and `run_service` no longer propagate per-packet crypto or transport errors. Tests: `tests/sdk/service.xsh::low_order_ephemeral_and_unauthenticated_unknown_hellos_are_bounded`, `tests/sdk/e2e.xsh::authorized_low_order_ephemeral_and_silent_hellos_do_not_stop_service`, container `probe_low_order_ephemeral_signed_bad_request`.
- **M2 established-stream liveness.** `src/sdk/service.xsh` revalidates map/self/peer liveness and the policy decision per tick (`advance_sessions`) and per record (`ingest_payload`), resetting with `map-expired`, `unknown-peer` (new reset code 7) or `denied`; `src/sdk/client.xsh` revalidates the local map/self/peer lease every tick and resets the stream. `src/sdk/state.xsh` fingerprints map/policy/relay files and reloads state (`reload_state`) every 100 ms in `run_service`/client watch loops without restart. Tests: `tests/sdk/service.xsh::established_session_resets_when_map_and_peer_lease_expire`, `established_session_resets_on_revocation_and_policy_change`, `tests/sdk/state.xsh::reload_picks_up_refreshed_map_and_policy`, `tests/sdk/e2e.xsh::listener_reloads_refreshed_map_and_resets_revoked_session`, `service_stream_resets_when_map_lease_expires_without_packets`, `client_stream_resets_when_local_lease_expires`.
- **M3 Hello signing oracle / rate.** `src/sdk/service.xsh` looks up the claimed device and verifies the Ed25519 signature before any lease, service, policy or capacity decision; unknown peers (`denied_unknown_peer`) and bad signatures (`denied_unauthenticated`) are dropped silently with no Reply or signing. A 64-token bucket refilling at 64/s (`charge_hello`) drops excess Hellos before cryptography (`hello_rate_limited`). Stable signed reasons remain for authenticated peers (`policy`, `unknown-service`, `map-expired`, `backpressure`, `bad-request`). Tests: `tests/sdk/service.xsh::low_order_ephemeral_and_unauthenticated_unknown_hellos_are_bounded`, `hello_rate_limit_bounds_unverified_hellos`, `tests/sdk/e2e.xsh::authorized_low_order_ephemeral_and_silent_hellos_do_not_stop_service`, `direct_unauthenticated_wrong_key_is_dropped_silently`, container `probe_unknown_peer_silent` / `probe_unauthenticated_silent` and CLI `deny_unknown_peer_stable_reason`.
- **M4 relay-only busy spin.** `src/sdk/service.xsh` passes a 5 ms wait to `relay_pump` when no direct socket exists and sleeps 5 ms when neither transport is bound. Tests: `tests/sdk/e2e.xsh::relay_only_listener_idle_tick_rate_is_bounded` (ticks bounded over 500 ms), plus the container relay-only idle stream.
- **M5 high-water rollback.** `src/sdk/state.xsh` `load_state` observes `now_ms` and persists the advanced map, `observe_state` advances in memory, `persist_high_water` writes the map atomically; `run_service` observes every tick and persists every second and on stop, and the client watch does the same; `ctl.effective_now` everywhere uses `max(persisted, now)`. Tests: `tests/sdk/state.xsh::high_water_persists_and_blocks_clock_rollback`, `tests/sdk/authz.xsh::map_and_peer_liveness_high_water_mark_blocks_rollback`.
- **M6 relay CA pin.** `src/sdk/state.xsh` `load_relay(config)` requires `record.relay_ca_file == config.relay_ca_file`, reads the private CA file, recomputes its SHA-256 and calls `apply.verify_relay_ca`; `src/sdk/transport.xsh` `relay_connect(relay, device, configured_ca_file)` repeats path/private-file/digest checks before TLS and uses `RelayState.ca_sha256`. Tests: `tests/sdk/state.xsh::relay_load_requires_matching_private_ca_pin`, `tests/sdk/transport.xsh::relay_connect_requires_matching_private_ca_pin`.
- **M7 retransmit window and backoff.** `src/sdk/session.xsh` suppresses retransmission while the peer window is zero or the chunk does not fit the advertised window, uses `retransmit_delay_ms(attempts)` exponential backoff 100/200/400/800/1600 ms capped at `RETRANSMIT_MAX_MS`, repeats standalone Ack/window updates every `ACK_INTERVAL_MS = 250` while inbound is open, and bounds Reset to `MAX_RESET_ATTEMPTS = 3`. Tests: `tests/sdk/session.xsh::window_zero_suppresses_retransmits_and_backoff_is_capped`, `lost_window_update_repeats_periodic_ack`, `fin_eof_reset_and_reset_frame`, container `window_zero_no_retransmit_storm`.
- **M8 harness evidence.** `dev/n6/sdk/run.xsh` parses pcap global headers and records to require packet counts and captured bytes (direct: 2,915 packets / 2,341,746 bytes; relay TLS: 35 packets/16,338 bytes alpha and 38/16,533 bytes beta, markers absent), waits for libpcap buffers to retire before stopping tcpdump (`30248ec`), requires explicit bound fields with observed peaks (`field_bounded`/`field_positive_bounded`; missing field or zero peak fails), checks state-dir 0700, separates 10 SETUP checks from PASS, and adds low-order/unknown/unauthenticated Hello probes (`dev/n6/sdk/hello_probe.xsh`), a window-0 probe (`dev/n6/sdk/window_probe.xsh`), CLI unknown-peer and backpressure denials. Refreshed receipt `dev/n6/sdk/receipts/n6-sdk.txt` at harness commit `30248ec`: **43 PASS / 0 FAIL / 10 SETUP**. Docs numbers corrected (46 SDK tests, 428 total tests, 200 files, 2,341,746 captured pcap bytes, blocked=10, 43 PASS).

SHOULD-FIX items folded in: periodic Ack/window updates and bounded Reset retries (`session.xsh`), process-lifetime Hello replay cache across session removal (`service.xsh`, `hello_replay_cache_survives_session_removal`, `tests/sdk/e2e.xsh::listener_replay_after_session_removal_does_not_reopen_target`), dead `authz.policy_devices` deleted (tests use `apply.devices_from_map`), post-FIN chunks ignored (`session.xsh`, `post_fin_chunks_are_ignored`), `MAX_BAD_RECORDS` reset on the 64th (`>=`; `bad_record_bound_resets_on_the_64th_invalid_record`, real-transport tamper/replay test), `judge_reply` exported and tested (`tests/sdk/client.xsh`), transport outbox drops tested (`tests/sdk/transport.xsh`), state permissions/reload tests (`tests/sdk/state.xsh`). Documented residuals: target `net.connect` can block up to 500 ms; sequential loop-mode relay connections reuse one single-use grant; mode-0600-only local socket (no peer credentials); bounded Hello replay cache; state reload does not rebind an active relay link. `docs/threat-model.md` updated for relay SDK frames, the rootless SDK boundary and the mode-0600 local socket.

Remaining for re-review: independent reviewer re-run over `lane-sdk-fix` and the refreshed receipt; the two cases are set back to `passing` in `conformance/cases.json` with this resolution recorded, pending that re-review.
