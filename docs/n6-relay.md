# N6 relay performance and recovery

Status: relay queue/backpressure fix implemented and verified locally (macOS arm64, pinned XSH `34d13701b43f9850420efc98e68b0f87bec74565`). Threadripper matched-MTU bench and queue probe refresh are pending the coordinator's quiet window.

Compiled relay server qualification and the sustainable low-loss throughput
curves (owner steering 2026-12-30T18:32Z) are in
[docs/n6-qualification-workloads.md](n6-qualification-workloads.md) and
[docs/n6-goodput.md](n6-goodput.md): `src/relay/relay.xsh` is already a
closure entrypoint (combined 3a–3d hybrid 113/130 compiled, strict 85/130);
case `N6-B-UNIT-004` is `implemented` (not passing) on the first
compiled-relay gate receipt
(`dev/n6/native-compile/receipts/compiled-relay-x86_64-linux-musl.txt`,
CoS-built debug hybrid 2bbf0d5f…, XSH 3765de693, xnet cf2ce3ae): the harness
is staged (`measure.xsh --mode compiled-relay`, `--relay-bin` in the netns,
soak and goodput host drivers) and the receipt records size OVER-TARGET vs
the proposed 2 MiB target (185,766,144 B), idle Pss 80,670,720 B FAIL,
throughput/CPU FAIL (saturation 29.91 / 24.37 Mbps compiled vs 105.13 /
98.77 interpreted for C / XSH; relay CPU 3.9–4.5× interpreted) and
functional parity PASS for seven netns sections (n3-soak and n6-adapter-xsh
unrun → `relay_functional=UNRUN`). `N6-E-BENCH-002` (implemented) has the
offered-rate sweep tooling, a reduced sweep (`dev/n6/goodput/receipts/sweep/`),
the full 5-repeat sweep of all five paths
(`dev/n6/goodput/receipts/sweep-full/sweep/`) and the full 5-repeat / 8-point
interpreted vs compiled relay sweeps (`dev/n6/goodput/receipts/compiled-relay/`). The candidate is a debug hybrid
executable, not a release artifact; XSH-729 (Crabc-linked TLS) and XSH-733
closure specialization remain open.

Rebuild note: PR #52 (xnet `48864c2`) changed `src/contracts/relay.xsh`,
`src/relay/server.xsh`, `src/adapter/loop.xsh` and `native/adapter/adapter.c`
(the `RouteError` fix below). The compiled-relay binaries behind the receipts
above predate it (`2bbf0d5f…` debug relay, `721aab4a…` optimized relay,
`289099b2…` adapter, built from `cf2ce3ae`); debug and optimized relays and
the adapter were rebuilt from `48864c2` with XSH `3765de693` (`323dfd7b…`
185,789,656 B, `98c85743…` 65,226,984 B, `829ad19a…` 42,536 B; receipt
`dev/n6/native-compile/receipts/compiled-relay-rebuild-48864c2.txt`), with
quick relay loopback checks passing (32 passed, 0 failed per rebuilt relay).
Throughput, idle-memory and n3-parity re-qualification for the rebuilt
binaries is pending; the receipts above remain valid only for the earlier
binaries.

## Diagnosis

Matched-MTU quiet run (`dev/bench/receipts/n3-derp-tailscale-mtu-matched.md`): Tailscale DERP sink 170.44 Mbps (1993/2000), RTT p50 64.5 µs. xnet relay sink 79.61 Mbps (276/2000), RTT p50 360.7 µs. A refresh attempt after the M4 fix showed the same shape (172.02 vs 64.24 Mbps, 81.2 vs 382.4 µs). The queue probe (`dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt`) recorded `queue_limit_bytes=262144`, `unpaced-2000` `forwarded_frames=719`, `backpressure=1281`, receiver 719/2000, and `paced-b1-2ms-2000` 2000/2000 with no drops.

Three causes were established:

1. **One queued chunk drained per loop tick.** `src/relay/server.xsh` called `send_some(head)` once per connection per tick, and each queued `Deliver` frame is one chunk, so the relay moved at most one frame per connection per tick. The same loop passed every connection in `net.wait_ready(writable: conns)`, so poll returned immediately on writable idle sockets and the tick rate was bounded by interpreter work. In the local in-process loopback TLS diagnostic (1200 B payload, 2 connections), the old server delivered 716/2000 unpaced frames with `backpressure=1284`, and 317/400 frames already overflowed the 262144 B bound. Raising only the bound to 1048576 B still dropped 583/2000 frames because the one-frame-per-tick drain remained the ceiling. Replacing only the drain removed all drops at the original 262144 B bound.
2. **The 262144 B bound was too small for burst headroom.** At 1216 B per `Deliver` frame (1200 B payload plus framing and `alpha`/`beta` names) it holds about 215 frames. With the drain ceiling fixed, the bound still needs to absorb scheduling stalls and slow receivers without dropping; the default is now 1048576 B.
3. **The native adapter tore down its relay session on a non-closing `Rejected`.** The server intentionally answers a full target queue with a non-closing `Rejected` notification (`notify`) while keeping the sender connection open. `native/adapter/adapter.c` `relay_process_rx` treated every `Rejected` frame as fatal and called `relay_fail`, closing TLS. The relay consumes the single-use grant nonce on bind and remembers it until the grant expires, so the adapter's automatic reconnect with the unchanged `state_dir/relay.grant` is refused (`relay grant was already used`) until a node sync writes a fresh grant. The matched receipt's 276/2000 frames in 33 ms (the n3-bench receipt shows the same 276/2000 in 78 ms) is consistent with an estimate of the queue capacity of about 215 frames plus roughly 61 frames drained before the first overflow rejection, followed by zero delivery for the sink's 5 s idle window; this arithmetic is an inference from the old bound and the local probe, not a direct measurement from the network-namespace run.

Frame bounds are unchanged: `wire.RELAY_BYTES = 65568`, `MAX_BODY_BYTES = 3 + 2 * 63 + 65568 = 65697`, and `MAX_RX_BYTES = 4 + MAX_BODY_BYTES + 65536 = 131237`. A 1048576 B queue holds at least 15 maximum-size 65701 B frames or about 862 frames of a 1200 B payload (1216 B per `Deliver` frame with `alpha` and `beta` names). Keepalive remains uncharged and does not extend a binding.

## Local evidence

Measurements on macOS arm64 with the pinned XSH, in-process loopback TLS relay, 2 connections, 1200 B payload unless noted. `forwarded` is `ServerSummary.forwarded_frames`, `bp` is `ServerSummary.backpressure`, `rx` is frames received by the bound target connection.

| Server | Queue bound | Workload | forwarded | bp | rx |
| --- | --- | --- | --- | --- | --- |
| old | 262144 | unpaced 2000 | 716 | 1284 | 716/2000 |
| old | 262144 | 20 frames per 1 ms, 2000 | 755 | 1245 | 755/2000 |
| old | 262144 | unpaced 400 | 317 | 83 | 317/400 |
| old | 262144 | unpaced 200 | 200 | 0 | 200/200 |
| old | 1048576 | unpaced 2000 | 1417 | 583 | 1417/2000 |
| old | 1048576 | 20 frames per 1 ms, 2000 | 1771 | 229 | 1771/2000 |
| new | 262144 | unpaced 2000 | 2000 | 0 | 2000/2000 |
| new | 1048576 | unpaced 2000 | 2000 | 0 | 2000/2000 |
| new | 1048576 | 20 frames per 1 ms, 2000 | 2000 | 0 | 2000/2000 |
| new | 1048576 | unpaced 400 | 400 | 0 | 400/400 |
| new | 1048576 | unpaced 400, receiver delayed 100 ms | 400 | 0 | 400/400 |

`xsh dev/n5/bench/relay_queue_probe.xsh .` with the new code printed `queue_limit_bytes=1048576`, `unpaced-2000` `forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0` with receiver 2000/2000 (393 ms), `unpaced-200` 200/200, `paced-b1-1ms-200` 200/200, and `paced-b1-2ms-2000` 2000/2000 with `backpressure=0`. The old probe receipt recorded 719/2000 forwarded and `backpressure=1281` for `unpaced-2000`.

`xsh tests/relay/measure.xsh` (in-process ping-pong, single local run) moved from 64 B RTT 939 µs and 133 KiB/s to 736 µs and 169 KiB/s, and from 1024 B RTT 1365 µs and 1464 KiB/s to 857 µs and 2332 KiB/s. The 60000 B line is noisy on this host and is not used as evidence.

`dev/native/adapter-selftest-inner.sh` phase 10 was run locally on macOS with the adapter and `relay_stub` built from this tree, using the phase's steps: the stub injected one non-closing `Rejected` on a bound send. The adapter state stayed `mode=relay`, `relay_connects=1`, `relay_errors=0`, `drops=1`, `relay_frames_tx=3`, `relay_frames_rx=2`, and the next datagram was delivered to the peer without a reconnect. The same run with the pre-change adapter binary produced `relay_connects=2` and `relay_errors=1` and a second bind with the same grant. Phase 10 was not run in the Linux container from `dev/native/adapter-selftest.sh`.

## Queue and drain policy

`src/relay/queue.xsh` keeps a per-connection bounded `OutQueue` and raises `DEFAULT_LIMIT_BYTES` to 1048576. `push` still refuses overflow. `peek(queue, max_bytes)` copies up to `max_bytes` from the front of the queue so the server can coalesce several queued frames into one TLS write. `consume` drops whole leading chunks by slicing and trims only the head chunk, replacing the previous rebuild of the whole chunk list on every frame.

`src/relay/server.xsh` polls writability only for connections with queued output, so an idle relay sleeps in `net.wait_ready` up to its 50 ms timeout instead of spinning on writable sockets. After reading and parsing input, each connection with queued output drains up to `SEND_BUDGET_BYTES = 65536` bytes per tick (about 53 frames of 1200 B) by repeating `queue.peek` and one batched `conn.send_some`, stopping when the queue empties, the budget is spent, or TLS or the socket would block. The budget is per connection, so a large backlog on one connection cannot consume another connection's tick budget.

Memory stays bounded per connection by `queue_limit_bytes + MAX_RX_BYTES`, which is 1179813 B with the default bound, and total relay state by `max_connections * (queue_limit_bytes + MAX_RX_BYTES)`. With the default `max_connections = 256` that is 302032128 B worst case. `ServerConfig`, the relay config schema and `conformance/cases.json` are unchanged.

Security properties are preserved: the sender's quota is charged before routing on every accepted `Send` including drops (M4), a full queue still drops that frame, increments `rejections` and `backpressure`, and sends the sender a non-closing `Rejected` reason `relay outbound queue is full`, and Keepalive remains uncharged.

`native/adapter/adapter.c` now ignores a `Rejected` frame while in `RELAY_BOUND`, counts it in `drops`, and keeps the session. A fatal rejection is followed by the relay closing the connection, which the next read reports as a failure and reconnects. While in `RELAY_BINDING`, a bind rejection stays fatal as before. `dev/native/relay_stub.c` gained `--reject-on-send N` and `dev/native/adapter-selftest-inner.sh` phase 10 exercises the non-closing path and delivery resumption.

## Recovery findings for the daemon lane

`src/relay/client.xsh` is a stateless TLS helper layer with no reconnect loop. Recovery lives in the adapter and the node agent:

- The adapter reconnects with exponential backoff from 200 ms to 2000 ms (`RELAY_RETRY_MIN_MS`/`RELAY_RETRY_MAX_MS`), resets the backoff on `BindAck`, and re-reads the grant file on every handshake (`relay_handshake_step`).
- The controller issues a fresh single-use grant on every `sync` (`src/control/server.xsh` `build_payloads`), valid for `GRANT_MAX_MS = 3600000`, and the node agent writes `relay.json` and `relay.grant` on every sync (`src/node/agent.xsh` `prepare_relay`).
- A relay restart clears the in-memory binding and nonce tables, so an unexpired existing grant is accepted again and the adapter reconnects and rebinds without a new sync. A binding expiry, a quota rejection, or any fatal rejection consumes the grant nonce on the relay, so reconnecting with the same `relay.grant` is refused until a sync writes a new grant.
- `Keepalive` is accepted but does not extend a binding, and a binding's lifetime is capped at `binding_ms` (600000 ms in the n3 harness, `MAX_BINDING_MS` overall). A bound connection therefore stops routing at binding expiry and the next `Send` is rejected and closes the connection.

The daemon's relay session maintenance should sync or obtain a fresh grant before `min(binding_ms, grant expiry)` and on relay rejection or connection loss, and should treat a non-closing `Rejected` while bound as an advisory drop. The adapter fix for that last point is in this change. The non-deterministic n3-impairment symmetric-NAT relay-mode flake recorded in `docs/acceptance.md` is unchanged and remains daemon work.

## NAT rebind fallback: destination-unavailable rejection and grant reuse

The r3 `nat_rebind` fallback timeout (idx 34, `stage=fallback mapping=k9`,
`reason=timeout-nat-fallback` 45,460 ms) is explained below; the r2-partial
idx 95 (`mapping=k24`) event has the same signature but its relay frame log
was not retained, and its daemon tree predates the relay-health change in
`31321a0` (`fix(daemon): clear relay backoff only on a clean bind`). The r3
threadripper relay frame logs recovered from the `relay-stopped:` lines of
`n6-daemon-soak-run.txt` (22 relay processes stopped up to event idx 85,
22:36Z, while the run was still in progress) contain 122 `Bind ...
result=Rejected reason=relay grant was already used`, 34 `Send ...
result=Rejected reason=destination has no relay binding`, zero `device is
already bound to another connection`, zero `outbound queue is full` and 56
`IdleTimeout` drops. The conntrack-flush stale-owner hypothesis is refuted: in
a privileged netns experiment (`nft flush ruleset`, re-apply the router NAT
table, `conntrack -D -p udp`) an established masqueraded TCP connection kept
its conntrack entry and kept passing data, and no duplicate-owner rejection
ever fired. The relay log for the relay that ran through idx 34 (stopped at
idx 36, pid 118699) shows the actual sequence:

1. The adapters enter relay fallback after the NAT rebind. Alpha binds first
   (`Bind alpha result=BindAck`); its first WireGuard datagram or the harness
   echo arrives before beta has bound, so `relay.route` fails with
   `DestinationUnbound`. `server.xsh` answered every Send failure with the
   closing `reject()`, which closed alpha's connection and dropped its binding
   through `session.disconnect` (`Send alpha peer=beta result=Rejected
   reason=destination has no relay binding`, then `Bind beta result=BindAck`).
2. The adapter reconnected with the same `state_dir/relay.grant`. The grant
   nonce is single-use and remembered until grant expiry, so every retry
   before the next controller sync was rejected `relay grant was already
   used` (groups of two or three retries per sync interval with the adapter's
   200 ms doubling backoff). A fresh sync grant bound once; a Send before the
   peer was bound destroyed that session again.
3. The daemon restarts a relay-unhealthy adapter after
   `RELAY_RESTART_TICKS = 3` unhealthy ticks (1.5 s). The adapter state file
   was written only by SIGHUP (read by the daemon one tick later) or every
   5 s, so a freshly bound adapter could be killed before its
   `relay_connects` growth was sampled; the fresh grant it had just consumed
   was then unusable by the next adapter, repeating the cycle until the 45 s
   fallback bound expired or the daemon sync and adapter bind windows aligned.

The failure is intermittent because clearing it needs the two adapters bound
in the same moment (so the echo succeeds) or a fresh sync grant landing
before the daemon's restart decision; many fallbacks show a few seconds of
this churn and recover, and others reuse a still-bound session from the
previous relay use. The 45 s bound is crossed only when the bind, sync and
restart phases keep missing the freshly bound adapter for the whole window
(r3 idx 34: 45,460 ms). A transiently degraded adapter also restarts the
grant/sync cycle after an ordinary connection loss; with the two fixes below
that path stays bounded by the next controller sync (nominal 5 s; the daemon
forces an early sync on the degraded transition), well inside the 45 s
fallback bound.

The fix has two parts:

- `contracts.relay.RouteError` types route refusals (`PayloadTooLarge`,
  `SenderUnbound`, `SenderExpired`, `DestinationUnbound`,
  `DestinationExpired`), and `relay.route_destination_unavailable` matches the
  two destination variants, so the server's branch is on the error variant,
  not on message text; `server.xsh` renders the same rejection strings.
  `server.xsh` answers those Send failures with the non-closing `notify()`
  (a `Rejected` frame that the adapter treats as an advisory drop while
  bound), keeping the sender's own binding and connection; the duplicate
  path for an ownerless target already used `notify`. Sender-side, quota,
  framing, bind and protocol errors still use the closing `reject()`.
- The native adapter and the XSH loop force an immediate state-file dump on
  `BindAck` and on `relay_fail`, so the daemon's health step samples a bind or
  failure within one tick instead of up to a tick or 5 s late.

Security properties are unchanged: the duplicate-bind still-owner contract
(`tests/relay/hardening.xsh::duplicate_bind_is_rejected_and_owner_keeps_binding`),
the single-use grant nonce rejection (`tests/relay/tls_relay.xsh::tls_relay_rejects_reused_grant`),
sender identity from the authenticated binding, and quota-before-routing remain
in force. A bound sender's binding now survives a Rejected Send to an absent
or expired destination rather than being torn down; rejected Sends are still
not forwarded or charged and are counted in `rejections`, and per-connection
work stays bounded by the 64 KiB per-tick read cap and the queue bound. No new
capability, state or trust is added, so the least-privilege relay contract is
not weakened.

Tests: `tests/relay/session.xsh::destination_unavailable_classifies_send_failures`
(pure classifier cases for expired destination, expired sender, missing
destination, missing sender, quota, and frame device mismatches) and
`tests/relay/tls_relay.xsh::tls_relay_destination_missing_keeps_sender_bound`
(real loopback TLS: a Send before the peer binds is rejected but the sender
stays bound, keepalives are accepted, and a later Send delivers once the peer
binds, with `accepted=2 binds=2 rejections=1 forwarded_frames=2`).

Residual: no relay-to-device liveness probe or stale-owner binding takeover
was added. The relay already drops a bound connection on TCP EOF, but a
half-open connection whose peer vanished without FIN/RST stays bound until
`idle_timeout_ms` (default 120000 ms); the pinned XSH `TcpConnection` exposes
no keepalive socket option, and the r3 logs show this was not the failure
path (zero duplicate-owner rejections). A silent half-open loss can still
hold a device binding for up to that idle timeout; that is bounded and
independent of the fallback defect.

## Re-measure

Run these on a clean commit in a quiet window on threadripper. `run.sh` refuses a dirty worktree unless `--allow-dirty` is passed, and the matched-MTU stage needs the load gate (`load1 <= cpus / 4.0` before and after). The adapter change requires the n3 image and staged source to be rebuilt, which both drivers do.

1. Queue probe on this host with the pinned XSH from the repo root:

   ```sh
   /Users/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565/xsh dev/n5/bench/relay_queue_probe.xsh .
   ```

   Pass criteria: `queue_limit_bytes=1048576`; every probe reports `rejections=0 backpressure=0`; `unpaced-2000` reports `forwarded_frames=2000` and receiver `received=2000`; `paced-b1-2ms-2000` stays 2000/2000.

2. Matched-MTU bench and receipts. Full refresh:

   ```sh
   sh dev/n5/bench/run.sh
   ```

   Matched stage only for a quick comparison (rewrites the summary with only that stage):

   ```sh
   sh dev/n5/bench/run.sh --only matched-mtu
   ```

   The matched stage calls `tests/netns/tailscale_bench_host.sh` with `XNET_REMEASURE_XNET=1`, `XNET_TSNET_MTU=1420`, `XNET_RELAY_PROBE=1`, and `XNET_EXPLORATORY=1`. It refreshes `dev/bench/receipts/n3-derp-tailscale-mtu-matched.{md,json}`, `dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt`, and `dev/bench/receipts/n5-native-performance.{json,md}`.

   Pass criteria: xnet sink `received=2000 requested=2000`, xnet sink Mbps at least 95% of the DERP sink Mbps in the same run (DERP was 170.44 Mbps; the full-delivery xnet value should be about the offered 163 Mbps), and xnet relay RTT p50 below the prior 360.7 µs. The receipt stays `qualification_claim=false` and records the stack and loopback caveats.

3. xnet relay bench only, if the matched run is not needed:

   ```sh
   sh tests/netns/run-n3.sh n3-bench
   ```

   Refreshes `tests/netns/receipts/n3-bench.{txt,json,md}` and `dev/bench/receipts/n3-bench.{md,json}`. Pass criteria: socket sink received 2000/2000 at about the offered 163 Mbps with the relay log summary showing `backpressure=0`.

4. Adapter selftest phase 10:

   ```sh
   sh dev/native/adapter-selftest.sh
   ```

   Refreshes `dev/native/receipts/adapter-selftest.txt`. Pass criteria: phase 10 passes `queue_reject_both_bound`, `queue_reject_injected`, `queue_reject_single_connect`, `queue_reject_no_relay_error`, `queue_reject_drop_counted`, and `queue_reject_packets_resume_without_reconnect`, with `adapter_selftest_linux=PASS`.

Unit and check commands for the lane:

```sh
/Users/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565/xsht check .
/Users/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565/xsht test tests/relay
```

## Doc changes for the coordinator

`docs/acceptance.md` (N5-E-BENCH-001 refresh note and relay finding), `docs/n5-n6-plan.md` (section 4b item 3 bound and findings), `docs/n5-implementation.md` (relay sink-gap finding line), `docs/threat-model.md` if the bounded queue size is cited, `dev/n5/bench/README.md` (hypothesis section and probe numbers), and `dev/n5/closure/direct-throughput.sh` (relay queue context line) still describe the old 262144 B bound and one-chunk drain. `dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt` and the receipts listed in Re-measure are refreshed by the bench runs, not edited by hand.

## Second bottleneck: relay quota configuration in the n3 harness

The uncontended matched-MTU receipt `dev/bench/receipts/n3-derp-tailscale-mtu-matched.md` shows the xnet sink stopping mid-blast:

- `xnet-relay-goodput: blast 1200B x2000 one-way: blast sent=2000 bytes=2400000 elapsed_ms=116 offered_mbps=165.246423858678`
- `xnet-relay-sink: sink received=842 requested=2000 bytes=1010400 elapsed_ms=74 mbps=108.26169371476794`

`dev/bench/receipts/n3-bench.md` has the same signature at `sink received=847 requested=2000 bytes=1016400 elapsed_ms=81 mbps=99.46645772251684` against `blast ... elapsed_ms=116 offered_mbps=164.81283558243194`, and the caveated diagnostic receipt `dev/n5/bench/receipts/contended-diagnostic-20261228/n3-derp-tailscale-mtu-matched.md` has `sink received=842 ... elapsed_ms=75` against `elapsed_ms=113 offered_mbps=168.747384909911`. The receipts record no relay summary or adapter-state lines (the n3-bench section now records them; see below).

The queue probe in the same matched receipt forwards all 2000 frames (`forwarded_frames=2000 forwarded_bytes=2432000 rejections=0 backpressure=0`, sender `elapsed_ms=48`, receiver `received=2000 ... elapsed_ms=196`). That probe sets `quota_capacity=100000000` and `quota_per_second=100000000`, while `tests/netns/n3.sh` `write_relay_config` gave the bench relay `quota_capacity: 1000000` and `quota_per_second: 1000000` (a 1 MB bucket refilling at 1 MB/s). The probe did not exercise the bench quota; the end-to-end bench did.

Arithmetic from the receipt lines:

- The adapter sends the outer WireGuard datagram as the Send payload: 1200 B inner UDP payload + 20 B IPv4 + 8 B UDP + 32 B WireGuard = 1260 B. `session.CHARGE_OVERHEAD` is 16 B, so each Send is charged 1276 B.
- 842 × 1276 = 1,074,392 B and 847 × 1276 = 1,080,772 B. With capacity 1,000,000 B and refill 1,000,000 B/s (1000 B/ms), frame N fits while N × 1276 <= 1,000,000 + elapsed_ms × 1000. 842 frames need 74.392 ms of refill and 843 need 75.668 ms; 847 need 80.772 ms and 848 need 82.048 ms. The three receipts' counts (842/842/847) and sink first-to-last spans (74/75/81 ms) land on that boundary within one frame and the span timestamp slack.
- The next Send returns `relay quota exceeded`. `server.xsh` answers a Send failure through `reject()`, which queues a Rejected frame and sets `closing = true`, so the relay closes the sender connection after flushing it. The adapter sees a bound `Rejected` as an advisory drop (after `c7fe68d`), then reads the close as `relay_error`, reconnects with the unchanged `state_dir/relay.grant`, and the relay refuses it with `relay grant was already used` because the nonce was consumed on bind. The remaining ~1150 frames of the blast are dropped at the sender adapter, which is why the sink's 5 s idle window receives nothing after the stall.

Local reproduction on macOS arm64 with the C `native/adapter`, `src/relay/relay.xsh`, and a scratch paced 2000 × 1200 B UDP blast, switching only the relay quota:

| Relay quota | Sink | Relay summary | Adapter alpha | Adapter beta |
| --- | --- | --- | --- | --- |
| 1000000 cap / 1000000 B/s (old n3) | 866/2000, elapsed_ms=44 | `accepted=7 binds=2 rejections=6 forwarded_frames=866 forwarded_bytes=1053056 backpressure=0` | `from_wg_pkts=1405 drops=596 relay_connects=1 relay_errors=6 relay_frames_tx=1411 relay_frames_rx=7` | `from_underlay_pkts=866 relay_frames_rx=867` |
| 100000000 cap / 100000000 B/s (new n3) | 2000/2000, elapsed_ms=121, 158.11 Mbps | `accepted=2 binds=2 rejections=0 forwarded_frames=2000 forwarded_bytes=2432000 backpressure=0` | `from_wg_pkts=2000 drops=0 relay_connects=1 relay_errors=0 relay_frames_tx=2001 relay_frames_rx=1` | `from_underlay_pkts=2000 relay_frames_rx=2001` |

The old-quota run ends with repeated `relay frame kind=Bind device=alpha result=Rejected reason=relay grant was already used`, and 866 × 1216 = 1,053,056 B charged (capacity plus 53,056 B of refill, the same quota boundary; the scratch blast uses 1200 B instead of WireGuard's 1260 B so its charge is 1216 B). With the quota raised, the adapter relay path itself delivered 2000/2000 with zero drops and one bind, so the adapter read/send path and the relay queue were not the stall.

## Relay server throughput after removing the quota cap

With the quota cap removed, a direct TLS benchmark of `src/relay/relay.xsh` (C sender and receiver speaking relay frames, 1200 B payload, 20,000 frames unpaced, macOS arm64, header logging off) exposed the next ceiling: ~130-143 Mbps sustained (70-77 µs/frame), below the 165 Mbps offered burst. The server read at most one TLS `recv` per tick; partial TLS reads yielded about 4 frames per tick, so the poll/list/clock housekeeping was paid thousands of times, and every forwarded Send was re-decoded and re-encoded as a fresh Deliver frame.

Changes:

- `src/relay/server.xsh`: a readable connection now reads in a nonblocking loop up to the existing 65536 B per-connection per-tick receive budget (the `MAX_RX_BYTES` bound still covers the leftover frame plus 65536 B). EOF or recv errors seen in that loop are recorded and applied after the tick's parse and drain, so a sender's last buffered frames still route and queued replies still flush before teardown. The Send path pushes directly with `queue.push` instead of `queue.fits` + `with_out`, one `touch` per connection per tick is hoisted out of the frame loop, and per-frame header log strings are only formatted when `log_headers` is true. Bounds, quota-before-routing (M4), backpressure drops, non-closing Rejected and the 64 KiB drain budget are unchanged.
- `src/contracts/wire.xsh`: `RelayFrame` carries the `envelope` bytes that `decode_relay` read. `encode_relay` builds one header and one concat; `decode_relay` reads header bytes without per-byte Result helpers and keeps the same error texts. New `relay_deliver_envelope(envelope)` turns an accepted Send envelope into its Deliver envelope by rewriting the kind byte (the relay kinds share one layout).
- `src/relay/session.xsh`: `forward` returns routing/quota state only; `Forwarded` no longer carries `deliver`. `src/relay/engine.xsh` `send` builds the Deliver envelope with `wire.relay_deliver_envelope(frame.envelope)` instead of re-encoding the payload. API changes: `wire.RelayFrame` gained `envelope`, `session.Forwarded` lost `deliver`, `wire.relay_deliver_envelope` is new.
- `tests/netns/n3.sh`: the relay config used by every n3 section now sets `quota_capacity: 100000000` and `quota_per_second: 100000000`, matching the queue probe. `n3-bench` now also records the bench adapter states and, after stopping the relay cleanly, its summary line in the section log and markdown receipt as `xnet-relay-adapter-alpha`, `xnet-relay-adapter-beta` and `xnet-relay-summary`.
- Tests: `tests/relay/tls_relay.xsh` `tls_relay_paced_bench_burst_delivers_under_bench_quota` runs 2000 × 1200 B paced 20 per 1 ms through the relay with the bench quota and expects 2000/2000 with rejections=0 and backpressure=0; `tests/contracts/wire.xsh` `relay_deliver_envelope_matches_encoded_deliver` covers the envelope rewrite; `tests/relay/session.xsh` follows the `Forwarded` change. `dev/n6/native-compile/closure.json` is regenerated for the changed source file sizes.

Local measurements after the changes (macOS arm64, direct TLS server benchmark unless noted):

| Workload | Before | After |
| --- | --- | --- |
| 20,000 × 1200 B unpaced, header logging off | ~130-143 Mbps (70-77 µs/frame) | 222-224 Mbps (858-867 ms, 3 runs) |
| 2,000 × 1200 B paced 20 per 1 ms (191.8 Mbps offered), header logging on | - | 2,000/2,000 in 100 ms, sink 191.79 Mbps, `rejections=0 backpressure=0` |
| queue probe local `unpaced-2000` receiver | 196 ms on the committed Linux receipt | 2000/2000 in 121 ms locally |
| adapter relay end-to-end 2000 × 1200 B, bench quota | 866/2000 (old quota, 44 ms) | 2000/2000 (121 ms, 158.11 Mbps), drops=0, relay_errors=0 |

**Saturation note (owner review `82dd243e`, 2026-12-29):** the threadripper
`n3-bench` comparison that followed this fix (XSH 169.40 vs C 172.20 Mbps =
98.4% of C, 98.6% of DERP, matched-MTU 98.5%/96.99% of DERP) was measured with
the interpreted `net_bench` probe paced at ~170 Mbps offered, so it is a
matched-offered-rate comparison at the probe ceiling, not saturation. The
compiled-generator re-measurement (`dev/n6/goodput/receipts/`,
[docs/n6-goodput.md](n6-goodput.md)) puts the saturation relay path at C
adapter 146.49 Mbps and XSH adapter 135.23 Mbps = 92.3% of C, both bounded by
the interpreted `src/relay/relay.xsh` server process (~54–58 s CPU/GiB
delivered, ≈15–17k frames/s at 1276 B/frame, rejections=0 backpressure=0);
the macOS 222–224 Mbps local figure above is a direct TLS server benchmark,
not a threadripper end-to-end number. Unpaced matched-MTU DERP saturation is
1892.83 Mbps median at 1.15% loss (compiled Go `tsudp`, separate session)
([n6-goodput.md](n6-goodput.md)).

## Re-measure for this fix

The coordinator commands are unchanged:

```sh
sh dev/n5/bench/run.sh --only matched-mtu
sh tests/netns/run-n3.sh n3-bench
```

Expect, in the refreshed receipts and section logs:

- `xnet-relay-sink: sink received=2000 requested=2000 ...` at about the offered rate (the offered 163-165 Mbps; DERP 170.5 Mbps, so 95% is about 162 Mbps).
- `xnet-relay-adapter-alpha` / `xnet-relay-adapter-beta` with `drops=0`, `relay_errors=0`, `relay_connects=1`, alpha `from_wg_pkts=2000` and beta `from_underlay_pkts=2000`; `xnet-relay-summary` with `rejections=0`, `backpressure=0` and `forwarded_frames=3000` (the 500-sample RTT echo's 1000 frames plus the 2000-frame blast; `forwarded_bytes` includes both).
- If the sink is still short, check which line moved: adapter `drops` with `relay_errors>0` means a fatal rejection/reconnect (quota, bind or transport); the relay summary's `rejections`/`backpressure` with a reception shortfall shows the relay-side limit; 2000 frames delivered with a low sink rate points at the server's per-frame rate.

`dev/native/adapter-selftest.sh` is unaffected: no adapter C code changed in this fix.
