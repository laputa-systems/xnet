# N6 relay performance and recovery

Status: relay queue/backpressure fix implemented and verified locally (macOS arm64, pinned XSH `34d13701b43f9850420efc98e68b0f87bec74565`). Threadripper matched-MTU bench and queue probe refresh are pending the coordinator's quiet window.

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
