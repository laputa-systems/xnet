# N6-E-UNIT-001 — long-running unified-daemon reliability soak

Real-time soak and chaos qualification for `src/node/daemon.xsh` (case
`N6-E-UNIT-001`, lane E). One continuous run exercises repeated NAT rebinding,
controller outage/recovery, relay failure/restart and suspend/resume while
sampling daemon status, path state, echo reachability, memory, CPU, file
descriptors, threads, state-dir size and event-log counters.

This harness is separate from the N5 virtual-clock model soak
(`tests/model/soak.xsh`, `dev/n5/soak/run.sh`); the model soak remains
supporting evidence and is not part of the case's real-time duration gate.

## Case gate

`conformance/cases.json` `N6-E-UNIT-001` is `passing` only with a committed
real-time receipt whose `gate-profile` is `qualification` and whose
`duration_s` is at least the gate, with at least 30 chaos events, every chaos
kind exercised (at least two events per kind), zero failed events, every event
recovery inside its bound, bounded memory/CPU/fd verdicts, stable enrollment
key material and a clean daemon stop.

- Minimum continuous real-time duration: **14400 s (4 hours)**.
- Minimum chaos events: **30** (all four kinds, at least 2 each).
- The committed receipt states its actual measured duration and the minimum
  gate; PASS is tied to that recorded run. Longer multi-day runs reuse the
  same harness with `--duration 86400` (or more) and a new receipt; a longer
  run updates the case evidence but does not change the minimum gate.
- Time is real wall/monotonic time inside the container; no fast-clock or
  simulated time contributes to a qualification receipt. The default schedule
  places one event every 60–120 s with a deterministic seed (default
  `20261229`), fault durations 15–45 s for controller outages and 10–30 s for
  relay failures and suspend/resume.

## Rig

The container runs `tests/netns/n3.sh n3-soak` as root under
`--privileged --network none` in the pinned image (`xnet-netns:alpine3.25-n3`).
`n3_soak` builds `router_topology`:

- `a` 10.80.0.2 and `b` 10.81.0.2 behind `router` (10.99.1.11 on the hub),
  `svc` 10.99.1.3 hosting the TLS controller (8443) and TLS relay (443).
- Fixed NAT in `router` maps each peer's adapter UDP port `52840` and probe UDP
  port `52900` to deterministic external endpoints (`10.99.1.11:<port>`) and
  reverse DNs them; controller/relay traffic is masqueraded onto the hub.
- Two peers `alpha` and `beta` run `src/node/daemon.xsh` as the only node
  orchestrator with the default 500 ms tick and default C adapter
  (`adapter_mode` absent/`c`), `path_probe_bind` on 52900,
  `path_probe_interval_ms` 1000, `sync_interval_ms` omitted (effective default
  5000 ms for the 600000 ms lease), explicit `path_candidates` and
  `path_direct_peers`, and `path_fallback_mode: "relay"`. `underlay_peers` is
  empty so adapters are planned with relay flags plus the daemon-managed
  `--path-file`, which the daemon flips between `mode=direct peer=...` and
  `mode=relay`.
- Enrollment uses a 600000 ms (10 minute) lease so controller outages up to
  45 s never expire the map; controller renew bumps the generation roughly
  every 5 minutes and the daemon applies those snapshots through the soak,
  which also checks `sync=ok` and generation continuity.

NAT rebinding assigns a **fresh external identity** at every event: identity
`k` maps alpha's adapter/probe UDP ports to `31540+4k` / `32540+4k` and beta's
to `31640+4k` / `32640+4k` behind `10.99.1.11`, so the peer-visible source
address:port changes to endpoints never seen before. The NAT mapping is
rewritten with conntrack flush. Endpoint advertisement arrives as an agent
config reload (the controller does not advertise peer endpoints yet, recorded
in `docs/n6-daemon.md` gaps).

Every `nat_rebind` event gets a fresh identity (recorded in `raw/meta.txt` as
`nat_identities=fresh-per-rebind`). The daemon keeps each peer's probe targets
typed by source (configured, advertised, learned) with per-target answer
recency, prunes learned targets that have not answered within its staleness
horizon and evicts the stalest learned target at the 16-entry
`MAX_CANDIDATES` cap, so fresh identities stay discoverable for the whole run
without a harness identity cap; the policy is described in
`docs/n6-daemon.md`.
Cycling two identities was the first approach but proved dishonest: once the
daemon has learned both probe endpoints, a rebind no longer forces relay
fallback (a learned endpoint answers probes while the adapter's configured
direct peer is stale), so the harness uses fresh identities instead.

## Chaos kinds and bounds

Each event is one line in `raw/events.jsonl` with `idx`, `kind`,
`started_utc`, `fault_ms`, `recovery_ms`, `bound_ms`, `bounds_ok`, `outcome`,
`detail`. Recovery is measured on the harness monotonic clock from the fault
end/advertisement action to the verified healthy state (both daemon statuses
and a real UDP echo `alpha -> beta -> alpha` over the mesh).

| Kind | Fault | Verified recovery | Bound |
| --- | --- | --- | --- |
| `nat_rebind` | Rewrite router NAT to a fresh external identity and flush UDP conntrack; both peers see new source ports | Both daemons fall back to relay (`path=relay`, `relay=ready`, echo ok); then the new endpoints are written to both agent configs, reload files touched, and both daemons re-learn direct (`path=direct`, echo ok) after advertisement | fallback ≤ 45 s, relearn ≤ 90 s, total ≤ 120 s |
| `controller_outage` | Stop controller 15–45 s; daemons must keep forwarding on the direct path (`state=running`, `active=1`, path stays direct, echo succeeds every ~3 s during the outage) | Controller restarted; both daemons report `sync=ok` with generation delta 0–2 (each peer's lease renew bumps the registry generation once) and echo ok | ≤ 90 s |
| `relay_failure` | Enter forced-relay via router forward drop of direct UDP between a and b (wait relay healthy within 30 s), stop relay 10–30 s, confirm echo fails mid-outage | Relay restarted; both daemons report `path=relay`/`relay=ready`, adapter reconnects and echo ok; then unblock direct UDP and verify both return `path=direct` with echo ok | relay ≤ 90 s, direct ≤ 60 s |
| `suspend_resume` | SIGSTOP alpha daemon and its adapter for 10–30 s (beta stays running) | SIGCONT; both daemons return `path=direct`, `sync=ok`, `relay=ready`, alpha ticks advanced beyond the pre-suspend tick count, and echo ok | ≤ 90 s |

The wall-time bounds are 4–6× the daemon's nominal timer worst case (relay: 3 unhealthy ticks 1.5 s + adapter respawn backoff ≤ 10 s + adapter reconnect backoff ≤ 2 s + sync ≤ 5 s; controller: sync backoff cap 30 s; suspend: next tick; NAT: 3 probe rounds ~3 s + 5 s sync + 2 answered probes): they tolerate shared-host scheduler stretching with the interpreted XSH tick loop (measured cadence 0.6–1.3 ticks/s under host loadavg 30–55 versus 2/s nominal) while still failing a daemon that hangs or requires manual recovery. Receipts record `host-loadavg` and per-event `recovery_ms` so actuals are visible next to the bounds. The relay-failure event also records `relay_recovery_ms` (restart to relay ready) and `direct_recovery_ms` (unblock to direct).

Before every event the harness checks baseline health (both daemons direct,
`sync=ok`, relay ready, controller and relay processes alive, echo ok) and
repairs the rig if needed (clear force-relay table, restart controller/relay,
re-advertise the current NAT identity and reload) up to 45 s. A baseline
failure that cannot be repaired aborts the run and is recorded as a failed
`baseline` event.

## Health sampling and bounded verdicts

A background sampler writes `raw/samples.jsonl` every 15 s by default (10–30 s
range supported). Per sample:

- echo UDP round trip `alpha -> beta -> alpha` (`echo` 1/0);
- per peer: daemon and adapter PSS/RSS from `/proc/<pid>/smaps_rollup`, fd
  count, thread count, schedstat CPU delta (ms/s), daemon status fields
  (`state`, `generation`, `ticks`, `path`, `sync` outcome/generation, `relay`
  state, adapter running/mode), state-dir size (`du -sk`), config/state mode
  (600/700), and a key-material fingerprint (`control_seed` + `wg_private_key`
  lines of each agent config) to prove keys are not rewritten;
- event-log counters from both daemon logs: total `daemon-event` lines, lines
  with `outcome=error`, answered probes, `adapter-exit`, `adapter-restart`,
  `relay degraded`/`recovered`, `rotate` events and `path` events.

`dev/n6/soak/run.xsh render` evaluates the gates and writes the receipt:

| Verdict | Gate |
| --- | --- |
| `duration` | `duration_s >= gate_duration_s` (14400 s for qualification) |
| `events` | executed events ≥ 30 |
| `kinds` | each of `nat_rebind`, `controller_outage`, `relay_failure`, `suspend_resume` ≥ 2 |
| `recovery` | zero failed events and every event within its bound |
| `baseline` | no abort and no baseline failures |
| `daemon-alive` | both daemons alive in every sample and clean stop at end |
| `final-health` | final sample echo ok, both `state=running`, `path=direct`, `sync=ok`, `relay=ready`, adapters running |
| `memory-pss` | daemon PSS peak ≤ 65536 kB, adapter PSS peak ≤ 32768 kB, RSS max ≤ 131072 kB |
| `memory-creep` | last-window mean daemon PSS minus first-window mean ≤ max(+10%, +2048 kB) per peer; window is 3600 s for runs ≥ 2 h, else duration/3; the first window starts after a warmup skip (120 s for runs ≥ 20 min, else duration/10) so the startup ramp is excluded (the PSS peak bound covers startup) |
| `fd` | max fd across daemon and adapter processes ≤ 128 |
| `threads` | max threads ≤ 128 |
| `cpu` | mean summed daemon+adapter CPU ≤ 100 ms/s of wall time |
| `enrollment` | key-material fingerprints unchanged for both peers, config/state modes correct, zero `rotate` events |
| `complete` | `finished=1` from a clean harness completion |

Bounds can be overridden for exploratory runs through
`XNET_SOAK_MAX_DAEMON_PSS_KB`, `XNET_SOAK_MAX_ADAPTER_PSS_KB`,
`XNET_SOAK_MAX_RSS_KB`, `XNET_SOAK_FD_MAX_BOUND`,
`XNET_SOAK_THREADS_MAX_BOUND`, `XNET_SOAK_CPU_MEAN_BOUND_MS_PER_S`; committed
qualification receipts use the defaults above.

The receipt `dev/n6/soak/receipts/n6-daemon-soak.txt` records date, host,
kernel, image id, xnet commit, source commit, XSH version/digest, seed,
runtime config, duration and gate, event counts by kind, per-kind recovery
p50/p95/max, every event detail, failures, memory/CPU/fd/thread series
summary, event-log counters, enrollment state, verdicts and the final line:

```text
N6_SOAK PASS|FAIL duration_s=... events=... failures=... pss_final_kb=... rss_max_kb=... fd_max=... cpu_ms_per_s_mean=...
```

Receipts kept for the daemon lifecycle fix (#37): `receipts/nat-lifecycle-smoke/`
(smoke PASS 3,609 s, 104 events, 0 failures, 26 fresh NAT identities) and
`receipts/qualification-r2-partial/` — a qualification attempt lifted by the
owner at 3 h 36 m (106 events, 2 failed: idx 95 NAT fallback timeout k24,
idx 101 relay failure caused by staging cleanup mid-run); see its `NOTES.md`.
`receipts/qualification-r3/` — a qualification attempt on `3ed976e` stopped
at 3 h 52 m for the host (117 events, 1 failed: idx 34 NAT fallback timeout
k9, the same signature as r2 idx 95), root cause fixed in PR #52 (`48864c2`);
see its `NOTES.md`. `receipts/qualification-r4/` — the clean 4 h
qualification on the fixed tree (`7154e6e`, XSH M3 pin): **PASS** (`N6_SOAK
PASS duration_s=14424 events=122 failures=0 pss_final_kb=10284
rss_max_kb=39224 fd_max=9 cpu_ms_per_s_mean=25`); see its `NOTES.md`.

## Commands

Pinned tools: `.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb/{xsh,xsht}`
(xsh SHA-256 `f3a93bb7…` x86_64 Linux, `d022ec7b…` xsht verified on
threadripper). Image: `xnet-netns:alpine3.25-n3`. Run from the repository root
with the pinned host `xsh`:

```sh
D=.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb

# smoke profile: 600 s, 10-18 s event gaps, gate-profile=smoke, receipts under
# dev/n6/soak/receipts/smoke/ (harness validation, not the qualification gate)
"$D/xsh" dev/n6/soak/run-host.xsh --smoke

# qualification soak in the foreground (4 h)
"$D/xsh" dev/n6/soak/run-host.xsh --duration 14400

# qualification soak detached on threadripper (recommended for multi-hour runs)
"$D/xsh" dev/n6/soak/run-host.xsh --duration 14400 --detach
# prints container=<name>, stage, receipts destination and resume commands

# monitor and collect (raw files appear under the remote stage /out/raw live)
"$D/xsh" dev/n6/soak/run-host.xsh --status --name <name>
"$D/xsh" dev/n6/soak/run-host.xsh --collect --name <name> --label <label> --remove

# longer multi-day soak (gate remains the 4 h minimum; receipt records 48 h)
"$D/xsh" dev/n6/soak/run-host.xsh --duration 172800 --detach --label soak-48h \
  --dest dev/n6/soak/receipts/soak-48h

# re-render a collected or interrupted raw directory
"$D/xsh" dev/n6/soak/run.xsh render --raw <dest>/raw --out <dest>/n6-daemon-soak.txt [--partial]
```

Each launch reserves `.work/tmp/n6-soak/<name>/repo` and `out` on the host.
A reused directory fails preparation. Keep both directories intact until
collection finishes. For a custom `--stage` repeat that path on status and
collection. Use the printed resume commands to preserve the receipt destination.
Stage and receipt paths accept ASCII letters, digits, spaces and `_./+@-`. Prefix a leading dash with `./`.
For older runs specify the original shared stage explicitly. Collection without
a name requires an explicit stage. Removal refuses a running container.

`--partial` renders a killed/unfinished run as FAIL from the raw files
collected so far; `--collect` copies `/out` (`n6-daemon-soak.txt`,
`n6-daemon-soak-run.txt`, `raw/meta.txt`, `raw/events.jsonl`,
`raw/samples.jsonl`) into the local destination and renders locally with
`--partial` when the in-container receipt is absent. `--collect` after a
completed run copies the in-container receipt produced with the pinned `/xsh`.

Environment passed into the container when running: `XNET_SOAK_GATE_PROFILE`
(`qualification` or `smoke`), `XNET_SOAK_DURATION_S`,
`XNET_SOAK_EVENT_INTERVAL_MIN_S`, `XNET_SOAK_EVENT_INTERVAL_MAX_S`,
`XNET_SOAK_SAMPLE_INTERVAL_S`, `XNET_SOAK_SEED`. The soak section can also be
run directly in the container: `sh /xnet/tests/netns/n3.sh n3-soak` with
`XNET_RECEIPT_DIR=/out`. `n3-soak` is not in the default section list of
`tests/netns/run-n3.sh` or `tests/netns/n3.sh`.

## Raw raw receipt layout

Under each receipt directory:

- `n6-daemon-soak.txt` — rendered receipt and final `N6_SOAK` line.
- `n6-daemon-soak-run.txt` — section harness log (setup, every event result,
  summary, renderer exit).
- `raw/meta.txt` — key=value run metadata and gate/bound settings.
- `raw/events.jsonl` — one chaos event per line.
- `raw/samples.jsonl` — one health sample per line.

## What this does not cover

- WAN/internet traversal and public STUN/rendezvous; the NAT is a local
  nftables router in the `--network none` container.
- Multi-relay failover and peer endpoint advertisement in the controller.
- The 5 MiB idle-memory gate of `N6-F-UNIT-004`: the soak bounds memory growth
  and peak PSS but does not relax or meet the 5 MiB target (interpreted XSH
  runtime floor, routed to `N6-B-UNIT-002`).
- Clock steps/NTP or host-level suspend beyond SIGSTOP/SIGCONT of one peer's
  daemon and adapter; macOS dataplane.
