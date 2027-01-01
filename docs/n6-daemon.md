# Continuous node daemon (`src/node/daemon.xsh`)

Status: implementation merged on main `f20a5cd`/`f77f32a`; case `N6-F-UNIT-004` is **`implemented` (not passing)** as recorded in `conformance/cases.json` (2026-12-29) — netns and installed-VM receipts are in place, while the idle-memory gate (PSS 22–27 MB interpreted vs 5 MiB) remains pending; the daemon soak/stats gate is covered by the real-time soak harness (`n3-soak`, case `N6-E-UNIT-001` **passing**, see [Long-running reliability soak](#long-running-reliability-soak-n6-e-unit-001): 14403 s, 115 chaos events, 0 failures, bounded memory/CPU/fd) — `N6-F-UNIT-004` stays `implemented` on the idle-memory gate alone. Unit/integration tests pass with the pinned XSH pair (11 tests in `tests/node/daemon.xsh`); the `n3-daemon` netns section passed in the pinned container on threadripper with the default 500 ms tick: **8 PASS / 0 FAIL** (`tests/netns/receipts/n3-daemon.txt`, refreshed at `717e3d5`: answered probes `rtt_ms_max` 24 ms alpha / 1 ms beta, daemon sync + adapter spawn + in-process direct upgrade, UDP/TCP over the direct path with zero relay traffic, direct-drop fallback to relay, **relay restart recovery through daemon sync + adapter reconnect without re-enrollment**, direct-path recovery after the drop is removed, online key rotation via reload keeping traffic flowing (generation 2 -> 3), clean stop-file exit stopping every supervised adapter).

## What it is

`src/node/daemon.xsh` is one long-running process per device. It replaces the short-lived orchestration that previously required `agent.xsh sync`, a detached adapter spawn, a per-peer `path/agent.xsh` process, relay grant refreshes and restart loops in harness scripts. It uses the enrolled `AgentConfig` from `--agent PATH` (`--config PATH` is accepted as an alias) as its single configuration, shares agent operations with `src/node/agent.xsh` through `src/node/agentlib.xsh`, and keeps all durable state under the existing `state_dir` layout so existing fixtures keep working.

It subsumes:

- periodic controller sync with generation/continuity handling, stale-generation retry, payload application (policy, DNS zone/split, routes) and exponential backoff;
- online key rotation when due (`rotate_before_ms`) or requested through the reload file (`rotate`);
- relay grant maintenance: every sync writes `relay.json` + `relay.grant`; relay failure is detected from adapter counters, an early re-sync refreshes the grant, and an unhealthy adapter is recreated with backoff; reconnect after a relay restart does not require re-enrollment;
- in-process authenticated probe-v2 path discovery/upgrade/fallback and atomic `state_dir/path-<peer>.conf` writes for every peer (no per-peer path agent process);
- adapter supervision: one `xnet-adapter` per desired peer with the same token shape as `apply.adapter_tokens` plus `--path-file`, readiness wait, crash restart with backoff, stale stop, `adapters.json` records and relay counter health;
- stats/health: `daemon.status.json` under `state_dir`, one `daemon device=...` summary line per tick and structured `daemon-event kind=...` log lines without secrets;
- graceful stop via stop file or INT/TERM (stops supervised adapters unless `--keep-adapters`) and config reload/rotation via reload file.

It does not replace the operator CLIs: `src/node/agent.xsh` (enroll/sync/rotate/status), `src/node/node.xsh` (N1 static up/down/status), `src/path/agent.xsh` (standalone path CLI/tests), the controller and the relay service remain available. `src/node/agent.xsh` and `src/node/node.xsh` keep their existing arguments and outputs; `agent.xsh` now delegates its shared work to `agentlib.xsh`.

## CLI

```text
xsh src/node/daemon.xsh --agent PATH [--config PATH]
  [--stop-file PATH] [--reload-file PATH] [--once] [--max-ticks N]
  [--tick-ms N] [--keep-adapters]
```

- `--agent PATH` / `--config PATH`: the `AgentConfig` JSON (same file enrollment writes). `--config` is an alias; if both are given they must name the same path.
- `--stop-file PATH`: when the path exists (or INT/TERM is captured) the daemon finishes the current tick, stops its supervised adapters unless `--keep-adapters`, closes the probe socket, writes the final status and exits 0. Signal handling is cooperative at tick boundaries; bounded network waits are at most one controller/adapter operation. `--help` prints this behavior.
- `--reload-file PATH`: on existence the file is read bounded and removed. Content `rotate` (trimmed) reloads the config and runs one online rotation before syncing; any other content reloads the config only. Reload failures are logged and the running config is kept.
- `--once`: runs exactly one tick, then exits like a clean stop. It is a diagnostic; with a live map it may spawn adapters for that tick and stops them on exit unless `--keep-adapters`.
- `--max-ticks N`: stop after N ticks (`0`, the default, is unlimited). `--once` wins over `--max-ticks`.
- `--tick-ms N`: event-loop tick length (default 500 ms; `n3-daemon` runs with the default).
- `--keep-adapters`: leave adapter processes running on clean exit.
- `--help`: print usage to stderr and exit 0.

Exit codes: 0 on clean stop/`--once` tick completion even when controller sync failed (the failure is logged and reflected in status); 1 when `state_dir` cannot be prepared; 2 on usage or config validation errors.

## Configuration

`AgentConfig` keeps all existing fields unchanged. These optional fields were added (absent fields are `null` and keep old JSON valid):

| Field | Default | Meaning |
| --- | --- | --- |
| `sync_interval_ms` | `clamp(lease_ms/4, 1000, 5000)` | controller sync cadence |
| `path_probe_bind` | none (probing disabled) | local `host:port` UDP socket bound in the device namespace for probe-v2 (port `0` picks a free port; must not equal `listen_port`) |
| `path_probe_interval_ms` | `1000` | probe round interval and wait window (1..600000 ms) |
| `path_candidates` | `{}` | map peer device -> list of IPv4 `host:port` probe endpoints (max 16 per peer) |
| `path_direct_peers` | `{}` | map peer device -> adapter underlay `host:port` written as `peer=` when a direct path is authorized; falls back to `underlay_peers[peer]` |
| `path_fallback_mode` | `relay` when a relay record exists, else `none` | path-file directive when the machine authorizes no direct path |
| `rotate_before_ms` | `0` (disabled) | rotate online when the persisted map/self lease expires within this horizon |
| `stun_server` | none | IPv4 `host:port` STUN service queried over the probe socket; needs `path_probe_bind` |
| `adapter_mode` | none (`c`) | adapter implementation: absent/`c` spawns `adapter_binary` (native `xnet-adapter`); `xsh` spawns `src/adapter/loop.xsh` under the daemon's own XSH runtime with the same plan tokens (`docs/n6-adapter.md`) |

`contracts.node.validate_agent` validates the optional fields (canonical IPv4 candidate endpoints, bounded lists, interval and horizon ranges, fallback mode enum, non-conflicting probe port). `agent.xsh enroll`/`rotate` preserve these fields when rewriting the config.

## Tick loop

Each tick is bounded by the configured timeouts of the calls it makes (controller connect/TLS/IO timeouts in `control.client`, adapter readiness at most 2 s, probe socket waits bounded by the tick length and 64 datagrams per tick). Order inside one tick:

1. Drain captured INT/TERM signals and check the stop file; consume the reload file if present; reload the config if the file existed.
2. Ensure the probe socket matches `path_probe_bind` (bind or close; failed binds retry after 5 s and log once per attempt).
3. Load `map.bin`, `relay.json` and `routes.json` from `state_dir`, refresh generation/peer counters and lease state.
4. Rotation: if reload requested `rotate` or (`rotate_before_ms` is due and the rotation backoff timer is due), call `agentlib.rotate_config` (new control seed + WireGuard key, controller `Rotate`, atomic config/map rewrite), reload the config/map and force a sync this tick. Rotation failures back off 1 s doubling to 30 s.
5. Sync when the sync timer is due: `agentlib.sync_dataplane(..., path_files={}, manage_adapters=false)` runs the same fetch/acquire/stale-retry/prepare_payloads/prepare_relay/reconcile flow as `agent.xsh sync` except adapter reconciliation is left to the daemon supervisor. Success reschedules at the effective sync interval and logs `kind=sync outcome=ok|expired`; failure schedules 1 s doubling to 30 s and logs `kind=sync outcome=error`. After a sync the daemon reloads the persisted map/relay/routes.
6. Prepare path runtimes for configured peers and active map peers (configured candidates + `peer.endpoints` advertised in the map; direct-peer override; fallback mode reflecting relay availability; relay_ready/relay_lost transitions) and write `path-<peer>.conf` atomically mode 0600 only when the directive changed.
7. Plan desired peers from the live map (`apply.desired_peers`), routes, underlay peers and relay availability; expired leases authorize no peers.
8. Adapter supervision (below).
9. Path probing (below).
10. Optional STUN observation over the probe socket (400 ms wait, refresh 60 s, retry backoff 1 s..30 s); the observed local endpoint is recorded in `stun_observed`.
11. Build peer/adapter summaries, print `daemon device=<name> generation=<G> peers=<N> active=<M> relay=<state> path=<direct|relay|none>` and write `daemon.status.json`.
12. Wait `tick_ms` unless stopping. When the probe socket is bound, the wait is a `recv_from` on that socket for the remaining tick time, handling and timestamping arriving probe datagrams immediately (bounded at 64 per tick) so answers are processed at receipt instead of at the next tick; without a probe socket it sleeps `tick_ms`.

### Sync and rotation

- The controller connection is a fresh TLS session per operation pinned to `AgentConfig.controller` (CA digest, server name, endpoint). `has_generation` is the persisted map generation; a `Stale` refusal retries once with generation 0. Map updates apply through `contracts.control.apply` with continuity verification; a map that cannot bridge continuity returns the controller's re-enrollment error, which is logged and backed off — re-enrollment remains an explicit operator action (`agent.xsh enroll` after revoke).
- Expired leases converge to empty desired peers; the daemon stops adapters and the next sync reconciles WireGuard peers/routes/firewall with empty plans, matching `agent.xsh sync lease-expired` behavior.
- Relay offer preparation writes `relay.json` and `relay.grant` atomically; absent offers or expired leases clear both files, so adapters are rescheduled without relay flags when the map no longer authorizes relay.

### Adapter supervision

- Plans come from `agentlib.adapter_plans(config, desired, relay_record, path_files)`: exact token list from `apply.adapter_tokens`, plus `--path-file <state_dir>/path-<peer>.conf` for peers whose path file the daemon manages. Relay-mode peers get the frozen relay flags and grant-file path.
- `agentlib.plan_adapter_action(plans, running)` is a pure decision: keep one matching running adapter per plan, stop stale/duplicate processes, start missing plans. The daemon scans `lib.adapter_processes(state_dir)` each tick.
- Spawned adapters use `process.command_argv(..., detach: true, new_session: true, ignore_hup: true)` with stdout/stderr appended to `adapter-<peer>.log`; readiness waits for the state file (`lib.wait_adapter_ready`).
- A running adapter that disappears is an unexpected exit: its failure count increments and it is respawned with exponential backoff 200 ms doubling to 10 s. Readiness or spawn failures back off the same way. Token changes (path file added/removed, relay address/name changed, relay flags appear) stop the old process and start a new one through the same plan.
- Relay health comes from the adapter state file counters `relay_connects`/`relay_errors`. The daemon sends SIGHUP to relay adapters after each reconcile so counters are dumped on the next tick; adapters also dump immediately on relay `BindAck` and relay failure, so a bind or error is visible to the health step within a tick. `daemonlib.relay_health_step` tracks transitions: error growth marks `relay=degraded` (logged, forces an early sync so the grant file is refreshed), a new connection with no new errors clears backoff even on the first sample after a restart (later clean reconnects log `outcome=recovered`), a simultaneous error takes precedence, and three consecutive unhealthy ticks schedule an adapter restart with backoff that escalates across repeated relay-unhealthy respawns (`daemonlib.relay_restart_delay` / `RelayTrack.restarts`, cleared on a healthy relay observation). `daemonlib.relay_health_step_mode` masks the degraded transition while the adapter state reports `mode=direct`: a relay session that closes or expires behind a healthy direct path is still counted, but does not mark the relay degraded or respawn the adapter (which would interrupt direct forwarding for the respawn backoff); a relay-unhealthy respawn also uses the persisted relay-failure count instead of the reset-on-start failure count. Counter resets from a recreated adapter are treated as a fresh baseline.
- `adapters.json` (`xnet-agent-state-v1`) records the active plan tokens and pids exactly like `agent.xsh`; status counts `restarts` per peer.
- On clean exit all adapters whose `--state` is under `state_dir` are stopped (SIGTERM then SIGKILL after the bounded wait), their state files and `adapters.json` entries are cleared, unless `--keep-adapters`.

### Relay recovery

The controller issues a fresh single-use grant on every sync response, including up-to-date responses. The daemon writes it to `relay.grant` on every successful sync (1 s cadence in `n3-daemon`). The adapter re-reads that file on every relay reconnect, so a relay restart recovers by itself with the last valid grant; the adapter's own retry is 200 ms doubling to 2 s. If the daemon observes relay errors it forces an immediate sync (fresh grant) and, after three unhealthy ticks, stops and respawns the adapter after the backoff delay so the new process re-reads the grant file and establishes a clean session. No controller enrollment, key rotation or config change is involved. If the controller is also unreachable the adapter keeps retrying with the existing grant until it expires or the controller returns; the daemon's sync backoff is independent. Relay record changes (name/address/port/CA) alter the planned tokens and restart the adapter.

### Path discovery and upgrade

- A peer's path file is managed when `path_probe_bind` is set and the peer has configured candidates, advertised map `peer.endpoints`, or a `path_direct_peers` entry. The managed set is recomputed each tick.
- Per-peer probe targets are typed `CandidateTarget` entries: endpoint, source kind (`Configured` from `path_candidates`, `Advertised` from map `peer.endpoints`, `Learned` from answered probes) and `last_answered_ms`. Each tick `daemonlib.reconcile_candidates` reconciles them in priority order configured → advertised → learned, deduplicated and capped at 16, preserving answer recency across source changes; configured and advertised candidates always win slots and are never evicted for learned ones. Learned targets that have not answered within `daemonlib.candidate_stale_horizon_ms` (`CANDIDATE_STALE_MS` 60 s, or `PENDING_AGE_INTERVALS` probe rounds when that is longer) are dropped even before capacity pressure; at capacity a new learned target evicts the stalest learned one (oldest `last_answered_ms`, never-answered first, insertion-order tiebreak). Every authenticated answer refreshes the target's recency and re-learns an evicted endpoint with fresh recency (`daemonlib.learn_target`); `daemonlib.prune_candidates` applies the staleness horizon each probe tick. The path agent's `candidates` list is thus replaceable by daemon config or map advertisement; no separate path agent process is spawned.
- The daemon binds one UDP probe socket (`path_probe_bind`) per device and runs `contracts.path` through `path.machine` per peer: relay starts first when a relay record exists, two answered probes with RTT <= 300 ms upgrade to direct, an answered probe can update the endpoint, three consecutive failed rounds or 15 s of silence fall back to relay (or none), and only authenticated probe-v2 messages are used (`path.agentlib.signed_challenge`/`signed_answer` and `discovery.probe.verify_auth`). Challenges are answered with the observed UDP source; answers are accepted only with the peer's control key, matching nonce/payload and observed endpoint. Probe RTT is the monotonic send-to-receipt time: the send timestamp is taken when the challenge is sent and the receive timestamp when the answer datagram arrives during the tick's probe-socket wait (`daemonlib.probe_rtt_ms`), so it does not include the event-loop tick length.
- `path.agentlib.path_file_text_for` + `write_path_file` produce the atomic 0600 file: `mode=direct peer=<direct_peer>` when direct is authorized (using `path_direct_peers[peer]` or `underlay_peers[peer]`), `mode=relay` while relay is ready/fallback relay, otherwise `mode=none`. The file is written before the first adapter spawn for a peer and updated in place; adapters poll it every 200 ms.
- Daemon status derives each peer's path mode directly from the in-process machine, so there is no separate adapter-state refresh race for path status.
- `stun_server`, when configured, queries STUN over the probe socket and records the observed local public endpoint in `stun_observed`. There is currently no controller channel that publishes per-peer probe endpoints (`control.enroll` creates peers with `endpoints: []`); candidates therefore come from `path_candidates`, any future controller-advertised `peer.endpoints`, and endpoints learned from answered probes. This is recorded as a gap below.

## State files (under `state_dir`, mode 0700 directory, 0600 files)

Existing agent files keep their names and formats: `map.bin`, `relay.json`, `relay.grant`, `routes.json`, `routes.state`, `policy.json`, `zone.json`, `split.json`, `sync.error`, `adapters.json` (`xnet-agent-state-v1`), `adapter-<peer>.state`, `adapter-<peer>.log`.

Daemon-specific files:

- `daemon.status.json`: schema `xnet-daemon-status-v1`, written atomically every tick and at stop:

```json
{
  "schema": "xnet-daemon-status-v1",
  "state": "running",
  "pid": 1234,
  "ticks": 7,
  "started_ms": 1798467450000,
  "updated_ms": 1798467453500,
  "device": "alpha",
  "interface": "wg0",
  "generation": 4,
  "peers": 1,
  "active": 1,
  "live": true,
  "sync": {
    "outcome": "ok",
    "generation": 4,
    "peers": 1,
    "active": 1,
    "last_attempt_ms": 1798467453100,
    "last_ok_ms": 1798467453100,
    "failures": 0,
    "backoff_ms": 0,
    "next_due_ms": 1798467454100,
    "error": null
  },
  "relay": {
    "state": "ready",
    "name": "relay-a",
    "address": "10.99.1.3",
    "port": 443,
    "connects": 1,
    "errors": 0
  },
  "path": "direct",
  "stun_observed": "10.99.1.1:32540",
  "peers_list": [
    {
      "device": "beta",
      "active": true,
      "mode": "relay",
      "path": "direct",
      "path_endpoint": "10.99.1.2:52840",
      "adapter_pid": 1301,
      "adapter_running": true,
      "probe_answers": 2,
      "probe_failures": 0,
      "candidates": ["10.99.1.2:52900"]
    }
  ],
  "adapters": [
    {
      "device": "beta",
      "pid": 1301,
      "running": true,
      "mode": "direct",
      "relay_connects": 1,
      "relay_errors": 0,
      "restarts": 0
    }
  ]
}
```

`sync.outcome` is `pending`, `ok`, `expired` or `error`. `relay.state` is `none`, `ready` or `degraded`. Top-level `path` aggregates peer paths: `direct` if any peer is direct, else `relay` if any is relay, else `none`. `state` is `running` or `stopped`. No secret material (keys, seeds, grants) is written to the status file or logs.

- `path-<peer>.conf`: adapter path directive for that peer, written with `path.agentlib.write_path_file` (exclusive temp sibling, chmod 0600, fsync, rename).

## Structured logs

Standard output carries one event per line (`daemon-event kind=...`) and one summary line per tick:

```text
daemon-event kind=start device=alpha pid=1234 state_dir=/run/xnet/agent tick_ms=500
daemon-event kind=sync tick=1 outcome=ok generation=2 peers=1 active=1 live=true relay=available
daemon-event kind=path tick=1 peer=beta mode=direct file=mode=direct peer=10.99.1.2:52840
daemon-event kind=probe tick=2 peer=beta outcome=answered rtt_ms=3 source=10.99.1.2:52900
daemon-event kind=adapter-start tick=1 peer=beta pid=1301 transport=relay restarts=0
daemon-event kind=relay tick=5 outcome=degraded peer=beta connects=1 errors=1
daemon-event kind=relay tick=9 outcome=recovered peer=beta connects=2 errors=1
daemon-event kind=rotate tick=20 outcome=ok reason=reload device=alpha
daemon-event kind=reload tick=20 action=rotate
daemon-event kind=stop tick=31 reason=stop-file
daemon-event kind=exit tick=31 adapters_stopped=1 keep_adapters=false
daemon device=alpha generation=4 peers=1 active=1 relay=ready path=direct
```

Event kinds: `start`, `sync`, `map`, `routes-state`, `relay-state`, `plan`, `socket`, `reload`, `rotate`, `path`, `probe`, `adapter-plan`, `adapter-scan`, `adapter-start`, `adapter-exit`, `adapter-stop`, `adapter-restart`, `adapter-error`, `adapter-state`, `adapters-state`, `relay` (`degraded`/`recovered`), `stun`, `status`, `signal`, `stop`, `exit`. Errors are described with the bounded `agentlib.describe_error` form.

## Supervision unit example (systemd / Laputa)

The daemon is a foreground process and expects its manager to restart it. State directories are created/tightened to 0700 and all state files are written 0600; run as a dedicated unprivileged user where the kernel WireGuard/netlink operations are granted (the N1/N2 path needs the privileges the existing node CLIs need).

```ini
[Unit]
Description=xnet node daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xnet
Group=xnet
# Must match AgentConfig.state_dir; created mode 0700.
StateDirectory=xnet-daemon
StateDirectoryMode=0700
RuntimeDirectory=xnet-daemon
RuntimeDirectoryMode=0700
UMask=0077
ExecStart=/usr/local/bin/xsh /opt/xnet/src/node/daemon.xsh \
  --agent /etc/xnet/agent.json \
  --stop-file /run/xnet-daemon/daemon.stop \
  --reload-file /run/xnet-daemon/daemon.reload
Restart=always
RestartSec=2
# The daemon stops its supervised adapters on clean SIGTERM exit.
KillSignal=SIGTERM
TimeoutStopSec=10

[Install]
WantedBy=multi-user.target
```

For Laputa Desktop units use the same semantics: `ExecStart=xsh src/node/daemon.xsh --agent <state_dir>/agent.json --stop-file <run>/daemon.stop --reload-file <run>/daemon.reload`, `Restart=always`, private state dir mode 0700, and file mode 0600 for config/state. `Send a reload file containing rotate` (or `touch` for config reload only) for online key rotation without restarting the process; `touch` the stop file for a graceful stop. `--keep-adapters` is available for handoff restarts where adapters must keep forwarding across a daemon restart.

## Netns qualification section

`tests/netns/n3.sh` now includes `n3-daemon` (in the default section list of `tests/netns/n3.sh` and `tests/netns/run-n3.sh`; documented in `tests/netns/README.md`). Run it inside the pinned container via the driver:

```sh
sh tests/netns/run-n3.sh n3-daemon
```

or directly in the container (`sh /xnet/tests/netns/n3.sh n3-daemon`). It uses the hub topology (`a` 10.99.1.1, `b` 10.99.1.2, `svc` 10.99.1.3), the existing `n3_setup_services`/`n3_enroll_pair` helpers with additive daemon fields in the `AgentConfig` JSON, and starts `src/node/daemon.xsh --agent ... --stop-file ... --reload-file ...` (default 500 ms tick) in both peer namespaces as the only node orchestrator. It verifies:

1. daemon controller sync, in-process probe upgrade to direct with logged answered-probe `rtt_ms <= 300` under the default 500 ms tick, adapters started with `--path-file`, `daemon.status.json` shape/permissions (mode 0600, schema, running, path direct, adapter running, no secret fields);
2. direct mesh UDP/TCP echo and captures (`udp port 52840` present on both peer eth0s, zero TLS 443 on `svc`), using `wait_pcap_count` so traffic is captured before ending tcpdump;
3. nftables drop of all UDP between a and b: in-process probe failures fall back to relay, path files/adapters switch to relay, mesh UDP/TCP continues;
4. relay stop/restart while relay is the active path: daemon logs `relay outcome=degraded`, relay restarts, adapter reconnects (same process with `relay_connects` increase or recreated adapter with a fresh connect) with daemon-refreshed grant, status returns `relay=ready path=relay`, mesh UDP/TCP continues without re-enrollment;
5. removing the nftables drop: probes recover direct, path files/adapters return to direct, mesh UDP/TCP works;
6. writing `rotate` to the reload file: daemon logs `rotate outcome=ok reason=reload`, config file digest changes, generation advances, both peers converge direct and mesh UDP/TCP continues;
7. touching both stop files: daemons log clean exit with `adapters_stopped=1`, `daemon.status.json` is `stopped` with empty adapters, `adapters.json` is empty, no adapter process or adapter state file remains in either namespace.

Receipt: `n3-daemon.txt` in `XNET_RECEIPT_DIR` (copied to `tests/netns/receipts/` by the driver). This lane did not run the container; `sh -n` and shellcheck were used locally.

## Flake findings: symmetric-NAT / session-discovery capture timing

The recorded soak residual for `n3-discovery-migration` was a first-run failure at `a-udp52840=0` while the immediate rerun and later iterations showed `a-udp52840=12`. Investigation of the path-agent and harness sequence:

- No cryptographic or probe-protocol nondeterminism was found: `path.agentlib.run_agent` signs in process, accepts only authenticated probe-v2 messages, and `contracts.path` transitions are deterministic.
- Two timing races in the harness/path-agent arrangement explain a zero direct-packet count while the echo still succeeds:
  1. **Path downgrade after `wait_adapter_mode`**: the path agent runs at a 200 ms probe interval and `contracts.path.DOWNGRADE_FAILURES = 3`; under heavy host load three missed rounds (about 0.6 s) flip the path file back to `mode=relay` after `wait_adapter_mode a direct` has returned. If that happens before/around the capture, alpha sends through the relay (TLS 443 to `svc`), so `a-udp52840=0` while the echo still passes. Beta's adapter can still forward alpha's direct/reply datagrams in relay mode, hiding the path change from the echo result.
  2. **Capture window synchronization**: `capture_begin` waits only for tcpdump's `listening on` line and `capture_end` sleeps a fixed 0.5 s before killing tcpdump; there was no assertion that the pcap actually contained a matching packet before ending the capture. A slow attach or pcap write race can therefore produce a valid but empty-of-52840 capture.
- Mitigations applied in `tests/netns/n3.sh`:
  - `n3-discovery-migration` path agents use a 400 ms probe interval (1.2 s downgrade tolerance instead of 0.6 s), re-check both path files and both adapter modes to direct right before the captured echo, and call `wait_pcap_count` (polling `tcpdump -r` on the live `-U` pcap) for `udp port 52840` on both peer eth0 captures before `capture_end`. The same `wait_pcap_count` guard is used in `n3-daemon`.
  - The daemon's path upgrade/fallback is deterministic from one process: path files are written atomically before adapter spawn, path status is read from the in-process machine (no SIGHUP/state-file snapshot race), and the daemon's status file is atomically replaced each tick. Probe failures still use the frozen contract hysteresis (3 failed rounds, 15 s silence), and path downgrade is logged as a `kind=path` event so a receipt shows exactly when it happened.

This analysis is based on code reading and the recorded receipts; the container flake was not reproduced locally on macOS. The residual risk is recorded here and the `n3-daemon` section is the deterministic replacement path for the same scenario.

## Long-running reliability soak (`N6-E-UNIT-001`)

Owner review `424d8b74` (2026-12-29): the remaining xnet-local priority is
long-running daemon qualification under repeated NAT changes, controller
outages, relay failures and suspend/resume; reliability over days matters more
than another feature. The real-time soak harness lives in `dev/n6/soak/`
(README with commands, bounds and receipt fields) and as the additive
`n3-soak` section in `tests/netns/n3.sh` (not in the default section lists).
It is separate from the N5 virtual-clock model soak.

Rig: pinned container `xnet-netns:alpine3.25-n3` on threadripper,
`--privileged --network none`, `router_topology` with a fixed NAT in `router`
(adapter/probe UDP ports `52840`/`52900` mapped to deterministic external
`10.99.1.11:<port>` endpoints, controller 8443 and relay 443 masqueraded).
Both peers run `src/node/daemon.xsh` as the only node orchestrator with the
default 500 ms tick, the default C adapter, explicit `path_candidates` /
`path_direct_peers` plus `path_fallback_mode: "relay"`, and a 600000 ms lease
so outages never expire the map (renew bumps the generation about every
5 minutes and the soak verifies generation continuity).

Chaos events (precomputed schedule, deterministic seed, default one event
every 60–120 s, fault durations 15–45 s controller and 10–30 s relay/suspend):

- `nat_rebind`: rewrite the router NAT to a fresh external identity (ports
  `31540+4k`/`32540+4k` for alpha and `31640+4k`/`32640+4k` for beta) and
  flush UDP conntrack; expect relay fallback (probes fail 3 rounds), then the
  new endpoints are written to both agent configs and reload files touched,
  and both daemons re-learn direct. Bounds: fallback ≤ 45 s, relearn ≤ 90 s,
  total ≤ 120 s.
- `controller_outage`: stop controller 15–45 s; both daemons must keep `state=running`, `active=1`, `path=direct` and deliver UDP echo every ~3 s
  during the outage; after restart `sync=ok` with generation delta 0–2.
  Bound ≤ 90 s.
- `relay_failure`: drop direct UDP between a and b in the router forward chain
  (forced-relay entry ≤ 30 s), stop relay 10–30 s, confirm echo fails mid
  outage, restart relay and wait for both daemons `path=relay`/`relay=ready`/
  `sync=ok` with echo ok (bound ≤ 90 s), then remove the drop and verify direct
  recovery (bound ≤ 60 s).
- `suspend_resume`: SIGSTOP alpha's daemon and adapter 10–30 s while beta
  stays running; after SIGCONT both daemons return `path=direct`, `sync=ok`,
  `relay=ready`, alpha's tick counter advances and echo works. Bound ≤ 90 s.

Before every event the harness verifies baseline health (direct, `sync=ok`,
relay ready, controller and relay processes alive, echo ok) and repairs the
rig (≤ 45 s) if needed. Bounds are 4–6× the nominal daemon timer worst case so
shared-host scheduler stretch of the interpreted tick loop (0.6–1.3 ticks/s
under loadavg 30–55 versus 2/s nominal) does not fail a healthy daemon; a
daemon that hangs or needs manual recovery still exceeds them.

A background sampler every 10–30 s records echo reachability, daemon status
fields (`state`, `generation`, `ticks`, `path`, `sync` outcome/generation,
`relay` state, adapter running/mode), daemon and adapter PSS/RSS from
`/proc/<pid>/smaps_rollup`, fd and thread counts, schedstat CPU deltas,
state-dir size, config/state modes, key-material fingerprints and event-log
counters. `dev/n6/soak/run.xsh render` evaluates the gates and writes the
receipt with the final `N6_SOAK PASS|FAIL duration_s=... events=... failures=... pss_final_kb=... rss_max_kb=... fd_max=... cpu_ms_per_s_mean=...`
line. Memory/fd/CPU verdicts: daemon PSS peak ≤ 65536 kB, adapter PSS peak
≤ 32768 kB, RSS max ≤ 131072 kB, last-window mean PSS minus first-window mean
≤ max(+10%, +2048 kB) per peer, fd max ≤ 128, threads max ≤ 128, mean summed
daemon+adapter CPU ≤ 100 ms/s, zero rotation events, key fingerprints
unchanged, clean stop.

Smoke result (`gate-profile=smoke`, `dev/n6/soak/receipts/smoke/`, xnet
`09eed63`, seed `20261229`, host loadavg start `9.79` end `5.95`, 900 s
requested): `N6_SOAK PASS duration_s=904 events=20 failures=0` (5 per kind)
`pss_final_kb=14879 pss_peak_kb=23175 rss_max_kb=37668 adapter_pss_peak_kb=5132 fd_max=9 threads_max=4 cpu_ms_per_s_mean=18`.
Recovery p50/p95/max ms: controller outage 12850/28510/28510, NAT rebind
8740/10980/10980, relay failure 12370/53260/53260 (direct recovery
3.1–4.9 s), suspend/resume 2610/4680/4680. 86 samples, echo failures only
during injected faults, daemons alive in every sample, `daemon-event` total
1697 with 0 fatal (54 `outcome=error` lines are expected sync failures during
controller outages), 195 adapter restarts and 196 `relay degraded` events
(see churn finding below), 4 relay recovered, 0 rotation, 64 path events;
enrollment fingerprints unchanged; config 600 / state 700; clean stop. A
second post-fix smoke (`dev/n6/soak/receipts/smoke-fix/`, xnet `5ebec4a`,
426 s, 11 events, host loadavg 56.34 → 12.04) passed with every event `ok`
and `hold_ok=1`.

Qualification result (`qualification` profile, receipt
`dev/n6/soak/receipts/n6-daemon-soak.txt`, xnet `5ebec4a`, container
`xnet-soak-soak-1798560232` on threadripper, image `sha256:63eaa956`, kernel
7.3.9, seed `20261229`, 14400 s requested, host loadavg 11.74 → 50.91,
`dev/n6/soak/receipts/qualification-failed-run{1,2}/` keep the two failed
attempts): **`N6_SOAK PASS duration_s=14403 events=115 failures=0 pss_final_kb=9160 rss_max_kb=38256 fd_max=9 cpu_ms_per_s_mean=26`**.
115 events: nat_rebind 12, controller_outage 29, relay_failure 45,
suspend_resume 29, none failed. Recovery p50/p95/max ms (bounds): controller
outage 13710/29520/30580 (90000), NAT rebind 10010/20000/20000 (120000;
fallback ≤ 45 s, relearn ≤ 90 s), relay failure 6260/13110/25540 (90000;
direct recovery ≤ 60 s), suspend/resume 3130/5850/8980 (90000). 927 samples,
daemons alive every sample, echo failures only during injected faults;
daemon PSS peak 22754 kB (bound 65536), final 9160/9148 kB, adapter PSS peak
5268 kB (bound 32768), RSS max 38256 kB (bound 131072), PSS creep alpha
12444 → 9341 kB (−3103) and beta 12542 → 9366 kB (−3176) against
max(+10%, +2048 kB); fd max 9, threads max 4, CPU mean 26 ms/s peak 52
(bound 100); event log 22218 lines (301 `outcome=error`, expected during
controller outages), 14810 answered probes, 474 adapter restarts, 499 relay
degraded, 137 relay recovered, 0 rotation, 342 path events; enrollment key
fingerprints unchanged, config 600 / state 700, clean stop (adapters
stopped, `daemon.status.json` stopped). The daemon reached generation 96 by
lease renewals through the run with `sync=ok` throughout.

Qualification gate: one continuous real-time soak of at least 14400 s (4 h)
with at least 30 events (≥ 2 per kind) on the `qualification` profile,
written to `dev/n6/soak/receipts/n6-daemon-soak.txt`. Longer multi-day runs
reuse the same harness (`--duration 86400` or more) and record their own
receipt; PASS is tied to the recorded duration.

Harness findings recorded:

- **Fresh NAT identities are required for an honest rebind event.** Two-identity
  cycling (A/B) was tried first: once the daemon has learned both probe
  endpoints it keeps answering probes from the newly active one while the
  adapter still uses the stale configured `path_direct_peers` endpoint, so
  path stays `direct` and never falls back. The harness now assigns a fresh
  identity per event.
- **Probe target accumulation without eviction (fixed 2026-12-30)**: after 15
  learned targets the 16-entry `MAX_CANDIDATES` list was full, so the harness
  scheduled at most 12 `nat_rebind` identities and substituted
  `relay_failure` past the cap. Fixed with typed candidate sources and answer
  recency, staleness pruning and stalest-learned eviction (see "Path discovery
  and upgrade"); the harness now schedules a fresh identity for every
  `nat_rebind` (`nat_identities=fresh-per-rebind`). Smoke receipt
  `dev/n6/soak/receipts/nat-lifecycle-smoke/n6-daemon-soak.txt` (xnet `728ee37`,
  3609 s, loadavg 25.21 → 9.55) ran 26 `nat_rebind` events with fresh identities
  `mapping=k1..k26` past the 16-candidate cap, all recovering within bounds
  (`N6_SOAK PASS duration_s=3609 events=104 failures=0 pss_final_kb=11160
  rss_max_kb=38444 fd_max=9 cpu_ms_per_s_mean=18`; NAT recovery p50/p95/max
  9020/14120/14820 ms vs 120 s); a full 4 h qualification re-run on the fixed
  lifecycle is the follow-up. Partial qualification attempt on the fixed candidate (`dev/n6/soak/receipts/qualification-r2-partial/`, xnet `4c9c390`, container `xnet-soak-qualification-r2-1798660226`, started 19:50:44Z, lifted by the owner at 23:26:33Z after 3 h 36 m; `--partial` render: `N6_SOAK FAIL duration_s=0 events=106 failures=2 pss_final_kb=9024 rss_max_kb=40424 fd_max=9 cpu_ms_per_s_mean=22`): 106 events (27 suspend_resume, 27 nat_rebind, 26 controller_outage, 26 relay_failure; nat identities `k1..k27`), 104 ok, 2 failed — idx 95 `nat_rebind` at 23:02:04Z `stage=fallback mapping=k24 reason=timeout-nat-fallback` (recovery 46,330 ms, fallback wait 45 s timed out; cause not isolated, host load high) and idx 101 `relay_failure` at 23:13:59Z `relay_recovery_ms=90020 direct_recovery_ms=60380` against 90,000/60,000 ms bounds caused by operator wind-down cleanup deleting the threadripper staging repo while the container ran (`/xnet` restored mid-run; events 102–106 ok). Not a qualification PASS; a clean 4 h re-run and the idx 95 timeout are the follow-up. The passing 4 h receipt above stays historical for the pre-#37 candidate.
  Qualification attempt `qualification-r3` on the fixed lifecycle (`dev/n6/soak/receipts/qualification-r3/`, xnet `3ed976e`, container `xnet-soak-qualification-r3-1798746421`, started 19:47:03Z, stopped at 23:39:17Z for the host after 3 h 52 m; `--partial` render: `N6_SOAK FAIL duration_s=0 events=117 failures=1 pss_final_kb=11696 rss_max_kb=39996 fd_max=9 cpu_ms_per_s_mean=20`): 117 events (29 suspend_resume, 30 nat_rebind, 29 controller_outage, 29 relay_failure; nat identities through `mapping=k30`), 116 ok, 1 failed — idx 34 `nat_rebind` at 20:56:48Z `stage=fallback mapping=k9 reason=timeout-nat-fallback` (recovery 45,460 ms; same signature as r2 idx 95). Root cause fixed in PR #52 (`48864c2`, see "NAT fallback timeout" in [n6-relay.md](n6-relay.md)): the relay closed the sender connection on a destination-unbound Send; destination-unavailable Sends now use the non-closing notification and both adapters dump state on `relay_fail`/`BindAck`. Residual: no relay-to-client keepalive, a half-open binding can hold a device until `idle_timeout_ms` (120 s). Not a qualification PASS. **`qualification-r4` on the fixed tree (`dev/n6/soak/receipts/qualification-r4/`, xnet `7154e6e` with the M3 pin, container `xnet-soak-qualification-r4-1798814961`, 2027-01-01T14:49:46Z to 18:50:10Z, 14,424 s, loadavg 19.35 → 6.50): PASS — `N6_SOAK PASS duration_s=14424 events=122 failures=0 pss_final_kb=10284 rss_max_kb=39224 fd_max=9 cpu_ms_per_s_mean=25`**; 122 events (30 suspend_resume, 31 nat_rebind, 31 controller_outage, 30 relay_failure), all ok; recovery p50/p95/max: controller_outage 16,600/30,070/30,570 ms, nat_rebind 9,260/12,790/24,600 ms, relay_failure 4,220/10,310/11,650 ms, suspend_resume 3,110/4,130/7,840 ms; pss_peak 20,564 kB, adapter_pss_peak 4,404 kB; residual unchanged (no relay-to-client keepalive, half-open binding up to `idle_timeout_ms` 120 s); the 45 s fallback bound is unchanged. This is the first clean 4 h qualification on the fixed lifecycle. The passing 4 h receipt above stays historical for the pre-#37 candidate.
- **Relay restart churn (fixed 2026-12-29)**: the 195 adapter restarts in the
  15-minute smoke came from relay-unhealthy restarts that reset `failures`
  after each successful adapter start, so the daemon respawned the adapter
  every ~3 ticks for the whole outage. The first qualification attempt (event
  `relay_failure` idx=11) then measured `relay_recovery_ms=90390` against the
  90 s bound: a respawned adapter could not finish TLS connect + Bind inside
  the 3-degraded-tick window under host load, so recovery depended on a lucky
  attempt. Fixed in `src/node/daemonlib.xsh` (`relay_restart_delay`, escalating
  `ADAPTER_BACKOFF_BASE_MS`..`ADAPTER_BACKOFF_MAX_MS` 200 ms → 10 s) and
  `src/node/daemon.xsh` (`AdapterRuntime.relay_failures` persists across
  adapter respawns and clears on a healthy relay observation or when the peer
  is no longer planned on relay; the relay-unhealthy restart uses it instead of
  the reset-on-start `failures` counter). Model test in `tests/node/daemon.xsh`.
  The failed attempt's raw data is kept in
  `dev/n6/soak/receipts/qualification-failed-run1/` (12 events, 1 failure).
- **Relay-session expiry stopped direct forwarding (fixed 2026-12-29)**: the
  second qualification attempt (xnet `0e32f63`, container
  `xnet-soak-soak-1798557679`) failed event `controller_outage` idx=12 with
  `hold_ok=0`: four consecutive echo attempts timed out while the daemon
  reported `path=direct` and probes answered. The cause was the adapter's idle
  relay session closing (binding expiry) during the controller outage: the
  error counter grew, the daemon marked relay degraded and after 3 ticks
  stopped and respawned the adapter, and the respawn backoff (10 s) left no
  adapter forwarding on the direct path. Fixed with
  `daemonlib.relay_health_step_mode` (relay degradation and respawn only while
  the adapter is in relay mode). Raw data:
  `dev/n6/soak/receipts/qualification-failed-run2/` (12 events, 1 failure).

## Gaps and follow-ups

- No controller endpoint advertisement yet (`control.enroll` sets `peer.endpoints = []`), so peer probe candidates must come from `AgentConfig.path_candidates` (as `n3-daemon` does) or a future map advertisement; STUN observes only the local mapped endpoint and is not published. Candidate learned from answered probes are local to the receiving peer.
- One relay offer per sync response; no multi-relay failover. Relay recovery depends on the controller being reachable to refresh the grant, though the adapter can reuse a still-valid grant file while the controller is down.
- Path machine state is not persisted across daemon restarts: a restarted daemon starts the peer machine in relay (or none) and rewrites the path file until probes re-answer (two rounds); traffic can briefly use relay. `--keep-adapters` keeps adapter processes but not their path decisions.
- Probe target lifecycle (fixed 2026-12-30, see "Path discovery and upgrade"): `PathRuntime.targets` holds typed `CandidateTarget` entries (endpoint, `CandidateSource`, `last_answered_ms`). `daemonlib.reconcile_candidates` orders and deduplicates configured → advertised → learned within `MAX_CANDIDATES = 16`, keeps configured and advertised entries in priority slots, drops learned entries that have not answered within `CANDIDATE_STALE_MS` (60 s, or `PENDING_AGE_INTERVALS` probe rounds if longer), and evicts the stalest learned entry at capacity. `daemonlib.learn_target` refreshes recency on every authenticated answer and re-learns an evicted endpoint with fresh recency, evicting the stalest learned entry and never configured/advertised ones. Model tests live in `tests/node/daemon.xsh`; the soak schedules a fresh NAT identity for every `nat_rebind` with no identity cap (`nat_identities=fresh-per-rebind`).
- Adapter health is polled from state files refreshed by SIGHUP each tick; there is no direct adapter socket control or version handshake. The relay backoff cap for respawns is 10 s, so recovery from a long relay outage can take up to that long after the relay returns.
- `--once` with a live map performs one full tick including adapter spawn and then stops adapters on clean exit; it is a diagnostic, not a convergence guarantee.
- Netns `n3-daemon` runs in the pinned container on threadripper via `sh tests/netns/run-n3.sh n3-daemon`; refreshed receipts record the `xnet-commit` and image id they qualified. `conformance/cases.json` and case closure stay with the coordinator.
- Relay queue/backpressure performance (section 4b item 3) and installed Laputa VM qualification (item 4) are not changed by this lane.
