# Partial qualification soak (`qualification-r2-partial`) — lifted by the owner

- **Run**: threadripper container `xnet-soak-qualification-r2-1798660226`, xnet
  `4c9c390` (PR #37 NAT candidate lifecycle + #38/#39/#40 are docs/tools only
  for the daemon), source `4c9c390`, image
  `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`,
  XSH pin `release-72cf45b24…`, started 2026-12-30T19:50:44Z, **stopped by the
  owner's instruction ("lift the 4h soak") at 2026-12-30T23:26:33Z** (docker
  kill, exit 137 from the stop, not a daemon failure) after **3 h 36 m** of
  the 4 h qualification profile.
- **State: partial / not a qualification PASS.** `duration_s=0` (the 4 h gate
  was not reached) and 2 of 106 executed events failed; the rendered receipt
  (`n6-daemon-soak.txt`, `--partial`) says `N6_SOAK FAIL duration_s=0
  events=106 failures=2 pss_final_kb=9024 rss_max_kb=40424 fd_max=9
  cpu_ms_per_s_mean=22`. It is evidence for the fixed candidate, not a gate
  result. The passing 4 h receipt remains the pre-#37 one
  (`dev/n6/soak/receipts/n6-daemon-soak.txt`, 14,403 s, 115 events, 0
  failures); the fixed-candidate smoke is
  `dev/n6/soak/receipts/nat-lifecycle-smoke/` (3,609 s, 104 events, 0
  failures, 26 fresh NAT identities).
- **Events**: 106 executed (idx 1..106): suspend_resume 27 (0 failed),
  nat_rebind 27 (1 failed), controller_outage 26 (0 failed), relay_failure 26
  (1 failed); 104 ok, 2 failed. `nat_rebind` identities ran through
  `mapping=k27` (past the old 12-identity cap and the 16-candidate limit).
  Last event idx 106 nat_rebind ok (13,660 ms; k27). 838 samples.
- **Failures to investigate (not fixed here):**
  1. **idx 95 `nat_rebind` at 23:02:04Z** — `stage=fallback mapping=k24
     reason=timeout-nat-fallback`, recovery 46,330 ms (bound 120,000 ms but
     the 45 s relay fallback wait timed out and the baseline was repaired
     before continuing; next event idx 96 recovered 3,130 ms). Occurred
     while host load was high (threadripper loadavg ~29 at 23:13Z, other
     fleet jobs); cause not isolated — could be load or a slow fallback after
     a fresh identity.
  2. **idx 101 `relay_failure` at 23:13:59Z** — `relay_recovery_ms=90020`,
     `direct_recovery_ms=60380` (bound 90,000 / 60,000 ms). **Operator
     error during wind-down cleanup**: at 23:14Z the staging directory
     `.work/tmp/n6-soak/repo` on threadripper was deleted while the container
     was running, so the container's `/xnet` bind became an empty unlinked
     directory and the relay restart could not find
     `/xnet/src/relay/relay.xsh` until `/xnet` was restored (a freshly
     recreated `4c9c390` tree bind-mounted over `/xnet` inside the
     container). Events idx 102–106 after the restore were ok. The run log
     `n6-daemon-soak-run.txt` is a snapshot recovered from the deleted file's
     open fd up to the idx 101 repair; the complete record is
     `raw/events.jsonl`.
- **Files**: `n6-daemon-soak.txt` (renderer `--partial` of `raw/`),
  `n6-daemon-soak-run.txt` (snapshot), `raw/meta.txt`,
  `raw/events.jsonl`, `raw/samples.jsonl`.
- **Follow-up**: re-run the 4 h qualification profile cleanly on the fixed
  candidate when a host window allows (`xsh dev/n6/soak/run-host.xsh --detach
  --label qualification-r3 --local-tools .work/tools/release-72cf45b24…`), and
  investigate the idx 95 fallback timeout.

## Event 95 recovery trace

Event 95 started 11,480 seconds after the recorded start. The 45-second
fallback deadline was at 11,525 seconds. Both daemon PIDs stayed alive and
their ticks advanced. The counters below combine both peers.

| Elapsed seconds | Adapter restarts | Adapter exits | Relay degraded events | Running adapters | Echo |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 11484 | 326 | 0 | 340 | 2 | 0 |
| 11501 | 334 | 0 | 347 | 0 | 0 |
| 11517 | 339 | 0 | 352 | 0 | 0 |
| 11534 | 340 | 0 | 354 | 1 | 0 |
| 11550 | 340 | 0 | 354 | 2 | 1 |

The daemons scheduled 13 adapter restarts in the 33 seconds between the
first and third samples. At `4c9c390`, `src/node/daemon.xsh` emits
`kind=adapter-restart` after stopping an unhealthy relay adapter and
scheduling a retry. Both peers reported relay ready at 11501 and 11517,
but neither had a running adapter. The fallback check in
`tests/netns/n3.sh` also requires running adapters and a successful echo.

The same combination of ready relay status and two absent adapters occurs
at 716 and 732 seconds during the successful relay failure event 6.
The trace establishes repeated retries during event 95. It cannot tell
which underlying relay error triggered them or whether a particular
backoff change would have prevented the timeout.

Reproduce from this directory with the original samples.

```sh
jaq -c 'select((.t >= 11484 and .t <= 11550) or (.t >= 700 and .t <= 748)) |
  [.t,.ev_arestart,.ev_aexit,.ev_rdegraded,.a_arun,.b_arun,.echo,.a_relay,.b_relay]' raw/samples.jsonl
```
