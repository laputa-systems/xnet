# Partial qualification soak (`qualification-r3`) — stopped for the host

- **Run**: threadripper container `xnet-soak-qualification-r3-1798746421`, xnet
  `3ed976e` (#48; predates the #52 relay fix below), source `3ed976e`, image
  `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`,
  XSH pin `release-72cf45b24…`, started 2026-12-31T19:47:03Z, **stopped at
  2026-12-31T23:39:17Z** (docker kill, exit 137 from the stop, not a daemon
  failure) when the principal took the threadripper host ("I need that host
  for other stuff"), after **3 h 52 m** of the 4 h qualification profile.
- **State: partial / not a qualification PASS.** `duration_s=0` (the 4 h gate
  was not reached) and 1 of 117 executed events failed. The rendered receipt
  (`n6-daemon-soak.txt`, `--partial`) says `N6_SOAK FAIL duration_s=0
  events=117 failures=1 pss_final_kb=11696 rss_max_kb=39996 fd_max=9
  cpu_ms_per_s_mean=20`. The passing 4 h receipt remains the pre-#37 one
  (`dev/n6/soak/receipts/n6-daemon-soak.txt`, 14,403 s, 115 events, 0
  failures); the fixed-candidate smoke is
  `dev/n6/soak/receipts/nat-lifecycle-smoke/` (3,609 s, 104 events, 0
  failures, 26 fresh NAT identities).
- **Events**: 117 executed (idx 1..117): suspend_resume 29 ok, nat_rebind 30
  (29 ok, 1 failed), controller_outage 29 ok, relay_failure 29 ok — 116 ok,
  1 failed. NAT identities ran through `mapping=k30`. 904 samples.
- **Failure (root cause found and fixed after this run):** idx 34
  `nat_rebind` at 2026-12-31T20:56:48Z — `stage=fallback mapping=k9
  reason=timeout-nat-fallback`, recovery 45,460 ms (the 45 s relay fallback
  wait timed out; bound for the event is 120,000 ms but the fallback stage
  waits 45 s). The daemons had switched to relay quickly
  (`path=relay amode=relay sync=ok` in samples around t=4179 s) but the relay
  data path stayed unusable for the whole window (`a_relay=degraded`,
  echo=0), then the harness repaired baseline and events 35–117 were ok.
  This is the same signature as `qualification-r2-partial` idx 95 (k24,
  46,330 ms). Root cause (fixed in PR #52, `48864c2`, after this run): the
  relay closed the **sender's** connection on any Send failure, so a Send
  arriving before the peer had bound (`destination has no relay binding`,
  common right after a rebind fallback) tore down the sender's binding; the
  adapter then reconnected with its single-use relay grant
  (`relay grant was already used`) while the daemon's 3-tick relay-unhealthy
  restarts killed freshly bound adapters before their `relay_connects` growth
  was sampled — churn until the 45 s fallback timeout. The conntrack-flush
  hypothesis was refuted experimentally. Fix: typed `RouteError` +
  destination-unavailable Sends answered with the non-closing `notify()`
  (sender binding survives), and both adapters dump state immediately on
  `relay_fail`/`BindAck`.
- **Residual (not addressed by #52):** no relay→client keepalive; a silently
  dead half-open connection can hold its device binding until the relay's
  `idle_timeout_ms` (default 120 s).
- **Files**: `n6-daemon-soak.txt` (renderer `--partial` of `raw/`),
  `n6-daemon-soak-run.txt` (in-container log snapshot up to the stop),
  `raw/meta.txt`, `raw/events.jsonl`, `raw/samples.jsonl`.
- **Follow-up**: a clean 4 h qualification re-run (r4) on the fixed tree
  (`48864c2` or later) once threadripper is available again; the 45 s
  fallback bound is unchanged.
