# Qualification soak `qualification-r4` — clean 4 h PASS on the fixed tree

- **Run**: threadripper container `xnet-soak-qualification-r4-1798814961`, xnet
  `7154e6e` (main: XSH M3 pin `release-9dd90cb10…`; includes #52 relay
  fix `48864c2`), image
  `sha256:8f5354a1ac476589bbb64be54735da2b5bd7e3cfa2146472cd610bbc958117c6`
  (rebuilt from the staged `tests/netns/Dockerfile`), XSH `xsh 0.0.1
  (9dd90cb10…)` (x86_64 sha256 `e5aba37f…`), started
  2027-01-01T14:49:46Z, finished 2027-01-01T18:50:10Z after 14,424 s
  (host loadavg 19.35 → 6.50; the host was shared with other lanes).
- **Result: PASS.** `N6_SOAK PASS duration_s=14424 events=122 failures=0
  pss_final_kb=10284 rss_max_kb=39224 fd_max=9 cpu_ms_per_s_mean=25`.
  122 executed events: 30 suspend_resume, 31 nat_rebind, 31
  controller_outage, 30 relay_failure — all ok, 0 failed, 0 baseline
  failures, clean stop ok, state perms ok, key hashes stable across the run.
  Per-kind recovery p50/p95/max: controller_outage 16,600 / 30,070 / 30,570 ms
  (bound 90,000), nat_rebind 9,260 / 12,790 / 24,600 ms (bound 120,000,
  45 s fallback bound unchanged), relay_failure 4,220 / 10,310 / 11,650 ms
  (bound 90,000), suspend_resume 3,110 / 4,130 / 7,840 ms (bound 90,000).
  Memory pss_peak 20,564 kB (bound 65,536), adapter_pss_peak 4,404 kB,
  rss_max 39,224 kB, fds 9, threads 4. 936 samples. `mapping=k1..k31`
  (fresh NAT identity per rebind).
- **Residual (unchanged, documented in `docs/n6-relay.md`)**: no
  relay→client keepalive; a silently dead half-open connection can hold its
  device binding until the relay `idle_timeout_ms` (default 120 s). The relay
  and adapter hybrid binaries built at this tree are recorded in
  `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-7154e6e.txt`.
- **Context**: r2-partial (lifted at 3 h 36 m, 2 failed) and r3 (stopped for
  the host at 3 h 52 m, 1 failed: the NAT fallback timeout fixed in #52) are
  the earlier attempts; the pre-#37 passing 4 h receipt is
  `dev/n6/soak/receipts/n6-daemon-soak.txt` (14,403 s, 115 events, 0
  failures). r4 is the first clean 4 h qualification on the fixed tree.
- **Files**: `n6-daemon-soak.txt` (renderer), `n6-daemon-soak-run.txt`
  (in-container log), `raw/meta.txt`, `raw/events.jsonl`,
  `raw/samples.jsonl`.
