# Rebuilt-artifact requalification under XSH pin release-07c42cdad (2027-01-02)

Requalification of the compiled relay and the hybrid-compiled XSH adapter rebuilt
with the native-lex compiler from XSH pin `release-07c42cdad` (main `f7f2393`).
Measurement-only; no acceptance gate is claimed (`N6-B-UNIT-006`). Numbers are
same-session paired against the interpreted XSH adapter and the C adapter
control; the host is shared (load1 recorded per stage).

## Inputs

- Host: threadripper, Linux 7.3.9-0-stable x86_64, image `xnet-netns:alpine3.25-n3`
  id `sha256:02080a6f67cefd37a41d6d60884484529161fe3dea4dc739a85e0c3715ce8e4d`;
  container `--network none`; host load1 6.8–18 during the stages (gate 8.0).
- Source: xnet `f7f2393` (main: XSH pin `release-07c42cdad…`, PR #62); XSH compiler
  `07c42cdad` (native-kit `bin/native-lex` sha `fe309e30…`), pinned runtime
  `xsh` `f3a93bb7…` 32,182,120 B / `xsht` `d022ec7b…` 48,603,752 B.
- Binaries (rebuilt in this window, receipt
  `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-f7f2393.txt`):
  - optimized hybrid relay `7cbf6f235a8ddbf6e5ce9d51c87e2a8480a460b1bea2b868d7387b22a5c37766` 65,870,944 B (119/131 functions, M3: 114/131);
  - optimized hybrid XSH adapter `0a721944c9da1bf9fe25bd07c63531b6dbd1227a70a23bf46b631c4aa4e3ab1f` 64,593,344 B (**73/77** functions, M3: 48/77);
  - C adapter (control) `829ad19a36b6373f7ee76095023fa7633cfdee0cf5f9dfff012b6c542448198c` 42,536 B;
  - goodput generator `f67350580c88c3c2ab51f4765049de07e93ed5d8ac2c796fb5327a7776bffcf5` 815,096 B.
- Workload: saturation = 4 flows × 1200 B × 2000 ms, 5 repeats, uncapped blast;
  sweep = 8 offered rates 50–250 Mbps × 5 repeats × 2000 ms; RTT = 64 B echo ×
  500 at 1 ms; CPU/GiB normalized to sink-delivered GiB.

## Results

### Saturation (5 repeats, median; range in parentheses)

| Set / stage | Adapter | Sink Mbps | RTT p50/p95 µs | Adapter CPU ms/GiB | Relay CPU ms/GiB | Container ms/GiB | load1 before→after |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `c-adapter/relay-c.json` | C (control) | **343.39** (336.5–354.0) | 217.8/352.2 | 3,181 | 22,132 | 110,492 | 7.77→10.36 |
| `c-adapter/relay-xsh.json` | interpreted XSH | 183.55 (177.6–190.2) | 535.4/1,816.4 | 78,735 | 39,719 | 284,550 | 6.80→8.49 |
| `compiled-xsh-adapter/relay-c.json` | C (control) | **383.73** (339.3–413.3) | 183.3/363.5 | 2,603 | 19,913 | 99,345 | 7.19→7.04 (uncontended) |
| `compiled-xsh-adapter/relay-xsh.json` | **compiled XSH** | **346.00** (341.1–385.8) | 374.8/1,579.7 | **41,370** | **21,699** | 148,721 | 7.04→9.20 |

- **Compiled XSH adapter vs interpreted (same optimized relay): 346.00 vs
  183.55 Mbps = +88.5% (1.885×)**; adapter CPU 41,370 vs 78,735 ms/GiB
  (−47.5%); relay CPU 21,699 vs 39,719 ms/GiB (−45.4%); container 148,721 vs
  284,550 ms/GiB; RTT p50 375 vs 535 µs (p95 1,580 vs 1,816 µs).
  Under the M3 compiler the paired numbers were 275.92 vs 203.49 Mbps (1.36×).
- Compiled XSH adapter vs the C control in its own set: 346.00 / 383.73 =
  **90.2%** of C at saturation. The C control differed between sets (343.39 vs
  383.73, +11.7%) — the first set ran at load1 7.77→10.36, the second 7.19→7.04;
  sub-15% differences are host noise.
- Only the second set's `relay-c` recorded `uncontended=true`.

### Sustainable sweep (offered 50–250 Mbps, 5 repeats, reduced=false)

| Path | Set | ≤1% loss sustained | ≤0.1% | 250 Mbps point | load1 before→after |
| --- | --- | --- | --- | --- | --- |
| `sweep-relay-c` | C control | **≥250 Mbps** (0.000% all points) | ≥250 | 0.000% | 7.08→13.29 |
| `sweep-relay-xsh` | interpreted XSH | 175 Mbps (0.406%); 200 → 1.379%; 250 → 14.027% | 150 Mbps (0.000%) | 14.027% loss | 7.60→11.03 |
| `sweep-relay-c` | compiled set | ≥250 Mbps (0.000%) | ≥250 | 0.000% | 7.64→8.80 |
| `sweep-relay-xsh` | **compiled XSH** | **≥250 Mbps** (0.092% at 250; all points ≤0.092%) | 250 Mbps (0.092%) | 0.092% loss | 7.58→18.02 |

### Idle PSS (Linux Pss, 3 samples each; `dev/n6/native-compile/receipts/xsh-adapter-idle-07c4-*.txt`)

| Binary | PSS | vs 5 MiB target |
| --- | --- | --- |
| compiled adapter `0a721944…` | **29,450,240 B** (28.1 MiB) | 5.62× FAIL (M3-compiler build: 35,405,824 B) |
| interpreted XSH adapter (pinned xsh running `src/adapter/loop.xsh`) | 22,274,048 B (21.2 MiB) | 4.25× FAIL |
| C adapter `829ad19a…` | 1,094,656 B (1.04 MiB) | 0.21× PASS |

- The compiled adapter idle PSS is 32.2% larger than the interpreted adapter
  (the static-PIE image dominates); it is 5.62× the 5 MiB idle target, so the
  idle-memory gate still FAILs for the hybrid adapter.

### Traffic sampler (1 kHz; `sampler/alpha.json`, `sampler/beta.json`, `sampler/profile.json`; converted `profile-table.txt/.json`, `profile-sites.json`)

- Run: relay-xsh saturation with the compiled adapter + optimized relay and
  `XNET_XSH_ADAPTER_PROFILE_DIR=/scratch`, `XNET_XSH_ADAPTER_PROFILE_HZ=1000`;
  sink 223.21 Mbps median (211.0–227.6) under the sampler and load1 9.03→11.09
  (profile run only; not the sat number above).
- Samples: 16,384 at 1 kHz, 354 dropped; **attributed 15,364 (93.8%)**, unattributed
  1,020; functions 77, **compiled 73, interpreted 4** (M3 compiler: 48 compiled,
  attributed 353 = 2.2%).
- Compiled share of attributed samples 100% (15,364/15,364). Interpreted
  functions: `identity.key_from_text`, `identity.key_text` (0 calls),
  `identity.bytes_text` (8 calls), `looplib.backoff_failed` (4 calls).
- Top functions by exclusive samples: `wait_event` 10,195 (66.36%, 3,560 calls,
  8.1 MB alloc) | `relay_flush_tx` 969 (6.31%, 377,107 calls, 1.62 GB alloc) |
  `relay_process_rx` 868 (5.65%, 22,224 calls, 693 MB) | `drain_wg_nonblocking`
  832 (5.42%, 458,873 calls, 42.36 GB alloc) | `relay_io_nonblocking` 706
  (4.60%, 459,345 calls, 33.97 GB) | `drain_underlay_nonblocking` 529 (3.44%,
  458,832 calls, 31.26 GB) | `identity.name_ok` 284 (1.85%, 1,088,584 calls,
  26.1 MB) | `handle_wg_datagram` 230 (1.50%) | `relay_queue_send` 214
  (1.39%) | `is_timeout` 181 (1.18%, 1,373,015 calls, 972 MB) | `wire.encode_relay`
  70 (0.46%, 272,146 calls, 476 MB) | `mono_ms` 63 (0.41%) | `wire.decode_relay`
  49 (0.32%) | `looplib.decode_stream` 49 (0.32%).
- Boundary sites recorded: 1,621,872 calls / 40.1 s total; the largest are
  `wait_dispatch` 3,560 calls 22.88 s (6.4 ms/call — the native event wait),
  `drain_wg_nonblocking` 458,832 calls 7.43 s (16.2 µs/call),
  `relay_io_nonblocking` 458,832 calls 6.57 s (14.3 µs/call),
  `drain_underlay_nonblocking` 458,832 calls 2.41 s (5.3 µs/call), `dump_state`
  36 calls 0.57 s, `mono_ms` 238,190 calls 0.23 s (1.0 µs/call). The drain
  boundary time includes the socket work itself, not only call overhead.
- Per-datagram allocation volume is the main remaining cost in the hot path:
  42.4 GB (`drain_wg_nonblocking`) + 34.0 GB (`relay_io_nonblocking`) + 31.3 GB
  (`drain_underlay_nonblocking`) + 1.6 GB (`relay_flush_tx`) over the run.

### Rebuilt-relay n3 netns parity

`tests/netns/receipts/compiled-relay-rebuild-07c4/` (receipt
`dev/n6/native-compile/receipts/compiled-relay-rebuild-n3-f7f2393.txt`):
**ALL 7 SECTIONS PASSED** (`n3-direct-relay`, `n3-relay-zero-plaintext`,
`n3-outage-expiry`, `n3-impairment`, `n3-discovery-migration`, `n3-daemon`,
`n3-bench`; run-n3 exit=0); every receipt logs `relay-selection:
relay-mode=compiled relay-bin=/xnet-relay
sha256=7cbf6f235a8ddbf6e5ce9d51c87e2a8480a460b1bea2b868d7387b22a5c37766`.
n3-bench: relay RTT p50 185.6 / p95 353.9 µs (500/500); blast 2000×1200 B
offered 168.65 Mbps, sink 170.92 Mbps; relay summary accepted=2 binds=2
rejections=0 forwarded_frames=3004 backpressure=0.
