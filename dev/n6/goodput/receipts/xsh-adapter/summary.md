# Dual-optimized XSH adapter bench (2027-01-01 release window)

Owner/principal steering 2026-12-31T23:26Z: compile the XSH adapter and qualify
the dual-optimized configuration (compiled XSH adapter + optimized hybrid
relay, C adapter control, interpreted XSH adapter reference). Measurement-only;
no acceptance gate is claimed (`N6-B-UNIT-006`).

## Inputs

- Host: threadripper, Linux 7.3.9-0-stable x86_64, image `xnet-netns:alpine3.25-n3`
  id `sha256:8f5354a1ac476589bbb64be54735da2b5bd7e3cfa2146472cd610bbc958117c6`
  (rebuilt from the staged Dockerfile at `7154e6e`); container `--network none`.
- Source: xnet `7154e6e` (main: XSH M3 pin), XSH compiler revision `3765de693`
  (cos-733 worktree), pinned runtime `release-9dd90cb10…` on the host.
- Binaries (rebuilt in the same window, receipt
  `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-7154e6e.txt`):
  - optimized hybrid relay `527d28ccc883f8cb0eeace389566ab64741ac32c9dbc51bbeb8742b1049f6d20` 65,226,856 B (114/131 functions);
  - optimized hybrid XSH adapter `55aecd1e89fa4d71be98e2c7f9571cdea47f6b8d7658e4b0db89d39fffb170e6` 63,421,800 B (48/77 functions);
  - C adapter (control) `829ad19a36b6373f7ee76095023fa7633cfdee0cf5f9dfff012b6c542448198c` 42,536 B;
  - goodput generator `ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886` 808,784 B.
- Workload: saturation = 4 flows × 1200 B × 2000 ms, 5 repeats, uncapped blast;
  sweep = 8 offered rates 50–250 Mbps × 5 repeats × 2000 ms; RTT = 64 B echo ×
  500 at 1 ms; CPU/GiB from `/proc/<pid>/task/*/schedstat` + `getrusage` +
  cgroup, normalized to sink-delivered GiB. Load gate 8.0 (host shared with
  other lanes; each wrapper and receipt records load1 before/after and
  `quiet`/`uncontended`).

## Results

### Saturation (5 repeats, median; range in parentheses)

| Set / stage | Adapter | Sink Mbps | RTT p50/p95 µs | Adapter CPU ms/GiB (both sides) | Relay CPU ms/GiB | Container ms/GiB | load1 before→after |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `c-adapter/relay-c.json` | C (control) | **375.77** (365.4–380.0) | 166.4/413.0 | 3,066 | 20,425 | 103,694 | 6.74→6.86 (uncontended) |
| `c-adapter/relay-xsh.json` | interpreted XSH | 203.49 (191.3–211.8) | 411.5/1,367.4 | 71,855 | 35,868 | 257,914 | 6.86→8.38 |
| `compiled-xsh-adapter/relay-c.json` | C (control) | 348.56 (335.5–361.4) | 197.1/649.5 | 3,252 | 21,920 | 109,663 | 7.50→11.10 |
| `compiled-xsh-adapter/relay-xsh.json` | **compiled XSH** | **275.92** (262.6–288.1) | 426.7/1,018.0 | **54,282** | **27,741** | 187,386 | 7.62→10.02 |

- **Compiled XSH adapter vs interpreted (same optimized relay): 275.92 vs
  203.49 Mbps = +35.6% (1.36×)**; adapter CPU 54,282 vs 71,855 ms/GiB
  (−24.5%); relay CPU 27,741 vs 35,868 ms/GiB (−22.7%); container CPU 187,386
  vs 257,914 ms/GiB; RTT p50 427 vs 412 µs (p95 1,018 vs 1,367 µs).
- Compiled XSH adapter vs C adapter control: 275.92 / 375.77 = **73.4%** of C
  at saturation (interpreted was 54.1%). The C control differs between sets
  (375.77 vs 348.56, −7.3%) because the host was contended in the second set
  (load1 7.5→11.1 vs 6.74→6.86): the second set is the first uncontended only
  at start; the C figure in the first set is the reference.
- **All four saturation stages recorded `uncontended=false` except the first
  `c-adapter/relay-c`** (the host is shared; the stage's own CPU pushes load1
  past 8 in the after sample).

### Sustainable sweep (offered 50–250 Mbps, 5 repeats, reduced=false)

| Path | Set | ≤1% loss sustained | ≤0.1% | 250 Mbps point | load1 before→after |
| --- | --- | --- | --- | --- | --- |
| `sweep-relay-c` | C control | **≥250 Mbps** (0.000% all points) | ≥250 | 0.000% | 7.28→13.14 |
| `sweep-relay-xsh` | interpreted XSH | 200 Mbps (0.029%) | 200 | 9.787% loss, 225.81 delivered | 8.00→12.74 |
| `sweep-relay-c` | compiled set | ≥250 Mbps (0.000%) | ≥250 | 0.000% | 7.99→9.00 |
| `sweep-relay-xsh` | **compiled XSH** | **≥250 Mbps** (0.587%; top of sweep) | 200 Mbps (0.058%) | 0.587% loss, 248.94 delivered | 7.14→15.56 |

- The compiled adapter moves the relay-XSH sustainable ≤1% operating point from
  **200 Mbps (250 → 9.8% loss)** to **≥250 Mbps (250 → 0.59%)**, i.e. to the
  top of the tested bracket, matching the C-adapter relay path; the ≤0.1%
  point stays 200 Mbps. Per-point tables: `c-adapter/sweep/summary.md`,
  `compiled-xsh-adapter/sweep/summary.md`.
- Sweep relay CPU ms/GiB at 200 Mbps offered: interpreted 83,804 vs compiled
  84,321 (similar; adapter CPU is the difference: compiled adapter total
  37,476 vs 38,694 ms/GiB at 200; at 150 Mbps 43,871 vs 42,261).

### Idle PSS (Linux, 3 samples, `/proc/<pid>/smaps_rollup`)

| Process | Pss | VmHWM | receipt |
| --- | ---: | ---: | --- |
| compiled XSH adapter (`xnet-adapter-optimized` `55aecd1e…`) | **35,405,824 B** (34,576 kB) | 37,616 kB | `dev/n6/native-compile/receipts/xsh-adapter-idle-compiled.txt` |
| interpreted XSH adapter (`xsh src/adapter/loop.xsh`) | 21,743,616 B (21,234 kB) | 32,708 kB | `…/xsh-adapter-idle-interpreted.txt` |
| C adapter (`xnet-adapter` `829ad19a…`) | 1,085,440 B (1,060 kB) | 2,112 kB | `…/xsh-adapter-idle-c.txt` |

- Compiled adapter idle PSS is **larger** than interpreted (+62.8%): the static
  PIE's resident image (63.4 MB binary) dominates. All three are over the
  5 MiB target (compiled 6.75×, interpreted 4.15×, C 0.21×). Sizes:
  compiled adapter 63,421,800 B = 30.2× the 2 MiB proposal.

### Traffic sampler profile (relay-xsh saturation, compiled adapter, 1 kHz)

- Run: `sampler/profile-receipt.json` (same container/knobs, sampler env
  `XNET_XSH_ADAPTER_PROFILE_DIR=/scratch`, `_HZ=1000`), sink median 182.37
  Mbps under the sampler and host load 8.88→6.44 (profiling run, not a
  throughput claim); RTT p50/p95 402.9/1,666.2 µs; relay summary accepted=2
  binds=2 rejections=0 backpressure=0 forwarded_frames=213,298. Raw
  documents `sampler/alpha.json`, `sampler/beta.json`; converted by
  `dev/n6/native-compile/adapter-profile.xsh` to `sampler/profile-table.txt`,
  `profile-table.json`, `profile-sites.json`.
- Aggregate: `samples=16384 attributed=353 unattributed=16031 dropped=400`;
  77 functions (48 compiled / 29 interpreted).
- **Profile-weighted native coverage: of the 353 attributable samples (2.2% of
  all), 100% fell in compiled functions**; the remaining 97.8% are
  unattributed (interpreter frames — the 23 interpreted loop procs). Top
  compiled functions by attributed samples: `identity.name_ok` 163 samples
  (46.2%, 853,200 calls, 20.5 MB alloc), `wire.encode_relay` 72 (20.4%,
  213,300 calls, 618.6 MB alloc), `wire.decode_relay` 35 (9.9%, 213,300 calls,
  73.4 MB alloc), `looplib.decode_stream` 34 (9.6%, 217,740 calls, boundary
  525.9 ms), `looplib.encode_send` 16 (4.5%, 213,298 calls, boundary 610.5
  ms), `wire.relay_name_field/value/shape_ok/relay_kind` 7 each, `wire.relay_code` 4,
  `loop.positions_has` 1 (17,404 calls, boundary 1.5 ms).
- **Boundary cost (interpreted→compiled calls)**: `encode_send` 213,298 calls
  / 610.5 ms and `decode_stream` 217,740 calls / 525.9 ms — together ≈1.14 s
  of wall time over the ~11.5 s run (~10%), i.e. ~2.4–2.9 µs per boundary
  call; `state_text` 36 calls / 0.27 ms; `parse_endpoint_or_exit` 8 calls /
  0.15 ms; `positions_has` 4 sites × 4,351 calls / 1.5 ms;
  native→interpreted `identity.bytes_text` 8 calls / 0.10 ms.
- **What this means for XSH compiler priorities**: the adapter's hot path is
  still interpreted (captured top-level variables and module handles as
  parameters/results block the loop procs); the compiled helpers that are on
  the path (`name_ok`, `encode_relay`, `decode_relay`) are cheap per call but
  the interpreted→compiled boundary itself costs ~2.4–2.9 µs per frame, and
  `encode_relay` allocates ~618 MB across 213k calls (2.9 kB/call). Priorities
  in order: (1) compile the loop procs (captured top-level variables; module
  handles as params/results), (2) reduce boundary cost (inline or fuse
  compiled helpers into compiled callers), (3) allocation in `encode_relay`,
  (4) `native-lex coverage --hybrid` so coverage output matches hybrid
  admission.

## Caveats

- Host shared with other lanes; only `c-adapter/relay-c` was uncontended
  before and after; all other stages recorded `uncontended=false` (quiet at
  start in most). The compiled-vs-interpreted comparison is between two
  saturation stages run minutes apart under the same image and session; the
  C control differs 7.3% between sets, so treat sub-10% differences as noise.
- The sampler run was under the sampler and at load1 8.88→6.44: its 182.37
  Mbps is not a throughput measurement; the profile tables are the product.
- `native-lex coverage --profile` expects an `xsht profile --json` document
  rather than the sampler sites file; the ranked table here comes from
  `adapter-profile.xsh` over the sampler documents.
- Measurement-only; no gate is claimed (`N6-B-UNIT-006` stays `implemented`).
