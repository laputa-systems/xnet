# N6-B-UNIT-005 optimized hybrid execution-efficiency baseline (summary)

Baseline for owner steering 2026-12-31T19:57Z: execution efficiency of the
optimized hybrid relay/daemon builds vs the interpreted and debug hybrid
builds, separate from deployment efficiency (size, dead-code elimination,
Crabc convergence). `qualification_claim=false`; measurement-only; no
acceptance gate is claimed by `N6-B-UNIT-005`. Document:
[docs/n6-execution-efficiency.md](../../../../docs/n6-execution-efficiency.md).

## Inputs and provenance

- Host: threadripper, Linux kernel 7.3.9-0-stable x86_64, container image
  `xnet-netns:alpine3.25-n3` (`--privileged --network none`). The tag was
  rebuilt by another lane mid-session (image id changed from
  `sha256:a33146048e1dc4f21e67a7988ecbbc0f2812c7303adbf598595f7d24145c67d6`
  to `sha256:58b01ad75542a4b23efb9964fd3547316a6a02f143fffb2233eeb2e5987b836e`
  at ~21:01Z; `tests/netns/Dockerfile` at 3ed976e is unchanged and pins
  alpine 3.25.1 and every apk version, only the image build timestamps
  differ). Each stage's image id is listed in the wrapper index below:
  the interpreted and optimized receipts are from the 58b01ad7… rebuild
  (re-run in a quiet window), the debug receipts are from the earlier
  a3314604… build. A debug re-run on the new image was attempted at
  21:16-21:19Z but other-lane load rose to 11-13 after the first two
  stages; those stages were discarded and the earlier debug set kept
  (relay-c uncontended=true; the other three quiet=true at start with the
  after value recorded). Pinned XSH tools
  `release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2` (xsh sha256
  `a0a332d49c2f89129bb878865d9ae92c9e448893d992ff4a3bb37f01cc5a5ca1`, xsht
  `3c94380c0c9ec8f32a25b1bce88938febc6a9f2220d483634c6dec9ed5daacee`).
- Harness/source commit: `3ed976e361bb7fd905fa3f2a911c74b5cb0c1146` (all
  wrappers record source_commit; the harness worktree was clean for the
  interpreted run and carried only these receipts/untracked files for the
  debug/optimized runs). Hybrid binary source: XSH
  `3765de693b1452436b02618079cadfa9dc3aa82f`, xnet
  `cf2ce3ae9ad10f813da1aeba3aaa99d444b56f12`; `git diff
  cf2ce3ae..3ed976e --stat -- src native` is empty (only tests changed), so
  the daemon/relay source matches main `3ed976e`.
- Generator: `goodput` sha256
  `ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886`
  (rustc 1.99.1, cargo 1.99.1, Cargo.lock sha256
  `d7969f1854ae8f0db451c09ff573ff389949d00e6c7f31f8eb9ff9ae9f950392`).
- Adapter: C adapter built from `native/adapter/adapter.c` (scratch binary
  sha256 `289099b2aaae2ac3beff3e991c0857901e93d977c84e30b4dd0116324fe5e8c6`,
  42,536 B, dynamically linked musl against host OpenSSL); XSH adapter is
  the interpreted `src/adapter/loop.xsh` under the pinned xsh.
- Relay binaries: interpreted = `src/relay/relay.xsh`; debug hybrid =
  185,766,144 B sha256
  `2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4`;
  optimized hybrid = 65,208,240 B sha256
  `721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446`.
  Optimized = `cargo build --release` with `--features native-lex --bin
  native-program`; debug = unoptimized `native-program`; both static PIE
  x86-64, not stripped, interpreter paths retained, development builds.
- Workload: saturation = 4 flows × 1200 B × 2000 ms, 5 repeats, uncapped
  blast; sweep = 8 offered rates 50,75,100,125,150,175,200,250 Mbps × 5
  repeats × 2000 ms (paced `blast --rate-mbps`, `sink --wait-for-one`).
  RTT = 64 B echo × 500 at 1 ms spacing (saturation: 3 repeats median of
  p50/p95; sweep: one run after the points). CPU/GiB = relay process and
  adapter per-side `/proc/<pid>/task/*/schedstat` running ns, generator
  `getrusage`, container cgroup `cpu.stat` `usage_usec` delta, normalized
  to sink-delivered GiB.
- Load gate: default cpus/4 = 8.0; each stage waits up to 1200 s for
  load1 <= 8 and runs at the timeout otherwise. Wrappers record
  load1 before → after, `quiet` (load1 before <= 8) and `uncontended`
  (load1 before and after <= 8; the `after` value includes the stage's
  own CPU). Threadripper was shared with other lanes: most final stages
  ran in a quiet window with `uncontended=true`; the per-stage
  exceptions are listed in the wrapper index below.

## Saturation (relay-c / relay-xsh, 5 repeats)

| Variant | Adapter | Sink median Mbps (range) | Loss % median | Offered Mbps | Relay CPU ms/GiB | Adapter CPU ms/GiB α/β/total | Container CPU ms/GiB | Generator CPU ms/GiB | Total userspace ms/GiB | RTT p50/p95 µs | Wrapper load1 before→after | quiet | uncontended |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- | --- | --- | --- |
| interpreted | C | 150.76 (148.64–151.68) | 99.15 | 22041 | 52627.5 | 1193.0/1448.3/2643.7 | 236338.8 | 179721.3 | 234893.9 | 232.1/443.9 | 2.28→3.67 | true | true |
| interpreted | XSH | 134.95 (132.21–137.17) | 99.23 | 20525 | 58446.7 | 52764.7/52143.6/104908.2 | 374847.0 | 210240.7 | 372963.2 | 448.4/1072.8 | 3.37→4.53 | true | true |
| debug | C | 26.30 (23.97–26.87) | 99.77 | 23896 | 338070.7 | 1724.3/1992.5/3525.2 | 933009.4 | 592555.9 | 926375.9 | 2878.7/4412.4 | 7.23→7.41 | true | true |
| debug | XSH | 21.96 (20.13–22.10) | 99.82 | 21382 | 381899.2 | 225756.4/76553.3/307623.0 | 1566916.1 | 833715.2 | 1554107.9 | 3823.5/5752.0 | 7.41→11.51 | true | false |
| optimized | C | 369.92 (349.82–372.36) | 98.46 | 27082 | 21129.4 | 1411.3/1561.9/2952.5 | 105133.5 | 80342.5 | 104397.9 | 212.6/838.8 | 7.36→6.42 | true | true |
| optimized | XSH | 194.56 (181.65–203.78) | 99.15 | 24892 | 37668.4 | 37889.7/37708.6/75598.3 | 270120.6 | 155247.5 | 268514.2 | 478.5/1715.5 | 6.42→7.42 | true | true |

Saturation RTT medians are the median across the 3 echo repeats per
receipt (p50/p95 µs). Adapter drops summed over repeats: interpreted/C=0, interpreted/XSH=0, debug/C=0, debug/XSH=0, optimized/C=0, optimized/XSH=0.

## Sustainable offered-rate sweep (relay-c / relay-xsh, 8 rates, 5 repeats)

`sustainable <=1%` / `<=0.1%` follow `dev/n6/goodput/sweep-summary.xsh`:
the highest offered rate whose median loss over the 5 repeats is <= 1% /
<= 0.1%; the `sweep/summary.md` files in each variant directory are the
tool's own output. CPU columns are medians at the <= 1% point (or the
highest tested point when the tool reports `at least 250.00 Mbps`).

| Variant | Adapter | Sustainable <=1% Mbps | Sustainable <=0.1% Mbps | Rate at <=1% | Delivered Mbps at <=1% rate (range) | Loss % at <=1% rate | Delivered knee (<=1% loss and delivered >=99% offered) | Relay CPU ms/GiB | Adapter CPU ms/GiB | Container CPU ms/GiB | Generator CPU ms/GiB | Sweep RTT p50/p95 µs | Wrapper load1 before→after | quiet | uncontended |
| --- | --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- |
| interpreted | C | 250 | 250 | 250 | 160.19 (158.50–178.18) | 0.000 | 175 | 52703.1 | 3296.7 | 59844.5 | 2459.4 | 270.3/444.3 | 4.53→3.72 | true | true |
| interpreted | XSH | 200 | 200 | 200 | 149.65 (147.68–151.57) | 0.000 | 100 | 57040.0 | 94100.9 | 156305.1 | 3469.9 | 708.8/2042.0 | 3.72→11.68 | true | false |
| debug | C | 150 | 150 | 150 | 34.29 (29.22–35.00) | 0.000 | none | 249419.3 | 3833.8 | 258077.3 | 2734.1 | 2742.9/4524.9 | 6.72→10.43 | true | false |
| debug | XSH | none | none | none | – | – | none | – | – | – | – | 2478.0/3631.9 | 6.89→9.91 | true | false |
| optimized | C | 250 | 250 | 250 | 250.43 (250.28–250.46) | 0.000 | 250 | 21946.7 | 3520.3 | 29257.5 | 2358.1 | 255.2/907.0 | 7.42→5.36 | true | true |
| optimized | XSH | 250 | 200 | 250 | 248.95 (247.03–250.12) | 0.499 | 250 | 33494.3 | 67350.9 | 106146.6 | 3906.1 | 560.3/1740.8 | 5.36→9.9 | true | false |

Sweep interpretation:
- `sustainable_mbps_loss1/01` follow the tool's loss-only definition; the
  `delivered knee` column adds the requirement that median delivered
  goodput is >= 99% of the offered rate. When a path cannot sustain the
  offered rate, the sink window stretches beyond the 2000 ms blast
  (`sink_elapsed_ms` in the JSON) and sequence loss can stay at 0% while
  delivered goodput falls below offered; the knee column exposes that.
- Per-rate medians are in each variant's tool-written `sweep/summary.md`
  and in the JSON receipts (`points[]`).
- Stage load caveats: interpreted sweep-relay-xsh ran at load1 3.72→11.68
  (an other-lane load spike mid-run; rates 125–175 affected, so its
  delivered knee is a lower bound — the earlier contended pass measured
  ≤1% at 175 Mbps and knee 125 Mbps); optimized sweep-relay-xsh ran at
  5.36→9.9 with a spike near the end (one 125 Mbps repeat lost 26.3%);
  the debug stages ran at load1 6.7–7.2 before with after 9.9–11.5
  (quiet=true, uncontended=false) on the earlier a3314604 image.

## Per-stage wrapper index (date, load1, quiet, uncontended, relay mode)

| Variant | Stage | date (UTC) | load1 before→after | quiet | uncontended | image id | relay selection |
| --- | --- | --- | --- | --- | --- | --- | --- |
| interpreted | relay-c | 2026-12-31T21:02:07Z | 2.28→3.67 | true | true | 58b01ad75542 | interpreted |
| interpreted | sweep-relay-c | 2026-12-31T21:05:03Z | 4.53→3.72 | true | true | 58b01ad75542 | interpreted |
| interpreted | relay-xsh | 2026-12-31T21:02:34Z | 3.37→4.53 | true | true | 58b01ad75542 | interpreted |
| interpreted | sweep-relay-xsh | 2026-12-31T21:07:42Z | 3.72→11.68 | true | false | 58b01ad75542 | interpreted |
| debug | relay-c | 2026-12-31T20:32:01Z | 7.23→7.41 | true | true | a33146048e1d | compiled sha256=2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4 |
| debug | sweep-relay-c | 2026-12-31T20:44:02Z | 6.72→10.43 | true | false | a33146048e1d | compiled sha256=2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4 |
| debug | relay-xsh | 2026-12-31T20:32:42Z | 7.41→11.51 | true | false | a33146048e1d | compiled sha256=2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4 |
| debug | sweep-relay-xsh | 2026-12-31T20:50:39Z | 6.89→9.91 | true | false | a33146048e1d | compiled sha256=2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4 |
| optimized | relay-c | 2026-12-31T21:09:19Z | 7.36→6.42 | true | true | 58b01ad75542 | compiled sha256=721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446 |
| optimized | sweep-relay-c | 2026-12-31T21:12:10Z | 7.42→5.36 | true | true | 58b01ad75542 | compiled sha256=721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446 |
| optimized | relay-xsh | 2026-12-31T21:09:46Z | 6.42→7.42 | true | true | 58b01ad75542 | compiled sha256=721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446 |
| optimized | sweep-relay-xsh | 2026-12-31T21:14:37Z | 5.36→9.9 | true | false | 58b01ad75542 | compiled sha256=721aab4a346dab1b024901fba7519eeb95b8972d829f1ecdbd10bb9c2631b446 |

## Daemon loopback parity and idle PSS

- Loopback parity (`tests/relay/daemon-parity.xsh` + `tests/relay/launch.xsh`,
  unprivileged `--network none` container, image
  `oci.17166969.xyz/xsh/test@sha256:b95d844cc19c1534c80a0ee1908537fca29b9f972cf1dce8d36491669491d80f`):
  optimized daemon+relay PASS 4/4 (`daemon_relay_loopback_parity ok 2.1s`,
  `loopback_modes_match ok 712ms`); debug daemon+relay PASS 4/4
  (`daemon_relay_loopback_parity ok 2.3s`, `loopback_modes_match ok 831ms`).
  Receipt: `dev/n6/native-compile/receipts/optimized-hybrid-parity.txt`.
- Idle PSS (`dev/n6/native-compile/measure.xsh --mode compiled-candidate
  --spawn`, 3 samples, 1000 ms settle): optimized daemon 43,245,568 B
  (8.25x 5 MiB target), debug daemon 94,081,024 B (17.94x); optimized relay
  33,067,008 B (6.31x), debug relay 82,010,112 B (15.64x). Receipt:
  `dev/n6/native-compile/receipts/optimized-hybrid-idle.txt`.
- Daemon CPU per tick / probe RTT / n3-daemon sync time: not measured (no
  `XNET_DAEMON_BIN` substitution knob in `tests/netns/n3.sh`; harness change
  open).

## Files

`interpreted/`, `debug/`, `optimized/` each contain `relay-c.{json,txt}`,
`relay-xsh.{json,txt}` and `sweep/sweep-relay-{c,xsh}.{json,txt}` plus the
tool-written `sweep/summary.md`; this file is the cross-variant summary.

