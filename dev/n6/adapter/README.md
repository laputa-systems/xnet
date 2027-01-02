# N6 adapter convergence receipts (`N6-B-UNIT-003`)

Measured evidence for the XSH adapter transport loop (`src/adapter/loop.xsh`)
against the native C/OpenSSL `xnet-adapter`. Everything here is lab measurement
on threadripper (32 vCPU, Alpine 3.25; receipts span XSH `34d13701`, the
`1ecebe825` local build and the pinned `release-74558946`; current pin is
`release-07c42cdad`, which carries M3 `release-9dd90cb10`, `release-72cf45b24`
plus XSH master `82c0f8037` (XSH-733 3a–3d, 329 commits later); image
`xnet-netns:alpine3.25-n3`); `qualification_claim=false`. Design, limits and
the XSH-728 notes are in [docs/n6-adapter.md](../../../docs/n6-adapter.md).

> **Generator-limited (owner review `82dd243e`, 2026-12-29):** every throughput
> and relay parity number in this directory was measured with the interpreted
> `tests/netns/net_bench` probe, which paces blasts at ~170 Mbps offered, so
> these receipts compare datapaths at the probe's own ceiling, not at
> saturation. The compiled-generator re-measurement is in
> `dev/n6/goodput/receipts/` and [docs/n6-goodput.md](../../../docs/n6-goodput.md):
> kernel WireGuard 4.79–5.33 Gbps; xnet direct C adapter 81.0% of kernel WG,
> xnet direct XSH adapter 12.0%; relay C 146.5 Mbps, XSH 135.2 Mbps = 92.3% of
> C. The ≥95% direct and relay parity claims below do **not** hold at
> saturation; the receipts here stay as historical paced measurements.

## Receipts

| File | What it is | Result |
| --- | --- | --- |
| `n6-adapter-xsh.txt` | `tests/netns/n3.sh n6-adapter-xsh` in the pinned container (`tests/netns/receipts/n6-adapter-xsh.txt`): daemons supervising XSH adapter loops, direct path, relay fallback, relay restart recovery, direct recovery, clean stop | 7 PASS / 0 FAIL |
| `n3-bench-c.md` / `.json` / `.txt` | `tests/netns/n3.sh n3-bench` with the native adapter (`XNET_ADAPTER_MODE=c`), commit `718b409` | sink 2000/2000 = 171.14 Mbps, RTT p50 289.5 µs, CPU 2.62 / 1.31 ms/MiB |
| `n3-bench-xsh.md` / `.json` / `.txt` / `-loopback-selftest.json` | same section with the XSH adapter (`XNET_ADAPTER_MODE=xsh`), commit `63513c6` | sink 2000/2000 = 164.42 Mbps (96.1% of C), RTT p50 461.3 µs, CPU 51.14 / 52.01 ms/MiB |
| `direct-throughput-c.txt` | `dev/n5/closure/direct-throughput.sh` with the native adapter (`XNET_RECEIPT_NAME=direct-throughput-c.txt`), commit `f83cca8` | 106.63% / 106.87% of kernel WG, RTT p50 118.6 µs, CPU 1.68 / 1.60 ms/MiB (uncontended=false) |
| `direct-throughput-xsh.txt` | same driver with the XSH adapter (`XNET_ADAPTER_MODE=xsh XNET_RECEIPT_NAME=direct-throughput-xsh.txt`), commit `fc051e2` | 99.69% / 99.98% of kernel WG (168.38 / 166.55 Mbps), RTT p50 215.4 µs, CPU 80.7 / 80.1 ms/MiB (uncontended=false) |
| `n6-adapter-xsh-wait-any.txt` | `tests/netns/n3.sh n6-adapter-xsh` with `net.wait_any` (`src/adapter/loop.xsh` commit `2bd28a1`), measured with a local release build of XSH master `1ecebe825` (`xsh` sha256 `559c4e22…`, `xsht` `b4740736…`; no release tag carried `net.wait_any` yet) | 7 PASS / 0 FAIL |
| `n3-bench-xsh-wait-any.md` / `.json` / `.txt` / `-loopback-selftest.json` | same n3-bench section with `XNET_ADAPTER_MODE=xsh`, commit `2bd28a1`, XSH `1ecebe825`; threadripper was contended by co-tenant lanes (load 4.71/6.97/11.77) | sink 2000/2000 = 139.75 Mbps, RTT p50 620.5 µs, CPU 50.26 / 54.20 ms/MiB; host-load-bound, see `docs/n6-adapter.md` |
| `n6-adapter-xsh-pinned.txt` | `tests/netns/n3.sh n6-adapter-xsh` with `XNET_ADAPTER_MODE=xsh` under the pinned `release-74558946` pair (commit `a6d821e`) | 7 PASS / 0 FAIL |
| `n3-bench-c-pinned.md` / `.json` / `.txt` / `-loopback-selftest.json` | `tests/netns/n3.sh n3-bench` C adapter (`XNET_ADAPTER_MODE=c`) under the pinned pair (commit `a6d821e`, quiet window load 2.89/3.10/6.18) | sink 2000/2000 = 172.20 Mbps, RTT p50 361.3 µs, CPU 2.19 / 1.75 ms/MiB |
| `n3-bench-xsh-pinned.md` / `.json` / `.txt` / `-loopback-selftest.json` | same section with `XNET_ADAPTER_MODE=xsh` under the pinned pair (commit `a6d821e`, load 1.17/2.89/6.23, same window) | sink 2000/2000 = 169.40 Mbps (98.4% of C, above the ≥95% gate), RTT p50 408.5 µs, CPU 49.83 / 48.95 ms/MiB |
| `direct-throughput-c-pinned.txt` | `dev/n5/closure/direct-throughput.sh` C adapter under the pinned pair (`XNET_RECEIPT_NAME=direct-throughput-c-pinned.txt`, image `0205a063…`, uncontended load 1.73→1.32) | 100.78% / 99.88% of kernel WG (172.89 / 171.42 Mbps), RTT p50 61.3 µs, CPU 1.27 / 1.26 ms/MiB |
| `direct-throughput-xsh-pinned.txt` | same driver with `XNET_ADAPTER_MODE=xsh` (image `0205a063…`, uncontended load 2.69→2.12) | 100.14% / 99.44% of kernel WG (171.81 / 169.01 Mbps; one 1200x20000 repeat 19857/20000), RTT p50 109.7 µs, CPU 73.09 / 72.45 ms/MiB |
| `n6-adapter-xsh-mtu-matched.md` | `XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched sh dev/n5/bench/run.sh --only matched-mtu` (copy of `dev/bench/receipts/n6-adapter-xsh-mtu-matched.md`) | xnet XSH 169.23 vs DERP 171.81 Mbps = 98.5% of DERP (gate passed), RTT p50 438.4 vs 74.0 µs; both legs in-container on quiet threadripper (load 0.90/3.11/6.45 and 1.14/3.77/6.93); outer driver summary `status=contended` only because sentry orchestrator load1 was 14.13 after (3.05 before) vs the 4.50 gate |

The tracked `n3-bench.*` and `direct-throughput.txt` receipts elsewhere in the
repository are the baseline measurements and were restored after these runs;
the XSH runs used separate receipt names.

## Reproduction

From the repository root, on a clean committed tree, with the pinned tools
directory `/Users/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb`
for the drivers and the pinned container image on `threadripper`:

```sh
# unit and process tests
XSH_MODULE_PATH=$PWD/src /Users/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb/xsht test tests/adapter -j 1

# netns section (daemon-supervised XSH adapters)
XNET_ADAPTER_MODE=xsh XNET_RECEIPT_DEST=$PWD/dev/n6/adapter/receipts sh tests/netns/run-n3.sh n6-adapter-xsh
mv dev/n6/adapter/receipts/n6-adapter-xsh.txt dev/n6/adapter/receipts/n6-adapter-xsh-pinned.txt

# baseline pins used for the benches below: the image digest is whatever
# `docker image inspect xnet-netns:alpine3.25-n3 --format '{{.Id}}'` reports
# after the run-n3.sh build for the same tree (the pinned direct runs used
# sha256:0205a063e504c42430dfa57611244499d75b377b30de3bc5ef90b994c87c7048), and
# the tools directory holds the pinned x86_64 xsh and xsht.
export XNET_X86_TOOLS=/home/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb
export XNET_X86_IMAGE_SHA=<current xnet-netns:alpine3.25-n3 image id>

# relay bench, C then XSH (the container writes n3-bench.* into
# XNET_RECEIPT_DEST; XNET_BENCH_RECEIPT_PREFIX is not forwarded by run-n3.sh)
XNET_RECEIPT_DEST=$PWD/.work/tmp/bench-c sh tests/netns/run-n3.sh n3-bench
cp .work/tmp/bench-c/n3-bench.{md,json,txt} dev/n6/adapter/receipts/   # as n3-bench-c-pinned.*
XNET_ADAPTER_MODE=xsh XNET_RECEIPT_DEST=$PWD/.work/tmp/bench-xsh sh tests/netns/run-n3.sh n3-bench
cp .work/tmp/bench-xsh/n3-bench.{md,json,txt} dev/n6/adapter/receipts/  # as n3-bench-xsh-pinned.*

# direct throughput, C then XSH
XNET_RECEIPT_NAME=direct-throughput-c-pinned.txt sh dev/n5/closure/direct-throughput.sh
XNET_ADAPTER_MODE=xsh XNET_RECEIPT_NAME=direct-throughput-xsh-pinned.txt sh dev/n5/closure/direct-throughput.sh
mv dev/n5/closure/receipts/direct-throughput-c-pinned.txt dev/n5/closure/receipts/direct-throughput-xsh-pinned.txt dev/n6/adapter/receipts/

# matched-MTU relay, XSH adapter
XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched sh dev/n5/bench/run.sh --only matched-mtu --out-dir .work/tmp/xsh-mtu
```

`tests/netns/run-n3.sh` refuses a dirty worktree; commit or pass
`XNET_ALLOW_DIRTY=1` (receipts then record the dirty tree).

## Notes

- Adapter CPU per MiB is read from `/proc/<pid>/task/*/schedstat` (all threads,
  running ns) across the blast window; the XSH runtime runs the loop on a worker
  thread, so the process main thread alone shows zero.
- The XSH adapter CPU includes the 1.2 ms bounded active-drain spin after
  activity; `wait_event` itself is `net.wait_any` (XSH-728). `docs/n6-adapter.md`
  lists what remains before retiring the C adapter; the CoS decision of
  2026-12-29 13:18Z (`docs/owner-decisions.md`) defers C-adapter retirement (A3)
  until native compilation, keeping `native/adapter` as the default.
- Matched-MTU outer receipt caveat: `n6-adapter-xsh-mtu-matched.md` passed the
  ≥95% DERP gate (169.23 vs DERP 171.81 Mbps = 98.5%) with both legs
  in-container on quiet threadripper; the outer `dev/n5/bench/run.sh` summary
  says `status=contended` only because the sentry orchestrator's load1 was
  14.13 after the run (3.05 before) against the 4.50 sentry gate. An
  uncontended outer receipt can be re-run when sentry load1 ≤ 4.5 (`uptime`):
  `XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched sh dev/n5/bench/run.sh --only matched-mtu`
  (checked 2026-12-29 13:20Z: sentry load1 20.68, not re-run).
- The `*-wait-any` receipts were measured before the pin landed, with a local
  build of XSH master `1ecebe825`; the pinned `release-74558946` pair now carried
  `net.wait_any` and the `*-pinned` receipts above are the pinned-pair numbers
  (`n6-adapter-xsh-pinned.txt`, `n3-bench-{c,xsh}-pinned.*`,
  `direct-throughput-{c,xsh}-pinned.txt`, `n6-adapter-xsh-mtu-matched.md`).
