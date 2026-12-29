# N6 adapter convergence receipts (`N6-B-UNIT-003`)

Measured evidence for the XSH adapter transport loop (`src/adapter/loop.xsh`)
against the native C/OpenSSL `xnet-adapter`. Everything here is lab measurement
on threadripper (32 vCPU, Alpine 3.25, pinned XSH
`release-34d13701b43f9850420efc98e68b0f87bec74565`, image
`xnet-netns:alpine3.25-n3`); `qualification_claim=false`. Design, limits and
the XSH-728 ask are in [docs/n6-adapter.md](../../../docs/n6-adapter.md).

## Receipts

| File | What it is | Result |
| --- | --- | --- |
| `n6-adapter-xsh.txt` | `tests/netns/n3.sh n6-adapter-xsh` in the pinned container (`tests/netns/receipts/n6-adapter-xsh.txt`): daemons supervising XSH adapter loops, direct path, relay fallback, relay restart recovery, direct recovery, clean stop | 7 PASS / 0 FAIL |
| `n3-bench-c.md` / `.json` / `.txt` | `tests/netns/n3.sh n3-bench` with the native adapter (`XNET_ADAPTER_MODE=c`), commit `718b409` | sink 2000/2000 = 171.14 Mbps, RTT p50 289.5 µs, CPU 2.62 / 1.31 ms/MiB |
| `n3-bench-xsh.md` / `.json` / `.txt` / `-loopback-selftest.json` | same section with the XSH adapter (`XNET_ADAPTER_MODE=xsh`), commit `63513c6` | sink 2000/2000 = 164.42 Mbps (96.1% of C), RTT p50 461.3 µs, CPU 51.14 / 52.01 ms/MiB |
| `direct-throughput-c.txt` | `dev/n5/closure/direct-throughput.sh` with the native adapter (`XNET_RECEIPT_NAME=direct-throughput-c.txt`), commit `f83cca8` | 106.63% / 106.87% of kernel WG, RTT p50 118.6 µs, CPU 1.68 / 1.60 ms/MiB (uncontended=false) |
| `direct-throughput-xsh.txt` | same driver with the XSH adapter (`XNET_ADAPTER_MODE=xsh XNET_RECEIPT_NAME=direct-throughput-xsh.txt`), commit `fc051e2` | 99.69% / 99.98% of kernel WG (168.38 / 166.55 Mbps), RTT p50 215.4 µs, CPU 80.7 / 80.1 ms/MiB (uncontended=false) |
| `n6-adapter-xsh-wait-any.txt` | `tests/netns/n3.sh n6-adapter-xsh` with `net.wait_any` (`src/adapter/loop.xsh` commit `fa810c0`), measured with a local release build of XSH master `1ecebe825` (`xsh` sha256 `559c4e22…`, `xsht` `b4740736…`; no release tag carried `net.wait_any` yet) | 7 PASS / 0 FAIL |
| `n3-bench-xsh-wait-any.md` / `.json` / `.txt` / `-loopback-selftest.json` | same n3-bench section with `XNET_ADAPTER_MODE=xsh`, commit `fa810c0`, XSH `1ecebe825`; threadripper was contended by co-tenant lanes (load 5.38/10.20/13.87) | sink 2000/2000 = 138.94 Mbps, RTT p50 534.7 µs, CPU 51.57 / 55.07 ms/MiB; host-load-bound, see `docs/n6-adapter.md` |
| (none) | matched-MTU relay with the XSH adapter (`XNET_ADAPTER_MODE=xsh XNET_MTU_RECEIPT_PREFIX=n6-adapter-xsh-mtu-matched sh dev/n5/bench/run.sh --only matched-mtu --out-dir .work/tmp/xsh-mtu`) | UNRUN: sentry held for Transfusion; command and duration in `docs/n6-adapter.md` |

The tracked `n3-bench.*` and `direct-throughput.txt` receipts elsewhere in the
repository are the baseline measurements and were restored after these runs;
the XSH runs used separate receipt names.

## Reproduction

From the repository root, on a clean committed tree, with the pinned tools
directory `/Users/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565`
for the drivers and the pinned container image on `threadripper`:

```sh
# unit and process tests
XSH_MODULE_PATH=$PWD/src /Users/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565/xsht test tests/adapter -j 1

# netns section (daemon-supervised XSH adapters), receipt to tests/netns/receipts/
sh tests/netns/run-n3.sh n6-adapter-xsh

# baseline pins used for the benches below: the image digest is whatever
# `docker image inspect xnet-netns:alpine3.25-n3 --format '{{.Id}}'` reports
# after the run-n3.sh build for the same tree, and the tools directory holds
# the pinned x86_64 xsh and xsht.
export XNET_X86_TOOLS=/home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565
export XNET_X86_IMAGE_SHA=<current xnet-netns:alpine3.25-n3 image id>

# relay bench, C then XSH (separate receipt names; copy into this directory)
sh tests/netns/run-n3.sh n3-bench
cp tests/netns/receipts/n3-bench.{md,json,txt} dev/n6/adapter/receipts/  # as n3-bench-c.*
XNET_ADAPTER_MODE=xsh XNET_BENCH_RECEIPT_PREFIX=n3-bench-xsh XNET_RECEIPT_DEST=$PWD/dev/n6/adapter/receipts sh tests/netns/run-n3.sh n3-bench
mv dev/n6/adapter/receipts/n3-bench.txt dev/n6/adapter/receipts/n3-bench-xsh.txt

# direct throughput, C then XSH
XNET_RECEIPT_NAME=direct-throughput-c.txt sh dev/n5/closure/direct-throughput.sh
XNET_ADAPTER_MODE=xsh XNET_RECEIPT_NAME=direct-throughput-xsh.txt sh dev/n5/closure/direct-throughput.sh
mv dev/n5/closure/receipts/direct-throughput-c.txt dev/n5/closure/receipts/direct-throughput-xsh.txt dev/n6/adapter/receipts/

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
  lists what remains before retiring the C adapter.
- The `net.wait_any` receipts use a local build of XSH master `1ecebe825`
  because pinned `release-34d13701` predates `net.wait_any` and
  `release-554579b72` had not published; the pinned `xsht check .` reports
  `unknown module API net.wait_any` until the pin advances.
