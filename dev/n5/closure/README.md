# N5 deployed-closure cheap gates (N5-E-BENCH-002)

Measurement only (`qualification_claim=false`) for the two cheap deployed-closure
gates in [docs/n5-n6-plan.md](../../../docs/n5-n6-plan.md) section 3:

- **Closure size** (`receipts/closure-size.txt`): exact byte sizes and digests
  of the shipped Linux client pieces per target — pinned XSH runtime, xnet
  source closure (`git ls-files src`), native adapter, runtime libraries —
  plus totals vs the 2 MiB standalone-Linux-client target; macOS arm64 is a
  reference target. The transitional keytool was removed in N6-B-UNIT-001 and
  the driver measures the deployable closure without it.
- **Idle memory** (`receipts/idle-memory.txt`): idle userspace memory of the
  long-running processes xnet has today — pinned XSH runtime idle loop,
  native `xnet-adapter` idle, idle relay and controller servers on scratch
  loopback ports — plus XSH CLI one-shot load peaks, vs the 5 MiB target.
- **Direct throughput** (`receipts/direct-throughput.txt`, source `5f6a178`,
  `qualification_claim=false`): matched-condition single-host netns benchmark
  on threadripper (pinned Alpine container, kernel 7.3.9, MTU 1420, inner
  100.64.0.1/.2, 3 repeats per workload): kernel WireGuard alone vs xnet
  direct path (kernel `wg0` + one `xnet-adapter` per side, agent/controller
  configured, relay disabled). Median sink goodput **168.64 vs 171.59 Mbps**
  (1200 B x 2000, **98.28%**) and **170.75 vs 169.66 Mbps** (1200 B x 20000,
  **100.64%**); offered ratio 98.28% / 100.64%; RTT p50 **58.10 vs 42.30 us**
  (+15.80), p95 **81.20 vs 63.10 us** (+18.10); all packets delivered
  (2000/2000 and 20000/20000 both phases); `GATE direct_throughput=PASS`
  (>=95%), `uncontended=true` (load1 1.44 before / 1.36 after, threshold
  8.00). Generator-limited (owner review `82dd243e`, 2026-12-29): the paced
  `net_bench` blast measured both datapaths at the probe's ~170 Mbps ceiling;
  the compiled-generator saturation re-measurement (`dev/n6/goodput/receipts/`,
  [docs/n6-goodput.md](../../../docs/n6-goodput.md)) gives kernel WireGuard
  4.79–5.33 Gbps, C direct 81.0% of kernel WG, XSH direct 12.0% — the ≥95%
  gate does not hold at saturation.

The direct-throughput gate requires the `threadripper` quiet window and is
driven separately by `direct-throughput.sh`; it is not part of `run.sh`.

## Honest scope notes

- xnet has **no single unified long-running node/agent daemon** yet.
  `src/node/agent.xsh` and `src/node/node.xsh` are short-lived CLI commands;
  `node.xsh` starts one detached `xnet-adapter` per peer and exits. The best
  proxies for a running daemon are the native per-peer adapter and the
  long-running XSH relay/controller services (plus the XSH runtime idle loop
  as the floor for any long-running XSH xnet process).
- `xnet-keytool` was removed in N6-B-UNIT-001 (keys and signing are in-process
  in XSH); pre-removal receipts recorded the size with and without it, and the
  driver now emits only the keytool-removed deployable closure.
- XSHT is test tooling only and is excluded from the shipped closure size.
- Linux binaries are static-pie musl; no shared runtime libraries enter the
  Linux closure. The macOS adapter is dynamic and links Homebrew OpenSSL
  dylibs, which are listed and sized in the reference section.
- Linux targets run inside the pinned Alpine image with `--network none
  --cap-drop ALL --security-opt no-new-privileges` and loopback-only binds.
  No host networks, routes or DNS are modified. macOS reference processes bind
  loopback only and are stopped after measurement.
- Kernel memory (kernel WireGuard interface/peer state) is not measured here.
- Direct throughput is measured in-container over a same-host veth/bridge
  (not a physical NIC or CPU-isolated pair). The `net_bench` blast is paced at
  1 ms per 20 packets (~170 Mbps offered), so the comparison is matched
  offered-rate goodput, not line rate; per owner review `82dd243e` those
  parity numbers are generator-limited and the compiled-generator saturation
  re-measurement is in `dev/n6/goodput/receipts/` and
  [docs/n6-goodput.md](../../../docs/n6-goodput.md) (kernel WireGuard
  4.79–5.33 Gbps; C direct 81.0% of kernel WG; XSH direct 12.0%). The xnet side runs the real
  controller enrollment + `src/node/agent.xsh sync` and node-format adapters
  in direct mode (no relay configured or started; adapter state shows
  `mode=direct`, `relay_frames_*=0`, `drops=0`, `oversized=0`). The
  N5-E-BENCH-001 relay sink gap (bounded relay outbound queue) is a separate
  relay-path finding and does not apply to the direct path measured here.

## Re-run

```sh
export PATH=/Users/josh/usr/bin:$PATH   # ctrs docker on sentry
sh dev/n5/closure/run.sh                # both receipts
sh dev/n5/closure/run.sh size           # closure-size.txt only
sh dev/n5/closure/run.sh memory         # idle-memory.txt only
sh dev/n5/closure/closure-size.sh       # standalone
sh dev/n5/closure/idle-memory.sh        # standalone
sh dev/n5/closure/direct-throughput.sh  # direct-throughput.txt (quiet-window gate)
```

Targets:

- `macos-arm64` reference: runs natively on sentry with the pinned
  `aarch64-apple-darwin` XSH/XSHT pair.
- `arm64-linux-musl`: local ctrs docker, image `xnet-netns:alpine3.25-n3-arm64`,
  pinned `aarch64-linux-musl` XSH/XSHT pair.
- `x86_64-linux-musl`: stages a clean repo snapshot to `threadripper` over ssh
  and runs `sudo -n docker run` with image `xnet-netns:alpine3.25-n3`, pinned
  `x86_64-linux-musl` XSH/XSHT pair.

The drivers verify tool digests, container images and the source snapshot
before measuring and fail closed on mismatch. Overrides: `XNET_HOST`,
`XNET_STAGE`, `XNET_DARWIN_TOOLS`, `XNET_ARM_TOOLS`, `XNET_X86_TOOLS`,
`XNET_ARM_IMAGE`, `XNET_X86_IMAGE`, `XNET_ALLOW_DIRTY=1`,
`XNET_KEEP_SCRATCH=1`. Scratch lives under `.work/tmp/` (disposable) and is
removed on exit unless `XNET_KEEP_SCRATCH=1`.

## Files

- `run.sh` — host driver for both cheap gates.
- `closure-size.sh`, `idle-memory.sh` — per-receipt host drivers.
- `inside-size-linux.sh`, `inside-size-macos.sh` —
  measurement bodies for the size receipt.
- `inside-memory-linux.sh`, `inside-memory-macos.sh` —
  measurement bodies for the idle-memory receipt.
- `direct-throughput.sh`, `inside-direct-throughput.sh` — host driver and
  measurement body for the direct-throughput receipt.
- `common.sh` — pinned digests, tool paths and staging helpers.
- `receipts/closure-size.txt`, `receipts/idle-memory.txt`,
  `receipts/direct-throughput.txt` — generated receipts.
