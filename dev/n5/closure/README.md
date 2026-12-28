# N5 deployed-closure cheap gates (N5-E-BENCH-002)

Measurement only (`qualification_claim=false`) for the two cheap deployed-closure
gates in [docs/n5-n6-plan.md](../../../docs/n5-n6-plan.md) section 3:

- **Closure size** (`receipts/closure-size.txt`): exact byte sizes and digests
  of the shipped Linux client pieces per target — pinned XSH runtime, xnet
  source closure (`git ls-files src`, 48 files), transitional keytool, native
  adapter, runtime libraries — plus totals with and without keytool vs the
  2 MiB standalone-Linux-client target; macOS arm64 is a reference target.
- **Idle memory** (`receipts/idle-memory.txt`): idle userspace memory of the
  long-running processes xnet has today — pinned XSH runtime idle loop,
  native `xnet-adapter` idle, idle relay and controller servers on scratch
  loopback ports — plus XSH CLI one-shot load peaks, vs the 5 MiB target.

The third closure gate (>=95% native WireGuard direct throughput) belongs to
the `N5-E-BENCH-001` quiet benchmark window and is not measured here.

## Honest scope notes

- xnet has **no single unified long-running node/agent daemon** yet.
  `src/node/agent.xsh` and `src/node/node.xsh` are short-lived CLI commands;
  `node.xsh` starts one detached `xnet-adapter` per peer and exits. The best
  proxies for a running daemon are the native per-peer adapter and the
  long-running XSH relay/controller services (plus the XSH runtime idle loop
  as the floor for any long-running XSH xnet process).
- `xnet-keytool` is transitional (N6-B-UNIT-001) and is shown both with and
  without it in the size receipt.
- XSHT is test tooling only and is excluded from the shipped closure size.
- Linux binaries are static-pie musl; no shared runtime libraries enter the
  Linux closure. macOS keytool/adapter are dynamic and link Homebrew OpenSSL
  dylibs, which are listed and sized in the reference section.
- Linux targets run inside the pinned Alpine image with `--network none
  --cap-drop ALL --security-opt no-new-privileges` and loopback-only binds.
  No host networks, routes or DNS are modified. macOS reference processes bind
  loopback only and are stopped after measurement.
- Kernel memory (kernel WireGuard interface/peer state) is not measured here.

## Re-run

```sh
export PATH=/Users/josh/usr/bin:$PATH   # ctrs docker on sentry
sh dev/n5/closure/run.sh                # both receipts
sh dev/n5/closure/run.sh size           # closure-size.txt only
sh dev/n5/closure/run.sh memory         # idle-memory.txt only
sh dev/n5/closure/closure-size.sh       # standalone
sh dev/n5/closure/idle-memory.sh        # standalone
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
- `common.sh` — pinned digests, tool paths and staging helpers.
- `receipts/closure-size.txt`, `receipts/idle-memory.txt` — generated receipts.
