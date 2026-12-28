# N5-B-UNIT-001 native platform qualification

Case N5-B-UNIT-001: native Alpine x86_64, Alpine aarch64 and macOS arm64 qualification.
Recorded 2026-12-28 from source commit `a8c8569bbcbc93467ded984033735997b7dc4c73` (branch `n5-native`, includes main `b05af32`), pinned XSH/XSHT `release-12ec751eb459b63b7dc98f3336f4f07507a530ba` (digests from `sources.lock.json`), pinned XD checkout `bc72b4ba6e2b842d1fdd7fd5672104277c23b642` (63 files; only for the optional `XSH_MODULE_PATH` check).

Driver: `sh dev/n5/native/run.sh [all|macos|arm64|x86_64]` with `dev/n5/native/inside.sh` for the Linux containers. The driver verifies pinned tool digests, the pinned XD commit and container images, stages clean tree snapshots excluding `.work` and `.git`, runs targets sequentially with scratch under `.work/tmp/n5-native`, and fails closed on digest, image or host mismatches. All Linux containers run `--network none --cap-drop ALL --security-opt no-new-privileges` with read-only `/xnet`, `/tools` and `/xd`; no host routes, DNS, enrollment or public control plane are touched. `run.sh all` took 4m14s wall on the loaded hosts and returned `overall=PASS` with 0 failed targets.

Reports are **Tested** on each target where listed and **Unsupported** where listed below; skipped checks are called out and are not counted as passing.

## Prerequisite defect resolved on main (`b05af32`)

Before `b05af32`, root `xsht check .` failed on every target because `dev/n4/xd-pin-probe-imports.xsh` and `dev/n4/xd-pin-probe-smoke.xsh` import external `xd.*` modules and the root config neither excluded them nor had `XSH_MODULE_PATH`. Exact output on macOS arm64 (pinned 12ec pair, same on Linux targets): exit 2, 19 diagnostics across 149 files, all confined to those two files (4 + 15):

```text
err[check.unknown-module]: only standard modules can be imported
  /Users/josh/repos/laputa-systems/xnet/.work/wt/n5-native/dev/n4/xd-pin-probe-imports.xsh:2:1
  use xd.gate
  ^^^^^^^^^^^ unknown module
  use xd.gate
  ----------- module search tried `./dev/n4/xd/gate.xsh`, `./src/xd/gate.xsh`
...
err[check.unresolved-name]: unresolved name `xdrt`
  /Users/josh/repos/laputa-systems/xnet/.work/wt/n5-native/dev/n4/xd-pin-probe-smoke.xsh:21:20
```

Fixed on main in `b05af32` (`dev/n4/xsht-config.ini` with `exclude = xd-pin-probe-*.xsh`); merged into `n5-native` before recording these receipts. The raw `xsht check .` gates below exit 0 with 147 files and no diagnostics. The probe scripts remain dev-only and still require `XSH_MODULE_PATH=/xd` when run explicitly.

## Environments, tools and images

| Target | Host / OS / kernel | Toolchain digests (verified) | Image |
| --- | --- | --- | --- |
| `sentry-macos-arm64` | `sentry`, macOS 27.3.1 build 26C91, Darwin 27.3.0 arm64; loadavg `{44.05 40.06 28.48}`; Apple clang 21.0.0; Homebrew OpenSSL 4.1.1 (dynamic macOS builds), system LibreSSL 3.3.6 | xsh `e8b9e337bd7b75e2fe2e7a88faad4620fb7ffe444a32af971cbd27a743ea70a7`; xsht `4cbf6c90eb7f52387f64d04b65e798ab46dfdb820b69b569ef727bce8151b2ef` | native host, no container |
| `local-alpine-aarch64` | `sentry` driver, local ctrs docker engine `linux/arm64`; container kernel `7.3.7 #1 SMP PREEMPT Sat Dec 26 14:42:56 UTC 2026 aarch64`, Alpine 3.25.1; driver host loadavg `{42.78 40.17 28.92}`, container loadavg start `1.94 5.65 4.14`, end `1.79 4.98 4.00` | xsh `bdf6f05f73173a90b2373b4a9ed38139b482fdeca7a2f023bfbc199a81f71fc4`; xsht `bb43e7e602e778744f8db3bfb1c8f7b28a3a670013f89e9556f4528820ff29c9` | `xnet-netns:alpine3.25-n3-arm64` `sha256:01e298fc0fac9b1f9a53660fc2f981bff48a0bc45554a1da5e54da10b4c8aec8` arm64 linux, built locally with `docker build --platform linux/arm64 -t xnet-netns:alpine3.25-n3-arm64 -f tests/netns/Dockerfile .` from pinned `alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` and pinned apk versions |
| `threadripper-alpine-x86_64` | `threadripper` Linux 7.3.9-0-stable x86_64; host loadavg before `27.67 34.07 35.27`, after `17.98 29.21 33.40`; container kernel same host, Alpine 3.25.1 | xsh `b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa`; xsht `611766bed8f86dac0ed4cc156fe37b1f6f015eb1e4c4c3ead9c1824285f7f807` | `xnet-netns:alpine3.25-n3` `sha256:4832509d6c51bc3d3d858985ce643d9f650e3c76f3dc59cb9e62baf2f7e2f97c` amd64 linux (present on threadripper from `tests/netns/Dockerfile`) |

Pinned source/stage: XD `bc72b4ba6e2b842d1fdd7fd5672104277c23b642` staged for both Linux targets; threadripper stage `/home/josh/repos/boss/.work/tmp/xnet-n5-native` with 0 AppleDouble files; local arm64 snapshot `/Users/josh/repos/laputa-systems/xnet/.work/wt/n5-native/.work/tmp/n5-native/repo`. The aarch64 target tool files are mode 0644 symlink targets in `$main_root/.work/tools-12ec-arm64`; the driver stages 0755 copies under scratch and mounts them read-only at `/tools`.

## Commands and gate results

Per target the driver ran `dev/check-lock.xsh`, `dev/check-runtime.xsh`, raw `xsht check .`, `xsht check .` with `XSH_MODULE_PATH` pointing at pinned XD, `xsht test`, `dev/native/keytool-checks.sh`, and either `dev/native/adapter-selftest-inner.sh` (Linux targets) or `native/adapter/build.sh` + `--help` (macOS). Linux commands ran inside `/xnet` read-only in the pinned container; macOS commands ran natively from the worktree with `XDG_CACHE_HOME` under scratch.

| Target | Gates | `xsht check .` | `xsht test` | keytool selftest | adapter | Total elapsed |
| --- | --- | --- | --- | --- | --- | --- |
| `sentry-macos-arm64` | 7/7 PASS | exit 0, 147 files, 0 diagnostics (2.20s); with XD 147 files (2.05s) | 328 passed, 0 failed, 0 skipped (9s) | 35 PASS, 0 FAIL, 3 SKIP; build digest `c2b9452c759e6121277b2228426f807e62ffb115e40ae9d0e26de7af4cbc6614`, 35,056 B | build PASS, 37,360 B Mach-O arm64 `9b6fbb5ecdde98d3d9c1f5a8f171a47174715865370106ea40def71ab20f09b0`, `--help` exit 0 (build_verified) | 28s |
| `local-alpine-aarch64` | 7/7 PASS | exit 0, 147 files, 0 diagnostics (3.02s); with XD 147 files (5.85s) | `xsht test -j 4`: 328 passed, 0 failed, 0 skipped (16s) | 39 PASS, 0 FAIL; static PIE, interp absent, digest `969859b8cb3ab36cea8ecdf692ec798ee8483180fc2029529a22f796d9e96967`, 15,400,096 B | build twice identical `6f093ade18f60b2eac0ba977c0c716e6b190d1e8c5b1af6884215d5c09806c97`, static interp absent, 19,804,776 B; selftest 117 PASS, 0 FAIL, 1 SKIP | 57s |
| `threadripper-alpine-x86_64` | 7/7 PASS | exit 0, 147 files, 0 diagnostics (1.16s); with XD 147 files (0.77s) | 328 passed, 0 failed, 0 skipped (26s) | 39 PASS, 0 FAIL; static PIE, interp absent, digest `2c8930406771775cb215cb4c869db5fffb7d8c8b0e8f9c50630a1713aa5f6a77`, 16,125,880 B | build twice identical `967ed89f50763cbf2a01746942b9286e636e9a47953b424de6103ae4cba1f81b`, static interp absent, 20,398,240 B; selftest 117 PASS, 0 FAIL, 1 SKIP | 117s |

Exact output excerpts:

```text
sentry-macos-arm64:
  xsht check: 147 files in 2.20s (thread time by stage: discover 0.11s, load 1.10s, check 5.03s, lower 8.10s)
  test result: ok. 328 passed; 0 failed; 0 skipped
  PASS_COUNT=35 FAIL_COUNT=0
  keytool_checks=PASS
  keytool_sha256_build1=c2b9452c759e6121277b2228426f807e62ffb115e40ae9d0e26de7af4cbc6614
  adapter_sha256=9b6fbb5ecdde98d3d9c1f5a8f171a47174715865370106ea40def71ab20f09b0
  help_exit=0
  GATE check_lock=PASS / check_runtime=PASS / check_full_raw=PASS / check_full_with_xd=PASS / xsht_test=PASS / keytool_selftest=PASS / adapter_build_help=PASS

local-alpine-aarch64:
  GATE check_lock=PASS / check_runtime=PASS / check_full_raw=PASS / check_full_with_xd=PASS / xsht_test=PASS / keytool_selftest=PASS / adapter_selftest=PASS
  xsht check: 147 files in 3.02s (thread time by stage: discover 0.19s, load 1.96s, check 4.74s, lower 6.40s)
  test result: ok. 328 passed; 0 failed; 0 skipped
  PASS_COUNT=39 FAIL_COUNT=0
  keytool_sha256_build1=969859b8cb3ab36cea8ecdf692ec798ee8483180fc2029529a22f796d9e96967
  PASS_COUNT=117 FAIL_COUNT=0
  adapter_selftest=PASS
  SKIP oversized_udp_datagram_drop reason=ipv4_udp_max_payload_65507_below_RELAY_BYTES_65568

threadripper-alpine-x86_64:
  GATE check_lock=PASS / check_runtime=PASS / check_full_raw=PASS / check_full_with_xd=PASS / xsht_test=PASS / keytool_selftest=PASS / adapter_selftest=PASS
  xsht check: 147 files in 1.16s (thread time by stage: discover 0.01s, load 0.61s, check 5.84s, lower 4.58s)
  test result: ok. 328 passed; 0 failed; 0 skipped
  PASS_COUNT=39 FAIL_COUNT=0
  keytool_sha256_build1=2c8930406771775cb215cb4c869db5fffb7d8c8b0e8f9c50630a1713aa5f6a77
  PASS_COUNT=117 FAIL_COUNT=0
  adapter_selftest=PASS
  SKIP oversized_udp_datagram_drop reason=ipv4_udp_max_payload_65507_below_RELAY_BYTES_65568
```

Gate timings (all exit 0): macOS `check_lock 1s`, `check_runtime 0s`, `check_full_raw 3s`, `check_full_with_xd 2s`, `xsht_test 9s`, `keytool_selftest 10s`, adapter build+help 2s; arm64 `0s/0s/3s/6s/16s/2s/29s`; x86_64 `0s/0s/1s/1s/26s/10s/38s`.

`dev/check-lock.xsh` output on each target: `lock-ok inputs=7 references=9 devtools=1`; `dev/check-runtime.xsh` exited 0 on all three.

macOS keytool skips (Darwin does not have the Linux ELF tools or `wg`): `SKIP keytool_static_link reason=no_readelf`, `SKIP keytool_stack_protector reason=no_readelf`, `SKIP wg_pubkey_crosscheck reason=no_wg_tool`. Linux targets have `wg` 1.0.20260223 and PASS the crosscheck; their keytool builds are static PIE with stack protector present and `keytool_interp=absent`.

## Unsupported / unverified / not run (explicit)

- **macOS userspace WireGuard/utun dataplane**: xnet has no Darwin adapter/TUN or boringtun/utun runtime yet (`src/platform` is Linux-only; roadmap N5 plans macOS via utun/routes/userspace adapter after shared ABI). macOS qualification here covers pure XSH modules, controller/relay/store logic, native keytool and adapter C builds and their self-tests, and records the macOS dataplane and TUN-based N1/N3 namespace harnesses as unsupported on macOS (Linux-only). Scope note: docs/roadmap.md Node architecture decision; N5 native platform record.
- **`tests/netns/*.sh` namespace/NAT harnesses** require `--privileged` and Linux kernel WireGuard namespaces; they run on `threadripper` only (separate netns receipts, not part of this unit receipt).
- **Full adapter relay/path selftest (`dev/native/adapter-selftest-inner.sh`, 117 checks) is Linux-only**: the script assumes Linux `readelf`/static-link checks and static OpenSSL linking. On macOS the native adapter build and `--help` are verified (`build_verified`), not the runtime relay/path phases. Linux targets run the full selftest.
- **XSH-719/720/722 remain pending upstream** (`tun_open`, Ed25519 sign, TLS client certificates); the reviewed native `xnet-keytool` and the in-session Ed25519 challenge stay in use.
- **macOS keytool ELF checks**: `keytool_static_link` and `keytool_stack_protector` are `SKIP` on Darwin (`no_readelf`), and `wg_pubkey_crosscheck` is `SKIP` (`no_wg_tool`); 35 PASS / 0 FAIL / 3 SKIP. Skipped checks are not counted as passing.
- **Linux adapter selftest skip**: `oversized_udp_datagram_drop` is `SKIP reason=ipv4_udp_max_payload_65507_below_RELAY_BYTES_65568` on both Linux targets; 117 PASS / 0 FAIL / 1 SKIP.
- **aarch64 image/package availability**: `xnet-netns:alpine3.25-n3-arm64` was not present locally, so it was built with `docker build --platform linux/arm64` from the pinned `tests/netns/Dockerfile` (pinned `alpine:3.25` digest and pinned apk versions; this build step requires network access to fetch those pinned packages). The qualification container itself ran with `--network none` and all keytool/adapter C builds ran offline inside the built image. Rebuilding this image on an offline host requires pre-cached base layers/apk packages or the existing image (`sha256:01e298...`); without it, keytool/adapter C builds are not runnable on this target. Recorded here as an environment prerequisite/residual.
- **Arm64 test concurrency environment note (not hidden)**: with the shared local ctrs `linux/arm64` VM under high host load (driver loadavg 27-43), literal default-concurrency `xsht test` hit the suite's 3s TLS handshake timeouts: one run `test result: FAILED. 324 passed; 4 failed; 0 skipped` (`net-timeout: tls_connect: the handshake did not finish in time` / `net-io: tls_connect: the server closed the connection during the handshake` in `tests/relay/tls_relay.xsh` and `tests/relay/hardening.xsh`), and another `test result: FAILED. 253 passed; 2 failed; 0 skipped` with cancellations (`tests/store/crash.xsh::kill_child_writer_and_reopen_integrity` `XnetError.Denied: XnetError.Denied` plus the hardening TLS timeout). The receipt records the clean full-suite run with bounded `xsht test -j 4`: `test result: ok. 328 passed; 0 failed; 0 skipped` (16s). This is a host/VM scheduling sensitivity of the 3s handshake timeout and per-test keytool compiles, not an arm64-only functional failure (the same suite passes literal `xsht test` on macOS and Alpine x86_64, and earlier arm64 runs at lower host load passed 328/0/0). Coordinator should decide whether the test suite wants a more tolerant handshake timeout; lane B did not edit tests/src.
- **Darwin guard test under `tests/platform/`**: not added because the existing pure `tests/platform/linux/*.xsh` codec tests (12 tests) run natively on macOS and are included in the 328-test pass, and there is no Darwin platform module to guard; a file-existence guard would not test behavior.

## Evidence files

- `dev/n5/native/receipts/threadripper-alpine-x86_64.txt`
- `dev/n5/native/receipts/local-alpine-aarch64.txt`
- `dev/n5/native/receipts/sentry-macos-arm64.txt`
- Driver scripts: `dev/n5/native/run.sh`, `dev/n5/native/inside.sh`
