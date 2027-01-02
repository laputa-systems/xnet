# xnet — campaign handoff

## Resume update: 07c42cdad rebuild + requalification (2027-01-02)

- Rebuilt the optimized hybrid relay, hybrid-compiled XSH adapter and C adapter
  at main `f7f2393` (XSH pin `release-07c42cdad…`) using the tag's native-kit
  `native-lex` (`fe309e30…`, run 53221253073; the cos-733 worktree cache on
  threadripper was gone). Receipt
  `dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-f7f2393.txt`:
  relay `7cbf6f23…` 65,870,944 B (**119/131** functions, M3: 114), adapter
  `0a721944…` 64,593,344 B (**73/77** functions, M3: 48), C adapter
  `829ad19a…` 42,536 B (unchanged); goodput generator rebuilt with cargo 1.98.0
  (`f6735058…` 815,096 B). **Build gotcha**: the optimized binary must be
  built with `XSH_SOURCE_REVISION=07c42cdad…` or it refuses at startup
  (`its embedded proof revision does not verify` — the packaged
  `EMBEDDED_PROOF_IDENTITY` is set but a binary without the env has no baked
  revision).
- Requal receipts (measurement-only, `N6-B-UNIT-006` stays `implemented`):
  `dev/n6/goodput/receipts/xsh-adapter-07c4/summary.md` (+ `c-adapter/`,
  `compiled-xsh-adapter/`, `sampler/`), idle PSS
  `dev/n6/native-compile/receipts/xsh-adapter-idle-07c4-*.txt`, rebuilt-relay
  n3 `tests/netns/receipts/compiled-relay-rebuild-07c4/` and
  `dev/n6/native-compile/receipts/compiled-relay-rebuild-n3-f7f2393.txt`.
  - saturation: C control 343.39 (set 1) / 383.73 (set 2), interpreted
    183.55, **compiled 346.00 Mbps (+88.5% / 1.885×; 90.2% of C)**; adapter
    CPU 41,370 vs 78,735 ms/GiB; relay CPU 21,699 vs 39,719 ms/GiB; RTT p50
    374.8 vs 535.4 µs;
  - sweep: compiled relay-xsh **≥250 Mbps** (0.092% at 250), interpreted
    175 Mbps (0.406%; 200 → 1.379%, 250 → 14.027%); relay-c ≥250 Mbps;
  - idle PSS: compiled **29,450,240 B** (5.62× the 5 MiB target, FAIL) vs
    interpreted 22,274,048 B vs C 1,094,656 B;
  - sampler (1 kHz): **15,364/16,384 attributed (93.8%)** (was 2.2%), 73/77
    compiled, compiled share 100%; `wait_event` 66.36%, `relay_flush_tx`
    6.31% (1.62 GB alloc), `relay_process_rx` 5.65%, `drain_wg_nonblocking`
    5.42% (42.4 GB alloc), `relay_io_nonblocking` 4.60% (34.0 GB),
    `drain_underlay_nonblocking` 3.44% (31.3 GB); boundary 1.62M calls/40.1 s
    (wait_dispatch 22.88 s / 3,560 calls; drain sites 16.2/14.3/5.3 µs per
    call);
  - rebuilt-relay n3: **ALL 7 SECTIONS PASSED** (`relay-selection
    relay-mode=compiled sha256=7cbf6f23…` in every receipt).
- Docs updated: `docs/n6-execution-efficiency.md` (requal subsection),
  `docs/n6-adapter.md`, `docs/n6-qualification-workloads.md` §4,
  `docs/acceptance.md`, `docs/n5-n6-plan.md`, `conformance/cases.json`
  (`N6-B-UNIT-006` evidence/notes), this handoff.
- Threadripper: window scratch `win-*` and the fresh kit tools at
  `.work/tools/kit-07c42cdad` are removed after the receipts; `.work/tools/
  release-07c42cdad…` kept (2 min to re-copy). The 4 h soak r4 PASS
  (`b7670c4`, 7154e6e) stands as the daemon qualification (daemon sources
  identical across the pin bump).
- Still open/next: the same follow-ups as below (XSH-733 steps 4–5 closure
  specialization for the ≤2 MiB size and ≤5 MiB idle-PSS gates);
  `release-f129a622e` is 07c42cdad + #1950 only (pin held at 07c42cdad per
  CoS 03:02Z; next consolidated release is the bump candidate).
- **Allocation-free networking asks (principal steering 2027-01-02 ~10:30Z).**
  `docs/xsh-net-alloc-asks.md` (PR #64, main `5ef63a7`) lists the concrete
  XSH primitives xnet needs with the 07c42cdad sampler evidence (the three
  drain functions record 107.6 GB cumulative allocation, ~90 GB of it the
  runtime's per-call 64 KiB receive buffers). The XSH captain filed them as
  tickets XSH-791..797 in xsh PR #1983: 791 P1 receive without a per-call
  buffer (`recv_from_into`/`recv_from_view`/`recv_into`), 792 P2 typed
  `SocketAddr` + `send_to_addr`, 793 P2 `recv_batch`/`send_batch`
  (recvmmsg/sendmmsg), 794 P2 borrowed `Bytes.view` + `BytesBuf` +
  `concat_into`/`send_to_parts`, 795 P2 non-allocating would-block,
  796 P2 var-record field updates, 797 P3 `name_ok`/`mono_ms`. Queued as a
  lane batch right after the current native-lex/CI work.

## Resume update: XSH pin bump to release-07c42cdad (2027-01-02)

- The XSH captain published **`release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb`**
  complete (19 assets; Linux 00:11Z, Darwin 01:31Z) and xnet's pin moved to it:
  all six xsh/xsht inputs (digests/sizes in `sources.lock.json`, sidecar
  verified), script pin defaults and digest constants, docs. 168 commits after
  M3 `9dd90cb10`; includes `xsh#1944` XSH-777 recursive native-lex compilation,
  `xsh#1948` residual frames (`parse_as`/`emit_lines` on XTS; XTS 1758/1846
  compiled), `xsh#1946` XSH-784 stream field facts, `xsh#1949` xsht non-UTF-8
  macOS gate, `xsh#1950` xsht impact phases, `#1936`–`#1947` perf work. No
  portable release for 07c42cdad (portable references unchanged); releases
  stay unsigned; native kit run 53221253073 at the tag.
- Checks under the new darwin pair: `dev/check-lock.xsh` lock-ok, `dev/check-runtime.xsh`
  exit 0, `xsht check .` 236 files clean, `closure-check.xsh --check` ok
  (manifest `e96fcd7a…` unchanged), `xsht test` 458 passed / 3 failed / 1 skipped
  (pre-existing macOS-host failures).
- The 2027-01-01 release window (r4 PASS, dual-optimized bench) ran on M3
  `release-9dd90cb10`; the rebuilt hybrid binaries are unaffected (compiler
  revision `3765de693` unchanged).

## Resume update: 2027-01-01 release window (r4 soak PASS; dual-optimized XSH adapter measured)

- **r4 soak PASS** (`qualification-r4`, PR #60, main `b7670c4`; receipt
  `dev/n6/soak/receipts/qualification-r4/`): `N6_SOAK PASS duration_s=14424
  events=122 failures=0 pss_final_kb=10284 rss_max_kb=39224 fd_max=9
  cpu_ms_per_s_mean=25`, xnet `7154e6e`, 14:49:46Z–18:50:10Z, loadavg
  19.35→6.50; recovery p50/p95/max controller_outage 16,600/30,070/30,570 ms,
  nat_rebind 9,260/12,790/24,600 ms, relay_failure 4,220/10,310/11,650 ms,
  suspend_resume 3,110/4,130/7,840 ms. Residual unchanged (no relay→client
  keepalive; half-open binding up to 120 s idle; 45 s fallback bound).
- **M3 pin** `release-9dd90cb10…` (PR #59; `sources.lock.json` + scripts).
- **Rebuilt hybrid binaries at `7154e6e`/XSH `3765de693`**
  (`dev/n6/native-compile/receipts/compiled-relay-adapter-rebuild-7154e6e.txt`):
  optimized relay `527d28cc…` 65,226,856 B, optimized XSH adapter
  `55aecd1e…` 63,421,800 B (48/77 functions), C adapter `829ad19a…` 42,536 B.
  Slightly different bytes from the earlier `98c85743…`/`528876f0…` rebuild
  (same closures; package outdir path differs; not bit-reproducible).
- **Dual-optimized XSH adapter bench** (`dev/n6/goodput/receipts/xsh-adapter/summary.md`,
  `dev/n6/native-compile/receipts/xsh-adapter-hybrid-measured.txt`):
  - saturation (median 5): relay-c C control **375.77 Mbps**, relay-xsh
    interpreted 203.49, **relay-xsh compiled 275.92 Mbps (+35.6% / 1.36×)**;
    adapter CPU 54,282 vs 71,855 ms/GiB (−24.5%); relay CPU 27,741 vs 35,868;
    RTT p50 427 vs 412 µs; 73.4% of C control (interpreted 54.1%);
  - sweep 50–250 Mbps: sweep-relay-c ≥250 Mbps ≤1%; sweep-relay-xsh
    interpreted ≤1% 200 Mbps (250 → 9.787%), **compiled ≥250 Mbps (250 →
    0.587%)**, ≤0.1% 200 Mbps;
  - idle PSS: compiled **35,405,824 B** vs interpreted 21,743,616 B (+62.8%)
    vs C 1,085,440 B (`dev/n6/native-compile/receipts/xsh-adapter-idle-*.txt`);
  - traffic sampler (1 kHz): 16,384 samples, 353 attributed (2.2%), **100% of
    attributed in compiled functions** (name_ok 46.2%, encode_relay 20.4% +
    618.6 MB alloc, decode_relay 9.9%, decode_stream 9.6%, encode_send 4.5%);
    16,031 unattributed (interpreted loop); boundary ≈1.14 s (~10% of wall,
    2.4–2.9 µs/call). Compiler priorities: captured top-level variables;
    module handles as params/results; boundary cost; allocations;
    `native-lex coverage --hybrid`.
  - Not re-run: direct-xsh with the compiled adapter, netns n6-adapter-xsh
    with the knob; same-session interpreted-relay gate receipt.
- **Rebuilt-relay n3 parity** (`tests/netns/receipts/compiled-relay-rebuild/`,
  `compiled-relay-rebuild-n3-7154e6e.txt`): all 7 sections PASS with
  `--relay-bin` `527d28cc…` (`relay-mode=compiled` logged).
- Threadripper scratch from the window (`.work/tmp/win-*`, `n6-soak/r4`
  stage) was removed after the receipts were committed.

## Resume update: daemon-supervised relay loopback (2026-12-31)

On Xnet `acd7dbfe355867949d7bb7e4b6a33b909c20dd5e`,
`tests/relay/daemon-parity.xsh` passed in an unprivileged, network-none Linux
container with a 1 GiB limit. It runs the interpreted daemon and relay as a
control, then the hybrid daemon and relay on loopback port 28754. For each pair it generates local
identity keys, a validated cached peer map and relay grants; the controller is
deliberately unreachable. The real daemon reports sync failure, continues from
the cached state, and supervises the real C adapter in relay mode. A separate
beta TLS peer binds to the relay. The assertions check the adapter's alpha
binding, `to-daemon` arriving at the synthetic WireGuard UDP endpoint,
`from-daemon` arriving back at beta, and rejection of a send to `missing`.
After clean shutdown the relay log must show the alpha bind, two binds, one
rejection, two forwarded frames and zero backpressure. Both pairs passed;
the negative control does not depend on a packet timeout.

The hybrid binaries were built from XSH
`3765de693b1452436b02618079cadfa9dc3aa82f` and Xnet
`cf2ce3ae9ad10f813da1aeba3aaa99d444b56f12`. There are no changes under
`src/` or `native/` between that Xnet revision and `acd7dbfe`. The daemon
SHA-256 is `ee5f733d9522103e406ad87f32c3b4b98e39f6be60cf9cac522603f29df6ed34`;
the relay SHA-256 is
`2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4`.
The pinned interpreter and checker are `release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2`
with SHA-256 `a0a332d49c2f89129bb878865d9ae92c9e448893d992ff4a3bb37f01cc5a5ca1`
and `3c94380c0c9ec8f32a25b1bce88938febc6a9f2220d483634c6dec9ed5daacee`.
The scratch C adapter was compiled with Alpine GCC 15.2.0, dynamically linked
against the host's existing OpenSSL libraries, and has SHA-256
`289099b2aaae2ac3beff3e991c0857901e93d977c84e30b4dd0116324fe5e8c6`.
The container's runtime `libssl.so.3` and `libcrypto.so.3` SHA-256 values are
`8209a47c8a56c45ff5499e34b4e4a583520eb920ed3da76650bd3185ffe1b31c` and
`aafc347fdec4462d6162b962b30d82f07f84ecd1e771bac783be8d89a940b11d`.
The checked-in test CA, server certificate and key have SHA-256 values
`268963af3c1ef1f22e519e0917c15a261e1135cd2cf105facbc8964351163862`,
`d9e47d68a5f5cbaababe86689d5b8eb4f78a42233f7ccdcc3e99e9b33c0a9654`, and
`098b9adf12609c650333dd770d723fb67b4b1efa318260e154dbc2953b01df8d`,
respectively. The test generates fresh identity keys and uses a test-only relay
grant key; these are local fixtures, not enrolled or production credentials.

The first two runs timed out waiting for the relay's alpha frame line while
the process was still running. That was a test-oracle error: redirected frame
logs are buffered. The corrected test waits for the adapter's persisted
`relay_connects=1` and checks the relay log after exit. A subsequent admission
attempt timed out before the container started; the corrected two-way test and
then the test including the missing-peer negative control both passed.
Those runs used port 28753. The test was then moved to 28754 to avoid the
existing relay-launch test's port; a concurrent `-j 2` run of both test files
passed all four tests with the hybrid candidates supplied.
The first full-tree check under a 1 GiB container cap exited 137. A 2 GiB
retry revealed that the bind mount exposed a scratch Stuff policy checkout
under `.work`, so discovery included 856 unrelated files and failed. Masking
`.work` in the container produced a clean 233-file check and a suite result of
453 passed, 0 failed, 1 skipped; the skip is this opt-in adapter test without
its binary. The separate loopback run above supplied all binaries and passed.

Replay from the Xnet worktree, with the two debug candidates available at the
paths shown below. This uses the existing host compiler and libraries; verify
their availability first. The pinned image already contains the shared
libraries used at runtime.

```sh
tools=/home/josh/repos/laputa-systems/xnet/.work/tools/release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2
candidate=/home/josh/repos/laputa-systems/xsh/.work/wt/cos-733/.work/tmp
mkdir -p .work/tmp/daemon-parity/test
~/usr/bin/agent-admit --class agent --memory-max 1G --wait 120s -- \
  cc -O2 -Wall -Wextra -o .work/tmp/daemon-parity/xnet-adapter native/adapter/adapter.c -lssl -lcrypto
~/usr/bin/agent-admit --class agent --memory-max 1G --wait 1200s -- \
  docker run --rm --network none --memory 1g --memory-swap 1g --cpus 1 \
  --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$PWD:/xnet:ro" -v "$PWD/.work/tmp/daemon-parity/test:/scratch" \
  -v "$PWD/.work/tmp/daemon-parity/xnet-adapter:/adapter:ro" -v "$tools:/tools:ro" \
  -v "$candidate/xnet-daemon-bin:/daemon:ro" -v "$candidate/xnet-relay-bin:/relay:ro" \
  -w /xnet -e PATH=/tools:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin -e TMPDIR=/scratch \
  -e XNET_TEST_ADAPTER_BIN=/adapter -e XNET_TEST_DAEMON_BIN=/daemon -e XNET_TEST_RELAY_BIN=/relay \
  --entrypoint /tools/xsht oci.17166969.xyz/xsh/test@sha256:b95d844cc19c1534c80a0ee1908537fca29b9f972cf1dce8d36491669491d80f \
  test -j 2 tests/relay/launch.xsh tests/relay/daemon-parity.xsh
```

This proves daemon-supervised adapter transport over loopback with synthetic
cached state. It does not prove live controller enrollment or sync, kernel
WireGuard, network-namespace qualification, throughput, release provenance or
the static-musl requirement. The adapter in this run is dynamically linked and
the hybrid executables retain interpreter paths; none is a release artifact.
`N6-B-UNIT-004` and all existing qualification and owner gates remain open.

## Earlier resume update: compiled relay substitution (2026-12-31)

`XNET_RELAY_BIN` selects an absolute executable path in the netns and goodput relay launch
sites; unset retains the interpreter and invalid selections fail closed. The
goodput host driver stages a remote binary read-only using `--relay-bin` and a
new `--stage`; see `docs/n6-qualification-workloads.md`. Netns and soak host
drivers still need explicit staging support for automated parity runs.

On Xnet `cf2ce3ae9ad10f813da1aeba3aaa99d444b56f12`, an unoptimized XSH
`3765de693b1452436b02618079cadfa9dc3aa82f` hybrid relay candidate compiled
113/130 functions; the daemon candidate compiled 478/558. Their scratch
debug executables were respectively 185,766,144 bytes, SHA-256
`2bbf0d5fbcd2c14a6c4891e79c42852868384ef84125e3b1c959af7fbaaf6de4`,
and 192,455,512 bytes, SHA-256
`ee5f733d9522103e406ad87f32c3b4b98e39f6be60cf9cac522603f29df6ed34`.
In an unprivileged, network-none Linux container, the pinned `72cf45b24` XSH
interpreter and the compiled relay both passed the checked-in loopback TLS test:
two grants bound, a duplicate bind was rejected, and the original owner sent
`still-owner`. Both reported `accepted=3 binds=2 rejections=1
forwarded_frames=1 forwarded_bytes=27 backpressure=0`. The first scratch
test incorrectly expected 11 forwarded bytes; after correcting its accounting
to include the frame, both modes passed. Test inputs are the checked-in TLS
fixtures and `dev/n6/goodput/relay-launch-client.xsh`; reproduce with
`XNET_TEST_RELAY_BIN=/path/to/candidate xsht test tests/relay/launch.xsh`
inside an unprivileged container with the pinned XSH tool pair. Supplying
`XNET_TEST_CLIENT_BIN` also tests that client against the interpreted relay,
and against the compiled relay when both variables are set. The tested image was
`oci.17166969.xyz/xsh/test@sha256:b95d844cc19c1534c80a0ee1908537fca29b9f972cf1dce8d36491669491d80f`,
with networking disabled, all capabilities dropped and a 1 GiB memory limit.
The daemon's separate unprivileged test, against an unreachable controller,
observed one failed sync with 1,000 ms backoff and clean exit in both modes;
it did not connect to the relay. The relay clients in the TLS test were
interpreted. Those observations alone did not prove the binaries interoperate;
the later cached-state loopback proof is recorded above.

The separate `dev/n6/goodput/relay-launch-client.xsh` test client was also
packaged with the same XSH revision: 78/99 functions compiled, with 7 boundary
sites in 5 functions; its TLS client operations remain interpreted. The
unoptimized, unstripped x86-64 static PIE is 184,792,360 bytes, SHA-256
`55533cc26c2a285f6e81c7b7d3bb92d82e9cb19852c2626d52809369684194d6`.
In the same unprivileged network-none image, all four combinations of
interpreted or hybrid test client and interpreted or hybrid relay passed the
duplicate-bind and `still-owner` forwarding assertions with matching client
output and relay summary. This is a test client, not the daemon; the later
daemon-supervised cached-state proof is recorded above. A supplied client without
a relay override is tested against the interpreted relay; a deliberately
failing client makes the test fail.

For the test client, the offline build used one job, `CARGO_PROFILE_DEV_DEBUG=0`
and `CARGO_INCREMENTAL=0` in an isolated copy of the XSH source and target,
with the registry mounted read-only. After the setup below, package
`/xnet/dev/n6/goodput/relay-launch-client.xsh` into a fresh directory and build
`native-program` with that directory as `XSH_NATIVE_PROGRAM`. The initial
packaging attempt lacked its output directory; an unprivileged Cargo attempt
also found an empty rustup home, and another encountered a registry file it
could not read. A corrected 1 GiB build was killed while compiling XSH; the
9 GiB retry succeeded. No existing candidate binary or shared target was changed.

To reproduce the hybrid build, use the XSH checkout at the revision above and
Xnet at `cf2ce3ae9ad10f813da1aeba3aaa99d444b56f12`, mounted as `/work` and
`/xnet` in the Linux test environment. With cached Cargo dependencies and
`XSH_SOURCE_REVISION` unset, the build sequence is:

```sh
cd /work
export CARGO_PROFILE_DEV_DEBUG=0 XSH_MODULE_PATH=/xnet/src
export CARGO_TARGET_DIR=/work/.work/target
mkdir -p /work/.work/tmp/xnet-daemon /work/.work/tmp/xnet-relay
cargo build --locked --offline --jobs 1 --features native-lex --bin native-lex
/work/.work/target/debug/native-lex package --hybrid /xnet/src/node/daemon.xsh /work/.work/tmp/xnet-daemon
XSH_NATIVE_PROGRAM=/work/.work/tmp/xnet-daemon cargo build --locked --offline --jobs 1 --features native-lex --bin native-program
cp /work/.work/target/debug/native-program /work/.work/tmp/xnet-daemon-bin
/work/.work/target/debug/native-lex package --hybrid /xnet/src/relay/relay.xsh /work/.work/tmp/xnet-relay
XSH_NATIVE_PROGRAM=/work/.work/tmp/xnet-relay cargo build --locked --offline --jobs 1 --features native-lex --bin native-program
cp /work/.work/target/debug/native-program /work/.work/tmp/xnet-relay-bin

mkdir -p /work/.work/tmp/xnet-test-client
/work/.work/target/debug/native-lex package --hybrid /xnet/dev/n6/goodput/relay-launch-client.xsh /work/.work/tmp/xnet-test-client
CARGO_INCREMENTAL=0 XSH_NATIVE_PROGRAM=/work/.work/tmp/xnet-test-client cargo build --locked --offline --jobs 1 --features native-lex --bin native-program
cp /work/.work/target/debug/native-program /work/.work/tmp/xnet-test-client-bin
```

This is debug scratch evidence, not a deployment or qualification receipt;
netns parity, throughput, memory, target size and the held owner decisions
remain open. Existing receipts and the earlier partial soak remain unchanged.

## Historical wind-down (2026-12-30)

Status at the time: **final wind-down** under owner directive 2026-12-30T23:15Z. This file
is the durable resume point; read it first after a restart. Everything below
is in git on origin (`laputa-systems/xnet`); `.work/` is disposable.

## Current state

- **Main**: `f7f2393` (`Merge pull request #62 from
  laputa-systems/lane-xsh-pin-07c4`: PR #59 M3 pin, #60 r4 soak PASS, #61
  dual-optimized bench and #62 XSH pin bump to `release-07c42cdad` are
  merged; this PR adds the 07c42cdad rebuild + requalification receipts and
  docs on top), working tree clean.
- **XSH pin**: `release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb` (commit
  `07c42cdad`; published 2027-01-02T00:11:20Z, 19 assets incl. both
  `aarch64-apple-darwin`; 168 commits after M3 `9dd90cb10`, which is 39 after
  `8303f25fb` = 329 after XSH master `82c0f8037` where XSH-733 steps
  3a+3b+3c+3d merged; adds `xsh#1944` XSH-777 recursive native-lex
  compilation, `xsh#1948` residual frames (`parse_as`/`emit_lines` on XTS;
  XTS 1758/1846 compiled), `xsh#1946` XSH-784 stream field facts, `xsh#1949`
  xsht non-UTF-8 macOS gate, `xsh#1950` xsht impact phases and `#1936`–`#1947`
  perf work; M3's `xsh#1899` `darwin.hv`, `xsh#1900` verified executable-byte
  cache, `xsh#1908` Darwin `hv_vm_create` test fix and `xsh#1905` find
  ctime-year fix are included too; no portable release for 07c42cdad — only
  `portable-8303f25fb…` exists).
  `sources.lock.json` (6 xsh/xsht inputs), script pin defaults and docs are
  on that pin; tools cached under
  `.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb/`.
- **Closure manifest**: `dev/n6/native-compile/closure.json` SHA-256
  `e96fcd7a04effb0fa417e20ea4b249f3ff446ef233db94ad5770f2adef7f30dd`
  (44 reachable modules, 18,396 lines, 711,976 B; totals 62 / 24,138 /
  928,573 B; regenerated by PR #56; `closure-check.xsh --check` ok).
- **Matrix**: 90 cases = **77 passing / 7 implemented / 6 planned**
  (`conformance/cases.json`, `conformance/README.md`).
  Implemented: `N3-E-BENCH-001` (accepted-bounded), `N6-B-UNIT-003` (XSH
  adapter loop, C adapter still default), `N6-F-UNIT-004` (unified daemon),
  `N6-E-BENCH-002` (sustainable low-loss curves), `N6-B-UNIT-004` (compiled
  relay server; debug hybrid candidate, not passing), `N6-B-UNIT-005`
  (optimized hybrid execution-efficiency baseline), `N6-B-UNIT-006`
  (hybrid-compiled XSH adapter and dual-optimized configuration).
  Planned: `N6-B-UNIT-002` (native compilation), `N5-E-BENCH-002` (unpaced
  saturation), `N7-A-REVIEW-001`, `N7-E-NETNS-001`, `N7-E-NEG-001`,
  `N7-E-REVIEW-001` (N7 owner-gated).
- **Last checks** (M3 pinned pair above, on lane-xsh-adapter-bench over main `7154e6e`/`b7670c4`):
  `xsht check .` clean (236 files), `xsht test` 458 passed / 3 failed / 1
  skipped (the three failures — two in `tests/relay/launch.xsh`, one in
  `tests/relay/stage-host.xsh` — are the pre-existing macOS-host failures;
  they assume a Linux host), `dev/check-lock.xsh` `lock-ok inputs=7
  references=9 devtools=1`, `dev/check-runtime.xsh` exit 0,
  `closure-check.xsh --check` ok.

## What shipped (recent, 2026-12-30 UTC)

| PR | Main | Outcome |
| --- | --- | --- |
| #27 | `50ff64a` | Compiled `goodput` generator: saturation re-measure — kernel WG 4,785–5,714 Mbps; C direct 81.0–71.7% of WG; XSH direct 12.0%; relay C 146.5–158.3, relay XSH 135.2–144.0 Mbps. Old `net_bench` numbers (170 Mbps) shown generator-limited; old parity claims annotated. |
| #28 | `0787714` | Quiet-window confirmation + 1/2/4/8-flow scaling (kernel WG flat 5.3–6.0 Gbps; C direct 4.37→3.63 Gbps; relay unchanged). |
| #30 | `2650ccc` | M0b step-2 hybrid probe (measurement-only, `N6-B-UNIT-002` planned): hybrid 1,172/1,819 = 64.4%, strict 693, union 482/817 compiled; cross-checked with XSH. |
| #32 | `8aef9f0` | SDK rx-counter fix: `bytes_rx` counted retransmitted chunks; `ByteStream.received_bytes`; regression tests; 443 tests; `closure.json` regenerated. |
| #33 | `068fe72` | Unpaced DERP/Tailscale saturation (Go `tsudp`, MTU 1420): 1,892.83 Mbps median @ 1.15% loss vs xnet relay 146.5/135.2 (~12–13×, cross-session); harness `timeout 180`. |
| #34 | `7b1ad29` | M0b step-3a follow-up (XSH `xsh#1833`): hybrid 1,358/1,819 = 74.7%, strict 829/1,819 = 45.6%, union 566/817. |
| #35 | `921005f` | XSH pin bumped to `release-72cf45b24…` (carries 3a+3b) + XSH-733 status folded. |
| #36 | `b639b99` | Plan: compiled relay server as first-class qualification workload (`N6-B-UNIT-004`) + sustainable low-loss curves (`N6-E-BENCH-002`) — `docs/n6-qualification-workloads.md`, `docs/n6-goodput.md`. Gate numbers remain proposed until measured. |
| #37 | `4c9c390` | **NAT candidate lifecycle fix**: typed `CandidateTarget {endpoint, source: Configured|Advertised|Learned, last_answered_ms}`; `reconcile_candidates` ordered configured → advertised → learned within `MAX_CANDIDATES` (16), configured/advertised never evicted, stalest learned evicted at capacity, learned stale after `CANDIDATE_STALE_MS = 60 s` or 4 probe intervals, rediscovery on every authenticated answer; soak workaround removed (no `nat_used > 12` cap); smoke soak PASS with 26 fresh NAT identities (events 104, 0 failures). |
| #38 | `2f511d1` | Paced `goodput blast --rate-mbps` (token bucket, binary sha256 `ee91281c…`), `--wait-for-one` sink, sweep phases + `run-host.xsh --only sweep` + `sweep-summary.xsh`; **reduced, contended** sweep → `N6-E-BENCH-002` implemented: ≤1% loss points kernel WG 3500 Mbps, C direct 1000 (contended), XSH direct none in bracket, relay C 150, relay XSH 125 Mbps. |
| #39 | `be5cb3e` | Docs: live closure manifest SHA `22e1d882…` + XSH-733 3c merged status. |
| #40 | `d314fc1` | Combined 3a–3d M0b probe (XSH master `82c0f8037`, native-lex debug `c2e36022…`, xnet `2f511d1`, manifest `22e1d882…`): **hybrid 1,560/1,824 = 85.5%**, strict 902/1,824 = 49.5%, union 822 functions = **684 compiled / 138 interpreted** (closure 817 + embedded sqlite 5), 206 boundary sites in 116 functions, 16/44 modules fully compiled; **relay stack 52/59 hybrid** (relay/server 15/19, relay entrypoint 113/130). Receipt `dev/n6/native-compile/receipts/m0b-hybrid-probe-step3c.txt` + raw logs. |

Owner PRs merged along the way: #29 (`7df181e`, framing symlink), #31
(`ec6e04c`, fleet policy pin).

## In-flight / blocked (resume here, in order)

1. **XSH pin bump to the 3c release — RESOLVED (2027-01-01, lane-xsh-pin-cca95):
   pin is `release-9dd90cb10f2abd04420fc06fe99a5418b279f99a` (M3; commit
   `9dd90cb10`, published 2027-01-01T06:45:49Z, 19 assets incl. `aarch64-apple-darwin`,
   39 commits after `8303f25fb` = 329 commits after `82c0f8037`, carries
   XSH-733 3a–3d plus the Darwin test fixes and M3's `darwin.hv`,
   verified-byte cache and Darwin test fix). The previous step was
   `release-8303f25fb8bbb90a7e740ec895511c4a959f67ad` (commit `8303f25fb`,
   published 2027-01-01T00:17:47Z, 19 assets incl. `aarch64-apple-darwin`,
   329 commits after `82c0f8037`, carries XSH-733 3a–3d plus the Darwin test
   fixes). `release-cca95d9c2` carried 3a–3d on Linux only (its Darwin job
   failed at `Test Darwin target`: 17,772 passed / 7 failed — six raw-byte
   filename tests hitting APFS EILSEQ and one native-kit tar test; fixed by
   `xsh#1896` `91c90b4e6` and `43ed35631`); `release-0110bb2a0` and
   `release-6b34db544` also stayed Linux-only (14 assets).** History below
   kept for reference. `release-82c0f8037fe2991fd9175463bff5958a47241e33` (published
   2026-12-30T22:48:45Z, commit `82c0f8037` = all four XSH-733 steps 3a–3d)
   has only 14 assets so far: Linux `xsh`/`xsht` for `x86_64-linux-musl` and
   `aarch64-linux-musl`, `SHA256SUMS`, `crabc-sysroot-receipts.json`,
   `core-…tar.xz(.sha256)`. The `aarch64-apple-darwin` assets are missing
   (the release job's Darwin package failed at 22:06Z when the smolrunner
   worker on m1-max was stopped during wind-down; the XSH captain is
   rerunning the failed job). **Do not pin `release-7090295ae…`** — it is
   3a+3b+3d without 3c.
   - Resume: poll `gh api 'repos/laputa-systems/xsh/releases?per_page=10'`
     for a release whose commit contains `82c0f8037`
     (`gh api repos/laputa-systems/xsh/compare/82c0f8037...<sha> --jq .status`
     = ahead/identical). When all six xsh/xsht assets exist
     (`xsh`/`xsht` × `aarch64-apple-darwin`, `x86_64-linux-musl`,
     `aarch64-linux-musl`): download them into
     `.work/tools/release-<full-sha>/`, verify each against its `.sha256`
     sidecar and size, bump `sources.lock.json` (6 inputs), every script pin
     default/digest (`grep -rl "72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2"
     --exclude-dir=.work .`, ~28 files), and current-pin docs
     (`docs/xsh-capabilities.md`, `docs/n6-native-compilation.md` status);
     run `dev/check-lock.xsh`, `dev/check-runtime.xsh`, `xsht check .`,
     `xsht test` under the new darwin pair; commit, PR, merge.
   - Playbook: `git show a6d821e` and `git show 05694a3` (previous pin bumps,
     PR #20 and PR #35).
2. **4-hour qualification soak — PASS on the fixed tree (`qualification-r4`,
   2027-01-01).** `dev/n6/soak/receipts/qualification-r4/` (xnet `7154e6e`,
   XSH M3 pin, container `xnet-soak-qualification-r4-1798814961`, 14:49:46Z to
   18:50:10Z, 14,424 s, loadavg 19.35 → 6.50): `N6_SOAK PASS duration_s=14424
   events=122 failures=0 pss_final_kb=10284 rss_max_kb=39224 fd_max=9
   cpu_ms_per_s_mean=25`; 122 events (30 suspend_resume, 31 nat_rebind, 31
   controller_outage, 30 relay_failure) all ok, recovery p50/p95/max
   controller_outage 16,600/30,070/30,570 ms, nat_rebind
   9,260/12,790/24,600 ms, relay_failure 4,220/10,310/11,650 ms,
   suspend_resume 3,110/4,130/7,840 ms; pss_peak 20,564 kB, adapter_pss_peak
   4,404 kB. Residual unchanged: no relay→client keepalive; a half-open
   binding can hold a device until `idle_timeout_ms` (120 s). 45 s fallback
   bound unchanged. Earlier attempts: `qualification-r3` (stopped for the
   host at 3 h 52 m, 117 events, 1 failed: idx 34 NAT fallback timeout k9,
   root cause fixed in #52 `48864c2`), `qualification-r2-partial` (lifted at
   3 h 36 m, 106 events, 2 failed), and the pre-#37 passing receipt
   `dev/n6/soak/receipts/n6-daemon-soak.txt` (14,403 s, 115 events, 0
   failures). No soak is running; threadripper is released again for the
   window.
   - The release-window runbook [n6-release-window-runbook.md](n6-release-window-runbook.md)
     is the record of the 2027-01-01 window (steps 0–3).

3. **XSH-733 steps 4–5 — upstream, pending.** Steps 1–3d are in XSH master
   (`82c0f8037`). Remaining: closure specialization / runtime trimming and
   the first compiled xnet executables (client **and relay server**).
   On the first compiled binary:
   `xsh dev/n6/native-compile/measure.xsh --mode compiled-candidate --binary
   PATH` (gates: ≤2 MiB standalone, idle PSS ≤5 MiB, direct throughput ≥95%
   of kernel WG — the old 99–101% parity claims were generator-limited, see
   `docs/n6-goodput.md`), plus the relay path per
   `docs/n6-qualification-workloads.md` (`N6-B-UNIT-004`: relay parity via
   `XNET_RELAY_BIN` substitution in `tests/netns/n3.sh`, saturation +
   sustainable throughput, CPU/GiB, idle PSS, size reported — gate numbers
   stay proposed until the first receipt).
4. **Owner-gated / deferred**: N7 (all four cases, owner-gated);
   `N5-E-BENCH-002` (unpaced saturation gate — blocked on XSH-733, old
   numbers generator-limited); `N6-B-UNIT-003` stays `implemented` (C
   adapter remains default; A3 retirement deferred, see
   `docs/owner-decisions.md`); full quiet sustainable-throughput sweep
   (`run-host.xsh --only sweep --repeats 5`, full point brackets incl.
   XSH-direct 250–1000 Mbps, quiet host) to move `N6-E-BENCH-002` toward
   passing.

## Wind-down cleanup (2026-12-30 ~23:15Z)

- **Sentry (local)**: removed stale native-lex probe copies in
  `.work/tmp/m0-probe-bin`, stale m0-probe scratch (`.work/tmp/probe-*`,
  ~72 MB), superseded XSH tool cache `release-74558946…` (188 MB) and
  `tools/xsh.part`; remaining `.work/` ≈ 236 MB (pinned tools cache
  `release-72cf45b24…` 190 MB, coordinator + soak4h worktrees 43 MB);
  `ctrs` image `xnet-netns:alpine3.25-n3-arm64` (456 MB) removed — it is the
  current local arm64 qualification image and rebuildable from
  `tests/netns/Dockerfile`; worktrees retired except `coordinator` (working
  copy) and `soak4h` (removed after the partial soak receipt was collected).
  Earlier in the day: ctrs duplicate tag `xnet-netns:alpine3.25-n3-local`
  untagged; host `.work` trimmed from 2.2 GB to ~0.24 GB.
- **Threadripper**: removed all stale stage dirs under
  `/home/josh/repos/laputa-systems/xnet/.work/tmp/` except the live soak
  staging (5.7 GB freed, incl. the 5.4 GB DERP build stage
  `n3-derp-build-1131238` — refetchable by
  `tests/netns/tailscale_bench_host.sh`); retired the merged
  `.work/wt/link` worktree; removed five superseded XSH tool caches
  (`release-72cf45b24` kept, 76 MB); removed superseded image
  `xnet-netns:alpine3.25-n2` (480 MB); kept the current qualification image
  `xnet-netns:alpine3.25-n3` (481 MB, rebuildable from
  `tests/netns/Dockerfile`; in use by the soak until it ends); threadripper
  disk free 100 → 195 GiB.
- **m1-max**: the xnet checkout (`~/repos/laputa-systems/xnet`, 16 MB) was
  removed at 21:42Z under the CoS wind-down note; nothing of xnet runs there
  and no xnet script references m1-max. (m1-max's smolrunner serves CI
  labels; xnet captains do not use the host.)
- **Kept**: pinned XSH tools cache `release-72cf45b24…` (sentry + threadripper),
  `coordinator` worktree, the `xnet-netns:alpine3.25-n3` image on
  threadripper, and the repo checkouts.

## How to resume

1. `git fetch origin && git log --oneline -5` (expect `2d4f285` or later).
2. `xsht` pair: `.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb/`;
   `xsht check .` → clean (236 files), `xsht test` → 458 passed / 3 failed /
   1 skipped on macOS (3 pre-existing Linux-host test failures).
3. Work the In-flight list in order: (1) XSH pin bump — resolved, see item 1;
   (2) clean 4h soak re-run on threadripper; (3) XSH-733 steps 4–5 admission
   (client + relay compiled binaries); (4) full quiet sustainable-throughput
   sweep.
4. Everything durable is in git: receipts under `dev/**/receipts/`, docs in
   `docs/` (`docs/acceptance.md` is the gate ledger, `docs/n5-n6-plan.md` the
   plan, `docs/owner-decisions.md` the owner record, `docs/n6-goodput.md`
   throughput, `docs/n6-native-compilation.md` + `docs/n6-qualification-workloads.md`
   native compilation, `docs/n6-daemon.md` daemon/soak).
