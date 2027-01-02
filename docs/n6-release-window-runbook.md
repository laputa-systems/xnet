# Threadripper release-window runbook (pre-staged 2027-01-01)

**Status: executed 2027-01-01 on M3 `release-9dd90cb10…`** (steps 0–3 ran:
r4 soak PASS, dual-optimized bench, n3 parity; see the handoff and
`docs/n6-execution-efficiency.md`). The pin has since moved to
`release-07c42cdad…` (2027-01-02) — substitute that tag and its digests from
`sources.lock.json` in the step-0/step-1 blocks below when reusing this
runbook.

Prepared while threadripper is reserved by the principal (read-only checks
only on the host; nothing was started there). It turns the release window
into one pass: preconditions, rebuild the hybrid binaries, launch the clean
4 h qualification soak `r4`, then the dual-optimized XSH adapter bench and
the traffic sampler profile. Every command was checked on sentry against
`--help`/source where possible; host-dependent values are marked *verify*.
Sentry-side `--help`/usage checks with the pinned `release-9dd90cb10…` (M3) pair:
`dev/n6/soak/run-host.xsh --help`, `dev/n6/goodput/run-host.xsh --help`,
`dev/n6/goodput/measure.xsh --help`, `dev/n6/native-compile/adapter-profile.xsh
--help`, plus the source reads for the env names and digests quoted below.

State this runbook assumes (2027-01-01 07:20Z, XSH M3 pin): main `2d4f285`,
XSH pin `release-9dd90cb10f2abd04420fc06fe99a5418b279f99a` (M3, 19 assets,
published 2027-01-01T06:45:49Z; 39 commits after `8303f25fb`), closure
manifest `e96fcd7a…` (44 / 18,396 lines / 711,976 B; unchanged by the pin
bumps). The relay and adapter closures are unchanged since `d21efec` (the
source the rebuilt binaries were built from, sha256 `98c85743…` relay,
`528876f0…` adapter, `829ad19a…` C adapter): `git diff d21efec..2d4f285
--stat -- src/relay src/adapter src/contracts native` is empty; the only
`src/` change since is `src/node/{agentlib,apply,lib}.xsh` (PR #55 adapter
launch knob, outside the relay/adapter closures), and the closure manifest
still matches. A rebuild from the same cache should therefore reproduce
those digests (record what you actually get; cargo is not promised
bit-reproducible; the daemon hybrid binaries are not rebuilt here).

## Threadripper preconditions (checked read-only 01:38Z)

- `~/repos/laputa-systems/xnet/.work/tmp` empty; `.work/tools` holds only
  the old `release-72cf45b24…` — **copy the M3 pin's x86_64 xsh/xsht**
  (step 0; 32,149,608 B `e5aba37f…` xsh, 48,425,704 B `2d792c24…` xsht).
- xnet clone at `83f862a` (staging is done from sentry by the host drivers;
  only the direct builds need a source tree on the host — step 1 uses
  `git fetch` + a worktree).
- Docker image `xnet-netns:alpine3.25-n3` was deleted during cleanup: the
  soak driver (`dev/n6/soak/run-host.xsh`) rebuilds it from the staged
  repo's `tests/netns/Dockerfile` when missing, so **the soak must run
  before any goodput run** (the goodput driver only inspects the image).
- Goodput generator binary deleted: rebuild with `dev/n6/goodput/build.xsh`
  (step 1).
- `oci.17166969.xyz/xsh/test@sha256:b95d844c…` (native-lex build container)
  was not listed by `docker images` at 01:38Z — *verify*, and
  `sudo -n docker pull oci.17166969.xyz/xsh/test@sha256:b95d844c…` if absent.
- XSH `cos-733` worktree cache intact: `…/cos-733/.work/target/debug/native-lex`
  (2.4 GB target) and `…/cos-733/.work/tmp/optimized/{cargo,target}` (948 MB).
- Disk `33.6G` free (98% used) — remove `win-*` scratch on threadripper at
  the end of the window.

## Environment (sentry, from the clean main checkout `~/repos/laputa-systems/xnet`)

```sh
D=/Users/josh/repos/laputa-systems/xnet/.work/tools/release-9dd90cb10f2abd04420fc06fe99a5418b279f99a
PIN=release-9dd90cb10f2abd04420fc06fe99a5418b279f99a
T=/home/josh/repos/laputa-systems/xnet
COS=/home/josh/repos/laputa-systems/xsh/.work/wt/cos-733
TESTIMG=oci.17166969.xyz/xsh/test@sha256:b95d844cc19c1534c80a0ee1908537fca29b9f972cf1dce8d36491669491d80f
XSH_X86_SHA=e5aba37fe0a5d0673f47422f4be63c1d586c615d1b9896cdec93ffca3526fc69
XSHT_X86_SHA=2d792c24f6213603713b0e3f559c3d6ebbf08319abf22b21ca78345808d8ebc9
GOODPUT_SHA=ee91281c0a528ca644c09fb0c78944f9c7be3cf1e3c2fcab905fd2e78205e886
```

`sentry` is the macOS machine this checkout lives on; `threadripper` is the
ssh host for all `ssh threadripper …` commands.

## Step 0 — tools and preconditions on threadripper (~2 min)

```sh
ssh threadripper "mkdir -p $T/.work/tools/$PIN"
scp "$D/xsh-release-$PIN-x86_64-linux-musl" "$D/xsht-release-$PIN-x86_64-linux-musl" "threadripper:$T/.work/tools/$PIN/"
ssh threadripper "cd $T/.work/tools/$PIN && mv xsh-release-$PIN-x86_64-linux-musl xsh && mv xsht-release-$PIN-x86_64-linux-musl xsht && chmod +x xsh xsht && sha256sum xsh xsht"
# expect: $XSH_X86_SHA  xsh   and   $XSHT_X86_SHA  xsht
ssh threadripper "test -x $COS/.work/target/debug/native-lex && ls -d $COS/.work/tmp/optimized/cargo $COS/.work/tmp/optimized/target && echo cos-733-ok; sudo -n docker image inspect $TESTIMG >/dev/null 2>&1 && echo testimg-present || echo testimg-missing"
# if testimg-missing: ssh threadripper "sudo -n docker pull $TESTIMG"
ssh threadripper "df -h / | tail -1"
```

The soak and goodput host drivers resolve the remote tools default to
`$T/.work/tools/$PIN` and the local default to the main checkout's
`.work/tools/$PIN` (the soak driver falls back to the git common dir), so
the new names line up without extra flags.

## Step 1 — rebuild the goodput generator and the hybrid binaries (~12 min; before r4 so r4 runs on a quiet host)

```sh
# source tree at current main on threadripper (for the docker /xnet:ro mounts)
ssh threadripper "cd $T && git fetch -q origin && git worktree add -f --detach .work/tmp/win-src origin/main"
ssh threadripper "mkdir -p $T/.work/tmp/win-bin $COS/.work/tmp/win-bin"
```

Goodput generator (cargo on threadripper, ~1–2 min):

```sh
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/build.xsh
# expect binary-sha256=$GOODPUT_SHA, path $T/.work/tmp/n6-goodput-target/release/goodput
```

Hybrid relay (optimized) and XSH adapter (optimized) — package into the
cos-733 worktree (`/work`), build with its cargo cache, copy out:

```sh
# relay, optimized hybrid
ssh threadripper "set -eu
sudo -n nice -n 5 docker run --rm --network none --memory 2g \
  -v $COS:/work -v $T/.work/tmp/win-src:/xnet:ro -w /work -e XSH_MODULE_PATH=/xnet/src $TESTIMG \
  sh -c 'rm -rf /work/.work/tmp/win-bin/relay-opt && mkdir -p /work/.work/tmp/win-bin/relay-opt && /work/.work/target/debug/native-lex package --hybrid /xnet/src/relay/relay.xsh /work/.work/tmp/win-bin/relay-opt'
nice -n 5 /home/josh/usr/bin/agent-admit --class agent --memory-max 9G --wait 120s -- \
  docker run --rm --network none --memory 9g \
  -v $COS:/work -v $T/.work/tmp/win-src:/xnet:ro -w /work \
  -e XSH_MODULE_PATH=/xnet/src -e XSH_NATIVE_PROGRAM=/work/.work/tmp/win-bin/relay-opt \
  -e CARGO_HOME=/work/.work/tmp/optimized/cargo -e CARGO_TARGET_DIR=/work/.work/tmp/optimized/target \
  -e CARGO_PROFILE_RELEASE_DEBUG=0 $TESTIMG \
  sh -c 'cd /work && cargo build --locked --offline --jobs 4 --release --features native-lex --bin native-program'
cp $COS/.work/tmp/optimized/target/release/native-program $T/.work/tmp/win-bin/xnet-relay-optimized
"
# XSH adapter, optimized hybrid
ssh threadripper "set -eu
sudo -n nice -n 5 docker run --rm --network none --memory 2g \
  -v $COS:/work -v $T/.work/tmp/win-src:/xnet:ro -w /work -e XSH_MODULE_PATH=/xnet/src $TESTIMG \
  sh -c 'rm -rf /work/.work/tmp/win-bin/adapter-opt && mkdir -p /work/.work/tmp/win-bin/adapter-opt && /work/.work/target/debug/native-lex package --hybrid /xnet/src/adapter/loop.xsh /work/.work/tmp/win-bin/adapter-opt'
nice -n 5 /home/josh/usr/bin/agent-admit --class agent --memory-max 9G --wait 120s -- \
  docker run --rm --network none --memory 9g \
  -v $COS:/work -v $T/.work/tmp/win-src:/xnet:ro -w /work \
  -e XSH_MODULE_PATH=/xnet/src -e XSH_NATIVE_PROGRAM=/work/.work/tmp/win-bin/adapter-opt \
  -e CARGO_HOME=/work/.work/tmp/optimized/cargo -e CARGO_TARGET_DIR=/work/.work/tmp/optimized/target \
  -e CARGO_PROFILE_RELEASE_DEBUG=0 $TESTIMG \
  sh -c 'cd /work && cargo build --locked --offline --jobs 4 --release --features native-lex --bin native-program'
cp $COS/.work/tmp/optimized/target/release/native-program $T/.work/tmp/win-bin/xnet-adapter-optimized
"
# C adapter (threadripper host Alpine GCC, dynamically linked musl against host OpenSSL) and digests
ssh threadripper "set -eu
cd $T/.work/tmp/win-src && cc -O2 -Wall -Wextra -o $T/.work/tmp/win-bin/xnet-adapter native/adapter/adapter.c -lssl -lcrypto
cd $T/.work/tmp/win-bin && sha256sum xnet-relay-optimized xnet-adapter-optimized xnet-adapter && stat -c '%s %n' xnet-relay-optimized xnet-adapter-optimized xnet-adapter
"
```

Expected (record actual): `xnet-relay-optimized` 65,226,984 B `98c85743…`,
`xnet-adapter-optimized` 63,421,800 B `528876f0…`, `xnet-adapter` (C)
42,536 B `829ad19a…`. Package counts: relay 114/131 functions, adapter
48/77. If the hashes differ, record them in a new receipt
`dev/n6/native-compile/receipts/relay-adapter-rebuild-<main-sha>.txt` (same
shape as `compiled-relay-rebuild-48864c2.txt`, with the new main SHA and
digests) — later receipts name the digests they ran.

## Step 2 — clean 4 h qualification soak `r4` (start right after step 1)

From a fresh worktree at main (the host drivers pack this worktree and
refuse a dirty tree):

```sh
cd /Users/josh/repos/laputa-systems/xnet
git worktree add -q --detach .work/wt/win-soak main
cd .work/wt/win-soak
PATH="$D:$PATH" "$D/xsh" dev/n6/soak/run-host.xsh --detach --label qualification-r4 \
  --local-tools "$D" --tools "$T/.work/tools/$PIN"
```

It stages the worktree to `$T/.work/tmp/n6-soak/xnet-soak-qualification-r4-<epoch>`,
rebuilds `xnet-netns:alpine3.25-n3` from the staged repo (so the goodput
runs later find the image), starts the container and prints `name=`,
`receipt-dest=` (`$PWD/dev/n6/soak/receipts/qualification-r4`) and the exact
`--status` / `--collect` resume lines. Progress any time:

```sh
PATH="$D:$PATH" "$D/xsh" dev/n6/soak/run-host.xsh --status --name <container> \
  --stage "$T/.work/tmp/n6-soak/<container>" --dest "$PWD/dev/n6/soak/receipts/qualification-r4" --local-tools "$D"
```

After 4 h (`sleep`/wait ~14 400 s; the event loop ends on its own):

```sh
PATH="$D:$PATH" "$D/xsh" dev/n6/soak/run-host.xsh --collect --name <container> \
  --stage "$T/.work/tmp/n6-soak/<container>" --dest "$PWD/dev/n6/soak/receipts/qualification-r4" --local-tools "$D"
```

- PASS = `N6_SOAK PASS duration_s=14400 … failures=0`. Then merge main into
  the worktree, commit `dev/n6/soak/receipts/qualification-r4/` + docs: r4
  entry in `docs/n6-daemon.md` soak section, `docs/acceptance.md`
  N6-E-UNIT-001 row ("clean r4 on the fixed tree: PASS …"), `cases.json`
  evidence/notes, `dev/n6/soak/README.md`, `docs/handoff.md` item 2, and note
  the residual (no relay→client keepalive; half-open binding up to 120 s
  idle). PR → Fleet policy → merge, retire worktrees.
- FAIL = record honestly as r3 did (NOTES.md with the failing event, bound
  unchanged at 45 s — do not widen it to mask a bug), open a fix lane.
- Do not run step 3's benchmarks until the r4 container has exited.
- Optional short smoke after r4: `dev/n6/soak/run-host.xsh --smoke
  --local-tools "$D" --tools "$T/.work/tools/$PIN"` (~1 h, receipt under
  `dev/n6/soak/receipts/smoke/`) on the fixed tree.

## Step 3 — dual-optimized XSH adapter bench + idle PSS + sampler profile (after r4 exits; quiet host)

Receipts under `dev/n6/goodput/receipts/xsh-adapter/`, fresh `--stage`
dirs (the goodput driver refuses a reused stage that already holds
`relay-bin`/`adapter-bin`), image `xnet-netns:alpine3.25-n3` (built in
step 2), generator `$T/.work/tmp/n6-goodput-target/release/goodput`.

1. **C-adapter control** (optimized relay, no `--adapter-bin`; the
   `relay-xsh` row here is the *interpreted* XSH adapter reference):

```sh
cd /Users/josh/repos/laputa-systems/xnet/.work/wt/win-runbook   # clean worktree at main
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only relay-c,relay-xsh --repeats 5 --duration-ms 2000 \
  --relay-bin $T/.work/tmp/win-bin/xnet-relay-optimized \
  --receipt-dest dev/n6/goodput/receipts/xsh-adapter/c-adapter --stage $T/.work/tmp/win-goodput-c
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only sweep-relay-c,sweep-relay-xsh --repeats 5 --duration-ms 2000 \
  --sweep-rates 50,75,100,125,150,175,200,250 \
  --relay-bin $T/.work/tmp/win-bin/xnet-relay-optimized \
  --receipt-dest dev/n6/goodput/receipts/xsh-adapter/c-adapter --stage $T/.work/tmp/win-goodput-c-sweep
```

2. **Dual-optimized** (compiled XSH adapter + optimized relay; `relay-c`
   stays on the C adapter, `relay-xsh` uses the compiled adapter — the
   driver mounts it at `/xnet-adapter-xsh`, sets `XNET_XSH_ADAPTER_BIN` and
   records `xsh_adapter_bin`/`xsh_adapter_sha256` in the wrapper):

```sh
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only relay-c,relay-xsh --repeats 5 --duration-ms 2000 \
  --relay-bin $T/.work/tmp/win-bin/xnet-relay-optimized \
  --adapter-bin $T/.work/tmp/win-bin/xnet-adapter-optimized \
  --receipt-dest dev/n6/goodput/receipts/xsh-adapter/compiled-xsh-adapter --stage $T/.work/tmp/win-goodput-xad
PATH="$D:$PATH" "$D/xsh" dev/n6/goodput/run-host.xsh \
  --only sweep-relay-c,sweep-relay-xsh --repeats 5 --duration-ms 2000 \
  --sweep-rates 50,75,100,125,150,175,200,250 \
  --relay-bin $T/.work/tmp/win-bin/xnet-relay-optimized \
  --adapter-bin $T/.work/tmp/win-bin/xnet-adapter-optimized \
  --receipt-dest dev/n6/goodput/receipts/xsh-adapter/compiled-xsh-adapter --stage $T/.work/tmp/win-goodput-xad-sweep
```

   Optional direct path (compiled adapter without relay):
   `--only direct-xsh,sweep-direct-xsh` with the same `--adapter-bin` (no
   `--relay-bin`); fresh stages. The driver runs
   `dev/n6/goodput/sweep-summary.xsh` on the receipt dir after each sweep
   and prints load1 before/after + `quiet`/`uncontended` in each wrapper.

3. **Idle PSS of the compiled XSH adapter** (Linux PSS; runs on threadripper
   host, binary is static PIE). `measure.xsh --spawn` runs
   `<binary> <spawn-args…>`, samples `/proc/<pid>/smaps_rollup`, then
   terminates it:

```sh
ssh threadripper "cd $T/.work/tmp/win-src && XSH_MODULE_PATH=$T/.work/tmp/win-src/src \
  $T/.work/tools/$PIN/xsh dev/n6/native-compile/measure.xsh --mode compiled-candidate \
  --binary $T/.work/tmp/win-bin/xnet-adapter-optimized \
  --spawn --spawn-arg xnet-adapter --spawn-arg --wg-bind --spawn-arg 127.0.0.1:52840 \
  --spawn-arg --wg-upstream --spawn-arg 127.0.0.1:51820 \
  --spawn-arg --underlay-bind --spawn-arg 127.0.0.1:52841 \
  --spawn-arg --underlay-peer --spawn-arg 127.0.0.1:52842 \
  --spawn-arg --state --spawn-arg /tmp/xnet-adapter-idle.state \
  --out /tmp/xnet-adapter-idle.txt && tail -5 /tmp/xnet-adapter-idle.txt"
```

   *verify* the spawn-arg shape against `dev/n6/native-compile/measure.xsh`
   (`spawn-arg` list: first is argv0 `xnet-adapter`, then the flags; the
   adapter writes state/dumps on SIGHUP and exits on SIGTERM, which
   `measure.xsh` sends). Pull the receipt back with scp to
   `dev/n6/native-compile/receipts/xsh-adapter-hybrid-idle.txt`.

4. **Traffic sampler profile** (one relay-xsh saturation with the compiled
   adapter and sampler on; `run-host.xsh` does not forward the sampler
   env, so run `measure.xsh` directly in the container; `--check` first is a
   dry validation of the staging):

```sh
ssh threadripper "mkdir -p $T/.work/tmp/win-profile $T/.work/tmp/win-profile-out $T/.work/tmp/win-profile-repo"
tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C /Users/josh/repos/laputa-systems/xnet/.work/wt/win-runbook . |
  ssh threadripper "tar xf - -C $T/.work/tmp/win-profile-repo"
ssh threadripper "set -eu
sudo -n docker run --rm --privileged --network none --cpus 4 --memory 4g \
  -e XNET_PHASE=relay -e XNET_ADAPTER_MODE=xsh -e XNET_RECEIPT_DIR=/out -e XNET_RECEIPT_NAME=profile.json \
  -e XNET_GOODPUT_BIN=/bin/goodput -e XNET_XSH_BIN=/xsh -e XSH_MODULE_PATH=/xnet/src \
  -e XNET_REPEATS=5 -e XNET_DURATION_MS=2000 -e XNET_FLOWS=4 -e XNET_RTT_REPEATS=1 -e XNET_LOAD_GATE=8 \
  -e XNET_NET_BENCH=0 \
  -e XNET_RELAY_BIN=/xnet-relay -e XNET_XSH_ADAPTER_BIN=/xnet-adapter-xsh \
  -e XNET_XSH_ADAPTER_PROFILE_DIR=/scratch -e XNET_XSH_ADAPTER_PROFILE_HZ=1000 \
  -v $T/.work/tmp/win-profile-repo:/xnet:ro -v $T/.work/tmp/win-profile-out:/out \
  -v $T/.work/tmp/n6-goodput-target/release/goodput:/bin/goodput:ro \
  -v $T/.work/tools/$PIN/xsh:/xsh:ro \
  -v $T/.work/tmp/win-bin/xnet-relay-optimized:/xnet-relay:ro \
  -v $T/.work/tmp/win-bin/xnet-adapter-optimized:/xnet-adapter-xsh:ro \
  -v $T/.work/tmp/win-profile:/scratch \
  xnet-netns:alpine3.25-n3 /xsh /xnet/dev/n6/goodput/measure.xsh --check
# then the same docker run without --check; the adapters write /scratch/alpha.json and /scratch/beta.json
"
```

   Convert the sampler documents into the ranked per-function table and the
   `native-lex coverage --profile` sites file on sentry:

```sh
scp threadripper:$T/.work/tmp/win-profile/alpha.json threadripper:$T/.work/tmp/win-profile/beta.json /tmp/
PATH="$D:$PATH" "$D/xsh" dev/n6/native-compile/adapter-profile.xsh \
  --profile /tmp/alpha.json --profile /tmp/beta.json \
  --out-sites /tmp/sites.json --out-table /tmp/table.txt
```

   Commit `dev/n6/goodput/receipts/xsh-adapter/…` (raw wrappers + JSON +
   sweep summaries), the profile documents (or their converted tables) and
   update the docs/cases in one PR: `docs/n6-execution-efficiency.md`
   (dual-optimized table, profile-weighted coverage — replaces the
   "NOT RUN" lines), `docs/n6-qualification-workloads.md` §4 status,
   `docs/n6-adapter.md`, `docs/acceptance.md` + `docs/n5-n6-plan.md` §7.2
   rows, `conformance/cases.json` `N6-B-UNIT-006` notes (status stays
   `implemented`, measurement-only, no gate claim), `conformance/README.md`.

5. **Rebuilt-artifact requalification (if time permits in the window).**
   With the rebuilt relay and C adapter:
   `sh tests/netns/run-n3.sh --relay-bin $T/.work/tmp/win-bin/xnet-relay-optimized <sections…>`
   with `XNET_RECEIPT_DEST=tests/netns/receipts/compiled-relay-rebuild`
   (needs a fresh stage: `XNET_STAGE=…/win-n3-stage`), and a fresh
   compiled-relay gate receipt via `measure.xsh --mode compiled-relay
   --binary <rebuilt relay> …` (see
   `docs/n6-qualification-workloads.md` harness plan and
   `dev/n6/native-compile/receipts/README.md`). Receipts name the new
   digests.

## End of window — tidy the host

```sh
ssh threadripper "rm -rf $T/.work/tmp/win-src $T/.work/tmp/win-bin $T/.work/tmp/win-profile* $T/.work/tmp/win-goodput-* $T/.work/tmp/win-n3-stage 2>/dev/null; sudo -n docker ps --format '{{.Names}}' | grep -i xnet; df -h / | tail -1"
```

Remove `win-src`/`win-bin`/`win-profile*`/goodput stages when their
receipts are committed; keep `.work/tools/$PIN` only if another window is
expected (it is a 2-minute copy otherwise). The soak stage directory
(`$T/.work/tmp/n6-soak/<container>`) is collected and can be removed after
the receipt is committed.
