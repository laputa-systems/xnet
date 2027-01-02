#!/bin/sh
# Host-side driver for the N3/N5 DERP/Tailscale comparison.
#
# Fetches the pinned Tailscale and Headscale commits plus Go 1.27.5 into a
# throwaway stage on threadripper, builds tailscale/tailscaled/derper/
# headscale/tsudp inside a throwaway build container with network, then runs
# tests/netns/tailscale_bench.sh inside the pinned Alpine image with
# --network none --privileged and copies the receipt back under
# dev/bench/receipts/<XNET_RECEIPT_PREFIX>.{md,json}.
#
# The default stage reuses the pinned build source already fetched on
# threadripper. Any missing pin is re-fetched into XNET_DERP_STAGE.
#
# Env:
#   XNET_HOST             ssh host (default threadripper)
#   XNET_DERP_STAGE       throwaway stage dir on the host
#                         (default .../xnet/.work/tmp/n3-derp-build-1131238)
#   XNET_TOOLS_DIR        pinned 07c42cdad xsh/xsht directory on the host
#   XNET_N3_IMAGE         pinned namespace/qualification image (default xnet-netns:alpine3.25-n3)
#   XNET_REMEASURE_XNET   1 to re-run tests/netns/n3.sh n3-bench in the same session
#                         and use its receipt for the side-by-side comparison
#                         (default 0: use dev/bench/receipts/n3-bench.md)
#   XNET_COMPARISON_LOCAL local xnet receipt md to stage when not remeasuring
#   XNET_RECEIPT_PREFIX   receipt base name (default n3-derp-tailscale)
#   XNET_ADAPTER_MODE     c|xsh adapter implementation for the n3-bench
#                         remeasure run (default c)
#   XNET_TSNET_MTU        tsnet userspace netstack MTU passed to tsudp --mtu
#                         (default 1420, matched to xnet kernel WireGuard MTU;
#                         0 keeps the Tailscale default 1280)
#   XNET_ECHO_SAMPLES, XNET_ECHO_WARMUP, XNET_BLAST_PAYLOAD, XNET_BLAST_COUNT,
#   XNET_TS_BLAST_BATCH, XNET_TS_BLAST_SPACING_US, XNET_EXPLORATORY,
#   XNET_EXPL_NARROW_COUNT, XNET_EXPL_PACED_COUNT, XNET_EXPL_PACED_BATCH,
#   XNET_EXPL_PACED_SPACING_US
#                         forwarded to tests/netns/tailscale_bench.sh (see its header);
#                         XNET_TS_BLAST_BATCH=0 XNET_TS_BLAST_SPACING_US=0 is an
#                         unpaced saturation run
#   XNET_RELAY_PROBE      1 to run dev/n5/bench/relay_queue_probe.xsh inside the
#                         bench container before the bench (exploratory queue
#                         evidence; default 0)
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_DERP_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/n3-derp-build-1131238}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb}
image=${XNET_N3_IMAGE:-xnet-netns:alpine3.25-n3}
remeasure_xnet=${XNET_REMEASURE_XNET:-0}
relay_probe=${XNET_RELAY_PROBE:-0}
comparison_local=${XNET_COMPARISON_LOCAL:-$root/dev/bench/receipts/n3-bench.md}
receipt_prefix=${XNET_RECEIPT_PREFIX:-n3-derp-tailscale}
ts_mtu=${XNET_TSNET_MTU:-1420}
echo_samples=${XNET_ECHO_SAMPLES:-500}
echo_warmup=${XNET_ECHO_WARMUP:-5}
blast_payload=${XNET_BLAST_PAYLOAD:-1200}
blast_count=${XNET_BLAST_COUNT:-2000}
ts_blast_batch=${XNET_TS_BLAST_BATCH:-20}
ts_blast_spacing_us=${XNET_TS_BLAST_SPACING_US:-1000}
exploratory=${XNET_EXPLORATORY:-0}
expl_narrow_count=${XNET_EXPL_NARROW_COUNT:-200}
expl_paced_count=${XNET_EXPL_PACED_COUNT:-2000}
expl_paced_batch=${XNET_EXPL_PACED_BATCH:-5}
expl_paced_spacing_us=${XNET_EXPL_PACED_SPACING_US:-1000}
ts_commit=b3c6c81757947c70eb17104a2c5403dfbf3580a5
hs_commit=69349bdcd3f301592a8c364491109876859ac257
go_ver=1.27.5
go_sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
xsh_sha=f3a93bb7f20b83c7bbf1f38fee2abf1546237dfc807b329f457f4083777a7de6
xsht_sha=d022ec7b3406247d65b1c72214b8228ad1c9b2c10e11ef0e511dec2bbc59f7c0

log() { printf '%s\n' "$*"; }
fail() { printf 'tailscale_bench_host: %s\n' "$*" >&2; exit 1; }

for numeric in "$ts_mtu" "$echo_samples" "$echo_warmup" "$blast_payload" "$blast_count" \
  "$ts_blast_batch" "$ts_blast_spacing_us" "$exploratory" "$expl_narrow_count" \
  "$expl_paced_count" "$expl_paced_batch" "$expl_paced_spacing_us" "$relay_probe" "$remeasure_xnet"; do
  case "$numeric" in
    ''|*[!0-9]*) fail "benchmark parameters must be unsigned integers, got: $numeric" ;;
  esac
done
case "$receipt_prefix" in
  ''|*[!A-Za-z0-9._-]*) fail "XNET_RECEIPT_PREFIX must be a simple file name, got: $receipt_prefix" ;;
esac

commit=$(git -C "$root" rev-parse HEAD)
dirty=$(git -C "$root" status --porcelain -- . ':(exclude)dev/bench/receipts' ':(exclude)dev/n5/bench/receipts' 2>/dev/null || printf unknown)
if [ -n "$dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
  fail "worktree has uncommitted changes; commit them or set XNET_ALLOW_DIRTY=1"
fi
source_commit=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf '%s' "$commit")

log "host: $host"
log "worktree-commit: $commit"
log "source-commit: $source_commit"
log "stage: $stage"
log "tools: $tools"
log "receipt-prefix: $receipt_prefix"
log "tsnet-mtu: $ts_mtu"
log "echo-samples: $echo_samples warmup: $echo_warmup"
log "blast: payload=$blast_payload count=$blast_count batch=$ts_blast_batch spacing-us=$ts_blast_spacing_us"
log "exploratory: $exploratory relay-probe: $relay_probe remeasure-xnet: $remeasure_xnet"

ssh -o BatchMode=yes "$host" "set -eu
  test -x '$tools/xsh'
  test -x '$tools/xsht'
  test \"\$(sha256sum '$tools/xsh' | cut -d' ' -f1)\" = '$xsh_sha'
  test \"\$(sha256sum '$tools/xsht' | cut -d' ' -f1)\" = '$xsht_sha'
  sudo -n docker image inspect '$image' --format '{{.Id}}' >/dev/null
  mkdir -p '$stage/src' '$stage/bin' '$stage/bench' '$stage/out'
  if [ \"\$(git -C '$stage/src/ts' rev-parse HEAD 2>/dev/null || true)\" != '$ts_commit' ]; then
    rm -rf '$stage/src/ts'
    git init -q '$stage/src/ts'
    git -C '$stage/src/ts' remote add origin https://github.com/tailscale/tailscale.git
    git -C '$stage/src/ts' fetch -q --depth=1 origin '$ts_commit'
    git -C '$stage/src/ts' checkout -q FETCH_HEAD
  fi
  test \"\$(git -C '$stage/src/ts' rev-parse HEAD)\" = '$ts_commit'
  if [ \"\$(git -C '$stage/src/hs' rev-parse HEAD 2>/dev/null || true)\" != '$hs_commit' ]; then
    rm -rf '$stage/src/hs'
    git init -q '$stage/src/hs'
    git -C '$stage/src/hs' remote add origin https://github.com/juanfont/headscale.git
    git -C '$stage/src/hs' fetch -q --depth=1 origin '$hs_commit'
    git -C '$stage/src/hs' checkout -q FETCH_HEAD
  fi
  test \"\$(git -C '$stage/src/hs' rev-parse HEAD)\" = '$hs_commit'
  if [ ! -x '$stage/go/bin/go' ] || [ \"\$('$stage/go/bin/go' version 2>/dev/null || true)\" != 'go version go$go_ver linux/amd64' ]; then
    rm -rf '$stage/go'
    curl -sSL -m 300 -o '$stage/go.tar.gz' https://go.dev/dl/go${go_ver}.linux-amd64.tar.gz
    test \"\$(sha256sum '$stage/go.tar.gz' | cut -d' ' -f1)\" = '$go_sha'
    tar -xzf '$stage/go.tar.gz' -C '$stage'
    rm -f '$stage/go.tar.gz'
  fi
  test \"\$('$stage/go/bin/go' version)\" = 'go version go$go_ver linux/amd64'
  mkdir -p '$stage/src/tsudp'
"

ssh -o BatchMode=yes "$host" "cat > '$stage/bench/tailscale_bench.sh'" < "$here/tailscale_bench.sh"
ssh -o BatchMode=yes "$host" "cat > '$stage/bench/run_bench.sh'" <<'REMOTE'
#!/bin/sh
set -eu
if [ "${XNET_RELAY_PROBE:-0}" = 1 ]; then
  export XSH_MODULE_PATH=/xnet/src
  /xsh /xnet/dev/n5/bench/relay_queue_probe.xsh /xnet > /out/relay-queue-probe.txt 2>&1 || {
    cat /out/relay-queue-probe.txt >&2
    exit 1
  }
fi
exec sh /bench/tailscale_bench.sh
REMOTE
ssh -o BatchMode=yes "$host" "cat > '$stage/src/tsudp/tsudp.go'" < "$root/dev/n3-bench/tsudp.go"
ssh -o BatchMode=yes "$host" "set -eu
  chmod 0755 '$stage/bench/tailscale_bench.sh' '$stage/bench/run_bench.sh'
  cat > '$stage/src/tsudp/go.mod' <<'EOF'
module tsudp

go 1.27.5

require tailscale.com v0.0.0

replace tailscale.com => /w/src/ts
EOF
  cp '$stage/src/ts/go.sum' '$stage/src/tsudp/go.sum'
"

image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'")
test -n "$image_id" || fail "cannot resolve image id for $image"
log "image-id: $image_id"

need_repo=$remeasure_xnet
if [ "$relay_probe" = 1 ]; then need_repo=1; fi
if [ "$need_repo" = 1 ] && [ "$remeasure_xnet" != 1 ]; then
  ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/xnetrepo'; mkdir -p '$stage/xnetrepo'"
  tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/xnetrepo' 2>/dev/null"
fi

comparison_source="dev/bench/receipts/n3-bench.md"
if [ "$remeasure_xnet" = 1 ]; then
  comparison_source="fresh same-session tests/netns/n3.sh n3-bench run (prior committed reference dev/bench/receipts/n3-bench.md)"
  log "remeasuring xnet n3-bench in the same session"
  ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/xnetrepo' '$stage/xnetout'; mkdir -p '$stage/xnetrepo' '$stage/xnetout'"
  tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/xnetrepo' 2>/dev/null"
  ssh -o BatchMode=yes "$host" "set -eu
    set +e
    timeout 300 sudo -n docker run --rm --privileged --network none \
      -v '$stage/xnetrepo:/xnet:ro' -v '$stage/xnetout:/out' \
      -v '$tools/xsh:/xsh:ro' -v '$tools/xsht:/xsht:ro' \
      -e XNET_XSH=/xsh -e XNET_RECEIPT_DIR=/out \
      -e XNET_ADAPTER_MODE='${XNET_ADAPTER_MODE:-c}' \
      -e XNET_COMMIT='$commit' -e XNET_SOURCE_COMMIT='$source_commit' -e XNET_IMAGE_ID='$image_id' \
      '$image_id' sh /xnet/tests/netns/n3.sh n3-bench > '$stage/xnet-bench.log' 2>&1
    st=\$?
    echo \"xnet-n3-bench-exit=\$st\"
    [ \"\$st\" -eq 0 ]
    sudo -n chmod -R a+rX '$stage/xnetout'
    cp '$stage/xnetout/n3-bench.md' '$stage/bench/xnet-n3-bench.md'
    chmod 0644 '$stage/bench/xnet-n3-bench.md'
  "
else
  ssh -o BatchMode=yes "$host" "cat > '$stage/bench/xnet-n3-bench.md'" < "$comparison_local"
  ssh -o BatchMode=yes "$host" "chmod 0644 '$stage/bench/xnet-n3-bench.md'"
fi

log "building pinned tailscale/headscale/derper/tsudp in throwaway container"
ssh -o BatchMode=yes "$host" "set -eu
  sudo -n docker run --rm --network bridge \
    -v '$stage':/w -w /w/src/ts \
    -e GOTOOLCHAIN=local -e GOPATH=/w/gopath -e GOMODCACHE=/w/gomodcache \
    -e GOCACHE=/w/gocache -e CGO_ENABLED=0 \
    '$image_id' sh -c '
      set -eu
      export PATH=/w/go/bin:\$PATH
      mkdir -p /w/bin
      go version > /w/go-version.txt
      cd /w/src/ts
      go build -trimpath -o /w/bin/tailscaled ./cmd/tailscaled
      go build -trimpath -o /w/bin/tailscale ./cmd/tailscale
      go build -trimpath -o /w/bin/derper ./cmd/derper
      cd /w/src/hs
      go build -trimpath -o /w/bin/headscale ./cmd/headscale
      cd /w/src/tsudp
      go build -mod=mod -trimpath -o /w/bin/tsudp .
    ' > '$stage/build.log' 2>&1
  echo 'built:'
  cat '$stage/go-version.txt'
  ls -l '$stage/bin'
"

go_version=$(ssh -o BatchMode=yes "$host" "cat '$stage/go-version.txt'")
log "go-version: $go_version"

ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/out'; mkdir -p '$stage/out'"

probe_mount=""
if [ "$relay_probe" = 1 ]; then
  probe_mount="-v '$stage/xnetrepo:/xnet:ro'"
fi
{
  cat <<EOF
#!/bin/sh
set -eu
sudo -n docker run --rm --privileged --network none \\
  -v '$stage/bin:/bench-bin:ro' \\
  -v '$stage/bench:/bench:ro' \\
  -v '$stage/out:/out' \\
  -v '$tools/xsh:/xsh:ro' \\
  -v '$tools/xsht:/xsht:ro' \\
EOF
  if [ -n "$probe_mount" ]; then
    printf '  %s \\\n' "$probe_mount"
  fi
  cat <<EOF
  -e BENCH_BIN_DIR=/bench-bin \\
  -e BENCH_OUT_DIR=/out \\
  -e XNET_XSH=/xsh \\
  -e XNET_TAILSCALE_COMMIT='$ts_commit' \\
  -e XNET_HEADSCALE_COMMIT='$hs_commit' \\
  -e XNET_GO_VERSION='$go_version sha256=$go_sha' \\
  -e XNET_IMAGE_ID='$image_id' \\
  -e XNET_COMMIT='$commit' \\
  -e XNET_SOURCE_COMMIT='$source_commit' \\
  -e XNET_COMPARISON_MD=/bench/xnet-n3-bench.md \\
  -e XNET_COMPARISON_SOURCE='$comparison_source' \\
  -e XNET_RECEIPT_PREFIX='$receipt_prefix' \\
  -e XNET_TSNET_MTU='$ts_mtu' \\
  -e XNET_ECHO_SAMPLES='$echo_samples' \\
  -e XNET_ECHO_WARMUP='$echo_warmup' \\
  -e XNET_BLAST_PAYLOAD='$blast_payload' \\
  -e XNET_BLAST_COUNT='$blast_count' \\
  -e XNET_TS_BLAST_BATCH='$ts_blast_batch' \\
  -e XNET_TS_BLAST_SPACING_US='$ts_blast_spacing_us' \\
  -e XNET_EXPLORATORY='$exploratory' \\
  -e XNET_EXPL_NARROW_COUNT='$expl_narrow_count' \\
  -e XNET_EXPL_PACED_COUNT='$expl_paced_count' \\
  -e XNET_EXPL_PACED_BATCH='$expl_paced_batch' \\
  -e XNET_EXPL_PACED_SPACING_US='$expl_paced_spacing_us' \\
  -e XNET_RELAY_PROBE='$relay_probe' \\
  '$image_id' sh /bench/run_bench.sh
EOF
} | ssh -o BatchMode=yes "$host" "cat > '$stage/bench/run_container.sh'"
log "run-container-script: $stage/bench/run_container.sh"

set +e
ssh -o BatchMode=yes "$host" "sh '$stage/bench/run_container.sh' > '$stage/derp-run.log' 2>&1"
status=$?
set -e
if [ "$status" -ne 0 ]; then
  log "derp benchmark failed (exit $status)"
  ssh -o BatchMode=yes "$host" "tail -60 '$stage/derp-run.log'" >&2 || true
  exit "$status"
fi

mkdir -p "$root/dev/bench/receipts"
for ext in md json; do
  ssh -o BatchMode=yes "$host" "sudo -n cat '$stage/out/$receipt_prefix.$ext'" > "$root/dev/bench/receipts/$receipt_prefix.$ext"
  log "receipt: dev/bench/receipts/$receipt_prefix.$ext"
done
if [ "$relay_probe" = 1 ]; then
  mkdir -p "$root/dev/n5/bench/receipts"
  ssh -o BatchMode=yes "$host" "sudo -n cat '$stage/out/relay-queue-probe.txt'" > "$root/dev/n5/bench/receipts/$receipt_prefix-relay-queue-probe.txt"
  log "probe-receipt: dev/n5/bench/receipts/$receipt_prefix-relay-queue-probe.txt"
fi
log "derp benchmark done"
