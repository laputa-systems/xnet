#!/bin/sh
# Host-side driver for the N3-E-BENCH-001 DERP/Tailscale comparison.
#
# Fetches the pinned Tailscale and Headscale commits plus Go 1.27.5 into a
# throwaway directory on threadripper, builds tailscale/tailscaled/derper/
# headscale/tsudp inside a throwaway build container with network, then runs
# tests/netns/tailscale_bench.sh inside the pinned Alpine image with
# --network none --privileged and copies dev/bench/receipts/n3-derp-tailscale.*.
#
# Env:
#   XNET_HOST        ssh host (default threadripper)
#   XNET_DERP_STAGE  throwaway stage dir on the host
#   XNET_TOOLS_DIR   pinned xsh/xsht directory on the host
#   XNET_N3_IMAGE    pinned namespace/qualification image (default xnet-netns:alpine3.25-n3)
#   XNET_REMEASURE_XNET  1 to re-run tests/netns/n3.sh n3-bench in the same session
#                        and use its receipt for the side-by-side comparison
#                        (default 0: use dev/bench/receipts/n3-bench.md)
#   XNET_COMPARISON_LOCAL local xnet receipt md to stage when not remeasuring
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_DERP_STAGE:-/home/josh/repos/boss/.work/tmp/n3-derp-bench}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/boss/.work/tools/release-52c07face589edfd1638557c3671e714f11185bc}
image=${XNET_N3_IMAGE:-xnet-netns:alpine3.25-n3}
remeasure_xnet=${XNET_REMEASURE_XNET:-0}
comparison_local=${XNET_COMPARISON_LOCAL:-$root/dev/bench/receipts/n3-bench.md}
ts_commit=b3c6c81757947c70eb17104a2c5403dfbf3580a5
hs_commit=69349bdcd3f301592a8c364491109876859ac257
go_ver=1.27.5
go_sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
xsh_sha=405b53f1065022436fc780f93b8eabfd57e85c0abc35fd7c0ad4f6c7e47f9d13
xsht_sha=ca000ac747a1457e2b6cc7d046644324bad0f29429100c516b2992b23a5c40e8

log() { printf '%s\n' "$*"; }

commit=$(git -C "$root" rev-parse HEAD)
source_commit=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf '%s' "$commit")

log "host: $host"
log "worktree-commit: $commit"
log "source-commit: $source_commit"
log "stage: $stage"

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
ssh -o BatchMode=yes "$host" "cat > '$stage/src/tsudp/tsudp.go'" < "$root/dev/n3-bench/tsudp.go"
ssh -o BatchMode=yes "$host" "set -eu
  chmod 0755 '$stage/bench/tailscale_bench.sh'
  cat > '$stage/src/tsudp/go.mod' <<'EOF'
module tsudp

go 1.27.5

require tailscale.com v0.0.0

replace tailscale.com => /w/src/ts
EOF
  cp '$stage/src/ts/go.sum' '$stage/src/tsudp/go.sum'
"

comparison_source="dev/bench/receipts/n3-bench.md"
if [ "$remeasure_xnet" = 1 ]; then
  comparison_source="fresh same-session tests/netns/n3.sh n3-bench run (prior committed reference dev/bench/receipts/n3-bench.md)"
  log "remeasuring xnet n3-bench in the same session"
  ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/xnetrepo' '$stage/xnetout'; mkdir -p '$stage/xnetrepo' '$stage/xnetout'"
  tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/xnetrepo' 2>/dev/null"
  ssh -o BatchMode=yes "$host" "set -eu
    image_id=\$(sudo -n docker image inspect '$image' --format '{{.Id}}')
    set +e
    timeout 300 sudo -n docker run --rm --privileged --network none \
      -v '$stage/xnetrepo:/xnet:ro' -v '$stage/xnetout:/out' \
      -v '$tools/xsh:/xsh:ro' -v '$tools/xsht:/xsht:ro' \
      -e XNET_XSH=/xsh -e XNET_RECEIPT_DIR=/out \
      -e XNET_COMMIT='$commit' -e XNET_SOURCE_COMMIT='$source_commit' -e XNET_IMAGE_ID=\$image_id \
      '$image' sh /xnet/tests/netns/n3.sh n3-bench > '$stage/xnet-bench.log' 2>&1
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
    '$image' sh -c '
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
image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'")
log "go-version: $go_version"
log "image-id: $image_id"

ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/out'; mkdir -p '$stage/out'"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged --network none \
  -v '$stage/bin:/bench-bin:ro' -v '$stage/bench:/bench:ro' -v '$stage/out:/out' \
  -v '$tools/xsh:/xsh:ro' -v '$tools/xsht:/xsht:ro' \
  -e BENCH_BIN_DIR=/bench-bin -e BENCH_OUT_DIR=/out -e XNET_XSH=/xsh \
  -e XNET_TAILSCALE_COMMIT='$ts_commit' \
  -e XNET_HEADSCALE_COMMIT='$hs_commit' \
  -e XNET_GO_VERSION='$go_version sha256=$go_sha' \
  -e XNET_IMAGE_ID='$image_id' \
  -e XNET_COMMIT='$commit' -e XNET_SOURCE_COMMIT='$source_commit' \
  -e XNET_COMPARISON_MD=/bench/xnet-n3-bench.md \
  -e XNET_COMPARISON_SOURCE='$comparison_source' \
  '$image' sh /bench/tailscale_bench.sh > '$stage/derp-run.log' 2>&1"
status=$?
set -e
if [ "$status" -ne 0 ]; then
  log "derp benchmark failed (exit $status)"
  ssh -o BatchMode=yes "$host" "tail -40 '$stage/derp-run.log'" >&2 || true
  exit "$status"
fi

mkdir -p "$root/dev/bench/receipts"
for receipt in n3-derp-tailscale.md n3-derp-tailscale.json; do
  ssh -o BatchMode=yes "$host" "sudo -n cat '$stage/out/$receipt'" > "$root/dev/bench/receipts/$receipt"
  log "receipt: dev/bench/receipts/$receipt"
done
log "derp benchmark done"
