#!/bin/sh
# Host-side driver for the xnet N3 independent qualification harness.
# Stages the current worktree to threadripper, verifies the pinned Linux
# xsh/xsht, builds the pinned Alpine image and runs tests/netns/n3.sh
# inside a throwaway privileged container with --network none. Receipts
# written under /out are copied back to tests/netns/receipts/; benchmark
# receipts are also copied to dev/bench/receipts/.
#
# Usage: sh tests/netns/run-n3.sh [section ...]
# Sections default to: n3-direct-relay n3-discovery-migration n3-impairment
#   n3-relay-zero-plaintext n3-outage-expiry n3-daemon n6-adapter-xsh n3-bench
# Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N3_IMAGE, XNET_SECTIONS,
#   XNET_ADAPTER_MODE=c|xsh (passed into the container for adapter sections),
#   XNET_RECEIPT_DEST (local receipt directory; default tests/netns/receipts)
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n3-e}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-72cf45b24b4dbb02ef9ff7f34cef86637dbacdd2}
image=${XNET_N3_IMAGE:-xnet-netns:alpine3.25-n3}
base="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
xsh_sha=a0a332d49c2f89129bb878865d9ae92c9e448893d992ff4a3bb37f01cc5a5ca1
xsht_sha=3c94380c0c9ec8f32a25b1bce88938febc6a9f2220d483634c6dec9ed5daacee

log() { printf '%s\n' "$*"; }

if [ $# -eq 0 ] && [ -n "${XNET_SECTIONS:-}" ]; then
  set -- $XNET_SECTIONS
fi
if [ $# -eq 0 ]; then
  set -- n3-direct-relay n3-discovery-migration n3-impairment n3-relay-zero-plaintext n3-outage-expiry n3-daemon n6-adapter-xsh n3-bench
fi
sections="$*"
commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf unknown)
dirty=$(git -C "$root" status --porcelain 2>/dev/null || printf unknown)
if [ -n "$dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
  printf 'run-n3: worktree has uncommitted changes; commit them or set XNET_ALLOW_DIRTY=1\n' >&2
  exit 1
fi

log "host: $host"
log "harness-commit: $commit"
source=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf unknown)
log "source-commit: $source"
log "stage: $stage"
log "tools: $tools"
log "base-image: $base"
log "harness-image: $image"
log "sections: $sections"

ssh -o BatchMode=yes "$host" "set -eu
  test -x '$tools/xsh'
  test -x '$tools/xsht'
  test \"\$(sha256sum '$tools/xsh' | cut -d' ' -f1)\" = '$xsh_sha'
  test \"\$(sha256sum '$tools/xsht' | cut -d' ' -f1)\" = '$xsht_sha'
  rm -rf '$stage/repo' '$stage/out'
  mkdir -p '$stage/repo' '$stage/out'"

tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
  ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/repo' 2>/dev/null"

log "build-command: docker build --pull=false -t $image -f $stage/repo/tests/netns/Dockerfile $stage/repo/tests/netns"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker build --pull=false -t '$image' -f '$stage/repo/tests/netns/Dockerfile' '$stage/repo/tests/netns'" >&2
build_status=$?
set -e
[ "$build_status" -eq 0 ] || { log "run-n3: docker build failed (exit $build_status)"; exit "$build_status"; }
image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'")
log "built-image-id: $image_id"
log "run-command: docker run --rm --privileged --network none -v $stage/repo:/xnet:ro -v $stage/out:/out -v $tools/xsh:/xsh:ro -v $tools/xsht:/xsht:ro -e XNET_COMMIT=$commit -e XNET_SOURCE_COMMIT=$source -e XNET_IMAGE_ID=$image_id $image sh /xnet/tests/netns/n3.sh $sections"

set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged --network none \
  -v '$stage/repo:/xnet:ro' \
  -v '$stage/out:/out' \
  -v '$tools/xsh:/xsh:ro' \
  -v '$tools/xsht:/xsht:ro' \
  -e XNET_XSH=/xsh \
  -e XNET_RECEIPT_DIR=/out \
  -e XNET_ADAPTER_MODE='${XNET_ADAPTER_MODE:-c}' \
  -e XNET_COMMIT='$commit' \
  -e XNET_SOURCE_COMMIT='$source' \
  -e XNET_IMAGE_ID='$image_id' \
  '$image' sh /xnet/tests/netns/n3.sh $sections"
status=$?
set -e

receipt_dest=${XNET_RECEIPT_DEST:-$root/tests/netns/receipts}
mkdir -p "$receipt_dest"
if ssh -o BatchMode=yes "$host" "sudo -n chmod -R a+rX '$stage/out' 2>/dev/null || true; tar cf - -C '$stage/out' ." 2>/dev/null |
  tar xf - -C "$receipt_dest" 2>/dev/null; then
  log "receipts: copied from $stage/out to $receipt_dest"
else
  log "receipts: copy failed or empty"
fi
if [ "$receipt_dest" = "$root/tests/netns/receipts" ]; then
  mkdir -p "$root/dev/bench/receipts"
  for bench_receipt in n3-bench.md n3-bench.json n3-loopback-selftest.json; do
    if [ -f "$root/tests/netns/receipts/$bench_receipt" ]; then
      cp "$root/tests/netns/receipts/$bench_receipt" "$root/dev/bench/receipts/$bench_receipt"
      log "bench-receipt: copied $bench_receipt to dev/bench/receipts"
    fi
  done
fi
log "run-n3: exit=$status"
exit "$status"
