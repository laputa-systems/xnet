#!/bin/sh
# Host-side driver for the xnet N3 independent qualification harness.
# Stages the current worktree to threadripper, verifies the pinned Linux
# xsh/xsht, builds the pinned Alpine image and runs tests/netns/n3.sh
# inside a throwaway privileged container with --network none. Receipts
# written under /out are copied back to tests/netns/receipts/; benchmark
# receipts are also copied to dev/bench/receipts/.
#
# Usage: sh tests/netns/run-n3.sh [--relay-bin HOST_PATH] [section ...]
# Sections default to: n3-direct-relay n3-discovery-migration n3-impairment
#   n3-relay-zero-plaintext n3-outage-expiry n3-daemon n6-adapter-xsh n3-bench
# Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N3_IMAGE, XNET_SECTIONS,
#   XNET_ADAPTER_MODE=c|xsh (passed into the container for adapter sections),
#   XNET_RECEIPT_DEST (local receipt directory; default tests/netns/receipts),
#   XNET_RELAY_BIN_HOST (same as --relay-bin). A relay binary is an absolute
#   regular executable path on the remote host. It is copied to
#   $stage/relay-bin (the stage must not already contain relay-bin from a
#   previous run), its sha256 is verified against the source, and it is
#   mounted read-only at /xnet-relay with XNET_RELAY_BIN=/xnet-relay.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n3-e}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-9dd90cb10f2abd04420fc06fe99a5418b279f99a}
image=${XNET_N3_IMAGE:-xnet-netns:alpine3.25-n3}
base="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
xsh_sha=e5aba37fe0a5d0673f47422f4be63c1d586c615d1b9896cdec93ffca3526fc69
xsht_sha=2d792c24f6213603713b0e3f559c3d6ebbf08319abf22b21ca78345808d8ebc9

log() { printf '%s\n' "$*"; }

relay_bin=""
relay_bin_set=0
if [ "${XNET_RELAY_BIN_HOST+x}" = x ]; then
  relay_bin=$XNET_RELAY_BIN_HOST
  relay_bin_set=1
fi
while [ $# -gt 0 ]; do
  case "$1" in
    --relay-bin)
      if [ $# -lt 2 ]; then
        printf 'run-n3: --relay-bin requires a HOST_PATH value\n' >&2
        exit 2
      fi
      relay_bin=$2
      relay_bin_set=1
      shift 2
      ;;
    --relay-bin=*)
      relay_bin=${1#--relay-bin=}
      relay_bin_set=1
      shift
      ;;
    --help|-h)
      printf 'usage: sh tests/netns/run-n3.sh [--relay-bin HOST_PATH] [section ...]\n'
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      printf 'run-n3: unknown option %s\n' "$1" >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done
if [ "$relay_bin_set" = 1 ]; then
  case "$relay_bin" in
    /*) ;;
    *) printf 'run-n3: relay binary must be an absolute path on the remote host (got %s)\n' "$relay_bin" >&2; exit 1 ;;
  esac
  case "$relay_bin" in
    *[!A-Za-z0-9_./-]*) printf 'run-n3: relay binary path has unsupported characters: %s\n' "$relay_bin" >&2; exit 1 ;;
    */../*|*/./*|*/..|*/.) printf 'run-n3: relay binary path must not contain dot components: %s\n' "$relay_bin" >&2; exit 1 ;;
  esac
fi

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

relay_bin_sha=""
if [ "$relay_bin_set" = 1 ]; then
  set +e
  relay_bin_sha=$(ssh -o BatchMode=yes "$host" "set -eu
  if ! test -f '$relay_bin' || ! test -x '$relay_bin' || test -L '$relay_bin'; then
    printf 'invalid relay binary on this host (missing, not a regular executable file, or a symlink): %s\n' '$relay_bin' >&2
    exit 1
  fi
  if test -e '$stage/relay-bin' || test -L '$stage/relay-bin'; then
    printf 'relay stage already contains relay-bin from a previous run (supply a fresh stage): %s/relay-bin\n' '$stage' >&2
    exit 1
  fi
  sha256sum '$relay_bin' | cut -d' ' -f1")
  relay_check_status=$?
  set -e
  if [ "$relay_check_status" -ne 0 ] || [ -z "$relay_bin_sha" ]; then
    printf 'run-n3: relay binary validation failed on %s; nothing was staged\n' "$host" >&2
    exit 1
  fi
  log "relay-bin-host: $relay_bin"
  log "relay-bin-sha256: $relay_bin_sha"
fi

relay_prep=""
if [ "$relay_bin_set" = 1 ]; then
  relay_prep="
  mkdir -p '$stage'
  cp '$relay_bin' '$stage/relay-bin'
  chmod 0755 '$stage/relay-bin'
  test -x '$stage/relay-bin'
  relay_staged_sha=\$(sha256sum '$stage/relay-bin' | cut -d' ' -f1)
  if [ \"\$relay_staged_sha\" != '$relay_bin_sha' ]; then
    printf 'staged relay-bin sha256 mismatch: staged=%s source=%s\n' \"\$relay_staged_sha\" '$relay_bin_sha' >&2
    exit 1
  fi"
fi
ssh -o BatchMode=yes "$host" "set -eu
  test -x '$tools/xsh'
  test -x '$tools/xsht'
  test \"\$(sha256sum '$tools/xsh' | cut -d' ' -f1)\" = '$xsh_sha'
  test \"\$(sha256sum '$tools/xsht' | cut -d' ' -f1)\" = '$xsht_sha'$relay_prep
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
relay_mount_flag=""
relay_env_flag=""
relay_log_flags=""
if [ "$relay_bin_set" = 1 ]; then
  relay_mount_flag=" -v '$stage/relay-bin:/xnet-relay:ro'"
  relay_env_flag=" -e XNET_RELAY_BIN=/xnet-relay"
  relay_log_flags=" -v $stage/relay-bin:/xnet-relay:ro -e XNET_RELAY_BIN=/xnet-relay"
fi
log "run-command: docker run --rm --privileged --network none -v $stage/repo:/xnet:ro -v $stage/out:/out -v $tools/xsh:/xsh:ro -v $tools/xsht:/xsht:ro -e XNET_COMMIT=$commit -e XNET_SOURCE_COMMIT=$source -e XNET_IMAGE_ID=$image_id$relay_log_flags $image sh /xnet/tests/netns/n3.sh $sections"

set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged --network none \
  -v '$stage/repo:/xnet:ro' \
  -v '$stage/out:/out' \
  -v '$tools/xsh:/xsh:ro' \
  -v '$tools/xsht:/xsht:ro'$relay_mount_flag \
  -e XNET_XSH=/xsh \
  -e XNET_RECEIPT_DIR=/out$relay_env_flag \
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
