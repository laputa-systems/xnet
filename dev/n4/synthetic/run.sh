#!/bin/sh
# Host-side driver for the xnet N4-A synthetic consumer harness.
# Stages the current worktree to threadripper (tar over ssh, excluding .work
# and .git), verifies the pinned Linux xsh/xsht digests, runs inside.sh in the
# pinned Alpine image with --network none and no privileges, and copies the
# receipts back to dev/n4/synthetic/receipts/.
# Usage: sh dev/n4/synthetic/run.sh [pairing|session-ops|privileges ...]
# Env: XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N4_IMAGE, XNET_ALLOW_DIRTY
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)

missing=""
for rel in integrations/n4/pairing.xsh integrations/n4/stream.xsh integrations/n4/framing.xsh \
  integrations/n4/admission.xsh integrations/n4/continuation.xsh integrations/n4/session.xsh \
  integrations/n4/consumer.xsh; do
  if [ ! -s "$root/$rel" ]; then
    missing="$missing $rel"
  fi
done
if [ -n "$missing" ]; then
  printf 'run.sh: missing N4-A integration code:%s\n' "$missing" >&2
  printf 'run.sh: lane F integrations/n4 is not merged into %s; refusing to stage or run receipts (fail closed)\n' "$root" >&2
  exit 3
fi
if [ ! -f "$root/native/keytool/build.sh" ]; then
  printf 'run.sh: native/keytool/build.sh is missing; cannot build keytool\n' >&2
  exit 3
fi
if [ ! -f "$root/dev/n4/synthetic/inside.sh" ]; then
  printf 'run.sh: dev/n4/synthetic/inside.sh is missing\n' >&2
  exit 3
fi

host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-n4-e}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/boss/.work/tools/release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd}
image=${XNET_N4_IMAGE:-xnet-netns:alpine3.25-n3}
xsh_sha=b8b146963e9356b51dd0ef9a4614692f1d0005a3624b58816e9d2f2404d55520
xsht_sha=336db172ccc3372d82c4def41620b7ddf20690861082f83c8165a16279150f36

log() { printf '%s\n' "$*"; }

if [ $# -eq 0 ]; then
  set -- pairing session-ops privileges
fi
for section in "$@"; do
  case "$section" in
    pairing|session-ops|privileges) ;;
    *)
      printf 'run.sh: unknown section %s\n' "$section" >&2
      exit 2
      ;;
  esac
done

commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf unknown)
dirty=$(git -C "$root" status --porcelain 2>/dev/null || printf unknown)
if [ -n "$dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
  printf 'run.sh: worktree has uncommitted changes; commit them or set XNET_ALLOW_DIRTY=1\n' >&2
  exit 1
fi
source=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf unknown)

log "host: $host"
log "harness-commit: $commit"
log "source-commit: $source"
log "stage: $stage"
log "tools: $tools"
log "harness-image: $image"
log "sections: $*"

if ! ssh -o BatchMode=yes "$host" "set -eu
  test -x '$tools/xsh'
  test -x '$tools/xsht'
  test \"\$(sha256sum '$tools/xsh' | cut -d' ' -f1)\" = '$xsh_sha'
  test \"\$(sha256sum '$tools/xsht' | cut -d' ' -f1)\" = '$xsht_sha'
  printf 'remote-xsh: %s\\n' \"\$('$tools/xsh' --version 2>&1 | head -1)\"
  printf 'remote-xsht: %s\\n' \"\$('$tools/xsht' --version 2>&1 | head -1)\"
  rm -rf '$stage/repo' '$stage/out'
  mkdir -p '$stage/repo' '$stage/out'
  chmod 777 '$stage/out'"; then
  printf 'run.sh: remote preflight failed on %s (missing tools, digest mismatch, or stage error)\n' "$host" >&2
  exit 3
fi

image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'" 2>/dev/null || true)
if [ -z "$image_id" ]; then
  printf 'run.sh: pinned image %s is not present on %s\n' "$image" "$host" >&2
  exit 3
fi
log "image-id: $image_id"

tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
  ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/repo' 2>/dev/null"

docker_opts="--rm --network none --cap-drop ALL --security-opt no-new-privileges"
docker_args="$docker_opts -v $stage/repo:/xnet:ro -v $stage/out:/out -v $tools/xsh:/xsh:ro -v $tools/xsht:/xsht:ro"
log "run-command: docker run $docker_args $image sh /xnet/dev/n4/synthetic/inside.sh $*"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run $docker_opts \
  -v '$stage/repo:/xnet:ro' \
  -v '$stage/out:/out' \
  -v '$tools/xsh:/xsh:ro' \
  -v '$tools/xsht:/xsht:ro' \
  -e XNET_XSH=/xsh \
  -e XNET_XSHT=/xsht \
  -e XNET_RECEIPT_DIR=/out \
  -e XNET_COMMIT='$commit' \
  -e XNET_SOURCE_COMMIT='$source' \
  -e XNET_IMAGE_ID='$image_id' \
  -e XNET_CONTAINER_IMAGE='$image' \
  -e XNET_DOCKER_ARGS='$docker_args' \
  '$image' sh /xnet/dev/n4/synthetic/inside.sh $*"
status=$?
set -e

mkdir -p "$root/dev/n4/synthetic/receipts"
if ssh -o BatchMode=yes "$host" "sudo -n chmod -R a+rX '$stage/out' 2>/dev/null || true; tar cf - -C '$stage/out' ." 2>/dev/null |
  tar xf - -C "$root/dev/n4/synthetic/receipts" 2>/dev/null; then
  log "receipts: copied from $stage/out to dev/n4/synthetic/receipts"
else
  log "receipts: copy failed or empty"
fi
log "run.sh: exit=$status"
exit "$status"
