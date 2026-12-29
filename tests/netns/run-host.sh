#!/bin/sh
# Linux host driver for the xnet namespace/NAT harness. Verifies the pinned
# x86_64 xsh, builds the pinned Alpine image and runs the harness with
# --network none. Never uses the host network namespace.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
xsh_path=${XNET_XSH:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565/xsh}
xsh_sha=97807843b025a8194718a85f7beb5da2a6678261fa739e20995b1ab5bb6d4ad8
image=${XNET_NETNS_IMAGE:-xnet-netns:alpine3.25-n0}
base="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"

digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi | cut -d' ' -f1
}

log() { printf '%s\n' "$*"; }

[ -x "$xsh_path" ] || { printf 'missing pinned xsh: %s\n' "$xsh_path" >&2; exit 1; }
got=$(digest "$xsh_path")
[ "$got" = "$xsh_sha" ] || { printf 'pinned xsh digest mismatch: %s\n' "$got" >&2; exit 1; }

if [ "$(id -u)" -eq 0 ]; then
  set -- docker
else
  set -- sudo -n docker
fi

log "host-kernel: $(uname -s) $(uname -r) $(uname -m)"
log "docker-client-server: $("$@" version --format '{{.Client.Version}}/{{.Server.Version}}' 2>/dev/null || printf unknown)"
log "xsh-host-path: $xsh_path"
log "xsh-sha256: $got"
log "base-image: $base"
log "harness-image: $image"
log "build-command: docker build --pull=false -t $image -f tests/netns/Dockerfile tests/netns"
log "run-command: docker run --rm --privileged --network none -v <root>:/xnet:ro -v $xsh_path:/xsh:ro $image sh /xnet/tests/netns/run.sh"

"$@" build --pull=false -t "$image" -f "$here/Dockerfile" "$here" >&2
log "built-image-id: $("$@" image inspect "$image" --format '{{.Id}}')"

"$@" run --rm --privileged --network none \
  -v "$root:/xnet:ro" \
  -v "$xsh_path:/xsh:ro" \
  "$image" sh /xnet/tests/netns/run.sh
