#!/bin/sh
# Probe xnet check/test under a candidate XSH pin on Linux and record a receipt.
# Usage: dev/n4/xsh-pin-probe.sh
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
version=release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd
tools=/home/josh/repos/laputa-systems/xnet/.work/tools/$version
image=xnet-netns:alpine3.25-n3
stage=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4-pinprobe
out=$root/dev/n4/receipts/xsh-pin-probe.txt
mkdir -p "$(dirname "$out")"
commit=$(git -C "$root" rev-parse HEAD)
log() { printf '%s\n' "$*" | tee -a "$out"; }
: > "$out"
log "== xnet XSH pin probe =="
log "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "xnet-commit=$commit"
log "candidate-pin=$version"
log "host=$host"
ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage'; mkdir -p '$stage'"
tar -C "$root" -cf - --exclude .work --exclude .git . | ssh -o BatchMode=yes "$host" "tar -C '$stage' -xf -"
log "--- linux x86_64 container ---"
ssh -o BatchMode=yes "$host" "set -eu
  img=$image
  sudo -n docker image inspect \"\$img\" --format '{{.Id}}' >/dev/null
  sudo -n docker run --rm --network none -v '$stage':/xnet:ro -v '$tools':/tools:ro \"\$img\" sh -c '
    set -eu
    uname -srm
    sha256sum /tools/xsh-release-*-x86_64-linux-musl /tools/xsht-release-*-x86_64-linux-musl
    /tools/xsh --version
    export PATH=/tools:\$PATH
    cd /xnet
    xsht check . 2>&1 | tail -1
    xsht test 2>&1 | tail -1
  '" 2>&1 | tee -a "$out"
log "--- darwin arm64 (host) ---"
uname -srm | tee -a "$out"
shasum -a 256 "$root/../tools/$version/xsh-release-$version-aarch64-apple-darwin" "$root/../tools/$version/xsht-release-$version-aarch64-apple-darwin" 2>/dev/null | awk '{print $1}' | tee -a "$out" || true
log "probe-done"
