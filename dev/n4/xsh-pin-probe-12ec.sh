#!/bin/sh
# Probe xnet (and xd module loading) under the candidate XSH pin on threadripper.
# Usage: dev/n4/xsh-pin-probe-12ec.sh
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
version=release-12ec751eb459b63b7dc98f3336f4f07507a530ba
tools=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4b-tools/$version
xdroot=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4b-xd
image=xnet-netns:alpine3.25-n3
stage=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4-pinprobe-12ec
out=$root/dev/n4/receipts/xsh-pin-probe-12ec.txt
mkdir -p "$(dirname "$out")"
commit=$(git -C "$root" rev-parse HEAD)
log() { printf '%s\n' "$*" | tee -a "$out"; }
: > "$out"
log "== xnet XSH pin probe (candidate 12ec751eb) =="
log "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "xnet-commit=$commit"
log "candidate-pin=$version"
log "host=$host"
log "xd-root=$xdroot (XD 5a118420 modules staged read-only for loading probe)"
ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage'; mkdir -p '$stage'"
tar -C "$root" -cf - --exclude .work --exclude .git . 2>/dev/null | ssh -o BatchMode=yes "$host" "tar -C '$stage' -xf - 2>/dev/null"
ssh -o BatchMode=yes "$host" "set -eu
  img=$image
  sudo -n docker image inspect \"\$img\" --format '{{.Id}}' >/dev/null
  sudo -n docker run --rm --network none -v '$stage':/xnet:ro -v '$tools':/tools:ro -v '$xdroot':/xd:ro \"\$img\" sh -c '
    set -eu
    uname -srm
    sha256sum /tools/xsh-release-*-x86_64-linux-musl /tools/xsht-release-*-x86_64-linux-musl
    /tools/xsh --version
    export PATH=/tools:\$PATH
    cd /xnet
    echo --- xnet-under-12ec ---
    xsht check . 2>&1 | tail -1
    xsht test 2>&1 | tail -1
    echo --- xd-modules-under-12ec ---
    export XSH_MODULE_PATH=/xd
    printf \"use xd.runtime as xdrt\\nuse xd.model as model\\nprint \\\"xd-import-ok\\\"\\n\" > /tmp/xdprobe.xsh
    xsh /tmp/xdprobe.xsh
  '" 2>&1 | tee -a "$out"
log "--- xd-modules-under-7ba9a9736 (old pin; import only) ---"
ssh -o BatchMode=yes "$host" "set -eu
  old=/home/josh/repos/laputa-systems/xnet/.work/tools/release-7ba9a9736234a99d5fa9aa6fc1cff44a65c119bd
  img=$image
  sudo -n docker run --rm --network none -v '$old':/old:ro -v '$xdroot':/xd:ro \"\$img\" sh -c '
    set -eu
    export XSH_MODULE_PATH=/xd
    printf \"use xd.runtime as xdrt\\nuse xd.model as model\\nprint \\\"xd-import-ok\\\"\\n\" > /tmp/xdprobe.xsh
    /old/xsh /tmp/xdprobe.xsh 2>&1 | head -1
  '" 2>&1 | tee -a "$out"
log "probe-done"
