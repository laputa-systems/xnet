#!/bin/sh
# Probe the frozen XD pin bc72b4ba (XSH-12ec lock bump) under the pinned 12ec751eb pair on threadripper.
# Usage: dev/n4/xd-pin-probe-bc72b4ba.sh
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
xsh_version=release-12ec751eb459b63b7dc98f3336f4f07507a530ba
tools=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4b-tools/$xsh_version
xd_new=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4b-xd-bc72b4ba
xd_old=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4b-xd
image=xnet-netns:alpine3.25-n3
stage=/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n4-xdprobe-bc72b4ba
out=$root/dev/n4/receipts/xd-pin-probe-bc72b4ba.txt
mkdir -p "$(dirname "$out")"
commit=$(git -C "$root" rev-parse HEAD)
log() { printf '%s\n' "$*" | tee -a "$out"; }
: > "$out"
log "== xnet XD pin probe (bc72b4ba under XSH 12ec751eb) =="
log "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "xnet-commit=$commit"
log "xd-pin=bc72b4ba6e2b842d1fdd7fd5672104277c23b642 (previous 5a11842052c047b147553ee16e42a96d885f1c93)"
log "xsh-pin=$xsh_version"
log "host=$host"
ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage'; mkdir -p '$stage'"
tar -C "$root" -cf - --exclude .work --exclude .git . 2>/dev/null | ssh -o BatchMode=yes "$host" "tar -C '$stage' -xf - 2>/dev/null"
ssh -o BatchMode=yes "$host" "set -eu
  img=$image
  sudo -n docker image inspect \"\$img\" --format '{{.Id}}' >/dev/null
  sudo -n docker run --rm --network none -v '$stage':/xnet:ro -v '$tools':/tools:ro -v '$xd_new':/xd:ro -v '$xd_old':/xd-old:ro \"\$img\" sh -c '
    set -eu
    uname -srm
    echo --- module-digest ---
    for d in /xd /xd-old; do (cd \$d && find xd xd.xsh -type f | sort | xargs sha256sum | sha256sum | sed \"s|-|\$d modules|\"); done
    echo --- tree-digest ---
    for d in /xd /xd-old; do (find \$d -type f | sort | xargs sha256sum | sha256sum | sed \"s|-|\$d tree|\"); done
    echo --- xd-pin-lock ---
    grep -m1 'release-' /xd/sources.lock.json
    sha256sum /tools/xsh-release-*-x86_64-linux-musl /tools/xsht-release-*-x86_64-linux-musl
    /tools/xsh --version
    export PATH=/tools:\$PATH
    export XSH_MODULE_PATH=/xd
    echo --- imports ---
    xsh /xnet/dev/n4/xd-pin-probe-imports.xsh
    echo --- runtime-smoke ---
    xsh /xnet/dev/n4/xd-pin-probe-smoke.xsh
    echo --- owner-typecheck ---
    cd /xnet
    xsht check integrations/n4b/owner.xsh 2>&1 | tail -1
  '" 2>&1 | tee -a "$out"
log "probe-done"
