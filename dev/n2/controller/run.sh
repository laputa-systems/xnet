#!/bin/sh
# Host-side driver: stage the N2 lane C worktree and controller receipts to
# the Linux host, run inside.sh in a throwaway privileged Alpine container at
# the pinned digest, pull receipts back to dev/n2/controller/receipts.
# Env: XNET_HOST (default threadripper), XNET_STAGE, XSH_LINUX_DIR, SECTIONS.
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n2-lane-c}
linux_tools=${XSH_LINUX_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
sections=${SECTIONS:-enrollment map-versions registry-crash dns routes acl}
source_commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)

case "$sections" in
  *[!a-z0-9\ -]*) printf 'run.sh: invalid SECTIONS value\n' >&2; exit 2 ;;
esac

ssh -o BatchMode=yes "$host" "set -eu
  rm -rf '$stage'
  mkdir -p '$stage/src' '$stage/bin' '$stage/out' '$stage/dev/n2/controller' '$stage/tests/store'
"
tar --no-xattrs -cf - -C "$here" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/dev/n2/controller'"
tar --no-xattrs -cf - -C "$repo/src" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/src'"
tar --no-xattrs -cf - -C "$repo/tests/store" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/tests/store'"
tar --no-xattrs -cf - -C "$repo" xsht-config.ini | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage'"

ssh -o BatchMode=yes "$host" "set -eu
  xsh_sha=\$(sha256sum '$linux_tools/xsh' | cut -d' ' -f1)
  xsht_sha=\$(sha256sum '$linux_tools/xsht' | cut -d' ' -f1)
  [ \"\$xsh_sha\" = f3a93bb7f20b83c7bbf1f38fee2abf1546237dfc807b329f457f4083777a7de6 ]
  [ \"\$xsht_sha\" = d022ec7b3406247d65b1c72214b8228ad1c9b2c10e11ef0e511dec2bbc59f7c0 ]
  cp '$linux_tools/xsh' '$linux_tools/xsht' '$stage/bin/'
  chmod 755 '$stage/bin/xsh' '$stage/bin/xsht'
"

pinned="iproute2=7.3.0-r0 wireguard-tools=1.0.20260223-r1 nftables=1.1.7-r1 tcpdump=4.99.7-r0 openssl=3.5.10-r0 openssl-dev=3.5.10-r0 openssl-libs-static=3.5.10-r0 gcc=15.2.0-r9 musl-dev=1.2.6-r7 busybox=1.38.0-r13 busybox-extras=1.38.0-r13 curl=8.24.0-r0"
remote_cmd="apk add --no-cache $pinned >/dev/null && N2=/n2 N2_OUT=/n2/out N2_SOURCE_COMMIT=$source_commit SECTIONS='$sections' sh /n2/dev/n2/controller/inside.sh"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/n2' -w /n2 $image sh -c \"$remote_cmd\""
status=$?
set -e
mkdir -p "$here/receipts"
ssh -o BatchMode=yes "$host" "chmod -R a+rX '$stage/out' 2>/dev/null; tar cf - -C '$stage/out' ." | tar xf - -C "$here/receipts" 2>/dev/null || true
echo "run.sh: exit=$status"
exit "$status"
