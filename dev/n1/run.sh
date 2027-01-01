#!/bin/sh
# Host-side driver: stage the worktree to the Linux host, run dev/n1/inside.sh
# in a throwaway privileged Alpine container at the pinned digest, pull receipts.
# Env: XNET_HOST (default threadripper), XNET_STAGE, XSH_LINUX_DIR, SECTIONS.
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n1-lane-b}
linux_tools=${XSH_LINUX_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-9dd90cb10f2abd04420fc06fe99a5418b279f99a}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
sections=${SECTIONS:-two-peers applications stock-wireguard}
source_commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)

case "$sections" in
  *[!a-z0-9\ -]*) printf 'run.sh: invalid SECTIONS value\n' >&2; exit 2 ;;
esac

ssh -o BatchMode=yes "$host" "set -eu
  rm -rf '$stage'
  mkdir -p '$stage/src' '$stage/bin' '$stage/out' '$stage/dev/n1' '$stage/native/adapter' '$stage/tests/netns'
"
tar --no-xattrs -cf - -C "$here" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/dev/n1'"
tar --no-xattrs -cf - -C "$repo/native/adapter" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/native/adapter'"
tar --no-xattrs -cf - -C "$repo/src" contracts platform node | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/src'"
tar --no-xattrs -cf - -C "$repo/tests/netns" lib.sh | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/tests/netns'"

ssh -o BatchMode=yes "$host" "set -eu
  xsh_sha=\$(sha256sum '$linux_tools/xsh' | cut -d' ' -f1)
  xsht_sha=\$(sha256sum '$linux_tools/xsht' | cut -d' ' -f1)
  [ \"\$xsh_sha\" = e5aba37fe0a5d0673f47422f4be63c1d586c615d1b9896cdec93ffca3526fc69 ]
  [ \"\$xsht_sha\" = 2d792c24f6213603713b0e3f559c3d6ebbf08319abf22b21ca78345808d8ebc9 ]
  cp '$linux_tools/xsh' '$linux_tools/xsht' '$stage/bin/'
  chmod 755 '$stage/bin/xsh' '$stage/bin/xsht'
"

remote_cmd="apk add --no-cache iproute2=7.3.0-r0 wireguard-tools=1.0.20260223-r1 tcpdump=4.99.7-r0 openssh=10.6_p2-r0 curl=8.24.0-r0 busybox=1.38.0-r13 busybox-extras=1.38.0-r13 gcc=15.2.0-r9 musl-dev=1.2.6-r7 >/dev/null && N1=/n1 N1_OUT=/n1/out N1_SOURCE_COMMIT=$source_commit SECTIONS='$sections' sh /n1/dev/n1/inside.sh"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/n1' -w /n1 $image sh -c \"$remote_cmd\""
status=$?
set -e
mkdir -p "$here/receipts"
ssh -o BatchMode=yes "$host" "chmod -R a+rX '$stage/out' 2>/dev/null; tar cf - -C '$stage/out' ." | tar xf - -C "$here/receipts" 2>/dev/null || true
echo "run.sh: exit=$status"
exit "$status"
