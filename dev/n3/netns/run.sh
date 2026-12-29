#!/bin/sh
# Host-side driver: stage the worktree to the Linux host, run
# dev/n3/netns/inside.sh in a throwaway privileged Alpine container at the
# pinned digest, and copy receipts back under dev/n3/netns/receipts/.
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n3-d-netns}
linux_tools=${XSH_LINUX_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
source_commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)

ssh -o BatchMode=yes "$host" "set -eu
  rm -rf '$stage'
  mkdir -p '$stage/src' '$stage/bin' '$stage/out' '$stage/dev/n3/netns' '$stage/native/adapter'
"
tar --no-xattrs --exclude=receipts -cf - -C "$here" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/dev/n3/netns'"
tar --no-xattrs -cf - -C "$repo/src" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/src'"
tar --no-xattrs -cf - -C "$repo/native/adapter" . | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/native/adapter'"
tar --no-xattrs -cf - -C "$repo" xsht-config.ini | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage'"

ssh -o BatchMode=yes "$host" "set -eu
  xsh_sha=\$(sha256sum '$linux_tools/xsh' | cut -d' ' -f1)
  xsht_sha=\$(sha256sum '$linux_tools/xsht' | cut -d' ' -f1)
  [ \"\$xsh_sha\" = 97807843b025a8194718a85f7beb5da2a6678261fa739e20995b1ab5bb6d4ad8 ]
  [ \"\$xsht_sha\" = 2ef6ee8fd31b3134ad2c1e617271bf8cdc4830fca0226b665c8cca8d289e1fd9 ]
  cp '$linux_tools/xsh' '$linux_tools/xsht' '$stage/bin/'
  chmod 755 '$stage/bin/xsh' '$stage/bin/xsht'
"

remote_cmd="apk add --no-cache iproute2=7.3.0-r0 wireguard-tools=1.0.20260223-r1 nftables=1.1.7-r1 tcpdump=4.99.7-r0 openssl=3.5.10-r0 openssl-dev=3.5.10-r0 openssl-libs-static=3.5.10-r0 gcc=15.2.0-r9 musl-dev=1.2.6-r7 >/dev/null && N3=/n3 N3_OUT=/n3/out N3_SOURCE_COMMIT=$source_commit sh /n3/dev/n3/netns/inside.sh"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/n3' -w /n3 $image sh -c \"$remote_cmd\""
status=$?
set -e
mkdir -p "$here/receipts"
ssh -o BatchMode=yes "$host" "chmod -R a+rX '$stage/out' 2>/dev/null; tar cf - -C '$stage/out' ." | tar xf - -C "$here/receipts" 2>/dev/null || true
echo "run.sh: exit=$status"
exit "$status"
