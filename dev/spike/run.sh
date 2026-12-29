#!/bin/sh
# Host-side driver: stage dev/spike to the Linux host, run it inside a
# throwaway privileged Alpine container at the pinned digest, pull receipts.
# Env:
#   XNET_HOST (default threadripper)
#   XNET_STAGE (default /home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-spike-lane-b)
#   XSH_LINUX_DIR (default /home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565)
#   SECTIONS (passed to inside.sh)
#   BUILD_BORINGTUN=1 to (re)build the pinned boringtun-cli binary on the Linux host
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-spike-lane-b}
linux_tools=${XSH_LINUX_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"

ssh -o BatchMode=yes "$host" "mkdir -p '$stage' '$stage/src' '$stage/bin' '$stage/out'; [ -f '$stage/xsh' ] && rm -f '$stage/xsh'; [ -f '$stage/xsht' ] && rm -f '$stage/xsht'"
tar --no-xattrs -cf - -C "$here" . 2>/dev/null | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage' 2>/dev/null"
tar cf - -C "$repo/src" contracts | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/src' 2>/dev/null"

ssh -o BatchMode=yes "$host" "set -eu
  xsh_sha=\$(sha256sum '$linux_tools/xsh' | cut -d' ' -f1)
  xsht_sha=\$(sha256sum '$linux_tools/xsht' | cut -d' ' -f1)
  [ \"\$xsh_sha\" = 97807843b025a8194718a85f7beb5da2a6678261fa739e20995b1ab5bb6d4ad8 ]
  [ \"\$xsht_sha\" = 2ef6ee8fd31b3134ad2c1e617271bf8cdc4830fca0226b665c8cca8d289e1fd9 ]
  cp '$linux_tools/xsh' '$linux_tools/xsht' '$stage/bin/'
  chmod 755 '$stage/bin/xsh' '$stage/bin/xsht'
"

if [ "${BUILD_BORINGTUN:-0}" = 1 ] || ! ssh -o BatchMode=yes "$host" "test -x '$stage/bin/boringtun-cli'"; then
    ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/spike' -w /spike $image sh /spike/build-boringtun.sh"
fi

remote_cmd="apk add --no-cache iproute2 wireguard-tools tcpdump iperf3 strace openssl openssl-dev gcc musl-dev util-linux >/dev/null && SPIKE=/spike OUT=/spike/out XSH_MODULE_PATH=/spike/src sh /spike/linux/inside.sh ${SECTIONS:-}"
set +e
ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/spike' -w /spike $image sh -c \"$remote_cmd\""
status=$?
set -e
mkdir -p "$here/receipts"
ssh -o BatchMode=yes "$host" "chmod -R a+rX '$stage/out' 2>/dev/null; tar cf - -C '$stage/out' ." | tar xf - -C "$here/receipts" 2>/dev/null || true
echo "run.sh: exit=$status"
exit "$status"
