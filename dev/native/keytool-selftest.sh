#!/bin/sh
# Host driver for the xnet-keytool selftest. Runs dev/native/keytool-checks.sh
# in the pinned Alpine container on the Linux host and locally on macOS when
# available, then writes dev/native/receipts/keytool-selftest.txt.
# Env: XNET_HOST, XNET_STAGE, SKIP_LINUX=1, SKIP_MACOS=1.
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-native-b1-keytool}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
receipt="$here/receipts/keytool-selftest.txt"
mkdir -p "$here/receipts"
source_commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)

work="$repo/.work/tmp/native-selftest-keytool"
rm -rf "$work"
mkdir -p "$work"
cleanup_work() {
    rm -rf "$work"
}
trap 'cleanup_work' EXIT
trap 'cleanup_work; trap - INT; kill -INT $$' INT
trap 'cleanup_work; trap - TERM; kill -TERM $$' TERM

linux_status="skipped"
linux_out="$work/linux.txt"
if [ "${SKIP_LINUX:-0}" = 1 ]; then
    : >"$linux_out"
else
    keytool_tar="$work/keytool.tar"
    dev_tar="$work/keytool-dev.tar"
    tar --no-xattrs -cf "$keytool_tar" -C "$repo/native/keytool" .
    tar --no-xattrs -cf "$dev_tar" -C "$here" keytool-checks.sh base64_checks.c
    ssh -o BatchMode=yes "$host" "set -eu
      rm -rf '$stage'
      mkdir -p '$stage/native/keytool' '$stage/dev/native' '$stage/work'
    "
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/native/keytool'" <"$keytool_tar"
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/dev/native'" <"$dev_tar"
    set +e
    ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/native' -w /native $image sh -c 'apk add --no-cache openssl-dev openssl-libs-static openssl gcc musl-dev wireguard-tools iproute2 tcpdump >/dev/null && sh /native/dev/native/keytool-checks.sh /native /run/keytool-work'" >"$linux_out" 2>&1
    linux_status=$?
    set -e
    if [ "$linux_status" -eq 0 ]; then
        linux_status=PASS
    else
        linux_status=FAIL
    fi
fi

os_name=$(uname -s)
macos_status="unverified"
macos_out="$work/macos.txt"
if [ "${SKIP_MACOS:-0}" = 1 ]; then
    : >"$macos_out"
elif [ "$os_name" = Darwin ]; then
    set +e
    sh "$here/keytool-checks.sh" "$repo" "$work/macos-work" >"$macos_out" 2>&1
    macos_status=$?
    set -e
    if [ "$macos_status" -eq 0 ]; then
        macos_status=verified
    else
        macos_status=FAIL
        uname -a >>"$macos_out" 2>&1 || true
    fi
else
    echo "local platform is not macOS; skipped" >"$macos_out"
    macos_status="unverified (not macOS)"
fi

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
{
    echo "== xnet keytool selftest =="
    echo "date=$now"
    echo "source_commit=$source_commit"
    echo "image=$image"
    echo "linux_container=$linux_status"
    echo "macos_local=$macos_status"
    echo "--- linux x86_64 container ---"
    cat "$linux_out"
    echo "--- macOS arm64 local ---"
    cat "$macos_out"
    echo "--- summary ---"
    echo "keytool_selftest_linux=$linux_status"
    echo "keytool_selftest_macos=$macos_status"
} >"$receipt"
echo "keytool-selftest: linux=$linux_status macos=$macos_status receipt=$receipt"
if [ "$linux_status" = FAIL ] || [ "$macos_status" = FAIL ]; then
    exit 1
fi
