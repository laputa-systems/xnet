#!/bin/sh
# Host driver for the adapter relay/path selftest. Stages the worktree to the
# Linux host, runs dev/native/adapter-selftest-inner.sh in the pinned Alpine
# container, and writes dev/native/receipts/adapter-selftest.txt. Also records
# a local macOS build check when available.
# Env: XNET_HOST, XNET_STAGE, SKIP_LINUX=1.
set -eu
export COPYFILE_DISABLE=1
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-native-b1-adapter}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
receipt="$here/receipts/adapter-selftest.txt"
mkdir -p "$here/receipts"
source_commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || printf unknown)

work="$repo/.work/tmp/native-selftest-adapter"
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
    adapter_tar="$work/adapter.tar"
    keytool_tar="$work/keytool.tar"
    dev_tar="$work/adapter-dev.tar"
    tar --no-xattrs -cf "$adapter_tar" -C "$repo/native/adapter" .
    tar --no-xattrs -cf "$keytool_tar" -C "$repo/native/keytool" .
    tar --no-xattrs -cf "$dev_tar" -C "$here" adapter-selftest-inner.sh frame_checks.c \
        base64_checks.c relay_stub.c udp_probe.c
    ssh -o BatchMode=yes "$host" "set -eu
      rm -rf '$stage'
      mkdir -p '$stage/native/adapter' '$stage/native/keytool' '$stage/dev/native' '$stage/work'
    "
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/native/adapter'" <"$adapter_tar"
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/native/keytool'" <"$keytool_tar"
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/dev/native'" <"$dev_tar"
    set +e
    ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged -v '$stage:/native' -w /native $image sh -c 'apk add --no-cache openssl-dev openssl-libs-static openssl gcc musl-dev wireguard-tools iproute2 tcpdump >/dev/null && sh /native/dev/native/adapter-selftest-inner.sh /native /run/adapter-selftest'" >"$linux_out" 2>&1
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
: >"$macos_out"
if [ "$os_name" = Darwin ]; then
    if sh "$repo/native/adapter/build.sh" "$work/xnet-adapter-macos" >>"$macos_out" 2>&1 \
        && [ -x "$work/xnet-adapter-macos" ]; then
        macos_sum=$(sha256sum "$work/xnet-adapter-macos")
        macos_hash=${macos_sum%% *}
        echo "macos_adapter_sha256=$macos_hash" >>"$macos_out"
        if "$work/xnet-adapter-macos" --help >/dev/null 2>&1; then
            echo "PASS macos_adapter_build_and_help" >>"$macos_out"
            macos_status="build_verified"
        else
            echo "FAIL macos_adapter_help" >>"$macos_out"
            macos_status=FAIL
        fi
    else
        echo "FAIL macos_adapter_build" >>"$macos_out"
        macos_status=FAIL
    fi
else
    echo "local platform is not macOS; skipped" >>"$macos_out"
    macos_status="unverified (not macOS)"
fi

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
{
    echo "== xnet adapter selftest =="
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
    echo "adapter_selftest_linux=$linux_status"
    echo "adapter_selftest_macos=$macos_status"
} >"$receipt"
echo "adapter-selftest: linux=$linux_status macos=$macos_status receipt=$receipt"
if [ "$linux_status" = FAIL ] || [ "$macos_status" = FAIL ]; then
    exit 1
fi
