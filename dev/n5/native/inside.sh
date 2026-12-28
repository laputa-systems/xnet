#!/bin/sh
# N5-B-UNIT-001 Linux-target qualification runner, executed inside the pinned
# Alpine container (x86_64 on threadripper, aarch64 locally) with /xnet
# read-only, the pinned XSH/XSHT 12ec751eb pair at /tools and the pinned xd
# checkout (bc72b4ba) at /xd. Emits the receipt body to stdout and exits
# nonzero when any gate fails.
set -u
target=${XNET_TARGET:-unknown}
image_name=${XNET_IMAGE_NAME:-unknown}
image_id=${XNET_IMAGE_ID:-unknown}
source_commit=${XNET_SOURCE_COMMIT:-unknown}
xd_commit=${XNET_XD_COMMIT:-unknown}
test_jobs=${XNET_TEST_JOBS:-default}
work=${XNET_WORK:-/tmp/xnet-n5}
rm -rf "$work"
mkdir -p "$work/home" "$work/cache" "$work/tmp" "$work/keytool" "$work/adapter"
export HOME="$work/home"
export XDG_CACHE_HOME="$work/cache"
export TMPDIR="$work/tmp"
export PATH=/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd /xnet || exit 1

gates_total=0
gates_pass=0
gates_fail=0

sha256_file() {
    sum=$(sha256sum "$1")
    printf '%s\n' "${sum%% *}"
}

run_gate() {
    label=$1
    shift
    out="$work/$label.log"
    start=$(date +%s)
    "$@" >"$out" 2>&1
    status=$?
    end=$(date +%s)
    gates_total=$((gates_total + 1))
    echo "--- gate $label ---"
    echo "command=$*"
    echo "exit=$status elapsed_s=$((end - start))"
    cat "$out"
    if [ "$status" -eq 0 ]; then
        gates_pass=$((gates_pass + 1))
        echo "GATE $label=PASS"
    else
        gates_fail=$((gates_fail + 1))
        echo "GATE $label=FAIL"
    fi
}

echo "== target $target (inside pinned container) =="
echo "source_commit=$source_commit"
echo "image_name=$image_name"
echo "image_id=$image_id"
echo "uname=$(uname -a)"
echo "alpine_release=$(cat /etc/alpine-release 2>/dev/null || printf unknown)"
echo "loadavg_start=$(cat /proc/loadavg)"
echo "xsh_sha256=$(sha256_file /tools/xsh)"
echo "xsht_sha256=$(sha256_file /tools/xsht)"
echo "xsh_version=$(/tools/xsh --version 2>&1 | head -1)"
echo "xsht_version=$(/tools/xsht --version 2>&1 | head -1)"
echo "xd_commit=$xd_commit xd_files=$(find /xd -type f 2>/dev/null | wc -l)"
echo "xsht_test_jobs=$test_jobs"
if [ -d /xd ]; then
    echo "xd_tree_digest=$(find /xd -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
fi

run_gate check_lock /tools/xsh dev/check-lock.xsh
run_gate check_runtime /tools/xsh dev/check-runtime.xsh
run_gate check_full_raw /tools/xsht check .
run_gate check_full_with_xd env XSH_MODULE_PATH=/xd /tools/xsht check .
if [ "$test_jobs" = default ]; then
    run_gate xsht_test /tools/xsht test
else
    run_gate xsht_test /tools/xsht test -j "$test_jobs"
fi
run_gate keytool_selftest sh /xnet/dev/native/keytool-checks.sh /xnet "$work/keytool"
run_gate adapter_selftest sh /xnet/dev/native/adapter-selftest-inner.sh /xnet "$work/adapter"

echo "--- xsht test result summary ---"
grep '^test result:' "$work/xsht_test.log" 2>/dev/null || printf 'test result: missing\n'

echo "== target summary =="
echo "target=$target"
echo "target_gates_total=$gates_total"
echo "target_gates_passed=$gates_pass"
echo "target_gates_failed=$gates_fail"
echo "loadavg_end=$(cat /proc/loadavg)"
if [ "$gates_fail" -eq 0 ]; then
    echo "target_result=PASS"
    exit 0
fi
echo "target_result=FAIL"
exit 1
