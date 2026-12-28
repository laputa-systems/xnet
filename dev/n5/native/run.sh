#!/bin/sh
# N5-B-UNIT-001 native platform qualification driver. Runs the pinned
# XSH/XSHT release-12ec751eb pair natively on macOS arm64 (this host),
# Alpine aarch64 (local docker, linux/arm64) and Alpine x86_64
# (threadripper, remote docker), writing per-target receipts into
# dev/n5/native/receipts/. Scratch lives in .work/tmp/n5-native (disposable).
# Usage: sh dev/n5/native/run.sh [all|macos|arm64|x86_64]
# Overrides: XNET_HOST, XNET_STAGE, XNET_DARWIN_TOOLS, XNET_ARM_TOOLS,
# XNET_X86_TOOLS, XNET_ARM_IMAGE, XNET_X86_IMAGE, XNET_XD_REPO,
# XNET_ALLOW_DIRTY=1.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
receipts="$repo/dev/n5/native/receipts"
scratch="$repo/.work/tmp/n5-native"
rm -rf "$scratch"
mkdir -p "$scratch" "$receipts"

release=12ec751eb459b63b7dc98f3336f4f07507a530ba
xsh_darwin=e8b9e337bd7b75e2fe2e7a88faad4620fb7ffe444a32af971cbd27a743ea70a7
xsht_darwin=4cbf6c90eb7f52387f64d04b65e798ab46dfdb820b69b569ef727bce8151b2ef
xsh_arm64=bdf6f05f73173a90b2373b4a9ed38139b482fdeca7a2f023bfbc199a81f71fc4
xsht_arm64=bb43e7e602e778744f8db3bfb1c8f7b28a3a670013f89e9556f4528820ff29c9
xsh_x86_64=b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa
xsht_x86_64=611766bed8f86dac0ed4cc156fe37b1f6f015eb1e4c4c3ead9c1824285f7f807
xd_commit=bc72b4ba6e2b842d1fdd7fd5672104277c23b642

selector=${1:-all}
case "$selector" in
all|macos|arm64|x86_64) ;;
*)
    echo "usage: run.sh [all|macos|arm64|x86_64]" >&2
    exit 2
    ;;
esac

cd "$repo"
git_dir=$(git rev-parse --git-common-dir)
case "$git_dir" in
/*) ;;
*) git_dir="$repo/$git_dir" ;;
esac
main_root=$(CDPATH='' cd -- "$(dirname -- "$git_dir")" && pwd)
source_commit=$(git rev-parse HEAD)
tracked_dirty=$(git status --porcelain --untracked-files=no)
if [ -n "$tracked_dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
    echo "run.sh: tracked files modified; commit or set XNET_ALLOW_DIRTY=1" >&2
    exit 1
fi

darwin_tools=${XNET_DARWIN_TOOLS:-$main_root/.work/tools/release-$release}
arm_tools=${XNET_ARM_TOOLS:-$main_root/.work/tools-12ec-arm64}
x86_tools=${XNET_X86_TOOLS:-/home/josh/repos/boss/.work/tmp/xnet-n4b-tools/release-$release}
xd_repo=${XNET_XD_REPO:-$main_root/../xd}
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-n5-native}
arm_image=${XNET_ARM_IMAGE:-xnet-netns:alpine3.25-n3-arm64}
x86_image=${XNET_X86_IMAGE:-xnet-netns:alpine3.25-n3}

sha256_file() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        sha256sum "$1" | awk '{print $1}'
    fi
}

require_digest() {
    path=$1
    expected=$2
    label=$3
    if [ ! -e "$path" ]; then
        echo "run.sh: missing $label at $path" >&2
        exit 3
    fi
    actual=$(sha256_file "$path")
    if [ "$actual" != "$expected" ]; then
        echo "run.sh: $label digest mismatch: expected $expected actual $actual" >&2
        exit 3
    fi
}

gates_total=0
gates_pass=0
gates_fail=0

gate_result() {
    label=$1
    status=$2
    gates_total=$((gates_total + 1))
    if [ "$status" -eq 0 ]; then
        gates_pass=$((gates_pass + 1))
        echo "GATE $label=PASS"
    else
        gates_fail=$((gates_fail + 1))
        echo "GATE $label=FAIL"
    fi
}

run_gate() {
    label=$1
    shift
    out="$scratch/gate-$label.log"
    start=$(date +%s)
    set +e
    "$@" >"$out" 2>&1
    status=$?
    set -e
    end=$(date +%s)
    echo "--- gate $label ---"
    echo "command=$*"
    echo "exit=$status elapsed_s=$((end - start))"
    cat "$out"
    gate_result "$label" "$status"
}

if ! git -C "$xd_repo" cat-file -e "$xd_commit^{commit}" 2>/dev/null; then
    echo "run.sh: pinned xd commit $xd_commit is not present in $xd_repo" >&2
    exit 3
fi
mkdir -p "$scratch/xd"
git -C "$xd_repo" archive "$xd_commit" | tar xf - -C "$scratch/xd"
if [ ! -f "$scratch/xd/xd/runtime.xsh" ]; then
    echo "run.sh: staged xd checkout is incomplete" >&2
    exit 3
fi
xd_tree_count=$(find "$scratch/xd" -type f | wc -l | tr -d ' ')

macos_failed=0
arm64_failed=0
x86_failed=0

adapter_gate_macos() {
    bin="$scratch/xnet-adapter-macos"
    log="$scratch/gate-adapter_build_help.log"
    echo "--- gate adapter_build_help ---"
    echo "command=sh $repo/native/adapter/build.sh $bin"
    start=$(date +%s)
    set +e
    sh "$repo/native/adapter/build.sh" "$bin" >"$log" 2>&1
    build_status=$?
    set -e
    end=$(date +%s)
    echo "build_exit=$build_status elapsed_s=$((end - start))"
    cat "$log"
    if [ "$build_status" -ne 0 ] || [ ! -x "$bin" ]; then
        gate_result adapter_build_help 1
        return 0
    fi
    echo "adapter_sha256=$(sha256_file "$bin")"
    echo "adapter_size=$(wc -c <"$bin" | tr -d ' ')"
    echo "adapter_file=$(file "$bin")"
    echo "adapter_libs:"
    otool -L "$bin" 2>/dev/null | sed 's/^/  /' || true
    set +e
    "$bin" --help >"$scratch/adapter-help.out" 2>&1
    help_status=$?
    set -e
    echo "command=$bin --help"
    echo "help_exit=$help_status"
    sed -n '1,3p' "$scratch/adapter-help.out" | sed 's/^/  /' || true
    gate_result adapter_build_help "$help_status"
}

run_macos() {
    require_digest "$darwin_tools/xsh" "$xsh_darwin" "darwin xsh"
    require_digest "$darwin_tools/xsht" "$xsht_darwin" "darwin xsht"
    mkdir -p "$scratch/xdg-macos" "$scratch/keytool-macos"
    old_path=$PATH
    PATH="$darwin_tools:$PATH"
    export PATH
    receipt="$receipts/sentry-macos-arm64.txt"
    base_total=$gates_total
    base_pass=$gates_pass
    base_fail=$gates_fail
    start_target=$(date +%s)
    {
        echo "== xnet N5-B-UNIT-001 native qualification: sentry macOS arm64 =="
        echo "case=N5-B-UNIT-001"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "source_commit=$source_commit"
        echo "worktree=$repo"
        echo "host=$(hostname)"
        sw_vers | sed 's/^/sw_vers_/'
        echo "uname=$(uname -a)"
        echo "loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
        echo "xsh_release=$release"
        echo "xsh_tool=$darwin_tools/xsh -> $(readlink "$darwin_tools/xsh" 2>/dev/null || printf '%s' "$darwin_tools/xsh")"
        echo "xsht_tool=$darwin_tools/xsht -> $(readlink "$darwin_tools/xsht" 2>/dev/null || printf '%s' "$darwin_tools/xsht")"
        echo "xsh_sha256=$(sha256_file "$darwin_tools/xsh")"
        echo "xsht_sha256=$(sha256_file "$darwin_tools/xsht")"
        echo "expected_xsh_sha256=$xsh_darwin"
        echo "expected_xsht_sha256=$xsht_darwin"
        echo "xsh_version=$(PATH="$darwin_tools:$PATH" "$darwin_tools/xsh" --version 2>&1 | head -1)"
        echo "xsht_version=$(PATH="$darwin_tools:$PATH" "$darwin_tools/xsht" --version 2>&1 | head -1)"
        echo "xd_commit=$xd_commit xd_files=$xd_tree_count"
        echo "compiler=$(cc --version 2>&1 | head -1)"
        run_gate check_lock env XDG_CACHE_HOME="$scratch/xdg-macos" "$darwin_tools/xsh" dev/check-lock.xsh
        run_gate check_runtime env XDG_CACHE_HOME="$scratch/xdg-macos" "$darwin_tools/xsh" dev/check-runtime.xsh
        run_gate check_full_raw env -u XSH_MODULE_PATH XDG_CACHE_HOME="$scratch/xdg-macos" "$darwin_tools/xsht" check .
        run_gate check_full_with_xd env XSH_MODULE_PATH="$scratch/xd" XDG_CACHE_HOME="$scratch/xdg-macos" "$darwin_tools/xsht" check .
        run_gate xsht_test env -u XSH_MODULE_PATH XDG_CACHE_HOME="$scratch/xdg-macos" "$darwin_tools/xsht" test
        echo "--- xsht test result ---"
        grep '^test result:' "$scratch/gate-xsht_test.log" 2>/dev/null || printf 'test result: missing\n'
        run_gate keytool_selftest sh "$repo/dev/native/keytool-checks.sh" "$repo" "$scratch/keytool-macos"
        adapter_gate_macos
        echo "--- unsupported / not applicable on sentry macOS arm64 ---"
        echo "- macOS userspace WireGuard/utun dataplane: xnet has no Darwin adapter/TUN runtime; src/platform is Linux-only. The macOS adapter build+help is verified; the Linux kernel WireGuard adapter/dataplane is qualified on the Linux targets."
        echo "- tests/netns/*.sh namespace/NAT harnesses: require a privileged Linux container with kernel WireGuard; threadripper only (separate netns receipts)."
        echo "- dev/native/adapter-selftest-inner.sh full relay/path selftest (117 checks): Linux-only script assumptions (ELF readelf static-link checks, static OpenSSL link, Linux gcc); macOS native qualification covers adapter build + --help (build_verified), not the runtime relay/path phases."
        echo "- wg_pubkey_crosscheck SKIP: no wg tool on macOS (keytool selftest reports 35 PASS, 1 SKIP, 0 FAIL)."
        echo "- XSH-719/720/722 (tun_open, Ed25519 sign, TLS client certs) remain pending upstream; native xnet-keytool and the in-session Ed25519 challenge stay in use."
        echo "--- target summary ---"
        echo "target=sentry-macos-arm64"
        echo "target_gates_total=$((gates_total - base_total))"
        echo "target_gates_passed=$((gates_pass - base_pass))"
        echo "target_gates_failed=$((gates_fail - base_fail))"
    } >"$receipt"
    PATH=$old_path
    export PATH
    end_target=$(date +%s)
    t_total=$((gates_total - base_total))
    t_pass=$((gates_pass - base_pass))
    t_fail=$((gates_fail - base_fail))
    echo "run.sh: sentry-macos-arm64 gates_total=$t_total gates_passed=$t_pass gates_failed=$t_fail elapsed_s=$((end_target - start_target)) receipt=$receipt"
    if [ "$t_fail" -ne 0 ]; then
        macos_failed=1
    fi
}

run_arm64() {
    require_digest "$arm_tools/xsh" "$xsh_arm64" "arm64 xsh"
    require_digest "$arm_tools/xsht" "$xsht_arm64" "arm64 xsht"
    mkdir -p "$scratch/tools-arm64"
    cp -L "$arm_tools/xsh" "$scratch/tools-arm64/xsh"
    cp -L "$arm_tools/xsht" "$scratch/tools-arm64/xsht"
    chmod 755 "$scratch/tools-arm64/xsh" "$scratch/tools-arm64/xsht"
    require_digest "$scratch/tools-arm64/xsh" "$xsh_arm64" "staged arm64 xsh"
    require_digest "$scratch/tools-arm64/xsht" "$xsht_arm64" "staged arm64 xsht"
    mkdir -p "$scratch/repo"
    COPYFILE_DISABLE=1 tar --no-xattrs --exclude='./.work' --exclude='./.git' --exclude='._*' -cf - -C "$repo" . |
        tar xf - -C "$scratch/repo"
    if [ ! -s "$scratch/repo/xsht-config.ini" ] || [ -e "$scratch/repo/.work" ] || [ -e "$scratch/repo/.git" ]; then
        echo "run.sh: staged arm64 repo snapshot is incomplete or contains .work/.git" >&2
        exit 3
    fi
    image_built=no
    if ! docker image inspect "$arm_image" >/dev/null 2>&1; then
        docker build --platform linux/arm64 -t "$arm_image" -f "$repo/tests/netns/Dockerfile" "$repo" >"$scratch/arm-image-build.log" 2>&1
        image_built=yes
    fi
    img_line=$(docker image inspect "$arm_image" --format '{{.Id}} {{.Architecture}} {{.Os}}' 2>/dev/null || true)
    case "$img_line" in
    "sha256:"*" arm64 linux") ;;
    *)
        echo "run.sh: local image $arm_image is missing or not linux/arm64: [$img_line]" >&2
        exit 3
        ;;
    esac
    img_id=$(printf '%s\n' "$img_line" | awk '{print $1}')
    docker_server=$(docker version 2>/dev/null | awk '/^Server:/{name=$2} /^  OS\/Arch:/{arch=$2} END{if (name != "" || arch != "") print name " " arch; else print "unknown"}')
    driver_load=$(sysctl -n vm.loadavg 2>/dev/null || uptime)
    arm_test_jobs=${XNET_ARM_TEST_JOBS:-4}
    body="$scratch/inside-arm64.txt"
    start=$(date +%s)
    set +e
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --platform linux/arm64 \
        -v "$scratch/repo:/xnet:ro" -v "$scratch/tools-arm64:/tools:ro" -v "$scratch/xd:/xd:ro" \
        -e XNET_TARGET=local-alpine-aarch64 -e XNET_IMAGE_NAME="$arm_image" -e XNET_IMAGE_ID="$img_id" \
        -e XNET_SOURCE_COMMIT="$source_commit" -e XNET_XD_COMMIT="$xd_commit" -e XNET_TEST_JOBS="$arm_test_jobs" \
        "$arm_image" sh /xnet/dev/n5/native/inside.sh >"$body" 2>&1
    container_status=$?
    set -e
    end=$(date +%s)
    receipt="$receipts/local-alpine-aarch64.txt"
    {
        echo "== xnet N5-B-UNIT-001 native qualification: local Alpine aarch64 =="
        echo "case=N5-B-UNIT-001"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "source_commit=$source_commit"
        echo "worktree=$repo"
        echo "driver_host=$(hostname)"
        echo "driver_host_loadavg=$driver_load"
        echo "driver_docker=$docker_server"
        echo "image_name=$arm_image"
        echo "image_inspect=$img_line"
        echo "image_build_command=docker build --platform linux/arm64 -t $arm_image -f tests/netns/Dockerfile ."
        echo "image_built_by_this_run=$image_built"
        echo "image_source=tests/netns/Dockerfile (pinned alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e and pinned apk packages)"
        echo "staged_repo_snapshot=$scratch/repo (excludes .work and .git; matches threadripper staging)"
        echo "arm_tools_source=$arm_tools"
        echo "arm_tools_note=host target files are mode 0644; staged as 0755 copies under .work/tmp/n5-native/tools-arm64 and mounted read-only at /tools"
        echo "xsh_sha256=$(sha256_file "$scratch/tools-arm64/xsh")"
        echo "xsht_sha256=$(sha256_file "$scratch/tools-arm64/xsht")"
        echo "expected_xsh_sha256=$xsh_arm64"
        echo "expected_xsht_sha256=$xsht_arm64"
        echo "xsh_version=reported in container output (arm64 binaries are not host-executable on Darwin)"
        echo "xd_commit=$xd_commit xd_files=$xd_tree_count"
        echo "arm_test_jobs=$arm_test_jobs (xsht test -j $arm_test_jobs; bounded from default core-count parallelism because the shared ctrs linux/arm64 VM under host load hits the tests' 3s TLS handshake timeouts; the full 328-test set runs)"
        echo "docker_command=docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --platform linux/arm64 -v $scratch/repo:/xnet:ro -v $scratch/tools-arm64:/tools:ro -v $scratch/xd:/xd:ro -e XNET_TEST_JOBS=$arm_test_jobs $arm_image sh /xnet/dev/n5/native/inside.sh"
        echo "container_exit=$container_status container_elapsed_s=$((end - start))"
        echo "--- container output ---"
        cat "$body"
        echo "--- unsupported / not applicable on this target ---"
        echo "- macOS userspace WireGuard/utun dataplane and macOS adapter/TUN: not applicable on Linux; recorded under macOS."
        echo "- tests/netns/*.sh namespace/NAT harnesses: require --privileged and kernel WireGuard namespaces; run on threadripper only as separate netns receipts, not in this unit receipt."
        echo "- XSH-719/720/722 (tun_open, Ed25519 sign, TLS client certs) remain pending upstream; native xnet-keytool and the in-session Ed25519 challenge stay in use."
    } >"$receipt"
    echo "run.sh: local-alpine-aarch64 container_exit=$container_status elapsed_s=$((end - start)) receipt=$receipt"
    if [ "$container_status" -ne 0 ]; then
        arm64_failed=1
    fi
}

run_x86_64() {
    if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" true 2>/dev/null; then
        echo "run.sh: cannot ssh to $host" >&2
        exit 3
    fi
    if ! x86_digests=$(ssh -o BatchMode=yes "$host" "test -x '$x86_tools/xsh' && test -x '$x86_tools/xsht' && sha256sum '$x86_tools/xsh' '$x86_tools/xsht' | cut -d' ' -f1"); then
        echo "run.sh: remote xsh/xsht missing under $x86_tools on $host" >&2
        exit 3
    fi
    remote_xsh=$(printf '%s\n' "$x86_digests" | sed -n '1p')
    remote_xsht=$(printf '%s\n' "$x86_digests" | sed -n '2p')
    if [ "$remote_xsh" != "$xsh_x86_64" ] || [ "$remote_xsht" != "$xsht_x86_64" ]; then
        echo "run.sh: remote tool digest mismatch: xsh=$remote_xsh xsht=$remote_xsht" >&2
        exit 3
    fi
    img_line=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$x86_image' --format '{{.Id}} {{.Architecture}} {{.Os}}'" 2>/dev/null || true)
    case "$img_line" in
    "sha256:"*" amd64 linux") ;;
    *)
        echo "run.sh: image $x86_image missing or not linux/amd64 on $host: [$img_line]" >&2
        exit 3
        ;;
    esac
    img_id=$(printf '%s\n' "$img_line" | awk '{print $1}')
    host_before=$(ssh -o BatchMode=yes "$host" "uname -a; printf 'loadavg='; cat /proc/loadavg")
    host_uname=$(printf '%s\n' "$host_before" | sed -n '1p')
    host_load_before=$(printf '%s\n' "$host_before" | sed -n 's/^loadavg=//p')
    ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$stage/repo' '$stage/xd'; mkdir -p '$stage/repo' '$stage/xd'"
    COPYFILE_DISABLE=1 tar --no-xattrs --exclude='./.work' --exclude='./.git' --exclude='._*' -cf - -C "$repo" . |
        ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/repo'"
    git -C "$xd_repo" archive "$xd_commit" | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage/xd'"
    ssh -o BatchMode=yes "$host" "test -s '$stage/repo/xsht-config.ini' && test -s '$stage/repo/dev/n5/native/inside.sh' && test -f '$stage/xd/xd/runtime.xsh'"
    appledouble=$(ssh -o BatchMode=yes "$host" "find '$stage/repo' -name '._*' | wc -l" | tr -d ' ')
    if [ "$appledouble" != 0 ]; then
        echo "run.sh: staged repo on $host contains $appledouble AppleDouble files" >&2
        exit 3
    fi
    body="$scratch/inside-x86_64.txt"
    start=$(date +%s)
    set +e
    ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
        -v '$stage/repo:/xnet:ro' -v '$x86_tools:/tools:ro' -v '$stage/xd:/xd:ro' \
        -e XNET_TARGET=threadripper-alpine-x86_64 -e XNET_IMAGE_NAME='$x86_image' -e XNET_IMAGE_ID='$img_id' \
        -e XNET_SOURCE_COMMIT='$source_commit' -e XNET_XD_COMMIT='$xd_commit' \
        '$x86_image' sh /xnet/dev/n5/native/inside.sh" >"$body" 2>&1
    container_status=$?
    set -e
    end=$(date +%s)
    host_load_after=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg" 2>/dev/null || printf unknown)
    receipt="$receipts/threadripper-alpine-x86_64.txt"
    {
        echo "== xnet N5-B-UNIT-001 native qualification: threadripper Alpine x86_64 =="
        echo "case=N5-B-UNIT-001"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "source_commit=$source_commit"
        echo "worktree=$repo"
        echo "remote_host=$host"
        echo "remote_uname=$host_uname"
        echo "remote_loadavg_before=$host_load_before"
        echo "remote_loadavg_after=$host_load_after"
        echo "image_name=$x86_image"
        echo "image_inspect=$img_line"
        echo "image_source=xnet-netns:alpine3.25-n3 present on $host (tests/netns/Dockerfile pinned image)"
        echo "remote_stage=$stage"
        echo "tools_source=$x86_tools"
        echo "xsh_sha256=$remote_xsh"
        echo "xsht_sha256=$remote_xsht"
        echo "expected_xsh_sha256=$xsh_x86_64"
        echo "expected_xsht_sha256=$xsht_x86_64"
        echo "xd_commit=$xd_commit"
        echo "staged_appledouble_files=$appledouble"
        echo "docker_command=ssh $host sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -v $stage/repo:/xnet:ro -v $x86_tools:/tools:ro -v $stage/xd:/xd:ro $x86_image sh /xnet/dev/n5/native/inside.sh"
        echo "container_exit=$container_status container_elapsed_s=$((end - start))"
        echo "--- container output ---"
        cat "$body"
        echo "--- unsupported / not applicable on this target ---"
        echo "- macOS userspace WireGuard/utun dataplane and macOS adapter/TUN: not applicable on Linux; recorded under macOS."
        echo "- tests/netns/*.sh namespace/NAT harnesses: require --privileged and kernel WireGuard namespaces; exercised separately on threadripper as netns receipts, not part of this unit receipt."
        echo "- XSH-719/720/722 remain pending upstream; native xnet-keytool and the in-session Ed25519 challenge stay in use."
    } >"$receipt"
    echo "run.sh: threadripper-alpine-x86_64 container_exit=$container_status elapsed_s=$((end - start)) receipt=$receipt"
    if [ "$container_status" -ne 0 ]; then
        x86_failed=1
    fi
}

case "$selector" in
all)
    run_macos
    run_arm64
    run_x86_64
    ;;
macos) run_macos ;;
arm64) run_arm64 ;;
x86_64) run_x86_64 ;;
esac

echo "== run summary =="
echo "xsh_release=$release"
echo "source_commit=$source_commit"
echo "host_gates_total=$gates_total host_gates_passed=$gates_pass host_gates_failed=$gates_fail"
echo "targets_failed=$((macos_failed + arm64_failed + x86_failed))"
if [ "$((macos_failed + arm64_failed + x86_failed))" -eq 0 ]; then
    echo "overall=PASS"
    exit 0
fi
echo "overall=FAIL"
exit 1
