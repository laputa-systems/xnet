#!/bin/sh
# N5 deployed-closure size gate (N5-E-BENCH-002, measurement only;
# qualification_claim=false). Measures the shipped Linux client pieces on
# x86_64-linux-musl (threadripper, pinned Alpine image) and aarch64-linux-musl
# (local ctrs docker, pinned arm64 image), plus a macOS arm64 reference, and
# writes dev/n5/closure/receipts/closure-size.txt.
# Run: sh dev/n5/closure/closure-size.sh
# Overrides: XNET_HOST, XNET_STAGE, XNET_DARWIN_TOOLS, XNET_ARM_TOOLS,
# XNET_X86_TOOLS, XNET_ARM_IMAGE, XNET_X86_IMAGE, XNET_ALLOW_DIRTY=1,
# XNET_KEEP_SCRATCH=1.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
receipts="$repo/dev/n5/closure/receipts"
scratch="$repo/.work/tmp/n5-closure-size"
mkdir -p "$receipts"
. "$here/common.sh"

require_clean_source
resolve_tools
prepare_macos

rm -rf "$scratch"
mkdir -p "$scratch/bundle" "$scratch/macos"
write_src_bundle "$repo" "$scratch/bundle"

macos_body="$scratch/macos-body.txt"
arm64_body="$scratch/arm64-body.txt"
x86_64_body="$scratch/x86_64-body.txt"
macos_exit=1
arm64_exit=1
x86_64_exit=1
remote_stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-closure}
remote_prepared=0
cleanup() {
    if [ "${XNET_KEEP_SCRATCH:-0}" != 1 ]; then
        rm -rf "$scratch"
    fi
    if [ "$remote_prepared" = 1 ] && [ "${XNET_KEEP_SCRATCH:-0}" != 1 ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "rm -rf '$remote_stage'" >/dev/null 2>&1 || true
    fi
}
trap 'cleanup' EXIT
trap 'cleanup; trap - INT; exit 130' INT
trap 'cleanup; trap - TERM; exit 143' TERM

echo "closure-size: source_commit=$source_commit scratch=$scratch"

# macOS arm64 reference
cp "$scratch/bundle/src-files.txt" "$scratch/bundle/src.tar" "$scratch/macos/"
{
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(hostname)"
    echo "driver_host_loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
    echo "command=sh $repo/dev/n5/closure/inside-size-macos.sh"
    echo "xsh_source=$darwin_tools/xsh"
    echo "xsht_source=$darwin_tools/xsht"
    echo "src_bundle_tar=git archive --format=tar HEAD src"
} >"$scratch/macos-meta.txt"
macos_exit=0
XNET_TARGET=macos-arm64 XNET_REPO="$repo" XNET_WORK="$scratch/macos" \
    XNET_XSH="$darwin_tools/xsh" XNET_XSHT="$darwin_tools/xsht" \
    XNET_EXPECT_XSH_SHA256="$xsh_darwin_sha" XNET_EXPECT_XSHT_SHA256="$xsht_darwin_sha" \
    XNET_EXPECT_ADAPTER_SHA256="$native_adapter_sha_darwin" \
    sh "$here/inside-size-macos.sh" >"$macos_body" 2>&1 || macos_exit=$?
echo "closure-size: macos-arm64 exit=$macos_exit"

# arm64-linux-musl (local ctrs docker)
prepare_arm64 "$scratch"
{
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(hostname)"
    echo "driver_host_loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
    echo "image_name=$arm64_image"
    echo "image_inspect=$arm64_img_line"
    echo "tools_source=$arm64_tools (staged 0755 copies at $scratch/tools-arm64, mounted read-only at /tools)"
    echo "staged_repo_snapshot=$scratch/repo-arm64 (excludes .work and .git)"
    echo "docker_command=docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --platform linux/arm64 -e XNET_TARGET=arm64-linux-musl -v $scratch/repo-arm64:/xnet:ro -v $scratch/tools-arm64:/tools:ro -v $scratch/bundle:/input:ro $arm64_image sh /xnet/dev/n5/closure/inside-size-linux.sh"
} >"$scratch/arm64-meta.txt"
arm64_exit=0
run_arm64_container "$arm64_body" inside-size-linux.sh "$scratch/bundle" || arm64_exit=$?
echo "closure-size: arm64-linux-musl exit=$arm64_exit"

# x86_64-linux-musl (threadripper)
prepare_x86_64 "$scratch"
remote_prepared=1
push_file_remote "$scratch/bundle/src-files.txt" "$remote_stage/input/src-files.txt"
push_file_remote "$scratch/bundle/src.tar" "$remote_stage/input/src.tar"
host_before=$(ssh -o BatchMode=yes "$host" "uname -a; printf 'loadavg='; cat /proc/loadavg")
{
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "remote_host=$host"
    echo "remote_uname=$(printf '%s\n' "$host_before" | sed -n '1p')"
    echo "remote_loadavg_before=$(printf '%s\n' "$host_before" | sed -n 's/^loadavg=//p')"
    echo "image_name=$x86_64_image"
    echo "image_inspect=$x86_64_img_line"
    echo "tools_source=$x86_64_tools (mounted read-only at /tools)"
    echo "remote_stage=$remote_stage"
    echo "staged_repo_snapshot=$remote_stage/repo (excludes .work and .git)"
    echo "docker_command=ssh $host sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -v $remote_stage/repo:/xnet:ro -v $x86_64_tools:/tools:ro -v $remote_stage/input:/input:ro $x86_64_image sh /xnet/dev/n5/closure/inside-size-linux.sh"
} >"$scratch/x86_64-meta.txt"
x86_64_exit=0
run_x86_64_container "$x86_64_body" inside-size-linux.sh "$remote_stage/input" || x86_64_exit=$?
echo "remote_loadavg_after=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg" 2>/dev/null || printf unknown)" >>"$scratch/x86_64-meta.txt"
echo "closure-size: x86_64-linux-musl exit=$x86_64_exit"

# Write receipt.
receipt="$receipts/closure-size.txt"
failed=0
[ "$macos_exit" -eq 0 ] || failed=$((failed + 1))
[ "$arm64_exit" -eq 0 ] || failed=$((failed + 1))
[ "$x86_64_exit" -eq 0 ] || failed=$((failed + 1))
{
    echo "== xnet N5-E-BENCH-002 deployed-closure size measurement =="
    echo "case=$case_id"
    echo "qualification_claim=false"
    echo "measurement_only=true"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "source_commit=$source_commit"
    echo "worktree=$repo"
    echo "driver_host=$(hostname)"
    echo "driver_uname=$(uname -a)"
    echo "driver_loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
    echo "xsh_release=$release"
    echo "target_bytes=$size_target_bytes target_definition=2*1024*1024"
    echo "macos_tools=$darwin_tools"
    echo "arm64_tools=$arm64_tools"
    echo "x86_64_tools=$x86_64_tools"
    echo "src_bundle_command=git -C REPO ls-files src | LC_ALL=C sort; git -C REPO archive --format=tar HEAD src"
    echo "src_bundle_files=$(wc -l <"$scratch/bundle/src-files.txt" | tr -d ' ')"
    echo "src_bundle_tar_bytes=$(file_bytes "$scratch/bundle/src.tar")"
    echo "src_bundle_tar_sha256=$(sha256_file "$scratch/bundle/src.tar")"
    echo "receipt_legend=gap_bytes is bytes - $size_target_bytes (positive is over target, negative is headroom); ratio_to_target is bytes / $size_target_bytes; over_target_percent is ((bytes - target)/target)*100"
    echo "scope_note=XSHT is test tooling and is excluded from the shipped closure; the transitional keytool was removed in N6-B-UNIT-001 and the measured deployable closure is the closure without it; target is the roadmap standalone Linux client <=2 MiB; macOS arm64 is a reference target"
    echo
    echo "----- target macos-arm64 -----"
    echo "target_section_status=$([ "$macos_exit" -eq 0 ] && printf complete || printf FAILED)"
    cat "$scratch/macos-meta.txt"
    echo "exit=$macos_exit"
    cat "$macos_body"
    echo
    echo "----- target arm64-linux-musl -----"
    echo "target_section_status=$([ "$arm64_exit" -eq 0 ] && printf complete || printf FAILED)"
    cat "$scratch/arm64-meta.txt"
    echo "exit=$arm64_exit"
    cat "$arm64_body"
    echo
    echo "----- target x86_64-linux-musl -----"
    echo "target_section_status=$([ "$x86_64_exit" -eq 0 ] && printf complete || printf FAILED)"
    cat "$scratch/x86_64-meta.txt"
    echo "exit=$x86_64_exit"
    cat "$x86_64_body"
    echo
    echo "----- overall -----"
    echo "targets_total=3"
    echo "targets_complete=$((3 - failed))"
    echo "targets_failed=$failed"
    echo "qualification_claim=false"
    echo "overall=$([ "$failed" -eq 0 ] && printf complete || printf FAILED)"
} >"$receipt"
echo "closure-size: receipt=$receipt targets_failed=$failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
