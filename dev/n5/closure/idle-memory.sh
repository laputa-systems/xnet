#!/bin/sh
# N5 deployed-closure idle-memory gate (N5-E-BENCH-002, measurement only;
# qualification_claim=false). Measures idle userspace memory of the long-
# running processes xnet has today: the pinned XSH runtime running an XSH idle
# loop (runtime floor), the native xnet-adapter idle, and idle relay/controller
# servers on scratch loopback ports, plus XSH CLI one-shot load peaks. Linux
# targets run in the pinned Alpine containers (x86_64 on threadripper, arm64
# locally via ctrs docker); macOS arm64 is a native reference. Writes
# dev/n5/closure/receipts/idle-memory.txt.
# Run: sh dev/n5/closure/idle-memory.sh
# Overrides: XNET_HOST, XNET_STAGE, XNET_DARWIN_TOOLS, XNET_ARM_TOOLS,
# XNET_X86_TOOLS, XNET_ARM_IMAGE, XNET_X86_IMAGE, XNET_ALLOW_DIRTY=1,
# XNET_KEEP_SCRATCH=1.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
receipts="$repo/dev/n5/closure/receipts"
scratch="$repo/.work/tmp/n5-closure-memory"
mkdir -p "$receipts"
. "$here/common.sh"

require_clean_source
resolve_tools
prepare_macos

rm -rf "$scratch"
mkdir -p "$scratch/macos" "$scratch/input-empty"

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

echo "idle-memory: source_commit=$source_commit scratch=$scratch"

# macOS arm64 reference
{
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(hostname)"
    echo "driver_host_loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
    echo "command=sh $repo/dev/n5/closure/inside-memory-macos.sh"
    echo "xsh_source=$darwin_tools/xsh"
} >"$scratch/macos-meta.txt"
macos_exit=0
XNET_TARGET=macos-arm64 XNET_REPO="$repo" XNET_WORK="$scratch/macos" \
    XNET_XSH="$darwin_tools/xsh" XNET_XSHT="$darwin_tools/xsht" \
    XNET_EXPECT_XSH_SHA256="$xsh_darwin_sha" XNET_EXPECT_XSHT_SHA256="$xsht_darwin_sha" \
    XNET_EXPECT_ADAPTER_SHA256="$native_adapter_sha_darwin" \
    sh "$here/inside-memory-macos.sh" >"$macos_body" 2>&1 || macos_exit=$?
echo "idle-memory: macos-arm64 exit=$macos_exit"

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
    echo "docker_command=docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --platform linux/arm64 -e XNET_TARGET=arm64-linux-musl -v $scratch/repo-arm64:/xnet:ro -v $scratch/tools-arm64:/tools:ro -v $scratch/input-empty:/input:ro $arm64_image sh /xnet/dev/n5/closure/inside-memory-linux.sh"
} >"$scratch/arm64-meta.txt"
arm64_exit=0
run_arm64_container "$arm64_body" inside-memory-linux.sh "$scratch/input-empty" || arm64_exit=$?
echo "idle-memory: arm64-linux-musl exit=$arm64_exit"

# x86_64-linux-musl (threadripper)
prepare_x86_64 "$scratch"
remote_prepared=1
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
    echo "docker_command=ssh $host sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -v $remote_stage/repo:/xnet:ro -v $x86_64_tools:/tools:ro -v $remote_stage/input:/input:ro $x86_64_image sh /xnet/dev/n5/closure/inside-memory-linux.sh"
} >"$scratch/x86_64-meta.txt"
x86_64_exit=0
run_x86_64_container "$x86_64_body" inside-memory-linux.sh "$remote_stage/input" || x86_64_exit=$?
echo "remote_loadavg_after=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg" 2>/dev/null || printf unknown)" >>"$scratch/x86_64-meta.txt"
echo "idle-memory: x86_64-linux-musl exit=$x86_64_exit"

receipt="$receipts/idle-memory.txt"
failed=0
[ "$macos_exit" -eq 0 ] || failed=$((failed + 1))
[ "$arm64_exit" -eq 0 ] || failed=$((failed + 1))
[ "$x86_64_exit" -eq 0 ] || failed=$((failed + 1))
{
    echo "== xnet N5-E-BENCH-002 deployed-closure idle memory measurement =="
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
    echo "memory_target_bytes=$memory_target_bytes target_definition=5*1024*1024"
    echo "macos_tools=$darwin_tools"
    echo "arm64_tools=$arm64_tools"
    echo "x86_64_tools=$x86_64_tools"
    echo "receipt_legend=target_compare gap_bytes is bytes - $memory_target_bytes (negative is headroom, positive is over target); Pss is the primary private-memory proxy on Linux; Private is Private_Clean+Private_Dirty; VmRSS is resident; peak VmHWM and one-shot ru_maxrss are recorded but not gated; loadavg is recorded for context only (RSS/PSS are load-insensitive)"
    echo "scope_note=Linux processes run inside pinned Alpine containers with --network none, --cap-drop ALL, no-new-privileges and loopback-only binds; macOS arm64 is a native reference (ps RSS, no /proc PSS). No host network, routes or DNS are modified; all scratch processes are stopped and temp dirs removed."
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
    echo "best_proxy_note=no unified long-running node/agent daemon exists today; the closest proxies are xnet_adapter_idle (per-peer native dataplane process, run whenever a node is up) and the XSH long-running relay/controller services plus the XSH runtime idle loop floor"
    echo "missing=unified long-running XSH node daemon; kernel WireGuard memory not measured (kernel memory, separate)"
    echo "qualification_claim=false"
    echo "overall=$([ "$failed" -eq 0 ] && printf complete || printf FAILED)"
} >"$receipt"
echo "idle-memory: receipt=$receipt targets_failed=$failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
