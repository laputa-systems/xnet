#!/bin/sh
# Host driver for the N5 deployed-closure direct-throughput gate
# (N5-E-BENCH-002, measurement only; qualification_claim=false). Stages a
# clean worktree snapshot to threadripper, enforces the quiet-window rule
# (load1 <= cpus/4 before and after; polls up to ~10 minutes if contended),
# runs inside-direct-throughput.sh in the pinned privileged Alpine container
# and writes dev/n5/closure/receipts/direct-throughput.txt.
# Run: sh dev/n5/closure/direct-throughput.sh
# Overrides: XNET_HOST, XNET_STAGE, XNET_X86_TOOLS, XNET_X86_IMAGE,
# XNET_X86_IMAGE_SHA, XNET_ALLOW_DIRTY=1, XNET_KEEP_SCRATCH=1,
# XNET_ADAPTER_MODE=c|xsh, XNET_RECEIPT_NAME=<file name>.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
receipts="$repo/dev/n5/closure/receipts"
scratch="$repo/.work/tmp/n5-direct-throughput"
adapter_mode=${XNET_ADAPTER_MODE:-c}
case "$adapter_mode" in c|xsh) ;; *) printf 'direct-throughput: unknown XNET_ADAPTER_MODE %s\n' "$adapter_mode" >&2; exit 2 ;; esac
receipt_name=${XNET_RECEIPT_NAME:-direct-throughput.txt}
case "$receipt_name" in ''|*/*|*..*) printf 'direct-throughput: invalid XNET_RECEIPT_NAME %s\n' "$receipt_name" >&2; exit 2 ;; esac
mkdir -p "$receipts"
. "$here/common.sh"

require_clean_source
resolve_tools

image_sha=${XNET_X86_IMAGE_SHA:-sha256:292ebc82cd5a74cbf524b52089836b2a1686a3ce5f8e8767a75abc3b5c65d30b}
remote_stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-direct-throughput}
remote_prepared=0

rm -rf "$scratch"
mkdir -p "$scratch"
body="$scratch/body.txt"
body_exit=1
remote_uname=""
remote_loadavg_before=""
remote_uptime_before=""
remote_loadavg_after=""
remote_uptime_after=""
cpus=""
threshold=""
poll_attempts=0
container_name="xnet-direct-throughput-$$"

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

echo "direct-throughput: source_commit=$source_commit scratch=$scratch"

if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" true 2>/dev/null; then
    die "cannot ssh to $host"
fi

digests=$(ssh -o BatchMode=yes "$host" "set -eu; test -x '$x86_64_tools/xsh' && test -x '$x86_64_tools/xsht' && sha256sum '$x86_64_tools/xsh' '$x86_64_tools/xsht' | cut -d' ' -f1")
remote_xsh=$(printf '%s\n' "$digests" | sed -n '1p')
remote_xsht=$(printf '%s\n' "$digests" | sed -n '2p')
if [ "$remote_xsh" != "$xsh_x86_64_sha" ] || [ "$remote_xsht" != "$xsht_x86_64_sha" ]; then
    die "remote tool digest mismatch: xsh=$remote_xsh xsht=$remote_xsht"
fi
img_line=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$x86_64_image' --format '{{.Id}} {{.Architecture}} {{.Os}}'" 2>/dev/null || true)
case "$img_line" in
"sha256:"*" amd64 linux") ;;
*) die "remote image $x86_64_image missing or not linux/amd64 on $host: [$img_line]" ;;
esac
img_id=${img_line%% *}
if [ "$img_id" != "$image_sha" ]; then
    die "pinned image digest mismatch: expected $image_sha actual $img_id (tag $x86_64_image); set XNET_X86_IMAGE_SHA to pin a different image for a new receipt"
fi

rm -rf "$scratch/repo-x86_64"
mkdir -p "$scratch/repo-x86_64"
stage_repo_snapshot "$repo" "$scratch/repo-x86_64"
ssh -o BatchMode=yes "$host" "set -eu; rm -rf '$remote_stage'; mkdir -p '$remote_stage/repo'"
remote_prepared=1
COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$scratch/repo-x86_64" . |
    ssh -o BatchMode=yes "$host" "tar xf - -C '$remote_stage/repo'"

cpus=$(ssh -o BatchMode=yes "$host" "nproc")
threshold=$(awk -v c="$cpus" 'BEGIN { printf "%.2f", c / 4.0 }')
poll_limit=40
poll_sleep=15
while :; do
    load_line=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg" 2>/dev/null || true)
    [ -n "$load_line" ] || die "cannot read remote loadavg from $host"
    load1=$(printf '%s\n' "$load_line" | awk '{ print $1 }')
    if awk -v l="$load1" -v t="$threshold" 'BEGIN { exit !(l <= t) }'; then
        break
    fi
    if [ "$poll_attempts" -ge "$poll_limit" ]; then
        break
    fi
    poll_attempts=$((poll_attempts + 1))
    echo "direct-throughput: quiet-window load1=$load1 above threshold=$threshold; waiting ${poll_sleep}s (poll $poll_attempts/$poll_limit)" >&2
    sleep "$poll_sleep"
done
load_wait_seconds=$((poll_attempts * poll_sleep))

host_before=$(ssh -o BatchMode=yes "$host" "uname -a; printf 'loadavg='; cat /proc/loadavg; printf 'uptime='; uptime")
remote_uname=$(printf '%s\n' "$host_before" | sed -n '1p')
remote_loadavg_before=$(printf '%s\n' "$host_before" | sed -n 's/^loadavg=//p')
remote_uptime_before=$(printf '%s\n' "$host_before" | sed -n 's/^uptime=//p')
load1_before=$(printf '%s\n' "$remote_loadavg_before" | awk '{ print $1 }')
load5_before=$(printf '%s\n' "$remote_loadavg_before" | awk '{ print $2 }')
load15_before=$(printf '%s\n' "$remote_loadavg_before" | awk '{ print $3 }')

docker_run_cmd="sudo -n timeout -k 10 300 docker run --rm --privileged --network none --name '$container_name' -e XNET_TARGET=x86_64-linux-musl -e XNET_REPO=/xnet -e XNET_WORK=/work -e XNET_XSH=/tools/xsh -e XNET_EXPECT_XSH_SHA256='$xsh_x86_64_sha' -e XNET_IMAGE_NAME='$x86_64_image' -e XNET_IMAGE_ID='$img_id' -e XNET_SOURCE_COMMIT='$source_commit' -e XNET_ADAPTER_MODE='$adapter_mode' -v '$remote_stage/repo:/xnet:ro' -v '$x86_64_tools:/tools:ro' '$x86_64_image' sh /xnet/dev/n5/closure/inside-direct-throughput.sh"
echo "direct-throughput: image=$img_id cpus=$cpus threshold=$threshold polls=$poll_attempts load_before=$load1_before/$load5_before/$load15_before"
body_exit=0
ssh -o BatchMode=yes "$host" "$docker_run_cmd" >"$body" 2>&1 || body_exit=$?
echo "direct-throughput: container exit=$body_exit"

host_after=$(ssh -o BatchMode=yes "$host" "printf 'loadavg='; cat /proc/loadavg; printf 'uptime='; uptime")
remote_loadavg_after=$(printf '%s\n' "$host_after" | sed -n 's/^loadavg=//p')
remote_uptime_after=$(printf '%s\n' "$host_after" | sed -n 's/^uptime=//p')
load1_after=$(printf '%s\n' "$remote_loadavg_after" | awk '{ print $1 }')
load5_after=$(printf '%s\n' "$remote_loadavg_after" | awk '{ print $2 }')
load15_after=$(printf '%s\n' "$remote_loadavg_after" | awk '{ print $3 }')

# Best-effort removal of a container left behind if the remote timeout fired.
ssh -o BatchMode=yes "$host" "sudo -n docker rm -f '$container_name' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true

before_ok=false
after_ok=false
if [ -n "$load1_before" ] && awk -v l="$load1_before" -v t="$threshold" 'BEGIN { exit !(l <= t) }'; then
    before_ok=true
fi
if [ -n "$load1_after" ] && awk -v l="$load1_after" -v t="$threshold" 'BEGIN { exit !(l <= t) }'; then
    after_ok=true
fi
uncontended=false
if [ "$before_ok" = true ] && [ "$after_ok" = true ]; then
    uncontended=true
fi

receipt="$receipts/$receipt_name"
{
    echo "== xnet N5-E-BENCH-002 deployed-closure direct throughput measurement =="
    echo "case=$case_id"
    echo "adapter_mode=$adapter_mode"
    echo "qualification_claim=false"
    echo "measurement_only=true"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "source_commit=$source_commit"
    echo "worktree=$repo"
    echo "driver_host=$(hostname)"
    echo "driver_uname=$(uname -a)"
    echo "driver_loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
    echo "xsh_release=$release"
    echo "xsh_sha256=$xsh_x86_64_sha"
    echo "xsht_sha256=$xsht_x86_64_sha"
    echo "x86_64_tools=$x86_64_tools (mounted read-only at /tools)"
    echo "image_name=$x86_64_image"
    echo "image_inspect=$img_line"
    echo "remote_host=$host"
    echo "remote_uname=$remote_uname"
    echo "remote_cpus=$cpus"
    echo "load_threshold=$threshold (cpus/4=$cpus/4)"
    echo "load_wait_polls=$poll_attempts load_wait_seconds=$load_wait_seconds"
    echo "remote_uptime_before=$remote_uptime_before"
    echo "remote_loadavg_before=$remote_loadavg_before"
    echo "remote_load1_before=$load1_before remote_load5_before=$load5_before remote_load15_before=$load15_before"
    echo "remote_uptime_after=$remote_uptime_after"
    echo "remote_loadavg_after=$remote_loadavg_after"
    echo "remote_load1_after=$load1_after remote_load5_after=$load5_after remote_load15_after=$load15_after"
    echo "uncontended=$uncontended"
    echo "target_gate=direct throughput >= 95% of kernel WireGuard direct sink goodput under matched conditions (same container/kernel/CPU/veth, MTU 1420, inner 100.64.0.1/.2, 64B RTT and 1200B blast)"
    echo "docker_command=ssh $host $docker_run_cmd"
    echo "workloads=rtt 64B x 500 at 1ms spacing; blast 1200B x 2000; blast 1200B x 20000; 3 repeats each phase (baseline, xnet)"
    echo "scope_note=measurement_only lab single-host in-container veth/bridge; qualification_claim=false; kernel memory not measured; relay queue finding (N5-E-BENCH-001 relay sink gap) is a separate relay-path issue, relay disabled here"
    echo "relay_queue_context=N5-E-BENCH-001 matched-MTU quiet-window relay run: DERP sink 170.44 Mbps vs xnet relay sink 79.61 Mbps (276/2000); bounded relay outbound queue 262144 B drained one chunk per tick (N5; fixed in N6 main 2e73a81: bound 1048576 B, batched drain; docs/n6-relay.md), unpaced 2000x1200B forwarded 719/2000 backpressure=1281; this direct-path measurement does not use the relay"
    echo "receipt_legend=measure phase=... lines are raw per repeat; summary/compare/GATE lines are computed from the raw rows; status PASS requires xnet median sink goodput >= 95.00% of baseline median sink goodput for both blast workloads; UNCONTESTED gate is load1 <= load_threshold before and after"
    echo
    echo "----- inside container -----"
    cat "$body"
    echo
    echo "----- overall -----"
    echo "exit=$body_exit"
    grep '^GATE ' "$body" 2>/dev/null | tail -1 || true
    echo "qualification_claim=false"
    echo "overall=$([ "$body_exit" -eq 0 ] && printf complete || printf FAILED)"
} >"$receipt"

echo "direct-throughput: receipt=$receipt exit=$body_exit uncontended=$uncontended load_before=$load1_before load_after=$load1_after"
if [ "$body_exit" -ne 0 ]; then
    exit "$body_exit"
fi
