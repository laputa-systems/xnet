#!/bin/sh
# Emits one Linux target's idle-memory section from inside the pinned Alpine
# container. Loopback binds only; --network none; no host routes/DNS touched.
# Measurement only; qualification_claim=false.
set -eu

target=${XNET_TARGET:?}
repo=${XNET_REPO:-/xnet}
work=${XNET_WORK:-/work}
xsh=${XNET_XSH:-/tools/xsh}
xsht=${XNET_XSHT:-/tools/xsht}
exp_xsh=${XNET_EXPECT_XSH_SHA256:?}
exp_xsht=${XNET_EXPECT_XSHT_SHA256:?}
memory_target=5242880
clk_tck=$(getconf CLK_TCK 2>/dev/null || printf 100)

export HOME="$work/home"
export XDG_CACHE_HOME="$work/cache"
export TMPDIR="$work/tmp"
mkdir -p "$work" "$HOME" "$XDG_CACHE_HOME" "$TMPDIR" "$work/tls" "$work/ctrl"

sha256_file() {
    sum=$(sha256sum "$1")
    printf '%s\n' "${sum%% *}"
}

bytes() {
    count=$(wc -c <"$1")
    printf '%s\n' "${count##* }"
}

ratio_of() {
    awk -v b="$1" -v t="$memory_target" 'BEGIN { printf "%.2f", b / t }'
}

compare_metric() {
    label=$1
    metric=$2
    value=$3
    gap=$((value - memory_target))
    if [ "$value" -le "$memory_target" ]; then
        status=PASS
    else
        status=OVER-TARGET
    fi
    printf 'target_compare process=%s metric=%s bytes=%s target_bytes=%s ratio_to_target=%sx gap_bytes=%s status=%s\n' \
        "$label" "$metric" "$value" "$memory_target" "$(ratio_of "$value")" "$gap" "$status"
}

child_pid=""
cleanup_child() {
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || true
        set +e
        wait "$child_pid" 2>/dev/null
        set -e
        child_pid=""
    fi
}
trap 'cleanup_child' EXIT
trap 'cleanup_child; trap - INT; exit 130' INT
trap 'cleanup_child; trap - TERM; exit 143' TERM

# Sample /proc/<pid> once per second for six samples after a one-second
# settle: the steady-state window is sample 1 -> sample 6 (5 seconds).
sample_window() {
    label=$1
    pid=$2
    echo "--- process $label ---"
    echo "pid=$pid"
    echo "cmdline=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || printf unknown)"
    echo "method=/proc/$pid/status (VmRSS, VmHWM, VmSize, Threads) + /proc/$pid/smaps_rollup (Pss, Private_Clean, Private_Dirty, Shared_Clean, Shared_Dirty)"
    echo "settle_s=1 samples=6 interval_s=1 window_s=5"
    rss_last=0; rss_min=0; rss_max=0
    pss_last=0; pss_min=0; pss_max=0
    priv_last=0; priv_min=0; priv_max=0
    hwm_peak=0; threads_last=0; vsz_last=0
    cpu_first=0; cpu_last=0
    i=1
    while [ "$i" -le 6 ]; do
        sleep 1
        if [ ! -d "/proc/$pid" ]; then
            echo "sample=$i error=process_exited"
            return 1
        fi
        status_text=$(cat "/proc/$pid/status" 2>/dev/null || true)
        rollup_text=$(cat "/proc/$pid/smaps_rollup" 2>/dev/null || true)
        rss=$(printf '%s\n' "$status_text" | awk '/^VmRSS:/ { print $2; exit }')
        hwm=$(printf '%s\n' "$status_text" | awk '/^VmHWM:/ { print $2; exit }')
        vsz=$(printf '%s\n' "$status_text" | awk '/^VmSize:/ { print $2; exit }')
        thr=$(printf '%s\n' "$status_text" | awk '/^Threads:/ { print $2; exit }')
        pss=$(printf '%s\n' "$rollup_text" | awk '/^Pss:/ { print $2; exit }')
        pclean=$(printf '%s\n' "$rollup_text" | awk '/^Private_Clean:/ { print $2; exit }')
        pdirty=$(printf '%s\n' "$rollup_text" | awk '/^Private_Dirty:/ { print $2; exit }')
        sclean=$(printf '%s\n' "$rollup_text" | awk '/^Shared_Clean:/ { print $2; exit }')
        sdirty=$(printf '%s\n' "$rollup_text" | awk '/^Shared_Dirty:/ { print $2; exit }')
        cpu_ticks=$(awk '{ print $14 + $15 }' "/proc/$pid/stat" 2>/dev/null || printf '%s' "$cpu_last")
        rss=${rss:-0}
        hwm=${hwm:-0}
        vsz=${vsz:-0}
        thr=${thr:-0}
        pss=${pss:-0}
        pclean=${pclean:-0}
        pdirty=${pdirty:-0}
        sclean=${sclean:-0}
        sdirty=${sdirty:-0}
        cpu_ticks=${cpu_ticks:-0}
        priv=$((pclean + pdirty))
        printf 'sample=%s VmRSS_kB=%s VmHWM_kB=%s VmSize_kB=%s Threads=%s Pss_kB=%s Private_Clean_kB=%s Private_Dirty_kB=%s Private_kB=%s Shared_Clean_kB=%s Shared_Dirty_kB=%s cpu_ticks=%s\n' \
            "$i" "$rss" "$hwm" "$vsz" "$thr" "$pss" "$pclean" "$pdirty" "$priv" "$sclean" "$sdirty" "$cpu_ticks"
        if [ "$i" -eq 1 ]; then
            rss_min=$rss; rss_max=$rss
            pss_min=$pss; pss_max=$pss
            priv_min=$priv; priv_max=$priv
            hwm_peak=$hwm
            cpu_first=$cpu_ticks
        else
            if [ "$rss" -lt "$rss_min" ]; then rss_min=$rss; fi
            if [ "$rss" -gt "$rss_max" ]; then rss_max=$rss; fi
            if [ "$pss" -lt "$pss_min" ]; then pss_min=$pss; fi
            if [ "$pss" -gt "$pss_max" ]; then pss_max=$pss; fi
            if [ "$priv" -lt "$priv_min" ]; then priv_min=$priv; fi
            if [ "$priv" -gt "$priv_max" ]; then priv_max=$priv; fi
            if [ "$hwm" -gt "$hwm_peak" ]; then hwm_peak=$hwm; fi
        fi
        rss_last=$rss; pss_last=$pss; priv_last=$priv; threads_last=$thr; vsz_last=$vsz
        cpu_last=$cpu_ticks
        i=$((i + 1))
    done
    window_ticks=$((cpu_last - cpu_first))
    window_cpu_s=$(awk -v t="$window_ticks" -v c="$clk_tck" 'BEGIN { printf "%.3f", t / c }')
    echo "window cpu_ticks=$window_ticks clk_tck=$clk_tck window_cpu_s=$window_cpu_s"
    echo "summary process=$label rss_last_kB=$rss_last rss_min_kB=$rss_min rss_max_kB=$rss_max pss_last_kB=$pss_last pss_min_kB=$pss_min pss_max_kB=$pss_max private_last_kB=$priv_last private_min_kB=$priv_min private_max_kB=$priv_max vmhwm_peak_kB=$hwm_peak threads_last=$threads_last vmsize_last_kB=$vsz_last"
    compare_metric "$label" VmRSS "$((rss_last * 1024))"
    compare_metric "$label" Pss "$((pss_last * 1024))"
    compare_metric "$label" Private "$((priv_last * 1024))"
    echo "peak process=$label metric=VmHWM bytes=$((hwm_peak * 1024)) ratio_to_target=$(ratio_of "$((hwm_peak * 1024))")x note=peak since process start; not gated"
    echo "idle_cpu process=$label window_cpu_s=$window_cpu_s window_cpu_ticks=$window_ticks clk_tck=$clk_tck note=5s steady-state window"
}

port_base=$((41000 + ($$ % 1000)))
relay_port=$((port_base + 5))
ctrl_port=$((port_base + 6))

echo "target=$target"
echo "uname=$(uname -a)"
echo "alpine_release=$(cat /etc/alpine-release 2>/dev/null || printf unknown)"
echo "image_name=${XNET_IMAGE_NAME:-unknown}"
echo "image_id=${XNET_IMAGE_ID:-unknown}"
echo "container_flags=--network none --cap-drop ALL --security-opt no-new-privileges"
echo "network_scope=loopback 127.0.0.1 only inside the container; no host interfaces, routes or DNS touched"
echo "loadavg_start=$(cat /proc/loadavg)"
echo "clk_tck=$clk_tck"
echo "target_bytes=$memory_target target_definition=5*1024*1024"
echo "target_interpretation=idle private userspace memory <=5 MiB; Pss is the primary private-memory proxy, Private_Clean+Private_Dirty and VmRSS are reported alongside; gap_bytes is bytes - target (negative=headroom, positive=over)"
echo "qualification_claim=false"
echo "xsh_sha256=$(sha256_file "$xsh")"
exp_check=$(sha256_file "$xsh")
if [ "$exp_check" != "$exp_xsh" ]; then
    echo "xsh_digest_verified=FAIL sha256=$exp_check expected=$exp_xsh"
    exit 1
fi
echo "xsh_digest_verified=PASS"
echo "xsht_sha256=$(sha256_file "$xsht") ignored=dev_test_tooling_only"

echo "--- build adapter ---"
build_start=$(date +%s)
sh "$repo/native/adapter/build.sh" "$work/xnet-adapter"
build_end=$(date +%s)
adapter_sha=$(sha256_file "$work/xnet-adapter")
adapter_bytes=$(bytes "$work/xnet-adapter")
echo "adapter_build_elapsed_s=$((build_end - build_start))"
echo "adapter_sha256=$adapter_sha adapter_bytes=$adapter_bytes static=$(file -b "$work/xnet-adapter")"
if [ -n "${XNET_EXPECT_ADAPTER_SHA256:-}" ]; then
    if [ "$adapter_sha" = "$XNET_EXPECT_ADAPTER_SHA256" ]; then
        echo "adapter_digest_matches_native_receipt=yes ($XNET_EXPECT_ADAPTER_SHA256)"
    else
        echo "adapter_digest_matches_native_receipt=no actual=$adapter_sha native_receipt=$XNET_EXPECT_ADAPTER_SHA256"
    fi
fi

# One-shot peak-RSS helper from wait4(2) rusage.
cat >"$work/rusage_run.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <time.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: rusage_run CMD [ARGS...]\n");
        return 2;
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        execvp(argv[1], &argv[1]);
        perror("execvp");
        _exit(127);
    }
    int status = 0;
    struct rusage ru;
    if (wait4(pid, &status, 0, &ru) < 0) {
        perror("wait4");
        return 2;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long long wall_ms = (long long)(t1.tv_sec - t0.tv_sec) * 1000
        + (long long)(t1.tv_nsec - t0.tv_nsec) / 1000000;
    int code = WIFEXITED(status) ? WEXITSTATUS(status)
        : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
    printf("rusage_run exit=%d wall_ms=%lld ru_maxrss_kb=%ld ru_utime_ms=%lld ru_stime_ms=%lld\n",
        code, wall_ms, ru.ru_maxrss,
        (long long)ru.ru_utime.tv_sec * 1000 + ru.ru_utime.tv_usec / 1000,
        (long long)ru.ru_stime.tv_sec * 1000 + ru.ru_stime.tv_usec / 1000);
    return 0;
}
EOF
cc -O2 -o "$work/rusage_run" "$work/rusage_run.c"

echo "--- process xsh_agent_help (one-shot load-time peak) ---"
echo "command=$xsh $repo/src/node/agent.xsh --help"
"$work/rusage_run" "$xsh" "$repo/src/node/agent.xsh" --help >"$work/agent-help.log" 2>&1 || true
grep '^rusage_run ' "$work/agent-help.log" || true
echo "output_head=$(head -n 1 "$work/agent-help.log")"
help_peak_kb=$(sed -n 's/.*ru_maxrss_kb=\([0-9]*\).*/\1/p' "$work/agent-help.log" | head -1)
if [ -n "$help_peak_kb" ]; then
    compare_metric xsh_agent_help ru_maxrss_peak "$((help_peak_kb * 1024))"
fi

echo "--- process xsh_agent_status_missing (one-shot load-time peak) ---"
echo "command=$xsh $repo/src/node/agent.xsh status --agent $work/missing-agent.json"
"$work/rusage_run" "$xsh" "$repo/src/node/agent.xsh" status --agent "$work/missing-agent.json" >"$work/agent-status.log" 2>&1 || true
grep '^rusage_run ' "$work/agent-status.log" || true
echo "output_head=$(head -n 1 "$work/agent-status.log")"
echo "expected_exit=2 note=scratch nonexistent agent config; expected config error used only for XSH load-time peak"
status_peak_kb=$(sed -n 's/.*ru_maxrss_kb=\([0-9]*\).*/\1/p' "$work/agent-status.log" | head -1)
if [ -n "$status_peak_kb" ]; then
    compare_metric xsh_agent_status_missing ru_maxrss_peak "$((status_peak_kb * 1024))"
fi

# Minimal XSH idle-loop script.
cat >"$work/xsh-idle-loop.xsh" <<'EOF'
use time
var count = 0
while count < 20 {
  let _ = time.sleep(500ms)?
  count = count + 1
}
EOF

echo "--- launch xsh_runtime_idle_loop ---"
echo "command=$xsh $work/xsh-idle-loop.xsh"
echo "script=$(tr '\n' '|' <"$work/xsh-idle-loop.xsh")"
"$xsh" "$work/xsh-idle-loop.xsh" >"$work/xsh-idle.log" 2>&1 &
child_pid=$!
sleep 0.3
if ! kill -0 "$child_pid" 2>/dev/null; then
    echo "error=xsh idle loop exited early"
    cat "$work/xsh-idle.log"
    child_pid=""
else
    sample_window xsh_runtime_idle_loop "$child_pid" || echo "sample_error=xsh_runtime_idle_loop"
fi
if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    set +e
    wait "$child_pid"
    proc_exit=$?
    set -e
    child_pid=""
    echo "exit=$proc_exit stopped_by=SIGTERM"
fi

echo "--- launch xnet_adapter_idle ---"
wg_bind_port=$port_base
wg_up_port=$((port_base + 1))
underlay_bind_port=$((port_base + 2))
underlay_peer_port=$((port_base + 3))
echo "command=$work/xnet-adapter --wg-bind 127.0.0.1:$wg_bind_port --wg-upstream 127.0.0.1:$wg_up_port --underlay-bind 127.0.0.1:$underlay_bind_port --underlay-peer 127.0.0.1:$underlay_peer_port --state $work/adapter-idle.state"
"$work/xnet-adapter" --wg-bind "127.0.0.1:$wg_bind_port" --wg-upstream "127.0.0.1:$wg_up_port" \
    --underlay-bind "127.0.0.1:$underlay_bind_port" --underlay-peer "127.0.0.1:$underlay_peer_port" \
    --state "$work/adapter-idle.state" >"$work/adapter.log" 2>&1 &
child_pid=$!
sleep 0.3
if ! kill -0 "$child_pid" 2>/dev/null; then
    echo "error=xnet-adapter exited early"
    cat "$work/adapter.log"
    child_pid=""
else
    sample_window xnet_adapter_idle "$child_pid" || echo "sample_error=xnet_adapter_idle"
fi
if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    set +e
    wait "$child_pid"
    proc_exit=$?
    set -e
    child_pid=""
    echo "exit=$proc_exit stopped_by=SIGTERM"
    if [ -f "$work/adapter-idle.state" ]; then
        echo "adapter_state_file=$(tr '\n' '|' <"$work/adapter-idle.state")"
    fi
fi

# Self-signed scratch TLS material; only file shape/perms are checked by an
# idle listener (no TLS handshake is performed during this measurement).
openssl version >"$work/tls/openssl-version.txt" 2>&1 || true
echo "openssl=$(head -n 1 "$work/tls/openssl-version.txt")"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/tls/server.key" -out "$work/tls/server.pem" -days 30 -subj "/CN=xnet-closure-idle" >"$work/tls/openssl.log" 2>&1
chmod 600 "$work/tls/server.key"
chmod 644 "$work/tls/server.pem"
cp "$work/tls/server.pem" "$work/tls/ca.pem"
chmod 644 "$work/tls/ca.pem"
echo "tls_note=self-signed scratch cert/key in $work/tls; no handshake occurs while idle"

grant_key=$(dd if=/dev/zero bs=32 count=1 2>/dev/null | base64 | tr -d '\n')
cat >"$work/tls/relay.json" <<EOF
{
  "relay": "relay-a",
  "listen_host": "127.0.0.1",
  "listen_port": $relay_port,
  "cert_chain": "$work/tls/server.pem",
  "key": "$work/tls/server.key",
  "grant_key": "$grant_key",
  "quota_capacity": 1000,
  "quota_per_second": 1000,
  "binding_ms": 1000,
  "endpoints": {"alpha": "192.0.2.10:51820"},
  "max_connections": 64,
  "handshake_timeout_ms": 2000,
  "idle_timeout_ms": 30000
}
EOF
chmod 600 "$work/tls/relay.json"

echo "--- launch relay_server_idle ---"
echo "command=$xsh $repo/src/relay/relay.xsh --config $work/tls/relay.json --stop-file $work/relay.stop"
rm -f "$work/relay.stop"
"$xsh" "$repo/src/relay/relay.xsh" --config "$work/tls/relay.json" --stop-file "$work/relay.stop" >"$work/relay.log" 2>&1 &
child_pid=$!
n=0
ready=0
while [ "$n" -lt 100 ]; do
    if grep -q 'relay listening=' "$work/relay.log" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$child_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
    n=$((n + 1))
done
echo "startup_ready=$ready wait_polls=$n"
if [ "$ready" -eq 1 ]; then
    sample_window relay_server_idle "$child_pid" || echo "sample_error=relay_server_idle"
    : >"$work/relay.stop"
    set +e
    wait "$child_pid"
    proc_exit=$?
    set -e
    child_pid=""
    echo "exit=$proc_exit stopped_by=stop_file"
else
    echo "error=relay server did not become ready"
    cat "$work/relay.log"
    kill -TERM "$child_pid" 2>/dev/null || true
    set +e
    wait "$child_pid"
    set -e
    child_pid=""
fi
head -n 2 "$work/relay.log" | sed 's/^/log: /'

cat >"$work/ctrl/controller.json" <<EOF
{
  "name": "ctrl",
  "listen_host": "127.0.0.1",
  "listen_port": $ctrl_port,
  "advertise_address": "192.0.2.10",
  "advertise_port": $ctrl_port,
  "cert_chain": "$work/tls/server.pem",
  "key": "$work/tls/server.key",
  "ca_file": "$work/tls/ca.pem",
  "state_db": "$work/ctrl/registry.sqlite",
  "lease_ms": 60000
}
EOF
chmod 600 "$work/ctrl/controller.json"

echo "--- launch controller_server_idle ---"
echo "command=$xsh $repo/src/control/controller.xsh serve --config $work/ctrl/controller.json --stop-file $work/ctrl/stop --ready-file $work/ctrl/ready"
rm -f "$work/ctrl/stop" "$work/ctrl/ready"
"$xsh" "$repo/src/control/controller.xsh" serve --config "$work/ctrl/controller.json" \
    --stop-file "$work/ctrl/stop" --ready-file "$work/ctrl/ready" >"$work/ctrl/controller.log" 2>&1 &
child_pid=$!
n=0
ready=0
while [ "$n" -lt 100 ]; do
    if [ -f "$work/ctrl/ready" ]; then
        ready=1
        break
    fi
    if ! kill -0 "$child_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
    n=$((n + 1))
done
echo "startup_ready=$ready wait_polls=$n"
if [ "$ready" -eq 1 ]; then
    sample_window controller_server_idle "$child_pid" || echo "sample_error=controller_server_idle"
    : >"$work/ctrl/stop"
    set +e
    wait "$child_pid"
    proc_exit=$?
    set -e
    child_pid=""
    echo "exit=$proc_exit stopped_by=stop_file"
else
    echo "error=controller server did not become ready"
    cat "$work/ctrl/controller.log"
    kill -TERM "$child_pid" 2>/dev/null || true
    set +e
    wait "$child_pid"
    set -e
    child_pid=""
fi
head -n 2 "$work/ctrl/controller.log" | sed 's/^/log: /'


echo "--- launch node_daemon_idle ---"
mkdir -p "$work/daemon/state" "$work/daemon/home" "$work/daemon/cache" "$work/daemon/tmp"
chmod 700 "$work/daemon" "$work/daemon/state"
daemon_ca_sha=$(openssl dgst -sha256 -binary "$work/tls/server.pem" 2>/dev/null | base64 | tr -d '\n')
[ -n "$daemon_ca_sha" ] || daemon_ca_sha="XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk="
ADAPTER_IDLE_PATH="$work/xnet-adapter"
cat > "$work/daemon/agent.json" <<AGENTJSON
{
  "device": "alpha",
  "interface": "wg0",
  "listen_port": 51820,
  "wg_private_key": "qvJhAuLueoSZQof0zD5gfzovDfnrjZ5tT9Xsb16rGFY=",
  "control_seed": "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=",
  "controller": {
    "address": "127.0.0.1",
    "port": 1,
    "server_name": "ctrl",
    "ca_file": "$work/tls/server.pem",
    "ca_sha256": "$daemon_ca_sha"
  },
  "adapter_binary": "$ADAPTER_IDLE_PATH",
  "state_dir": "$work/daemon/state",
  "wg_bind_base": 51830,
  "underlay_bind_base": 52840,
  "lease_ms": 120000,
  "underlay_peers": {},
  "relay_ca_file": null,
  "sync_interval_ms": 5000
}
AGENTJSON
chmod 600 "$work/daemon/agent.json"
echo "command=$xsh $repo/src/node/daemon.xsh --agent $work/daemon/agent.json --stop-file $work/daemon/stop --tick-ms 500"
rm -f "$work/daemon/stop"
HOME="$work/daemon/home" XDG_CACHE_HOME="$work/daemon/cache" TMPDIR="$work/daemon/tmp" "$xsh" "$repo/src/node/daemon.xsh" \
    --agent "$work/daemon/agent.json" --stop-file "$work/daemon/stop" --tick-ms 500 >"$work/daemon/daemon.log" 2>&1 &
child_pid=$!
n=0
ready=0
while [ "$n" -lt 100 ]; do
    if [ -f "$work/daemon/state/daemon.status.json" ]; then
        ready=1
        break
    fi
    if ! kill -0 "$child_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
    n=$((n + 1))
done
echo "startup_status_written=$ready wait_polls=$n"
if [ "$ready" -eq 1 ]; then
    sample_window node_daemon_idle "$child_pid" || echo "sample_error=node_daemon_idle"
    : >"$work/daemon/stop"
    set +e
    wait "$child_pid"
    proc_exit=$?
    set -e
    child_pid=""
    echo "exit=$proc_exit stopped_by=stop_file"
    echo "daemon_status=$(tr '\n' '|' <"$work/daemon/state/daemon.status.json" | head -c 600)"
else
    echo "error=node daemon did not write status"
    cat "$work/daemon/daemon.log"
    kill -TERM "$child_pid" 2>/dev/null || true
    set +e
    wait "$child_pid"
    set -e
    child_pid=""
fi
head -n 2 "$work/daemon/daemon.log" | sed 's/^/log: /'
echo "daemon_measurement_note=idle daemon with unreachable controller (127.0.0.1:1 connection refused -> sync failure backoff); state dir scratch; no adapters spawned (no map)"

echo "--- interpretation ---"
echo "processes_measured=xsh_agent_help(one_shot),xsh_agent_status_missing(one_shot),xsh_runtime_idle_loop,xnet_adapter_idle,relay_server_idle,controller_server_idle,node_daemon_idle"
echo "unified_daemon=present (node_daemon_idle measured; N6-F-UNIT-004): src/node/daemon.xsh is the single long-running node daemon. Historical note: src/node/agent.xsh and src/node/node.xsh are short-lived CLI commands (agent enroll/sync/rotate/status; node up/down/status); node.xsh starts one detached xnet-adapter per peer and exits; relay and controller are separate long-running services."
echo "best_proxy_running_daemon=xnet_adapter_idle (native per-peer dataplane process that stays up while a node is up) + relay_server_idle/controller_server_idle (XSH control-plane services and XSH runtime floor for any long-running XSH xnet process)"
echo "missing=nothing for the daemon measurement; node_daemon_idle is the unified long-running XSH node daemon (sync loop, adapter supervision, path discovery) measured idle with an unreachable controller"
echo "kernel_memory=not measured (kernel WireGuard interface/peer memory is kernel memory, separate from userspace per roadmap)"
echo "qualification_claim=false"
echo "loadavg_end=$(cat /proc/loadavg)"
echo "target_status=complete"
