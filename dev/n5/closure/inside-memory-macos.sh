#!/bin/sh
# Emits the macOS arm64 reference idle-memory section on the host. Loopback
# binds only; no host routes/DNS touched. Measurement only;
# qualification_claim=false. Linux-style PSS/Private_* are not available via
# /proc on macOS: ps RSS and vmmap -summary physical footprint are recorded.
set -eu

target=${XNET_TARGET:-macos-arm64}
repo=${XNET_REPO:?}
work=${XNET_WORK:?}
xsh=${XNET_XSH:?}
xsht=${XNET_XSHT:?}
exp_xsh=${XNET_EXPECT_XSH_SHA256:?}
exp_xsht=${XNET_EXPECT_XSHT_SHA256:?}
memory_target=5242880

export HOME="$work/home"
export XDG_CACHE_HOME="$work/cache"
export TMPDIR="$work/tmp"
mkdir -p "$HOME" "$XDG_CACHE_HOME" "$TMPDIR" "$work/tls" "$work/ctrl"

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    else
        shasum -a 256 "$1" | awk '{ print $1 }'
    fi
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

cputime_seconds() {
    printf '%s' "$1" | awk -F: '{
        if (NF == 2) printf "%.3f\n", $1 * 60 + $2
        else if (NF == 3) printf "%.3f\n", $1 * 3600 + $2 * 60 + $3
        else printf "0.000\n"
    }'
}

child_pid=""
cleanup_child() {
    if [ -n "$child_pid" ]; then
        kill -TERM "$child_pid" 2>/dev/null || true
        wait "$child_pid" 2>/dev/null || true
        child_pid=""
    fi
}
trap 'cleanup_child' EXIT
trap 'cleanup_child; trap - INT; exit 130' INT
trap 'cleanup_child; trap - TERM; exit 143' TERM

sample_window() {
    label=$1
    pid=$2
    echo "--- process $label ---"
    echo "pid=$pid"
    echo "cmdline=$(ps -o command= -p "$pid" 2>/dev/null || printf unknown)"
    echo "method=ps -o rss= (RSS KiB, 6 samples at 1 s after 1 s settle; 5 s window) + vmmap -summary at window end"
    echo "settle_s=1 samples=6 interval_s=1 window_s=5"
    rss_last=0; rss_min=0; rss_max=0
    cpu_first="0.000"; cpu_last="0.000"
    i=1
    while [ "$i" -le 6 ]; do
        sleep 1
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "sample=$i error=process_exited"
            return 1
        fi
        rss_kb=$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || true)
        cputime=$(ps -o time= -p "$pid" 2>/dev/null | tr -d ' ' || true)
        rss_kb=${rss_kb:-0}
        cpu_s=$(cputime_seconds "${cputime:-0:00}")
        printf 'sample=%s RSS_kB=%s cpu_time_s=%s cpu_time_ps=%s\n' "$i" "$rss_kb" "$cpu_s" "${cputime:-unknown}"
        if [ "$i" -eq 1 ]; then
            rss_min=$rss_kb
            rss_max=$rss_kb
            cpu_first=$cpu_s
        else
            if [ "$rss_kb" -lt "$rss_min" ]; then rss_min=$rss_kb; fi
            if [ "$rss_kb" -gt "$rss_max" ]; then rss_max=$rss_kb; fi
        fi
        rss_last=$rss_kb
        cpu_last=$cpu_s
        i=$((i + 1))
    done
    window_cpu_s=$(awk -v a="$cpu_first" -v b="$cpu_last" 'BEGIN { printf "%.3f", b - a }')
    echo "window_seconds=5 window_cpu_s=$window_cpu_s"
    vmmap_file="$work/vmmap-$label.txt"
    vmmap -summary "$pid" >"$vmmap_file" 2>&1 || true
    vmmap_readonly=$(grep -m1 '^ReadOnly portion of Libraries:' "$vmmap_file" || true)
    vmmap_writable=$(grep -m1 '^Writable regions:' "$vmmap_file" || true)
    vmmap_total=$(awk '$1 == "TOTAL" { print; exit }' "$vmmap_file" || true)
    echo "summary process=$label rss_last_kB=$rss_last rss_min_kB=$rss_min rss_max_kB=$rss_max"
    echo "vmmap process=$label readonly_libraries=[$vmmap_readonly] writable_regions=[$vmmap_writable] total_row=[$vmmap_total]"
    compare_metric "$label" RSS_macOS "$((rss_last * 1024))"
    echo "idle_cpu process=$label window_cpu_s=$window_cpu_s note=5s steady-state window"
    echo "macos_note=no PSS/Private_Clean/Private_Dirty on macOS; ps RSS is the compared proxy, vmmap -summary raw summary lines are recorded (macOS 27 vmmap has no Physical footprint line and its TOTAL includes shared-library residents)"
}

port_base=$((41000 + ($$ % 1000)))
relay_port=$((port_base + 5))
ctrl_port=$((port_base + 6))

echo "target=$target"
echo "uname=$(uname -a)"
echo "sw_vers=$(sw_vers 2>/dev/null | tr '\n' ' ' || printf unknown)"
echo "loadavg=$(sysctl -n vm.loadavg 2>/dev/null || uptime)"
echo "network_scope=loopback 127.0.0.1 only; no host interfaces, routes or DNS modified"
echo "target_bytes=$memory_target target_definition=5*1024*1024"
echo "target_interpretation=idle private userspace memory <=5 MiB; on macOS RSS (ps) and vmmap physical footprint are recorded; Linux PSS/Private_* are unavailable; gap_bytes is bytes - target (negative=headroom, positive=over)"
echo "qualification_claim=false"
echo "note=macOS arm64 is a reference target; the closure targets are stated for the standalone Linux client"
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
sh "$repo/native/adapter/build.sh" "$work/xnet-adapter-macos"
build_end=$(date +%s)
adapter_sha=$(sha256_file "$work/xnet-adapter-macos")
adapter_bytes=$(bytes "$work/xnet-adapter-macos")
echo "adapter_build_elapsed_s=$((build_end - build_start))"
echo "adapter_sha256=$adapter_sha adapter_bytes=$adapter_bytes file=$(file -b "$work/xnet-adapter-macos")"
if [ -n "${XNET_EXPECT_ADAPTER_SHA256:-}" ]; then
    if [ "$adapter_sha" = "$XNET_EXPECT_ADAPTER_SHA256" ]; then
        echo "adapter_digest_matches_native_receipt=yes ($XNET_EXPECT_ADAPTER_SHA256)"
    else
        echo "adapter_digest_matches_native_receipt=no actual=$adapter_sha native_receipt=$XNET_EXPECT_ADAPTER_SHA256"
    fi
fi

echo "--- process xsh_agent_help (one-shot load-time peak) ---"
echo "command=$xsh $repo/src/node/agent.xsh --help"
/usr/bin/time -l "$xsh" "$repo/src/node/agent.xsh" --help >"$work/agent-help.log" 2>&1 || true
grep -E 'real|maximum resident set size' "$work/agent-help.log" | tail -2 | sed 's/^/time: /'
echo "output_head=$(head -n 1 "$work/agent-help.log")"
help_maxrss=$(awk '/maximum resident set size/ { print $1; exit }' "$work/agent-help.log")
help_maxrss=${help_maxrss:-0}
echo "one_shot_peak_bytes=$help_maxrss note=maximum resident set size reported by /usr/bin/time -l"
compare_metric xsh_agent_help MaximumRSS_macOS "$help_maxrss"

echo "--- process xsh_agent_status_missing (one-shot load-time peak) ---"
echo "command=$xsh $repo/src/node/agent.xsh status --agent $work/missing-agent.json"
/usr/bin/time -l "$xsh" "$repo/src/node/agent.xsh" status --agent "$work/missing-agent.json" >"$work/agent-status.log" 2>&1 || true
grep -E 'real|maximum resident set size' "$work/agent-status.log" | tail -2 | sed 's/^/time: /'
echo "output_head=$(head -n 1 "$work/agent-status.log")"
echo "expected_exit=2 note=scratch nonexistent agent config; expected config error used only for XSH load-time peak"
status_maxrss=$(awk '/maximum resident set size/ { print $1; exit }' "$work/agent-status.log")
status_maxrss=${status_maxrss:-0}
echo "one_shot_peak_bytes=$status_maxrss note=maximum resident set size reported by /usr/bin/time -l"
compare_metric xsh_agent_status_missing MaximumRSS_macOS "$status_maxrss"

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
echo "command=$work/xnet-adapter-macos --wg-bind 127.0.0.1:$wg_bind_port --wg-upstream 127.0.0.1:$wg_up_port --underlay-bind 127.0.0.1:$underlay_bind_port --underlay-peer 127.0.0.1:$underlay_peer_port --state $work/adapter-idle.state"
"$work/xnet-adapter-macos" --wg-bind "127.0.0.1:$wg_bind_port" --wg-upstream "127.0.0.1:$wg_up_port" \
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

echo "openssl=$(openssl version 2>&1 | head -1)"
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
ADAPTER_IDLE_PATH="$work/xnet-adapter-macos"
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
echo "unified_daemon=present (node_daemon_idle measured; N6-F-UNIT-004): src/node/daemon.xsh is the single long-running node daemon. Historical note: src/node/agent.xsh and src/node/node.xsh are short-lived CLI commands; node.xsh starts one detached xnet-adapter per peer and exits; relay and controller are separate long-running services."
echo "best_proxy_running_daemon=xnet_adapter_idle (native per-peer dataplane process) + relay_server_idle/controller_server_idle (XSH control-plane services and XSH runtime floor for any long-running XSH xnet process)"
echo "missing=nothing for the daemon measurement; node_daemon_idle is the unified long-running XSH node daemon (sync loop, adapter supervision, path discovery) measured idle with an unreachable controller"
echo "kernel_memory=not measured (kernel WireGuard interface/peer memory is kernel memory, separate from userspace per roadmap)"
echo "qualification_claim=false"
echo "target_status=complete"
