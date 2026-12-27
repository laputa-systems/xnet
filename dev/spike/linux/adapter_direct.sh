#!/bin/sh
# Kernel WireGuard + local UDP adapter, direct across namespaces.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

setup_topology
setup_kernel_wg_adapter

start_bg adapter-a ip netns exec a taskset -c "$ADAPTER_A_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.2:51900 \
    --mode direct --stats "$OUT/adapter-direct-a.stats" --marker "$MARKER"
ADAPTER_A_PID=$LAST_PID
start_bg adapter-b ip netns exec b taskset -c "$ADAPTER_B_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.1:51900 \
    --mode direct --stats "$OUT/adapter-direct-b.stats" --marker "$MARKER"
ADAPTER_B_PID=$LAST_PID
wait_log "$OUT/adapter-a.log" READY 50
wait_log "$OUT/adapter-b.log" READY 50

start_echo_servers
warm_kernel_tunnel wg0
record_env adapter-direct

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/adapter-direct-a.stats" "$OUT/adapter-direct-a-before.txt"
cp "$OUT/adapter-direct-b.stats" "$OUT/adapter-direct-b-before.txt"

run_goodput adapter-direct
run_rtt adapter-direct

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/adapter-direct-a.stats" "$OUT/adapter-direct-a-after.txt"
cp "$OUT/adapter-direct-b.stats" "$OUT/adapter-direct-b-after.txt"

# Dedicated syscall-cost pass: attach strace -c to adapter A during a fixed
# 500-sample UDP echo run and compare adapter packet counters.
kill -HUP "$ADAPTER_A_PID"
sleep 0.2
cp "$OUT/adapter-direct-a.stats" "$OUT/adapter-direct-a-strace-before.txt"
: >"$OUT/adapter-direct-strace-a.txt"
strace -f -c -p "$ADAPTER_A_PID" -o "$OUT/adapter-direct-strace-a.txt" 2>"$OUT/adapter-direct-strace-attach.log" &
STRACE_PID=$!
sleep 0.4
ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure rtt --proto udp --host 10.77.0.2 --port 9999 \
    --samples "$SAMPLES" --payload 64 --interval-us 500 >"$OUT/adapter-direct-strace-rtt.txt"
sleep 0.2
kill -INT "$STRACE_PID" 2>/dev/null || true
sleep 0.3
kill -TERM "$STRACE_PID" 2>/dev/null || true
wait "$STRACE_PID" 2>/dev/null || true
kill -HUP "$ADAPTER_A_PID"
sleep 0.2
cp "$OUT/adapter-direct-a.stats" "$OUT/adapter-direct-a-strace-after.txt"

{
    echo "== kernel WG + local UDP adapter direct =="
    echo "trials=$TRIALS duration_s=$DURATION tcp_streams=4 udp_offered=500M udp_len=1200 rtt_samples=$SAMPLES rtt_payload=64"
    cat "$OUT/adapter-direct-env.txt"
    echo "--- wg show a ---"
    ip netns exec a wg show wg0
    echo "--- adapter a before/after ---"
    cat "$OUT/adapter-direct-a-before.txt"
    cat "$OUT/adapter-direct-a-after.txt"
    echo "--- adapter b after ---"
    cat "$OUT/adapter-direct-b-after.txt"
    echo "--- strace attach log ---"
    cat "$OUT/adapter-direct-strace-attach.log" || true
    echo "--- strace summary adapter a ---"
    cat "$OUT/adapter-direct-strace-a.txt" || true
    echo "--- strace run rtt ---"
    cat "$OUT/adapter-direct-strace-rtt.txt"
} >"$OUT/adapter-direct.txt"
echo "adapter-direct done"
