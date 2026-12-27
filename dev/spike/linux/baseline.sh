#!/bin/sh
# Baseline kernel WireGuard direct over veth.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

setup_topology
setup_kernel_wg_direct
start_echo_servers
warm_kernel_tunnel wg0
record_env kernel-direct
{
    echo "== kernel WireGuard direct baseline =="
    echo "trials=$TRIALS duration_s=$DURATION tcp_streams=4 udp_offered=500M udp_len=1200 rtt_samples=$SAMPLES rtt_payload=64 rtt_interval_us=1000"
    echo "wg_init: $(ip netns exec a wg show wg0 | head -20)"
} >>"$OUT/kernel-direct-env.txt"
ip netns exec a wg show wg0 >"$OUT/kernel-direct-wg-before.txt"
ip netns exec a wg show wg0 transfer >"$OUT/kernel-direct-transfer-before.txt"
run_goodput kernel-direct
run_rtt kernel-direct
ip netns exec a wg show wg0 >"$OUT/kernel-direct-wg-after.txt"
cat /proc/loadavg >>"$OUT/kernel-direct-env.txt"
echo "kernel-direct done"
