#!/bin/sh
# XSH adapter prototype feasibility: functional direct and relay echo tests.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

run_xsh_adapter_case() {
    mode=$1
    label="xsh-adapter-$mode"
    setup_topology
    setup_kernel_wg_adapter

    if [ "$mode" = relay ]; then
        start_bg relay ip netns exec r taskset -c "$RELAY_CPUS" relay --bind 0.0.0.0 --port 443 \
            --cert "$OUT/server.pem" --key "$OUT/server.key" --stats "$OUT/$label-relay.stats" --marker "$MARKER"
        wait_log "$OUT/relay.log" READY 50
    fi

    start_bg adapter-a sh -c "exec taskset -c '$ADAPTER_A_CPUS' env SPIKE_ADAPTER_SIDE=a SPIKE_ADAPTER_MODE='$mode' SPIKE_MARKER='$MARKER' XSH_MODULE_PATH='$SPIKE/src' '$SPIKE/bin/xsh' '$SPIKE/xsh/adapter_proto.xsh'"
    wait_log "$OUT/adapter-a.log" "READY xsh-adapter" 100
    # Start adapter B inside ns b with ip netns exec.
    start_bg adapter-b ip netns exec b sh -c "exec taskset -c '$ADAPTER_B_CPUS' env SPIKE_ADAPTER_SIDE=b SPIKE_ADAPTER_MODE='$mode' SPIKE_MARKER='$MARKER' XSH_MODULE_PATH='$SPIKE/src' '$SPIKE/bin/xsh' '$SPIKE/xsh/adapter_proto.xsh'"
    wait_log "$OUT/adapter-b.log" "READY xsh-adapter" 100
    if [ "$mode" = relay ]; then
        wait_log "$OUT/relay.log" "relay ready clients=2" 150
    fi

    start_echo_servers
    warm_kernel_tunnel wg0
    record_env "$label"
    ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure rtt --proto udp --host 10.77.0.2 --port 9999 \
        --samples 100 --payload 64 --interval-us 5000 >"$OUT/$label-rtt.txt" || true
    run_marker_once "$label" || true
    ip netns exec a taskset -c "$CLIENT_CPUS" iperf3 -c 10.77.0.2 -t 2 -P 1 -J >"$OUT/$label-tcp-1.json" || true
    {
        echo "== $label =="
        cat "$OUT/${label}-env.txt"
        echo "--- rtt ---"
        cat "$OUT/$label-rtt.txt"
        echo "--- marker ---"
        cat "$OUT/${label}-marker.txt"
        echo "--- wg show ---"
        ip netns exec a wg show wg0
        echo "--- adapter logs ---"
        head -5 "$OUT/adapter-a.log" "$OUT/adapter-b.log"
    } >"$OUT/$label.txt"
}

run_xsh_adapter_case direct
run_xsh_adapter_case relay
echo "xsh-adapter done"
