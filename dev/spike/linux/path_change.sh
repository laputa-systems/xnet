#!/bin/sh
# Kernel WireGuard session survives adapter path changes direct -> relay -> direct
# without a new WireGuard handshake.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

setup_topology
setup_kernel_wg_adapter

start_bg relay ip netns exec r taskset -c "$RELAY_CPUS" relay --bind 0.0.0.0 --port 443 \
    --cert "$OUT/server.pem" --key "$OUT/server.key" --stats "$OUT/path-relay.stats" --marker "$MARKER"
RELAY_PID=$LAST_PID
wait_log "$OUT/relay.log" READY 50

# Relay connection is established at startup while data still flows direct.
start_bg adapter-a ip netns exec a taskset -c "$ADAPTER_A_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.2:51900 \
    --relay 10.99.2.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device a \
    --mode direct --stats "$OUT/path-a.stats" --marker "$MARKER"
ADAPTER_A_PID=$LAST_PID
start_bg adapter-b ip netns exec b taskset -c "$ADAPTER_B_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.1:51900 \
    --relay 10.99.3.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device b \
    --mode direct --stats "$OUT/path-b.stats" --marker "$MARKER"
ADAPTER_B_PID=$LAST_PID
wait_log "$OUT/adapter-a.log" READY 100
wait_log "$OUT/adapter-b.log" READY 100
wait_log "$OUT/relay.log" "relay ready clients=2" 100

start_echo_servers
warm_kernel_tunnel wg0
sleep 0.5
record_env path-change

ip netns exec a wg show wg0 latest-handshakes >"$OUT/path-hs-a-before.txt"
ip netns exec b wg show wg0 latest-handshakes >"$OUT/path-hs-b-before.txt"
ip netns exec a wg show wg0 transfer >"$OUT/path-transfer-before.txt"
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/path-a.stats" "$OUT/path-a-before.txt"
cp "$OUT/path-b.stats" "$OUT/path-b-before.txt"

# Phase 1: direct.
start_bg cap-direct1 ip netns exec a taskset -c "$CAP_CPUS" tcpdump -i va0 -s 0 -U -w "$OUT/path-direct1.pcap"
CAP_D1_PID=$LAST_PID
sleep 0.3
ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure rtt --proto udp --host 10.77.0.2 --port 9999 \
    --samples 300 --payload 64 --interval-us 15000 --warmup 5 >"$OUT/path-rtt.txt" &
RTT_PID=$!
PIDS="$PIDS $RTT_PID"
sleep 1.2
kill -INT "$CAP_D1_PID" 2>/dev/null || true
wait "$CAP_D1_PID" 2>/dev/null || true

# Phase 2: switch both adapters to relay.
kill -USR1 "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
start_bg cap-relay ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vra1 -s 0 -U -w "$OUT/path-relay.pcap" tcp
CAP_R_PID=$LAST_PID
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 1.2
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/path-a.stats" "$OUT/path-a-mid.txt"
cp "$OUT/path-b.stats" "$OUT/path-b-mid.txt"
kill -INT "$CAP_R_PID" 2>/dev/null || true
wait "$CAP_R_PID" 2>/dev/null || true

# Phase 3: switch back to direct.
kill -USR2 "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
start_bg cap-direct2 ip netns exec a taskset -c "$CAP_CPUS" tcpdump -i va0 -s 0 -U -w "$OUT/path-direct2.pcap"
CAP_D2_PID=$LAST_PID
wait "$RTT_PID" || true
sleep 0.3
kill -INT "$CAP_D2_PID" 2>/dev/null || true
wait "$CAP_D2_PID" 2>/dev/null || true

ip netns exec a wg show wg0 latest-handshakes >"$OUT/path-hs-a-after.txt"
ip netns exec b wg show wg0 latest-handshakes >"$OUT/path-hs-b-after.txt"
ip netns exec a wg show wg0 transfer >"$OUT/path-transfer-after.txt"
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID" "$RELAY_PID"
sleep 0.2
cp "$OUT/path-a.stats" "$OUT/path-a-after.txt"
cp "$OUT/path-b.stats" "$OUT/path-b-after.txt"
cp "$OUT/path-relay.stats" "$OUT/path-relay-after.txt"

for pair in "path-direct1.pcap direct1" "path-relay.pcap relay" "path-direct2.pcap direct2"; do
    set -- $pair
    pcap="$OUT/$1"
    label=$2
    if [ "$label" = relay ]; then
        pcapcheck --label "path-$label" --pcap "$pcap" --marker "$MARKER" --expect absent --require-tcp
    else
        pcapcheck --label "path-$label" --pcap "$pcap" --marker "$MARKER" --expect absent --udp-port 51900 --require-wg
    fi
done >"$OUT/path-pcap.txt" 2>&1 || true

{
    echo "== kernel WG session survives adapter path change (direct -> relay -> direct) =="
    cat "$OUT/path-change-env.txt"
    echo "--- rtt across both switches ---"
    cat "$OUT/path-rtt.txt"
    echo "--- handshake timestamps a before/after ---"
    cat "$OUT/path-hs-a-before.txt" "$OUT/path-hs-a-after.txt"
    echo "--- handshake timestamps b before/after ---"
    cat "$OUT/path-hs-b-before.txt" "$OUT/path-hs-b-after.txt"
    echo "--- transfer a before/after ---"
    cat "$OUT/path-transfer-before.txt" "$OUT/path-transfer-after.txt"
    echo "--- adapter a stats before/mid/after ---"
    cat "$OUT/path-a-before.txt" "$OUT/path-a-mid.txt" "$OUT/path-a-after.txt"
    echo "--- adapter b stats before/mid/after ---"
    cat "$OUT/path-b-before.txt" "$OUT/path-b-mid.txt" "$OUT/path-b-after.txt"
    echo "--- relay stats after ---"
    cat "$OUT/path-relay-after.txt"
    echo "--- capture checks ---"
    cat "$OUT/path-pcap.txt"
} >"$OUT/path-change.txt"
for f in path-direct1 path-relay path-direct2; do
    gzip -c "$OUT/$f.pcap" >"$OUT/$f.pcap.gz"
done
cat "$OUT/path-change.txt"
