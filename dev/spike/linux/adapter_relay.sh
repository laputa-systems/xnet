#!/bin/sh
# Kernel WireGuard + local UDP adapter forced through the TLS relay.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

setup_topology
setup_kernel_wg_adapter

start_bg relay ip netns exec r taskset -c "$RELAY_CPUS" relay --bind 0.0.0.0 --port 443 \
    --cert "$OUT/server.pem" --key "$OUT/server.key" --stats "$OUT/relay.stats" --marker "$MARKER"
RELAY_PID=$LAST_PID
wait_log "$OUT/relay.log" READY 50

start_bg adapter-a ip netns exec a taskset -c "$ADAPTER_A_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.2:51900 \
    --relay 10.99.2.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device a \
    --mode relay --stats "$OUT/adapter-relay-a.stats" --marker "$MARKER"
ADAPTER_A_PID=$LAST_PID
start_bg adapter-b ip netns exec b taskset -c "$ADAPTER_B_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.1:51900 \
    --relay 10.99.3.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device b \
    --mode relay --stats "$OUT/adapter-relay-b.stats" --marker "$MARKER"
ADAPTER_B_PID=$LAST_PID
wait_log "$OUT/adapter-a.log" READY 100
wait_log "$OUT/adapter-b.log" READY 100
wait_log "$OUT/relay.log" "relay ready clients=2" 100

start_echo_servers
warm_kernel_tunnel wg0
record_env adapter-relay

# Opaque relay proof: capture relay-visible TCP and inner wg0 traffic while a
# plaintext marker crosses the tunnel; relay stats samples the opaque frames.
start_bg cap-relay-a ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vra1 -s 0 -U -w "$OUT/adapter-relay-tcp-a.pcap" tcp
CAP_RELAY_A_PID=$LAST_PID
start_bg cap-relay-b ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vrb1 -s 0 -U -w "$OUT/adapter-relay-tcp-b.pcap" tcp
CAP_RELAY_B_PID=$LAST_PID
start_bg cap-inner ip netns exec b taskset -c "$CAP_CPUS" tcpdump -i wg0 -s 0 -U -w "$OUT/adapter-relay-inner.pcap"
CAP_INNER_PID=$LAST_PID
sleep 0.5
run_marker_once adapter-relay
sleep 0.5
kill -INT "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" "$CAP_INNER_PID" 2>/dev/null || true
sleep 0.5
wait "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" "$CAP_INNER_PID" 2>/dev/null || true

pcapcheck --label adapter-relay-tcp-a --pcap "$OUT/adapter-relay-tcp-a.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >"$OUT/adapter-relay-pcap.txt"
pcapcheck --label adapter-relay-tcp-b --pcap "$OUT/adapter-relay-tcp-b.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >>"$OUT/adapter-relay-pcap.txt"
pcapcheck --label adapter-relay-inner --pcap "$OUT/adapter-relay-inner.pcap" --marker "$MARKER" \
    --expect present >>"$OUT/adapter-relay-pcap.txt"
gzip -c "$OUT/adapter-relay-tcp-a.pcap" >"$OUT/adapter-relay-tcp-a.pcap.gz"
gzip -c "$OUT/adapter-relay-tcp-b.pcap" >"$OUT/adapter-relay-tcp-b.pcap.gz"
gzip -c "$OUT/adapter-relay-inner.pcap" >"$OUT/adapter-relay-inner.pcap.gz"

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID" "$RELAY_PID"
sleep 0.2
cp "$OUT/adapter-relay-a.stats" "$OUT/adapter-relay-a-before.txt"
cp "$OUT/adapter-relay-b.stats" "$OUT/adapter-relay-b-before.txt"
cp "$OUT/relay.stats" "$OUT/relay-before.txt"

run_goodput adapter-relay
run_rtt adapter-relay

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID" "$RELAY_PID"
sleep 0.2
cp "$OUT/adapter-relay-a.stats" "$OUT/adapter-relay-a-after.txt"
cp "$OUT/adapter-relay-b.stats" "$OUT/adapter-relay-b-after.txt"
cp "$OUT/relay.stats" "$OUT/relay-after.txt"

{
    echo "== kernel WG + local UDP adapter forced TLS relay =="
    echo "trials=$TRIALS duration_s=$DURATION tcp_streams=4 udp_offered=500M udp_len=1200 rtt_samples=$SAMPLES rtt_payload=64"
    cat "$OUT/adapter-relay-env.txt"
    echo "--- marker echo ---"
    cat "$OUT/adapter-relay-marker.txt"
    echo "--- relay capture check ---"
    cat "$OUT/adapter-relay-pcap.txt"
    echo "--- relay log ---"
    cat "$OUT/relay.log"
    echo "--- relay stats before/after ---"
    cat "$OUT/relay-before.txt"
    cat "$OUT/relay-after.txt"
    echo "--- adapter a before/after ---"
    cat "$OUT/adapter-relay-a-before.txt"
    cat "$OUT/adapter-relay-a-after.txt"
    echo "--- adapter b before/after ---"
    cat "$OUT/adapter-relay-b-before.txt"
    cat "$OUT/adapter-relay-b-after.txt"
    echo "--- wg show a ---"
    ip netns exec a wg show wg0
} >"$OUT/adapter-relay.txt"
echo "adapter-relay done"
