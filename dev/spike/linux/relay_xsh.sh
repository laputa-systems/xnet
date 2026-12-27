#!/bin/sh
# TLS relay implemented in XSH (net.listen + TcpConnection.tls_accept) with
# generated dev PEMs, forwarding opaque relay frames via contracts.wire.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

snapshot_proc() {
    label=$1
    pid=$2
    if [ -r "/proc/$pid/stat" ]; then
        awk -v p="$pid" '{print "pid=" p " utime_ticks=" $14 " stime_ticks=" $15 " threads=" $20}' "/proc/$pid/stat" >"$OUT/${label}-proc.txt"
        sed -n 's/^VmRSS:/VmRSS:/p' "/proc/$pid/status" >>"$OUT/${label}-proc.txt" 2>/dev/null || true
    fi
}

setup_topology
setup_kernel_wg_adapter
rm -f "$OUT/xsh-relay.ready"

start_bg xsh-relay ip netns exec r env SPIKE_MARKER="$MARKER" OUT="$OUT" XSH_MODULE_PATH="$SPIKE/src" taskset -c "$RELAY_CPUS" "$SPIKE/bin/xsh" "$SPIKE/xsh/relay.xsh"
RELAY_PID=$LAST_PID
wait_file "$OUT/xsh-relay.ready" 100

start_bg adapter-a ip netns exec a taskset -c "$ADAPTER_A_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.2:51900 \
    --relay 10.99.2.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device a \
    --mode relay --stats "$OUT/xsh-relay-a.stats" --marker "$MARKER"
ADAPTER_A_PID=$LAST_PID
start_bg adapter-b ip netns exec b taskset -c "$ADAPTER_B_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.1:51900 \
    --relay 10.99.3.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device b \
    --mode relay --stats "$OUT/xsh-relay-b.stats" --marker "$MARKER"
ADAPTER_B_PID=$LAST_PID
wait_log "$OUT/adapter-a.log" READY 150
wait_log "$OUT/adapter-b.log" READY 150
wait_file "$OUT/xsh-relay.ready" 100
grep -q "bound" "$OUT/xsh-relay.ready"

start_echo_servers
warm_kernel_tunnel wg0
record_env xsh-relay

start_bg cap-relay-a ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vra1 -s 0 -U -w "$OUT/xsh-relay-tcp-a.pcap" tcp
CAP_RELAY_A_PID=$LAST_PID
start_bg cap-relay-b ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vrb1 -s 0 -U -w "$OUT/xsh-relay-tcp-b.pcap" tcp
CAP_RELAY_B_PID=$LAST_PID
start_bg cap-inner ip netns exec b taskset -c "$CAP_CPUS" tcpdump -i wg0 -s 0 -U -w "$OUT/xsh-relay-inner.pcap"
CAP_INNER_PID=$LAST_PID
sleep 0.5
run_marker_once xsh-relay
sleep 0.5
kill -INT "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" "$CAP_INNER_PID" 2>/dev/null || true
sleep 0.4
wait "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" "$CAP_INNER_PID" 2>/dev/null || true
pcapcheck --label xsh-relay-tcp-a --pcap "$OUT/xsh-relay-tcp-a.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >"$OUT/xsh-relay-pcap.txt"
pcapcheck --label xsh-relay-tcp-b --pcap "$OUT/xsh-relay-tcp-b.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >>"$OUT/xsh-relay-pcap.txt"
pcapcheck --label xsh-relay-inner --pcap "$OUT/xsh-relay-inner.pcap" --marker "$MARKER" \
    --expect present >>"$OUT/xsh-relay-pcap.txt"
gzip -c "$OUT/xsh-relay-tcp-a.pcap" >"$OUT/xsh-relay-tcp-a.pcap.gz"

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/xsh-relay-a.stats" "$OUT/xsh-relay-a-before.txt"
cp "$OUT/xsh-relay-b.stats" "$OUT/xsh-relay-b-before.txt"
snapshot_proc xsh-relay-before "$RELAY_PID"

# Bounded measurement pass: 3s per goodput trial, same RTT sample count.
TRIALS_SAVED=$TRIALS
DURATION_SAVED=$DURATION
TRIALS=2
DURATION=3
run_goodput xsh-relay
run_rtt xsh-relay
TRIALS=$TRIALS_SAVED
DURATION=$DURATION_SAVED

sleep 0.2
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID"
sleep 0.2
cp "$OUT/xsh-relay-a.stats" "$OUT/xsh-relay-a-after.txt"
cp "$OUT/xsh-relay-b.stats" "$OUT/xsh-relay-b-after.txt"
snapshot_proc xsh-relay-after "$RELAY_PID"

{
    echo "== XSH TLS relay prototype (net.listen + tls_accept, contracts.wire framing) =="
    cat "$OUT/xsh-relay-env.txt"
    echo "--- marker echo ---"
    cat "$OUT/xsh-relay-marker.txt"
    echo "--- capture checks ---"
    cat "$OUT/xsh-relay-pcap.txt"
    echo "--- xsh relay log ---"
    cat "$OUT/xsh-relay.log"
    echo "--- xsh relay stats ---"
    cat "$OUT/xsh-relay.stats"
    echo "--- xsh relay proc before/after ---"
    cat "$OUT/xsh-relay-before-proc.txt"
    cat "$OUT/xsh-relay-after-proc.txt"
    echo "--- adapters before/after ---"
    cat "$OUT/xsh-relay-a-before.txt"
    cat "$OUT/xsh-relay-a-after.txt"
    cat "$OUT/xsh-relay-b-before.txt"
    cat "$OUT/xsh-relay-b-after.txt"
    echo "--- wg show a ---"
    ip netns exec a wg show wg0
} >"$OUT/xsh-relay.txt"
echo "relay-xsh done"
