#!/bin/sh
# Vetted userspace WireGuard (boringtun) forced through adapter + TLS relay.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

BORINGTUN=${BORINGTUN:-$SPIKE/bin/boringtun-cli}
if [ ! -x "$BORINGTUN" ]; then
    echo "userspace_relay: missing $BORINGTUN (build with BUILD_BORINGTUN=1)" >&2
    exit 1
fi

snapshot_proc() {
    label=$1
    shift
    for p in "$@"; do
        if [ -r "/proc/$p/stat" ]; then
            awk -v p="$p" '{print "pid=" p " utime_ticks=" $14 " stime_ticks=" $15 " threads=" $20}' "/proc/$p/stat"
            sed -n 's/^VmRSS:/VmRSS:/p' "/proc/$p/status" 2>/dev/null || true
        fi
    done >"$OUT/${label}-procs.txt"
}

wait_sock() {
    sock=$1
    i=0
    while [ "$i" -lt 100 ]; do
        [ -S "$sock" ] && return 0
        i=$((i + 1))
        sleep 0.1
    done
    echo "wait_sock: timeout $sock" >&2
    return 1
}

setup_topology
gen_keys

start_bg relay ip netns exec r taskset -c "$RELAY_CPUS" relay --bind 0.0.0.0 --port 443 \
    --cert "$OUT/server.pem" --key "$OUT/server.key" --stats "$OUT/userspace-relay-server.stats" --marker "$MARKER"
RELAY_PID=$LAST_PID
wait_log "$OUT/relay.log" READY 50

start_bg adapter-a ip netns exec a taskset -c "$ADAPTER_A_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.2:51900 \
    --relay 10.99.2.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device a \
    --mode relay --stats "$OUT/userspace-relay-a.stats" --marker "$MARKER"
ADAPTER_A_PID=$LAST_PID
start_bg adapter-b ip netns exec b taskset -c "$ADAPTER_B_CPUS" adapter \
    --bind 127.0.0.1:51901 --net 0.0.0.0:51900 --wg 127.0.0.1:51820 --peer 10.99.1.1:51900 \
    --relay 10.99.3.3:443 --server-name relay.xnet.test --ca "$OUT/ca.pem" --device b \
    --mode relay --stats "$OUT/userspace-relay-b.stats" --marker "$MARKER"
ADAPTER_B_PID=$LAST_PID
wait_log "$OUT/adapter-a.log" READY 100
wait_log "$OUT/adapter-b.log" READY 100
wait_log "$OUT/relay.log" "relay ready clients=2" 100

start_bg boringtun-a ip netns exec a "$BORINGTUN" wga --foreground --disable-drop-privileges --threads 2 --verbosity error
BT_A_PID=$LAST_PID
start_bg boringtun-b ip netns exec b "$BORINGTUN" wgb --foreground --disable-drop-privileges --threads 2 --verbosity error
BT_B_PID=$LAST_PID
wait_sock /var/run/wireguard/wga.sock
wait_sock /var/run/wireguard/wgb.sock
sleep 0.3
ip -n a addr add 10.77.0.1/24 dev wga
ip -n a link set wga mtu 1420 up
ip -n b addr add 10.77.0.2/24 dev wgb
ip -n b link set wgb mtu 1420 up

pub_a=$(cat /run/xnet-spike/keys/a.pub)
pub_b=$(cat /run/xnet-spike/keys/b.pub)
cat >/run/xnet-spike/btr-a.conf <<EOF
[Interface]
PrivateKey = $(cat /run/xnet-spike/keys/a.key)
ListenPort = 51820

[Peer]
PublicKey = $pub_b
AllowedIPs = 10.77.0.2/32
Endpoint = 127.0.0.1:51901
EOF
cat >/run/xnet-spike/btr-b.conf <<EOF
[Interface]
PrivateKey = $(cat /run/xnet-spike/keys/b.key)
ListenPort = 51820

[Peer]
PublicKey = $pub_a
AllowedIPs = 10.77.0.1/32
Endpoint = 127.0.0.1:51901
EOF
ip netns exec a wg setconf wga /run/xnet-spike/btr-a.conf
ip netns exec b wg setconf wgb /run/xnet-spike/btr-b.conf
sleep 0.3
ip netns exec a ping -c 1 -W 3 10.77.0.2 >/dev/null 2>&1 || true
sleep 0.5
start_echo_servers
record_env userspace-relay

# Marker proof through userspace backend over relay.
start_bg cap-relay-a ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vra1 -s 0 -U -w "$OUT/userspace-relay-tcp-a.pcap" tcp
CAP_RELAY_A_PID=$LAST_PID
start_bg cap-relay-b ip netns exec r taskset -c "$CAP_CPUS" tcpdump -i vrb1 -s 0 -U -w "$OUT/userspace-relay-tcp-b.pcap" tcp
CAP_RELAY_B_PID=$LAST_PID
sleep 0.5
run_marker_once userspace-relay || true
sleep 0.5
kill -INT "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" 2>/dev/null || true
wait "$CAP_RELAY_A_PID" "$CAP_RELAY_B_PID" 2>/dev/null || true
pcapcheck --label userspace-relay-tcp-a --pcap "$OUT/userspace-relay-tcp-a.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >"$OUT/userspace-relay-pcap.txt" || true
pcapcheck --label userspace-relay-tcp-b --pcap "$OUT/userspace-relay-tcp-b.pcap" --marker "$MARKER" \
    --expect absent --require-tcp >>"$OUT/userspace-relay-pcap.txt" || true
gzip -c "$OUT/userspace-relay-tcp-a.pcap" >"$OUT/userspace-relay-tcp-a.pcap.gz"
gzip -c "$OUT/userspace-relay-tcp-b.pcap" >"$OUT/userspace-relay-tcp-b.pcap.gz"

snapshot_proc userspace-relay-before "$BT_A_PID" "$BT_B_PID"
kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID" "$RELAY_PID"
sleep 0.2
cp "$OUT/userspace-relay-a.stats" "$OUT/userspace-relay-a-before.txt"
cp "$OUT/userspace-relay-b.stats" "$OUT/userspace-relay-b-before.txt"
cp "$OUT/userspace-relay-server.stats" "$OUT/userspace-relay-server-before.txt"

run_goodput userspace-relay
run_rtt userspace-relay

kill -HUP "$ADAPTER_A_PID" "$ADAPTER_B_PID" "$RELAY_PID"
sleep 0.2
cp "$OUT/userspace-relay-a.stats" "$OUT/userspace-relay-a-after.txt"
cp "$OUT/userspace-relay-b.stats" "$OUT/userspace-relay-b-after.txt"
cp "$OUT/userspace-relay-server.stats" "$OUT/userspace-relay-server-after.txt"
snapshot_proc userspace-relay-after "$BT_A_PID" "$BT_B_PID"

{
    echo "== vetted userspace WireGuard (boringtun) through adapter + TLS relay =="
    cat "$OUT/userspace-relay-env.txt"
    echo "--- marker echo ---"
    cat "$OUT/userspace-relay-marker.txt" 2>/dev/null || true
    echo "--- relay capture check ---"
    cat "$OUT/userspace-relay-pcap.txt" 2>/dev/null || true
    echo "--- procs before/after ---"
    cat "$OUT/userspace-relay-before-procs.txt"
    cat "$OUT/userspace-relay-after-procs.txt"
    echo "--- adapters a before/after ---"
    cat "$OUT/userspace-relay-a-before.txt"
    cat "$OUT/userspace-relay-a-after.txt"
    echo "--- adapters b before/after ---"
    cat "$OUT/userspace-relay-b-before.txt"
    cat "$OUT/userspace-relay-b-after.txt"
    echo "--- relay before/after ---"
    cat "$OUT/userspace-relay-server-before.txt"
    cat "$OUT/userspace-relay-server-after.txt"
    echo "--- wg show wga ---"
    ip netns exec a wg show wga
} >"$OUT/userspace-relay.txt"
kill -TERM "$BT_A_PID" "$BT_B_PID" 2>/dev/null || true
sleep 0.3
echo "userspace-relay done"
