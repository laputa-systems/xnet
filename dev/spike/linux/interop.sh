#!/bin/sh
# Stock kernel WireGuard interop proof: two peers in isolated netns over veth,
# stock wg tool, TCP/UDP/ICMP data, underlay capture shows opaque WG packets
# and no plaintext marker, while inner wg0 capture shows the marker.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

: >"$OUT/interop.txt"
{
    echo "== stock WireGuard interop =="
    date -u +%Y-%m-%dT%H:%M:%SZ
    cat /proc/loadavg
} >>"$OUT/interop.txt"

setup_topology
setup_kernel_wg_direct

# Capture the underlay veth (no filter so any plaintext escape would be seen)
# and the inner wg0 interface in b as a positive control.
start_bg cap-underlay ip netns exec a taskset -c "$CAP_CPUS" tcpdump -i va0 -s 0 -U -w "$OUT/interop-underlay.pcap"
CAP_UNDERLAY_PID=$LAST_PID
start_bg cap-inner ip netns exec b taskset -c "$CAP_CPUS" tcpdump -i wg0 -s 0 -U -w "$OUT/interop-inner.pcap"
CAP_INNER_PID=$LAST_PID
sleep 0.5

start_echo_servers
warm_kernel_tunnel wg0

# Real ICMP, TCP, UDP payloads through the tunnel.
ip netns exec a ping -c 10 -W 2 10.77.0.2 >"$OUT/interop-ping.txt"
ip netns exec a netmeasure rtt --proto tcp --host 10.77.0.2 --port 9998 --samples 50 --payload 64 --interval-us 1000 >"$OUT/interop-tcp-rtt.txt"
ip netns exec a netmeasure rtt --proto udp --host 10.77.0.2 --port 9999 --samples 50 --payload 64 --interval-us 1000 >"$OUT/interop-udp-rtt.txt"
run_marker_once interop

# Give tcpdump a moment, then stop captures cleanly.
sleep 0.5
kill -INT "$CAP_UNDERLAY_PID" 2>/dev/null || true
kill -INT "$CAP_INNER_PID" 2>/dev/null || true
sleep 0.5
wait "$CAP_UNDERLAY_PID" 2>/dev/null || true
wait "$CAP_INNER_PID" 2>/dev/null || true

{
    echo "--- wg show a ---"
    ip netns exec a wg show wg0
    echo "--- wg show b ---"
    ip netns exec b wg show wg0
    echo "--- ping ---"
    cat "$OUT/interop-ping.txt"
    echo "--- tcp echo rtt ---"
    cat "$OUT/interop-tcp-rtt.txt"
    echo "--- udp echo rtt ---"
    cat "$OUT/interop-udp-rtt.txt"
    echo "--- marker echo ---"
    cat "$OUT/interop-marker.txt"
} >>"$OUT/interop.txt"

pcapcheck --label interop-underlay --pcap "$OUT/interop-underlay.pcap" --marker "$MARKER" \
    --expect absent --udp-port 51820 --require-wg >>"$OUT/interop.txt"
pcapcheck --label interop-inner --pcap "$OUT/interop-inner.pcap" --marker "$MARKER" \
    --expect present >>"$OUT/interop.txt"

{
    echo "--- tcpdump underlay excerpt ---"
    tcpdump -nn -r "$OUT/interop-underlay.pcap" -c 12 2>/dev/null || true
    echo "--- pcap sizes ---"
    ls -l "$OUT/interop-underlay.pcap" "$OUT/interop-inner.pcap"
} >>"$OUT/interop.txt"

gzip -c "$OUT/interop-underlay.pcap" >"$OUT/interop-underlay.pcap.gz"
gzip -c "$OUT/interop-inner.pcap" >"$OUT/interop-inner.pcap.gz"
cat "$OUT/interop.txt"
