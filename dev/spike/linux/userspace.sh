#!/bin/sh
# Vetted userspace WireGuard backend: boringtun at the pinned commit, direct UDP.
set -eu
. "$(dirname "$0")/common.sh"
trap cleanup_all EXIT

BORINGTUN=${BORINGTUN:-$SPIKE/bin/boringtun-cli}
if [ ! -x "$BORINGTUN" ]; then
    echo "userspace: missing $BORINGTUN (build with BUILD_BORINGTUN=1)" >&2
    exit 1
fi

snapshot_proc() {
    # snapshot_proc LABEL PID...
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

start_bg boringtun-a ip netns exec a "$BORINGTUN" wga --foreground --disable-drop-privileges --threads 2 --verbosity error
BT_A_PID=$LAST_PID
start_bg boringtun-b ip netns exec b "$BORINGTUN" wgb --foreground --disable-drop-privileges --threads 2 --verbosity error
BT_B_PID=$LAST_PID
wait_sock /var/run/wireguard/wga.sock
wait_sock /var/run/wireguard/wgb.sock
sleep 0.3
if ! ip -n a link show wga >/dev/null 2>&1; then
    echo "userspace: wga tun did not appear" >&2
    cat "$OUT/boringtun-a.log" >&2 || true
    exit 1
fi
ip -n a addr add 10.77.0.1/24 dev wga
ip -n a link set wga mtu 1420 up
ip -n b addr add 10.77.0.2/24 dev wgb
ip -n b link set wgb mtu 1420 up

pub_a=$(cat /run/xnet-spike/keys/a.pub)
pub_b=$(cat /run/xnet-spike/keys/b.pub)
cat >/run/xnet-spike/bt-a.conf <<EOF
[Interface]
PrivateKey = $(cat /run/xnet-spike/keys/a.key)
ListenPort = 51820

[Peer]
PublicKey = $pub_b
AllowedIPs = 10.77.0.2/32
Endpoint = 10.99.1.2:51820
EOF
cat >/run/xnet-spike/bt-b.conf <<EOF
[Interface]
PrivateKey = $(cat /run/xnet-spike/keys/b.key)
ListenPort = 51820

[Peer]
PublicKey = $pub_a
AllowedIPs = 10.77.0.1/32
Endpoint = 10.99.1.1:51820
EOF
ip netns exec a wg setconf wga /run/xnet-spike/bt-a.conf
ip netns exec b wg setconf wgb /run/xnet-spike/bt-b.conf
sleep 0.3

ip netns exec a ping -c 1 -W 3 10.77.0.2 >/dev/null 2>&1 || true
sleep 0.5
start_echo_servers
record_env userspace-direct
snapshot_proc userspace-direct-before "$BT_A_PID" "$BT_B_PID"

{
    echo "== vetted userspace WireGuard (boringtun) direct =="
    cat "$OUT/userspace-direct-env.txt"
    echo "binary_sha256=$(sha256sum "$BORINGTUN" | cut -d' ' -f1)"
    echo "binary_bytes=$(wc -c <"$BORINGTUN")"
    cat "$OUT/boringtun-build.txt"
    echo "--- wg show wga ---"
    ip netns exec a wg show wga
    echo "--- link wga ---"
    ip -n a -d link show wga | head -5
    echo "--- procs before ---"
    cat "$OUT/userspace-direct-before-procs.txt"
} >"$OUT/userspace-direct.txt"

run_goodput userspace-direct
run_rtt userspace-direct

snapshot_proc userspace-direct-after "$BT_A_PID" "$BT_B_PID"
{
    echo "--- procs after ---"
    cat "$OUT/userspace-direct-after-procs.txt"
    echo "--- wg show wga after ---"
    ip netns exec a wg show wga
} >>"$OUT/userspace-direct.txt"
kill -TERM "$BT_A_PID" "$BT_B_PID" 2>/dev/null || true
sleep 0.3
echo "userspace-direct done"
