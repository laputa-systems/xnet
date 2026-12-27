#!/bin/sh
# Shared helpers for the xnet N0 packet-backend spike (Linux netns harness).
set -eu

SPIKE=${SPIKE:-/spike}
OUT=${OUT:-$SPIKE/out}
TOOLS=$SPIKE/tools
MARKER=${MARKER:-XNET-PLAINTEXT-MARKER-2f6a9c1d}
TRIALS=${TRIALS:-3}
DURATION=${DURATION:-4}
SAMPLES=${SAMPLES:-500}
CLIENT_CPUS=${CLIENT_CPUS:-8,9}
SERVER_CPUS=${SERVER_CPUS:-10,11}
ADAPTER_A_CPUS=${ADAPTER_A_CPUS:-12}
ADAPTER_B_CPUS=${ADAPTER_B_CPUS:-13}
RELAY_CPUS=${RELAY_CPUS:-14,15}
CAP_CPUS=${CAP_CPUS:-16}

mkdir -p "$OUT"
export PATH="$TOOLS:$PATH"

PIDS=""

log() {
    printf '%s\n' "$*"
}

start_bg() {
    # start_bg NAME cmd...
    name=$1
    shift
    "$@" >"$OUT/$name.log" 2>&1 &
    LAST_PID=$!
    PIDS="$PIDS $LAST_PID"
}

wait_log() {
    # wait_log FILE PATTERN TENTHS
    file=$1
    pattern=$2
    ticks=${3:-50}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        if grep -q -- "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    echo "wait_log: timeout waiting for $pattern in $file" >&2
    return 1
}

wait_alive() {
    pid=$1
    ticks=${2:-50}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "wait_alive: process $pid exited early" >&2
            return 1
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 0
}

wait_file() {
    file=$1
    ticks=${2:-100}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        [ -s "$file" ] && return 0
        i=$((i + 1))
        sleep 0.1
    done
    echo "wait_file: timeout waiting for $file" >&2
    return 1
}

cleanup_all() {
    for p in $PIDS; do
        kill "$p" 2>/dev/null || true
    done
    sleep 0.1
    for p in $PIDS; do
        kill -9 "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    for ns in a b r; do
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -f /var/run/wireguard/*.sock 2>/dev/null || true
    PIDS=""
}

setup_topology() {
    cleanup_all
    ip netns add a
    ip netns add b
    ip netns add r
    for ns in a b r; do
        ip -n "$ns" link set lo up
    done

    # Direct underlay a <-> b: 10.99.1.1/24 <-> 10.99.1.2/24
    ip link add va0 type veth peer name vb0
    ip link set va0 netns a
    ip link set vb0 netns b
    ip -n a addr add 10.99.1.1/24 dev va0
    ip -n b addr add 10.99.1.2/24 dev vb0
    ip -n a link set va0 up
    ip -n b link set vb0 up

    # Relay underlay a <-> r: 10.99.2.1/24 <-> 10.99.2.3/24
    ip link add vra0 type veth peer name vra1
    ip link set vra0 netns a
    ip link set vra1 netns r
    ip -n a addr add 10.99.2.1/24 dev vra0
    ip -n r addr add 10.99.2.3/24 dev vra1
    ip -n a link set vra0 up
    ip -n r link set vra1 up

    # Relay underlay b <-> r: 10.99.3.2/24 <-> 10.99.3.3/24
    ip link add vrb0 type veth peer name vrb1
    ip link set vrb0 netns b
    ip link set vrb1 netns r
    ip -n b addr add 10.99.3.2/24 dev vrb0
    ip -n r addr add 10.99.3.3/24 dev vrb1
    ip -n b link set vrb0 up
    ip -n r link set vrb1 up
}

gen_keys() {
    mkdir -p /run/xnet-spike/keys
    chmod 700 /run/xnet-spike/keys
    for side in a b; do
        wg genkey >"/run/xnet-spike/keys/$side.key"
        wg pubkey <"/run/xnet-spike/keys/$side.key" >"/run/xnet-spike/keys/$side.pub"
        chmod 600 "/run/xnet-spike/keys/$side.key" "/run/xnet-spike/keys/$side.pub"
    done
}

setup_kernel_wg() {
    # setup_kernel_wg PEER_ENDPOINT_A PEER_ENDPOINT_B
    ep_a=$1
    ep_b=$2
    gen_keys
    ip -n a link add wg0 type wireguard
    ip -n a addr add 10.77.0.1/24 dev wg0
    ip -n a link set wg0 mtu 1420 up
    ip -n b link add wg0 type wireguard
    ip -n b addr add 10.77.0.2/24 dev wg0
    ip -n b link set wg0 mtu 1420 up
    pub_a=$(cat /run/xnet-spike/keys/a.pub)
    pub_b=$(cat /run/xnet-spike/keys/b.pub)
    ip netns exec a wg set wg0 private-key /run/xnet-spike/keys/a.key listen-port 51820 \
        peer "$pub_b" allowed-ips 10.77.0.2/32 endpoint "$ep_a"
    ip netns exec b wg set wg0 private-key /run/xnet-spike/keys/b.key listen-port 51820 \
        peer "$pub_a" allowed-ips 10.77.0.1/32 endpoint "$ep_b"
}

setup_kernel_wg_direct() {
    setup_kernel_wg 10.99.1.2:51820 10.99.1.1:51820
}

setup_kernel_wg_adapter() {
    setup_kernel_wg 127.0.0.1:51901 127.0.0.1:51901
}

warm_kernel_tunnel() {
    iface=${1:-wg0}
    ip netns exec a ping -c 1 -W 2 10.77.0.2 >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 30 ]; do
        hs=$(ip netns exec a wg show "$iface" latest-handshakes 2>/dev/null | awk 'NR==1 {print $2}')
        if [ -n "${hs:-}" ] && [ "$hs" != "0" ]; then
            sleep 0.2
            return 0
        fi
        i=$((i + 1))
        sleep 0.2
    done
    echo "warm_kernel_tunnel: no handshake on $iface" >&2
    return 1
}

start_echo_servers() {
    start_bg echo-udp ip netns exec b taskset -c "$SERVER_CPUS" netmeasure server --proto udp --bind 10.77.0.2 --port 9999
    UDP_ECHO_PID=$LAST_PID
    start_bg echo-tcp ip netns exec b taskset -c "$SERVER_CPUS" netmeasure server --proto tcp --bind 10.77.0.2 --port 9998
    TCP_ECHO_PID=$LAST_PID
    start_bg iperf-server ip netns exec b taskset -c "$SERVER_CPUS" iperf3 -s
    IPERF_SERVER_PID=$LAST_PID
    wait_log "$OUT/echo-udp.log" READY 50
    wait_log "$OUT/echo-tcp.log" READY 50
    sleep 0.5
    if ! kill -0 "$IPERF_SERVER_PID" 2>/dev/null; then
        echo "iperf3 server failed to start" >&2
        cat "$OUT/iperf-server.log" >&2 || true
        return 1
    fi
}

run_goodput() {
    # run_goodput LABEL
    label=$1
    i=1
    while [ "$i" -le "$TRIALS" ]; do
        ip netns exec a taskset -c "$CLIENT_CPUS" iperf3 -c 10.77.0.2 -t "$DURATION" -P 4 -J \
            >"$OUT/${label}-tcp-${i}.json" ||
            echo "run_goodput: tcp trial $i failed" >&2
        sleep 0.3
        ip netns exec a taskset -c "$CLIENT_CPUS" iperf3 -c 10.77.0.2 -u -b 500M -l 1200 -t "$DURATION" -J \
            >"$OUT/${label}-udp-${i}.json" ||
            echo "run_goodput: udp trial $i failed" >&2
        sleep 0.3
        i=$((i + 1))
    done
}

run_rtt() {
    # run_rtt LABEL
    label=$1
    : >"$OUT/${label}-rtt.txt"
    for proto in udp tcp; do
        if [ "$proto" = udp ]; then
            port=9999
        else
            port=9998
        fi
        i=1
        while [ "$i" -le "$TRIALS" ]; do
            ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure rtt --proto "$proto" \
                --host 10.77.0.2 --port "$port" --samples "$SAMPLES" --payload 64 \
                --interval-us 1000 >>"$OUT/${label}-rtt.txt" ||
                echo "run_rtt: $proto trial $i failed" >&2
            i=$((i + 1))
        done
    done
}

run_marker_once() {
    # run_marker_once LABEL
    label=$1
    : >"$OUT/${label}-marker.txt"
    ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure once --proto tcp --host 10.77.0.2 --port 9998 \
        --text "$MARKER" >>"$OUT/${label}-marker.txt"
    ip netns exec a taskset -c "$CLIENT_CPUS" netmeasure once --proto udp --host 10.77.0.2 --port 9999 \
        --text "$MARKER" >>"$OUT/${label}-marker.txt"
}

record_env() {
    label=$1
    file=$OUT/${label}-env.txt
    {
        echo "label=$label"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "hostname=$(hostname)"
        echo "kernel=$(uname -r)"
        echo "arch=$(uname -m)"
        echo "nproc=$(nproc)"
        echo "loadavg=$(cat /proc/loadavg)"
        echo "cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo unknown)"
        echo "cpuset=$(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null || echo unknown)"
        echo "client_cpus=$CLIENT_CPUS server_cpus=$SERVER_CPUS adapter_a_cpu=$ADAPTER_A_CPUS adapter_b_cpu=$ADAPTER_B_CPUS relay_cpus=$RELAY_CPUS"
        echo "wg_mtu=1420 underlay_veth_mtu=$(ip -n a link show va0 2>/dev/null | sed -n 's/.*mtu \([0-9]*\).*/\1/p')"
    } >"$file"
}

write_full_env() {
    file=$OUT/env.txt
    {
        echo "xnet N0 packet-backend spike environment"
        echo "image=alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "hostname=$(hostname)"
        echo "kernel=$(uname -r)"
        echo "arch=$(uname -m)"
        echo "nproc=$(nproc)"
        echo "cpu_max=$(cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo unknown)"
        echo "cpuset=$(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null || echo unknown)"
        echo "container_loadavg=$(cat /proc/loadavg)"
        echo "--- packages ---"
        apk info -v | grep -E '^(iproute2|wireguard-tools|tcpdump|iperf3|strace|openssl|gcc|musl-dev|util-linux)-' | sort
        echo "--- versions ---"
        wg --version | head -1
        iperf3 --version | head -1
        tcpdump --version 2>&1 | head -1
        openssl version
        gcc --version | head -1
        echo "--- tools ---"
        sha256sum "$TOOLS"/* 2>/dev/null | sort -k2
        echo "--- xsh ---"
        sha256sum "$SPIKE/bin/xsh" "$SPIKE/bin/xsht" 2>/dev/null || true
        "$SPIKE/bin/xsht" --version 2>/dev/null || true
        echo "--- cert ---"
        if [ -f "$OUT/server.pem" ]; then
            openssl x509 -in "$OUT/server.pem" -noout -subject -fingerprint -sha256 2>/dev/null || true
        fi
    } >"$file"
    cat "$file"
}
