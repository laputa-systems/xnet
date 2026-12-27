#!/bin/sh
# Summarize committed receipts (raw iperf3 JSON with jaq, RTT/stats text with awk).
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dir=${1:-$here/receipts}
cd "$dir"

have() { [ -f "$1" ]; }

mean_field() {
    # mean_field FILES JAQ_FILTER
    filter=$1
    shift
    n=0
    sum=0
    for f in "$@"; do
        [ -f "$f" ] || continue
        v=$(jaq -r "$filter" "$f")
        sum=$(awk -v s="$sum" -v v="$v" 'BEGIN { printf "%.3f", s + v }')
        n=$((n + 1))
    done
    if [ "$n" -eq 0 ]; then
        echo "n/a"
    else
        awk -v s="$sum" -v n="$n" 'BEGIN { printf "%.2f", s / n }'
    fi
}

mean_rtt_field() {
    # mean_rtt_field FILE PROTO FIELD
    file=$1
    proto=$2
    field=$3
    awk -v p="$proto" -v k="$field" '
        $1 == "rtt" && $2 == "proto=" p {
            for (i = 3; i <= NF; i++) {
                split($i, kv, "=")
                if (kv[1] == k) { sum += kv[2]; n++ }
            }
        }
        END { if (n == 0) print "n/a"; else printf "%.2f", sum / n }
    ' "$file" 2>/dev/null || echo "n/a"
}

stat_field() {
    # stat_field FILE KEY
    awk -F= -v k="$2" '$1 == k { print $2; found = 1 } END { if (!found) print 0 }' "$1" 2>/dev/null || echo 0
}

stat_delta() {
    # stat_delta BEFORE AFTER KEY
    b=$(stat_field "$1" "$3")
    a=$(stat_field "$2" "$3")
    echo $((a - b))
}

row() {
    # row LABEL TCPJSONGLOB UDPJSONGLOB RTTFILE
    label=$1
    tcp=$2
    udp=$3
    rtt=$4
    tcp_mbps=$(mean_field "end.sum_received.bits_per_second // .end.sum.bits_per_second" $tcp 2>/dev/null || echo n/a)
    udp_mbps=$(mean_field ".end.sum.bits_per_second" $udp 2>/dev/null || echo n/a)
    udp_loss=$(mean_field ".end.sum.lost_percent" $udp 2>/dev/null || echo n/a)
    udp_jitter=$(mean_field ".end.sum.jitter_ms" $udp 2>/dev/null || echo n/a)
    udp_p50=$(mean_rtt_field "$rtt" udp p50_us)
    udp_p95=$(mean_rtt_field "$rtt" udp p95_us)
    tcp_p50=$(mean_rtt_field "$rtt" tcp p50_us)
    tcp_p95=$(mean_rtt_field "$rtt" tcp p95_us)
    printf '| %s | %s | %s | %s | %s | %s | %s | %s |\n' \
        "$label" "$tcp_mbps" "$udp_mbps" "$udp_loss" "$udp_jitter" "$udp_p50" "$udp_p95" "$tcp_p50/$tcp_p95"
}

echo "== measured goodput and RTT (JaQ over iperf3 JSON; awk over netmeasure RTT) =="
printf '| scenario | TCP Mbps | UDP Mbps | UDP loss %% | UDP jitter ms | UDP RTT p50 us | UDP RTT p95 us | TCP RTT p50/p95 us |\n'
printf '| --- | --- | --- | --- | --- | --- | --- | --- |\n'
for label in kernel-direct adapter-direct adapter-relay xsh-relay userspace-direct userspace-relay; do
    have "${label}-rtt.txt" || continue
    row "$label" "${label}-tcp-*.json" "${label}-udp-*.json" "${label}-rtt.txt"
done
