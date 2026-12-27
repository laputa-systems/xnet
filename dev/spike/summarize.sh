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
    tcp_raw=$(mean_field ".end.sum_received.bits_per_second // .end.sum.bits_per_second" $tcp 2>/dev/null || echo n/a)
    udp_raw=$(mean_field ".end.sum.bits_per_second" $udp 2>/dev/null || echo n/a)
    tcp_mbps=$(awk -v v="$tcp_raw" 'BEGIN { if (v == "n/a") print "n/a"; else printf "%.2f", v / 1000000 }')
    udp_mbps=$(awk -v v="$udp_raw" 'BEGIN { if (v == "n/a") print "n/a"; else printf "%.2f", v / 1000000 }')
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

getkv() {
    tr ' \n' '\n\n' < "$1" 2>/dev/null | awk -F= -v k="$2" '$1 == k { v = $2 } END { print (v == "" ? 0 : v) }'
}

cost_row() {
    # cost_row LABEL SIDE BEFORE AFTER
    label=$1
    side=$2
    before=$3
    after=$4
    [ -f "$before" ] && [ -f "$after" ] || return 0
    fw_b=$(getkv "$after" from_wg_bytes); fw_b0=$(getkv "$before" from_wg_bytes)
    dr_b=$(getkv "$after" direct_rx_bytes); dr_b0=$(getkv "$before" direct_rx_bytes)
    rr_b=$(getkv "$after" relay_rx_bytes); rr_b0=$(getkv "$before" relay_rx_bytes)
    fw_p=$(getkv "$after" from_wg_pkts); fw_p0=$(getkv "$before" from_wg_pkts)
    dr_p=$(getkv "$after" direct_rx_pkts); dr_p0=$(getkv "$before" direct_rx_pkts)
    rr_p=$(getkv "$after" relay_rx_frames); rr_p0=$(getkv "$before" relay_rx_frames)
    ut=$(getkv "$after" utime_ms); ut0=$(getkv "$before" utime_ms)
    st=$(getkv "$after" stime_ms); st0=$(getkv "$before" stime_ms)
    dr=$(getkv "$after" drops); dr0=$(getkv "$before" drops)
    mh=$(getkv "$after" marker_hits)
    awk -v label="$label" -v side="$side" -v fb="$fw_b" -v fb0="$fw_b0" -v db="$dr_b" -v db0="$dr_b0" \
        -v rb="$rr_b" -v rb0="$rr_b0" -v fp="$fw_p" -v fp0="$fw_p0" -v dp="$dr_p" -v dp0="$dr_p0" \
        -v rp="$rr_p" -v rp0="$rr_p0" -v ut="$ut" -v ut0="$ut0" -v st="$st" -v st0="$st0" \
        -v dr="$dr" -v dr0="$dr0" -v mh="$mh" 'BEGIN {
        bytes = (fb - fb0) + (db - db0) + (rb - rb0)
        pkts = (fp - fp0) + (dp - dp0) + (rp - rp0)
        cpu = (ut - ut0) + (st - st0)
        mb = bytes / 1048576.0
        if (mb > 0) { printf "| %s | %s | %.0f | %.1f | %.0f | %.2f | %.1f | %.0f | %.0f |\n", label, side, pkts, mb, cpu, cpu / mb, mb * 1000.0 / (cpu > 0 ? cpu : 1), dr - dr0, mh }
    }'
}

echo
echo "== adapter CPU cost (counters and /proc/self/stat utime+stime) =="
printf '| path | adapter | forwarded pkts | forwarded MB | cpu ms | cpu ms/MB | MB/s per CPU core | drops | marker hits |\n'
printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
cost_row adapter-direct a adapter-direct-a-before.txt adapter-direct-a-after.txt
cost_row adapter-direct b adapter-direct-b-before.txt adapter-direct-b-after.txt
cost_row adapter-relay a adapter-relay-a-before.txt adapter-relay-a-after.txt
cost_row adapter-relay b adapter-relay-b-before.txt adapter-relay-b-after.txt
cost_row xsh-relay a xsh-relay-a-before.txt xsh-relay-a-after.txt
cost_row xsh-relay b xsh-relay-b-before.txt xsh-relay-b-after.txt
cost_row userspace-relay a userspace-relay-a-before.txt userspace-relay-a-after.txt
cost_row userspace-relay b userspace-relay-b-before.txt userspace-relay-b-after.txt

relay_cost_row() {
    # relay_cost_row LABEL BEFORE AFTER FRAMES_KEY BYTES_KEY
    label=$1
    before=$2
    after=$3
    fkey=$4
    bkey=$5
    [ -f "$before" ] && [ -f "$after" ] || return 0
    fr=$(getkv "$after" "$fkey"); fr0=$(getkv "$before" "$fkey")
    by=$(getkv "$after" "$bkey"); by0=$(getkv "$before" "$bkey")
    ut=$(getkv "$after" utime_ms); ut0=$(getkv "$before" utime_ms)
    st=$(getkv "$after" stime_ms); st0=$(getkv "$before" stime_ms)
    mh=$(getkv "$after" marker_hits)
    awk -v label="$label" -v fr="$fr" -v fr0="$fr0" -v by="$by" -v by0="$by0" -v ut="$ut" -v ut0="$ut0" \
        -v st="$st" -v st0="$st0" -v mh="$mh" 'BEGIN {
        frames = fr - fr0
        bytes = by - by0
        cpu = (ut - ut0) + (st - st0)
        mb = bytes / 1048576.0
        if (mb > 0) { printf "| %s | relay | %.0f | %.1f | %.0f | %.2f | %.1f | 0 | %.0f |\n", label, frames, mb, cpu, cpu / mb, mb * 1000.0 / (cpu > 0 ? cpu : 1), mh }
    }'
}

echo
echo "== relay CPU cost =="
printf '| path | role | forwarded pkts | forwarded MB | cpu ms | cpu ms/MB | MB/s per CPU core | drops | marker hits |\n'
printf '| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n'
relay_cost_row adapter-relay relay-before.txt relay-after.txt frames_tx bytes_tx
relay_cost_row userspace-relay userspace-relay-server-before.txt userspace-relay-server-after.txt frames_tx bytes_tx

if [ -f adapter-direct-strace-a.txt ]; then
    echo
    echo "== adapter syscall cost (strace -c on adapter a, 500-sample UDP echo; 520 datagrams per direction) =="
    grep -E 'syscall|recvfrom|sendto|poll|total' adapter-direct-strace-a.txt | sed 's/^/    /'
    before=adapter-direct-a-strace-before.txt
    after=adapter-direct-a-strace-after.txt
    if [ -f "$before" ] && [ -f "$after" ]; then
        dg=$(($(getkv "$after" from_wg_pkts) - $(getkv "$before" from_wg_pkts) + $(getkv "$after" direct_rx_pkts) - $(getkv "$before" direct_rx_pkts)))
        echo "    datagrams processed by adapter a: $dg"
    fi
fi
