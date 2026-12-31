#!/bin/sh
# Dev-only adapter relay/path selftest, run inside the pinned Alpine container.
# Usage: adapter-selftest-inner.sh ROOT WORKDIR
set -eu
root=${1:?root}
work=${2:?workdir}
rm -rf "$work"
mkdir -p "$work"
w="$work"

passes=0
failures=0
PIDS=""
stub_pid=""
stub_port=""

pass() {
    passes=$((passes + 1))
    echo "PASS $1"
}

fail() {
    failures=$((failures + 1))
    echo "FAIL $1"
}

state_get() {
    awk -F= -v k="$2" '$1 == k { print $2 }' "$1" 2>/dev/null || true
}

file_size() {
    count=$(wc -c <"$1")
    printf '%s\n' "${count##* }"
}

sha256_file() {
    sum=$(sha256sum "$1")
    printf '%s\n' "${sum%% *}"
}

check_state_eq() {
    label=$1
    file=$2
    key=$3
    expected=$4
    actual=$(state_get "$file" "$key")
    if [ "$actual" = "$expected" ]; then
        pass "$label"
    else
        echo "  $label expected=[$expected] actual=[$actual]"
        fail "$label"
    fi
}

wait_state_eq_nohup() {
    label=$1
    file=$2
    key=$3
    expected=$4
    i=0
    value=""
    while [ "$i" -lt 50 ]; do
        if [ -f "$file" ]; then
            value=$(state_get "$file" "$key")
            if [ "$value" = "$expected" ]; then
                pass "$label"
                return 0
            fi
        fi
        i=$((i + 1))
        sleep 0.02
    done
    echo "  $label expected=[$expected] actual=[$value]"
    fail "$label"
    return 0
}

check_state_eventually() {
    label=$1
    pid=$2
    file=$3
    key=$4
    expected=$5
    i=0
    value=""
    while [ "$i" -lt 60 ]; do
        if [ -f "$file" ]; then
            kill -HUP "$pid" 2>/dev/null || true
            sleep 0.15
            value=$(state_get "$file" "$key")
            if [ "$value" = "$expected" ]; then
                pass "$label"
                return 0
            fi
        else
            sleep 0.1
        fi
        i=$((i + 1))
    done
    echo "  $label expected=[$expected] actual=[$value]"
    fail "$label"
    return 0
}

check_state_ge() {
    label=$1
    file=$2
    key=$3
    minimum=$4
    actual=$(state_get "$file" "$key")
    case "$actual" in
    ''|*[!0-9]*)
        echo "  $label actual=[$actual]"
        fail "$label"
        ;;
    *)
        if [ "$actual" -ge "$minimum" ]; then
            pass "$label"
        else
            echo "  $label minimum=$minimum actual=$actual"
            fail "$label"
        fi
        ;;
    esac
}

check_grep() {
    label=$1
    file=$2
    pattern=$3
    if grep -q -- "$pattern" "$file" 2>/dev/null; then
        pass "$label"
    else
        echo "  $label missing pattern [$pattern] in $file"
        sed -n '1,80p' "$file" >&2 2>/dev/null || true
        fail "$label"
    fi
}

check_grep_count() {
    label=$1
    file=$2
    pattern=$3
    expected=$4
    actual=$(grep -c -- "$pattern" "$file" 2>/dev/null || true)
    if [ "$actual" = "$expected" ]; then
        pass "$label"
    else
        echo "  $label expected=$expected actual=$actual"
        fail "$label"
    fi
}

check_grep_count_ge() {
    label=$1
    file=$2
    pattern=$3
    minimum=$4
    actual=$(grep -c -- "$pattern" "$file" 2>/dev/null || true)
    case "$actual" in
    ''|*[!0-9]*)
        echo "  $label actual=[$actual]"
        fail "$label"
        ;;
    *)
        if [ "$actual" -ge "$minimum" ]; then
            pass "$label"
        else
            echo "  $label minimum=$minimum actual=$actual"
            fail "$label"
        fi
        ;;
    esac
}

wait_file_pattern_fast() {
    file=$1
    pattern=$2
    ticks=${3:-250}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        if grep -q -- "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.02
    done
    return 1
}

refresh_state() {
    pid=$1
    file=$2
    kill -HUP "$pid" 2>/dev/null || true
    sleep 0.4
}

wait_state_ge() {
    pid=$1
    file=$2
    key=$3
    minimum=$4
    ticks=${5:-80}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        if [ -f "$file" ]; then
            kill -HUP "$pid" 2>/dev/null || true
            sleep 0.2
            value=$(state_get "$file" "$key")
            case "$value" in
            ''|*[!0-9]*) ;;
            *)
                if [ "$value" -ge "$minimum" ]; then
                    return 0
                fi
                ;;
            esac
        else
            sleep 0.1
        fi
        i=$((i + 1))
    done
    return 1
}

wait_file_pattern() {
    file=$1
    pattern=$2
    ticks=${3:-80}
    i=0
    while [ "$i" -lt "$ticks" ]; do
        if grep -q -- "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    return 1
}

start_stub() {
    stub_log=$1
    shift
    "$w/relay_stub" "$@" >"$stub_log" 2>&1 &
    stub_pid=$!
    PIDS="$PIDS $stub_pid"
    if ! wait_file_pattern "$stub_log" '^READY port=' 80; then
        fail "stub_ready"
        echo "stub log:" >&2
        cat "$stub_log" >&2 || true
        exit 1
    fi
    stub_port=$(sed -n 's/^READY port=//p' "$stub_log")
    if [ -z "$stub_port" ]; then
        fail "stub_port"
        exit 1
    fi
}

start_adapter() {
    logfile=$1
    statefile=$2
    shift 2
    "$w/xnet-adapter-1" "$@" --state "$statefile" >"$logfile" 2>&1 &
    LAST_PID=$!
    PIDS="$PIDS $LAST_PID"
}

stop_all() {
    for pid in $PIDS; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 0.2
    for pid in $PIDS; do
        kill -KILL "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    PIDS=""
    stub_pid=""
    stub_port=""
}

write_path_file() {
    file=$1
    shift
    (
        umask 077
        : >"$file.tmp"
        for line in "$@"; do
            printf '%s\n' "$line" >>"$file.tmp"
        done
    )
    chmod 600 "$file.tmp"
    mv "$file.tmp" "$file"
}

trap 'stop_all' EXIT
trap 'stop_all; trap - INT; kill -INT $$' INT
trap 'stop_all; trap - TERM; kill -TERM $$' TERM

os_name=$(uname -s)
arch_name=$(uname -m)
kernel_name=$(uname -r)
printf 'platform=%s %s kernel=%s\n' "$os_name" "$arch_name" "$kernel_name"
gcc --version >"$w/gcc.version" 2>/dev/null || true
IFS= read -r gcc_line <"$w/gcc.version" || true
printf 'gcc_version=%s\n' "$gcc_line"
openssl_line=$(openssl version)
printf 'openssl_version=%s\n' "$openssl_line"
wg --version >"$w/wg.version" 2>/dev/null || true
IFS= read -r wg_line <"$w/wg.version" || true
printf 'wg_version=%s\n' "$wg_line"

echo "== builds =="
sh "$root/native/adapter/build.sh" "$w/xnet-adapter-1"
sh "$root/native/adapter/build.sh" "$w/xnet-adapter-2"
hash1=$(sha256_file "$w/xnet-adapter-1")
hash2=$(sha256_file "$w/xnet-adapter-2")
echo "adapter_sha256_build1=$hash1"
echo "adapter_sha256_build2=$hash2"
if [ "$hash1" = "$hash2" ]; then
    pass "adapter_build_twice_identical"
else
    fail "adapter_build_twice_identical"
fi
readelf_out=$(readelf -l "$w/xnet-adapter-1" 2>/dev/null || true)
case "$readelf_out" in
*INTERP*)
    echo "adapter_interp=present"
    fail "adapter_static_link"
    ;;
*)
    echo "adapter_interp=absent"
    pass "adapter_static_link"
    ;;
esac
adapter_size=$(file_size "$w/xnet-adapter-1")
echo "adapter_size=$adapter_size"

echo "== unit checks =="
gcc -O2 -Wall -Wextra -I"$root/native/adapter" -o "$w/frame_checks" \
    "$root/dev/native/frame_checks.c"
"$w/frame_checks" >"$w/frame_checks.txt" 2>&1
cat "$w/frame_checks.txt"
if grep -q '^frame_checks=PASS$' "$w/frame_checks.txt"; then
    pass "frame_checks_overall"
else
    fail "frame_checks_overall"
fi

echo "== dev tools and certs =="
gcc -O2 -Wall -Wextra -o "$w/relay_stub" "$root/dev/native/relay_stub.c" -lssl -lcrypto
gcc -O2 -Wall -Wextra -o "$w/udp_probe" "$root/dev/native/udp_probe.c"
mkdir -p "$w/certs"
cd "$w/certs"
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=xnet-native-selftest-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem >/dev/null 2>&1
openssl ecparam -name prime256v1 -genkey -noout -out relay.key
cat >relay-ext.cnf <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:relay.xnet.test
EOF
openssl req -new -key relay.key -subj "/CN=relay.xnet.test" -out relay.csr
openssl x509 -req -in relay.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
    -sha256 -extfile relay-ext.cnf -out relay.pem >/dev/null 2>&1
if openssl verify -CAfile ca.pem -verify_hostname relay.xnet.test relay.pem >/dev/null 2>&1; then
    pass "dev_certificate_hostname_verifies"
else
    fail "dev_certificate_hostname_verifies"
fi
cd "$w"

grant_file="$w/grant.bin"
printf 'native-selftest-dummy-grant-token' >"$grant_file"
chmod 600 "$grant_file"
grant_len=$(file_size "$grant_file")
echo "grant_len=$grant_len"
printf 'XNET-OPAQUE-MARKER-A-4a1f9c2e' >"$w/marker_a.bin"
printf 'XNET-OPAQUE-MARKER-B-91d3f7' >"$w/marker_b.bin"
printf 'XNET-OPAQUE-MARKER-D-7c2e11' >"$w/marker_d.bin"
printf 'XNET-OPAQUE-MARKER-D2-5f8a03' >"$w/marker_d2.bin"
printf 'XNET-OPAQUE-MARKER-E-2b6d44' >"$w/marker_e.bin"
printf 'XNET-OPAQUE-MARKER-F-3e9a71' >"$w/marker_f.bin"
printf 'XNET-OPAQUE-MARKER-N-6d4b2a' >"$w/marker_n.bin"
dd if=/dev/zero of="$w/large.bin" bs=65507 count=1 2>/dev/null
marker_a_len=$(file_size "$w/marker_a.bin")
marker_b_len=$(file_size "$w/marker_b.bin")

UP_A=54101
BIND_A=54102
UP_B=54103
BIND_B=54104
UB_A=54105
UB_B=54106
SINK=54107
UNUSED_PEER=54108

echo "== phase 1: relay forwarding =="
start_stub "$w/stub1.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file"
relay_port=$stub_port
echo "stub_relay_port=$relay_port"
start_adapter "$w/a1.log" "$w/a1.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file"
adapter_a1=$LAST_PID
start_adapter "$w/b1.log" "$w/b1.state" \
    --wg-bind "127.0.0.1:$BIND_B" --wg-upstream "127.0.0.1:$UP_B" \
    --underlay-bind "127.0.0.1:$UB_B" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device a --relay "127.0.0.1:$relay_port" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device b \
    --grant-file "$grant_file"
adapter_b1=$LAST_PID
if wait_file_pattern "$w/stub1.log" 'frame tx kind=bind-ack device=b' 100 \
    && wait_file_pattern "$w/stub1.log" 'frame tx kind=bind-ack device=a' 100; then
    pass "relay_both_bound"
else
    fail "relay_both_bound"
fi
sleep 0.3
# A relay BindAck writes the state file without waiting for HUP or the 5 s dirty timer.
wait_state_eq_nohup "a1_relay_connects_without_hup" "$w/a1.state" relay_connects 1
wait_state_eq_nohup "b1_relay_connects_without_hup" "$w/b1.state" relay_connects 1
refresh_state "$adapter_a1" "$w/a1.state"
refresh_state "$adapter_b1" "$w/b1.state"
check_state_eq "a1_relay_connects" "$w/a1.state" relay_connects 1
check_state_eq "b1_relay_connects" "$w/b1.state" relay_connects 1
check_state_eq "a1_mode_relay" "$w/a1.state" mode relay
check_state_eq "a1_state_peer" "$w/a1.state" peer "127.0.0.1:$UNUSED_PEER"
check_grep "bind_frame_a_shape" "$w/stub1.log" \
    "^frame rx kind=bind device=a peer=- payload_len=$grant_len\$"
check_grep "bind_frame_b_shape" "$w/stub1.log" \
    "^frame rx kind=bind device=b peer=- payload_len=$grant_len\$"
check_grep "bind_ack_a_shape" "$w/stub1.log" \
    "^frame tx kind=bind-ack device=a peer=- payload_len=0\$"

echo "-- relay a -> b --"
"$w/udp_probe" expect --bind "127.0.0.1:$UP_B" --file "$w/marker_a.bin" \
    --timeout-ms 4000 >"$w/recv_a_to_b.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_a_to_b.log" 2>&1
if wait "$recv_pid"; then
    pass "relay_a_to_b_exact_payload"
else
    cat "$w/recv_a_to_b.log" >&2 || true
    fail "relay_a_to_b_exact_payload"
fi
check_grep "send_frame_a_to_b_shape" "$w/stub1.log" \
    "^frame rx kind=send device=a peer=b payload_len=$marker_a_len\$"
check_grep "deliver_frame_a_to_b_shape" "$w/stub1.log" \
    "^frame tx kind=deliver device=a peer=b payload_len=$marker_a_len\$"

echo "-- relay b -> a --"
"$w/udp_probe" expect --bind "127.0.0.1:$UP_A" --file "$w/marker_b.bin" \
    --timeout-ms 4000 >"$w/recv_b_to_a.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_B" --to "127.0.0.1:$BIND_B" \
    --file "$w/marker_b.bin" >"$w/send_b_to_a.log" 2>&1
if wait "$recv_pid"; then
    pass "relay_b_to_a_exact_payload"
else
    cat "$w/recv_b_to_a.log" >&2 || true
    fail "relay_b_to_a_exact_payload"
fi
check_grep "send_frame_b_to_a_shape" "$w/stub1.log" \
    "^frame rx kind=send device=b peer=a payload_len=$marker_b_len\$"
check_grep "deliver_frame_b_to_a_shape" "$w/stub1.log" \
    "^frame tx kind=deliver device=b peer=a payload_len=$marker_b_len\$"

echo "-- relay large 65507-byte payload --"
"$w/udp_probe" expect --bind "127.0.0.1:$UP_B" --file "$w/large.bin" \
    --timeout-ms 4000 >"$w/recv_large.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/large.bin" >"$w/send_large.log" 2>&1
if wait "$recv_pid"; then
    pass "relay_large_65507_payload"
else
    cat "$w/recv_large.log" >&2 || true
    fail "relay_large_65507_payload"
fi
check_grep "large_frame_shape" "$w/stub1.log" \
    "^frame rx kind=send device=a peer=b payload_len=65507\$"

sleep 0.2
refresh_state "$adapter_a1" "$w/a1.state"
refresh_state "$adapter_b1" "$w/b1.state"
check_state_eq "a1_from_wg_pkts" "$w/a1.state" from_wg_pkts 2
check_state_eq "a1_from_wg_bytes" "$w/a1.state" from_wg_bytes "$((marker_a_len + 65507))"
check_state_eq "a1_from_underlay_pkts" "$w/a1.state" from_underlay_pkts 1
check_state_eq "a1_relay_frames_tx" "$w/a1.state" relay_frames_tx 3
check_state_eq "a1_relay_frames_rx" "$w/a1.state" relay_frames_rx 2
check_state_eq "a1_relay_errors" "$w/a1.state" relay_errors 0
check_state_eq "a1_drops" "$w/a1.state" drops 0
check_state_eq "b1_from_wg_pkts" "$w/b1.state" from_wg_pkts 1
check_state_eq "b1_relay_frames_tx" "$w/b1.state" relay_frames_tx 2
check_state_eq "b1_from_underlay_pkts" "$w/b1.state" from_underlay_pkts 2
check_state_eq "b1_from_underlay_bytes" "$w/b1.state" from_underlay_bytes "$((marker_a_len + 65507))"
check_state_eq "b1_relay_frames_rx" "$w/b1.state" relay_frames_rx 3
check_state_eq "b1_relay_errors" "$w/b1.state" relay_errors 0
check_state_eq "b1_drops" "$w/b1.state" drops 0

echo "-- oversized UDP datagram boundary --"
"$w/udp_probe" send-len --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --len 65568 >"$w/oversized_attempt.log" 2>&1 || true
cat "$w/oversized_attempt.log"
if grep -q 'send_result=error' "$w/oversized_attempt.log"; then
    echo "SKIP oversized_udp_datagram_drop reason=ipv4_udp_max_payload_65507_below_RELAY_BYTES_65568"
    pass "oversized_udp_attempt_rejected_by_kernel"
else
    fail "oversized_udp_attempt_rejected_by_kernel"
fi
stop_all
sleep 0.2

echo "== phase 2: path file direct/relay switching =="
start_stub "$w/stub2.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file"
relay_port2=$stub_port
path_a="$w/path_a"
write_path_file "$path_a" "mode=direct" "peer=127.0.0.1:$SINK" "unknown=ignored"
start_adapter "$w/a2.log" "$w/a2.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode direct --peer-device b --relay "127.0.0.1:$relay_port2" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file" --path-file "$path_a"
adapter_a2=$LAST_PID
start_adapter "$w/b2.log" "$w/b2.state" \
    --wg-bind "127.0.0.1:$BIND_B" --wg-upstream "127.0.0.1:$UP_B" \
    --underlay-bind "127.0.0.1:$UB_B" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device a --relay "127.0.0.1:$relay_port2" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device b \
    --grant-file "$grant_file"
adapter_b2=$LAST_PID
if wait_state_ge "$adapter_b2" "$w/b2.state" relay_connects 1 80; then
    pass "path_phase_b_bound"
else
    fail "path_phase_b_bound"
fi
check_state_eventually "path_a2_initial_mode_direct" "$adapter_a2" "$w/a2.state" mode direct
check_state_eventually "path_a2_initial_peer_override" "$adapter_a2" "$w/a2.state" peer "127.0.0.1:$SINK"
check_grep_count "path_direct_no_bind_yet" "$w/stub2.log" '^frame rx kind=bind device=a' 0

echo "-- path file mode=direct -> sink --"
"$w/udp_probe" expect --bind "127.0.0.1:$SINK" --file "$w/marker_d.bin" \
    --timeout-ms 4000 >"$w/recv_direct.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_d.bin" >"$w/send_direct.log" 2>&1
if wait "$recv_pid"; then
    pass "path_direct_to_sink"
else
    cat "$w/recv_direct.log" >&2 || true
    fail "path_direct_to_sink"
fi
check_grep_count "path_direct_not_via_relay" "$w/stub2.log" '^frame rx kind=send device=a' 0
sleep 0.1
refresh_state "$adapter_a2" "$w/a2.state"
check_state_ge "path_a2_direct_from_wg_pkts" "$w/a2.state" from_wg_pkts 1
check_state_eq "path_a2_direct_mode" "$w/a2.state" mode direct

echo "-- path file mode=relay -> relay --"
write_path_file "$path_a" "mode=relay" "peer=bad-endpoint" "unknown=ignored"
if wait_file_pattern "$w/stub2.log" '^frame rx kind=bind device=a' 100; then
    pass "path_relay_bind_after_switch"
else
    fail "path_relay_bind_after_switch"
fi
if wait_state_ge "$adapter_a2" "$w/a2.state" relay_connects 1 80; then
    pass "path_relay_connects_after_switch"
else
    fail "path_relay_connects_after_switch"
fi
check_state_eventually "path_a2_relay_mode" "$adapter_a2" "$w/a2.state" mode relay
check_state_eventually "path_a2_peer_preserved_on_invalid" "$adapter_a2" "$w/a2.state" peer "127.0.0.1:$SINK"
"$w/udp_probe" expect --bind "127.0.0.1:$UP_B" --file "$w/marker_a.bin" \
    --timeout-ms 4000 >"$w/recv_path_relay.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_path_relay.log" 2>&1
if wait "$recv_pid"; then
    pass "path_relay_to_b"
else
    cat "$w/recv_path_relay.log" >&2 || true
    fail "path_relay_to_b"
fi
check_grep_count "path_relay_one_send_from_a" "$w/stub2.log" '^frame rx kind=send device=a' 1

echo "-- path file back to direct --"
write_path_file "$path_a" "mode=direct" "peer=not-an-endpoint" "unknown=key"
check_state_eventually "path_a2_back_direct_mode" "$adapter_a2" "$w/a2.state" mode direct
check_state_eventually "path_a2_peer_preserved" "$adapter_a2" "$w/a2.state" peer "127.0.0.1:$SINK"
"$w/udp_probe" expect --bind "127.0.0.1:$SINK" --file "$w/marker_d2.bin" \
    --timeout-ms 4000 >"$w/recv_direct2.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_d2.bin" >"$w/send_direct2.log" 2>&1
if wait "$recv_pid"; then
    pass "path_switch_back_direct"
else
    cat "$w/recv_direct2.log" >&2 || true
    fail "path_switch_back_direct"
fi
check_grep_count "path_back_no_extra_relay_send" "$w/stub2.log" '^frame rx kind=send device=a' 1
refresh_state "$adapter_a2" "$w/a2.state"
wg_pkts_before_none=$(state_get "$w/a2.state" from_wg_pkts)

echo "-- path file mode=none drops datagrams --"
write_path_file "$path_a" "mode=none" "peer=127.0.0.1:$SINK"
check_state_eventually "path_a2_none_mode" "$adapter_a2" "$w/a2.state" mode none
"$w/udp_probe" expect --bind "127.0.0.1:$SINK" --file "$w/marker_n.bin"     --timeout-ms 800 >"$w/recv_none_wg.log" 2>&1 &
none_pid=$!
PIDS="$PIDS $none_pid"
sleep 0.1
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_n.bin" >"$w/send_none_wg.log" 2>&1
sleep 0.2
if wait "$none_pid"; then
    fail "none_drops_wg_datagram"
else
    pass "none_drops_wg_datagram"
fi
"$w/udp_probe" expect --bind "127.0.0.1:$UP_A" --file "$w/marker_n.bin" \
    --timeout-ms 800 >"$w/recv_none_underlay.log" 2>&1 &
none_pid=$!
PIDS="$PIDS $none_pid"
sleep 0.1
"$w/udp_probe" send --bind "127.0.0.1:$SINK" --to "127.0.0.1:$UB_A" \
    --file "$w/marker_n.bin" >"$w/send_none_underlay.log" 2>&1
sleep 0.2
if wait "$none_pid"; then
    fail "none_drops_underlay_datagram"
else
    pass "none_drops_underlay_datagram"
fi
sleep 0.1
refresh_state "$adapter_a2" "$w/a2.state"
check_state_ge "path_a2_none_drops" "$w/a2.state" drops 2
check_state_eq "path_a2_none_from_wg_pkts_unchanged" "$w/a2.state" from_wg_pkts "$wg_pkts_before_none"
check_state_eq "path_a2_none_from_underlay_pkts_zero" "$w/a2.state" from_underlay_pkts 0
check_grep_count "path_none_no_relay_send" "$w/stub2.log" '^frame rx kind=send device=a' 1
write_path_file "$path_a" "mode=direct" "peer=127.0.0.1:$SINK"
check_state_eventually "path_a2_resume_direct_mode" "$adapter_a2" "$w/a2.state" mode direct
"$w/udp_probe" expect --bind "127.0.0.1:$SINK" --file "$w/marker_n.bin" \
    --timeout-ms 4000 >"$w/recv_none_resume.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_n.bin" >"$w/send_none_resume.log" 2>&1
if wait "$recv_pid"; then
    pass "none_resume_direct_forwarding"
else
    cat "$w/recv_none_resume.log" >&2 || true
    fail "none_resume_direct_forwarding"
fi
check_grep_count "path_none_resume_not_relay" "$w/stub2.log" '^frame rx kind=send device=a' 1
stop_all
sleep 0.2

echo "== phase 3: direct-only UDP echo =="
start_adapter "$w/a3.log" "$w/a3.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UB_B"
adapter_a3=$LAST_PID
start_adapter "$w/b3.log" "$w/b3.state" \
    --wg-bind "127.0.0.1:$BIND_B" --wg-upstream "127.0.0.1:$UP_B" \
    --underlay-bind "127.0.0.1:$UB_B" --underlay-peer "127.0.0.1:$UB_A"
adapter_b3=$LAST_PID
"$w/udp_probe" echo --bind "127.0.0.1:$UP_B" --reply-to "127.0.0.1:$BIND_B" \
    --count 1 --timeout-ms 4000 >"$w/echo_b.log" 2>&1 &
echo_pid=$!
PIDS="$PIDS $echo_pid"
sleep 0.3
if "$w/udp_probe" send-expect --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_e.bin" --timeout-ms 4000 >"$w/send_expect_a.log" 2>&1; then
    pass "direct_echo_a_b"
else
    cat "$w/send_expect_a.log" >&2 || true
    fail "direct_echo_a_b"
fi
if wait "$echo_pid"; then
    pass "direct_echo_b_side"
else
    cat "$w/echo_b.log" >&2 || true
    fail "direct_echo_b_side"
fi
sleep 0.2
refresh_state "$adapter_a3" "$w/a3.state"
refresh_state "$adapter_b3" "$w/b3.state"
check_state_eq "a3_mode_direct" "$w/a3.state" mode direct
check_state_eq "a3_peer_direct" "$w/a3.state" peer "127.0.0.1:$UB_B"
check_state_eq "a3_relay_connects_zero" "$w/a3.state" relay_connects 0
check_state_ge "a3_from_wg_pkts" "$w/a3.state" from_wg_pkts 1
check_state_ge "a3_from_underlay_pkts" "$w/a3.state" from_underlay_pkts 1
check_state_eq "a3_drops_zero" "$w/a3.state" drops 0
check_state_eq "b3_mode_direct" "$w/b3.state" mode direct
check_state_eq "b3_peer_direct" "$w/b3.state" peer "127.0.0.1:$UB_A"
check_state_eq "b3_drops_zero" "$w/b3.state" drops 0
stop_all
sleep 0.2

echo "== phase 4: malformed relay frame drop and reconnect =="
start_stub "$w/stub4.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file" --inject-bad-frame \
    --inject-forged-deliver
relay_port4=$stub_port
start_adapter "$w/a4.log" "$w/a4.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port4" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file"
adapter_a4=$LAST_PID
if wait_file_pattern "$w/stub4.log" 'frame tx kind=bind-ack device=a' 80 \
    && wait_state_ge "$adapter_a4" "$w/a4.state" relay_connects 2 120; then
    pass "malformed_frame_reconnect"
else
    fail "malformed_frame_reconnect"
fi
sleep 0.2
refresh_state "$adapter_a4" "$w/a4.state"
check_grep "forged_deliver_injected" "$w/stub4.log" '^inject forged-deliver$'
check_grep "forged_deliver_tx_device_mismatch" "$w/stub4.log" \
    '^frame tx kind=deliver device=ghost peer=a payload_len=6$'
check_grep "forged_deliver_tx_peer_mismatch" "$w/stub4.log" \
    '^frame tx kind=deliver device=peer-a peer=ghost payload_len=6$'
check_state_ge "malformed_drop_counted" "$w/a4.state" drops 3
check_state_ge "malformed_error_counted" "$w/a4.state" relay_errors 1
stop_all
sleep 0.2

echo "== phase 5: relay outage drops and direct path fallback =="
# Port 1 has no listener in the container.
path_f="$w/path_f"
write_path_file "$path_f" "mode=relay"
start_adapter "$w/a5.log" "$w/a5.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay 127.0.0.1:1 \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file" --path-file "$path_f"
adapter_a5=$LAST_PID
sleep 0.8
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_f.bin" >"$w/send_f.log" 2>&1
sleep 0.3
refresh_state "$adapter_a5" "$w/a5.state"
check_state_eq "relay_outage_connects_zero" "$w/a5.state" relay_connects 0
check_state_ge "relay_outage_errors" "$w/a5.state" relay_errors 1
check_state_ge "relay_outage_drops" "$w/a5.state" drops 1
check_state_eq "relay_outage_from_wg_zero" "$w/a5.state" from_wg_pkts 0
write_path_file "$path_f" "mode=direct" "peer=127.0.0.1:$SINK"
check_state_eventually "relay_failure_direct_mode" "$adapter_a5" "$w/a5.state" mode direct
"$w/udp_probe" expect --bind "127.0.0.1:$SINK" --file "$w/marker_f.bin" \
    --timeout-ms 4000 >"$w/recv_fallback.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_f.bin" >"$w/send_fallback.log" 2>&1
if wait "$recv_pid"; then
    pass "relay_failure_falls_back_to_path_file_direct"
else
    cat "$w/recv_fallback.log" >&2 || true
    fail "relay_failure_falls_back_to_path_file_direct"
fi
stop_all
sleep 0.2

echo "== phase 6: relay certificate hostname verification =="
start_stub "$w/stub6.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file"
relay_port6=$stub_port
start_adapter "$w/a6.log" "$w/a6.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name wrong.xnet.test --relay-device a \
    --grant-file "$grant_file"
adapter_a6=$LAST_PID
sleep 1.0
refresh_state "$adapter_a6" "$w/a6.state"
check_state_eq "wrong_hostname_connects_zero" "$w/a6.state" relay_connects 0
check_state_ge "wrong_hostname_errors" "$w/a6.state" relay_errors 1
check_grep_count "wrong_hostname_no_bind_frame" "$w/stub6.log" '^frame rx kind=bind' 0
stop_all
sleep 0.2

echo "== phase 7: bounds and argument errors =="
printf 'oversized-grant' >"$w/big-grant.bin"
dd if=/dev/zero of="$w/zeros.bin" bs=2048 count=1 2>/dev/null
tr '\0' 'g' <"$w/zeros.bin" >>"$w/big-grant.bin"
chmod 600 "$w/big-grant.bin"
if "$w/xnet-adapter-1" --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$w/big-grant.bin" --state "$w/a7.state" >"$w/a7.out" 2>"$w/a7.err"; then
    fail "grant_file_over_1024_rejected"
else
    if [ -s "$w/a7.err" ]; then
        pass "grant_file_over_1024_rejected"
    else
        fail "grant_file_over_1024_missing_stderr"
    fi
fi
if "$w/xnet-adapter-1" --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --state "$w/a7b.state" >"$w/a7b.out" 2>"$w/a7b.err"; then
    fail "relay_mode_without_relay_opts_rejected"
else
    if [ -s "$w/a7b.err" ]; then
        pass "relay_mode_without_relay_opts_rejected"
    else
        fail "relay_mode_without_relay_opts_missing_stderr"
    fi
fi
if "$w/xnet-adapter-1" --help >"$w/help.out" 2>&1; then
    pass "help_exits_zero"
else
    fail "help_exits_zero"
fi

printf 'group-readable-grant' >"$w/perm-grant.bin"
chmod 644 "$w/perm-grant.bin"
if "$w/xnet-adapter-1" --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$w/perm-grant.bin" --state "$w/a7c.state" >"$w/a7c.out" 2>"$w/a7c.err"; then
    fail "grant_file_group_readable_rejected"
else
    if [ -s "$w/a7c.err" ]; then
        pass "grant_file_group_readable_rejected"
    else
        fail "grant_file_group_readable_missing_stderr"
    fi
fi
ln -s "$grant_file" "$w/link-grant.bin"
if "$w/xnet-adapter-1" --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$w/link-grant.bin" --state "$w/a7d.state" >"$w/a7d.out" 2>"$w/a7d.err"; then
    fail "grant_file_symlink_rejected"
else
    if [ -s "$w/a7d.err" ]; then
        pass "grant_file_symlink_rejected"
    else
        fail "grant_file_symlink_missing_stderr"
    fi
fi
write_path_file "$w/path_perm" "mode=relay" "peer=127.0.0.1:$SINK"
chmod 644 "$w/path_perm"
start_adapter "$w/a7e.log" "$w/a7e.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode direct --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file" --path-file "$w/path_perm"
adapter_a7e=$LAST_PID
check_state_eventually "path_file_group_readable_ignored" "$adapter_a7e" "$w/a7e.state" mode direct
check_state_eq "path_file_group_readable_no_connects" "$w/a7e.state" relay_connects 0
stop_all
sleep 0.2
write_path_file "$w/path_real" "mode=relay" "peer=127.0.0.1:$SINK"
ln -s "$w/path_real" "$w/path_link"
start_adapter "$w/a7f.log" "$w/a7f.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode direct --peer-device b --relay "127.0.0.1:$relay_port6" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file" --path-file "$w/path_link"
adapter_a7f=$LAST_PID
check_state_eventually "path_file_symlink_ignored" "$adapter_a7f" "$w/a7f.state" mode direct
check_state_eq "path_file_symlink_no_connects" "$w/a7f.state" relay_connects 0
stop_all
sleep 0.2

echo "== phase 8: grant refresh and reconnect after Rejected =="
rot_grant="$w/rotating_grant.bin"
printf 'relay-grant-old-v1' >"$rot_grant"
chmod 600 "$rot_grant"
start_stub "$w/stub8.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$rot_grant" --reject-binds 1 --close-binds 1
relay_port8=$stub_port
start_adapter "$w/a8.log" "$w/a8.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port8" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$rot_grant"
adapter_a8=$LAST_PID
if wait_file_pattern_fast "$w/stub8.log" 'reject reason=forced_reject' 250; then
    pass "grant_refresh_first_bind_rejected"
else
    fail "grant_refresh_first_bind_rejected"
fi
printf 'relay-grant-rotated-v2-longer' >"$rot_grant.tmp"
chmod 600 "$rot_grant.tmp"
mv "$rot_grant.tmp" "$rot_grant"
new_grant_len=$(file_size "$rot_grant")
if wait_file_pattern "$w/stub8.log" \
    "frame rx kind=bind device=a peer=- payload_len=$new_grant_len" 200; then
    pass "grant_refresh_second_bind_uses_new_grant"
else
    fail "grant_refresh_second_bind_uses_new_grant"
fi
if wait_file_pattern "$w/stub8.log" 'close after bind device=a' 200; then
    pass "grant_refresh_close_after_bind"
else
    fail "grant_refresh_close_after_bind"
fi
if wait_state_ge "$adapter_a8" "$w/a8.state" relay_connects 2 200; then
    pass "grant_refresh_reconnected_twice"
else
    fail "grant_refresh_reconnected_twice"
fi
start_adapter "$w/b8.log" "$w/b8.state" \
    --wg-bind "127.0.0.1:$BIND_B" --wg-upstream "127.0.0.1:$UP_B" \
    --underlay-bind "127.0.0.1:$UB_B" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device a --relay "127.0.0.1:$relay_port8" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device b \
    --grant-file "$rot_grant"
adapter_b8=$LAST_PID
if wait_state_ge "$adapter_b8" "$w/b8.state" relay_connects 1 150; then
    pass "grant_refresh_b_joined"
else
    fail "grant_refresh_b_joined"
fi
sleep 0.2
refresh_state "$adapter_a8" "$w/a8.state"
refresh_state "$adapter_b8" "$w/b8.state"
check_state_ge "grant_refresh_a_connects" "$w/a8.state" relay_connects 2
check_state_ge "grant_refresh_a_errors" "$w/a8.state" relay_errors 1
check_state_ge "grant_refresh_a_frames_tx" "$w/a8.state" relay_frames_tx 2
check_grep_count "grant_refresh_single_forced_reject" "$w/stub8.log" \
    'reject reason=forced_reject' 1
"$w/udp_probe" expect --bind "127.0.0.1:$UP_B" --file "$w/marker_a.bin" \
    --timeout-ms 4000 >"$w/recv_grant_resume.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_grant_resume.log" 2>&1
if wait "$recv_pid"; then
    pass "grant_refresh_packets_resume"
else
    cat "$w/recv_grant_resume.log" >&2 || true
    fail "grant_refresh_packets_resume"
fi
stop_all
sleep 0.2

echo "== phase 9: SIGPIPE safety and reconnect after reset on send =="
start_stub "$w/stub9.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file" --reset-on-send 1
relay_port9=$stub_port
start_adapter "$w/a9.log" "$w/a9.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port9" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file"
adapter_a9=$LAST_PID
if wait_state_ge "$adapter_a9" "$w/a9.state" relay_connects 1 100; then
    pass "sigpipe_adapter_bound"
else
    fail "sigpipe_adapter_bound"
fi
"$w/udp_probe" flood --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_f.bin" --count 200 --timeout-ms 0 >"$w/flood.log" 2>&1 || true
if wait_file_pattern "$w/stub9.log" 'reset reason=on_send device=a' 100; then
    pass "sigpipe_stub_reset_on_send"
else
    fail "sigpipe_stub_reset_on_send"
fi
sleep 0.6
if kill -0 "$adapter_a9" 2>/dev/null; then
    pass "sigpipe_adapter_survives"
else
    fail "sigpipe_adapter_survives"
fi
refresh_state "$adapter_a9" "$w/a9.state"
check_state_eq "sigpipe_mode_relay" "$w/a9.state" mode relay
check_state_ge "sigpipe_errors_recorded" "$w/a9.state" relay_errors 1
if wait_state_ge "$adapter_a9" "$w/a9.state" relay_connects 2 150; then
    pass "sigpipe_reconnected"
else
    fail "sigpipe_reconnected"
fi
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_sigpipe_resume.log" 2>&1
sleep 0.3
check_grep_count_ge "sigpipe_send_resumes" "$w/stub9.log" \
    '^frame rx kind=send device=a' 2
refresh_state "$adapter_a9" "$w/a9.state"
check_state_ge "sigpipe_frames_tx" "$w/a9.state" relay_frames_tx 2
stop_all
sleep 0.2

echo "== phase 10: non-closing Rejected while bound keeps the relay session =="
start_stub "$w/stub10.log" --listen 127.0.0.1:0 --cert "$w/certs/relay.pem" \
    --key "$w/certs/relay.key" --grant-file "$grant_file" --reject-on-send 1
relay_port10=$stub_port
start_adapter "$w/a10.log" "$w/a10.state" \
    --wg-bind "127.0.0.1:$BIND_A" --wg-upstream "127.0.0.1:$UP_A" \
    --underlay-bind "127.0.0.1:$UB_A" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device b --relay "127.0.0.1:$relay_port10" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device a \
    --grant-file "$grant_file"
adapter_a10=$LAST_PID
start_adapter "$w/b10.log" "$w/b10.state" \
    --wg-bind "127.0.0.1:$BIND_B" --wg-upstream "127.0.0.1:$UP_B" \
    --underlay-bind "127.0.0.1:$UB_B" --underlay-peer "127.0.0.1:$UNUSED_PEER" \
    --mode relay --peer-device a --relay "127.0.0.1:$relay_port10" \
    --relay-ca "$w/certs/ca.pem" --relay-name relay.xnet.test --relay-device b \
    --grant-file "$grant_file"
adapter_b10=$LAST_PID
if wait_file_pattern "$w/stub10.log" 'frame tx kind=bind-ack device=a' 100 \
    && wait_file_pattern "$w/stub10.log" 'frame tx kind=bind-ack device=b' 100; then
    pass "queue_reject_both_bound"
else
    fail "queue_reject_both_bound"
fi
if wait_state_ge "$adapter_a10" "$w/a10.state" relay_connects 1 100 \
    && wait_state_ge "$adapter_b10" "$w/b10.state" relay_connects 1 100; then
    pass "queue_reject_adapters_connected"
else
    fail "queue_reject_adapters_connected"
fi
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_queue_reject.log" 2>&1
if wait_file_pattern "$w/stub10.log" 'inject reject-on-send device=a' 100; then
    pass "queue_reject_injected"
else
    fail "queue_reject_injected"
fi
sleep 0.4
refresh_state "$adapter_a10" "$w/a10.state"
refresh_state "$adapter_b10" "$w/b10.state"
check_state_eq "queue_reject_mode_relay" "$w/a10.state" mode relay
check_state_eq "queue_reject_single_connect" "$w/a10.state" relay_connects 1
check_state_eq "queue_reject_no_relay_error" "$w/a10.state" relay_errors 0
check_state_ge "queue_reject_drop_counted" "$w/a10.state" drops 1
check_state_ge "queue_reject_frames_tx" "$w/a10.state" relay_frames_tx 2
check_state_ge "queue_reject_frames_rx" "$w/a10.state" relay_frames_rx 2
"$w/udp_probe" expect --bind "127.0.0.1:$UP_B" --file "$w/marker_a.bin" \
    --timeout-ms 4000 >"$w/recv_queue_reject_resume.log" 2>&1 &
recv_pid=$!
PIDS="$PIDS $recv_pid"
sleep 0.2
"$w/udp_probe" send --bind "127.0.0.1:$UP_A" --to "127.0.0.1:$BIND_A" \
    --file "$w/marker_a.bin" >"$w/send_queue_reject_resume.log" 2>&1
if wait "$recv_pid"; then
    pass "queue_reject_packets_resume_without_reconnect"
else
    cat "$w/recv_queue_reject_resume.log" >&2 || true
    fail "queue_reject_packets_resume_without_reconnect"
fi
stop_all
sleep 0.2

echo "PASS_COUNT=$passes FAIL_COUNT=$failures"
if [ "$failures" -eq 0 ]; then
    echo "adapter_selftest=PASS"
    exit 0
fi
echo "adapter_selftest=FAIL"
exit 1
