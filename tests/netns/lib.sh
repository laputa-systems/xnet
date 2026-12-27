# Shared helpers for xnet namespace/NAT harness scripts run as root inside the
# pinned Alpine container. Source from a script that sets WORK, XSH, PROBE,
# NETNS_LIST, CAPTURE_PIDS, CAPTURE_PID, SERVER_PID and VETH_COUNTER and
# installs a cleanup trap.

log() { printf '%s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

ns_add() {
  ip netns add "$1"
  NETNS_LIST="$NETNS_LIST $1"
  ip -n "$1" link set lo up
}

veth_pair() {
  left_ns=$1
  left_if=$2
  right_ns=$3
  right_if=$4
  VETH_COUNTER=$((VETH_COUNTER + 1))
  tmp_left="vla$VETH_COUNTER"
  tmp_right="vlb$VETH_COUNTER"
  ip link add "$tmp_left" type veth peer name "$tmp_right"
  ip link set "$tmp_left" netns "$left_ns"
  ip link set "$tmp_right" netns "$right_ns"
  ip -n "$left_ns" link set "$tmp_left" name "$left_if"
  ip -n "$right_ns" link set "$tmp_right" name "$right_if"
}

addr_add() {
  ip -n "$1" addr add "$2" dev "$3"
}

iface_up() {
  ip -n "$1" link set "$2" up
}

nft_flush() {
  ip netns exec "$1" nft flush ruleset
}

nft_load() {
  ip netns exec "$1" nft flush ruleset
  ip netns exec "$1" nft -f "$2"
}

start_udp_server() {
  server_ns=$1
  server_host=$2
  server_port=$3
  server_count=$4
  server_wait=$5
  server_out=$6
  ip netns exec "$server_ns" "$XSH" "$PROBE" server "$server_host" "$server_port" "$server_count" "$server_wait" >"$server_out" 2>"$server_out.err" &
  SERVER_PID=$!
  i=0
  while ! grep -q '^ready ' "$server_out" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 80 ]; then
      cat "$server_out" "$server_out.err" >&2 2>/dev/null || true
      fail "udp server did not become ready in $server_ns"
    fi
    sleep 0.1
  done
}

finish_udp_server() {
  wait "$SERVER_PID" || true
  SERVER_PID=""
}

run_udp_client() {
  client_ns=$1
  local_host=$2
  local_port=$3
  dst_host=$4
  dst_port=$5
  client_count=$6
  client_wait=$7
  client_out=$8
  ip netns exec "$client_ns" "$XSH" "$PROBE" client "$local_host" "$local_port" "$dst_host" "$dst_port" "$client_count" "$client_wait" >"$client_out" 2>"$client_out.err" || {
    cat "$client_out" "$client_out.err" >&2 2>/dev/null || true
    fail "udp client failed in $client_ns"
  }
}

line_count() {
  grep -c "$1" "$2" 2>/dev/null || true
}

capture_start() {
  capture_ns=$1
  capture_if=$2
  capture_file=$3
  capture_count=$4
  shift 4
  ip netns exec "$capture_ns" timeout 15 tcpdump -i "$capture_if" -n -U -w "$capture_file" -c "$capture_count" "$@" >"$capture_file.out" 2>"$capture_file.err" &
  CAPTURE_PID=$!
  CAPTURE_PIDS="$CAPTURE_PIDS $CAPTURE_PID"
  i=0
  while [ ! -s "$capture_file" ]; do
    i=$((i + 1))
    if [ "$i" -ge 80 ]; then
      cat "$capture_file.err" >&2 2>/dev/null || true
      fail "tcpdump did not start on $capture_ns/$capture_if"
    fi
    sleep 0.1
  done
}

capture_wait() {
  capture_file=$1
  wait "$CAPTURE_PID" || true
  CAPTURE_PID=""
  [ -s "$capture_file" ] || fail "capture file is empty: $capture_file"
}
