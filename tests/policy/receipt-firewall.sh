#!/bin/sh
# xnet N1-C-NEG-001 receipt harness: default deny and route isolation on the
# real Linux dataplane. Runs as root inside the pinned privileged Alpine
# container with --network none; never touches the host network namespace.
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
NETNS_DIR="$ROOT/tests/netns"
XSH=${XNET_XSH:-/xsh}
PROBE="$NETNS_DIR/udp_probe"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/xnet-firewall.XXXXXX")
NETNS_LIST=""
CAPTURE_PIDS=""
CAPTURE_PID=""
SERVER_PID=""
VETH_COUNTER=0
TCP_PIDS=""
CAPTURE_PID2=""
CAPTURE_PKTS="0"

. "$NETNS_DIR/lib.sh"

cleanup() {
  status=$?
  trap - EXIT INT TERM
  for pid in $CAPTURE_PIDS $CAPTURE_PID $CAPTURE_PID2 $TCP_PIDS $SERVER_PID; do
    kill "$pid" 2>/dev/null || true
  done
  for ns in $NETNS_LIST; do
    ip netns del "$ns" 2>/dev/null || true
  done
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT INT TERM

environment_info() {
  log "== environment =="
  log "kernel: $(uname -s) $(uname -r) $(uname -m)"
  log "alpine-release: $(cat /etc/alpine-release 2>/dev/null || printf unknown)"
  log "host-netns: $(readlink /proc/self/ns/net)"
  log "host-links: $(ip -brief link | tr '\n' ';')"
  log "apk-iproute2: $(apk info -e iproute2 2>/dev/null || printf absent)"
  log "apk-wireguard-tools: $(apk info -e wireguard-tools 2>/dev/null || printf absent)"
  log "apk-nftables: $(apk info -e nftables 2>/dev/null || printf absent)"
  log "apk-tcpdump: $(apk info -e tcpdump 2>/dev/null || printf absent)"
  log "iproute2-version: $(ip -V 2>&1 | head -1)"
  log "wg-version: $(wg --version 2>&1 | head -1)"
  log "nft-version: $(nft --version 2>&1 | head -1)"
  log "tcpdump-version: $(tcpdump --version 2>&1 | head -2 | tr '\n' ' ')"
  log "xsh-version: $("$XSH" -V 2>&1 | head -1)"
  if command -v sha256sum >/dev/null 2>&1; then
    log "xsh-sha256: $(sha256sum "$XSH" | cut -d' ' -f1)"
  fi
  log "wireguard-module: $(test -d /sys/module/wireguard && printf loaded || printf absent)"
}

write_inputs() {
  cat > "$WORK/devices.json" <<'EOF'
[
  {"device": "alpha", "v4": "100.64.0.1", "v6": "fd00::1", "active": true},
  {"device": "beta", "v4": "100.64.0.2", "v6": "fd00::2", "active": true},
  {"device": "gamma", "v4": "100.64.0.3", "v6": "fd00::3", "active": true}
]
EOF
  cat > "$WORK/policy.json" <<'EOF'
{
  "rules": [
    {"id": "deny-mysql", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 3306, "last": 3306}], "action": "deny"},
    {"id": "allow-mysql", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 3306, "last": 3306}], "action": "accept"},
    {"id": "allow-ssh", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 22, "last": 22}], "action": "accept"},
    {"id": "allow-http", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 80, "last": 80}], "action": "accept"},
    {"id": "allow-alt-http", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 8080, "last": 8080}], "action": "accept"},
    {"id": "allow-udp-echo", "sources": ["alpha"], "destinations": ["beta"], "protocol": "udp", "ports": [{"first": 9999, "last": 9999}], "action": "accept"}
  ]
}
EOF
  cat > "$WORK/empty-policy.json" <<'EOF'
{"rules": []}
EOF
  cat > "$WORK/wildcard-policy.json" <<'EOF'
{
  "rules": [
    {"id": "wildcard-udp", "sources": ["*"], "destinations": ["beta"], "protocol": "udp", "ports": [{"first": 9999, "last": 9999}], "action": "accept"}
  ]
}
EOF
  cat > "$WORK/bad-policy.json" <<'EOF'
{"rules": [{"id": "bad", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 30, "last": 20}], "action": "accept"}]}
EOF
}

setup_topology() {
  ns_add a
  ns_add b
  ns_add c
  veth_pair a eth0 b eth0
  veth_pair b eth1 c eth0
  addr_add a 10.99.1.1/24 eth0
  addr_add b 10.99.1.2/24 eth0
  addr_add b 10.99.2.2/24 eth1
  addr_add c 10.99.2.3/24 eth0
  iface_up a eth0
  iface_up b eth0
  iface_up b eth1
  iface_up c eth0
  for ns in a b c; do
    ip netns exec "$ns" sysctl -q -w net.ipv4.ip_forward=0
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.all.forwarding=0
  done

  wg genkey > "$WORK/a.key"
  wg genkey > "$WORK/b.key"
  wg genkey > "$WORK/c.key"
  chmod 600 "$WORK/a.key" "$WORK/b.key" "$WORK/c.key"
  wg pubkey < "$WORK/a.key" > "$WORK/a.pub"
  wg pubkey < "$WORK/b.key" > "$WORK/b.pub"
  wg pubkey < "$WORK/c.key" > "$WORK/c.pub"

  for ns in a b c; do
    ip -n "$ns" link add wg0 type wireguard
  done
  ip netns exec a wg set wg0 private-key "$WORK/a.key" listen-port 51820
  ip netns exec b wg set wg0 private-key "$WORK/b.key" listen-port 51820
  ip netns exec c wg set wg0 private-key "$WORK/c.key" listen-port 51820
  addr_add a 100.64.0.1/32 wg0
  addr_add a fd00::1/128 wg0
  addr_add b 100.64.0.2/32 wg0
  addr_add b fd00::2/128 wg0
  addr_add c 100.64.0.3/32 wg0
  addr_add c fd00::3/128 wg0
  iface_up a wg0
  iface_up b wg0
  iface_up c wg0

  ip -n a route add 100.64.0.2/32 dev wg0
  ip -n a -6 route add fd00::2/128 dev wg0
  ip -n b route add 100.64.0.1/32 dev wg0
  ip -n b -6 route add fd00::1/128 dev wg0
  ip -n b route add 100.64.0.3/32 dev wg0
  ip -n b -6 route add fd00::3/128 dev wg0
  ip -n c route add 100.64.0.2/32 dev wg0
  ip -n c -6 route add fd00::2/128 dev wg0

  ip netns exec a wg set wg0 peer "$(cat "$WORK/b.pub")" endpoint 10.99.1.2:51820 allowed-ips 100.64.0.2/32,fd00::2/128
  ip netns exec b wg set wg0 peer "$(cat "$WORK/a.pub")" endpoint 10.99.1.1:51820 allowed-ips 100.64.0.1/32,fd00::1/128
  ip netns exec b wg set wg0 peer "$(cat "$WORK/c.pub")" endpoint 10.99.2.3:51820 allowed-ips 100.64.0.3/32,fd00::3/128,100.64.0.99/32
  ip netns exec c wg set wg0 peer "$(cat "$WORK/b.pub")" endpoint 10.99.2.2:51820 allowed-ips 100.64.0.2/32,fd00::2/128
  pass "topology: namespaces a,b,c with veth 10.99.1.0/24 and 10.99.2.0/24 and kernel WireGuard wg0"
}

start_listeners() {
  for port in 22 23 80 3306 8080; do
    ip netns exec b busybox nc -lk -p "$port" -e /bin/cat >"$WORK/nc-$port.out" 2>"$WORK/nc-$port.err" &
    TCP_PIDS="$TCP_PIDS $!"
  done
  sleep 0.5
  pass "listeners: busybox nc TCP echo on b ports 22,23,80,3306,8080"
}

tcp_allowed() {
  label=$1
  ns=$2
  src=$3
  dst=$4
  port=$5
  marker="allow-$port"
  out=""
  if [ -n "$src" ]; then
    out=$(ip netns exec "$ns" sh -c "printf '%s' '$marker' | timeout 3 busybox nc -n -w 1 -s '$src' '$dst' '$port'" 2>/dev/null) || true
  else
    out=$(ip netns exec "$ns" sh -c "printf '%s' '$marker' | timeout 3 busybox nc -n -w 1 '$dst' '$port'" 2>/dev/null) || true
  fi
  [ "$out" = "$marker" ] || fail "$label: expected TCP $port echo '$marker', got '$out'"
  pass "$label: TCP $port from $src to $dst reached listener"
}

tcp_dropped() {
  label=$1
  ns=$2
  src=$3
  dst=$4
  port=$5
  marker="drop-$port"
  out=""
  if [ -n "$src" ]; then
    out=$(ip netns exec "$ns" sh -c "printf '%s' '$marker' | timeout 3 busybox nc -n -w 1 -s '$src' '$dst' '$port'" 2>/dev/null) || true
  else
    out=$(ip netns exec "$ns" sh -c "printf '%s' '$marker' | timeout 3 busybox nc -n -w 1 '$dst' '$port'" 2>/dev/null) || true
  fi
  [ -z "$out" ] || fail "$label: TCP $port unexpectedly returned '$out'"
  pass "$label: TCP $port from $src to $dst timed out with no reply"
}

udp_allowed() {
  label=$1
  ns=$2
  src=$3
  dst=$4
  port=$5
  out_prefix=$6
  start_udp_server b "$dst" "$port" 1 2000 "$WORK/$out_prefix-server.out"
  run_udp_client "$ns" "$src" 0 "$dst" "$port" 1 2000 "$WORK/$out_prefix-client.out"
  finish_udp_server
  [ "$(line_count '^reply ' "$WORK/$out_prefix-client.out")" = "1" ] || fail "$label: UDP $port echo failed"
  pass "$label: UDP $port from $src ($ns) to $dst received echo reply"
}

udp_dropped() {
  label=$1
  ns=$2
  src=$3
  dst=$4
  port=$5
  out_prefix=$6
  start_udp_server b "$dst" "$port" 1 1500 "$WORK/$out_prefix-server.out"
  run_udp_client "$ns" "$src" 0 "$dst" "$port" 1 600 "$WORK/$out_prefix-client.out"
  finish_udp_server
  [ "$(line_count '^reply ' "$WORK/$out_prefix-client.out")" = "0" ] || fail "$label: UDP $port unexpectedly replied"
  pass "$label: UDP $port from $src ($ns) to $dst received no reply"
}

apply_firewall() {
  ip netns exec b "$XSH" "$ROOT/src/policy/apply_firewall.xsh" \
    --interface wg0 --self beta --policy "$1" --devices "$WORK/devices.json"
}

clear_firewall() {
  ip netns exec b "$XSH" "$ROOT/src/policy/apply_firewall.xsh" --clear
}

capture_b_start() {
  file=$1
  shift
  ip netns exec b timeout 3 tcpdump -i wg0 -n -U -c 1 -w "$file" "$@" >"$file.out" 2>"$file.err" &
  CAPTURE_PID2=$!
  sleep 0.5
}

capture_b_finish() {
  file=$1
  wait "$CAPTURE_PID2" || true
  CAPTURE_PID2=""
  CAPTURE_PKTS=$(tcpdump -r "$file" -nn 2>/dev/null | wc -l | tr -d ' ')
  log "capture packets=$CAPTURE_PKTS filter-file=$file"
}

check_routes() {
  log "== route isolation =="
  for ns in a b c; do
    log "$ns sysctl ip_forward=$(ip netns exec "$ns" sysctl -n net.ipv4.ip_forward 2>/dev/null || printf unknown)"
    log "$ns sysctl ipv6.forwarding=$(ip netns exec "$ns" sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || printf unknown)"
    [ "$(ip netns exec "$ns" sysctl -n net.ipv4.ip_forward)" = "0" ] || fail "$ns ipv4 forwarding is not 0"
    [ "$(ip netns exec "$ns" sysctl -n net.ipv6.conf.all.forwarding)" = "0" ] || fail "$ns ipv6 forwarding is not 0"
  done
  for ns in a b c; do
    v4=$(ip -n "$ns" route show)
    v6=$(ip -n "$ns" -6 route show)
    log "$ns ipv4-routes: $(printf '%s' "$v4" | tr '\n' ';')"
    log "$ns ipv6-routes: $(printf '%s' "$v6" | tr '\n' ';')"
    if printf '%s\n' "$v4" | grep -q '^default '; then fail "$ns has an IPv4 default route"; fi
    if printf '%s\n' "$v6" | grep -q '^default '; then fail "$ns has an IPv6 default route"; fi
  done
  underlay_a=$(ip -n a route get 10.99.1.2)
  mesh_a=$(ip -n a route get 100.64.0.2)
  underlay_b=$(ip -n b route get 10.99.1.1)
  mesh_b=$(ip -n b route get 100.64.0.1)
  mesh_v6_a=$(ip -n a -6 route get fd00::2)
  underlay_nonmesh=$(ip -n a route get 192.0.2.1 2>&1 || true)
  log "a route get 10.99.1.2: $underlay_a"
  log "a route get 100.64.0.2: $mesh_a"
  log "b route get 10.99.1.1: $underlay_b"
  log "b route get 100.64.0.1: $mesh_b"
  log "a ipv6 route get fd00::2: $mesh_v6_a"
  log "a route get 192.0.2.1: $underlay_nonmesh"
  if ! printf '%s\n' "$underlay_a" | grep -q 'dev eth0'; then fail "a underlay does not route via eth0"; fi
  if printf '%s\n' "$underlay_a" | grep -q 'dev wg0'; then fail "a underlay routes through wg0"; fi
  if ! printf '%s\n' "$underlay_b" | grep -q 'dev eth0'; then fail "b underlay does not route via eth0"; fi
  if printf '%s\n' "$underlay_b" | grep -q 'dev wg0'; then fail "b underlay routes through wg0"; fi
  if ! printf '%s\n' "$mesh_a" | grep -q 'dev wg0'; then fail "a mesh v4 route does not use wg0"; fi
  if ! printf '%s\n' "$mesh_b" | grep -q 'dev wg0'; then fail "b mesh v4 route does not use wg0"; fi
  if ! printf '%s\n' "$mesh_v6_a" | grep -q 'dev wg0'; then fail "a mesh v6 route does not use wg0"; fi
  if printf '%s\n' "$underlay_nonmesh" | grep -q 'dev wg0'; then fail "a routes an external address through wg0"; fi
  wg0_v4_a=$(ip -n a route show dev wg0)
  wg0_v6_a=$(ip -n a -6 route show dev wg0)
  wg0_v4_b=$(ip -n b route show dev wg0)
  wg0_v6_b=$(ip -n b -6 route show dev wg0)
  log "a wg0 routes: $(printf '%s' "$wg0_v4_a" | tr '\n' ';') ipv6=$(printf '%s' "$wg0_v6_a" | tr '\n' ';')"
  log "b wg0 routes: $(printf '%s' "$wg0_v4_b" | tr '\n' ';') ipv6=$(printf '%s' "$wg0_v6_b" | tr '\n' ';')"
  for prefix in $(printf '%s\n' "$wg0_v4_a" | awk '{print $1}'); do
    case "$prefix" in
      100.64.0.2|100.64.0.2/32) ;;
      *) fail "a has unexpected wg0 IPv4 route $prefix" ;;
    esac
  done
  for prefix in $(printf '%s\n' "$wg0_v6_a" | awk '{print $1}'); do
    case "$prefix" in
      fd00::1|fd00::1/128|fd00::2|fd00::2/128) ;;
      *) fail "a has unexpected wg0 IPv6 route $prefix" ;;
    esac
  done
  for prefix in $(printf '%s\n' "$wg0_v4_b" | awk '{print $1}'); do
    case "$prefix" in
      100.64.0.1|100.64.0.1/32|100.64.0.3|100.64.0.3/32) ;;
      *) fail "b has unexpected wg0 IPv4 route $prefix" ;;
    esac
  done
  for prefix in $(printf '%s\n' "$wg0_v6_b" | awk '{print $1}'); do
    case "$prefix" in
      fd00::1|fd00::1/128|fd00::2|fd00::2/128|fd00::3|fd00::3/128) ;;
      *) fail "b has unexpected wg0 IPv6 route $prefix" ;;
    esac
  done
  pass "route isolation: no default routes, forwarding disabled, only /32 and /128 mesh routes use wg0, underlay stays on eth0"
}

main() {
  environment_info
  write_inputs
  setup_topology
  check_routes
  start_listeners

  log "== baseline before firewall =="
  tcp_allowed "baseline" a 100.64.0.1 100.64.0.2 22
  tcp_allowed "baseline" a 100.64.0.1 100.64.0.2 23
  tcp_allowed "baseline" a 100.64.0.1 100.64.0.2 3306
  tcp_allowed "baseline" c 100.64.0.3 100.64.0.2 22
  tcp_allowed "baseline-ipv6" a fd00::1 fd00::2 22
  tcp_allowed "baseline-ipv6" a fd00::1 fd00::2 23
  tcp_allowed "baseline-ipv6" a fd00::1 fd00::2 3306
  tcp_allowed "baseline-ipv6" c fd00::3 fd00::2 22
  udp_allowed "baseline" a 100.64.0.1 100.64.0.2 53 base53
  udp_allowed "baseline-ipv6" a fd00::1 fd00::2 53 base53v6
  pass "baseline: a and c reach b over WireGuard v4 and v6 before the firewall, including open listeners on denied ports"

  log "== malformed CLI input =="
  if apply_firewall "$WORK/bad-policy.json" 2>"$WORK/bad.err"; then
    fail "malformed policy was accepted"
  fi
  log "bad-policy stderr: $(cat "$WORK/bad.err")"
  grep -q 'apply_firewall:' "$WORK/bad.err" || fail "malformed policy produced no diagnostic"
  pass "malformed policy refused with diagnostic and nonzero exit"
  if ip netns exec b "$XSH" "$ROOT/src/policy/apply_firewall.xsh" --interface wg0 2>"$WORK/missing.err"; then
    fail "missing required options were accepted"
  fi
  log "missing-args stderr: $(cat "$WORK/missing.err")"
  grep -q 'apply_firewall:' "$WORK/missing.err" || fail "missing options produced no diagnostic"
  pass "missing required options refused with diagnostic and nonzero exit"

  ln -s "$WORK/policy.json" "$WORK/policy-link.json"
  ln -s "$WORK/devices.json" "$WORK/devices-link.json"
  mkfifo "$WORK/policy.fifo"
  if apply_firewall "$WORK/policy-link.json" 2>"$WORK/symlink.err"; then
    fail "symlinked policy file was accepted"
  fi
  log "symlink-policy stderr: $(cat "$WORK/symlink.err")"
  grep -q 'apply_firewall:' "$WORK/symlink.err" || fail "symlinked policy produced no diagnostic"
  if ip netns exec b "$XSH" "$ROOT/src/policy/apply_firewall.xsh"       --interface wg0 --self beta --policy "$WORK/policy.json" --devices "$WORK/devices-link.json" 2>"$WORK/symlink-dev.err"; then
    fail "symlinked devices file was accepted"
  fi
  log "symlink-devices stderr: $(cat "$WORK/symlink-dev.err")"
  grep -q 'apply_firewall:' "$WORK/symlink-dev.err" || fail "symlinked devices produced no diagnostic"
  if ip netns exec b timeout 5 "$XSH" "$ROOT/src/policy/apply_firewall.xsh"       --interface wg0 --self beta --policy "$WORK/policy.fifo" --devices "$WORK/devices.json" 2>"$WORK/fifo.err"; then
    fail "FIFO policy file was accepted"
  fi
  log "fifo stderr: $(cat "$WORK/fifo.err")"
  grep -q 'apply_firewall:' "$WORK/fifo.err" || fail "FIFO policy produced no diagnostic"
  if apply_firewall "$WORK" 2>"$WORK/dir.err"; then
    fail "directory policy path was accepted"
  fi
  log "directory stderr: $(cat "$WORK/dir.err")"
  grep -q 'apply_firewall:' "$WORK/dir.err" || fail "directory policy produced no diagnostic"
  if apply_firewall /dev/null 2>"$WORK/chr.err"; then
    fail "character device policy path was accepted"
  fi
  log "char-device stderr: $(cat "$WORK/chr.err")"
  grep -q 'apply_firewall:' "$WORK/chr.err" || fail "character device policy produced no diagnostic"
  head -c 4194305 /dev/zero > "$WORK/huge-policy.json"
  if apply_firewall "$WORK/huge-policy.json" 2>"$WORK/huge.err"; then
    fail "oversized policy file was accepted"
  fi
  log "oversized stderr: $(cat "$WORK/huge.err")"
  grep -q 'apply_firewall:' "$WORK/huge.err" || fail "oversized policy produced no diagnostic"
  if ip netns exec b nft list ruleset | grep -q 'table inet xnet'; then
    fail "malformed inputs created table xnet"
  fi
  pass "symlink, FIFO, directory, device and >4 MiB policy/devices inputs refused with diagnostics; no table created"

  log "== apply firewall policy on b =="
  apply_firewall "$WORK/policy.json"
  pass "apply_firewall applied policy on b for self beta (table xnet)"
  apply_firewall "$WORK/policy.json"
  log "== nft ruleset on b after idempotent replace =="
  ip netns exec b nft list ruleset
  tables=$(ip netns exec b nft list ruleset | grep -c '^table inet xnet' || true)
  [ "$tables" = "1" ] || fail "expected one xnet table after idempotent replace, got $tables"
  pass "apply is idempotent: one xnet table remains after a second apply"

  log "== allowed traffic after apply =="
  tcp_allowed "allowed" a 100.64.0.1 100.64.0.2 22
  tcp_allowed "allowed" a 100.64.0.1 100.64.0.2 80
  tcp_allowed "allowed" a 100.64.0.1 100.64.0.2 8080
  tcp_allowed "allowed-ipv6" a fd00::1 fd00::2 22
  tcp_allowed "allowed-ipv6" a fd00::1 fd00::2 80
  tcp_allowed "allowed-ipv6" a fd00::1 fd00::2 8080
  udp_allowed "allowed" a 100.64.0.1 100.64.0.2 9999 allow9999
  udp_allowed "allowed-ipv6" a fd00::1 fd00::2 9999 allow9999v6

  log "== denied traffic after apply =="
  tcp_dropped "denied" a 100.64.0.1 100.64.0.2 23
  tcp_dropped "denied-explicit-first-match" a 100.64.0.1 100.64.0.2 3306
  local23=$(ip netns exec b sh -c "printf 'local' | timeout 2 busybox nc -n -w 1 100.64.0.2 23" 2>/dev/null || true)
  [ "$local23" = "local" ] || fail "listener on b port 23 is not alive"
  pass "listener on b port 23 is alive locally while remote wg0 traffic is dropped"
  udp_dropped "denied-udp" a 100.64.0.1 100.64.0.2 53 drop53
  capture_b_start "$WORK/denied-v6-port.pcap" ip6 and src host fd00::1 and tcp dst port 23
  tcp_dropped "denied-ipv6-port" a fd00::1 fd00::2 23
  capture_b_finish "$WORK/denied-v6-port.pcap"
  denied_v6_port_pkts=$CAPTURE_PKTS
  log "capture b wg0 fd00::1 tcp/23 packets=$denied_v6_port_pkts"
  [ "$denied_v6_port_pkts" -ge 1 ] || fail "IPv6 denied-port packet did not reach wg0"
  pass "denied IPv6 destination port: TCP 23 from fd00::1 to fd00::2 reached wg0 and was dropped"
  tcp_dropped "denied-explicit-first-match-ipv6" a fd00::1 fd00::2 3306
  udp_dropped "denied-udp-ipv6" a fd00::1 fd00::2 53 drop53v6

  log "== source policy and spoofing =="
  capture_b_start "$WORK/unlisted.pcap" ip src 100.64.0.3 and tcp dst port 22
  tcp_dropped "unlisted-peer" c 100.64.0.3 100.64.0.2 22
  capture_b_finish "$WORK/unlisted.pcap"
  unlisted_pkts=$CAPTURE_PKTS
  log "capture b wg0 src 100.64.0.3 tcp/22 packets=$unlisted_pkts"
  [ "$unlisted_pkts" -ge 1 ] || fail "unlisted peer packet did not reach wg0 before firewall drop"
  pass "firewall source match: packet from gamma arrived on wg0 but was dropped (no alpha source match)"
  capture_b_start "$WORK/unlisted-v6.pcap" ip6 and src host fd00::3 and tcp dst port 22
  tcp_dropped "unlisted-ipv6" c fd00::3 fd00::2 22
  capture_b_finish "$WORK/unlisted-v6.pcap"
  unlisted_v6_pkts=$CAPTURE_PKTS
  log "capture b wg0 src fd00::3 tcp/22 packets=$unlisted_v6_pkts"
  [ "$unlisted_v6_pkts" -ge 1 ] || fail "IPv6 unlisted peer packet did not reach wg0 before firewall drop"
  pass "firewall source match: IPv6 packet from fd00::3 arrived on wg0 but was dropped (no alpha IPv6 source match)"

  ip -n c addr add 100.64.0.1/32 dev lo
  capture_b_start "$WORK/spoof.pcap" ip src 100.64.0.1 and tcp dst port 22
  tcp_dropped "spoof-alpha" c 100.64.0.1 100.64.0.2 22
  capture_b_finish "$WORK/spoof.pcap"
  spoof_pkts=$CAPTURE_PKTS
  log "capture b wg0 src 100.64.0.1 tcp/22 packets=$spoof_pkts"
  [ "$spoof_pkts" = "0" ] || fail "spoofed source 100.64.0.1 reached wg0 on b"
  pass "WireGuard allowed-ips rejects gamma using alpha's source address 100.64.0.1"
  ip -n c addr del 100.64.0.1/32 dev lo

  ip -n c addr add 100.64.0.99/32 dev lo
  capture_b_start "$WORK/unbound.pcap" ip src 100.64.0.99 and tcp dst port 22
  tcp_dropped "unbound-source" c 100.64.0.99 100.64.0.2 22
  capture_b_finish "$WORK/unbound.pcap"
  unbound_pkts=$CAPTURE_PKTS
  log "capture b wg0 src 100.64.0.99 tcp/22 packets=$unbound_pkts"
  [ "$unbound_pkts" -ge 1 ] || fail "unbound source packet did not reach wg0"
  pass "firewall source match: packet with unbound source 100.64.0.99 reached wg0 and was dropped"
  ip -n c addr del 100.64.0.99/32 dev lo

  ip -n c addr add fd00::1/128 dev lo
  capture_b_start "$WORK/spoof-v6.pcap" ip6 and src host fd00::1 and tcp dst port 22
  tcp_dropped "spoof-alpha-ipv6" c fd00::1 fd00::2 22
  capture_b_finish "$WORK/spoof-v6.pcap"
  spoof_v6_pkts=$CAPTURE_PKTS
  log "capture b wg0 src fd00::1 tcp/22 packets=$spoof_v6_pkts"
  [ "$spoof_v6_pkts" = "0" ] || fail "spoofed IPv6 source fd00::1 reached wg0 on b"
  pass "WireGuard allowed-ips rejects gamma using alpha's IPv6 source address fd00::1"
  ip -n c addr del fd00::1/128 dev lo

  log "== empty policy default deny =="
  apply_firewall "$WORK/empty-policy.json"
  tcp_dropped "empty-policy" a 100.64.0.1 100.64.0.2 22
  tcp_dropped "empty-policy-ipv6" a fd00::1 fd00::2 22
  pass "empty policy denies v4 and v6 traffic from alpha to beta port 22 (default deny)"

  log "== wildcard source rule over IPv4 and IPv6 =="
  apply_firewall "$WORK/wildcard-policy.json"
  udp_allowed "wildcard-ipv4" a 100.64.0.1 100.64.0.2 9999 wild4
  udp_allowed "wildcard-ipv6" c fd00::3 fd00::2 9999 wild6
  tcp_dropped "wildcard-denies-other" a 100.64.0.1 100.64.0.2 22
  pass "wildcard source rule accepts UDP 9999 from any listed device over IPv4 and IPv6 and leaves other ports to default deny"

  log "== clear firewall and positive control =="
  clear_firewall
  pass "clear removed the xnet table"
  if ip netns exec b nft list ruleset | grep -q 'table inet xnet'; then
    fail "table xnet still present after clear"
  fi
  pass "nft list ruleset on b has no table xnet after clear"
  clear_firewall
  pass "clear is idempotent when table xnet is absent"
  tcp_allowed "after-clear" a 100.64.0.1 100.64.0.2 23
  tcp_allowed "after-clear" a 100.64.0.1 100.64.0.2 3306
  tcp_allowed "after-clear-ipv6" a fd00::1 fd00::2 23
  tcp_allowed "after-clear-ipv6" a fd00::1 fd00::2 3306
  udp_allowed "after-clear" a 100.64.0.1 100.64.0.2 53 after53
  udp_allowed "after-clear-ipv6" a fd00::1 fd00::2 53 after53v6
  pass "positive control: previously denied v4 and v6 ports 23, 3306 and UDP 53 work after clear"
  log "ALL FIREWALL RECEIPT CHECKS PASSED"
}

main
