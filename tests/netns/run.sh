#!/bin/sh
# xnet Linux namespace/NAT harness. Runs as root inside the pinned privileged
# Alpine container built from tests/netns/Dockerfile, with --network none.
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

NETNS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
XSH=${XNET_XSH:-/xsh}
PROBE="$NETNS_DIR/udp_probe"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/xnet-netns.XXXXXX")
NETNS_LIST=""
CAPTURE_PIDS=""
CAPTURE_PID=""
SERVER_PID=""
VETH_COUNTER=0

. "$NETNS_DIR/lib.sh"

cleanup() {
  status=$?
  trap - EXIT INT TERM
  for pid in $CAPTURE_PIDS; do kill "$pid" 2>/dev/null || true; done
  for ns in $NETNS_LIST; do ip netns del "$ns" 2>/dev/null || true; done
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
  log "host-addrs: $(ip -brief addr | tr '\n' ';')"
  log "apk-iproute2: $(apk info -e iproute2 2>/dev/null || printf absent)"
  log "apk-wireguard-tools: $(apk info -e wireguard-tools 2>/dev/null || printf absent)"
  log "apk-nftables: $(apk info -e nftables 2>/dev/null || printf absent)"
  log "apk-tcpdump: $(apk info -e tcpdump 2>/dev/null || printf absent)"
  log "iproute2-version: $(ip -V 2>&1 | head -1)"
  log "wg-version: $(wg --version 2>&1 | head -1)"
  log "nft-version: $(nft --version 2>&1 | head -1)"
  log "tcpdump-version: $(tcpdump --version 2>&1 | head -1)"
  log "xsh-version: $("$XSH" -V 2>&1 | head -1)"
  if command -v sha256sum >/dev/null 2>&1; then
    log "xsh-sha256: $(sha256sum "$XSH" | cut -d' ' -f1)"
  fi
  log "wireguard-module: $(test -d /sys/module/wireguard && printf loaded || printf absent)"
}

isolation_and_open_demo() {
  ns_add open-a
  ns_add open-b
  veth_pair open-a eth0 open-b eth0
  addr_add open-a 10.20.0.1/24 eth0
  addr_add open-b 10.20.0.2/24 eth0
  iface_up open-a eth0
  iface_up open-b eth0

  host_ns=$(readlink /proc/self/ns/net)
  a_ns=$(ip netns exec open-a readlink /proc/self/ns/net)
  b_ns=$(ip netns exec open-b readlink /proc/self/ns/net)
  [ "$host_ns" != "$a_ns" ] || fail "open-a shares the container namespace"
  [ "$a_ns" != "$b_ns" ] || fail "open-a and open-b share a namespace"
  if ip addr show 2>/dev/null | grep -q '10\.20\.0\.'; then
    fail "isolated address leaked into the container namespace"
  fi
  if ip route get 10.20.0.2 >/dev/null 2>&1; then
    fail "container namespace routes the isolated peer address"
  fi
  pass "namespace isolation (container, open-a, open-b are distinct netns; host cannot reach 10.20.0.2)"

  start_udp_server open-b 10.20.0.2 9200 1 1200 "$WORK/open-server.out"
  run_udp_client open-a 10.20.0.1 0 10.20.0.2 9200 1 800 "$WORK/open-client.out"
  finish_udp_server
  [ "$(line_count '^reply ' "$WORK/open-client.out")" = "1" ] || fail "open-path UDP echo failed"
  grep -q '^recv 1 10\.20\.0\.1 ' "$WORK/open-server.out" || fail "open-path source address was translated"
  pass "open network: direct UDP echo 10.20.0.1 -> 10.20.0.2 succeeds without NAT translation"

  unset host_ns a_ns b_ns
}

capture_demo() {
  capture_start open-b eth0 "$WORK/open.pcap" 2 udp port 9250
  start_udp_server open-b 10.20.0.2 9250 1 1200 "$WORK/capture-server.out"
  run_udp_client open-a 10.20.0.1 0 10.20.0.2 9250 1 800 "$WORK/capture-client.out"
  finish_udp_server
  capture_wait "$WORK/open.pcap"
  [ "$(line_count '^reply ' "$WORK/capture-client.out")" = "1" ] || fail "capture demo UDP echo failed"
  packets=$(tcpdump -r "$WORK/open.pcap" -nn 2>/dev/null | wc -l)
  [ "$packets" -ge 2 ] || fail "tcpdump capture saw fewer than two packets"
  grep -a -F -q 'xnet-probe' "$WORK/open.pcap" || fail "plaintext marker missing from open UDP capture"
  bytes=$(wc -c < "$WORK/open.pcap")
  log "capture: bytes=$bytes packets=$packets marker=xnet-probe:visible"
  log "capture-sample: $(tcpdump -r "$WORK/open.pcap" -nn 2>/dev/null | head -1)"
  pass "packet capture hook (tcpdump pcap) sees packets and plaintext marker on an unencrypted link"
}

wireguard_demo() {
  ns_add wg-a
  ns_add wg-b
  veth_pair wg-a eth0 wg-b eth0
  addr_add wg-a 10.30.0.1/24 eth0
  addr_add wg-b 10.30.0.2/24 eth0
  iface_up wg-a eth0
  iface_up wg-b eth0

  wg genkey > "$WORK/wga.key"
  wg genkey > "$WORK/wgb.key"
  chmod 600 "$WORK/wga.key" "$WORK/wgb.key"
  wg pubkey < "$WORK/wga.key" > "$WORK/wga.pub"
  wg pubkey < "$WORK/wgb.key" > "$WORK/wgb.pub"

  ip -n wg-a link add wg0 type wireguard
  ip -n wg-b link add wg0 type wireguard
  ip netns exec wg-a wg set wg0 private-key "$WORK/wga.key" listen-port 51820
  ip netns exec wg-b wg set wg0 private-key "$WORK/wgb.key" listen-port 51820
  addr_add wg-a 100.64.0.1/32 wg0
  addr_add wg-b 100.64.0.2/32 wg0
  iface_up wg-a wg0
  iface_up wg-b wg0
  ip -n wg-a route add 100.64.0.2/32 dev wg0
  ip -n wg-b route add 100.64.0.1/32 dev wg0
  ip netns exec wg-a wg set wg0 peer "$(cat "$WORK/wgb.pub")" endpoint 10.30.0.2:51820 allowed-ips 100.64.0.2/32
  ip netns exec wg-b wg set wg0 peer "$(cat "$WORK/wga.pub")" endpoint 10.30.0.1:51820 allowed-ips 100.64.0.1/32

  wg_link=$(ip -n wg-a link show wg0 | head -1)
  log "wireguard-link: $wg_link"
  pass "kernel WireGuard link creation (wg0 type wireguard in two netns)"

  capture_start wg-a eth0 "$WORK/wg.pcap" 4 udp port 51820
  start_udp_server wg-b 100.64.0.2 9260 1 3000 "$WORK/wg-server.out"
  run_udp_client wg-a 100.64.0.1 0 100.64.0.2 9260 1 3000 "$WORK/wg-client.out"
  finish_udp_server
  capture_wait "$WORK/wg.pcap"
  [ "$(line_count '^reply ' "$WORK/wg-client.out")" = "1" ] || fail "UDP echo over kernel WireGuard failed"
  handshake=$(ip netns exec wg-a wg show wg0 latest-handshakes | awk '{print $2}' | head -1)
  [ -n "$handshake" ] || fail "no WireGuard handshake recorded"
  [ "$handshake" != "0" ] || fail "WireGuard handshake timestamp is zero"
  if grep -a -F -q 'xnet-probe' "$WORK/wg.pcap"; then
    fail "plaintext probe marker visible in WireGuard capture"
  fi
  wg_packets=$(tcpdump -r "$WORK/wg.pcap" -nn 2>/dev/null | wc -l)
  log "wireguard-handshake: latest=$handshake"
  log "wireguard-capture: packets=$wg_packets marker=xnet-probe:absent"
  [ "$wg_packets" -ge 4 ] || fail "WireGuard capture saw fewer than four packets"
  pass "kernel WireGuard packet exchange over underlay with zero plaintext marker on the link"
}

nat_topology() {
  ns_add nat-r
  ns_add nat-c1
  ns_add nat-c2
  ns_add nat-srv
  veth_pair nat-r lan0 nat-c1 eth0
  veth_pair nat-r lan1 nat-c2 eth0
  veth_pair nat-r wan0 nat-srv eth0
  addr_add nat-r 10.10.0.1/24 lan0
  addr_add nat-r 10.11.0.1/24 lan1
  addr_add nat-r 203.0.113.1/24 wan0
  addr_add nat-c1 10.10.0.2/24 eth0
  addr_add nat-c2 10.11.0.2/24 eth0
  addr_add nat-srv 203.0.113.10/24 eth0
  addr_add nat-srv 203.0.113.11/24 eth0
  iface_up nat-r lan0
  iface_up nat-r lan1
  iface_up nat-r wan0
  iface_up nat-c1 eth0
  iface_up nat-c2 eth0
  iface_up nat-srv eth0
  ip -n nat-c1 route add default via 10.10.0.1
  ip -n nat-c2 route add default via 10.11.0.1
  ip -n nat-srv route add 100.64.0.0/24 via 203.0.113.1
  ip netns exec nat-r sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  v4_forward=$(ip netns exec nat-r sh -c 'cat /proc/sys/net/ipv4/ip_forward')
  [ "$v4_forward" = "1" ] || fail "router forwarding is not enabled"
}

nat_symmetric_demo() {
  cat > "$WORK/symmetric.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.10.0.2 oifname "wan0" meta l4proto udp snat to 203.0.113.1:31000-31999 random
  }
}
EOF
  nft_load nat-r "$WORK/symmetric.nft"
  start_udp_server nat-srv 203.0.113.10 9320 3 2000 "$WORK/symmetric-server-10.out"
  server10=$SERVER_PID
  start_udp_server nat-srv 203.0.113.11 9320 3 2000 "$WORK/symmetric-server-11.out"
  server11=$SERVER_PID
  i=0
  while [ "$i" -lt 6 ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then
      dst=203.0.113.10
    else
      dst=203.0.113.11
    fi
    run_udp_client nat-c1 10.10.0.2 30002 "$dst" 9320 1 900 "$WORK/symmetric-client-$i.out"
    if [ "$(line_count '^reply ' "$WORK/symmetric-client-$i.out")" != "1" ]; then
      log "symmetric-debug: dst=$dst client=$(tr '\n' ';' < "$WORK/symmetric-client-$i.out") client_err=$(tr '\n' ';' < "$WORK/symmetric-client-$i.out.err") server10=$(tr '\n' ';' < "$WORK/symmetric-server-10.out") server11=$(tr '\n' ';' < "$WORK/symmetric-server-11.out")"
      fail "symmetric NAT echo $i failed"
    fi
  done
  wait "$server10" || true
  wait "$server11" || true
  SERVER_PID=""
  cat "$WORK/symmetric-server-10.out" "$WORK/symmetric-server-11.out" > "$WORK/symmetric-server.out"
  ports=$(awk '/^recv / { print $4 }' "$WORK/symmetric-server.out" | sort -n)
  [ "$(printf '%s\n' "$ports" | wc -l)" = "6" ] || fail "symmetric NAT server saw the wrong packet count"
  bad_host=$(awk '/^recv / { print $3 }' "$WORK/symmetric-server.out" | grep -v '^203\.0\.113\.1$' || true)
  [ -z "$bad_host" ] || fail "symmetric NAT source address was not the router address"
  distinct=$(printf '%s\n' "$ports" | sort -u | wc -l)
  [ "$distinct" -ge 2 ] || fail "symmetric NAT mapping did not change across destinations"
  bad_port=$(printf '%s\n' "$ports" | awk '$1 < 31000 || $1 > 31999 { print }')
  [ -z "$bad_port" ] || fail "symmetric NAT source port fell outside the configured range"
  log "nat-symmetric: source=203.0.113.1 ports=$(printf '%s' "$ports" | tr '\n' ',') distinct=$distinct"
  pass "symmetric NAT: per-destination SNAT mapping changes source port and keeps the client behind the router"
  nft_flush nat-r
}

nat_cgnat_demo() {
  cat > "$WORK/cgnat.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.0.0.0/8 oifname "wan0" meta l4proto udp snat to 100.64.0.1:20000-20009
  }
}
EOF
  nft_load nat-r "$WORK/cgnat.nft"
  start_udp_server nat-srv 0.0.0.0 9330 2 2000 "$WORK/cgnat-server.out"
  run_udp_client nat-c1 10.10.0.2 0 203.0.113.10 9330 1 900 "$WORK/cgnat-client-1.out"
  run_udp_client nat-c2 10.11.0.2 0 203.0.113.10 9330 1 900 "$WORK/cgnat-client-2.out"
  finish_udp_server
  [ "$(line_count '^reply ' "$WORK/cgnat-client-1.out")" = "1" ] || fail "CGNAT client 1 echo failed"
  [ "$(line_count '^reply ' "$WORK/cgnat-client-2.out")" = "1" ] || fail "CGNAT client 2 echo failed"
  hosts=$(awk '/^recv / { print $3 }' "$WORK/cgnat-server.out" | sort -u)
  [ "$hosts" = "100.64.0.1" ] || fail "CGNAT shared address was not 100.64.0.1"
  ports=$(awk '/^recv / { print $4 }' "$WORK/cgnat-server.out" | sort -n)
  [ "$(printf '%s\n' "$ports" | wc -l)" = "2" ] || fail "CGNAT server saw the wrong packet count"
  distinct=$(printf '%s\n' "$ports" | sort -u | wc -l)
  [ "$distinct" = "2" ] || fail "CGNAT clients did not share the address with distinct ports"
  bad_port=$(printf '%s\n' "$ports" | awk '$1 < 20000 || $1 > 20009 { print }')
  [ -z "$bad_port" ] || fail "CGNAT source port fell outside the constrained range"
  log "nat-cgnat: shared=100.64.0.1 ports=$(printf '%s' "$ports" | tr '\n' ',') distinct=$distinct"
  pass "CGNAT-style masquerade: two clients share 100.64.0.1 within a bounded port range"
  nft_flush nat-r
}

nat_udp_blocked_demo() {
  cat > "$WORK/udp-blocked.nft" <<'EOF'
table ip filter {
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip protocol udp drop
  }
}
EOF
  nft_load nat-r "$WORK/udp-blocked.nft"
  start_udp_server nat-srv 0.0.0.0 9340 1 800 "$WORK/blocked-server.out"
  run_udp_client nat-c1 10.10.0.2 0 203.0.113.10 9340 1 600 "$WORK/blocked-client.out"
  finish_udp_server
  replies=$(line_count '^reply ' "$WORK/blocked-client.out")
  recvs=$(line_count '^recv ' "$WORK/blocked-server.out")
  [ "$replies" = "0" ] || fail "UDP was not blocked in the blocked scenario"
  [ "$recvs" = "0" ] || fail "blocked UDP reached the server"
  log "nat-udp-blocked: client_replies=$replies server_recvs=$recvs"
  pass "UDP-blocked network: forwarded UDP is dropped in the router namespace"
  nft_flush nat-r
}

environment_info
isolation_and_open_demo
capture_demo
wireguard_demo
nat_topology
nat_symmetric_demo
nat_cgnat_demo
nat_udp_blocked_demo
log "ALL NETNS HARNESS CHECKS PASSED"
