#!/bin/sh
# Runs the native adapter relay-mode receipt in real namespaces when the built
# adapter advertises --relay. Called by dev/n3/netns/inside.sh after it builds
# native/adapter/xnet-adapter. Writes $OUT/n3-netns-adapter.txt.
set -eu
N3=${N3:-/n3}
OUT=${N3_OUT:-$N3/out}
N3_SOURCE_COMMIT=${N3_SOURCE_COMMIT:-unknown}
export N3 OUT N3_SOURCE_COMMIT
export XSH="$N3/bin/xsh"
export XSH_MODULE_PATH="$N3/src"
export PATH="$N3/bin:$PATH"
ADAPTER=${1:-/run/n3net/xnet-adapter}
BASE=${WORK:-/run/n3net}
AWORK="$BASE/adapter"
CERT_DIR=$AWORK/certs
MARKER="XNET-PLAINTEXT-MARKER-7c91e4b2c3d5"
PIDS=""
NAMESPACES=""
VETH_COUNTER=30
mkdir -p "$AWORK" "$CERT_DIR"
chmod 700 "$AWORK"

fail() {
  printf 'FAIL adapter-receipt: %s\n' "$*" >&2
  for f in "$AWORK"/adapter-*.log "$AWORK"/relay.log "$AWORK"/pa.log "$AWORK"/pb.log; do
    if [ -f "$f" ]; then printf -- '--- %s ---\n' "$f" >&2; cat "$f" >&2; fi
  done
  exit 1
}

cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  sleep 0.1
  for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
  for ns in $NAMESPACES; do ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup EXIT

ns_add() {
  ip netns add "$1"
  NAMESPACES="$NAMESPACES $1"
  ip -n "$1" link set lo up
}

veth_pair() {
  left_ns=$1
  left_if=$2
  right_ns=$3
  right_if=$4
  VETH_COUNTER=$((VETH_COUNTER + 1))
  ip link add "va$VETH_COUNTER" type veth peer name "vb$VETH_COUNTER"
  ip link set "va$VETH_COUNTER" netns "$left_ns"
  ip link set "vb$VETH_COUNTER" netns "$right_ns"
  ip -n "$left_ns" link set "va$VETH_COUNTER" name "$left_if"
  ip -n "$right_ns" link set "vb$VETH_COUNTER" name "$right_if"
}

wait_for_log() {
  file=$1
  pattern=$2
  ticks=${3:-120}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    if grep -q -- "$pattern" "$file" 2>/dev/null; then return 0; fi
    i=$((i + 1))
    sleep 0.05
  done
  [ -f "$file" ] && cat "$file" >&2 || true
  fail "timeout waiting for $pattern in $file"
}

wait_for_file_text() {
  file=$1
  expected=$2
  ticks=${3:-160}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    if [ -f "$file" ] && [ "$(cat "$file")" = "$expected" ]; then return 0; fi
    i=$((i + 1))
    sleep 0.05
  done
  [ -f "$file" ] && cat "$file" >&2 || true
  fail "timeout waiting for $file to become $expected"
}

refresh_adapter() {
  pid=$1
  kill -HUP "$pid" 2>/dev/null || true
  sleep 0.2
}

state_value() {
  file=$1
  key=$2
  awk -F= -v k="$key" '$1 == k {print $2}' "$file" | head -1
}

handshake() {
  ns=$1
  ip netns exec "$ns" wg show wg0 latest-handshakes | awk 'NR==1 {print $2}'
}

veth_packets() {
  ns=$1
  ip -n "$ns" -s link show eth0 | awk 'NR==4 {print $2}'
}

write_header() {
  file=$1
  {
    echo "case=N3-D-NETNS-001"
    echo "title=direct and forced relay over native adapter and kernel WireGuard in real namespaces"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "source_commit=$N3_SOURCE_COMMIT"
    echo "image=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
    echo "kernel=$(uname -s) $(uname -r) $(uname -m)"
    echo "xsh_version=$("$XSH" -V 2>&1)"
    echo "xsh_sha256=$(sha256sum "$XSH" | cut -d' ' -f1)"
    echo "openssl_version=$(openssl version 2>&1)"
    echo "wg_version=$(wg --version 2>&1 | head -1)"
    echo "adapter_sha256=$(sha256sum "$ADAPTER" | cut -d' ' -f1)"
    echo "marker=$MARKER"
  } > "$file"
}

RECEIPT="$OUT/n3-netns-adapter.txt"
write_header "$RECEIPT"

openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/ca.key" 2>/dev/null
chmod 600 "$CERT_DIR/ca.key"
openssl req -x509 -new -key "$CERT_DIR/ca.key" -sha256 -days 3650 -subj "/CN=xnet-n3-dev-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$CERT_DIR/ca.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/server.key" 2>/dev/null
chmod 600 "$CERT_DIR/server.key"
cat > "$CERT_DIR/server-ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:relay.xnet.test,IP:127.0.0.1
EOF
openssl req -new -key "$CERT_DIR/server.key" -subj "/CN=relay.xnet.test" -out "$CERT_DIR/server.csr" 2>/dev/null
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -days 3650 -sha256 -extfile "$CERT_DIR/server-ext.cnf" -out "$CERT_DIR/server.pem" 2>/dev/null
GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')

ns_add na
ns_add nb
ns_add nr
veth_pair na eth0 nb eth0
veth_pair na eth1 nr eth0
veth_pair nb eth1 nr eth1
ip -n na addr add 10.90.0.1/24 dev eth0
ip -n nb addr add 10.90.0.2/24 dev eth0
ip -n na addr add 10.91.0.1/24 dev eth1
ip -n nr addr add 10.91.0.2/24 dev eth0
ip -n nb addr add 10.92.0.1/24 dev eth1
ip -n nr addr add 10.92.0.2/24 dev eth1
for pair in "na eth0" "nb eth0" "na eth1" "nr eth0" "nb eth1" "nr eth1"; do
  set -- $pair
  ip -n "$1" link set "$2" up
done

cat > "$AWORK/relay.json" <<EOF
{"relay":"relay-a","listen_host":"0.0.0.0","listen_port":18443,"cert_chain":"$CERT_DIR/server.pem","key":"$CERT_DIR/server.key","grant_key":"$GRANT_KEY","quota_capacity":1048576,"quota_per_second":1048576,"binding_ms":60000,"endpoints":{"alpha":"192.0.2.10:51820","beta":"192.0.2.11:51821"}}
EOF
rm -f "$AWORK/relay.stop" "$AWORK/relay.log"
ip netns exec nr "$XSH" "$N3/src/relay/relay.xsh" --config "$AWORK/relay.json" --stop-file "$AWORK/relay.stop" > "$AWORK/relay.log" 2>&1 &
RELAY_PID=$!
PIDS="$PIDS $RELAY_PID"
wait_for_log "$AWORK/relay.log" "relay listening=" 120

(cd "$AWORK" && umask 077 && wg genkey > alpha.key && wg pubkey < alpha.key > alpha.pub)
(cd "$AWORK" && umask 077 && wg genkey > beta.key && wg pubkey < beta.key > beta.pub)
ALPHA_PUB=$(cat "$AWORK/alpha.pub")
BETA_PUB=$(cat "$AWORK/beta.pub")
"$XSH" "$N3/dev/n3/netns/grant.xsh" "$GRANT_KEY" alpha "$AWORK/grant-alpha.bin" >/dev/null
"$XSH" "$N3/dev/n3/netns/grant.xsh" "$GRANT_KEY" beta "$AWORK/grant-beta.bin" >/dev/null

ip -n na link add wg0 type wireguard
ip -n nb link add wg0 type wireguard
ip netns exec na wg set wg0 private-key "$AWORK/alpha.key" listen-port 51821 peer "$BETA_PUB" endpoint 127.0.0.1:51820 allowed-ips 100.64.0.2/32
ip netns exec nb wg set wg0 private-key "$AWORK/beta.key" listen-port 51821 peer "$ALPHA_PUB" endpoint 127.0.0.1:51820 allowed-ips 100.64.0.1/32
ip -n na addr add 100.64.0.1/24 dev wg0
ip -n nb addr add 100.64.0.2/24 dev wg0
ip -n na link set wg0 up
ip -n nb link set wg0 up

cat > "$AWORK/block-na.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.90.0.2 counter drop
  }
}
EOF
cat > "$AWORK/block-nb.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.90.0.1 counter drop
  }
}
EOF
ip netns exec na nft -f "$AWORK/block-na.nft"
ip netns exec nb nft -f "$AWORK/block-nb.nft"

ip netns exec na sleep 300 &
ADAPTER_NA_PID=$!
PIDS="$PIDS $ADAPTER_NA_PID"
ip netns exec nb sleep 300 &
ADAPTER_NB_PID=$!
PIDS="$PIDS $ADAPTER_NB_PID"
cat > "$AWORK/path-a.json" <<EOF
{"device":"alpha","peer":"beta","adapter_pid":$ADAPTER_NA_PID,"path_file":"$AWORK/path-a","candidates":["10.90.0.2:52900"],"relay_ready":true,"probe_interval_ms":100,"direct_peer":"10.90.0.2:51900"}
EOF
cat > "$AWORK/path-b.json" <<EOF
{"device":"beta","peer":"alpha","adapter_pid":$ADAPTER_NB_PID,"path_file":"$AWORK/path-b","candidates":["10.90.0.1:52900"],"relay_ready":true,"probe_interval_ms":100,"direct_peer":"10.90.0.1:51900"}
EOF
rm -f "$AWORK/pa.stop" "$AWORK/pb.stop" "$AWORK/path-a" "$AWORK/path-b"
ip netns exec na "$XSH" "$N3/src/path/agent.xsh" --config "$AWORK/path-a.json" --listen 10.90.0.1:52900 --stop-file "$AWORK/pa.stop" > "$AWORK/pa.log" 2>&1 &
PATHA_PID=$!
PIDS="$PIDS $PATHA_PID"
ip netns exec nb "$XSH" "$N3/src/path/agent.xsh" --config "$AWORK/path-b.json" --listen 10.90.0.2:52900 --stop-file "$AWORK/pb.stop" > "$AWORK/pb.log" 2>&1 &
PATHB_PID=$!
PIDS="$PIDS $PATHB_PID"
wait_for_file_text "$AWORK/path-a" "mode=relay"
wait_for_file_text "$AWORK/path-b" "mode=relay"

ip netns exec na "$ADAPTER" --wg-bind 127.0.0.1:51820 --wg-upstream 127.0.0.1:51821 \
  --underlay-bind 10.90.0.1:51900 --underlay-peer 10.90.0.2:51900 \
  --state "$AWORK/alpha.state" --peer-device beta --relay 10.91.0.2:18443 \
  --relay-ca "$CERT_DIR/ca.pem" --relay-name relay.xnet.test --relay-device alpha \
  --grant-file "$AWORK/grant-alpha.bin" --mode relay --path-file "$AWORK/path-a" \
  > "$AWORK/adapter-alpha.log" 2>&1 &
ALPHA_ADAPTER_PID=$!
PIDS="$PIDS $ALPHA_ADAPTER_PID"
ip netns exec nb "$ADAPTER" --wg-bind 127.0.0.1:51820 --wg-upstream 127.0.0.1:51821 \
  --underlay-bind 10.90.0.2:51900 --underlay-peer 10.90.0.1:51900 \
  --state "$AWORK/beta.state" --peer-device alpha --relay 10.92.0.2:18443 \
  --relay-ca "$CERT_DIR/ca.pem" --relay-name relay.xnet.test --relay-device beta \
  --grant-file "$AWORK/grant-beta.bin" --mode relay --path-file "$AWORK/path-b" \
  > "$AWORK/adapter-beta.log" 2>&1 &
BETA_ADAPTER_PID=$!
PIDS="$PIDS $BETA_ADAPTER_PID"
i=0
while [ "$i" -lt 100 ]; do
  [ -f "$AWORK/alpha.state" ] && [ -f "$AWORK/beta.state" ] && break
  i=$((i + 1))
  sleep 0.1
done
[ -f "$AWORK/alpha.state" ] || fail "adapter alpha state missing"
[ -f "$AWORK/beta.state" ] || fail "adapter beta state missing"

run_udp_echo() {
  phase=$1
  ip netns exec nb "$XSH" "$N3/dev/n3/netns/echo.xsh" udp-server 100.64.0.2 9000 1 > "$AWORK/udp-$phase.log" 2>&1 &
  sp=$!
  wait_for_log "$AWORK/udp-$phase.log" "ready" 100
  ip netns exec na "$XSH" "$N3/dev/n3/netns/echo.xsh" udp-client 100.64.0.2 9000 "$MARKER" > "$AWORK/udp-client-$phase.log" 2>&1
  grep '^PASS ' "$AWORK/udp-client-$phase.log" >> "$RECEIPT"
  wait "$sp" || true
}

run_tcp_echo() {
  phase=$1
  ip netns exec nb "$XSH" "$N3/dev/n3/netns/echo.xsh" tcp-server 100.64.0.2 9001 > "$AWORK/tcp-$phase.log" 2>&1 &
  sp=$!
  wait_for_log "$AWORK/tcp-$phase.log" "ready" 100
  ip netns exec na "$XSH" "$N3/dev/n3/netns/echo.xsh" tcp-client 100.64.0.2 9001 "$MARKER" > "$AWORK/tcp-client-$phase.log" 2>&1
  grep '^PASS ' "$AWORK/tcp-client-$phase.log" >> "$RECEIPT"
  wait "$sp" || true
}

run_udp_echo relay
run_tcp_echo relay
HS_A1=$(handshake na)
HS_B1=$(handshake nb)
[ -n "$HS_A1" ] && [ "$HS_A1" != "0" ] || fail "no handshake in na during forced relay"
[ -n "$HS_B1" ] && [ "$HS_B1" != "0" ] || fail "no handshake in nb during forced relay"
refresh_adapter "$ALPHA_ADAPTER_PID"
refresh_adapter "$BETA_ADAPTER_PID"
RELAY_TX1=$(state_value "$AWORK/alpha.state" relay_frames_tx)
RELAY_RX1=$(state_value "$AWORK/beta.state" relay_frames_rx)
[ "${RELAY_TX1:-0}" -gt 0 ] || fail "adapter relay_frames_tx did not increase"
echo "PASS netns-adapter forced-relay udp+tcp echo marker_roundtrip=yes handshake_a=$HS_A1 handshake_b=$HS_B1 relay_frames_tx=$RELAY_TX1 relay_frames_rx=$RELAY_RX1" >> "$RECEIPT"
ip netns exec na nft list chain inet directblock output > "$AWORK/na-nft.txt"
grep -q 'packets [1-9]' "$AWORK/na-nft.txt" || fail "direct UDP block did not drop packets"
echo "PASS netns-adapter direct-blocked nft_drops_observed=yes" >> "$RECEIPT"
echo "PASS netns-adapter path files relay mode=relay both sides" >> "$RECEIPT"

VETH_BEFORE=$(veth_packets na)
ip netns exec na nft delete table inet directblock
ip netns exec nb nft delete table inet directblock
wait_for_file_text "$AWORK/path-a" "mode=direct peer=10.90.0.2:51900"
wait_for_file_text "$AWORK/path-b" "mode=direct peer=10.90.0.1:51900"
sleep 1
run_udp_echo direct
run_tcp_echo direct
VETH_AFTER=$(veth_packets na)
[ "${VETH_AFTER:-0}" -gt "${VETH_BEFORE:-0}" ] || fail "direct veth packets did not increase"
HS_A2=$(handshake na)
HS_B2=$(handshake nb)
[ "$HS_A1" = "$HS_A2" ] || fail "handshake in na changed across migration"
[ "$HS_B1" = "$HS_B2" ] || fail "handshake in nb changed across migration"
refresh_adapter "$ALPHA_ADAPTER_PID"
refresh_adapter "$BETA_ADAPTER_PID"
RELAY_TX2=$(state_value "$AWORK/alpha.state" relay_frames_tx)
RELAY_RX2=$(state_value "$AWORK/beta.state" relay_frames_rx)
[ "$RELAY_TX1" = "$RELAY_TX2" ] || fail "relay frames changed during direct traffic"
[ "$RELAY_RX1" = "$RELAY_RX2" ] || fail "relay receive frames changed during direct traffic"
echo "PASS netns-adapter direct-upgrade udp+tcp echo marker_roundtrip=yes handshake_preserved=$HS_A1" >> "$RECEIPT"
echo "PASS netns-adapter direct-veth-packets before=$VETH_BEFORE after=$VETH_AFTER increased=yes" >> "$RECEIPT"
echo "PASS netns-adapter relay-counters-unchanged relay_frames_tx=$RELAY_TX2 relay_frames_rx=$RELAY_RX2" >> "$RECEIPT"

touch "$AWORK/pa.stop" "$AWORK/pb.stop"
kill -TERM "$ALPHA_ADAPTER_PID" "$BETA_ADAPTER_PID" 2>/dev/null || true
sleep 0.3
touch "$AWORK/relay.stop"
set +e
wait "$RELAY_PID"
RELAY_RC=$?
set -e
[ "$RELAY_RC" -eq 0 ] || fail "relay exited $RELAY_RC"
marker_hits=$(grep -a -c -- "$MARKER" "$AWORK/relay.log" || true)
[ "$marker_hits" -eq 0 ] || fail "relay log contains marker"
echo "PASS netns-adapter relay-log marker_hits=$marker_hits" >> "$RECEIPT"
{
  echo "--- relay log (headers only) ---"
  grep '^relay ' "$AWORK/relay.log"
  echo "--- adapter alpha state ---"
  cat "$AWORK/alpha.state"
  echo "--- adapter beta state ---"
  cat "$AWORK/beta.state"
  echo "--- path agent logs ---"
  cat "$AWORK/pa.log" "$AWORK/pb.log"
} >> "$RECEIPT"
passes=$(grep -c '^PASS ' "$RECEIPT")
echo "total_pass=$passes" >> "$RECEIPT"
echo "adapter-receipt: passes=$passes"
