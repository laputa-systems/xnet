#!/bin/sh
# Adapter-based N3-D-NETNS-001 receipt: two namespaces run kernel WireGuard
# through xnet-adapter instances bound to the relay service with controller
# grants. Direct UDP between the namespaces is dropped by nft (forced relay),
# mesh UDP/TCP echoes must cross the TLS relay; then the force-relay rules are
# removed and the path agents switch both adapters to direct, after which
# traffic must move over the direct veth with the relay frame counters
# unchanged and the WireGuard handshake preserved.
# Writes $OUT/n3-netns-adapter-relay.txt. Dev-only: stock wg, nft, tcpdump.
set -eu
N3=${N3:-/n3}
OUT=${N3_OUT:-$N3/out}
N3_SOURCE_COMMIT=${N3_SOURCE_COMMIT:-unknown}
ADAPTER_SOURCE=${1:-/run/n3net/xnet-adapter}
KEYTOOL_SOURCE=${2:-/run/n3net/xnet-keytool}
export N3 OUT N3_SOURCE_COMMIT
export XSH="$N3/bin/xsh"
export XSH_MODULE_PATH="$N3/src"
export PATH="$N3/bin:$PATH"
BASE=${WORK:-/run/n3net}
AWORK=${AWORK:-$BASE/adapter}
CERT_DIR=$AWORK/certs
MARKER="XNET-PLAINTEXT-MARKER-7c91e4b2c3d5"
STUN_OBSERVED=${N3_STUN_OBSERVED:-unknown}
PIDS=""
NAMESPACES=""
CAP_PID=""
VETH_COUNTER=30
mkdir -p "$AWORK" "$CERT_DIR"
chmod 700 "$AWORK"

cp "$ADAPTER_SOURCE" "$AWORK/xnet-adapter"
cp "$KEYTOOL_SOURCE" "$AWORK/xnet-keytool"
chmod 755 "$AWORK/xnet-adapter" "$AWORK/xnet-keytool"
ADAPTER=$AWORK/xnet-adapter
KEYTOOL=$AWORK/xnet-keytool
"$KEYTOOL" ed-keygen > "$AWORK/ed-alpha.txt"
"$KEYTOOL" ed-keygen > "$AWORK/ed-beta.txt"
ALPHA_SEED=$(sed -n 's/^ed_seed=//p' "$AWORK/ed-alpha.txt")
ALPHA_ED_PUB=$(sed -n 's/^ed_public=//p' "$AWORK/ed-alpha.txt")
BETA_SEED=$(sed -n 's/^ed_seed=//p' "$AWORK/ed-beta.txt")
BETA_ED_PUB=$(sed -n 's/^ed_public=//p' "$AWORK/ed-beta.txt")
[ -n "$ALPHA_SEED" ] && [ -n "$BETA_SEED" ] || fail "keytool produced no ed25519 seeds"
[ -n "$ALPHA_ED_PUB" ] && [ -n "$BETA_ED_PUB" ] || fail "keytool produced no ed25519 public keys"

fail() {
  printf 'FAIL adapter-receipt: %s\n' "$*" >&2
  for f in "$AWORK"/adapter-alpha.log "$AWORK"/adapter-beta.log "$AWORK"/relay.log \
    "$AWORK"/pa.log "$AWORK"/pb.log "$AWORK"/udp-client-*.log "$AWORK"/tcp-client-*.log \
    "$AWORK"/udp-*.log "$AWORK"/tcp-*.log; do
    if [ -f "$f" ]; then printf -- '--- %s ---\n' "$f" >&2; cat "$f" >&2; fi
  done
  for f in "$AWORK"/alpha.state "$AWORK"/beta.state "$AWORK"/path-a "$AWORK"/path-b; do
    if [ -f "$f" ]; then printf -- '--- %s ---\n' "$f" >&2; cat "$f" >&2; fi
  done
  for pf in "$AWORK"/*.pcap; do
    [ -f "$pf" ] || continue
    printf -- '--- %s size=%s ---\n' "$pf" "$(wc -c < "$pf" | tr -d ' ')" >&2
    cat "$pf.log" >&2 2>/dev/null || true
    tcpdump -r "$pf" -nn 2>&1 | head -8 >&2 || true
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
  wfl_file=$1
  wfl_pattern=$2
  wfl_ticks=${3:-120}
  wfl_i=0
  while [ "$wfl_i" -lt "$wfl_ticks" ]; do
    if grep -q -- "$wfl_pattern" "$wfl_file" 2>/dev/null; then return 0; fi
    wfl_i=$((wfl_i + 1))
    sleep 0.05
  done
  [ -f "$wfl_file" ] && cat "$wfl_file" >&2 || true
  fail "timeout waiting for $wfl_pattern in $wfl_file"
}

wait_for_file_text() {
  wft_file=$1
  wft_expected=$2
  wft_ticks=${3:-200}
  wft_i=0
  while [ "$wft_i" -lt "$wft_ticks" ]; do
    if [ -f "$wft_file" ] && [ "$(cat "$wft_file")" = "$wft_expected" ]; then return 0; fi
    wft_i=$((wft_i + 1))
    sleep 0.05
  done
  [ -f "$wft_file" ] && cat "$wft_file" >&2 || true
  fail "timeout waiting for $wft_file to become $wft_expected"
}

state_value() {
  awk -F= -v k="$2" '$1 == k {print $2}' "$1" | head -1
}

refresh_adapter() {
  kill -HUP "$1" 2>/dev/null || true
  sleep 0.3
  [ -f "$2" ] || fail "missing adapter state $2"
}

wait_for_adapter_mode() {
  wam_state=$1
  wam_expected=$2
  wam_i=0
  while [ "$wam_i" -lt 120 ]; do
    wam_mode=$(state_value "$wam_state" mode)
    if [ "$wam_mode" = "$wam_expected" ]; then return 0; fi
    wam_i=$((wam_i + 1))
    sleep 0.1
  done
  cat "$wam_state" >&2 2>/dev/null || true
  fail "adapter state $wam_state did not become mode=$wam_expected"
}

handshake_ts() {
  ip netns exec "$1" wg show wg0 latest-handshakes 2>/dev/null | awk 'NR==1 {print $2}'
}

wait_handshake() {
  wh_ns=$1
  wh_i=0
  while [ "$wh_i" -lt 150 ]; do
    wh_ts=$(handshake_ts "$wh_ns")
    if [ -n "$wh_ts" ] && [ "$wh_ts" != "0" ]; then printf '%s\n' "$wh_ts"; return 0; fi
    wh_i=$((wh_i + 1))
    sleep 0.1
  done
  fail "no WireGuard handshake in $wh_ns"
}

veth_stat() {
  ip netns exec "$1" cat "/sys/class/net/$2/statistics/$3"
}

capture_begin() {
  cb_ns=$1
  cb_if=$2
  cb_file=$3
  shift 3
  rm -f "$cb_file" "$cb_file.log"
  ip netns exec "$cb_ns" tcpdump -i "$cb_if" --immediate-mode -s 0 -U -w "$cb_file" "$@" > "$cb_file.log" 2>&1 &
  CAP_PID=$!
  PIDS="$PIDS $CAP_PID"
  wait_for_log "$cb_file.log" "listening on" 120
}

capture_end() {
  sleep 0.5
  kill -INT "$CAP_PID" 2>/dev/null || true
  wait "$CAP_PID" 2>/dev/null || true
  CAP_PID=""
  [ -s "$1" ] || fail "capture file is empty: $1"
}

pcap_count() {
  (tcpdump -r "$1" -nn "$2" 2>/dev/null || true) | wc -l | tr -d ' '
}

pcap_marker_hits() {
  grep -a -F -c -- "$MARKER" "$1" || true
}

pcap_tls_handshake_records() {
  pth_hex=$(od -An -v -tx1 "$1" | tr '\n' ' ' | tr -s ' ')
  printf '%s' "$pth_hex" | grep -o '16 03 0[123]' | wc -l | tr -d ' '
}

pcap_tls_appdata_records() {
  pta_hex=$(od -An -v -tx1 "$1" | tr '\n' ' ' | tr -s ' ')
  printf '%s' "$pta_hex" | grep -o '17 03 03' | wc -l | tr -d ' '
}

run_udp_echo() {
  rue_phase=$1
  ip netns exec nb "$XSH" "$N3/dev/n3/netns/echo.xsh" udp-server 100.64.0.2 9000 1 > "$AWORK/udp-$rue_phase.log" 2>&1 &
  rue_server=$!
  wait_for_log "$AWORK/udp-$rue_phase.log" "^ready " 120
  ip netns exec na "$XSH" "$N3/dev/n3/netns/echo.xsh" udp-client 100.64.0.2 9000 "$MARKER" > "$AWORK/udp-client-$rue_phase.log" 2>&1
  grep '^PASS ' "$AWORK/udp-client-$rue_phase.log" >> "$RECEIPT"
  set +e
  wait "$rue_server"
  rue_rc=$?
  set -e
  [ "$rue_rc" -eq 0 ] || fail "udp echo server in nb exited $rue_rc during $rue_phase"
}

run_tcp_echo() {
  rte_phase=$1
  ip netns exec nb "$XSH" "$N3/dev/n3/netns/echo.xsh" tcp-server 100.64.0.2 9001 > "$AWORK/tcp-$rte_phase.log" 2>&1 &
  rte_server=$!
  wait_for_log "$AWORK/tcp-$rte_phase.log" "^ready " 120
  ip netns exec na "$XSH" "$N3/dev/n3/netns/echo.xsh" tcp-client 100.64.0.2 9001 "$MARKER" > "$AWORK/tcp-client-$rte_phase.log" 2>&1
  grep '^PASS ' "$AWORK/tcp-client-$rte_phase.log" >> "$RECEIPT"
  set +e
  wait "$rte_server"
  rte_rc=$?
  set -e
  [ "$rte_rc" -eq 0 ] || fail "tcp echo server in nb exited $rte_rc during $rte_phase"
}

RECEIPT="$OUT/n3-netns-adapter-relay.txt"

# Dev-only TLS material with SAN relay.xnet.test for the relay service.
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
openssl verify -CAfile "$CERT_DIR/ca.pem" -verify_hostname relay.xnet.test "$CERT_DIR/server.pem" >/dev/null
GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')
CERT_INFO=$(openssl x509 -in "$CERT_DIR/server.pem" -noout -subject -issuer -fingerprint -sha256 2>&1)
ADAPTER_HELP=$("$ADAPTER" --help 2>&1 || true)
ADAPTER_SHA=$(sha256sum "$ADAPTER" | cut -d' ' -f1)
KEYTOOL_SHA=$(sha256sum "$KEYTOOL" | cut -d' ' -f1)

{
  echo "case=N3-D-NETNS-001"
  echo "title=direct and forced relay over native adapter and kernel WireGuard in real namespaces"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "source_commit=$N3_SOURCE_COMMIT"
  echo "image=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
  echo "kernel=$(uname -s) $(uname -r) $(uname -m)"
  echo "xsh_version=$("$XSH" -V 2>&1)"
  echo "xsht_version=$("$XSHT" -V 2>&1)"
  echo "xsh_sha256=$(sha256sum "$XSH" | cut -d' ' -f1)"
  echo "openssl_version=$(openssl version 2>&1)"
  echo "wg_version=$(wg --version 2>&1 | head -1)"
  echo "nft_version=$(nft --version 2>&1)"
  echo "ip_version=$(ip -V 2>&1)"
  echo "tcpdump_version=$( (tcpdump --version 2>&1 || true) | head -1 )"
  echo "adapter_sha256=$ADAPTER_SHA"
  echo "keytool_sha256=$KEYTOOL_SHA"
  echo "adapter_help=$ADAPTER_HELP"
  echo "marker=$MARKER"
  echo "certificate=$CERT_INFO"
  echo "related_evidence=n3-netns-stun-path.txt stun_observed_through_masquerade_nat=$STUN_OBSERVED"
} > "$RECEIPT"
echo "PASS netns-adapter build adapter_sha256=$ADAPTER_SHA keytool_sha256=$KEYTOOL_SHA" >> "$RECEIPT"

# WireGuard keys from the reviewed keytool, cross-checked with stock wg pubkey.
"$KEYTOOL" wg-keygen > "$AWORK/alpha-keygen.txt"
"$KEYTOOL" wg-keygen > "$AWORK/beta-keygen.txt"
sed -n 's/^wg_private=//p' "$AWORK/alpha-keygen.txt" > "$AWORK/alpha.key"
sed -n 's/^wg_public=//p' "$AWORK/alpha-keygen.txt" > "$AWORK/alpha.pub"
sed -n 's/^wg_private=//p' "$AWORK/beta-keygen.txt" > "$AWORK/beta.key"
sed -n 's/^wg_public=//p' "$AWORK/beta-keygen.txt" > "$AWORK/beta.pub"
chmod 600 "$AWORK/alpha.key" "$AWORK/beta.key" "$AWORK/alpha.pub" "$AWORK/beta.pub"
ALPHA_PUB=$(cat "$AWORK/alpha.pub")
BETA_PUB=$(cat "$AWORK/beta.pub")
[ -n "$ALPHA_PUB" ] && [ -n "$BETA_PUB" ] || fail "keytool produced no public keys"
[ "$(wg pubkey < "$AWORK/alpha.key")" = "$ALPHA_PUB" ] || fail "keytool alpha public key does not match wg pubkey"
[ "$(wg pubkey < "$AWORK/beta.key")" = "$BETA_PUB" ] || fail "keytool beta public key does not match wg pubkey"
echo "PASS netns-adapter keytool wg-keygen cross-check public_keys_match_wg_pubkey=yes" >> "$RECEIPT"

# Namespaces: na <-> nb direct veth, both <-> nr (relay service).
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

# Relay service with synthetic endpoints for both devices.
cat > "$AWORK/relay.json" <<EOF
{"relay":"relay-a","listen_host":"0.0.0.0","listen_port":18443,"cert_chain":"$CERT_DIR/server.pem","key":"$CERT_DIR/server.key","grant_key":"$GRANT_KEY","quota_capacity":1048576,"quota_per_second":1048576,"binding_ms":600000,"max_connections":64,"handshake_timeout_ms":5000,"idle_timeout_ms":120000,"endpoints":{"alpha":"192.0.2.10:51820","beta":"192.0.2.11:51821"}}
EOF
chmod 600 "$AWORK/relay.json"
rm -f "$AWORK/relay.stop" "$AWORK/relay.log"
ip netns exec nr "$XSH" "$N3/src/relay/relay.xsh" --config "$AWORK/relay.json" --stop-file "$AWORK/relay.stop" > "$AWORK/relay.log" 2>&1 &
RELAY_PID=$!
PIDS="$PIDS $RELAY_PID"
wait_for_log "$AWORK/relay.log" "relay listening=" 120
capture_begin nr eth0 "$AWORK/relay-tls.pcap" tcp port 18443
CAP_REL_TLS=$CAP_PID

# Grants issued through contracts.relay.issue_grant (dev XSH helper).
"$XSH" "$N3/dev/n3/netns/grant.xsh" "$GRANT_KEY" alpha "$AWORK/grant-alpha.bin" > "$AWORK/grant-alpha.log"
"$XSH" "$N3/dev/n3/netns/grant.xsh" "$GRANT_KEY" beta "$AWORK/grant-beta.bin" > "$AWORK/grant-beta.log"
[ -s "$AWORK/grant-alpha.bin" ] && [ -s "$AWORK/grant-beta.bin" ] || fail "grant helper produced no tokens"
echo "PASS netns-adapter grants issued alpha_bytes=$(wc -c < "$AWORK/grant-alpha.bin" | tr -d ' ') beta_bytes=$(wc -c < "$AWORK/grant-beta.bin" | tr -d ' ')" >> "$RECEIPT"

# Kernel WireGuard peers point at the local adapters; adapters own the underlay.
ip -n na link add wg0 type wireguard
ip -n nb link add wg0 type wireguard
ip netns exec na wg set wg0 private-key "$AWORK/alpha.key" listen-port 51821 \
  peer "$BETA_PUB" endpoint 127.0.0.1:51820 allowed-ips 100.64.0.2/32
ip netns exec nb wg set wg0 private-key "$AWORK/beta.key" listen-port 51821 \
  peer "$ALPHA_PUB" endpoint 127.0.0.1:51820 allowed-ips 100.64.0.1/32
ip -n na addr add 100.64.0.1/24 dev wg0
ip -n nb addr add 100.64.0.2/24 dev wg0
ip -n na link set wg0 up
ip -n nb link set wg0 up

# Forced relay: all direct UDP to the peer's direct address is dropped.
cat > "$AWORK/force-na.nft" <<'EOF'
table inet force_relay {
  chain out {
    type filter hook output priority filter; policy accept;
    meta l4proto udp ip daddr 10.90.0.2 counter drop
  }
}
EOF
cat > "$AWORK/force-nb.nft" <<'EOF'
table inet force_relay {
  chain out {
    type filter hook output priority filter; policy accept;
    meta l4proto udp ip daddr 10.90.0.1 counter drop
  }
}
EOF
ip netns exec na nft -f "$AWORK/force-na.nft"
ip netns exec nb nft -f "$AWORK/force-nb.nft"

# Path agents probe the direct candidates (blocked by nft) and keep the path
# file at mode=relay; when the block is removed they answer and upgrade direct.
ip netns exec na sleep 300 &
ANCHOR_A_PID=$!
PIDS="$PIDS $ANCHOR_A_PID"
ip netns exec nb sleep 300 &
ANCHOR_B_PID=$!
PIDS="$PIDS $ANCHOR_B_PID"
cat > "$AWORK/path-a.json" <<EOF
{"device":"alpha","peer":"beta","adapter_pid":$ANCHOR_A_PID,"path_file":"$AWORK/path-a","candidates":["10.90.0.2:52900"],"relay_ready":true,"probe_interval_ms":300,"control_seed":"$ALPHA_SEED","peer_control_key":"$BETA_ED_PUB","keytool_binary":"$KEYTOOL","fallback_mode":"relay","direct_peer":"10.90.0.2:51900"}
EOF
cat > "$AWORK/path-b.json" <<EOF
{"device":"beta","peer":"alpha","adapter_pid":$ANCHOR_B_PID,"path_file":"$AWORK/path-b","candidates":["10.90.0.1:52900"],"relay_ready":true,"probe_interval_ms":300,"control_seed":"$BETA_SEED","peer_control_key":"$ALPHA_ED_PUB","keytool_binary":"$KEYTOOL","fallback_mode":"relay","direct_peer":"10.90.0.1:51900"}
EOF
chmod 600 "$AWORK/path-a.json" "$AWORK/path-b.json"
rm -f "$AWORK/pa.stop" "$AWORK/pb.stop" "$AWORK/path-a" "$AWORK/path-b"
ip netns exec na "$XSH" "$N3/src/path/agent.xsh" --config "$AWORK/path-a.json" --listen 10.90.0.1:52900 --stop-file "$AWORK/pa.stop" > "$AWORK/pa.log" 2>&1 &
PATHA_PID=$!
PIDS="$PIDS $PATHA_PID"
ip netns exec nb "$XSH" "$N3/src/path/agent.xsh" --config "$AWORK/path-b.json" --listen 10.90.0.2:52900 --stop-file "$AWORK/pb.stop" > "$AWORK/pb.log" 2>&1 &
PATHB_PID=$!
PIDS="$PIDS $PATHB_PID"
wait_for_file_text "$AWORK/path-a" "mode=relay" 160
wait_for_file_text "$AWORK/path-b" "mode=relay" 160
[ "$(stat -c '%a' "$AWORK/path-a")" = "600" ] || fail "path-a mode is not 0600"
[ "$(stat -c '%a' "$AWORK/path-b")" = "600" ] || fail "path-b mode is not 0600"

# Adapters start in relay mode with the path file attached.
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
while [ "$i" -lt 120 ]; do
  [ -f "$AWORK/alpha.state" ] && [ -f "$AWORK/beta.state" ] && break
  i=$((i + 1))
  sleep 0.1
done
[ -f "$AWORK/alpha.state" ] || fail "adapter alpha state missing"
[ -f "$AWORK/beta.state" ] || fail "adapter beta state missing"
wait_for_adapter_mode "$AWORK/alpha.state" "relay"
wait_for_adapter_mode "$AWORK/beta.state" "relay"
CONNECTS_A1=0
CONNECTS_B1=0
i=0
while [ "$i" -lt 120 ]; do
  refresh_adapter "$ALPHA_ADAPTER_PID" "$AWORK/alpha.state"
  refresh_adapter "$BETA_ADAPTER_PID" "$AWORK/beta.state"
  CONNECTS_A1=$(state_value "$AWORK/alpha.state" relay_connects)
  CONNECTS_B1=$(state_value "$AWORK/beta.state" relay_connects)
  if [ "${CONNECTS_A1:-0}" -ge 1 ] && [ "${CONNECTS_B1:-0}" -ge 1 ]; then break; fi
  i=$((i + 1))
done
[ "${CONNECTS_A1:-0}" -ge 1 ] || fail "alpha adapter did not connect to the relay"
[ "${CONNECTS_B1:-0}" -ge 1 ] || fail "beta adapter did not connect to the relay"
echo "PASS netns-adapter forced-relay adapter-bound relay_connects_alpha=$CONNECTS_A1 relay_connects_beta=$CONNECTS_B1" >> "$RECEIPT"

# Forced relay captures: direct veth and inner wg0 positive control; the relay
# TLS link capture has been running since before the adapters connected.
capture_begin na eth0 "$AWORK/relay-direct-eth0.pcap"
CAP_REL_DIRECT=$CAP_PID
capture_begin na wg0 "$AWORK/relay-wg0.pcap"
CAP_REL_WG=$CAP_PID

run_udp_echo relay
run_tcp_echo relay
CAP_PID=$CAP_REL_DIRECT
capture_end "$AWORK/relay-direct-eth0.pcap"
CAP_PID=$CAP_REL_WG
capture_end "$AWORK/relay-wg0.pcap"
CAP_PID=$CAP_REL_TLS
capture_end "$AWORK/relay-tls.pcap"

HS_A1=$(wait_handshake na)
HS_B1=$(wait_handshake nb)
[ -n "$HS_A1" ] && [ "$HS_A1" != "0" ] || fail "no handshake in na during forced relay"
[ -n "$HS_B1" ] && [ "$HS_B1" != "0" ] || fail "no handshake in nb during forced relay"

rel_direct_udp=$(pcap_count "$AWORK/relay-direct-eth0.pcap" "udp and host 10.90.0.2")
[ "$rel_direct_udp" -eq 0 ] || fail "direct UDP observed on a eth0 during forced relay ($rel_direct_udp packets)"
ip netns exec na nft list chain inet force_relay out > "$AWORK/na-nft.txt"
ip netns exec nb nft list chain inet force_relay out > "$AWORK/nb-nft.txt"
grep -q 'packets [1-9]' "$AWORK/na-nft.txt" || fail "force_relay in na dropped no packets"
grep -q 'packets [1-9]' "$AWORK/nb-nft.txt" || fail "force_relay in nb dropped no packets"
NA_DROPS=$(sed -n 's/.*counter packets \([0-9][0-9]*\).*/\1/p' "$AWORK/na-nft.txt" | head -1)
NB_DROPS=$(sed -n 's/.*counter packets \([0-9][0-9]*\).*/\1/p' "$AWORK/nb-nft.txt" | head -1)

rel_tls_packets=$(pcap_count "$AWORK/relay-tls.pcap" "tcp port 18443")
[ "$rel_tls_packets" -gt 0 ] || fail "no relay TLS packets captured on nr eth0"
rel_tls_marker=$(pcap_marker_hits "$AWORK/relay-tls.pcap")
[ "$rel_tls_marker" -eq 0 ] || fail "relay TLS capture contains the plaintext marker"
rel_tls_hs=$(pcap_tls_handshake_records "$AWORK/relay-tls.pcap")
rel_tls_app=$(pcap_tls_appdata_records "$AWORK/relay-tls.pcap")
[ "$rel_tls_hs" -gt 0 ] || fail "relay TLS capture has no TLS handshake records"
[ "$rel_tls_app" -gt 0 ] || fail "relay TLS capture has no TLS application-data records"
wg_marker=$(pcap_marker_hits "$AWORK/relay-wg0.pcap")
[ "$wg_marker" -gt 0 ] || fail "inner wg0 capture lacks the plaintext marker positive control"

refresh_adapter "$ALPHA_ADAPTER_PID" "$AWORK/alpha.state"
refresh_adapter "$BETA_ADAPTER_PID" "$AWORK/beta.state"
cp "$AWORK/alpha.state" "$AWORK/alpha-relay.state"
cp "$AWORK/beta.state" "$AWORK/beta-relay.state"
RELAY_TX_A1=$(state_value "$AWORK/alpha.state" relay_frames_tx)
RELAY_RX_A1=$(state_value "$AWORK/alpha.state" relay_frames_rx)
RELAY_TX_B1=$(state_value "$AWORK/beta.state" relay_frames_tx)
RELAY_RX_B1=$(state_value "$AWORK/beta.state" relay_frames_rx)
[ "${RELAY_TX_A1:-0}" -gt 0 ] || fail "alpha adapter relay_frames_tx is zero"
[ "${RELAY_RX_B1:-0}" -gt 0 ] || fail "beta adapter relay_frames_rx is zero"
WG_TX_A=$(state_value "$AWORK/alpha.state" from_wg_pkts)
WG_RX_A=$(state_value "$AWORK/alpha.state" from_underlay_pkts)
[ "${WG_TX_A:-0}" -gt 0 ] || fail "alpha adapter forwarded no wg packets over the relay"
[ "${WG_RX_A:-0}" -gt 0 ] || fail "alpha adapter received no wg packets over the relay"

{
  echo "PASS netns-adapter forced-relay nft-direct-udp-drops alpha=$NA_DROPS beta=$NB_DROPS blocked=yes"
  echo "PASS netns-adapter forced-relay capture a-eth0 direct_udp_packets=$rel_direct_udp"
  echo "PASS netns-adapter forced-relay capture relay-link packets=$rel_tls_packets tls_handshake_records=$rel_tls_hs tls_appdata_records=$rel_tls_app tls_only=yes marker_hits=$rel_tls_marker"
  echo "PASS netns-adapter forced-relay capture a-wg0 marker_hits=$wg_marker inner_plaintext_control=yes"
  echo "PASS netns-adapter forced-relay handshake a=$HS_A1 b=$HS_B1"
  echo "PASS netns-adapter forced-relay adapter-state relay_frames_tx_alpha=$RELAY_TX_A1 relay_frames_rx_beta=$RELAY_RX_B1 wg_pkts_tx_alpha=$WG_TX_A wg_pkts_rx_alpha=$WG_RX_A mode=relay"
} >> "$RECEIPT"

# Direct phase: lift the direct UDP block, path agents answer probes and write
# mode=direct with the adapter underlay peer, adapters follow the path file.
VETH_TX_BEFORE=$(veth_stat na eth0 tx_packets)
VETH_RX_BEFORE=$(veth_stat nb eth0 rx_packets)
ip netns exec na nft delete table inet force_relay
ip netns exec nb nft delete table inet force_relay
wait_for_file_text "$AWORK/path-a" "mode=direct peer=10.90.0.2:51900" 220
wait_for_file_text "$AWORK/path-b" "mode=direct peer=10.90.0.1:51900" 220
wait_for_adapter_mode "$AWORK/alpha.state" "direct"
wait_for_adapter_mode "$AWORK/beta.state" "direct"
sleep 0.3

capture_begin na eth0 "$AWORK/direct-eth0.pcap"
CAP_DIRECT=$CAP_PID
run_udp_echo direct
run_tcp_echo direct
CAP_PID=$CAP_DIRECT
capture_end "$AWORK/direct-eth0.pcap"

direct_udp=$(pcap_count "$AWORK/direct-eth0.pcap" "udp and host 10.90.0.2")
direct_wg=$(pcap_count "$AWORK/direct-eth0.pcap" "udp port 51900")
[ "$direct_udp" -gt 0 ] || fail "no direct UDP packets captured after switching to direct"
[ "$direct_wg" -gt 0 ] || fail "no direct adapter UDP 51900 packets captured after switching to direct"
VETH_TX_AFTER=$(veth_stat na eth0 tx_packets)
VETH_RX_AFTER=$(veth_stat nb eth0 rx_packets)
[ "$VETH_TX_AFTER" -gt "$VETH_TX_BEFORE" ] || fail "a eth0 tx_packets did not increase after direct switch"
[ "$VETH_RX_AFTER" -gt "$VETH_RX_BEFORE" ] || fail "b eth0 rx_packets did not increase after direct switch"
HS_A2=$(wait_handshake na)
HS_B2=$(wait_handshake nb)
[ "$HS_A1" = "$HS_A2" ] || fail "handshake in na changed across the switch ($HS_A1 -> $HS_A2)"
[ "$HS_B1" = "$HS_B2" ] || fail "handshake in nb changed across the switch ($HS_B1 -> $HS_B2)"
refresh_adapter "$ALPHA_ADAPTER_PID" "$AWORK/alpha.state"
refresh_adapter "$BETA_ADAPTER_PID" "$AWORK/beta.state"
cp "$AWORK/alpha.state" "$AWORK/alpha-direct.state"
cp "$AWORK/beta.state" "$AWORK/beta-direct.state"
RELAY_TX_A2=$(state_value "$AWORK/alpha.state" relay_frames_tx)
RELAY_RX_A2=$(state_value "$AWORK/alpha.state" relay_frames_rx)
RELAY_TX_B2=$(state_value "$AWORK/beta.state" relay_frames_tx)
RELAY_RX_B2=$(state_value "$AWORK/beta.state" relay_frames_rx)
[ "$RELAY_TX_A1" = "$RELAY_TX_A2" ] || fail "alpha relay_frames_tx changed during direct traffic ($RELAY_TX_A1 -> $RELAY_TX_A2)"
[ "$RELAY_RX_A1" = "$RELAY_RX_A2" ] || fail "alpha relay_frames_rx changed during direct traffic ($RELAY_RX_A1 -> $RELAY_RX_A2)"
[ "$RELAY_TX_B1" = "$RELAY_TX_B2" ] || fail "beta relay_frames_tx changed during direct traffic ($RELAY_TX_B1 -> $RELAY_TX_B2)"
[ "$RELAY_RX_B1" = "$RELAY_RX_B2" ] || fail "beta relay_frames_rx changed during direct traffic ($RELAY_RX_B1 -> $RELAY_RX_B2)"

{
  echo "PASS netns-adapter direct-switch path-file mode=direct peer=10.90.0.2:51900 and mode=direct peer=10.90.0.1:51900 mode_0600=yes"
  echo "PASS netns-adapter direct-switch adapter-mode direct both sides"
  echo "PASS netns-adapter direct-switch capture a-eth0 direct_udp_packets=$direct_udp udp51900_packets=$direct_wg"
  echo "PASS netns-adapter direct-switch veth-counters a-tx before=$VETH_TX_BEFORE after=$VETH_TX_AFTER b-rx before=$VETH_RX_BEFORE after=$VETH_RX_AFTER increased=yes"
  echo "PASS netns-adapter direct-switch handshake-preserved a=$HS_A2 b=$HS_B2"
  echo "PASS netns-adapter direct-switch relay-frames-unchanged alpha_tx=$RELAY_TX_A2 alpha_rx=$RELAY_RX_A2 beta_tx=$RELAY_TX_B2 beta_rx=$RELAY_RX_B2"
} >> "$RECEIPT"

# Stop path agents, adapters and the relay cleanly.
touch "$AWORK/pa.stop" "$AWORK/pb.stop"
set +e
wait "$PATHA_PID"
PARC=$?
wait "$PATHB_PID"
PBRC=$?
set -e
[ "$PARC" -eq 0 ] || fail "path agent pa exited $PARC"
[ "$PBRC" -eq 0 ] || fail "path agent pb exited $PBRC"
grep -q 'answers_sent=[1-9]' "$AWORK/pa.log" || fail "path agent pa answered no probes"
grep -q 'answers_sent=[1-9]' "$AWORK/pb.log" || fail "path agent pb answered no probes"
echo "PASS netns-adapter path-agents answered probes after direct block removed and exited=0" >> "$RECEIPT"

kill -TERM "$ALPHA_ADAPTER_PID" "$BETA_ADAPTER_PID" 2>/dev/null || true
set +e
wait "$ALPHA_ADAPTER_PID"
AARC=$?
wait "$BETA_ADAPTER_PID"
BARC=$?
set -e
[ "$AARC" -eq 0 ] || fail "alpha adapter exited $AARC"
[ "$BARC" -eq 0 ] || fail "beta adapter exited $BARC"
touch "$AWORK/relay.stop"
set +e
wait "$RELAY_PID"
RELAY_RC=$?
set -e
[ "$RELAY_RC" -eq 0 ] || fail "relay service exited $RELAY_RC"
relay_summary=$(grep 'relay summary ' "$AWORK/relay.log" | tail -1)
relay_marker=$(grep -a -F -c -- "$MARKER" "$AWORK/relay.log" || true)
[ "$relay_marker" -eq 0 ] || fail "relay log contains the plaintext marker"
RELAY_FORWARDED=$(printf '%s' "$relay_summary" | sed -n 's/.*forwarded_frames=\([0-9][0-9]*\).*/\1/p')
RELAY_FORWARDED_BYTES=$(printf '%s' "$relay_summary" | sed -n 's/.*forwarded_bytes=\([0-9][0-9]*\).*/\1/p')
[ "${RELAY_FORWARDED:-0}" -gt 0 ] || fail "relay forwarded no frames: $relay_summary"
ALPHA_SENDS=$((RELAY_TX_A2 - 1))
BETA_SENDS=$((RELAY_TX_B2 - 1))
[ "$RELAY_FORWARDED" = "$((ALPHA_SENDS + BETA_SENDS))" ] || fail "relay forwarded_frames $RELAY_FORWARDED does not match adapter Send counts $ALPHA_SENDS+$BETA_SENDS"
echo "PASS netns-adapter relay-log marker_hits=$relay_marker forwarded_frames=$RELAY_FORWARDED forwarded_bytes=$RELAY_FORWARDED_BYTES adapter_sends_alpha=$ALPHA_SENDS adapter_sends_beta=$BETA_SENDS" >> "$RECEIPT"

{
  echo "relay_summary=$relay_summary"
  echo "adapter_sha256=$ADAPTER_SHA"
  echo "keytool_sha256=$KEYTOOL_SHA"
  echo "adapter_help=$ADAPTER_HELP"
  echo "--- relay log (frame headers only) ---"
  grep '^relay ' "$AWORK/relay.log"
  echo "--- adapter alpha state during relay ---"
  cat "$AWORK/alpha-relay.state"
  echo "--- adapter beta state during relay ---"
  cat "$AWORK/beta-relay.state"
  echo "--- adapter alpha state during direct ---"
  cat "$AWORK/alpha-direct.state"
  echo "--- adapter beta state during direct ---"
  cat "$AWORK/beta-direct.state"
  echo "--- nft direct-drop counters during forced relay ---"
  echo "[na]"
  cat "$AWORK/na-nft.txt"
  echo "[nb]"
  cat "$AWORK/nb-nft.txt"
  echo "--- path agent pa log ---"
  cat "$AWORK/pa.log"
  echo "--- path agent pb log ---"
  cat "$AWORK/pb.log"
  echo "--- keytool public keys ---"
  echo "alpha_public=$ALPHA_PUB"
  echo "beta_public=$BETA_PUB"
  echo "--- relay TLS capture packet sample ---"
  tcpdump -r "$AWORK/relay-tls.pcap" -nn -c 3 2>/dev/null || true
  echo "--- capture summary ---"
  echo "relay_phase_a_eth0_udp_to_peer=$rel_direct_udp"
  echo "relay_phase_relay_tls_packets=$rel_tls_packets tls_handshake_records=$rel_tls_hs tls_appdata_records=$rel_tls_app marker_hits=$rel_tls_marker"
  echo "relay_phase_a_wg0_marker_hits=$wg_marker"
  echo "direct_phase_a_eth0_udp_to_peer=$direct_udp udp51900=$direct_wg"
} >> "$RECEIPT"
passes=$(grep -c '^PASS ' "$RECEIPT")
echo "total_pass=$passes" >> "$RECEIPT"
echo "adapter-receipt: passes=$passes receipt=$RECEIPT"
