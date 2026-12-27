#!/bin/sh
# Runs inside the throwaway Alpine container (mounted at /n3); writes namespace
# receipts under $N3_OUT. Dev-only: uses ip, nft, wg, tcpdump, openssl and gcc.
set -eu
N3=${N3:-/n3}
OUT=${N3_OUT:-$N3/out}
N3_SOURCE_COMMIT=${N3_SOURCE_COMMIT:-unknown}
export N3 OUT N3_SOURCE_COMMIT
export XSH="$N3/bin/xsh"
export XSHT="$N3/bin/xsht"
export XSH_MODULE_PATH="$N3/src"
export PATH="$N3/bin:$PATH"
WORK=/run/n3net
CERT_DIR=$WORK/certs
MARKER="XNET-PLAINTEXT-MARKER-7c91e4b2c3d5"
PIDS=""
NAMESPACES=""
VETH_COUNTER=0
mkdir -p "$OUT" "$WORK" "$CERT_DIR"
chmod 700 "$WORK"

fail() {
  printf 'FAIL %s\n' "$*" >&2
  for f in "$WORK/pa.log" "$WORK/pb.log" "$WORK/rr.log" "$WORK/ra.log" "$WORK/rb.log"; do
    if [ -f "$f" ]; then printf -- '--- %s ---\n' "$f" >&2; cat "$f" >&2; fi
  done
  [ -f "$WORK/pa.path" ] && { printf -- '--- pa.path ---\n' >&2; cat "$WORK/pa.path" >&2; }
  [ -f "$WORK/pb.path" ] && { printf -- '--- pb.path ---\n' >&2; cat "$WORK/pb.path" >&2; }
  exit 1
}

cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  sleep 0.1
  for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
  for ns in $NAMESPACES; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

write_header() {
  file=$1
  case_id=$2
  title=$3
  {
    echo "case=$case_id"
    echo "title=$title"
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "source_commit=$N3_SOURCE_COMMIT"
    echo "image=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
    echo "kernel=$(uname -s) $(uname -r) $(uname -m)"
    echo "xsh_version=$("$XSH" -V 2>&1)"
    echo "xsht_version=$("$XSHT" -V 2>&1)"
    echo "xsh_sha256=$(sha256sum "$XSH" | cut -d' ' -f1)"
    echo "xsht_sha256=$(sha256sum "$XSHT" | cut -d' ' -f1)"
    echo "openssl_version=$(openssl version 2>&1)"
    echo "tcpdump_version=$( (tcpdump --version 2>&1 || true) | head -1 )"
    echo "ip_version=$(ip -V 2>&1)"
    echo "wg_version=$(wg --version 2>&1 | head -1)"
    echo "nft_version=$(nft --version 2>&1)"
  } > "$file"
}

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
  veth_id="v$VETH_COUNTER"
  ip link add "${veth_id}a" type veth peer name "${veth_id}b"
  ip link set "${veth_id}a" netns "$left_ns"
  ip link set "${veth_id}b" netns "$right_ns"
  ip -n "$left_ns" link set "${veth_id}a" name "$left_if"
  ip -n "$right_ns" link set "${veth_id}b" name "$right_if"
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
  ticks=${3:-120}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    if [ -f "$file" ] && [ "$(cat "$file")" = "$expected" ]; then return 0; fi
    i=$((i + 1))
    sleep 0.05
  done
  [ -f "$file" ] && cat "$file" >&2 || true
  fail "timeout waiting for $file to become $expected"
}

wait_pid_exit() {
  pid=$1
  i=0
  while [ "$i" -lt 100 ]; do
    kill -0 "$pid" 2>/dev/null || return 0
    i=$((i + 1))
    sleep 0.05
  done
  kill -9 "$pid" 2>/dev/null || true
  fail "process $pid did not exit"
}

# Dev-only TLS material for relay listeners (SAN relay.xnet.test).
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
ADAPTER="$WORK/xnet-adapter"
KEYTOOL="$WORK/xnet-keytool"
sh "$N3/native/adapter/build.sh" "$ADAPTER" > "$WORK/adapter-build.log" 2>&1 || fail "adapter build failed"
sh "$N3/native/keytool/build.sh" "$KEYTOOL" > "$WORK/keytool-build.log" 2>&1 || fail "keytool build failed"
[ -x "$ADAPTER" ] || fail "adapter build produced no executable"
[ -x "$KEYTOOL" ] || fail "keytool build produced no executable"
"$KEYTOOL" ed-keygen > "$WORK/ed-alpha.txt"
"$KEYTOOL" ed-keygen > "$WORK/ed-beta.txt"
ALPHA_SEED=$(sed -n 's/^ed_seed=//p' "$WORK/ed-alpha.txt")
ALPHA_ED_PUB=$(sed -n 's/^ed_public=//p' "$WORK/ed-alpha.txt")
BETA_SEED=$(sed -n 's/^ed_seed=//p' "$WORK/ed-beta.txt")
BETA_ED_PUB=$(sed -n 's/^ed_public=//p' "$WORK/ed-beta.txt")
[ -n "$ALPHA_SEED" ] && [ -n "$BETA_SEED" ] || fail "keytool produced no ed25519 seeds"

# ============================================================================
# N3-D-NETNS-002: STUN observation across a masquerading NAT and path agents
# probing/migrating direct -> relay -> direct across real namespaces.
# ============================================================================
STUN_PATH_RECEIPT="$OUT/n3-netns-stun-path.txt"
write_header "$STUN_PATH_RECEIPT" "N3-D-NETNS-002" "STUN across NAT and probe-driven path migration in real namespaces"
{
  echo "marker=$MARKER"
  echo "certificate=$CERT_INFO"
} >> "$STUN_PATH_RECEIPT"

ns_add client
ns_add nat
ns_add stun
veth_pair client eth0 nat eth0
veth_pair nat eth1 stun eth0
addr_client="10.60.0.2/24"
ip -n client addr add "$addr_client" dev eth0
ip -n nat addr add "10.60.0.1/24" dev eth0
ip -n nat addr add "10.61.0.1/24" dev eth1
ip -n stun addr add "10.61.0.2/24" dev eth0
ip -n client link set eth0 up
ip -n nat link set eth0 up
ip -n nat link set eth1 up
ip -n stun link set eth0 up
ip -n client route add default via 10.60.0.1
ip netns exec nat sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
cat > "$WORK/nat.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority 100 ; policy accept ;
    oifname "eth1" masquerade
  }
}
EOF
ip netns exec nat nft -f "$WORK/nat.nft"
rm -f "$WORK/stun.stop" "$WORK/stun.log"
ip netns exec stun "$XSH" "$N3/src/discovery/stun_service.xsh" --listen 0.0.0.0:3478 --stop-file "$WORK/stun.stop" > "$WORK/stun.log" 2>&1 &
STUN_SERVER_PID=$!
PIDS="$PIDS $STUN_SERVER_PID"
wait_for_log "$WORK/stun.log" "stun listening=" 120
ip netns exec client "$XSH" "$N3/dev/n3/netns/stun_client.xsh" 10.61.0.2 3478 3000 > "$WORK/stun-client.log" 2>&1
stun_line=$(grep '^stun observed=' "$WORK/stun-client.log" | tail -1)
[ -n "$stun_line" ] || fail "stun client produced no observed endpoint"
observed=$(printf '%s' "$stun_line" | sed 's/^stun observed=//; s/ family=.*//')
observed_addr=${observed%:*}
observed_port=${observed#*:}
[ "$observed_addr" = "10.61.0.1" ] || fail "STUN observed $observed_addr, expected NAT external 10.61.0.1"
touch "$WORK/stun.stop"
set +e
wait "$STUN_SERVER_PID"
STUN_RC=$?
set -e
[ "$STUN_RC" -eq 0 ] || fail "stun service exited $STUN_RC"
stun_summary=$(grep 'stun summary ' "$WORK/stun.log" | tail -1)
printf '%s' "$stun_summary" | grep -q 'received=1 replies=1' || fail "unexpected stun summary: $stun_summary"
echo "PASS netns-stun observed=$observed nat_external=10.61.0.1 masquerade=yes" >> "$STUN_PATH_RECEIPT"
echo "PASS netns-stun service $stun_summary" >> "$STUN_PATH_RECEIPT"

# Path agents in namespaces pa and pb across a direct veth.
ns_add pa
ns_add pb
veth_pair pa eth0 pb eth0
ip -n pa addr add "10.70.0.1/24" dev eth0
ip -n pb addr add "10.70.0.2/24" dev eth0
ip -n pa link set eth0 up
ip -n pb link set eth0 up
ip netns exec pa sleep 300 &
ADAPTER_A_PID=$!
PIDS="$PIDS $ADAPTER_A_PID"
ip netns exec pb sleep 300 &
ADAPTER_B_PID=$!
PIDS="$PIDS $ADAPTER_B_PID"
cat > "$WORK/path-a.json" <<EOF
{"device":"alpha","peer":"beta","adapter_pid":$ADAPTER_A_PID,"path_file":"$WORK/pa.path","candidates":["10.70.0.2:52900"],"relay_ready":true,"probe_interval_ms":300,"control_seed":"$ALPHA_SEED","peer_control_key":"$BETA_ED_PUB","keytool_binary":"$KEYTOOL","fallback_mode":"relay","direct_peer":"10.70.0.2:51900"}
EOF
cat > "$WORK/path-b.json" <<EOF
{"device":"beta","peer":"alpha","adapter_pid":$ADAPTER_B_PID,"path_file":"$WORK/pb.path","candidates":["10.70.0.1:52900"],"relay_ready":true,"probe_interval_ms":300,"control_seed":"$BETA_SEED","peer_control_key":"$ALPHA_ED_PUB","keytool_binary":"$KEYTOOL","fallback_mode":"relay","direct_peer":"10.70.0.1:51900"}
EOF
chmod 600 "$WORK/path-a.json" "$WORK/path-b.json"
rm -f "$WORK/pa.stop" "$WORK/pb.stop" "$WORK/pa.path" "$WORK/pb.path"
ip netns exec pa "$XSH" "$N3/src/path/agent.xsh" --config "$WORK/path-a.json" --listen 10.70.0.1:52900 --stop-file "$WORK/pa.stop" > "$WORK/pa.log" 2>&1 &
PATHA_PID=$!
PIDS="$PIDS $PATHA_PID"
ip netns exec pb "$XSH" "$N3/src/path/agent.xsh" --config "$WORK/path-b.json" --listen 10.70.0.2:52900 --stop-file "$WORK/pb.stop" > "$WORK/pb.log" 2>&1 &
PATHB_PID=$!
PIDS="$PIDS $PATHB_PID"
wait_for_file_text "$WORK/pa.path" "mode=direct peer=10.70.0.2:51900" 160
wait_for_file_text "$WORK/pb.path" "mode=direct peer=10.70.0.1:51900" 160
[ "$(stat -c '%a' "$WORK/pa.path")" = "600" ] || fail "pa.path mode is not 0600"
[ "$(stat -c '%a' "$WORK/pb.path")" = "600" ] || fail "pb.path mode is not 0600"
grep -q 'mode=relay' "$WORK/pa.log" || fail "agent a did not start in relay mode"
grep -q 'mode=direct' "$WORK/pa.log" || fail "agent a did not log direct upgrade"
echo "PASS netns-path initial relay file written then upgraded to direct peer=10.70.0.2:51900" >> "$STUN_PATH_RECEIPT"
echo "PASS netns-path agent-b files mode=direct peer=10.70.0.1:51900 mode_0600=yes" >> "$STUN_PATH_RECEIPT"

cat > "$WORK/block-pa.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.70.0.2 counter drop
  }
}
EOF
cat > "$WORK/block-pb.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.70.0.1 counter drop
  }
}
EOF
ip netns exec pa nft -f "$WORK/block-pa.nft"
ip netns exec pb nft -f "$WORK/block-pb.nft"
wait_for_file_text "$WORK/pa.path" "mode=relay" 160
wait_for_file_text "$WORK/pb.path" "mode=relay" 160
ip netns exec pa nft list chain inet directblock output > "$WORK/pa-nft.txt"
ip netns exec pb nft list chain inet directblock output > "$WORK/pb-nft.txt"
grep -q 'packets [1-9]' "$WORK/pa-nft.txt" || fail "direct block in pa saw no dropped probes"
grep -q 'packets [1-9]' "$WORK/pb-nft.txt" || fail "direct block in pb saw no dropped probes"
echo "PASS netns-path direct-blocked fallback to mode=relay both sides nft_drops_observed=yes" >> "$STUN_PATH_RECEIPT"

ip netns exec pa nft delete table inet directblock
ip netns exec pb nft delete table inet directblock
wait_for_file_text "$WORK/pa.path" "mode=direct peer=10.70.0.2:51900" 160
wait_for_file_text "$WORK/pb.path" "mode=direct peer=10.70.0.1:51900" 160
echo "PASS netns-path direct-restored re-upgrade to mode=direct both sides" >> "$STUN_PATH_RECEIPT"

touch "$WORK/pa.stop" "$WORK/pb.stop"
set +e
wait "$PATHA_PID"
PA_RC=$?
wait "$PATHB_PID"
PB_RC=$?
set -e
[ "$PA_RC" -eq 0 ] || fail "path agent pa exited $PA_RC"
[ "$PB_RC" -eq 0 ] || fail "path agent pb exited $PB_RC"
grep -q 'answers_sent=[1-9]' "$WORK/pa.log" || fail "agent a did not answer probes"
grep -q 'answers_sent=[1-9]' "$WORK/pb.log" || fail "agent b did not answer probes"
{
  echo "PASS netns-path agents answered probes and exited cleanly"
  echo "--- pa path agent log ---"
  cat "$WORK/pa.log"
  echo "--- pb path agent log ---"
  cat "$WORK/pb.log"
  echo "--- stun service log ---"
  cat "$WORK/stun.log"
  echo "--- stun client log ---"
  cat "$WORK/stun-client.log"
  echo "--- pa nft counter ---"
  cat "$WORK/pa-nft.txt"
  echo "--- pb nft counter ---"
  cat "$WORK/pb-nft.txt"
} >> "$STUN_PATH_RECEIPT"
stun_path_passes=$(grep -c '^PASS ' "$STUN_PATH_RECEIPT")
echo "total_pass=$stun_path_passes" >> "$STUN_PATH_RECEIPT"

# ============================================================================
# Relay transport in real namespaces with XSH relay clients (fallback while
# native adapter relay mode is unavailable): direct UDP blocked, TLS relay
# path carries opaque markers.
# ============================================================================
RELAY_RECEIPT="$OUT/n3-netns-relay.txt"
write_header "$RELAY_RECEIPT" "N3-D-NETNS-001" "relay transport in real namespaces (XSH relay clients; adapter relay receipt pending)"
{
  echo "marker=$MARKER"
  echo "certificate=$CERT_INFO"
} >> "$RELAY_RECEIPT"

ns_add ra
ns_add rb
ns_add rr
veth_pair ra eth0 rb eth0
veth_pair ra eth1 rr eth0
veth_pair rb eth1 rr eth1
ip -n ra addr add "10.80.0.1/24" dev eth0
ip -n rb addr add "10.80.0.2/24" dev eth0
ip -n ra addr add "10.81.0.1/24" dev eth1
ip -n rr addr add "10.81.0.2/24" dev eth0
ip -n rb addr add "10.82.0.1/24" dev eth1
ip -n rr addr add "10.82.0.2/24" dev eth1
for pair in "ra eth0" "rb eth0" "ra eth1" "rr eth0" "rb eth1" "rr eth1"; do
  set -- $pair
  ip -n "$1" link set "$2" up
done
cat > "$WORK/block-ra.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.80.0.2 counter drop
  }
}
EOF
cat > "$WORK/block-rb.nft" <<'EOF'
table inet directblock {
  chain output {
    type filter hook output priority 0 ; policy accept ;
    meta l4proto udp ip daddr 10.80.0.1 counter drop
  }
}
EOF
ip netns exec ra nft -f "$WORK/block-ra.nft"
ip netns exec rb nft -f "$WORK/block-rb.nft"
# A direct UDP packet between ra and rb is blocked; the counter proves it.
set +e
ip netns exec ra "$XSH" "$N3/dev/n3/netns/echo.xsh" udp-client 10.80.0.2 9999 direct-probe > "$WORK/direct-probe.log" 2>&1
DIRECT_RC=$?
set -e
[ "$DIRECT_RC" -ne 0 ] || fail "direct UDP probe unexpectedly succeeded while blocked"
ip netns exec ra nft list chain inet directblock output > "$WORK/ra-nft.txt"
grep -q 'packets [1-9]' "$WORK/ra-nft.txt" || fail "direct UDP block did not drop the probe"
echo "PASS netns-relay direct-udp-blocked nft_drops_observed=yes" >> "$RELAY_RECEIPT"

cat > "$WORK/relay-netns.json" <<EOF
{"relay":"relay-a","listen_host":"0.0.0.0","listen_port":18443,"cert_chain":"$CERT_DIR/server.pem","key":"$CERT_DIR/server.key","grant_key":"$GRANT_KEY","quota_capacity":1048576,"quota_per_second":1048576,"binding_ms":60000,"max_connections":64,"handshake_timeout_ms":5000,"idle_timeout_ms":120000,"endpoints":{"alpha":"192.0.2.10:51820","beta":"192.0.2.11:51821"}}
EOF
chmod 600 "$WORK/relay-netns.json"
rm -f "$WORK/rr.stop" "$WORK/rr.log"
ip netns exec rr "$XSH" "$N3/src/relay/relay.xsh" --config "$WORK/relay-netns.json" --stop-file "$WORK/rr.stop" > "$WORK/rr.log" 2>&1 &
RR_PID=$!
PIDS="$PIDS $RR_PID"
wait_for_log "$WORK/rr.log" "relay listening=" 120
rm -f "$WORK/rb-ready"
ip netns exec rb "$XSH" "$N3/dev/n3/netns/relay_echo.xsh" beta 10.82.0.2 18443 relay.xnet.test "$CERT_DIR/ca.pem" "$GRANT_KEY" "$MARKER" "$WORK/rb-ready" > "$WORK/rb.log" 2>&1 &
RB_PID=$!
PIDS="$PIDS $RB_PID"
i=0
while [ "$i" -lt 120 ]; do
  [ -f "$WORK/rb-ready" ] && break
  i=$((i + 1))
  sleep 0.05
done
[ -f "$WORK/rb-ready" ] || fail "relay beta client did not bind"
ip netns exec ra "$XSH" "$N3/dev/n3/netns/relay_echo.xsh" alpha 10.81.0.2 18443 relay.xnet.test "$CERT_DIR/ca.pem" "$GRANT_KEY" "$MARKER" - > "$WORK/ra.log" 2>&1
set +e
wait "$RB_PID"
RB_RC=$?
set -e
[ "$RB_RC" -eq 0 ] || { cat "$WORK/rb.log" >&2; fail "relay beta client exited $RB_RC"; }
sleep 0.2
touch "$WORK/rr.stop"
set +e
wait "$RR_PID"
RR_RC=$?
set -e
[ "$RR_RC" -eq 0 ] || fail "relay service in rr exited $RR_RC"
relay_summary=$(grep 'relay summary ' "$WORK/rr.log" | tail -1)
printf '%s' "$relay_summary" | grep -q 'forwarded_frames=4 forwarded_bytes=240' || fail "unexpected netns relay summary: $relay_summary"
relay_marker_hits=$(grep -a -c -- "$MARKER" "$WORK/rr.log" || true)
[ "$relay_marker_hits" -eq 0 ] || fail "netns relay log contains marker"
grep '^PASS ' "$WORK/ra.log" >> "$RELAY_RECEIPT"
grep '^PASS ' "$WORK/rb.log" >> "$RELAY_RECEIPT"
echo "PASS netns-relay tls-relay-forwarded-opaque markers_marker_hits=0 relay_log_marker_hits=$relay_marker_hits" >> "$RELAY_RECEIPT"
echo "PASS netns-relay relay-summary $relay_summary" >> "$RELAY_RECEIPT"
{
  echo "relay_summary=$relay_summary"
  echo "relay_log_marker_hits=$relay_marker_hits"
  echo "--- relay header-only log ---"
  grep '^relay ' "$WORK/rr.log"
  echo "--- ra nft counter ---"
  cat "$WORK/ra-nft.txt"
  echo "--- direct probe log ---"
  cat "$WORK/direct-probe.log"
} >> "$RELAY_RECEIPT"
relay_passes=$(grep -c '^PASS ' "$RELAY_RECEIPT")
echo "total_pass=$relay_passes" >> "$RELAY_RECEIPT"

# ============================================================================
# Adapter-based N3-D-NETNS-001 receipt: kernel WireGuard over xnet-adapter in
# forced relay mode, then path-file migration to direct.
# ============================================================================
[ -x "$ADAPTER" ] || fail "adapter build produced no executable"
[ -x "$KEYTOOL" ] || fail "keytool build produced no executable"
ADAPTER_HELP=$("$ADAPTER" --help 2>&1 || true)
printf '%s' "$ADAPTER_HELP" | grep -q -- '--relay' || fail "built adapter lacks relay flags"
N3_STUN_OBSERVED="$observed" WORK="$WORK" AWORK="$WORK/adapter" sh "$N3/dev/n3/netns/adapter-receipt.sh" "$ADAPTER" "$KEYTOOL"
adapter_rc=$?
[ "$adapter_rc" -eq 0 ] || fail "adapter receipt script exited $adapter_rc"
adapter_receipt="$OUT/n3-netns-adapter-relay.txt"
grep -q '^total_pass=' "$adapter_receipt" || fail "adapter receipt has no total_pass"
adapter_passes=$(grep -m1 '^total_pass=' "$adapter_receipt" | cut -d= -f2)

echo "inside.sh: netns receipts written: n3-netns-stun-path.txt passes=$stun_path_passes; n3-netns-relay.txt passes=$relay_passes; n3-netns-adapter-relay.txt passes=$adapter_passes"
