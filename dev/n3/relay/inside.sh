#!/bin/sh
# Runs inside the throwaway Alpine container (mounted at /n3); writes the
# N3-D-RELAY-001 and N3-E-RELAY-002 receipts under $N3_OUT. Dev-only: uses
# pinned openssl and tcpdump.
set -eu
N3=${N3:-/n3}
OUT=${N3_OUT:-$N3/out}
N3_SOURCE_COMMIT=${N3_SOURCE_COMMIT:-unknown}
export N3 OUT N3_SOURCE_COMMIT
export XSH="$N3/bin/xsh"
export XSHT="$N3/bin/xsht"
export XSH_MODULE_PATH="$N3/src"
export PATH="$N3/bin:$PATH"
WORK=/run/n3-relay
CERT_DIR=$WORK/certs
MARKER="XNET-PLAINTEXT-MARKER-7c91e4b2c3d5"
PIDS=""
TPID=""
mkdir -p "$OUT" "$WORK" "$CERT_DIR"

fail() {
  printf 'FAIL %s\n' "$*" >&2
  exit 1
}

cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  if [ -n "$TPID" ]; then kill "$TPID" 2>/dev/null || true; fi
  sleep 0.1
  for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
  if [ -n "$TPID" ]; then kill -9 "$TPID" 2>/dev/null || true; fi
}
trap cleanup EXIT

wait_for_file() {
  file=$1
  ticks=${2:-100}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    [ -s "$file" ] && return 0
    i=$((i + 1))
    sleep 0.05
  done
  fail "timeout waiting for $file"
}

wait_for_log() {
  file=$1
  pattern=$2
  ticks=${3:-100}
  i=0
  while [ "$i" -lt "$ticks" ]; do
    if grep -q -- "$pattern" "$file" 2>/dev/null; then return 0; fi
    i=$((i + 1))
    sleep 0.05
  done
  [ -f "$file" ] && cat "$file" >&2 || true
  fail "timeout waiting for $pattern in $file"
}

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
    echo "relay_name=relay-a"
  } > "$file"
}

relay_config() {
  name=$1
  port=$2
  binding_ms=$3
  capacity=$4
  rate=$5
  max_connections=${6:-256}
  handshake_ms=${7:-5000}
  idle_ms=${8:-120000}
  cat > "$WORK/relay-$name.json" <<EOF
{"relay":"relay-a","listen_host":"127.0.0.1","listen_port":$port,"cert_chain":"$CERT_DIR/server.pem","key":"$CERT_DIR/server.key","grant_key":"$GRANT_KEY","quota_capacity":$capacity,"quota_per_second":$rate,"binding_ms":$binding_ms,"max_connections":$max_connections,"handshake_timeout_ms":$handshake_ms,"idle_timeout_ms":$idle_ms,"endpoints":{"alpha":"192.0.2.10:51820","beta":"192.0.2.11:51821"}}
EOF
  chmod 600 "$WORK/relay-$name.json"
}

start_relay() {
  name=$1
  port=$2
  binding_ms=$3
  capacity=$4
  rate=$5
  relay_config "$name" "$port" "$binding_ms" "$capacity" "$rate" "${6:-256}" "${7:-5000}" "${8:-120000}"
  rm -f "$WORK/relay-$name.stop" "$WORK/relay-$name.log"
  "$XSH" "$N3/src/relay/relay.xsh" --config "$WORK/relay-$name.json" --stop-file "$WORK/relay-$name.stop" > "$WORK/relay-$name.log" 2>&1 &
  rpid=$!
  PIDS="$PIDS $rpid"
  echo "$rpid" > "$WORK/relay-$name.pid"
  wait_for_log "$WORK/relay-$name.log" "relay listening=" 100
}

stop_relay() {
  name=$1
  touch "$WORK/relay-$name.stop"
  rpid=$(cat "$WORK/relay-$name.pid")
  i=0
  while [ "$i" -lt 100 ]; do
    kill -0 "$rpid" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.05
  done
  set +e
  wait "$rpid"
  rcode=$?
  set -e
  [ "$rcode" -eq 0 ] || fail "relay $name exited with status $rcode"
  grep -q "relay summary accepted=" "$WORK/relay-$name.log" || fail "relay $name did not print a summary"
}

# Dev-only TLS material, generated inside the throwaway container.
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
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl req -new -key "$CERT_DIR/server.key" -subj "/CN=localhost" -out "$CERT_DIR/server.csr" 2>/dev/null
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -days 3650 -sha256 -extfile "$CERT_DIR/server-ext.cnf" -out "$CERT_DIR/server.pem" 2>/dev/null
openssl verify -CAfile "$CERT_DIR/ca.pem" -verify_hostname localhost "$CERT_DIR/server.pem" >/dev/null
GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')
CERT_INFO=$(openssl x509 -in "$CERT_DIR/server.pem" -noout -subject -issuer -fingerprint -sha256 2>&1)

# N3-D-RELAY-001: TLS relay forwards opaque WireGuard-shaped frames and cannot decrypt.
OPAQUE_RECEIPT="$OUT/n3-relay-opaque.txt"
write_header "$OPAQUE_RECEIPT" "N3-D-RELAY-001" "TLS relay forwards opaque WireGuard-shaped frames and cannot decrypt"
{
  echo "marker=$MARKER"
  echo "certificate=$CERT_INFO"
} >> "$OPAQUE_RECEIPT"

start_relay opaque 18441 60000 1048576 1048576
rm -f "$WORK/tcpdump.log" "$WORK/relay-opaque.pcap"
tcpdump -i lo -s 0 -U -w "$WORK/relay-opaque.pcap" tcp port 18441 > "$WORK/tcpdump.log" 2>&1 &
TPID=$!
wait_for_log "$WORK/tcpdump.log" "listening on" 100
rm -f "$WORK/opaque-ready"
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" opaque-beta 18441 "$CERT_DIR/ca.pem" "$GRANT_KEY" "$MARKER" "$WORK/opaque-ready" > "$WORK/opaque-beta.log" 2>&1 &
BPID=$!
PIDS="$PIDS $BPID"
wait_for_file "$WORK/opaque-ready" 100
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" opaque-alpha 18441 "$CERT_DIR/ca.pem" "$GRANT_KEY" "$MARKER" > "$WORK/opaque-alpha.log" 2>&1
set +e
wait "$BPID"
BRC=$?
set -e
[ "$BRC" -eq 0 ] || { cat "$WORK/opaque-beta.log" >&2; fail "opaque beta client exited $BRC"; }
sleep 1.2
kill -INT "$TPID" 2>/dev/null || true
wait "$TPID" 2>/dev/null || true
TPID=""
stop_relay opaque

grep '^PASS ' "$WORK/opaque-alpha.log" >> "$OPAQUE_RECEIPT"
grep '^PASS ' "$WORK/opaque-beta.log" >> "$OPAQUE_RECEIPT"

relay_marker_hits=$(grep -a -F -c -- "$MARKER" "$WORK/relay-opaque.log" || true)
[ "$relay_marker_hits" -eq 0 ] || fail "relay log contains the plaintext marker"
pcap_marker_hits=$(grep -a -F -c -- "$MARKER" "$WORK/relay-opaque.pcap" || true)
[ "$pcap_marker_hits" -eq 0 ] || fail "relay capture contains the plaintext marker"
client_marker_hits=$(( $(grep -a -F -c -- "$MARKER" "$WORK/opaque-alpha.log" || true) + $(grep -a -F -c -- "$MARKER" "$WORK/opaque-beta.log" || true) ))
[ "$client_marker_hits" -gt 0 ] || fail "client logs do not show the round-tripped marker"
pcap_packets=$( (tcpdump -r "$WORK/relay-opaque.pcap" -nn 2>/dev/null || true) | wc -l | tr -d ' ')
if [ "$pcap_packets" -le 0 ]; then
  cat "$WORK/tcpdump.log" >&2 2>/dev/null || true
  ls -l "$WORK/relay-opaque.pcap" >&2 2>/dev/null || true
  fail "relay capture is empty"
fi
hex_bytes=$(od -An -v -tx1 "$WORK/relay-opaque.pcap" | tr '\n' ' ' | tr -s ' ')
tls_handshake=$(printf '%s' "$hex_bytes" | grep -o '16 03 0[123]' | wc -l | tr -d ' ')
tls_appdata=$(printf '%s' "$hex_bytes" | grep -o '17 03 03' | wc -l | tr -d ' ')
[ "$tls_handshake" -gt 0 ] || fail "relay capture has no TLS handshake records"
[ "$tls_appdata" -gt 0 ] || fail "relay capture has no TLS application-data records"
relay_summary=$(grep 'relay summary ' "$WORK/relay-opaque.log" | tail -1)
printf '%s' "$relay_summary" | grep -q 'forwarded_frames=6 forwarded_bytes=832' || fail "unexpected opaque relay summary: $relay_summary"
{
  echo "PASS relay-opaque relay-log marker_hits=$relay_marker_hits headers_only=yes"
  echo "PASS relay-opaque relay-state marker_hits=$relay_marker_hits forwarded_frames=6 forwarded_bytes=832"
  echo "PASS relay-opaque relay-pcap marker_hits=$pcap_marker_hits packets=$pcap_packets tls_handshake_records=$tls_handshake tls_appdata_records=$tls_appdata tls_only=yes"
  echo "PASS relay-opaque marker-roundtrip client_marker_hits=$client_marker_hits relay_log_marker_hits=$relay_marker_hits pcap_marker_hits=$pcap_marker_hits"
} >> "$OPAQUE_RECEIPT"
{
  echo "relay_summary=$relay_summary"
  echo "relay_log_marker_hits=$relay_marker_hits"
  echo "pcap_marker_hits=$pcap_marker_hits"
  echo "pcap_packets=$pcap_packets"
  echo "pcap_tls_handshake_records=$tls_handshake"
  echo "pcap_tls_appdata_records=$tls_appdata"
  echo "client_marker_hits=$client_marker_hits"
  echo "--- relay log (frame headers only) ---"
  grep '^relay ' "$WORK/relay-opaque.log"
  echo "--- tcpdump packet headers ---"
  tcpdump -r "$WORK/relay-opaque.pcap" -nn -c 4 2>/dev/null || true
  echo "--- tcpdump first packet hex excerpt ---"
  tcpdump -r "$WORK/relay-opaque.pcap" -nn -X -c 4 2>/dev/null | tail -24 || true
} >> "$OPAQUE_RECEIPT"
opaque_passes=$(grep -c '^PASS ' "$OPAQUE_RECEIPT")
echo "total_pass=$opaque_passes" >> "$OPAQUE_RECEIPT"

# N3-E-RELAY-002: admission, binding expiry, quota and backpressure over real TLS.
TLS_RECEIPT="$OUT/n3-relay-tls.txt"
write_header "$TLS_RECEIPT" "N3-E-RELAY-002" "relay admission, binding expiry, quota and backpressure over real TLS"
{
  echo "certificate=$CERT_INFO"
} >> "$TLS_RECEIPT"

start_relay admission 18442 60000 1048576 1048576
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" admission 18442 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/admission.log" 2>&1
stop_relay admission
grep '^PASS ' "$WORK/admission.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-admission.log" >> "$TLS_RECEIPT"
grep -q 'accepted=11 binds=4 rejections=7 forwarded_frames=1 forwarded_bytes=27 backpressure=0' "$WORK/relay-admission.log" || { cat "$WORK/relay-admission.log" "$WORK/admission.log" >&2; fail "unexpected admission summary"; }
echo "PASS relay-admission relay-summary accepted=11 binds=4 rejections=7 forwarded_frames=1" >> "$TLS_RECEIPT"

start_relay expiry 18443 150 1048576 1048576
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" binding-expiry 18443 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/expiry.log" 2>&1
stop_relay expiry
grep '^PASS ' "$WORK/expiry.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-expiry.log" >> "$TLS_RECEIPT"
grep -q 'accepted=2 binds=2 rejections=2 forwarded_frames=0' "$WORK/relay-expiry.log" || fail "unexpected expiry summary"
echo "PASS relay-binding-expiry relay-summary accepted=2 binds=2 rejections=2" >> "$TLS_RECEIPT"

start_relay quota 18444 60000 100 1
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" quota 18444 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/quota.log" 2>&1
stop_relay quota
grep '^PASS ' "$WORK/quota.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-quota.log" >> "$TLS_RECEIPT"
grep -q 'forwarded_frames=1 forwarded_bytes=96 backpressure=0' "$WORK/relay-quota.log" || fail "unexpected quota summary"
echo "PASS relay-quota relay-summary forwarded_frames=1 forwarded_bytes=96" >> "$TLS_RECEIPT"

start_relay backpressure 18445 60000 1073741824 1073741824
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" backpressure 18445 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/backpressure.log" 2>&1
stop_relay backpressure
grep '^PASS ' "$WORK/backpressure.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-backpressure.log" >> "$TLS_RECEIPT"
grep -q 'backpressure=[1-9]' "$WORK/relay-backpressure.log" || fail "backpressure was not counted"
echo "PASS relay-backpressure relay-summary backpressure=1" >> "$TLS_RECEIPT"

start_relay hardening 18446 60000 1048576 1048576
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" hardening 18446 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/hardening.log" 2>&1
stop_relay hardening
grep '^PASS ' "$WORK/hardening.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-hardening.log" >> "$TLS_RECEIPT"
grep -q 'accepted=3 binds=2 rejections=1 forwarded_frames=1' "$WORK/relay-hardening.log" || fail "unexpected hardening summary"

start_relay stall 18447 60000 1048576 1048576
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" stall 18447 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/stall.log" 2>&1
stop_relay stall
grep '^PASS ' "$WORK/stall.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-stall.log" >> "$TLS_RECEIPT"
grep -q 'accepted=3 binds=2 rejections=1 forwarded_frames=1' "$WORK/relay-stall.log" || fail "unexpected stall summary"

start_relay cap 18448 60000 1048576 1048576 1
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" cap 18448 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/cap.log" 2>&1
stop_relay cap
grep '^PASS ' "$WORK/cap.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-cap.log" >> "$TLS_RECEIPT"
grep -q 'accepted=2 binds=1 rejections=1' "$WORK/relay-cap.log" || fail "unexpected cap summary"

start_relay idle 18449 60000 1048576 1048576 64 200 200
"$XSH" "$N3/dev/n3/relay/scenarios.xsh" idle 18449 "$CERT_DIR/ca.pem" "$GRANT_KEY" > "$WORK/idle.log" 2>&1
stop_relay idle
grep '^PASS ' "$WORK/idle.log" >> "$TLS_RECEIPT"
grep 'relay summary ' "$WORK/relay-idle.log" >> "$TLS_RECEIPT"
grep -q 'accepted=2 binds=1 rejections=0' "$WORK/relay-idle.log" || fail "unexpected idle summary"

{
  echo "--- relay header-only logs ---"
  for name in admission expiry quota backpressure hardening stall cap idle; do
    echo "[$name]"
    grep '^relay ' "$WORK/relay-$name.log"
  done
} >> "$TLS_RECEIPT"
tls_passes=$(grep -c '^PASS ' "$TLS_RECEIPT")
echo "total_pass=$tls_passes" >> "$TLS_RECEIPT"

echo "inside.sh: relay receipts written: $(basename "$OPAQUE_RECEIPT") passes=$opaque_passes; $(basename "$TLS_RECEIPT") passes=$tls_passes"
