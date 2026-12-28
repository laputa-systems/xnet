#!/bin/sh
# Runs inside the throwaway Alpine container (mounted at /n2); writes N2 lane
# C receipts under $N2_OUT. Dev-only: uses ip and openssl and never touches a
# host network namespace.
set -eu
umask 077

N2=${N2:-/n2}
OUT=${N2_OUT:-$N2/out}
N2_SOURCE_COMMIT=${N2_SOURCE_COMMIT:-unknown}
SECTIONS=${SECTIONS:-enrollment map-versions registry-crash dns routes acl}
export XSH="$N2/bin/xsh"
export XSHT="$N2/bin/xsht"
export XSH_MODULE_PATH="$N2/src"
export PATH="$N2/bin:$PATH"
WORK=/run/n2
CONTROLLER="$N2/src/control/controller.xsh"
DEVCLIENT="$N2/dev/n2/controller/devclient.xsh"
DNS_SERVER="$N2/src/dns/server.xsh"
DNSQ="$N2/dev/n2/controller/dnsq.xsh"
STUB="$N2/dev/n2/controller/udp_stub.xsh"
CHECKPOLICY="$N2/dev/n2/controller/check_policy.xsh"

mkdir -p "$OUT" "$WORK/pki"
PIDS=""
CTRL_PID=""
CTRL_STOP=""
RECEIPT=""

cleanup() {
  for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
  done
  sleep 0.1
  for pid in $PIDS; do
    kill -9 "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  chmod -R a+rX "$OUT" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  if [ -n "$RECEIPT" ]; then
    printf 'FAIL %s\n' "$*" >> "$RECEIPT"
  fi
  exit 1
}

log() {
  printf '%s\n' "$*"
  if [ -n "$RECEIPT" ]; then
    printf '%s\n' "$*" >> "$RECEIPT"
  fi
}

want() {
  case " $SECTIONS " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

expect_ok() {
  label=$1
  pattern=$2
  shift 2
  printf '+ %s\n' "$*" >> "$RECEIPT"
  set +e
  output=$("$@" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$output" >> "$RECEIPT"
  if [ "$status" -ne 0 ]; then fail "$label failed with status $status"; fi
  if ! printf '%s\n' "$output" | grep -q -- "$pattern"; then
    fail "$label missing expected output: $pattern"
  fi
  log "PASS $label"
}

expect_failure() {
  label=$1
  pattern=$2
  shift 2
  printf '+ (expect failure) %s\n' "$*" >> "$RECEIPT"
  set +e
  output=$("$@" 2>&1)
  status=$?
  set -e
  printf '%s\n' "$output" >> "$RECEIPT"
  if [ "$status" -eq 0 ]; then fail "$label unexpectedly succeeded"; fi
  if ! printf '%s\n' "$output" | grep -q -- "$pattern"; then
    fail "$label missing expected error: $pattern"
  fi
  log "PASS $label"
}

write_env_header() {
  {
    printf '== xnet N2 lane C receipt: %s ==\n' "$1"
    printf 'source_commit: %s\n' "$N2_SOURCE_COMMIT"
    printf 'container_image: alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e\n'
    printf 'kernel: %s\n' "$(uname -srm)"
    printf 'xsh_version: %s\n' "$("$XSH" --version 2>&1 | head -1)"
    printf 'xsh_sha256: %s\n' "$XSH_SHA"
    printf 'openssl_version: %s\n' "$(openssl version)"
    printf 'certificate_subject: %s\n' "$(openssl x509 -in "$WORK/pki/chain.pem" -noout -subject)"
    printf 'certificate_san: %s\n' "$(openssl x509 -in "$WORK/pki/chain.pem" -noout -ext subjectAltName | tr '\n' ' ')"
    printf 'package_iproute2: %s\n' "$(apk info -e iproute2 2>/dev/null || printf absent)"
    printf 'package_wireguard_tools: %s\n' "$(apk info -e wireguard-tools 2>/dev/null || printf absent)"
    printf 'package_openssl: %s\n' "$(apk info -e openssl 2>/dev/null || printf absent)"
    printf 'note: receipt keys and nonces are generated in process by the pinned XSH crypto at run time; xsht tests cover fixed protocol vectors\n\n'
  } >> "$RECEIPT"
}

write_config() {
  cfg=$1
  state_db=$2
  lease_ms=$3
  port=$4
  cat > "$cfg" <<EOF
{
  "name": "ctrl",
  "listen_host": "0.0.0.0",
  "listen_port": $port,
  "advertise_address": "10.99.9.1",
  "advertise_port": $port,
  "cert_chain": "$WORK/pki/chain.pem",
  "key": "$WORK/pki/srv.key",
  "ca_file": "$WORK/pki/ca.pem",
  "state_db": "$state_db",
  "lease_ms": $lease_ms
}
EOF
  chmod 600 "$cfg"
}

start_controller() {
  cfg=$1
  logfile=$2
  CTRL_STOP="$cfg.stop"
  CTRL_READY="$cfg.ready"
  : > "$logfile"
  rm -f "$CTRL_STOP" "$CTRL_READY"
  "$XSH" "$CONTROLLER" serve --config "$cfg" --stop-file "$CTRL_STOP" --ready-file "$CTRL_READY" >> "$logfile" 2>&1 &
  CTRL_PID=$!
  PIDS="$PIDS $CTRL_PID"
  i=0
  while [ "$i" -lt 400 ]; do
    if [ -e "$CTRL_READY" ]; then return 0; fi
    if ! kill -0 "$CTRL_PID" 2>/dev/null; then
      cat "$logfile" >&2
      fail "controller exited before serving"
    fi
    i=$((i + 1))
    sleep 0.05
  done
  cat "$logfile" >&2
  fail "controller did not start"
}

stop_controller() {
  : > "$CTRL_STOP"
  i=0
  while [ "$i" -lt 400 ]; do
    if ! kill -0 "$CTRL_PID" 2>/dev/null; then break; fi
    i=$((i + 1))
    sleep 0.05
  done
  kill "$CTRL_PID" 2>/dev/null || true
  wait "$CTRL_PID" 2>/dev/null || true
  rm -f "$CTRL_STOP"
  CTRL_PID=""
  CTRL_STOP=""
}

wait_file() {
  file=$1
  i=0
  while [ "$i" -lt 400 ]; do
    [ -e "$file" ] && return 0
    i=$((i + 1))
    sleep 0.05
  done
  fail "timeout waiting for $file"
}

setup_common() {
  XSH_SHA=$(sha256sum "$XSH" | cut -d' ' -f1)
  ip link set lo up 2>/dev/null || true
  ip addr add 10.99.9.1/32 dev lo 2>/dev/null || true
  ip addr add 192.0.2.53/32 dev lo 2>/dev/null || true
  cd "$WORK/pki"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 365 \
    -subj "/CN=xnet-n2-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj "/CN=ctrl" >/dev/null 2>&1
  cat > ext.cnf <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:ctrl
EOF
  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out chain.pem -days 365 -extfile ext.cnf -sha256 >/dev/null 2>&1
  cd "$WORK"
}

section_enrollment() {
  want enrollment || return 0
  RECEIPT="$OUT/n2-enrollment.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-UNIT-001 enrollment, revive and rotation"
  write_config "$WORK/enroll.json" "$WORK/enroll.sqlite" 60000 18443
  start_controller "$WORK/enroll.json" "$WORK/enroll-ctrl.log"
  log "controller ready: --config $WORK/enroll.json --ready-file $WORK/enroll.json.ready"

  expect_ok "controller invites alpha" "invitation id=inv-a expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/enroll.json" --device alpha --name inv-a --out "$WORK/inv-a.bin"
  mode=$(stat -c %a "$WORK/inv-a.bin")
  bytes=$(wc -c < "$WORK/inv-a.bin" | tr -d ' ')
  log "invitation_file_mode=$mode bytes=$bytes"
  [ "$mode" = 600 ] || fail "invitation file mode is $mode, expected 600"
  log "PASS invitation file mode 0600"

  expect_ok "enroll device alpha" "enrolled device=alpha generation=1 v4=100.64.0.1 v6=fd00::1" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/enroll.json" --invitation "$WORK/inv-a.bin" \
    --device alpha --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin" --snapshot "$WORK/snap-a.bin"

  expect_ok "controller invites beta" "invitation id=inv-b expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/enroll.json" --device beta --name inv-b --out "$WORK/inv-b.bin"
  expect_ok "enroll second device beta" "enrolled device=beta generation=2 v4=100.64.0.2 v6=fd00::2" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/enroll.json" --invitation "$WORK/inv-b.bin" \
    --device beta --state "$WORK/state-b.json" \
    --map "$WORK/map-b.bin" --snapshot "$WORK/snap-b.bin"

  expect_ok "alpha sync receives full snapshot" \
    "sync device=alpha update=snapshot generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin" \
    --out-dir "$WORK/payloads-a" --snapshot "$WORK/snap-a-sync.bin" --has-generation 0

  expect_ok "controller revokes beta" "revoked device=beta revoked_at_ms=" \
    "$XSH" "$CONTROLLER" revoke --config "$WORK/enroll.json" --device beta
  log "== controller status after revoke =="
  "$XSH" "$CONTROLLER" status --config "$WORK/enroll.json" >> "$RECEIPT" 2>&1

  expect_ok "alpha sync receives delta removing beta" \
    "sync device=alpha update=delta generation=3 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin" --out-dir "$WORK/payloads-a"

  expect_ok "alpha sync is up to date" "sync device=alpha update=up-to-date generation=3 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin" --out-dir "$WORK/payloads-a"

  expect_failure "revoked beta sync is refused" "refused: revoked" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-b.json" \
    --map "$WORK/map-b.bin"

  expect_failure "used invitation is refused" "already used" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/enroll.json" --invitation "$WORK/inv-a.bin" \
    --device alpha --state "$WORK/state-reuse.json"

  cp "$WORK/state-a.json" "$WORK/state-a-old.json"
  cp "$WORK/map-a.bin" "$WORK/map-a-old.bin"
  expect_ok "rotate device alpha" "rotated device=alpha generation=4 v4=100.64.0.1 v6=fd00::1" \
    "$XSH" "$DEVCLIENT" rotate --config "$WORK/enroll.json" --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin"
  expect_failure "old control key is refused after rotation" "unauthenticated" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-a-old.json" \
    --map "$WORK/map-a-old.bin"
  expect_ok "rotated key syncs after rotation" "sync device=alpha update=up-to-date generation=4 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/enroll.json" --state "$WORK/state-a.json" \
    --map "$WORK/map-a.bin"

  stop_controller
  log "PASS enrollment receipt complete"
  RECEIPT=""
}

section_map_versions() {
  want map-versions || return 0
  RECEIPT="$OUT/n2-map-versions.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-UNIT-003 map versions and bounded expiry"
  write_config "$WORK/mv.json" "$WORK/mv.sqlite" 3000 18444
  start_controller "$WORK/mv.json" "$WORK/mv-ctrl.log"
  log "controller ready: --config $WORK/mv.json"

  expect_ok "invite alpha for short lease" "invitation id=inv-mv expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/mv.json" --device alpha --name inv-mv --out "$WORK/inv-mv.bin"
  set +e
  enroll_out=$("$XSH" "$DEVCLIENT" enroll --config "$WORK/mv.json" --invitation "$WORK/inv-mv.bin" \
    --device alpha --state "$WORK/state-mv.json" \
    --map "$WORK/map-mv.bin" --snapshot "$WORK/snap-mv-enroll.bin" 2>&1)
  status=$?
  set -e
  printf '+ devclient enroll alpha (short lease)\n%s\n' "$enroll_out" >> "$RECEIPT"
  [ "$status" -eq 0 ] || fail "short-lease enrollment failed"
  printf '%s\n' "$enroll_out" | grep -q "enrolled device=alpha generation=1" || fail "short-lease enrollment output"
  enroll_expires=$(printf '%s\n' "$enroll_out" | sed -n 's/.*expires_ms=\([0-9][0-9]*\).*/\1/p' | head -1)
  log "PASS enroll alpha with lease_ms=3000 expires_ms=$enroll_expires"

  expect_ok "first sync is up to date" "sync device=alpha update=up-to-date generation=1 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv.json" --state "$WORK/state-mv.json" \
    --map "$WORK/map-mv.bin"
  expect_ok "second sync is up to date" "sync device=alpha update=up-to-date generation=1 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv.json" --state "$WORK/state-mv.json" \
    --map "$WORK/map-mv.bin"

  sleep 1.8
  set +e
  renew_out=$("$XSH" "$DEVCLIENT" sync --config "$WORK/mv.json" --state "$WORK/state-mv.json" \
    --map "$WORK/map-mv.bin" \
    --snapshot "$WORK/snap-mv-renew.bin" 2>&1)
  status=$?
  set -e
  printf '+ devclient sync alpha after half lease window\n%s\n' "$renew_out" >> "$RECEIPT"
  [ "$status" -eq 0 ] || fail "renewal sync failed"
  printf '%s\n' "$renew_out" | grep -q "update=snapshot generation=2" || fail "renewal did not bump generation"
  renew_expires=$(printf '%s\n' "$renew_out" | sed -n 's/.*expires_ms=\([0-9][0-9]*\).*/\1/p' | head -1)
  if [ -z "$enroll_expires" ] || [ -z "$renew_expires" ] || [ "$renew_expires" -le "$enroll_expires" ]; then
    fail "renewal did not extend lease ($enroll_expires -> $renew_expires)"
  fi
  log "PASS lease renewal bumps generation 1->2 and extends expires_ms $enroll_expires -> $renew_expires"

  expect_ok "client with old generation receives full snapshot" \
    "sync device=alpha update=snapshot generation=2" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv.json" --state "$WORK/state-mv.json" \
    --map "$WORK/mv-check.bin" --has-generation 1

  expect_ok "node apply refuses expired snapshot" "apply refused expired" \
    "$XSH" "$DEVCLIENT" check-apply --snapshot "$WORK/snap-mv-renew.bin" \
    --now-ms "$(( $(date +%s) * 1000 + 4000 ))"
  expect_ok "node apply refuses future issue time beyond clock skew" "apply refused invalid" \
    "$XSH" "$DEVCLIENT" check-apply --snapshot "$WORK/snap-mv-enroll.bin" --now-ms 1000
  MV_PID=$CTRL_PID
  MV_STOP=$CTRL_STOP

  delta_config "$WORK/mv2.json" "$WORK/mv2.sqlite" 60000 18445
  start_controller "$WORK/mv2.json" "$WORK/mv2-ctrl.log"
  expect_ok "invite alpha for delta mismatch" "invitation id=inv-mv2-a expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/mv2.json" --device alpha --name inv-mv2-a --out "$WORK/inv-mv2-a.bin"
  expect_ok "invite beta for delta mismatch" "invitation id=inv-mv2-b expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/mv2.json" --device beta --name inv-mv2-b --out "$WORK/inv-mv2-b.bin"
  expect_ok "enroll alpha for delta mismatch" "enrolled device=alpha generation=1" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/mv2.json" --invitation "$WORK/inv-mv2-a.bin" \
    --device alpha --state "$WORK/state-mv2-a.json" \
    --map "$WORK/map-mv2.bin"
  expect_ok "enroll beta for delta mismatch" "enrolled device=beta generation=2" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/mv2.json" --invitation "$WORK/inv-mv2-b.bin" \
    --device beta --state "$WORK/state-mv2-b.json" \
    --map "$WORK/map-mv2-b.bin"
  expect_ok "alpha receives delta" "sync device=alpha update=delta generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv2.json" --state "$WORK/state-mv2-a.json" \
    --map "$WORK/map-mv2.bin" --update "$WORK/delta-mv2.bin"
  expect_ok "delta base mismatch is refused as stale" "apply refused stale" \
    "$XSH" "$DEVCLIENT" check-update --map "$WORK/map-mv2.bin" --update "$WORK/delta-mv2.bin" \
    --now-ms "$(( $(date +%s) * 1000 ))"
  expect_ok "alpha sync before controller restart is up to date" \
    "sync device=alpha update=up-to-date generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv2.json" --state "$WORK/state-mv2-a.json" \
    --map "$WORK/map-mv2.bin"
  stop_controller
  start_controller "$WORK/mv2.json" "$WORK/mv2-ctrl.log"
  expect_ok "controller cache loss at equal generation returns up-to-date" \
    "sync device=alpha update=up-to-date generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv2.json" --state "$WORK/state-mv2-a.json" \
    --map "$WORK/map-mv2.bin"
  stop_controller

  sleep 3.6
  expect_failure "expired lease sync is refused" "expired" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/mv.json" --state "$WORK/state-mv.json" \
    --map "$WORK/map-mv.bin"
  CTRL_PID=$MV_PID
  CTRL_STOP=$MV_STOP
  stop_controller
  log "PASS map versions receipt complete"
  RECEIPT=""
}

delta_config() {
  write_config "$1" "$2" "$3" "$4"
}

section_crash() {
  want registry-crash || return 0
  RECEIPT="$OUT/n2-registry-crash.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-UNIT-002 durable registry crash safety"
  set +e
  crash_out=$(cd "$N2" && "$XSHT" test --nocapture tests/store/crash.xsh 2>&1)
  status=$?
  set -e
  printf '+ (cd /n2 && xsht test --nocapture tests/store/crash.xsh)\n%s\n' "$crash_out" >> "$RECEIPT"
  [ "$status" -eq 0 ] || fail "registry crash test failed"
  printf '%s\n' "$crash_out" | grep -q "integrity=ok" || fail "crash test did not report integrity=ok"
  printf '%s\n' "$crash_out" | grep -q "max_generation=" || fail "crash test did not report generations"
  log "PASS registry crash safety (SQLite integrity_check ok and invariants hold after SIGKILL)"
  RECEIPT=""
}

section_dns() {
  want dns || return 0
  RECEIPT="$OUT/n2-dns.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-UNIT-004 DNS zone, split DNS and resolver"
  write_config "$WORK/dns.json" "$WORK/dns.sqlite" 60000 18446
  start_controller "$WORK/dns.json" "$WORK/dns-ctrl.log"
  log "controller ready: --config $WORK/dns.json"
  expect_ok "invite alpha for DNS" "invitation id=inv-dns expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/dns.json" --device alpha --name inv-dns --out "$WORK/inv-dns.bin"
  expect_ok "enroll alpha for DNS" "enrolled device=alpha generation=1" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/dns.json" --invitation "$WORK/inv-dns.bin" \
    --device alpha --state "$WORK/state-dns.json" \
    --map "$WORK/map-dns.bin"

  cat > "$WORK/zone.json" <<'EOF'
{
  "name": "mesh.xnet",
  "records": [
    {"name": "service.mesh.xnet", "kind": "A", "value": "100.64.0.10", "ttl_s": 30},
    {"name": "service.mesh.xnet", "kind": "AAAA", "value": "fd00::10", "ttl_s": 30},
    {"name": "txt.mesh.xnet", "kind": "TXT", "value": "hello", "ttl_s": 60}
  ]
}
EOF
  cat > "$WORK/split.json" <<'EOF'
[
  {"suffix": "corp.example", "servers": [{"address": "192.0.2.53", "port": 5354, "family": "v4"}]}
]
EOF
  cat > "$WORK/split-overlap.json" <<'EOF'
[
  {"suffix": "corp.example", "servers": [{"address": "192.0.2.53", "port": 5354, "family": "v4"}]},
  {"suffix": "sub.corp.example", "servers": [{"address": "192.0.2.54", "port": 5354, "family": "v4"}]}
]
EOF
  cat > "$WORK/split-zone-overlap.json" <<'EOF'
[
  {"suffix": "mesh.xnet", "servers": [{"address": "192.0.2.53", "port": 5354, "family": "v4"}]}
]
EOF
  expect_ok "controller dns-set accepts zone and split" "dns zone=mesh.xnet records=3 split_rules=1" \
    "$XSH" "$CONTROLLER" dns-set --config "$WORK/dns.json" --zone "$WORK/zone.json" --split "$WORK/split.json"
  expect_failure "overlapping split suffixes are refused" "overlap" \
    "$XSH" "$CONTROLLER" dns-set --config "$WORK/dns.json" --zone "$WORK/zone.json" --split "$WORK/split-overlap.json"
  expect_failure "split suffix overlapping mesh zone is refused" "overlaps mesh zone" \
    "$XSH" "$CONTROLLER" dns-set --config "$WORK/dns.json" --zone "$WORK/zone.json" --split "$WORK/split-zone-overlap.json"
  cat > "$WORK/split-loopback.json" <<'EOF'
[
  {"suffix": "corp.example", "servers": [{"address": "127.0.0.1", "port": 5354, "family": "v4"}]}
]
EOF
  expect_failure "split DNS server on loopback is refused" "invalid DNS server" \
    "$XSH" "$CONTROLLER" dns-set --config "$WORK/dns.json" --zone "$WORK/zone.json" --split "$WORK/split-loopback.json"

  expect_ok "zone and split payloads delivered over TLS" \
    "sync device=alpha update=up-to-date generation=1 peers=0" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/dns.json" --state "$WORK/state-dns.json" \
    --map "$WORK/map-dns.bin" --out-dir "$WORK/dns-payloads"
  grep -q '"name":"mesh.xnet"' "$WORK/dns-payloads/zone.json" || fail "zone payload file missing zone name"
  grep -q '"suffix":"corp.example"' "$WORK/dns-payloads/split.json" || fail "split payload file missing suffix"
  log "PASS fetched zone.json and split.json payload files"
  expect_failure "wildcard DNS listener with forwarding is refused" "wildcard listener cannot forward" \
    "$XSH" "$DNS_SERVER" --zone "$WORK/dns-payloads/zone.json" --split "$WORK/dns-payloads/split.json" \
    --listen 0.0.0.0:5356 --upstream 192.0.2.53:5354

  rm -f "$WORK/stub.ready" "$WORK/stub.log"
  "$XSH" "$STUB" --host 0.0.0.0 --port 5354 --answer 203.0.113.7 --ready "$WORK/stub.ready" --count 2 > "$WORK/stub.log" 2>&1 &
  STUB_PID=$!
  PIDS="$PIDS $STUB_PID"
  wait_file "$WORK/stub.ready"
  rm -f "$WORK/dns.stop" "$WORK/dns.ready"
  "$XSH" "$DNS_SERVER" --zone "$WORK/dns-payloads/zone.json" --split "$WORK/dns-payloads/split.json" \
    --listen 127.0.0.1:5353 --upstream 192.0.2.53:5354 --stop-file "$WORK/dns.stop" \
    --ready-file "$WORK/dns.ready" > "$WORK/dns-server.log" 2>&1 &
  DNS_PID=$!
  PIDS="$PIDS $DNS_PID"
  i=0
  while [ "$i" -lt 400 ]; do
    if [ -e "$WORK/dns.ready" ]; then break; fi
    if ! kill -0 "$DNS_PID" 2>/dev/null; then cat "$WORK/dns-server.log" >&2; fail "DNS server exited"; fi
    i=$((i + 1))
    sleep 0.05
  done
  [ -e "$WORK/dns.ready" ] || fail "DNS server did not become ready"
  log "dns server ready: listen=127.0.0.1:5353"

  expect_ok "DNS mesh A answer" "id=4101 rcode=0 aa=1 tc=0 an=1 rdata=6440000a" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 service.mesh.xnet A 4101
  expect_ok "DNS mesh AAAA answer" "id=4102 rcode=0 aa=1 tc=0 an=1 rdata=fd000000000000000000000000000010" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 service.mesh.xnet AAAA 4102
  expect_ok "DNS mesh TXT answer" "id=4103 rcode=0 aa=1 tc=0 an=1 rdata=0568656c6c6f" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 txt.mesh.xnet TXT 4103
  expect_ok "DNS unknown mesh name is NXDOMAIN" "id=4104 rcode=3 aa=1 tc=0 an=0" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 missing.mesh.xnet A 4104
  expect_ok "DNS split query is forwarded to stub" "id=4105 rcode=0 aa=0 tc=0 an=1 rdata=cb007107" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 db.corp.example A 4105
  expect_ok "DNS system query is forwarded to upstream" "id=4106 rcode=0 aa=0 tc=0 an=1 rdata=cb007107" \
    "$XSH" "$DNSQ" 127.0.0.1 5353 example.org A 4106

  : > "$WORK/dns.stop"
  i=0
  while [ "$i" -lt 200 ]; do
    if ! kill -0 "$DNS_PID" 2>/dev/null; then break; fi
    i=$((i + 1))
    sleep 0.05
  done
  wait "$STUB_PID" 2>/dev/null || true
  cat "$WORK/stub.log" >> "$RECEIPT"
  [ "$(grep -c 'stub answered' "$WORK/stub.log")" -eq 2 ] || fail "stub did not answer two forwarded queries"
  log "PASS stub answered two forwarded queries"
  stop_controller
  log "PASS DNS receipt complete"
  RECEIPT=""
}

section_routes() {
  want routes || return 0
  RECEIPT="$OUT/n2-routes.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-UNIT-005 subnet routes and overlap refusal"
  write_config "$WORK/routes.json" "$WORK/routes.sqlite" 60000 18447
  start_controller "$WORK/routes.json" "$WORK/routes-ctrl.log"
  log "controller ready: --config $WORK/routes.json"
  expect_ok "invite alpha for routes" "invitation id=inv-r-a expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/routes.json" --device alpha --name inv-r-a --out "$WORK/inv-r-a.bin"
  expect_ok "invite beta for routes" "invitation id=inv-r-b expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/routes.json" --device beta --name inv-r-b --out "$WORK/inv-r-b.bin"
  expect_ok "enroll alpha for routes" "enrolled device=alpha generation=1" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/routes.json" --invitation "$WORK/inv-r-a.bin" \
    --device alpha --state "$WORK/state-r-a.json" --map "$WORK/map-r-a.bin"
  expect_ok "enroll beta for routes" "enrolled device=beta generation=2" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/routes.json" --invitation "$WORK/inv-r-b.bin" \
    --device beta --state "$WORK/state-r-b.json" --map "$WORK/map-r-b.bin"

  cat > "$WORK/routes-ok.json" <<'EOF'
[{"prefix": "10.20.0.0/16", "device": "alpha"}]
EOF
  cat > "$WORK/routes-default.json" <<'EOF'
[{"prefix": "0.0.0.0/0", "device": "alpha"}]
EOF
  cat > "$WORK/routes-overlap.json" <<'EOF'
[
  {"prefix": "10.20.0.0/16", "device": "alpha"},
  {"prefix": "10.20.1.0/24", "device": "beta"}
]
EOF
  cat > "$WORK/routes-shadow.json" <<'EOF'
[{"prefix": "100.64.0.0/16", "device": "alpha"}]
EOF
  cat > "$WORK/routes-unknown.json" <<'EOF'
[{"prefix": "10.30.0.0/16", "device": "ghost"}]
EOF
  expect_ok "controller routes-set accepts subnet route" "routes count=1 stored=true" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-ok.json"
  expect_failure "default route is refused" "default route" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-default.json"
  expect_failure "overlapping routes are refused" "overlaps" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-overlap.json"
  expect_failure "route shadowing a mesh address is refused" "shadows a mesh device address" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-shadow.json"
  expect_failure "route owned by an unknown device is refused" "not an active device" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-unknown.json"
  expect_failure "route owned by a lease-expired device is refused" "not an active device" \
    "$XSH" "$CONTROLLER" routes-set --config "$WORK/routes.json" --routes "$WORK/routes-ok.json" \
    --now-ms "$(( $(date +%s) * 1000 + 3600000 ))"

  expect_ok "route payload delivered over TLS" \
    "sync device=alpha update=delta generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/routes.json" --state "$WORK/state-r-a.json" \
    --map "$WORK/map-r-a.bin" --out-dir "$WORK/routes-payloads"
  grep -q '"prefix":"10.20.0.0/16"' "$WORK/routes-payloads/routes.json" || fail "routes payload missing prefix"
  log "PASS fetched routes.json payload file"
  stop_controller
  log "PASS routes receipt complete"
  RECEIPT=""
}

section_acl() {
  want acl || return 0
  RECEIPT="$OUT/n2-acl.txt"
  : > "$RECEIPT"
  write_env_header "N2-C-NEG-001 controller ACL source spoofing, default deny and revocation"
  write_config "$WORK/acl.json" "$WORK/acl.sqlite" 60000 18448
  start_controller "$WORK/acl.json" "$WORK/acl-ctrl.log"
  log "controller ready: --config $WORK/acl.json"
  expect_ok "invite alpha for ACL" "invitation id=inv-acl-a expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/acl.json" --device alpha --name inv-acl-a --out "$WORK/inv-acl-a.bin"
  expect_ok "invite beta for ACL" "invitation id=inv-acl-b expires_ms=" \
    "$XSH" "$CONTROLLER" invite --config "$WORK/acl.json" --device beta --name inv-acl-b --out "$WORK/inv-acl-b.bin"
  expect_ok "enroll alpha for ACL" "enrolled device=alpha generation=1" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/acl.json" --invitation "$WORK/inv-acl-a.bin" \
    --device alpha --state "$WORK/state-acl-a.json" --map "$WORK/map-acl-a.bin"
  expect_ok "enroll beta for ACL" "enrolled device=beta generation=2" \
    "$XSH" "$DEVCLIENT" enroll --config "$WORK/acl.json" --invitation "$WORK/inv-acl-b.bin" \
    --device beta --state "$WORK/state-acl-b.json" --map "$WORK/map-acl-b.bin"

  cat > "$WORK/policy.json" <<'EOF'
{
  "rules": [
    {"id": "allow-web", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 80, "last": 443}], "action": "accept"}
  ]
}
EOF
  expect_ok "controller policy-set stores policy" "policy rules=1 stored=true" \
    "$XSH" "$CONTROLLER" policy-set --config "$WORK/acl.json" --policy "$WORK/policy.json"
  expect_ok "policy payload delivered over TLS" \
    "sync device=alpha update=delta generation=2 peers=1" \
    "$XSH" "$DEVCLIENT" sync --config "$WORK/acl.json" --state "$WORK/state-acl-a.json" \
    --map "$WORK/map-acl-a.bin" --out-dir "$WORK/acl-payloads"
  grep -q '"id":"allow-web"' "$WORK/acl-payloads/policy.json" || fail "policy payload missing rule"
  log "PASS fetched policy.json payload file"

  now_ms=$(( $(date +%s) * 1000 ))
  expect_ok "allowed port accepted, default deny, spoof refused" "acl checks passed=4/4" \
    "$XSH" "$CHECKPOLICY" --db "$WORK/acl.sqlite" --now-ms "$now_ms" --source alpha --dest beta \
    --allow-port 80 --deny-port 22 --mode active

  expect_ok "controller revokes beta for ACL" "revoked device=beta" \
    "$XSH" "$CONTROLLER" revoke --config "$WORK/acl.json" --device beta
  now_ms=$(( $(date +%s) * 1000 ))
  expect_ok "revoked peer and destination denied" "acl checks passed=2/2" \
    "$XSH" "$CHECKPOLICY" --db "$WORK/acl.sqlite" --now-ms "$now_ms" --source alpha --dest beta \
    --allow-port 80 --deny-port 22 --mode revoked
  log "note: full node-agent netns firewall receipt is lane E's qualification run"
  stop_controller
  log "PASS ACL receipt complete"
  RECEIPT=""
}

setup_common
section_enrollment
section_map_versions
section_crash
section_dns
section_routes
section_acl
printf 'inside.sh: all requested sections passed: %s\n' "$SECTIONS"
