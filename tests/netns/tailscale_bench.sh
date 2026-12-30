#!/bin/sh
# N3-E-BENCH-001 DERP/Tailscale comparison harness.
#
# Runs as root inside the pinned privileged Alpine container with --network none.
# Builds an isolated topology identical to tests/netns/n3.sh hub_topology
# (namespaces a=10.99.1.1, b=10.99.1.2, svc=10.99.1.3 over a veth bridge),
# runs pinned Headscale and pinned derper locally inside svc, runs two pinned
# tailscale CLI clients in userspace-networking mode (a/b, no TUN, no host
# routes) and measures the xnet net_bench UDP workload over forced DERP relay.
#
# Env:
#   BENCH_BIN_DIR        directory with tailscale, tailscaled, headscale, derper, tsudp
#   BENCH_OUT_DIR        receipt/output directory (default /out)
#   XNET_RECEIPT_PREFIX  receipt base name in BENCH_OUT_DIR (default n3-derp-tailscale)
#   XNET_TSNET_MTU       tsnet userspace netstack MTU passed to tsudp --mtu
#                        (default 1420, matched to xnet kernel WireGuard MTU;
#                        0 keeps the Tailscale default 1280)
#   XNET_ECHO_SAMPLES    echo samples (default 500);  XNET_ECHO_WARMUP (default 5)
#   XNET_BLAST_PAYLOAD   blast payload bytes (default 1200); XNET_BLAST_COUNT (default 2000)
#   XNET_TS_BLAST_BATCH  blast pacing batch (default 20); XNET_TS_BLAST_SPACING_US (default 1000);
#                        batch 0 or spacing 0 disables pacing (unpaced saturation run)
#   XNET_EXPLORATORY     1 to run the exploratory narrow/paced tsnet blasts (default 0)
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

BIN=${BENCH_BIN_DIR:-/bench-bin}
OUT=${BENCH_OUT_DIR:-/out}
TS_COMMIT=${XNET_TAILSCALE_COMMIT:-unknown}
HS_COMMIT=${XNET_HEADSCALE_COMMIT:-unknown}
IMAGE_ID=${XNET_IMAGE_ID:-unknown}
GO_VERSION=${XNET_GO_VERSION:-unknown}
XNET_COMPARISON_MD=${XNET_COMPARISON_MD:-/bench/xnet-n3-bench.md}
RECEIPT_PREFIX=${XNET_RECEIPT_PREFIX:-n3-derp-tailscale}
TS_MTU=${XNET_TSNET_MTU:-1420}
ECHO_SAMPLES=${XNET_ECHO_SAMPLES:-500}
ECHO_WARMUP=${XNET_ECHO_WARMUP:-5}
BLAST_PAYLOAD=${XNET_BLAST_PAYLOAD:-1200}
BLAST_COUNT=${XNET_BLAST_COUNT:-2000}
TS_BLAST_BATCH=${XNET_TS_BLAST_BATCH:-20}
TS_BLAST_SPACING_US=${XNET_TS_BLAST_SPACING_US:-1000}
EXPLORATORY=${XNET_EXPLORATORY:-0}
EXPL_NARROW_COUNT=${XNET_EXPL_NARROW_COUNT:-200}
EXPL_PACED_COUNT=${XNET_EXPL_PACED_COUNT:-2000}
EXPL_PACED_BATCH=${XNET_EXPL_PACED_BATCH:-5}
EXPL_PACED_SPACING_US=${XNET_EXPL_PACED_SPACING_US:-1000}
EXPLORATORY_ENABLED_V=false
EXPL_NARROW_BLAST_LINE="skipped"
EXPL_NARROW_SINK_LINE="skipped"
EXPL_PACED_BLAST_LINE="skipped"
EXPL_PACED_SINK_LINE="skipped"
RELAY_PROBE_LINES=""
TSNET_MTU_CLIENT=""
TSNET_MTU_SERVER=""

WORK=$(mktemp -d /tmp/n3-derp.XXXXXX)
NETNS_LIST=""
BG_PIDS=""
VETH_COUNTER=0

log() { printf '%s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

is_uint() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

for numeric in "$TS_MTU" "$ECHO_SAMPLES" "$ECHO_WARMUP" "$BLAST_PAYLOAD" "$BLAST_COUNT" \
  "$TS_BLAST_BATCH" "$TS_BLAST_SPACING_US" "$EXPLORATORY" "$EXPL_NARROW_COUNT" \
  "$EXPL_PACED_COUNT" "$EXPL_PACED_BATCH" "$EXPL_PACED_SPACING_US"; do
  is_uint "$numeric" || fail "benchmark parameters must be unsigned integers, got: $numeric"
done
[ "$ECHO_SAMPLES" -ge 1 ] || fail "XNET_ECHO_SAMPLES must be positive"
[ "$BLAST_PAYLOAD" -ge 1 ] && [ "$BLAST_PAYLOAD" -le 65000 ] || fail "XNET_BLAST_PAYLOAD must be 1..65000"
[ "$BLAST_COUNT" -ge 1 ] || fail "XNET_BLAST_COUNT must be positive"
[ "$EXPLORATORY" -le 1 ] || fail "XNET_EXPLORATORY must be 0 or 1"
EFFECTIVE_MTU=$TS_MTU
if [ "$TS_MTU" -eq 0 ]; then EFFECTIVE_MTU=1280; fi

cleanup() {
  status=$?
  trap - EXIT INT TERM
  for pid in $BG_PIDS; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for ns in $NETNS_LIST; do ip netns del "$ns" 2>/dev/null || true; done
  exit "$status"
}
trap cleanup EXIT INT TERM

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"
}
require_bin() {
  [ -x "$BIN/$1" ] || fail "missing binary: $BIN/$1"
}

for t in ip nft openssl curl sha256sum sed awk grep sort tail timeout uname; do
  require_tool "$t"
done
for b in tailscale tailscaled headscale derper tsudp; do
  require_bin "$b"
done

environment_header() {
  log "== environment =="
  log "tailscale-commit: $TS_COMMIT"
  log "headscale-commit: $HS_COMMIT"
  log "go-version: $GO_VERSION"
  log "container-image-id: $IMAGE_ID"
  log "kernel: $(uname -s) $(uname -r) $(uname -m)"
  log "alpine-release: $(cat /etc/alpine-release 2>/dev/null || printf unknown)"
  log "hostname: $(hostname)"
  log "host-netns: $(readlink /proc/self/ns/net)"
  log "host-links: $(ip -brief link | tr '\n' ';')"
  for b in tailscale tailscaled headscale derper tsudp; do
    log "binary-$b-sha256: $(sha256sum "$BIN/$b" | cut -d' ' -f1)"
  done
  log "tailscale-version: $("$BIN/tailscale" --version 2>&1 | head -1)"
  log "tailscaled-version: $("$BIN/tailscaled" --version 2>&1 | head -1)"
  log "headscale-version: $("$BIN/headscale" version 2>&1 | head -1)"
  log "derper-version: $("$BIN/derper" --version 2>&1 | head -1)"
  log "openssl-version: $(openssl version 2>&1 | head -1)"
  log "nft-version: $(nft --version 2>&1 | head -1)"
  log "iproute2-version: $(ip -V 2>&1 | head -1)"
}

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

hub_topology() {
  ns_add hub
  ns_add a
  ns_add b
  ns_add svc
  ip -n hub link add br0 type bridge
  ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  ip -n hub link set br0 up
  veth_pair hub p-a a eth0
  ip -n hub link set p-a master br0
  ip -n hub link set p-a up
  veth_pair hub p-b b eth0
  ip -n hub link set p-b master br0
  ip -n hub link set p-b up
  veth_pair hub p-s svc eth0
  ip -n hub link set p-s master br0
  ip -n hub link set p-s up
  ip -n a addr add 10.99.1.1/24 dev eth0
  ip -n b addr add 10.99.1.2/24 dev eth0
  ip -n svc addr add 10.99.1.3/24 dev eth0
  ip -n a link set eth0 up
  ip -n b link set eth0 up
  ip -n svc link set eth0 up
  log "topology: hub bridge; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24"
}

block_direct_udp() {
  cat > "$WORK/nft-a.nft" <<'EOF'
table inet xnetblock {
  chain output {
    type filter hook output priority 0; policy accept;
    ip daddr 10.99.1.2 meta l4proto udp counter drop
  }
}
EOF
  cat > "$WORK/nft-b.nft" <<'EOF'
table inet xnetblock {
  chain output {
    type filter hook output priority 0; policy accept;
    ip daddr 10.99.1.1 meta l4proto udp counter drop
  }
}
EOF
  ip netns exec a nft -f "$WORK/nft-a.nft"
  ip netns exec b nft -f "$WORK/nft-b.nft"
  log "derp-only-enforcement: nftables drop of direct UDP a<->b (a drops 10.99.1.2 udp, b drops 10.99.1.1 udp); control/DERP traffic to svc 10.99.1.3 allowed"
}

gen_certs() {
  CERTS=$WORK/certs
  CA=$CERTS/ca.pem
  mkdir -p "$CERTS/headscale" "$CERTS/derp"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERTS/ca.key" -out "$CA" -days 30 \
    -subj "/CN=xnet-derp-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 || fail "openssl CA generation failed"
  chmod 600 "$CERTS/ca.key"
  CA_SHA256=$(openssl dgst -sha256 -binary "$CA" | sha256sum | cut -d' ' -f1)
  for name in headscale.test derp.test; do
    if [ "$name" = "headscale.test" ]; then dir="$CERTS/headscale"; else dir="$CERTS/derp"; fi
    openssl req -newkey rsa:2048 -nodes -keyout "$dir/$name.key" -out "$dir/$name.csr" \
      -subj "/CN=$name" >/dev/null 2>&1 || fail "openssl CSR generation failed for $name"
    cat > "$dir/$name.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$name,IP:10.99.1.3
EOF
    openssl x509 -req -in "$dir/$name.csr" -CA "$CA" -CAkey "$CERTS/ca.key" \
      -CAcreateserial -out "$dir/$name.crt" -days 30 -extfile "$dir/$name.ext" >/dev/null 2>&1 ||
      fail "openssl leaf signing failed for $name"
    chmod 600 "$dir/$name.key"
    rm -f "$dir/$name.csr" "$dir/$name.ext"
  done
  log "ca-sha256: $CA_SHA256"
}

hosts_entry() {
  if ! grep -q '^10\.99\.1\.3[[:space:]]*headscale\.test' /etc/hosts 2>/dev/null; then
    printf '10.99.1.3 headscale.test derp.test\n' >> /etc/hosts || fail "cannot write /etc/hosts"
  fi
}

write_configs() {
  HSDIR=$WORK/headscale
  mkdir -p "$HSDIR"
  DERP_YAML=$HSDIR/derp.yaml
  cat > "$DERP_YAML" <<'EOF'
regions:
  900:
    regionid: 900
    regioncode: xnetderp
    regionname: Xnet Local DERP
    nodes:
      - name: 900a
        regionid: 900
        hostname: derp.test
        ipv4: 10.99.1.3
        stunport: 3478
        stunonly: false
        derpport: 443
EOF
  HS_CONF=$HSDIR/config.yaml
  HS_SOCK=$HSDIR/headscale.sock
  cat > "$HS_CONF" <<EOF
server_url: "https://headscale.test:50443"
listen_addr: "0.0.0.0:50443"
metrics_listen_addr: ""
unix_socket: "$HS_SOCK"
unix_socket_permission: "0770"
check_updates: false
noise:
  private_key_path: "$HSDIR/noise_private.key"
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
policy:
  path: ""
  mode: file
log:
  level: info
  format: text
logtail:
  enabled: false
database:
  type: sqlite
  sqlite:
    path: "$HSDIR/db.sqlite"
dns:
  magic_dns: false
  base_domain: tailnet.internal
  override_local_dns: false
tls:
  cert_path: "$CERTS/headscale/headscale.test.crt"
  key_path: "$CERTS/headscale/headscale.test.key"
derp:
  server:
    enabled: false
  urls: []
  paths: ["$DERP_YAML"]
cli:
  address: ""
  timeout: 5s
  insecure: false
EOF
}

start_derper() {
  ip netns exec svc env SSL_CERT_FILE="$CA" "$BIN/derper" \
    --hostname=derp.test \
    --a=10.99.1.3:443 \
    --http-port=-1 \
    --stun-port=3478 \
    --certmode=manual \
    --certdir="$CERTS/derp" \
    --verify-clients=false \
    > "$WORK/derper.log" 2>&1 &
  DERP_PID=$!
  BG_PIDS="$BG_PIDS $DERP_PID"
  i=0
  while ! ip netns exec svc curl -fsS --cacert "$CA" --max-time 2 https://derp.test/ -o /dev/null 2>/dev/null; do
    i=$((i + 1))
    kill -0 "$DERP_PID" 2>/dev/null || { cat "$WORK/derper.log" >&2; fail "derper exited during startup"; }
    [ "$i" -lt 100 ] || { cat "$WORK/derper.log" >&2; fail "derper did not become ready"; }
    sleep 0.1
  done
  log "derper-ready: https://derp.test:443 region=900 code=xnetderp stun=3478"
}

start_headscale() {
  ip netns exec svc env SSL_CERT_FILE="$CA" "$BIN/headscale" --config "$HS_CONF" serve \
    > "$WORK/headscale.log" 2>&1 &
  HS_PID=$!
  BG_PIDS="$BG_PIDS $HS_PID"
  i=0
  while ! "$BIN/headscale" --config "$HS_CONF" users list > "$WORK/hs-users-list.txt" 2>&1; do
    i=$((i + 1))
    kill -0 "$HS_PID" 2>/dev/null || { cat "$WORK/headscale.log" >&2; fail "headscale exited during startup"; }
    [ "$i" -lt 200 ] || { cat "$WORK/headscale.log" >&2; fail "headscale CLI not ready"; }
    sleep 0.1
  done
  log "headscale-ready: https://headscale.test:50443 config=$HS_CONF"
}

create_key() {
  "$BIN/headscale" --config "$HS_CONF" users create bench > "$WORK/hs-users-create.txt" 2>&1 ||
    { cat "$WORK/hs-users-create.txt" >&2; fail "headscale users create failed"; }
  AUTHKEY=$("$BIN/headscale" --config "$HS_CONF" auth keys create bench --reusable --expiry 24h \
    2> "$WORK/hs-authkey.err")
  [ -n "$AUTHKEY" ] || { cat "$WORK/hs-authkey.err" >&2; fail "headscale auth key create produced no key"; }
  log "headscale-authkey: created reusable key for local user bench (secret not logged)"
}

start_cli_node() {
  ns=$1
  name=$2
  dir="$WORK/ts-cli-$name"
  mkdir -p "$dir"
  sock="$dir/tailscaled.sock"
  ip netns exec "$ns" env SSL_CERT_FILE="$CA" "$BIN/tailscaled" \
    --tun=userspace-networking \
    --statedir="$dir" \
    --socket="$sock" \
    --no-logs-no-support \
    > "$WORK/tailscaled-$name.log" 2>&1 &
  pid=$!
  BG_PIDS="$BG_PIDS $pid"
  i=0
  while [ ! -S "$sock" ]; do
    i=$((i + 1))
    kill -0 "$pid" 2>/dev/null || { cat "$WORK/tailscaled-$name.log" >&2; fail "tailscaled $name exited"; }
    [ "$i" -lt 200 ] || { cat "$WORK/tailscaled-$name.log" >&2; fail "tailscaled $name socket missing"; }
    sleep 0.1
  done
  ip netns exec "$ns" env SSL_CERT_FILE="$CA" timeout 90 "$BIN/tailscale" --socket="$sock" up \
    --login-server="https://headscale.test:50443" \
    --authkey="$AUTHKEY" \
    --hostname="$name" \
    --accept-dns=false \
    > "$WORK/tailscale-up-$name.log" 2>&1 ||
    { cat "$WORK/tailscale-up-$name.log" >&2; fail "tailscale up $name failed"; }
  log "cli-node: name=$name ns=$ns mode=userspace-networking socket=$sock"
}

CLI_SA=""
CLI_SB=""
RTT_LINE=""
RTT_SAMPLES=""
ECHO_SRV_LINE=""
CLIENT_META=""
BLAST_LINE=""
SINK_LINE=""
CLI_PING_LINE=""
CLI_STATUS_SUMMARY=""
ECHO_CLI_STATUS=""
ECHO_SRV_STATUS=""
NODES_SUMMARY=""
NFT_DROP_A="none"
NFT_DROP_B="none"
start_cli_clients() {
  start_cli_node a alpha-cli
  start_cli_node b beta-cli
  CLI_SA="$WORK/ts-cli-alpha-cli/tailscaled.sock"
  CLI_SB="$WORK/ts-cli-beta-cli/tailscaled.sock"
  i=0
  while :; do
    ip netns exec a env SSL_CERT_FILE="$CA" "$BIN/tailscale" --socket="$CLI_SA" status --json \
      > "$WORK/cli-alpha-status.json" 2>/dev/null || true
    if grep -q '"HostName": "beta-cli"' "$WORK/cli-alpha-status.json" 2>/dev/null; then
      break
    fi
    i=$((i + 1))
    [ "$i" -lt 200 ] || fail "alpha-cli did not see beta-cli in status"
    sleep 0.1
  done
  : > "$WORK/cli-ping.txt"
  i=0
  while [ "$i" -lt 15 ]; do
    ip netns exec a env SSL_CERT_FILE="$CA" timeout 15 "$BIN/tailscale" --socket="$CLI_SA" \
      ping --c 1 beta-cli > "$WORK/ping-iter.txt" 2>&1 || true
    cat "$WORK/ping-iter.txt" >> "$WORK/cli-ping.txt"
    if grep -q 'via DERP' "$WORK/ping-iter.txt"; then
      break
    fi
    i=$((i + 1))
    sleep 1
  done
  if ! grep -q 'via DERP' "$WORK/ping-iter.txt"; then
    cat "$WORK/cli-ping.txt" >&2
    fail "CLI tailscale clients did not establish a DERP path"
  fi
  ip netns exec a env SSL_CERT_FILE="$CA" "$BIN/tailscale" --socket="$CLI_SA" status --json > "$OUT/cli-alpha-status.json"
  ip netns exec b env SSL_CERT_FILE="$CA" "$BIN/tailscale" --socket="$CLI_SB" status --json > "$OUT/cli-beta-status.json"
  cp "$WORK/cli-ping.txt" "$OUT/cli-ping-alpha-beta.txt"
  CLI_PING_LINE=$(grep 'via DERP' "$WORK/ping-iter.txt" | tail -1)
  CLI_STATUS_SUMMARY=$(grep -E '"(HostName|Relay|CurAddr)"' "$OUT/cli-alpha-status.json" | tr -d ' "' | tr '\n' ';')
  log "cli-derp-ping: $CLI_PING_LINE"
}

wait_file_line() {
  file=$1
  pattern=$2
  wait_pid=$3
  i=0
  while ! grep -q "$pattern" "$file" 2>/dev/null; do
    i=$((i + 1))
    if ! kill -0 "$wait_pid" 2>/dev/null; then
      cat "$file" >&2
      fail "process exited before $pattern appeared in $file"
    fi
    [ "$i" -lt 1200 ] || { cat "$file" >&2; fail "timeout waiting for $pattern in $file"; }
    sleep 0.1
  done
}

run_tsnet_echo() {
  ECHO_SRV_LOG="$WORK/tsnet-echo-server.log"
  ip netns exec b env SSL_CERT_FILE="$CA" "$BIN/tsudp" \
    --mode echo-server \
    --dir "$WORK/tsnet-beta" \
    --hostname beta-bench \
    --control-url "https://headscale.test:50443" \
    --authkey "$AUTHKEY" \
    --port 9900 \
    --count 100000 \
    --idle-timeout-ms 3000 \
    --payload-bytes 64 \
    --mtu "$TS_MTU" \
    --peer-host alpha-bench \
    --status-out "$OUT/tsnet-beta-echo-status.json" \
    > "$ECHO_SRV_LOG" 2>&1 &
  ECHO_SRV_PID=$!
  BG_PIDS="$BG_PIDS $ECHO_SRV_PID"
  wait_file_line "$ECHO_SRV_LOG" '^ready ' "$ECHO_SRV_PID"
  TARGET=$(sed -n 's/^ready //p' "$ECHO_SRV_LOG" | tail -1)
  log "tsnet-echo-server: ready target=$TARGET warmup=$ECHO_WARMUP samples=$ECHO_SAMPLES server exits after 3000ms idle"
  ECHO_CLI_LOG="$WORK/tsnet-echo-client.log"
  ip netns exec a env SSL_CERT_FILE="$CA" "$BIN/tsudp" \
    --mode echo-client \
    --dir "$WORK/tsnet-alpha" \
    --hostname alpha-bench \
    --control-url "https://headscale.test:50443" \
    --authkey "$AUTHKEY" \
    --peer "$TARGET" \
    --peer-host beta-bench \
    --payload-bytes 64 \
    --mtu "$TS_MTU" \
    --count "$ECHO_SAMPLES" \
    --interval-us 1000 \
    --warmup "$ECHO_WARMUP" \
    --status-out "$OUT/tsnet-alpha-echo-status.json" \
    > "$ECHO_CLI_LOG" 2>&1 ||
    { cat "$ECHO_CLI_LOG" >&2; fail "tsnet echo-client failed"; }
  wait "$ECHO_SRV_PID" || { cat "$ECHO_SRV_LOG" >&2; fail "tsnet echo-server failed"; }
  cp "$ECHO_SRV_LOG" "$OUT/tsnet-echo-server.log"
  cp "$ECHO_CLI_LOG" "$OUT/tsnet-echo-client.log"
  RTT_LINE=$(grep '^client sent=' "$ECHO_CLI_LOG" | tail -1)
  RTT_SAMPLES=$(sed -n 's/^samples_ns=//p' "$ECHO_CLI_LOG" | tail -1)
  ECHO_SRV_LINE=$(grep '^server received=' "$ECHO_SRV_LOG" | tail -1)
  [ -n "$RTT_LINE" ] || fail "missing tsnet echo client line"
  TSNET_MTU_CLIENT=$(sed -n 's/^mtu effective=\([0-9]*\) requested=.*/\1/p' "$ECHO_CLI_LOG" | tail -1)
  TSNET_MTU_SERVER=$(sed -n 's/^mtu effective=\([0-9]*\) requested=.*/\1/p' "$ECHO_SRV_LOG" | tail -1)
  [ -n "$TSNET_MTU_CLIENT" ] || fail "tsudp echo client did not report its effective MTU"
  if [ "$TS_MTU" -gt 0 ] && [ "$TSNET_MTU_CLIENT" != "$TS_MTU" ]; then
    fail "tsnet MTU knob did not take effect: requested=$TS_MTU effective=$TSNET_MTU_CLIENT"
  fi
  log "tsnet-mtu: requested=$TS_MTU effective_client=$TSNET_MTU_CLIENT effective_server=${TSNET_MTU_SERVER:-unknown}"
  CLIENT_META=$(grep '^client-meta:' "$ECHO_CLI_LOG" | tail -1)
  ECHO_CLI_STATUS=$(grep '^status peer=beta-bench' "$ECHO_CLI_LOG" | tail -1)
  ECHO_SRV_STATUS=$(grep '^status peer=alpha-bench' "$ECHO_SRV_LOG" | tail -1)
  log "tsnet-derp-rtt: $RTT_LINE"
  log "tsnet-derp-echo-server: $ECHO_SRV_LINE"
  log "tsnet-derp-client-meta: $CLIENT_META"
}

run_blast_pair() {
  bp_label=$1
  bp_port=$2
  bp_count=$3
  bp_batch=$4
  bp_spacing=$5
  bp_tag=$6
  bp_sink_log="$WORK/tsnet-sink-$bp_tag.log"
  ip netns exec b env SSL_CERT_FILE="$CA" "$BIN/tsudp" \
    --mode sink \
    --dir "$WORK/tsnet-beta" \
    --hostname beta-bench \
    --control-url "https://headscale.test:50443" \
    --authkey "$AUTHKEY" \
    --port "$bp_port" \
    --mtu "$TS_MTU" \
    --count "$bp_count" \
    --payload-bytes "$BLAST_PAYLOAD" \
    --status-out "$OUT/tsnet-beta-$bp_tag-status.json" \
    > "$bp_sink_log" 2>&1 &
  bp_sink_pid=$!
  BG_PIDS="$BG_PIDS $bp_sink_pid"
  wait_file_line "$bp_sink_log" '^ready ' "$bp_sink_pid"
  bp_target=$(sed -n 's/^ready //p' "$bp_sink_log" | tail -1)
  log "tsnet-$bp_label-sink: ready target=$bp_target requested=$bp_count payload=$BLAST_PAYLOAD batch=$bp_batch spacing_us=$bp_spacing"
  bp_blast_log="$WORK/tsnet-blast-$bp_tag.log"
  # A tsnet UDP Write blocks indefinitely once the DERP/tsnet path stalls, so
  # an unpaced count that overruns the receiver's buffers would hang the bench.
  ip netns exec a env SSL_CERT_FILE="$CA" timeout 180 "$BIN/tsudp" \
    --mode blast \
    --dir "$WORK/tsnet-alpha" \
    --hostname alpha-bench \
    --control-url "https://headscale.test:50443" \
    --authkey "$AUTHKEY" \
    --peer "$bp_target" \
    --peer-host beta-bench \
    --mtu "$TS_MTU" \
    --payload-bytes "$BLAST_PAYLOAD" \
    --count "$bp_count" \
    --blast-batch "$bp_batch" \
    --blast-spacing-us "$bp_spacing" \
    --status-out "$OUT/tsnet-alpha-$bp_tag-status.json" \
    > "$bp_blast_log" 2>&1 ||
    { cat "$bp_blast_log" >&2; fail "tsnet $bp_label blast failed"; }
  wait "$bp_sink_pid" || { cat "$bp_sink_log" >&2; fail "tsnet $bp_label sink failed"; }
  cp "$bp_sink_log" "$OUT/tsnet-sink-$bp_tag.log"
  cp "$bp_blast_log" "$OUT/tsnet-blast-$bp_tag.log"
  BP_BLAST_LINE=$(grep '^blast ' "$bp_blast_log" | tail -1)
  BP_SINK_LINE=$(grep '^sink ' "$bp_sink_log" | tail -1)
  [ -n "$BP_BLAST_LINE" ] || fail "missing tsnet $bp_label blast line"
  log "tsnet-$bp_label-goodput: $BP_BLAST_LINE"
  log "tsnet-$bp_label-sink: $BP_SINK_LINE"
}

run_tsnet_goodput() {
  run_blast_pair derp 9901 "$BLAST_COUNT" "$TS_BLAST_BATCH" "$TS_BLAST_SPACING_US" main
  BLAST_LINE=$BP_BLAST_LINE
  SINK_LINE=$BP_SINK_LINE
}

run_tsnet_exploratory() {
  if [ "$EXPLORATORY" != 1 ]; then
    log "tsnet-exploratory: skipped (set XNET_EXPLORATORY=1 to run burst/queue probes)"
    return 0
  fi
  EXPLORATORY_ENABLED_V=true
  log "tsnet-exploratory: narrow unpaced burst and paced sends (exploratory, no parity claim)"
  run_blast_pair exploratory-narrow-unpaced 9902 "$EXPL_NARROW_COUNT" 0 0 narrow
  EXPL_NARROW_BLAST_LINE=$BP_BLAST_LINE
  EXPL_NARROW_SINK_LINE=$BP_SINK_LINE
  run_blast_pair exploratory-paced 9903 "$EXPL_PACED_COUNT" "$EXPL_PACED_BATCH" "$EXPL_PACED_SPACING_US" paced
  EXPL_PACED_BLAST_LINE=$BP_BLAST_LINE
  EXPL_PACED_SINK_LINE=$BP_SINK_LINE
}

capture_evidence() {
  ip netns exec a nft list ruleset > "$OUT/nft-a-ruleset.txt"
  ip netns exec b nft list ruleset > "$OUT/nft-b-ruleset.txt"
  cp "$HS_CONF" "$OUT/headscale-config.yaml"
  cp "$DERP_YAML" "$OUT/derp-map.yaml"
  "$BIN/headscale" --config "$HS_CONF" nodes list > "$OUT/headscale-nodes.txt" 2>&1 || true
  "$BIN/headscale" --config "$HS_CONF" nodes list -o json > "$OUT/headscale-nodes.json" 2>&1 || true
  grep -n 'xnetblock\|counter packets' "$OUT/nft-a-ruleset.txt" > "$OUT/nft-a-summary.txt" || true
  grep -n 'xnetblock\|counter packets' "$OUT/nft-b-ruleset.txt" > "$OUT/nft-b-summary.txt" || true
  NFT_DROP_A=$(grep -o 'packets [0-9]* bytes [0-9]* drop' "$OUT/nft-a-ruleset.txt" | head -1)
  NFT_DROP_B=$(grep -o 'packets [0-9]* bytes [0-9]* drop' "$OUT/nft-b-ruleset.txt" | head -1)
  NODES_SUMMARY=$(tr '\n' ';' < "$OUT/headscale-nodes.txt")
}

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' |
    awk 'BEGIN { ORS = "" }
      { if (NR > 1) printf "\\n"; printf "%s", $0 }'
}

write_receipt() {
  HOSTNAME_V=$(hostname 2>/dev/null || printf unknown)
  SYSNAME_V=$(uname -s)
  RELEASE_V=$(uname -r)
  VERSION_V=$(uname -v | tr ' ' '_')
  MACHINE_V=$(uname -m)
  OS_NAME_V=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)
  OS_VERSION_V=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)
  CPU_COUNT_V=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || printf 0)
  LOAD1_V=$(awk '{print $1}' /proc/loadavg 2>/dev/null || printf 0)
  LOAD5_V=$(awk '{print $2}' /proc/loadavg 2>/dev/null || printf 0)
  LOAD15_V=$(awk '{print $3}' /proc/loadavg 2>/dev/null || printf 0)
  if [ -x "${XNET_XSH:-}" ]; then
    XSH_VERSION_V=$("$XNET_XSH" -V 2>/dev/null | head -1 | sed 's/"/\\"/g')
  else
    XSH_VERSION_V="not-invoked (pinned xsh not mounted)"
  fi
  RECEIVED_V=$(printf '%s\n' "$RTT_LINE" | sed -n 's/.*received=\([0-9][0-9]*\).*/\1/p')
  FAILED_V=$(printf '%s\n' "$RTT_LINE" | sed -n 's/.*failed=\([0-9][0-9]*\).*/\1/p')
  RECEIVED_V=${RECEIVED_V:-0}
  FAILED_V=${FAILED_V:-0}
  SAMPLES_JSON=$(printf '%s' "$RTT_SAMPLES" | sed 's/,/, /g')
  STATS=$(printf '%s' "$RTT_SAMPLES" | awk -F, '{
    n=0; for(i=1;i<=NF;i++){ if($i!=""){ n++; v[n]=$i + 0; total+=$i } }
    if(n==0){ print "0 0 0 0 0"; exit }
    for(i=1;i<=n;i++) for(j=i+1;j<=n;j++) if(v[i]>v[j]){ t=v[i]; v[i]=v[j]; v[j]=t }
    p95=v[int(n*95/100)]; if(int(n*95/100)>=n) p95=v[n]
    print v[1], v[int(n/2)], p95, v[n], total
  }')
  MIN_NS_V=$(printf '%s' "$STATS" | awk '{print $1}')
  MED_NS_V=$(printf '%s' "$STATS" | awk '{print $2}')
  P95_NS_V=$(printf '%s' "$STATS" | awk '{print $3}')
  MAX_NS_V=$(printf '%s' "$STATS" | awk '{print $4}')
  TOTAL_NS_V=$(printf '%s' "$STATS" | awk '{print $5}')
  CONTENDED_V=$(awk -v c="$CPU_COUNT_V" 'NR == 1 { print ($1 > c) ? "true" : "false" }' /proc/loadavg 2>/dev/null || printf false)
  DERP_P50_US=$(awk -v ns="$MED_NS_V" 'BEGIN{printf "%.1f", ns/1000.0}')
  STATUS_V="failed"
  if [ "$RECEIVED_V" -gt 0 ] && [ "$FAILED_V" = "0" ] && [ -n "$BLAST_LINE" ] && [ -n "$SINK_LINE" ]; then STATUS_V="ok"; fi
  [ "$RECEIVED_V" -gt 0 ] || fail "DERP RTT benchmark received no echoes"

  BLAST_ELAPSED_V=$(printf '%s\n' "$BLAST_LINE" | sed -n 's/.*elapsed_ms=\([0-9][0-9]*\).*/\1/p')
  BLAST_MBPS_V=$(printf '%s\n' "$BLAST_LINE" | sed -n 's/.*offered_mbps=\([0-9.][0-9.]*\).*/\1/p')
  SINK_RECV_V=$(printf '%s\n' "$SINK_LINE" | sed -n 's/^sink received=\([0-9][0-9]*\).*/\1/p')
  SINK_REQ_V=$(printf '%s\n' "$SINK_LINE" | sed -n 's/.*requested=\([0-9][0-9]*\).*/\1/p')
  SINK_BYTES_V=$(printf '%s\n' "$SINK_LINE" | sed -n 's/.*bytes=\([0-9][0-9]*\).*/\1/p')
  SINK_ELAPSED_V=$(printf '%s\n' "$SINK_LINE" | sed -n 's/.*elapsed_ms=\([0-9][0-9]*\).*/\1/p')
  SINK_MBPS_V=$(printf '%s\n' "$SINK_LINE" | sed -n 's/.*mbps=\([0-9.][0-9.]*\).*/\1/p')
  if [ "$TS_BLAST_BATCH" -gt 0 ] && [ "$TS_BLAST_SPACING_US" -gt 0 ]; then
    BLAST_PACING_V="paced ${TS_BLAST_SPACING_US}us per ${TS_BLAST_BATCH} packets"
  else
    BLAST_PACING_V="unpaced (batch=$TS_BLAST_BATCH spacing_us=$TS_BLAST_SPACING_US)"
  fi

  XNET_SRC="${XNET_COMPARISON_SOURCE:-$XNET_COMPARISON_MD}"
  XNET_RTT_LINE="unavailable"
  XNET_GOODPUT_LINE="unavailable"
  XNET_SINK_LINE="unavailable"
  XNET_CONDITIONS="unavailable"
  XNET_HOST="unavailable"
  if [ -f "$XNET_COMPARISON_MD" ]; then
    XNET_RTT_LINE=$(sed -n 's/^xnet-relay-rtt: //p' "$XNET_COMPARISON_MD" | tail -1)
    XNET_GOODPUT_LINE=$(sed -n 's/^xnet-relay-goodput: //p' "$XNET_COMPARISON_MD" | tail -1)
    XNET_SINK_LINE=$(sed -n 's/^xnet-relay-sink: //p' "$XNET_COMPARISON_MD" | tail -1)
    XNET_CONDITIONS=$(sed -n 's/^conditions: //p' "$XNET_COMPARISON_MD" | tail -1)
    XNET_HOST=$(sed -n 's/^host: //p' "$XNET_COMPARISON_MD" | tail -1)
  fi
  XNET_P50_US=$(printf '%s\n' "$XNET_RTT_LINE" | sed -n 's/.*rtt_us_p50=\([0-9.][0-9.]*\).*/\1/p')
  XNET_OFFERED_MBPS=$(printf '%s\n' "$XNET_GOODPUT_LINE" | sed -n 's/.*offered_mbps=\([0-9.][0-9.]*\).*/\1/p')
  XNET_SINK_MBPS=$(printf '%s\n' "$XNET_SINK_LINE" | sed -n 's/.*mbps=\([0-9.][0-9.]*\).*/\1/p')
  RTT_DELTA_US="n/a"
  RTT_RATIO="n/a"
  if [ -n "$XNET_P50_US" ]; then
    RTT_DELTA_US=$(awk -v a="$DERP_P50_US" -v b="$XNET_P50_US" 'BEGIN{printf "%.1f", a-b}')
    RTT_RATIO=$(awk -v a="$DERP_P50_US" -v b="$XNET_P50_US" 'BEGIN{if (b>0) printf "%.3f", a/b; else print "n/a"}')
  fi

  TS_SHA=$(sha256sum "$BIN/tailscale" | cut -d' ' -f1)
  TSD_SHA=$(sha256sum "$BIN/tailscaled" | cut -d' ' -f1)
  HS_SHA=$(sha256sum "$BIN/headscale" | cut -d' ' -f1)
  DERPER_SHA=$(sha256sum "$BIN/derper" | cut -d' ' -f1)
  TSUDP_SHA=$(sha256sum "$BIN/tsudp" | cut -d' ' -f1)
  TS_VER=$("$BIN/tailscale" --version 2>&1 | head -1 | sed 's/"/\\"/g')
  HS_VER=$("$BIN/headscale" version 2>&1 | head -1 | sed 's/"/\\"/g')
  DERPER_VER=$("$BIN/derper" --version 2>&1 | head -1 | sed 's/"/\\"/g')
  if [ "$TS_MTU" -eq 1420 ]; then
    MTU_CAVEAT="MTU matched at 1420 for the measured workload: xnet kernel WireGuard MTU 1420 and Tailscale userspace netstack MTU 1420 set through TS_DEBUG_MTU and observed in tsudp as tstun.DefaultTUNMTU=$TSNET_MTU_CLIENT; stacks still differ (kernel WireGuard vs gVisor netstack/WireGuard-go)"
  elif [ "$TS_MTU" -gt 0 ]; then
    MTU_CAVEAT="MTU differs: xnet kernel WireGuard MTU 1420 vs Tailscale userspace netstack MTU $TS_MTU (TS_DEBUG_MTU observed as $TSNET_MTU_CLIENT)"
  else
    MTU_CAVEAT="MTU differs: xnet kernel WireGuard MTU 1420 vs Tailscale userspace netstack default MTU 1280 (tstun.DefaultTUNMTU)"
  fi
  if [ -f "$OUT/relay-queue-probe.txt" ]; then
    RELAY_PROBE_LINES=$(grep '^probe ' "$OUT/relay-queue-probe.txt" || true)
  fi

  cat <<EOF > "$OUT/$RECEIPT_PREFIX.json"
{
  "schema": "xnet-bench-receipt-v1",
  "kind": "benchmark",
  "qualification_claim": false,
  "status": "$STATUS_V",
  "scenario": "tailscale-derp-udp-echo",
  "environment": {
    "hostname": "$HOSTNAME_V",
    "sysname": "$SYSNAME_V",
    "machine": "$MACHINE_V",
    "kernel_release": "$RELEASE_V",
    "kernel_version": "$VERSION_V",
    "os_name": "$OS_NAME_V",
    "os_version": "$OS_VERSION_V",
    "cpu_count": $CPU_COUNT_V,
    "load1": $LOAD1_V,
    "load5": $LOAD5_V,
    "load15": $LOAD15_V,
    "contended": $CONTENDED_V,
    "contention_note": "container host load at measurement; see receipt text",
    "xsh_version": "$XSH_VERSION_V"
  },
  "workload": {
    "scenario": "tailscale-derp-udp-echo",
    "payload_bytes": 64,
    "mtu": $EFFECTIVE_MTU,
    "concurrency": 1,
    "samples": $ECHO_SAMPLES
  },
  "measurements": {
    "completed": $RECEIVED_V,
    "failed": $FAILED_V,
    "total_elapsed_ns": $TOTAL_NS_V,
    "min_ns": $MIN_NS_V,
    "median_ns": $MED_NS_V,
    "p95_ns": $P95_NS_V,
    "max_ns": $MAX_NS_V,
    "sample_ns": [$SAMPLES_JSON]
  },
  "goodput": {
    "payload_bytes": $BLAST_PAYLOAD,
    "count": $BLAST_COUNT,
    "batch": $TS_BLAST_BATCH,
    "spacing_us": $TS_BLAST_SPACING_US,
    "blast_line": "$(json_escape "$BLAST_LINE")",
    "sink_line": "$(json_escape "$SINK_LINE")",
    "offered_mbps": ${BLAST_MBPS_V:-0},
    "blast_elapsed_ms": ${BLAST_ELAPSED_V:-0},
    "sink_received": ${SINK_RECV_V:-0},
    "sink_requested": ${SINK_REQ_V:-0},
    "sink_bytes": ${SINK_BYTES_V:-0},
    "sink_elapsed_ms": ${SINK_ELAPSED_V:-0},
    "sink_mbps": ${SINK_MBPS_V:-0}
  },
  "derp_tailscale": {
    "tailscale_commit": "$TS_COMMIT",
    "headscale_commit": "$HS_COMMIT",
    "go_toolchain": "$(json_escape "$GO_VERSION")",
    "container_image_id": "$IMAGE_ID",
    "xnet_commit": "$(json_escape "${XNET_COMMIT:-unknown}")",
    "xnet_source_commit": "$(json_escape "${XNET_SOURCE_COMMIT:-unknown}")",
    "binaries_sha256": {
      "tailscale": "$TS_SHA",
      "tailscaled": "$TSD_SHA",
      "headscale": "$HS_SHA",
      "derper": "$DERPER_SHA",
      "tsudp": "$TSUDP_SHA"
    },
    "versions": {
      "tailscale": "$TS_VER",
      "headscale": "$HS_VER",
      "derper": "$DERPER_VER"
    },
    "control_plane": "local pinned headscale 69349bdc SQLite state, server_url https://headscale.test:50443, local CA TLS, noise key, derp.urls=[], derp.paths=[local derp.yaml], embedded DERP disabled, logtail disabled; container --network none, no default route",
    "derp_server": "local pinned derper b3c6c817, manual TLS with local CA, region 900 code xnetderp, hostname derp.test (10.99.1.3), DERP TLS TCP 443, STUN UDP 3478, verify-clients=false",
    "derp_map": "regions: 900 regioncode=xnetderp regionname=Xnet Local DERP nodes: 900a hostname=derp.test ipv4=10.99.1.3 derpport=443 stunport=3478",
    "cli_clients": "two pinned tailscale CLI clients alpha-cli (ns a) and beta-cli (ns b), tailscaled --tun=userspace-networking, --login-server=https://headscale.test:50443, preauth authkey, --accept-dns=false, no advertise-routes, no exit node, no TUN, no host routes",
    "measurement_clients": "two pinned tailscale tsnet embedded userspace nodes alpha-bench (ns a) and beta-bench (ns b) built from the same pinned tailscale source; tsnet.Server userspace netstack with ListenPacket/Dial UDP. Plain userspace-networking tailscaled exposes only outbound SOCKS5/HTTP proxies, not an inbound UDP listener, so tsnet supplies the UDP listener; CLI nodes separately verify the control plane and DERP path with tailscale status --json and tailscale ping.",
    "derp_only_enforcement": "nftables output drop of all IPv4 UDP between a (10.99.1.1) and b (10.99.1.2) in both directions; DERP TLS TCP 443 / STUN UDP to svc 10.99.1.3 allowed; container runs --network none so no public internet egress",
    "derp_direct_drop_a": "$(json_escape "$NFT_DROP_A")",
    "derp_direct_drop_b": "$(json_escape "$NFT_DROP_B")",
    "cli_ping_line": "$(json_escape "$CLI_PING_LINE")",
    "cli_status_summary": "$(json_escape "$CLI_STATUS_SUMMARY")",
    "tsnet_alpha_status_peer_beta": "$(json_escape "$ECHO_CLI_STATUS")",
    "tsnet_beta_status_peer_alpha": "$(json_escape "$ECHO_SRV_STATUS")",
    "tsnet_mtu_requested": $TS_MTU,
    "tsnet_mtu_effective_client": ${TSNET_MTU_CLIENT:-0},
    "tsnet_mtu_effective_server": ${TSNET_MTU_SERVER:-0},
    "ts_echo_warmup": $ECHO_WARMUP,
    "headscale_nodes": "$(json_escape "$NODES_SUMMARY")"
  },
  "exploratory": {
    "enabled": $EXPLORATORY_ENABLED_V,
    "note": "exploratory burst/queue measurements only; no parity claim and not qualification data",
    "ts_narrow_unpaced_count": $EXPL_NARROW_COUNT,
    "ts_narrow_unpaced_blast_line": "$(json_escape "$EXPL_NARROW_BLAST_LINE")",
    "ts_narrow_unpaced_sink_line": "$(json_escape "$EXPL_NARROW_SINK_LINE")",
    "ts_paced_count": $EXPL_PACED_COUNT,
    "ts_paced_batch": $EXPL_PACED_BATCH,
    "ts_paced_spacing_us": $EXPL_PACED_SPACING_US,
    "ts_paced_blast_line": "$(json_escape "$EXPL_PACED_BLAST_LINE")",
    "ts_paced_sink_line": "$(json_escape "$EXPL_PACED_SINK_LINE")",
    "relay_queue_probe_lines": "$(json_escape "$RELAY_PROBE_LINES")"
  },
  "xnet_comparison": {
    "source": "$(json_escape "$XNET_SRC")",
    "xnet_rtt_line": "$(json_escape "$XNET_RTT_LINE")",
    "xnet_goodput_line": "$(json_escape "$XNET_GOODPUT_LINE")",
    "xnet_sink_line": "$(json_escape "$XNET_SINK_LINE")",
    "xnet_conditions": "$(json_escape "$XNET_CONDITIONS")",
    "xnet_host": "$(json_escape "$XNET_HOST")",
    "xnet_rtt_p50_us": ${XNET_P50_US:-0},
    "derp_rtt_p50_us": $DERP_P50_US,
    "rtt_p50_delta_us": ${RTT_DELTA_US:-0},
    "rtt_p50_ratio_derp_over_xnet": ${RTT_RATIO:-0},
    "xnet_offered_mbps": "${XNET_OFFERED_MBPS:-0}",
    "derp_offered_mbps": ${BLAST_MBPS_V:-0},
    "xnet_sink_mbps": "${XNET_SINK_MBPS:-0}",
    "derp_sink_mbps": ${SINK_MBPS_V:-0}
  },
  "caveats": [
    "local single-host loopback topology (namespaces a/b/svc over veth bridge), not a WAN or cross-network comparison",
    "Tailscale measurement uses userspace networking: tsnet embedded nodes (gVisor netstack) for UDP echo/blast and CLI tailscaled userspace-networking nodes for control/DERP path verification; xnet uses kernel WireGuard plus userspace adapter and XSH TLS relay, so stacks and framing differ",
    "inner UDP payloads carry an 8-byte sequence number so client RTT matches the echo of the same packet and discards stale path-setup echoes; payload size remains 64 bytes",
    "$(json_escape "echo warmup retries (warmup=$ECHO_WARMUP) may produce extra warmup packets; samples=$ECHO_SAMPLES excludes warmup and is not a qualification sample set")",
    "xnet comparison numbers are from a fresh same-session run on the same host/container image/workload where available; workload shapes match but the transport stacks differ, so this is a reference comparison, not a parity claim",
    "local Headscale/derper lab configuration uses generated local CA certs and --verify-clients=false; no public Tailscale control plane or DERP map was contacted",
    "load and contention are recorded per receipt; host load at measurement may differ between the xnet and DERP runs",
    "$(json_escape "$MTU_CAVEAT")"
  ]
}
EOF

  {
    cat <<EOF
# DERP/Tailscale relay benchmark receipt (N3-E-BENCH-001; N5-E-BENCH-001 matched-MTU rerun)

status: $STATUS_V (measured by tests/netns/tailscale_bench.sh; qualification_claim=false)
receipt-prefix: $RECEIPT_PREFIX
xnet_commit: ${XNET_COMMIT:-unknown}
xnet_source_commit: ${XNET_SOURCE_COMMIT:-unknown}
container_image_id: ${IMAGE_ID:-unknown}
workload_only: this receipt records a local DERP/Tailscale comparison; it is not a qualification claim
tailscale_commit: $TS_COMMIT
headscale_commit: $HS_COMMIT
go_toolchain: $GO_VERSION
kernel: $SYSNAME_V $RELEASE_V $MACHINE_V
os: $OS_NAME_V $OS_VERSION_V
host: $HOSTNAME_V cpu=$CPU_COUNT_V load=$LOAD1_V/$LOAD5_V/$LOAD15_V
binaries: tailscale=$TS_SHA tailscaled=$TSD_SHA headscale=$HS_SHA derper=$DERPER_SHA tsudp=$TSUDP_SHA
versions: tailscale=$TS_VER headscale=$HS_VER derper=$DERPER_VER
conditions: isolated netns a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24 over veth bridge; local pinned Headscale (SQLite, local CA TLS, server_url https://headscale.test:50443, derp.urls=[] derp.paths=[local derp.yaml], embedded DERP disabled, logtail disabled); local pinned derper (manual TLS, region 900 code xnetderp, derp.test 10.99.1.3:443, STUN 3478); container --network none; no TUN, no host routes, no public control plane.
derp-only-enforcement: nftables output drop of direct IPv4 UDP between a and b in both directions; direct-drop counters a="$NFT_DROP_A" b="$NFT_DROP_B"; control/DERP/STUN to svc 10.99.1.3 allowed.
tailscale-cli-clients: alpha-cli (ns a) and beta-cli (ns b), tailscaled --tun=userspace-networking --login-server=https://headscale.test:50443 --authkey (local preauth) --accept-dns=false; no advertise-routes/exit-node/TUN.
tailscale-cli-ping: $CLI_PING_LINE
tailscale-cli-status: $CLI_STATUS_SUMMARY
measurement-clients: alpha-bench (ns a) and beta-bench (ns b), pinned tsnet embedded userspace nodes from the same tailscale commit (tsnet userspace netstack ListenPacket/Dial UDP), because plain userspace-networking tailscaled exposes no inbound UDP listener.
workload: inner UDP echo 64B $ECHO_SAMPLES samples 1ms spacing with sequence-tagged payload matched per sample; UDP blast ${BLAST_PAYLOAD}B x$BLAST_COUNT one-way $BLAST_PACING_V.
tsnet-mtu: requested=$TS_MTU effective_client=${TSNET_MTU_CLIENT:-unknown} effective_server=${TSNET_MTU_SERVER:-unknown} knob=TS_DEBUG_MTU read via tstun.DefaultTUNMTU()
tailscale-derp-rtt: $RTT_LINE
tailscale-derp-echo-server: $ECHO_SRV_LINE
tailscale-derp-client-meta: $CLIENT_META
tailscale-derp-rtt-status-alpha: $ECHO_CLI_STATUS
tailscale-derp-rtt-status-beta: $ECHO_SRV_STATUS
tailscale-derp-goodput: $BLAST_LINE
tailscale-derp-sink: $SINK_LINE
exploratory-enabled: $EXPLORATORY_ENABLED_V (burst/queue probes only; no parity claim, not qualification data)
exploratory-ts-narrow-unpaced-goodput: $EXPL_NARROW_BLAST_LINE
exploratory-ts-narrow-unpaced-sink: $EXPL_NARROW_SINK_LINE
exploratory-ts-paced-goodput: $EXPL_PACED_BLAST_LINE
exploratory-ts-paced-sink: $EXPL_PACED_SINK_LINE
headscale-nodes: $NODES_SUMMARY
xnet-comparison-source: $XNET_SRC
xnet-comparison-host: $XNET_HOST
xnet-comparison-conditions: $XNET_CONDITIONS
xnet-relay-rtt: $XNET_RTT_LINE
xnet-relay-goodput: $XNET_GOODPUT_LINE
xnet-relay-sink: $XNET_SINK_LINE
comparison-rtt-p50: derp_us=$DERP_P50_US xnet_us=${XNET_P50_US:-unavailable} delta_us=${RTT_DELTA_US:-unavailable} ratio=${RTT_RATIO:-unavailable}
comparison-goodput: derp_offered_mbps=${BLAST_MBPS_V:-unavailable} xnet_offered_mbps=${XNET_OFFERED_MBPS:-unavailable} derp_sink_mbps=${SINK_MBPS_V:-unavailable} xnet_sink_mbps=${XNET_SINK_MBPS:-unavailable}
caveat-topology: local single-host loopback namespaces, not WAN/cross-network.
caveat-stacks: Tailscale userspace networking (tsnet/gVisor netstack, WireGuard-go, DERP TLS framing) vs xnet kernel WireGuard + userspace adapter + XSH TLS relay; matched workload shape only, not a parity claim.
caveat-payload: 8-byte sequence number embedded in 64B echo payloads (payload size unchanged); stale warmup echoes are discarded.
caveat-warmup: pre-timing warmup exchanges (warmup=$ECHO_WARMUP) may produce extra echoed warmup packets; samples=$ECHO_SAMPLES excludes warmup.
caveat-load: host load recorded above; xnet comparison load recorded in its own receipt.
caveat-mtu: $MTU_CAVEAT
caveat-lab: local Headscale/derper lab with generated CA and derper --verify-clients=false; no public Tailscale service contacted.
EOF
    if [ -n "$RELAY_PROBE_LINES" ]; then
      printf '%s\n' "$RELAY_PROBE_LINES" | sed 's/^/exploratory-relay-queue-probe: /'
    fi
  } > "$OUT/$RECEIPT_PREFIX.md"
  log "bench-receipt: $OUT/$RECEIPT_PREFIX.md and .json"
}

# -- end helpers --
# The following marker is replaced once the harness is verified.
main() {
  environment_header
  hub_topology
  block_direct_udp
  gen_certs
  hosts_entry
  write_configs
  start_derper
  start_headscale
  create_key
  start_cli_clients
  run_tsnet_echo
  run_tsnet_goodput
  run_tsnet_exploratory
  capture_evidence
  write_receipt
  log "bench-done"
}

main "$@"
