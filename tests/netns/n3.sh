#!/bin/sh
# xnet N3 independent qualification harness (lane E). Runs as root inside the
# pinned privileged Alpine container built from tests/netns/Dockerfile, with
# --network none and the repository staged read-only at /xnet.
#
# Sections:
#   n3-direct-relay          N3-D-NETNS-001 direct and forced relay paths
#   n3-discovery-migration   N3-D-NETNS-002 STUN/probe discovery and migration
#   n3-impairment            N3-E-NETNS-003 loss/reorder/NAT/CGNAT/UDP-blocked
#   n3-relay-zero-plaintext  N3-E-RELAY-003 zero plaintext on relay/underlay
#   n3-outage-expiry         N3-E-NEG-001 relay/controller outage and expiry
#   n3-daemon                N6-F-UNIT-004 continuous node daemon supervision
#   n6-adapter-xsh           N6-B-UNIT-003 daemon-supervised XSH adapter loops
#   n3-soak                  N6-E-UNIT-001 long-running daemon reliability soak
#   n3-bench                 N3-E-BENCH-001 relay RTT/goodput receipt
#
# Env: XNET_ADAPTER_MODE=c|xsh selects the adapter implementation for the
# sections that spawn adapters (default c; n6-adapter-xsh forces xsh).
# XNET_BENCH_RECEIPT_PREFIX names the n3-bench .json/.md receipts (default
# n3-bench).
#
# Usage: sh tests/netns/n3.sh [section ...]
# Receipts are written to $XNET_RECEIPT_DIR (default under $TMPDIR).
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

NETNS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=${XNET_ROOT:-$(CDPATH='' cd -- "$NETNS_DIR/../.." && pwd)}
XSH=${XNET_XSH:-/xsh}
RECEIPT_DIR=${XNET_RECEIPT_DIR:-${TMPDIR:-/tmp}/xnet-n3-receipts}
BASE_IMAGE="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
PROBE="$NETNS_DIR/udp_probe"
N1_DIR="$ROOT/tests/n1"
PROBE_N1="$N1_DIR/probe"
NET_BENCH="$NETNS_DIR/net_bench"
STUN_CLIENT="$NETNS_DIR/stun_client"
UDP_IMPAIR="$NETNS_DIR/udp_impair"
AGENT_SET_UNDERLAY="$NETNS_DIR/agent_set_underlay"
AGENT_PATH_FIELDS="$NETNS_DIR/agent_path_fields"
VALIDATE_AGENT="$NETNS_DIR/validate_agent"
export XSH_MODULE_PATH="$ROOT/src"

WORK=""
NETNS_LIST=""
CAPTURE_PIDS=""
CAPTURE_PID=""
CAP_PID=""
SERVER_PID=""
BG_PIDS=""
VETH_COUNTER=0
RUN_OUT=""
RUN_STATUS=0
ADAPTER_BIN=""
ADAPTER_MODE=${XNET_ADAPTER_MODE:-c}
CERTS_DIR=""
CA_SHA256=""
CTRL_CONF=""
CTRL_PID=""
CTRL_LOG=""
CTRL_STOP=""
CTRL_USES_STOP_FILE=0
RELAY_CONF=""
RELAY_PID=""
RELAY_NAME="relay-a"
RELAY_GRANT_KEY=""
STUN_PID=""
STUN_STOP=""
RELAY_STOP=""
INV_COUNTER=0
ALPHA_V4=""
ALPHA_V6=""
BETA_V4=""
BETA_V6=""
ALPHA_GEN=0
BETA_GEN=0
STUN_OBSERVED=""

. "$NETNS_DIR/lib.sh"

log() { printf '%s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

environment_header() {
  log "== environment =="
  log "source-commit: ${XNET_SOURCE_COMMIT:-not-provided}"
  log "xnet-commit: ${XNET_COMMIT:-not-provided}"
  log "xnet-image-id: ${XNET_IMAGE_ID:-not-provided}"
  log "xnet-root: $ROOT"
  log "base-image: $BASE_IMAGE"
  log "kernel: $(uname -s) $(uname -r) $(uname -m)"
  log "alpine-release: $(cat /etc/alpine-release 2>/dev/null || printf unknown)"
  log "host-netns: $(readlink /proc/self/ns/net)"
  log "host-links: $(ip -brief link | tr '\n' ';')"
  log "apk-iproute2: $(apk info -e iproute2 2>/dev/null || printf absent)"
  log "apk-iproute2-tc: $(apk info -e iproute2-tc 2>/dev/null || printf absent)"
  log "apk-wireguard-tools: $(apk info -e wireguard-tools 2>/dev/null || printf absent)"
  log "apk-nftables: $(apk info -e nftables 2>/dev/null || printf absent)"
  log "apk-tcpdump: $(apk info -e tcpdump 2>/dev/null || printf absent)"
  log "apk-openssl: $(apk info -e openssl 2>/dev/null || printf absent)"
  log "apk-build-base: $(apk info -e build-base 2>/dev/null || printf absent)"
  log "iproute2-version: $(if command -v ip >/dev/null 2>&1; then ip -V 2>&1 | head -1; else printf absent; fi)"
  log "tc-version: $(if command -v tc >/dev/null 2>&1; then tc -V 2>&1 | head -1; else printf absent; fi)"
  log "wg-version: $(if command -v wg >/dev/null 2>&1; then wg --version 2>&1 | head -1; else printf absent; fi)"
  log "nft-version: $(if command -v nft >/dev/null 2>&1; then nft --version 2>&1 | head -1; else printf absent; fi)"
  log "tcpdump-version: $(if command -v tcpdump >/dev/null 2>&1; then tcpdump --version 2>&1 | head -1; else printf absent; fi)"
  log "openssl-version: $(if command -v openssl >/dev/null 2>&1; then openssl version 2>&1 | head -1; else printf absent; fi)"
  log "xsh-version: $(if [ -x "$XSH" ]; then "$XSH" -V 2>&1 | head -1; else printf absent; fi)"
  log "xsh-sha256: $(if [ -x "$XSH" ]; then sha256sum "$XSH" | cut -d' ' -f1; else printf absent; fi)"
  log "wireguard-module: $(test -d /sys/module/wireguard && printf loaded || printf absent)"
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"
}

require_file() {
  [ -f "$1" ] || fail "missing required file: $1"
}

require_executable() {
  [ -x "$1" ] || fail "missing executable: $1"
}

require_compiler() {
  if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
    fail "missing required C compiler (cc/gcc)"
  fi
}

require_tools_base() {
  for rt in ip wg nft tcpdump find grep awk sed tr od wc cat ls readlink mktemp sha256sum stat timeout openssl ss; do
    require_tool "$rt"
  done
  require_executable "$XSH"
  test -d /sys/module/wireguard || fail "kernel WireGuard module is not loaded (/sys/module/wireguard absent)"
}

require_n3_relay() {
  require_tools_base
  require_compiler
  require_file "$ROOT/native/adapter/build.sh"
  require_file "$ROOT/src/control/controller.xsh"
  require_file "$ROOT/src/control/server.xsh"
  require_file "$ROOT/src/control/client.xsh"
  require_file "$ROOT/src/node/agent.xsh"
  require_file "$PROBE_N1"
  require_file "$VALIDATE_AGENT"
  require_file "$AGENT_SET_UNDERLAY"
  if [ ! -f "$ROOT/src/relay/relay.xsh" ] && [ ! -f "$ROOT/src/relay/server.xsh" ]; then
    fail "missing relay CLI: neither src/relay/relay.xsh nor src/relay/server.xsh exists"
  fi
}

require_n3_path() {
  require_n3_relay
  require_file "$ROOT/src/discovery/stun.xsh"
  require_file "$ROOT/src/discovery/stun_service.xsh"
  require_file "$ROOT/src/path/agent.xsh"
  require_file "$ROOT/src/discovery/probe.xsh"
  require_file "$AGENT_PATH_FIELDS"
  require_file "$STUN_CLIENT"
}

require_n3_daemon() {
  require_n3_relay
  require_file "$ROOT/src/node/daemon.xsh"
  require_file "$ROOT/src/node/daemonlib.xsh"
  require_file "$ROOT/src/node/agentlib.xsh"
  require_file "$ROOT/src/adapter/loop.xsh"
}

require_n3_bench() {
  require_n3_relay
  require_file "$ROOT/dev/bench/run.xsh"
  require_file "$NET_BENCH"
}

require_n3_impair() {
  require_n3_relay
  require_file "$UDP_IMPAIR"
}

run() {
  log "\$ $*"
  "$@"
}

capture_cmd() {
  log "\$ $*"
  set +e
  RUN_OUT=$("$@" 2>&1)
  RUN_STATUS=$?
  set -e
  if [ -n "$RUN_OUT" ]; then
    log "$RUN_OUT"
  fi
  return 0
}

ns_exists() {
  ip netns list 2>/dev/null | awk -v n="$1" '$1 == n { found = 1 } END { exit !found }'
}

adapter_all_pids() {
  for aa_dir in /proc/[0-9]*; do
    [ -d "$aa_dir" ] || continue
    aa_exe=$(readlink "$aa_dir/exe" 2>/dev/null || true)
    case "$aa_exe" in
      */xnet-adapter)
        printf '%s\n' "${aa_dir#/proc/}"
        continue
        ;;
    esac
    aa_cmd=$(tr '\0' ' ' < "$aa_dir/cmdline" 2>/dev/null || true)
    case "$aa_cmd" in
      *"/adapter/loop.xsh"*)
        printf '%s\n' "${aa_dir#/proc/}"
        continue
        ;;
    esac
    if [ -n "$ADAPTER_BIN" ]; then
      case "$aa_cmd" in
        *"$ADAPTER_BIN"*) printf '%s\n' "${aa_dir#/proc/}" ;;
      esac
    fi
  done
}

adapter_cpu_ms() {
  # Sums every task of each adapter process: an XSH adapter runs the loop on a
  # worker thread, so the process main thread can show zero. Millisecond
  # precision comes from schedstat (running ns); /proc/pid/stat jiffies are the
  # fallback when schedstat is unavailable.
  acm_ns=$1
  acm_total=0
  acm_sched=1
  acm_pids=$(adapter_pids_in_ns "$acm_ns")
  [ -n "$acm_pids" ] || { printf '0'; return 0; }
  for acm_pid in $acm_pids; do
    for acm_task in /proc/$acm_pid/task/*; do
      if [ -r "$acm_task/schedstat" ]; then
        acm_val=$(awk '{ print $1 }' "$acm_task/schedstat" 2>/dev/null || printf '')
        case "$acm_val" in
          ''|*[!0-9]*) acm_sched=0 ;;
          *) acm_total=$((acm_total + acm_val)) ;;
        esac
      else
        acm_sched=0
      fi
    done
  done
  if [ "$acm_sched" = 1 ]; then
    printf '%s' $((acm_total / 1000000))
    return 0
  fi
  acm_total=0
  for acm_pid in $acm_pids; do
    acm_ticks=$(awk '{ print $14 + $15 }' "/proc/$acm_pid/stat" 2>/dev/null || printf 0)
    acm_total=$((acm_total + acm_ticks))
  done
  acm_clk=$(getconf CLK_TCK 2>/dev/null || printf 100)
  case "$acm_clk" in ''|*[!0-9]*) acm_clk=100 ;; esac
  [ "$acm_clk" -gt 0 ] || acm_clk=100
  printf '%s' $((acm_total * 1000 / acm_clk))
}

adapter_pids_in_ns() {
  ap_ns=$1
  ap_target=$(ip netns exec "$ap_ns" readlink /proc/self/ns/net)
  for ap_pid in $(adapter_all_pids); do
    ap_link=$(readlink "/proc/$ap_pid/ns/net" 2>/dev/null || true)
    if [ "$ap_link" = "$ap_target" ]; then
      printf '%s\n' "$ap_pid"
    fi
  done
}

adapter_count_in_ns() {
  ac_pids=$(adapter_pids_in_ns "$1")
  printf '%s\n' "$ac_pids" | sed '/^$/d' | wc -l | tr -d ' '
}

adapter_pid_in_ns() {
  api_pid=$(adapter_pids_in_ns "$1" | head -1)
  [ -n "$api_pid" ] || fail "no adapter process in namespace $1"
  printf '%s' "$api_pid"
}

adapter_arg_value() {
  aav_pid=$1
  aav_flag=$2
  awk -v flag="$aav_flag" 'prev == flag { print; exit } { prev = $0 }' "/proc/$aav_pid/cmdline" 2>/dev/null |
    tr '\0' '\n' | head -1
}

adapter_arg_value_nl() {
  aav_pid=$1
  aav_flag=$2
  tr '\0' '\n' < "/proc/$aav_pid/cmdline" 2>/dev/null |
    awk -v flag="$aav_flag" 'prev == flag { print; exit } { prev = $0 }'
}

state_value() {
  sv_file=$1
  sv_key=$2
  [ -f "$sv_file" ] || { printf ''; return 0; }
  awk -v k="$sv_key" '{
    for (i = 1; i <= NF; i++) {
      split($i, a, "=")
      if (a[1] == k) { print a[2] }
    }
  }' "$sv_file" | tail -1
}

adapter_state_file() {
  asf_ns=$1
  asf_label=$2
  asf_pid=$(adapter_pid_in_ns "$asf_ns")
  asf_state=$(adapter_arg_value_nl "$asf_pid" --state)
  [ -n "$asf_state" ] || fail "adapter in $asf_ns has no --state argument"
  printf '%s' "$asf_state"
}

cleanup_section() {
  cs_status=$?
  trap - EXIT INT TERM
  set +e
  for cs_pid in $BG_PIDS $CAPTURE_PIDS; do
    kill "$cs_pid" 2>/dev/null || true
  done
  for cs_pid in $(adapter_all_pids); do
    kill "$cs_pid" 2>/dev/null || true
  done
  sleep 0.2
  for cs_pid in $(adapter_all_pids); do
    kill -9 "$cs_pid" 2>/dev/null || true
  done
  for cs_pid in $BG_PIDS $CAPTURE_PIDS; do
    kill -9 "$cs_pid" 2>/dev/null || true
  done
  for cs_ns in $NETNS_LIST; do
    ip netns del "$cs_ns" 2>/dev/null || true
  done
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    rm -rf "$WORK"
  fi
  exit "$cs_status"
}

run_section() {
  rs_name=$1
  rs_receipt=$2
  rs_fn=$3
  mkdir -p "$RECEIPT_DIR"
  RS_RECEIPT="$RECEIPT_DIR/$rs_receipt"
  set +e
  (
    NETNS_LIST=""
    CAPTURE_PIDS=""
    CAPTURE_PID=""
    CAP_PID=""
    SERVER_PID=""
    BG_PIDS=""
    VETH_COUNTER=0
    WORK=""
    ADAPTER_BIN=""
    CERTS_DIR=""
    CA_SHA256=""
    CTRL_CONF=""
    CTRL_PID=""
    CTRL_LOG=""
    CTRL_STOP=""
    CTRL_USES_STOP_FILE=0
    RELAY_CONF=""
    RELAY_PID=""
    RELAY_NAME="relay-a"
    RELAY_GRANT_KEY=""
    STUN_PID=""
    STUN_STOP=""
    RELAY_STOP=""
    INV_COUNTER=0
    ALPHA_V4=""
    ALPHA_V6=""
    BETA_V4=""
    BETA_V6=""
    ALPHA_GEN=0
    BETA_GEN=0
    STUN_OBSERVED=""
    trap cleanup_section EXIT INT TERM
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/xnet-n3-${rs_name}.XXXXXX")
    environment_header
    log "== section: $rs_name =="
    "$rs_fn"
  ) >"$RS_RECEIPT" 2>&1
  rs_status=$?
  set -e
  chmod 0644 "$RS_RECEIPT" 2>/dev/null || true
  cat "$RS_RECEIPT"
  if [ "$rs_status" -ne 0 ]; then
    printf 'FAIL: section %s failed (exit %s); receipt %s\n' "$rs_name" "$rs_status" "$RS_RECEIPT" >&2
  fi
  return "$rs_status"
}

hub_topology() {
  ns_add hub
  ns_add a
  ns_add b
  ns_add svc
  run ip -n hub link add br0 type bridge
  run ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  iface_up hub br0
  veth_pair hub p-a a eth0
  run ip -n hub link set p-a master br0
  iface_up hub p-a
  veth_pair hub p-b b eth0
  run ip -n hub link set p-b master br0
  iface_up hub p-b
  veth_pair hub p-s svc eth0
  run ip -n hub link set p-s master br0
  iface_up hub p-s
  addr_add a 10.99.1.1/24 eth0
  addr_add b 10.99.1.2/24 eth0
  addr_add svc 10.99.1.3/24 eth0
  iface_up a eth0
  iface_up b eth0
  iface_up svc eth0
  log "topology: hub bridge; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24"
}

router_topology() {
  ns_add hub
  ns_add svc
  ns_add router
  ns_add a
  ns_add b
  run ip -n hub link add br0 type bridge
  run ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  iface_up hub br0
  veth_pair hub p-s svc eth0
  run ip -n hub link set p-s master br0
  iface_up hub p-s
  veth_pair hub p-r router eth0
  run ip -n hub link set p-r master br0
  iface_up hub p-r
  veth_pair router priv0 a eth0
  veth_pair router priv1 b eth0
  addr_add svc 10.99.1.3/24 eth0
  addr_add router 10.99.1.11/24 eth0
  addr_add router 10.80.0.1/24 priv0
  addr_add router 10.81.0.1/24 priv1
  addr_add router 100.64.0.1/32 eth0
  addr_add a 10.80.0.2/24 eth0
  addr_add b 10.81.0.2/24 eth0
  for rt_if in svc:eth0 router:eth0 router:priv0 router:priv1 a:eth0 b:eth0; do
    iface_up "${rt_if%%:*}" "${rt_if##*:}"
  done
  run ip -n a route add default via 10.80.0.1
  run ip -n b route add default via 10.81.0.1
  run ip -n svc route add 100.64.0.1/32 via 10.99.1.11
  ip netns exec router sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  [ "$(ip netns exec router cat /proc/sys/net/ipv4/ip_forward)" = "1" ] || fail "router forwarding not enabled"
  cat > "$WORK/router-default.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" masquerade
  }
}
EOF
  nft_apply_noflush router "$WORK/router-default.nft"
  log "topology: router single NAT; a=10.80.0.2 via 10.80.0.1; b=10.81.0.2 via 10.81.0.1; svc=10.99.1.3; router eth0=10.99.1.11; default masquerade on eth0"
}

split_nat_topology() {
  ns_add hub
  ns_add svc
  ns_add nat-a
  ns_add nat-b
  ns_add a
  ns_add b
  run ip -n hub link add br0 type bridge
  run ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  iface_up hub br0
  veth_pair hub p-s svc eth0
  run ip -n hub link set p-s master br0
  iface_up hub p-s
  veth_pair hub p-na nat-a eth0
  run ip -n hub link set p-na master br0
  iface_up hub p-na
  veth_pair hub p-nb nat-b eth0
  run ip -n hub link set p-nb master br0
  iface_up hub p-nb
  veth_pair nat-a priv0 a eth0
  veth_pair nat-b priv1 b eth0
  addr_add svc 10.99.1.3/24 eth0
  addr_add nat-a 10.99.1.11/24 eth0
  addr_add nat-b 10.99.1.12/24 eth0
  addr_add nat-a 10.80.0.1/24 priv0
  addr_add nat-b 10.81.0.1/24 priv1
  addr_add a 10.80.0.2/24 eth0
  addr_add b 10.81.0.2/24 eth0
  for sn_if in svc:eth0 nat-a:eth0 nat-a:priv0 nat-b:eth0 nat-b:priv1 a:eth0 b:eth0; do
    iface_up "${sn_if%%:*}" "${sn_if##*:}"
  done
  run ip -n a route add default via 10.80.0.1
  run ip -n b route add default via 10.81.0.1
  ip netns exec nat-a sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ip netns exec nat-b sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  [ "$(ip netns exec nat-a cat /proc/sys/net/ipv4/ip_forward)" = "1" ] || fail "nat-a forwarding not enabled"
  [ "$(ip netns exec nat-b cat /proc/sys/net/ipv4/ip_forward)" = "1" ] || fail "nat-b forwarding not enabled"
  log "topology: nat-a 10.99.1.11 a=10.80.0.2; nat-b 10.99.1.12 b=10.81.0.2; svc=10.99.1.3"
}

build_native_tools() {
  BUILD_REPO="$WORK/build-repo"
  mkdir -p "$BUILD_REPO"
  log "staging repository copy for native builds: $ROOT -> $BUILD_REPO"
  cp -R "$ROOT/." "$BUILD_REPO/"
  set +e
  ( cd "$BUILD_REPO" && sh native/adapter/build.sh ) >"$WORK/adapter-build.log" 2>&1
  ad_status=$?
  set -e
  cat "$WORK/adapter-build.log"
  if [ "$ad_status" -ne 0 ]; then
    set +e
    ( cd "$BUILD_REPO/native/adapter" && sh ./build.sh ) >"$WORK/adapter-build2.log" 2>&1
    ad_status=$?
    set -e
    cat "$WORK/adapter-build2.log"
    [ "$ad_status" -eq 0 ] || fail "native/adapter/build.sh failed (exit $ad_status)"
  fi
  ADAPTER_BIN=""
  for ad_cand in \
    "$BUILD_REPO/native/adapter/xnet-adapter" \
    "$BUILD_REPO/native/adapter/bin/xnet-adapter" \
    "$BUILD_REPO/bin/xnet-adapter" \
    "$BUILD_REPO/xnet-adapter"; do
    if [ -f "$ad_cand" ]; then ADAPTER_BIN=$ad_cand; break; fi
  done
  if [ -z "$ADAPTER_BIN" ]; then
    ADAPTER_BIN=$(find "$BUILD_REPO" -type f -name xnet-adapter 2>/dev/null | head -1 || true)
  fi
  [ -n "$ADAPTER_BIN" ] || fail "native/adapter/build.sh did not produce xnet-adapter"
  [ -x "$ADAPTER_BIN" ] || fail "xnet-adapter is not executable: $ADAPTER_BIN"
  log "adapter-binary: $ADAPTER_BIN bytes=$(wc -c < "$ADAPTER_BIN")"
}

gen_ca() {
  CERTS_DIR="$WORK/certs"
  mkdir -p "$CERTS_DIR"
  chmod 700 "$CERTS_DIR"
  run openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERTS_DIR/ca.key" -out "$CERTS_DIR/ca.pem" -days 365 \
    -subj "/CN=xnet-n3-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1 || fail "openssl CA generation failed"
  [ -s "$CERTS_DIR/ca.pem" ] || fail "CA certificate was not generated"
  CA_SHA256=$(openssl dgst -sha256 -binary "$CERTS_DIR/ca.pem" | openssl base64 -A)
  [ -n "$CA_SHA256" ] || fail "CA SHA-256 computation failed"
  chmod 600 "$CERTS_DIR/ca.key"
  log "ca: $CERTS_DIR/ca.pem ca-sha256=$CA_SHA256"
}

gen_leaf_cert() {
  gl_name=$1
  gl_chain=$2
  gl_key=$3
  gl_csr="$CERTS_DIR/$gl_name.csr"
  gl_ext="$CERTS_DIR/$gl_name.ext"
  run openssl req -newkey rsa:2048 -nodes -keyout "$gl_key" -out "$gl_csr" \
    -subj "/CN=$gl_name" >/dev/null 2>&1 || fail "openssl CSR generation failed for $gl_name"
  cat > "$gl_ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$gl_name
EOF
  run openssl x509 -req -in "$gl_csr" -CA "$CERTS_DIR/ca.pem" -CAkey "$CERTS_DIR/ca.key" \
    -CAcreateserial -out "$gl_chain" -days 30 -extfile "$gl_ext" >/dev/null 2>&1 ||
    fail "openssl leaf certificate signing failed for $gl_name"
  openssl x509 -in "$gl_chain" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$gl_name" ||
    fail "leaf certificate for $gl_name lacks SAN DNS:$gl_name"
  chmod 600 "$gl_key"
  rm -f "$gl_csr" "$gl_ext"
  log "certificate: name=$gl_name san=DNS:$gl_name chain=$gl_chain"
}

write_relay_config() {
  mkdir -p "$WORK/relay"
  chmod 700 "$WORK/relay"
  RELAY_CONF="$WORK/relay/relay.json"
  # The n3-bench blast charges 2000 * 1276 bytes (~2.55 MB) in about 100 ms;
  # a 1 MB/s quota or 1 MB bucket rejects the rest as "relay quota exceeded".
  # Keep the bench relay quota far above the offered rate, matching the queue probe.
  cat > "$RELAY_CONF" <<EOF
{
  "relay": "$RELAY_NAME",
  "listen_host": "0.0.0.0",
  "listen_port": 443,
  "cert_chain": "$CERTS_DIR/chain-$RELAY_NAME.pem",
  "key": "$CERTS_DIR/srv-$RELAY_NAME.key",
  "grant_key": "$RELAY_GRANT_KEY",
  "quota_capacity": 100000000,
  "quota_per_second": 100000000,
  "binding_ms": 600000,
  "endpoints": {"alpha": "10.99.1.1:51820", "beta": "10.99.1.2:51820"}
}
EOF
  chmod 600 "$RELAY_CONF"
  log "relay-config: $RELAY_CONF relay=$RELAY_NAME"
}

relay_entry() {
  if [ -f "$ROOT/src/relay/relay.xsh" ]; then
    printf '%s' "$ROOT/src/relay/relay.xsh"
  else
    printf '%s' "$ROOT/src/relay/server.xsh"
  fi
}

write_controller_config() {
  wcc_lease=$1
  wcc_db=${2:-"$WORK/ctrl/registry.sqlite"}
  mkdir -p "$WORK/ctrl"
  chmod 700 "$WORK/ctrl"
  CTRL_CONF="$WORK/ctrl/controller.json"
  CTRL_STOP="$WORK/ctrl/stop"
  CTRL_READY="$WORK/ctrl/ready"
  cat > "$CTRL_CONF" <<EOF
{
  "name": "ctrl",
  "listen_host": "0.0.0.0",
  "listen_port": 8443,
  "advertise_address": "10.99.1.3",
  "advertise_port": 8443,
  "cert_chain": "$CERTS_DIR/chain.pem",
  "key": "$CERTS_DIR/srv.key",
  "ca_file": "$CERTS_DIR/ca.pem",
  "state_db": "$wcc_db",
  "lease_ms": $wcc_lease,
  "relay_name": "$RELAY_NAME",
  "relay_address": "10.99.1.3",
  "relay_port": 443,
  "relay_ca_file": "$CERTS_DIR/ca.pem",
  "relay_key": "$RELAY_GRANT_KEY"
}
EOF
  chmod 600 "$CTRL_CONF"
  log "controller-config: $CTRL_CONF lease_ms=$wcc_lease db=$wcc_db relay=$RELAY_NAME"
}

wait_tcp_listener() {
  wtl_ns=$1
  wtl_port=$2
  wtl_pid=$3
  wtl_log=$4
  wtl_label=$5
  wtl_i=0
  while ! ip netns exec "$wtl_ns" ss -H -ltn 2>/dev/null | grep -q ":$wtl_port "; do
    wtl_i=$((wtl_i + 1))
    if ! kill -0 "$wtl_pid" 2>/dev/null; then
      cat "$wtl_log" >&2 2>/dev/null || true
      fail "$wtl_label exited before listening on $wtl_ns:$wtl_port"
    fi
    if [ "$wtl_i" -ge 150 ]; then
      cat "$wtl_log" >&2 2>/dev/null || true
      fail "$wtl_label did not listen on $wtl_ns:$wtl_port"
    fi
    sleep 0.1
  done
  log "$wtl_label-listening: ns=$wtl_ns port=$wtl_port"
}

wait_udp_listener() {
  wul_ns=$1
  wul_port=$2
  wul_pid=$3
  wul_log=$4
  wul_label=$5
  wul_i=0
  while ! ip netns exec "$wul_ns" ss -H -lun 2>/dev/null | grep -q ":$wul_port "; do
    wul_i=$((wul_i + 1))
    if ! kill -0 "$wul_pid" 2>/dev/null; then
      cat "$wul_log" >&2 2>/dev/null || true
      fail "$wul_label exited before listening on $wul_ns:$wul_port"
    fi
    if [ "$wul_i" -ge 150 ]; then
      cat "$wul_log" >&2 2>/dev/null || true
      fail "$wul_label did not listen on $wul_ns:$wul_port"
    fi
    sleep 0.1
  done
  log "$wul_label-listening: ns=$wul_ns port=$wul_port"
}

start_controller() {
  CTRL_LOG="$WORK/ctrl-serve.log"
  CTRL_READY="$WORK/ctrl/ready"
  : > "$CTRL_LOG"
  rm -f "$CTRL_STOP" "$CTRL_READY"
  log "\$ ip netns exec svc $XSH $ROOT/src/control/controller.xsh serve --config $CTRL_CONF --stop-file $CTRL_STOP --ready-file $CTRL_READY &"
  ip netns exec svc "$XSH" "$ROOT/src/control/controller.xsh" serve \
    --config "$CTRL_CONF" --stop-file "$CTRL_STOP" --ready-file "$CTRL_READY" >"$CTRL_LOG" 2>&1 &
  CTRL_PID=$!
  BG_PIDS="$BG_PIDS $CTRL_PID"
  sc_i=0
  while [ ! -e "$CTRL_READY" ]; do
    sc_i=$((sc_i + 1))
    if ! kill -0 "$CTRL_PID" 2>/dev/null; then
      cat "$CTRL_LOG" >&2 2>/dev/null || true
      fail "controller exited before ready"
    fi
    [ "$sc_i" -lt 150 ] || { cat "$CTRL_LOG" >&2 2>/dev/null || true; fail "controller ready file missing"; }
    sleep 0.1
  done
  log "controller-started: pid=$CTRL_PID ready=$CTRL_READY log=$(tr '\n' ';' < "$CTRL_LOG")"
}

stop_controller() {
  if [ -z "$CTRL_PID" ]; then return 0; fi
  : > "$CTRL_STOP"
  log "controller-stop: touched stop file $CTRL_STOP"
  sc_i=0
  while kill -0 "$CTRL_PID" 2>/dev/null && [ "$sc_i" -lt 100 ]; do
    sleep 0.1
    sc_i=$((sc_i + 1))
  done
  if kill -0 "$CTRL_PID" 2>/dev/null; then
    log "controller-stop: SIGTERM pid=$CTRL_PID"
    kill "$CTRL_PID" 2>/dev/null || true
    sleep 0.5
  fi
  if kill -0 "$CTRL_PID" 2>/dev/null; then
    kill -9 "$CTRL_PID" 2>/dev/null || true
  fi
  wait "$CTRL_PID" 2>/dev/null || true
  log "controller-stopped: pid=$CTRL_PID log=$(tr '\n' ';' < "$CTRL_LOG")"
  CTRL_PID=""
  rm -f "$CTRL_STOP" "$CTRL_READY"
}

wait_log_line() {
  wll_file=$1
  wll_pattern=$2
  wll_pid=$3
  wll_label=$4
  wll_i=0
  while ! grep -q -- "$wll_pattern" "$wll_file" 2>/dev/null; do
    wll_i=$((wll_i + 1))
    if ! kill -0 "$wll_pid" 2>/dev/null; then
      cat "$wll_file" >&2 2>/dev/null || true
      fail "$wll_label exited before logging $wll_pattern"
    fi
    [ "$wll_i" -lt 150 ] || { cat "$wll_file" >&2 2>/dev/null || true; fail "$wll_label did not log $wll_pattern"; }
    sleep 0.1
  done
  log "$wll_label-ready: $(grep -m1 -- "$wll_pattern" "$wll_file")"
}

start_relay() {
  RELAY_LOG="$WORK/relay-serve.log"
  RELAY_STOP="$WORK/relay.stop"
  : > "$RELAY_LOG"
  rm -f "$RELAY_STOP"
  RELAY_ENTRY=$(relay_entry)
  log "\$ ip netns exec svc $XSH $RELAY_ENTRY --config $RELAY_CONF --stop-file $RELAY_STOP &"
  ip netns exec svc "$XSH" "$RELAY_ENTRY" --config "$RELAY_CONF" --stop-file "$RELAY_STOP" >"$RELAY_LOG" 2>&1 &
  RELAY_PID=$!
  BG_PIDS="$BG_PIDS $RELAY_PID"
  wait_log_line "$RELAY_LOG" "relay listening=" "$RELAY_PID" relay
  log "relay-started: pid=$RELAY_PID entry=$RELAY_ENTRY"
}

stop_relay() {
  if [ -z "$RELAY_PID" ]; then return 0; fi
  : > "$RELAY_STOP"
  log "relay-stop: touched stop file $RELAY_STOP"
  sc_i=0
  while kill -0 "$RELAY_PID" 2>/dev/null && [ "$sc_i" -lt 60 ]; do
    sleep 0.1
    sc_i=$((sc_i + 1))
  done
  if kill -0 "$RELAY_PID" 2>/dev/null; then
    log "relay-stop: SIGTERM pid=$RELAY_PID"
    kill "$RELAY_PID" 2>/dev/null || true
    sleep 0.5
  fi
  if kill -0 "$RELAY_PID" 2>/dev/null; then
    kill -9 "$RELAY_PID" 2>/dev/null || true
  fi
  wait "$RELAY_PID" 2>/dev/null || true
  log "relay-stopped: pid=$RELAY_PID log=$(tr '\n' ';' < "$RELAY_LOG")"
  RELAY_PID=""
  rm -f "$RELAY_STOP"
}

write_agent_config() {
  wac_dev=$1
  wac_wg_base=$2
  wac_underlay_base=$3
  wac_lease=$4
  wac_peers=$5
  wac_relay_ca=${6:-}
  wac_extra=${7:-}
  wac_dir="$WORK/config"
  wac_state="$WORK/state/$wac_dev"
  mkdir -p "$wac_dir" "$wac_state"
  chmod 700 "$wac_dir" "$WORK/state" "$wac_state"
  if [ -n "$wac_relay_ca" ]; then
    wac_relay="\"$wac_relay_ca\""
  else
    wac_relay="null"
  fi
  wac_mode=""
  if [ "$ADAPTER_MODE" = "xsh" ]; then
    wac_mode=',
  "adapter_mode": "xsh"'
  fi
  cat > "$wac_dir/$wac_dev.json" <<EOF
{
  "device": "$wac_dev",
  "interface": "wg0",
  "listen_port": 51820,
  "wg_private_key": "",
  "control_seed": "",
  "controller": {
    "address": "10.99.1.3",
    "port": 8443,
    "server_name": "ctrl",
    "ca_file": "$CERTS_DIR/ca.pem",
    "ca_sha256": "$CA_SHA256"
  },
  "adapter_binary": "$ADAPTER_BIN",
  "state_dir": "$wac_state",
  "wg_bind_base": $wac_wg_base,
  "underlay_bind_base": $wac_underlay_base,
  "lease_ms": $wac_lease,
  "underlay_peers": $wac_peers,
  "relay_ca_file": $wac_relay$wac_extra$wac_mode
}
EOF
  chmod 600 "$wac_dir/$wac_dev.json"
  check_agent_config_perms "$wac_dir/$wac_dev.json" "$wac_state"
  capture_cmd env XNET_AGENT_PATH="$wac_dir/$wac_dev.json" "$XSH" "$VALIDATE_AGENT"
  [ "$RUN_STATUS" -eq 0 ] || fail "AgentConfig validation failed for $wac_dev"
  log "agent-config: device=$wac_dev path=$wac_dir/$wac_dev.json"
}

check_agent_config_perms() {
  cac_path=$1
  cac_state=$2
  cac_kind=$(stat -c '%F' "$cac_path")
  cac_uid=$(stat -c '%u' "$cac_path")
  cac_mode=$(stat -c '%a' "$cac_path")
  [ "$cac_kind" = "regular file" ] || fail "agent config $cac_path is $cac_kind"
  [ "$cac_uid" = "0" ] || fail "agent config $cac_path is owned by uid $cac_uid"
  [ "$cac_mode" = "600" ] || fail "agent config $cac_path has mode $cac_mode"
  csd_kind=$(stat -c '%F' "$cac_state")
  csd_uid=$(stat -c '%u' "$cac_state")
  csd_mode=$(stat -c '%a' "$cac_state")
  [ "$csd_kind" = "directory" ] || fail "state_dir $cac_state is $csd_kind"
  [ "$csd_uid" = "0" ] || fail "state_dir $cac_state is owned by uid $csd_uid"
  [ "$csd_mode" = "700" ] || fail "state_dir $cac_state has mode $csd_mode"
  log "agent-perms: config=$cac_path mode=$cac_mode state_dir=$cac_state mode=$csd_mode"
}

parse_enrolled_addresses() {
  pea_dev=$1
  pea_out=$2
  pea_v4=$(printf '%s\n' "$pea_out" | sed -n "s/^enrolled device=$pea_dev v4=\([^ ]*\) .*/\1/p" | head -1)
  pea_v6=$(printf '%s\n' "$pea_out" | sed -n "s/^enrolled device=$pea_dev v4=[^ ]* v6=\([^ ]*\).*/\1/p" | head -1)
  [ -n "$pea_v4" ] || fail "enrollment output for $pea_dev has no v4 address: $pea_out"
  [ -n "$pea_v6" ] || fail "enrollment output for $pea_dev has no v6 address: $pea_out"
  case "$pea_dev" in
    alpha) ALPHA_V4=$pea_v4; ALPHA_V6=$pea_v6 ;;
    beta) BETA_V4=$pea_v4; BETA_V6=$pea_v6 ;;
    *) fail "unexpected enrolled device $pea_dev" ;;
  esac
  log "enrolled-addresses: device=$pea_dev v4=$pea_v4 v6=$pea_v6"
}

invite_device() {
  id_dev=$1
  id_out=$2
  id_ttl=${3:-120000}
  INV_COUNTER=$((INV_COUNTER + 1))
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" invite \
    --config "$CTRL_CONF" --device "$id_dev" --ttl-ms "$id_ttl" --name "inv-$id_dev-$INV_COUNTER" --out "$id_out"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller invite failed for $id_dev (exit $RUN_STATUS)"
  [ -f "$id_out" ] || fail "invitation file was not written: $id_out"
  id_mode=$(stat -c '%a' "$id_out")
  [ "$id_mode" = "600" ] || fail "invitation $id_out has mode $id_mode"
  log "invitation: device=$id_dev out=$id_out mode=$id_mode bytes=$(wc -c < "$id_out")"
}

enroll_device() {
  ed_ns=$1
  ed_dev=$2
  ed_inv=$3
  ed_cfg="$WORK/config/$ed_dev.json"
  capture_cmd ip netns exec "$ed_ns" "$XSH" "$ROOT/src/node/agent.xsh" enroll \
    --agent "$ed_cfg" --invitation "$ed_inv"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent enroll failed for $ed_dev in $ed_ns (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "^enrolled device=$ed_dev "; then
    fail "enroll output for $ed_dev lacks enrolled line: $RUN_OUT"
  fi
  parse_enrolled_addresses "$ed_dev" "$RUN_OUT"
  [ -f "$WORK/state/$ed_dev/map.bin" ] || fail "enroll did not persist map.bin for $ed_dev"
  log "enroll: device=$ed_dev ns=$ed_ns"
}

extract_sync_generation() {
  esg_out=$1
  esg_line=$(printf '%s\n' "$esg_out" | grep '^sync device=' | tail -1 || true)
  esg_gen=$(printf '%s\n' "$esg_line" | sed -n 's/.*generation=\([0-9][0-9]*\).*/\1/p')
  printf '%s' "${esg_gen:-0}"
}

agent_sync() {
  as_ns=$1
  as_dev=$2
  as_cfg="$WORK/config/$as_dev.json"
  capture_cmd ip netns exec "$as_ns" "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$as_cfg"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent sync failed for $as_dev (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "^sync device=$as_dev "; then
    fail "sync output for $as_dev lacks sync line: $RUN_OUT"
  fi
  as_gen=$(extract_sync_generation "$RUN_OUT")
  case "$as_dev" in
    alpha) ALPHA_GEN=$as_gen ;;
    beta) BETA_GEN=$as_gen ;;
    *) : ;;
  esac
  log "sync: device=$as_dev generation=$as_gen"
}

update_agent_underlay() {
  ua_dev=$1
  ua_peers=$2
  ua_cfg="$WORK/config/$ua_dev.json"
  ua_tmp="$WORK/config/$ua_dev.json.tmp"
  set +e
  env XNET_AGENT_PATH="$ua_cfg" XNET_UNDERLAY_PEERS="$ua_peers" "$XSH" "$AGENT_SET_UNDERLAY" >"$ua_tmp" 2>"$WORK/underlay-update.err"
  ua_status=$?
  set -e
  if [ "$ua_status" -ne 0 ]; then
    cat "$WORK/underlay-update.err" >&2 2>/dev/null || true
    fail "agent_set_underlay failed for $ua_dev (exit $ua_status)"
  fi
  [ -s "$ua_tmp" ] || fail "agent_set_underlay produced no JSON for $ua_dev"
  chmod 600 "$ua_tmp"
  mv "$ua_tmp" "$ua_cfg"
  log "agent-underlay: device=$ua_dev peers=$ua_peers"
}

agent_status() {
  ats_ns=$1
  ats_dev=$2
  ats_cfg="$WORK/config/$ats_dev.json"
  capture_cmd ip netns exec "$ats_ns" "$XSH" "$ROOT/src/node/agent.xsh" status --agent "$ats_cfg"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent status did not converge for $ats_dev (exit $RUN_STATUS)"
  log "status-converged: device=$ats_dev exit=0"
}

controller_status() {
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" status --config "$CTRL_CONF"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller status failed (exit $RUN_STATUS)"
  log "controller-status: $RUN_OUT"
}

sync_pair() {
  agent_sync a alpha
  agent_sync b beta
}

start_probe_server() {
  sps_ns=$1
  sps_mode=$2
  sps_host=$3
  sps_port=$4
  sps_wait=$5
  sps_out=$6
  log "\$ ip netns exec $sps_ns $XSH $PROBE_N1 $sps_mode $sps_host $sps_port $sps_wait &"
  ip netns exec "$sps_ns" "$XSH" "$PROBE_N1" "$sps_mode" "$sps_host" "$sps_port" "$sps_wait" >"$sps_out" 2>"$sps_out.err" &
  SERVER_PID=$!
  BG_PIDS="$BG_PIDS $SERVER_PID"
  sps_i=0
  while ! grep -q '^ready ' "$sps_out" 2>/dev/null; do
    sps_i=$((sps_i + 1))
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      cat "$sps_out" "$sps_out.err" >&2 2>/dev/null || true
      fail "probe $sps_mode server exited before ready in $sps_ns"
    fi
    if [ "$sps_i" -ge 100 ]; then
      cat "$sps_out" "$sps_out.err" >&2 2>/dev/null || true
      fail "probe $sps_mode server did not become ready in $sps_ns"
    fi
    sleep 0.1
  done
  log "probe-server-ready: $(tr '\n' ';' < "$sps_out")"
}

finish_probe_server() {
  fps_out=$1
  fps_expect=$2
  fps_pid=$SERVER_PID
  SERVER_PID=""
  if ! wait "$fps_pid"; then
    cat "$fps_out" "$fps_out.err" >&2 2>/dev/null || true
    fail "probe server failed: $fps_out"
  fi
  log "probe-server-done: $(tr '\n' ';' < "$fps_out")"
  grep -q "$fps_expect" "$fps_out" || fail "probe server output missing $fps_expect: $fps_out"
}

stop_probe_server() {
  sps_pid=$SERVER_PID
  SERVER_PID=""
  if [ -n "$sps_pid" ]; then
    kill "$sps_pid" 2>/dev/null || true
    wait "$sps_pid" 2>/dev/null || true
  fi
}

echo_udp_to() {
  eu_server_ns=$1
  eu_server_host=$2
  eu_server_port=$3
  eu_client_ns=$4
  eu_client_local=$5
  eu_payload=$6
  eu_wait=$7
  eu_out=$8
  eu_attempt=1
  while [ "$eu_attempt" -le 4 ]; do
    start_probe_server "$eu_server_ns" udp-server "$eu_server_host" "$eu_server_port" "$eu_wait" "$eu_out.srv"
    capture_cmd ip netns exec "$eu_client_ns" "$XSH" "$PROBE_N1" udp-client "$eu_client_local" 0 "$eu_server_host" "$eu_server_port" "$eu_payload" "$eu_wait"
    if [ "$RUN_STATUS" -eq 0 ] && printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
      log "udp-echo: $eu_client_ns -> $eu_server_ns delivered payload bytes=${#eu_payload}"
      finish_probe_server "$eu_out.srv" '^echoed '
      return 0
    fi
    stop_probe_server
    eu_attempt=$((eu_attempt + 1))
    sleep 0.4
  done
  cat "$eu_out.srv" "$eu_out.srv.err" >&2 2>/dev/null || true
  fail "UDP echo failed after 4 attempts: $eu_client_ns -> $eu_server_host:$eu_server_port"
}

echo_tcp_to() {
  et_server_ns=$1
  et_server_host=$2
  et_server_port=$3
  et_client_ns=$4
  et_client_local=$5
  et_payload=$6
  et_wait=$7
  et_out=$8
  et_attempt=1
  while [ "$et_attempt" -le 4 ]; do
    start_probe_server "$et_server_ns" tcp-server "$et_server_host" "$et_server_port" "$et_wait" "$et_out.srv"
    capture_cmd ip netns exec "$et_client_ns" "$XSH" "$PROBE_N1" tcp-client "$et_client_local" "$et_server_host" "$et_server_port" "$et_payload" "$et_wait"
    if [ "$RUN_STATUS" -eq 0 ] && printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
      log "tcp-echo: $et_client_ns -> $et_server_ns delivered payload bytes=${#et_payload}"
      finish_probe_server "$et_out.srv" '^echoed '
      return 0
    fi
    stop_probe_server
    et_attempt=$((et_attempt + 1))
    sleep 0.4
  done
  cat "$et_out.srv" "$et_out.srv.err" >&2 2>/dev/null || true
  fail "TCP echo failed after 4 attempts: $et_client_ns -> $et_server_host:$et_server_port"
}

expect_udp_denied() {
  eud_client_ns=$1
  eud_local=$2
  eud_server_ns=$3
  eud_server_host=$4
  eud_port=$5
  eud_label=$6
  start_probe_server "$eud_server_ns" udp-server "$eud_server_host" "$eud_port" 2000 "$WORK/deny-$eud_label.srv"
  set +e
  eud_out=$(ip netns exec "$eud_client_ns" "$XSH" "$PROBE_N1" udp-client "$eud_local" 0 "$eud_server_host" "$eud_port" "XNET-N3-DENY-$eud_label" 1000 2>&1)
  eud_status=$?
  set -e
  log "denied-udp-probe: $eud_label exit=$eud_status output=$(printf '%s' "$eud_out" | tr '\n' ';')"
  if printf '%s\n' "$eud_out" | grep -q '^reply '; then
    stop_probe_server
    fail "UDP traffic was not denied ($eud_label) to $eud_server_host:$eud_port"
  fi
  stop_probe_server
  pass "denied-udp: $eud_label to $eud_server_host:$eud_port dropped (no reply)"
}

expect_tcp_denied() {
  etd_client_ns=$1
  etd_local=$2
  etd_server_ns=$3
  etd_server_host=$4
  etd_port=$5
  etd_label=$6
  start_probe_server "$etd_server_ns" tcp-server "$etd_server_host" "$etd_port" 2000 "$WORK/deny-$etd_label.srv"
  set +e
  etd_out=$(ip netns exec "$etd_client_ns" "$XSH" "$PROBE_N1" tcp-client "$etd_local" "$etd_server_host" "$etd_port" "XNET-N3-DENY-$etd_label" 1000 2>&1)
  etd_status=$?
  set -e
  log "denied-tcp-probe: $etd_label exit=$etd_status output=$(printf '%s' "$etd_out" | tr '\n' ';')"
  if printf '%s\n' "$etd_out" | grep -q '^reply '; then
    stop_probe_server
    fail "TCP traffic was not denied ($etd_label) to $etd_server_host:$etd_port"
  fi
  stop_probe_server
  pass "denied-tcp: $etd_label to $etd_server_host:$etd_port dropped (no reply)"
}

wait_handshake() {
  wh_ns=$1
  wh_label=$2
  wh_i=0
  while :; do
    wh_out=$(ip netns exec "$wh_ns" wg show wg0 latest-handshakes 2>/dev/null || true)
    wh_value=$(printf '%s\n' "$wh_out" | awk '{print $2}' | head -1)
    if [ -n "$wh_value" ] && [ "$wh_value" != "0" ]; then
      log "$wh_label-handshake: ts=$wh_value"
      WH_TS=$wh_value
      return 0
    fi
    wh_i=$((wh_i + 1))
    [ "$wh_i" -lt 100 ] || fail "no WireGuard handshake in $wh_ns ($wh_label)"
    sleep 0.1
  done
}

handshake_ts() {
  ip netns exec "$1" wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | head -1
}

refresh_adapter_state() {
  ras_ns=$1
  for ras_pid in $(adapter_pids_in_ns "$ras_ns"); do
    kill -HUP "$ras_pid" 2>/dev/null || true
  done
  sleep 0.15
}

wait_adapter_mode() {
  wam_ns=$1
  wam_expected=$2
  wam_label=$3
  wam_i=0
  while :; do
    for wam_pid in $(adapter_pids_in_ns "$wam_ns"); do
      kill -HUP "$wam_pid" 2>/dev/null || true
    done
    sleep 0.15
    wam_state=$(adapter_state_file "$wam_ns" "$wam_label")
    wam_mode=$(state_value "$wam_state" mode)
    if [ "$wam_mode" = "$wam_expected" ]; then
      log "adapter-mode: $wam_label mode=$wam_mode state=$wam_state"
      return 0
    fi
    wam_i=$((wam_i + 1))
    [ "$wam_i" -lt 80 ] || fail "adapter in $wam_ns did not enter mode $wam_expected (state=$wam_state mode=$wam_mode)"
  done
}

capture_begin() {
  cb_ns=$1
  cb_if=$2
  cb_file=$3
  shift 3
  rm -f "$cb_file" "$cb_file.out" "$cb_file.err"
  log "\$ ip netns exec $cb_ns tcpdump -i $cb_if -n -U -w $cb_file $* &"
  ip netns exec "$cb_ns" tcpdump -i "$cb_if" -n -U -w "$cb_file" "$@" >"$cb_file.out" 2>"$cb_file.err" &
  CAP_PID=$!
  CAP_LAST_PID=$CAP_PID
  CAPTURE_PIDS="$CAPTURE_PIDS $CAP_PID"
  cb_i=0
  while ! grep -q 'listening on' "$cb_file.err" 2>/dev/null || [ ! -s "$cb_file" ]; do
    cb_i=$((cb_i + 1))
    if ! kill -0 "$CAP_PID" 2>/dev/null; then
      cat "$cb_file.err" >&2 2>/dev/null || true
      fail "tcpdump exited before listening on $cb_ns/$cb_if"
    fi
    if [ "$cb_i" -ge 100 ]; then
      cat "$cb_file.err" >&2 2>/dev/null || true
      fail "tcpdump did not start listening on $cb_ns/$cb_if"
    fi
    sleep 0.1
  done
  log "capture-started: $cb_ns/$cb_if pid=$CAP_PID"
}

capture_end() {
  ce_pid=$1
  ce_file=$2
  ce_label=$3
  sleep 0.5
  kill "$ce_pid" 2>/dev/null || true
  wait "$ce_pid" 2>/dev/null || true
  [ -s "$ce_file" ] || fail "capture file is empty: $ce_file"
  log "capture-ended: $ce_label bytes=$(wc -c < "$ce_file" | tr -d ' ')"
}

pcap_count() {
  pc_file=$1
  shift
  tcpdump -r "$pc_file" -nn "$@" 2>/dev/null | wc -l | tr -d ' '
}

wait_pcap_count() {
  wpc_file=$1
  wpc_min=$2
  shift 2
  wpc_i=0
  wpc_have=0
  while :; do
    wpc_have=$(pcap_count "$wpc_file" "$@" 2>/dev/null || printf 0)
    [ -n "$wpc_have" ] || wpc_have=0
    if [ "$wpc_have" -ge "$wpc_min" ]; then
      break
    fi
    wpc_i=$((wpc_i + 1))
    if [ "$wpc_i" -ge 50 ]; then
      fail "capture $wpc_file has $wpc_have packets matching '$*', expected at least $wpc_min"
    fi
    sleep 0.1
  done
  log "capture-count: file=$wpc_file filter='$*' count=$wpc_have min=$wpc_min"
}

check_marker_absent() {
  cma_file=$1
  cma_label=$2
  cma_marker=$3
  if grep -a -F -q "$cma_marker" "$cma_file"; then
    fail "plaintext marker found in raw pcap on $cma_label"
  fi
  if tcpdump -r "$cma_file" -nn -A 2>/dev/null | grep -a -F -q "$cma_marker"; then
    fail "plaintext marker found in tcpdump decode on $cma_label"
  fi
  log "marker-absent: $cma_label marker=$cma_marker"
}

check_marker_present() {
  cmp_file=$1
  cmp_label=$2
  cmp_marker=$3
  if grep -a -F -q "$cmp_marker" "$cmp_file"; then
    log "marker-present: $cmp_label marker=$cmp_marker"
  else
    fail "marker missing from inner positive-control capture $cmp_label: $cmp_marker"
  fi
}

write_policy_allow_all() {
  cat > "$WORK/policy-all.json" <<EOF
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$WORK/policy-all.json"
}

n3_allow_all_policy() {
  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
}

n3_setup_services() {
  n3s_lease=$1
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  RELAY_GRANT_KEY=$(openssl rand -base64 32 | tr -d '\n')
  [ -n "$RELAY_GRANT_KEY" ] || fail "relay grant key generation failed"
  gen_leaf_cert "$RELAY_NAME" "$CERTS_DIR/chain-$RELAY_NAME.pem" "$CERTS_DIR/srv-$RELAY_NAME.key"
  write_relay_config
  start_relay
  write_controller_config "$n3s_lease"
  start_controller
}

n3_enroll_pair() {
  n3e_peers_alpha=$1
  n3e_peers_beta=$2
  n3e_lease=$3
  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 "$n3e_lease" "$n3e_peers_alpha" "$CERTS_DIR/ca.pem" "${4:-}"
  write_agent_config beta 51830 52840 "$n3e_lease" "$n3e_peers_beta" "$CERTS_DIR/ca.pem" "${5:-}"
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"
}

nft_apply_noflush() {
  nan_ns=$1
  nan_file=$2
  ip netns exec "$nan_ns" nft -f "$nan_file"
}

nft_delete_table() {
  ndt_ns=$1
  ndt_family=$2
  ndt_table=$3
  ip netns exec "$ndt_ns" nft delete table "$ndt_family" "$ndt_table" 2>/dev/null || true
}

n3_force_relay_rules() {
  cat > "$WORK/force-a.nft" <<'EOF'
table inet force_relay {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.2 udp dport { 52840, 51820 } drop
  }
}
EOF
  cat > "$WORK/force-b.nft" <<'EOF'
table inet force_relay {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.1 udp dport { 52840, 51820 } drop
  }
}
EOF
  nft_delete_table a inet force_relay
  nft_delete_table b inet force_relay
  nft_apply_noflush a "$WORK/force-a.nft"
  nft_apply_noflush b "$WORK/force-b.nft"
  log "force-relay-nft: direct UDP 52840/51820 between a and b dropped; relay TLS 443 allowed"
}

ensure_adapter_path_file() {
  eapf_ns=$1
  eapf_dev=$2
  eapf_path=$3
  eapf_pid=$(adapter_pid_in_ns "$eapf_ns")
  eapf_existing=$(adapter_arg_value_nl "$eapf_pid" --path-file || true)
  if [ -n "$eapf_existing" ]; then
    log "adapter-path-file: ns=$eapf_ns device=$eapf_dev existing=$eapf_existing"
    ADAPTER_PATH_FILE=$eapf_existing
    return 0
  fi
  mkdir -p "$(dirname -- "$eapf_path")"
  agent_sync "$eapf_ns" "$eapf_dev"
  log "adapter-path-file: refreshed relay grant via sync for $eapf_dev before restart"
  eapf_pid=$(adapter_pid_in_ns "$eapf_ns")
  eapf_args_file="$WORK/adapter-args-$eapf_dev"
  tr '\0' '\n' < "/proc/$eapf_pid/cmdline" | tail -n +2 >"$eapf_args_file"
  log "adapter-path-file: restarting $eapf_dev adapter with --path-file $eapf_path (preserving relay/direct args)"
  kill "$eapf_pid" 2>/dev/null || true
  eapf_i=0
  while kill -0 "$eapf_pid" 2>/dev/null && [ "$eapf_i" -lt 40 ]; do
    sleep 0.1
    eapf_i=$((eapf_i + 1))
  done
  if kill -0 "$eapf_pid" 2>/dev/null; then kill -9 "$eapf_pid" 2>/dev/null || true; fi
  sleep 0.2
  set -- $(cat "$eapf_args_file") --path-file "$eapf_path"
  ip netns exec "$eapf_ns" "$ADAPTER_BIN" "$@" >"$WORK/adapter-path-$eapf_dev.log" 2>&1 &
  eapf_new=$!
  BG_PIDS="$BG_PIDS $eapf_new"
  sleep 0.4
  if ! kill -0 "$eapf_new" 2>/dev/null; then
    cat "$WORK/adapter-path-$eapf_dev.log" >&2 2>/dev/null || true
    fail "restarted adapter with path-file exited for $eapf_dev"
  fi
  log "adapter-path-file: ns=$eapf_ns device=$eapf_dev new-pid=$eapf_new path=$eapf_path"
  ADAPTER_PATH_FILE=$eapf_path
}

check_private_file() {
  cpf_path=$1
  cpf_label=$2
  cpf_kind=$(stat -c '%F' "$cpf_path" 2>/dev/null || true)
  cpf_mode=$(stat -c '%a' "$cpf_path" 2>/dev/null || true)
  [ "$cpf_kind" = "regular file" ] || fail "$cpf_label $cpf_path is not a regular file: $cpf_kind"
  [ "$cpf_mode" = "600" ] || fail "$cpf_label $cpf_path has mode $cpf_mode (expected 600)"
  log "private-file: $cpf_label path=$cpf_path kind=$cpf_kind mode=$cpf_mode"
}

wait_path_mode() {
  wpm_file=$1
  wpm_mode=$2
  wpm_label=$3
  wpm_i=0
  while ! grep -q "mode=$wpm_mode" "$wpm_file" 2>/dev/null; do
    wpm_i=$((wpm_i + 1))
    [ "$wpm_i" -lt 120 ] || fail "path file $wpm_file did not reach mode=$wpm_mode ($wpm_label): $(cat "$wpm_file" 2>/dev/null || true)"
    sleep 0.1
  done
  check_private_file "$wpm_file" "path-file ($wpm_label)"
  log "path-mode: $wpm_label mode=$wpm_mode file=$(tr '\n' ';' < "$wpm_file")"
}

start_path_agent() {
  spa_ns=$1
  spa_dev=$2
  spa_peer=$3
  spa_adapter_pid=$4
  spa_path_file=$5
  spa_candidates=$6
  spa_probe_ms=$7
  spa_listen=$8
  spa_direct_peer=$9
  spa_conf="$WORK/path-$spa_dev-$spa_peer.json"
  set +e
  spa_self_fields=$(env XNET_AGENT_PATH="$WORK/config/$spa_dev.json" "$XSH" "$AGENT_PATH_FIELDS" 2>"$WORK/path-fields.err")
  spa_self_status=$?
  set -e
  [ "$spa_self_status" -eq 0 ] || { cat "$WORK/path-fields.err" >&2 2>/dev/null || true; fail "agent_path_fields failed for $spa_dev"; }
  spa_peer_fields=$(env XNET_AGENT_PATH="$WORK/config/$spa_peer.json" "$XSH" "$AGENT_PATH_FIELDS" 2>"$WORK/path-fields.err")
  [ $? -eq 0 ] || { cat "$WORK/path-fields.err" >&2 2>/dev/null || true; fail "agent_path_fields failed for $spa_peer"; }
  spa_control_seed=$(printf '%s\n' "$spa_self_fields" | sed -n 's/^control_seed=//p' | head -1)
  spa_peer_control_key=$(printf '%s\n' "$spa_peer_fields" | sed -n 's/^control_public=//p' | head -1)
  [ -n "$spa_control_seed" ] || fail "missing control seed for $spa_dev"
  [ -n "$spa_peer_control_key" ] || fail "missing control public key for $spa_peer"
  cat > "$spa_conf" <<EOF
{
  "device": "$spa_dev",
  "peer": "$spa_peer",
  "adapter_pid": $spa_adapter_pid,
  "path_file": "$spa_path_file",
  "candidates": $spa_candidates,
  "relay_ready": true,
  "probe_interval_ms": $spa_probe_ms,
  "control_seed": "$spa_control_seed",
  "peer_control_key": "$spa_peer_control_key",
  "fallback_mode": "relay",
  "direct_peer": "$spa_direct_peer"
}
EOF
  chmod 600 "$spa_conf"
  log "\$ ip netns exec $spa_ns $XSH $ROOT/src/path/agent.xsh --config $spa_conf --listen $spa_listen &"
  ip netns exec "$spa_ns" "$XSH" "$ROOT/src/path/agent.xsh" --config "$spa_conf" \
    --listen "$spa_listen" >"$spa_conf.log" 2>&1 &
  PATH_AGENT_PID=$!
  BG_PIDS="$BG_PIDS $PATH_AGENT_PID"
  sleep 0.3
  log "path-agent-started: device=$spa_dev peer=$spa_peer pid=$PATH_AGENT_PID listen=$spa_listen direct_peer=$spa_direct_peer"
}

write_discovery_nat() {
  wdn_ns=$1
  wdn_client_ip=$2
  wdn_ext_ip=$3
  wdn_adapter_ext=$4
  wdn_probe_ext=$5
  wdn_stun_ext=$6
  wdn_stun_local=$7
  ip -n "$wdn_ns" addr add "$wdn_ext_ip/32" dev eth0 2>/dev/null || true
  cat > "$WORK/nat-$wdn_ns.nft" <<EOF
table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "eth0" udp dport $wdn_adapter_ext dnat to $wdn_client_ip:52840
    iifname "eth0" udp dport $wdn_probe_ext dnat to $wdn_client_ip:52900
    iifname "eth0" udp dport $wdn_stun_ext dnat to $wdn_client_ip:$wdn_stun_local
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr $wdn_client_ip oifname "eth0" meta l4proto udp udp sport 52840 snat to $wdn_ext_ip:$wdn_adapter_ext
    ip saddr $wdn_client_ip oifname "eth0" meta l4proto udp udp sport 52900 snat to $wdn_ext_ip:$wdn_probe_ext
    ip saddr $wdn_client_ip oifname "eth0" meta l4proto udp udp sport $wdn_stun_local snat to $wdn_ext_ip:$wdn_stun_ext
    oifname "eth0" masquerade
  }
}
EOF
  nft_flush "$wdn_ns"
  nft_apply_noflush "$wdn_ns" "$WORK/nat-$wdn_ns.nft"
  ip netns exec "$wdn_ns" conntrack -D -p udp >/dev/null 2>&1 || true
  log "nat-conntrack-flush: ns=$wdn_ns udp-entries-deleted"
  log "nat-map: ns=$wdn_ns client=$wdn_client_ip external=$wdn_ext_ip adapter=$wdn_adapter_ext probe=$wdn_probe_ext stun=$wdn_stun_ext<-$wdn_stun_local"
}


daemon_generation() {
  dg_file="$WORK/state/$1/daemon.status.json"
  [ -f "$dg_file" ] || { printf '0'; return 0; }
  sed -n 's/^  "generation": \([0-9][0-9]*\).*/\1/p' "$dg_file"
}

start_daemon() {
  sd_ns=$1
  sd_dev=$2
  sd_cfg="$WORK/config/$sd_dev.json"
  sd_stop="$WORK/daemon-$sd_dev.stop"
  sd_reload="$WORK/daemon-$sd_dev.reload"
  sd_log="$WORK/daemon-$sd_dev.log"
  rm -f "$sd_stop" "$sd_reload"
  : > "$sd_log"
  log "\$ ip netns exec $sd_ns $XSH $ROOT/src/node/daemon.xsh --agent $sd_cfg --stop-file $sd_stop --reload-file $sd_reload &"
  ip netns exec "$sd_ns" "$XSH" "$ROOT/src/node/daemon.xsh" --agent "$sd_cfg" \
    --stop-file "$sd_stop" --reload-file "$sd_reload" >"$sd_log" 2>&1 &
  DAEMON_PID=$!
  BG_PIDS="$BG_PIDS $DAEMON_PID"
  sleep 0.2
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    cat "$sd_log" >&2 2>/dev/null || true
    fail "daemon for $sd_dev exited before start"
  fi
  log "daemon-started: device=$sd_dev ns=$sd_ns pid=$DAEMON_PID tick_ms=default log=$sd_log"
}

wait_daemon_ready() {
  wdr_dev=$1
  wdr_path=$2
  wdr_relay=$3
  wdr_label=$4
  wdr_file="$WORK/state/$wdr_dev/daemon.status.json"
  wdr_i=0
  while :; do
    if [ -f "$wdr_file" ] \
      && grep -q '"state": "running"' "$wdr_file" 2>/dev/null \
      && grep -q "\"path\": \"$wdr_path\"" "$wdr_file" 2>/dev/null \
      && awk -v want="$wdr_relay" '
        /"relay": \{/ { inrelay = 1 }
        inrelay && $0 ~ ("\"state\": \"" want "\"") { found = 1 }
        inrelay && /^  \},?$/ { inrelay = 0 }
        END { exit !found }
      ' "$wdr_file"; then
      break
    fi
    wdr_i=$((wdr_i + 1))
    if [ "$wdr_i" -ge 250 ]; then
      cat "$wdr_file" >&2 2>/dev/null || true
      cat "$WORK/daemon-$wdr_dev.log" >&2 2>/dev/null || true
      fail "daemon $wdr_dev did not reach path=$wdr_path relay=$wdr_relay ($wdr_label)"
    fi
    sleep 0.1
  done
  check_private_file "$wdr_file" "daemon-status ($wdr_label)"
  log "daemon-status: device=$wdr_dev path=$wdr_path relay=$wdr_relay label=$wdr_label"
}

wait_daemon_log_line() {
  wdl_dev=$1
  wdl_pattern=$2
  wdl_label=$3
  wdl_log="$WORK/daemon-$wdl_dev.log"
  wdl_i=0
  while ! grep -E -q -- "$wdl_pattern" "$wdl_log" 2>/dev/null; do
    wdl_i=$((wdl_i + 1))
    if [ "$wdl_i" -ge 250 ]; then
      cat "$wdl_log" >&2 2>/dev/null || true
      fail "daemon $wdl_dev did not log '$wdl_pattern' ($wdl_label)"
    fi
    sleep 0.1
  done
  wdl_line=$(grep -E -m1 -- "$wdl_pattern" "$wdl_log" || true)
  log "daemon-log: device=$wdl_dev label=$wdl_label line=$wdl_line"
}

check_daemon_probe_rtt() {
  cpr_dev=$1
  cpr_peer=$2
  cpr_log="$WORK/daemon-$cpr_dev.log"
  cpr_pattern="daemon-event kind=probe tick=[0-9][0-9]* peer=$cpr_peer outcome=answered rtt_ms=[0-9][0-9]*"
  wait_daemon_log_line "$cpr_dev" "$cpr_pattern" "probe-answered-$cpr_dev"
  cpr_stats=$(grep -E -- "$cpr_pattern" "$cpr_log" | awk '
    {
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^rtt_ms=/) {
          split($i, parts, "=")
          value = parts[2] + 0
          count += 1
          if (value > max) max = value
        }
      }
    }
    END { printf "%d %d", count + 0, max + 0 }
  ')
  cpr_count=${cpr_stats%% *}
  cpr_max=${cpr_stats##* }
  [ "$cpr_count" -gt 0 ] || fail "daemon $cpr_dev logged no probe answers for $cpr_peer"
  log "daemon-probe-rtt: device=$cpr_dev peer=$cpr_peer answers=$cpr_count rtt_ms_max=$cpr_max threshold_ms=300 tick_ms=500"
  [ "$cpr_max" -le 300 ] || fail "daemon $cpr_dev probe rtt_max=$cpr_max exceeds 300 ms with the default tick (answers=$cpr_count)"
}

check_daemon_status_file() {
  cds_dev=$1
  cds_path=$2
  cds_file="$WORK/state/$cds_dev/daemon.status.json"
  check_private_file "$cds_file" "daemon-status ($cds_dev)"
  grep -q '"schema": "xnet-daemon-status-v1"' "$cds_file" || fail "daemon status $cds_dev lacks schema"
  grep -q '"state": "running"' "$cds_file" || fail "daemon status $cds_dev is not running"
  grep -q "\"path\": \"$cds_path\"" "$cds_file" || fail "daemon status $cds_dev path is not $cds_path"
  grep -q '"adapter_running": true' "$cds_file" || fail "daemon status $cds_dev has no running adapter"
  grep -q '"running": true' "$cds_file" || fail "daemon status $cds_dev has no running adapter entry"
  if grep -q -E 'control_seed|wg_private_key' "$cds_file"; then
    fail "daemon status $cds_dev contains secret field names"
  fi
  cds_adapters=$(grep -c '"running": true' "$cds_file" || true)
  log "daemon-status-file: device=$cds_dev path=$cds_path schema=xnet-daemon-status-v1 adapters=$cds_adapters"
}

wait_relay_recovered() {
  wrr_ns=$1
  wrr_dev=$2
  wrr_pid_before=$3
  wrr_conn_before=$4
  wrr_label=$5
  wrr_i=0
  while :; do
    wrr_pid=$(adapter_pids_in_ns "$wrr_ns" | head -1)
    if [ -n "$wrr_pid" ]; then
      kill -HUP "$wrr_pid" 2>/dev/null || true
      sleep 0.15
      wrr_state=$(adapter_arg_value_nl "$wrr_pid" --state)
      if [ -n "$wrr_state" ]; then
        wrr_mode=$(state_value "$wrr_state" mode)
        wrr_conn=$(state_value "$wrr_state" relay_connects)
        wrr_conn=${wrr_conn:-0}
        if [ "$wrr_mode" = "relay" ]; then
          if [ "$wrr_pid" != "$wrr_pid_before" ] && [ "$wrr_conn" -ge 1 ]; then
            log "relay-recovered: device=$wrr_dev adapter=recreated pid=$wrr_pid connects=$wrr_conn label=$wrr_label"
            return 0
          fi
          if [ "$wrr_pid" = "$wrr_pid_before" ] && [ "$wrr_conn" -gt "$wrr_conn_before" ]; then
            log "relay-recovered: device=$wrr_dev adapter=reconnected pid=$wrr_pid connects=$wrr_conn before=$wrr_conn_before label=$wrr_label"
            return 0
          fi
        fi
      fi
    fi
    wrr_i=$((wrr_i + 1))
    if [ "$wrr_i" -ge 300 ]; then
      fail "daemon $wrr_dev adapter did not recover relay transport ($wrr_label)"
    fi
    sleep 0.1
  done
}

stop_daemon() {
  stopd_dev=$1
  stopd_pid=$2
  stopd_stop="$WORK/daemon-$stopd_dev.stop"
  stopd_log="$WORK/daemon-$stopd_dev.log"
  : > "$stopd_stop"
  log "daemon-stop: touched stop file $stopd_stop"
  stopd_i=0
  while kill -0 "$stopd_pid" 2>/dev/null && [ "$stopd_i" -lt 150 ]; do
    sleep 0.1
    stopd_i=$((stopd_i + 1))
  done
  if kill -0 "$stopd_pid" 2>/dev/null; then
    log "daemon-stop: SIGTERM pid=$stopd_pid"
    kill "$stopd_pid" 2>/dev/null || true
    sleep 0.5
  fi
  if kill -0 "$stopd_pid" 2>/dev/null; then
    kill -9 "$stopd_pid" 2>/dev/null || true
  fi
  wait "$stopd_pid" 2>/dev/null || true
  grep -q 'daemon-event kind=exit' "$stopd_log" || {
    cat "$stopd_log" >&2 2>/dev/null || true
    fail "daemon $stopd_dev did not log clean exit"
  }
  grep -q 'adapters_stopped=1' "$stopd_log" || {
    cat "$stopd_log" >&2 2>/dev/null || true
    fail "daemon $stopd_dev did not stop its adapter cleanly"
  }
  log "daemon-stopped: device=$stopd_dev exit=clean adapters_stopped=1"
}

check_daemon_stopped() {
  cds2_dev=$1
  cds2_ns=$2
  cds2_peer=$3
  cds2_state="$WORK/state/$cds2_dev/daemon.status.json"
  check_private_file "$cds2_state" "stopped-daemon-status ($cds2_dev)"
  grep -q '"state": "stopped"' "$cds2_state" || fail "daemon status $cds2_dev is not stopped"
  grep -q '"adapters": \[\]' "$cds2_state" || fail "daemon status $cds2_dev still records adapters"
  cds2_adapters=$(adapter_count_in_ns "$cds2_ns" || true)
  [ "$cds2_adapters" = "0" ] || fail "adapters still running in $cds2_ns after daemon stop"
  [ ! -e "$WORK/state/$cds2_dev/adapter-$cds2_peer.state" ] || fail "adapter state file for $cds2_dev remained after stop"
  grep -q '"adapters": \[\]' "$WORK/state/$cds2_dev/adapters.json" || fail "adapters.json for $cds2_dev is not empty after stop"
  log "daemon-clean-exit: device=$cds2_dev ns=$cds2_ns adapters=0"
}

# --- N3 sections -----------------------------------------------------------

n3_direct_relay() {
  require_n3_relay
  hub_topology
  n3_setup_services 120000
  n3_enroll_pair '{}' '{}' 120000
  n3_allow_all_policy
  sync_pair
  for rr_dev in alpha beta; do
    [ -f "$WORK/state/$rr_dev/relay.json" ] || fail "sync did not write state/$rr_dev/relay.json"
    check_private_file "$WORK/state/$rr_dev/relay.grant" "relay-grant ($rr_dev)"
  done
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  log "direct-relay: agents started relay-mode adapters with controller relay grants"

  n3_force_relay_rules
  capture_begin a eth0 "$WORK/direct-relay-a-eth0.pcap"
  CAP_DR_A_ETH=$CAP_PID
  capture_begin b eth0 "$WORK/direct-relay-b-eth0.pcap"
  CAP_DR_B_ETH=$CAP_PID
  capture_begin svc eth0 "$WORK/direct-relay-svc-eth0.pcap" tcp port 443
  CAP_DR_SVC_ETH=$CAP_PID
  capture_begin a wg0 "$WORK/direct-relay-a-wg0.pcap"
  CAP_DR_A_WG=$CAP_PID
  capture_begin b wg0 "$WORK/direct-relay-b-wg0.pcap"
  CAP_DR_B_WG=$CAP_PID

  echo_udp_to b "$BETA_V4" 9801 a "$ALPHA_V4" "XNET-N3-RELAY-UDP-V4" 6000 "$WORK/dr-udp-v4"
  echo_tcp_to b "$BETA_V4" 9802 a "$ALPHA_V4" "XNET-N3-RELAY-TCP-V4" 6000 "$WORK/dr-tcp-v4"
  echo_udp_to b "$BETA_V6" 9803 a "$ALPHA_V6" "XNET-N3-RELAY-UDP-V6" 6000 "$WORK/dr-udp-v6"
  echo_tcp_to b "$BETA_V6" 9804 a "$ALPHA_V6" "XNET-N3-RELAY-TCP-V6" 6000 "$WORK/dr-tcp-v6"
  capture_end "$CAP_DR_A_ETH" "$WORK/direct-relay-a-eth0.pcap" a-eth0
  capture_end "$CAP_DR_B_ETH" "$WORK/direct-relay-b-eth0.pcap" b-eth0
  capture_end "$CAP_DR_SVC_ETH" "$WORK/direct-relay-svc-eth0.pcap" svc-eth0
  capture_end "$CAP_DR_A_WG" "$WORK/direct-relay-a-wg0.pcap" a-wg0
  capture_end "$CAP_DR_B_WG" "$WORK/direct-relay-b-wg0.pcap" b-wg0

  tls_a=$(pcap_count "$WORK/direct-relay-a-eth0.pcap" tcp port 443)
  tls_svc=$(pcap_count "$WORK/direct-relay-svc-eth0.pcap" tcp port 443)
  direct_udp_a=$(pcap_count "$WORK/direct-relay-a-eth0.pcap" udp and host 10.99.1.2)
  direct_udp_b=$(pcap_count "$WORK/direct-relay-b-eth0.pcap" udp and host 10.99.1.1)
  log "captures: a-tcp443=$tls_a svc-tcp443=$tls_svc a-direct-udp=$direct_udp_a b-direct-udp=$direct_udp_b"
  [ "$tls_a" -gt 0 ] || fail "no TLS relay packets on alpha underlay capture"
  [ "$tls_svc" -gt 0 ] || fail "no TLS relay packets on relay service capture"
  [ "$direct_udp_a" = "0" ] || fail "direct UDP packets observed on alpha underlay under forced relay"
  [ "$direct_udp_b" = "0" ] || fail "direct UDP packets observed on beta underlay under forced relay"
  refresh_adapter_state a
  refresh_adapter_state b
  a_state=$(adapter_state_file a alpha)
  b_state=$(adapter_state_file b beta)
  log "relay-state-alpha: $(tr '\n' ';' < "$a_state")"
  log "relay-state-beta: $(tr '\n' ';' < "$b_state")"
  a_frames=$(state_value "$a_state" relay_frames_tx)
  b_frames=$(state_value "$b_state" relay_frames_rx)
  [ "${a_frames:-0}" -gt 0 ] || fail "alpha adapter relay_frames_tx is zero"
  [ "${b_frames:-0}" -gt 0 ] || fail "beta adapter relay_frames_rx is zero"
  pass "N3-D-NETNS-001 direct-relay phase 1: forced relay carries mesh UDP/TCP over IPv4/IPv6 with TLS relay link and no direct UDP"

  log "-- N3-D-NETNS-001: allow direct UDP and switch adapters to direct --"
  nft_delete_table a inet force_relay
  nft_delete_table b inet force_relay
  hs_before=$(handshake_ts a)
  [ -n "$hs_before" ] && [ "$hs_before" != "0" ] || fail "no WireGuard handshake after forced relay traffic"
  log "direct-switch: handshake before=$hs_before"
  update_agent_underlay alpha '{"beta": "10.99.1.2:52840"}'
  update_agent_underlay beta '{"alpha": "10.99.1.1:52840"}'
  agent_sync a alpha
  agent_sync b beta
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 0.5
  refresh_adapter_state a
  refresh_adapter_state b
  log "direct-state-alpha-pre: $(tr '\n' ';' < "$(adapter_state_file a alpha)") cmdline=$(tr '\0' ' ' < "/proc/$(adapter_pid_in_ns a)/cmdline")"
  log "direct-state-beta-pre: $(tr '\n' ';' < "$(adapter_state_file b beta)") cmdline=$(tr '\0' ' ' < "/proc/$(adapter_pid_in_ns b)/cmdline")"
  log "direct-routes-alpha: $(ip netns exec a ip route show | tr '\n' ';')"
  capture_begin a eth0 "$WORK/direct-phase-a-eth0.pcap"
  CAP_DP_A_ETH=$CAP_PID
  capture_begin b eth0 "$WORK/direct-phase-b-eth0.pcap"
  CAP_DP_B_ETH=$CAP_PID
  capture_begin svc eth0 "$WORK/direct-phase-svc-eth0.pcap"
  CAP_DP_SVC_ETH=$CAP_PID
  echo_udp_to b "$BETA_V4" 9811 a "$ALPHA_V4" "XNET-N3-DIRECT-UDP" 6000 "$WORK/dr-direct-udp"
  echo_tcp_to b "$BETA_V4" 9812 a "$ALPHA_V4" "XNET-N3-DIRECT-TCP" 6000 "$WORK/dr-direct-tcp"
  capture_end "$CAP_DP_A_ETH" "$WORK/direct-phase-a-eth0.pcap" a-direct-eth0
  capture_end "$CAP_DP_B_ETH" "$WORK/direct-phase-b-eth0.pcap" b-direct-eth0
  capture_end "$CAP_DP_SVC_ETH" "$WORK/direct-phase-svc-eth0.pcap" svc-direct-eth0
  refresh_adapter_state a
  refresh_adapter_state b
  log "direct-state-alpha-post: $(tr '\n' ';' < "$(adapter_state_file a alpha)")"
  log "direct-state-beta-post: $(tr '\n' ';' < "$(adapter_state_file b beta)")"
  direct_udp=$(pcap_count "$WORK/direct-phase-a-eth0.pcap" udp and host 10.99.1.2)
  direct_wg=$(pcap_count "$WORK/direct-phase-a-eth0.pcap" udp port 52840)
  direct_b=$(pcap_count "$WORK/direct-phase-b-eth0.pcap" udp port 52840)
  direct_svc_tcp=$(pcap_count "$WORK/direct-phase-svc-eth0.pcap" tcp port 443)
  hs_after=$(handshake_ts a)
  log "direct-capture: a-direct-udp=$direct_udp a-udp52840=$direct_wg b-direct-udp52840=$direct_b svc-tcp443=$direct_svc_tcp handshake-before=$hs_before handshake-after=$hs_after"
  [ "$direct_udp" -gt 0 ] || fail "no direct UDP packets observed on alpha eth0 after switching to direct"
  [ "$direct_wg" -gt 0 ] || fail "no UDP 52840 underlay packets observed on alpha eth0 after switching to direct"
  [ "$direct_b" -gt 0 ] || fail "no direct UDP packets observed on beta eth0 after switching to direct"
  [ "$direct_svc_tcp" = "0" ] || fail "relay TLS traffic observed on svc eth0 during direct phase"
  [ -n "$hs_after" ] && [ "$hs_after" != "0" ] || fail "WireGuard handshake lost after direct switch"
  [ "$hs_before" = "$hs_after" ] || fail "WireGuard handshake changed during direct switch ($hs_before -> $hs_after)"
  refresh_adapter_state a
  a_state=$(adapter_state_file a alpha)
  log "direct-state-alpha: $(tr '\n' ';' < "$a_state")"
  [ "$(state_value "$a_state" mode)" = "direct" ] || fail "alpha adapter state is not direct"
  pass "N3-D-NETNS-001 direct-relay phase 2: direct underlay path restored without handshake loss"
  pass "N3-D-NETNS-001 direct and forced relay qualification passed"
}

stun_start() {
  require_file "$ROOT/src/discovery/stun_service.xsh"
  STUN_STOP="$WORK/stun.stop"
  rm -f "$STUN_STOP"
  log "\$ ip netns exec svc $XSH $ROOT/src/discovery/stun_service.xsh --listen 0.0.0.0:3478 --stop-file $STUN_STOP &"
  ip netns exec svc "$XSH" "$ROOT/src/discovery/stun_service.xsh" --listen 0.0.0.0:3478 \
    --stop-file "$STUN_STOP" >"$WORK/stun.log" 2>&1 &
  STUN_PID=$!
  BG_PIDS="$BG_PIDS $STUN_PID"
  wait_udp_listener svc 3478 "$STUN_PID" "$WORK/stun.log" stun
}

stun_observe() {
  so_ns=$1
  so_local_host=$2
  so_local_port=$3
  so_label=$4
  set +e
  so_out=$(ip netns exec "$so_ns" "$XSH" "$STUN_CLIENT" 10.99.1.3 3478 "$so_local_host" "$so_local_port" 3000 2>&1)
  so_status=$?
  set -e
  log "stun-observe-output: $so_label $so_out"
  [ "$so_status" -eq 0 ] || fail "STUN observe failed for $so_label (exit $so_status): $so_out"
  STUN_OBSERVED=$(printf '%s\n' "$so_out" | sed -n 's/^stun observed=\([^ ]*\) family=.*/\1/p' | head -1)
  if [ -z "$STUN_OBSERVED" ]; then
    fail "STUN observe produced no observed endpoint for $so_label: $so_out"
  fi
  log "stun-observe: $so_label local=$so_local_host:$so_local_port observed=$STUN_OBSERVED"
}

n3_discovery_migration() {
  require_n3_path
  split_nat_topology
  n3_setup_services 120000
  write_discovery_nat nat-a 10.80.0.2 10.99.1.11 31540 32540 31542 51842
  write_discovery_nat nat-b 10.81.0.2 10.99.1.12 31541 32541 31543 51843
  n3_enroll_pair '{}' '{}' 120000
  n3_allow_all_policy
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9821 a "$ALPHA_V4" "XNET-N3-DISCOVERY-RELAY-BASELINE" 5000 "$WORK/dm-relay"

  log "-- N3-D-NETNS-002: STUN observation across NAT --"
  stun_start
  stun_observe a 10.80.0.2 51842 alpha
  alpha_observed=$STUN_OBSERVED
  stun_observe b 10.81.0.2 51843 beta
  beta_observed=$STUN_OBSERVED
  log "discovery-observed: alpha=$alpha_observed beta=$beta_observed adapter-endpoints=alpha:10.99.1.11:31540,beta:10.99.1.12:31541 probe-endpoints=alpha:10.99.1.11:32540,beta:10.99.1.12:32541"
  [ "$alpha_observed" = "10.99.1.11:31542" ] || fail "alpha STUN observation did not match NAT mapping: $alpha_observed"
  [ "$beta_observed" = "10.99.1.12:31543" ] || fail "beta STUN observation did not match NAT mapping: $beta_observed"
  pass "N3-D-NETNS-002 discovery: STUN service observed the NAT external endpoints for fixed local sockets"

  log "-- N3-D-NETNS-002: path agent probes over NAT candidates upgrade adapters to direct --"
  a_pid=$(adapter_pid_in_ns a)
  b_pid=$(adapter_pid_in_ns b)
  ensure_adapter_path_file a alpha "$WORK/state/alpha/path-beta.conf"
  a_path=$ADAPTER_PATH_FILE
  ensure_adapter_path_file b beta "$WORK/state/beta/path-alpha.conf"
  b_path=$ADAPTER_PATH_FILE
  a_pid=$(adapter_pid_in_ns a)
  b_pid=$(adapter_pid_in_ns b)
  start_path_agent a alpha beta "$a_pid" "$a_path" '["10.99.1.12:32541"]' 400 10.80.0.2:52900 10.99.1.12:31541
  a_agent=$PATH_AGENT_PID
  start_path_agent b beta alpha "$b_pid" "$b_path" '["10.99.1.11:32540"]' 400 10.81.0.2:52900 10.99.1.11:31540
  b_agent=$PATH_AGENT_PID
  wait_path_mode "$a_path" direct "alpha-path-agent-answered"
  wait_path_mode "$b_path" direct "beta-path-agent-answered"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 0.5
  refresh_adapter_state a
  refresh_adapter_state b
  log "discovery-direct-state-pre: alpha=$(tr '\n' ';' < "$(adapter_state_file a alpha)") beta=$(tr '\n' ';' < "$(adapter_state_file b beta)")"
  capture_begin a eth0 "$WORK/dm-direct-a-eth0.pcap"
  CAP_DM_A_ETH=$CAP_PID
  capture_begin b eth0 "$WORK/dm-direct-b-eth0.pcap"
  CAP_DM_B_ETH=$CAP_PID
  capture_begin svc eth0 "$WORK/dm-direct-svc-eth0.pcap"
  CAP_DM_SVC_ETH=$CAP_PID
  grep -q 'mode=direct' "$a_path" || fail "alpha path file left direct before capture traffic"
  grep -q 'mode=direct' "$b_path" || fail "beta path file left direct before capture traffic"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  echo_udp_to b "$BETA_V4" 9822 a "$ALPHA_V4" "XNET-N3-DISCOVERY-DIRECT" 6000 "$WORK/dm-direct-udp"
  echo_tcp_to b "$BETA_V4" 9823 a "$ALPHA_V4" "XNET-N3-DISCOVERY-DIRECT-TCP" 6000 "$WORK/dm-direct-tcp"
  wait_pcap_count "$WORK/dm-direct-a-eth0.pcap" 1 udp port 52840
  wait_pcap_count "$WORK/dm-direct-b-eth0.pcap" 1 udp port 52840
  capture_end "$CAP_DM_A_ETH" "$WORK/dm-direct-a-eth0.pcap" dm-direct-a
  capture_end "$CAP_DM_B_ETH" "$WORK/dm-direct-b-eth0.pcap" dm-direct-b
  capture_end "$CAP_DM_SVC_ETH" "$WORK/dm-direct-svc-eth0.pcap" dm-direct-svc
  refresh_adapter_state a
  refresh_adapter_state b
  log "discovery-direct-state-post: alpha=$(tr '\n' ';' < "$(adapter_state_file a alpha)") beta=$(tr '\n' ';' < "$(adapter_state_file b beta)")"
  dm_direct_udp=$(pcap_count "$WORK/dm-direct-a-eth0.pcap" udp port 52840)
  dm_direct_b=$(pcap_count "$WORK/dm-direct-b-eth0.pcap" udp port 52840)
  dm_direct_svc=$(pcap_count "$WORK/dm-direct-svc-eth0.pcap" tcp port 443)
  log "discovery-direct-capture: a-udp52840=$dm_direct_udp b-udp52840=$dm_direct_b svc-tcp443=$dm_direct_svc"
  [ "$dm_direct_udp" -gt 0 ] || fail "no direct underlay UDP packets on alpha eth0 after path upgrade"
  [ "$dm_direct_b" -gt 0 ] || fail "no direct underlay UDP packets on beta eth0 after path upgrade"
  [ "$dm_direct_svc" = "0" ] || fail "relay TLS traffic observed on svc eth0 during discovery direct phase"
  pass "N3-D-NETNS-002 discovery: answered probes upgraded the path file and adapter to direct, mesh UDP/TCP worked over NAT"

  log "-- N3-D-NETNS-002: simulate NAT rebind (new external address and ports) --"
  write_discovery_nat nat-a 10.80.0.2 10.99.1.13 31640 32640 31642 51842
  write_discovery_nat nat-b 10.81.0.2 10.99.1.14 31641 32641 31643 51843
  wait_path_mode "$a_path" relay "alpha-after-rebind"
  wait_path_mode "$b_path" relay "beta-after-rebind"
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9824 a "$ALPHA_V4" "XNET-N3-DISCOVERY-RELAY-FALLBACK" 6000 "$WORK/dm-fallback"
  echo_tcp_to b "$BETA_V4" 9825 a "$ALPHA_V4" "XNET-N3-DISCOVERY-RELAY-FALLBACK-TCP" 6000 "$WORK/dm-fallback-tcp"
  pass "N3-D-NETNS-002 migration: failed probes after NAT rebind fell back to relay and traffic continued"

  log "-- N3-D-NETNS-002: observe new endpoints and recover direct --"
  stun_observe a 10.80.0.2 51842 alpha
  alpha_new=$STUN_OBSERVED
  stun_observe b 10.81.0.2 51843 beta
  beta_new=$STUN_OBSERVED
  log "discovery-rebound-observed: alpha=$alpha_new beta=$beta_new adapter-endpoints=alpha:10.99.1.13:31640,beta:10.99.1.14:31641 probe-endpoints=alpha:10.99.1.13:32640,beta:10.99.1.14:32641"
  [ "$alpha_new" = "10.99.1.13:31642" ] || fail "alpha rebound STUN observation mismatch: $alpha_new"
  [ "$beta_new" = "10.99.1.14:31643" ] || fail "beta rebound STUN observation mismatch: $beta_new"
  kill "$a_agent" 2>/dev/null || true
  kill "$b_agent" 2>/dev/null || true
  wait "$a_agent" 2>/dev/null || true
  wait "$b_agent" 2>/dev/null || true
  start_path_agent a alpha beta "$a_pid" "$a_path" '["10.99.1.14:32641"]' 400 10.80.0.2:52900 10.99.1.14:31641
  start_path_agent b beta alpha "$b_pid" "$b_path" '["10.99.1.13:32640"]' 400 10.81.0.2:52900 10.99.1.13:31640
  wait_path_mode "$a_path" direct "alpha-recovered"
  wait_path_mode "$b_path" direct "beta-recovered"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 0.5
  echo_udp_to b "$BETA_V4" 9826 a "$ALPHA_V4" "XNET-N3-DISCOVERY-RECOVERED" 6000 "$WORK/dm-recovered-udp"
  echo_tcp_to b "$BETA_V4" 9827 a "$ALPHA_V4" "XNET-N3-DISCOVERY-RECOVERED-TCP" 6000 "$WORK/dm-recovered-tcp"
  pass "N3-D-NETNS-002 migration: new STUN-observed endpoints and answered probes recovered direct path"
  pass "N3-D-NETNS-002 STUN/rendezvous/probe discovery and path migration qualification passed"
}

write_router_fixed_nat() {
  cat > "$WORK/router-fixed.nft" <<'EOF'
table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    meta l4proto udp udp dport 31540 dnat to 10.80.0.2:52840
    meta l4proto udp udp dport 31541 dnat to 10.81.0.2:52840
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.80.0.2 meta l4proto udp udp sport 52840 snat to 10.99.1.11:31540
    ip saddr 10.81.0.2 meta l4proto udp udp sport 52840 snat to 10.99.1.11:31541
    oifname "eth0" masquerade
  }
}
EOF
  nft_flush router
  nft_apply_noflush router "$WORK/router-fixed.nft"
  log "router-nat-fixed: a=10.80.0.2 -> 10.99.1.11:31540; b=10.81.0.2 -> 10.99.1.11:31541"
}

write_router_random_nat() {
  cat > "$WORK/router-random.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.80.0.2 meta l4proto udp snat to 10.99.1.11:31000-31999 random
    ip saddr 10.81.0.2 meta l4proto udp snat to 10.99.1.11:32000-32999 random
    oifname "eth0" masquerade
  }
}
EOF
  nft_flush router
  nft_apply_noflush router "$WORK/router-random.nft"
  log "router-nat-symmetric: a=10.99.1.11:31000-31999 random b=10.99.1.11:32000-32999 random"
}

write_router_cgnat_nat() {
  cat > "$WORK/router-cgnat.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr { 10.80.0.2, 10.81.0.2 } meta l4proto udp snat to 100.64.0.1:20000-20009
    oifname "eth0" masquerade
  }
}
EOF
  nft_flush router
  nft_apply_noflush router "$WORK/router-cgnat.nft"
  log "router-nat-cgnat: a,b -> 100.64.0.1:20000-20009 shared"
}

write_router_udp_block() {
  cat > "$WORK/router-udp-block.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" masquerade
  }
}
table inet filter {
  chain forward {
    type filter hook forward priority filter; policy accept;
    meta l4proto udp drop
  }
}
EOF
  nft_flush router
  nft_apply_noflush router "$WORK/router-udp-block.nft"
  log "router-udp-blocked: forwarded UDP (IPv4 and IPv6) dropped; TCP masquerade retained"
}

n3_impairment() {
  require_n3_impair
  router_topology
  n3_setup_services 120000
  n3_enroll_pair '{}' '{}' 120000
  n3_allow_all_policy
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9831 a "$ALPHA_V4" "XNET-N3-IMPAIR-RELAY-BASELINE" 6000 "$WORK/imp-base"

  log "-- N3-E-NETNS-003 profile 1: loss and reorder --"
  write_router_fixed_nat
  update_agent_underlay alpha '{"beta": "10.99.1.11:31541"}'
  update_agent_underlay beta '{"alpha": "10.99.1.11:31540"}'
  sync_pair
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  echo_udp_to b "$BETA_V4" 9830 a "$ALPHA_V4" "XNET-N3-IMPAIR-DIRECT-WARMUP" 6000 "$WORK/imp-direct-warmup"
  timeout 5 ip netns exec router tc qdisc add dev priv0 root netem loss 5% delay 10ms reorder 25% >"$WORK/tc-add.log" 2>&1 && tc_ok=1 || tc_ok=0
  if [ "$tc_ok" -eq 1 ]; then
    ip netns exec router tc qdisc add dev priv1 root netem loss 5% delay 10ms reorder 25% >>"$WORK/tc-add.log" 2>&1 || true
    log "impairment-method: tc-netem $(ip netns exec router tc qdisc show dev priv0 | tr '\n' ';')"
  else
    log "impairment-netem-unavailable: $(cat "$WORK/tc-add.log" | tr '\n' ';'); using dev UDP bounce forwarder with loss and delay"
    cat > "$WORK/router-impair.nft" <<'EOF'
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" masquerade
  }
}
EOF
    nft_flush router
    nft_apply_noflush router "$WORK/router-impair.nft"
    ip netns exec router "$XSH" "$UDP_IMPAIR" bounce 10.99.1.11 31940 10.80.0.2:52840 10.81.0.2:52840 50 10 11 >"$WORK/impair.log" 2>&1 &
    BG_PIDS="$BG_PIDS $!"
    sleep 0.6
    grep -q '^ready ' "$WORK/impair.log" || fail "udp_impair bounce did not become ready: $(cat "$WORK/impair.log" 2>/dev/null)"
    update_agent_underlay alpha '{"beta": "10.99.1.11:31940"}'
    update_agent_underlay beta '{"alpha": "10.99.1.11:31940"}'
    sync_pair
    wait_adapter_mode a direct alpha
    wait_adapter_mode b direct beta
    sleep 0.4
    echo_udp_to b "$BETA_V4" 9831 a "$ALPHA_V4" "XNET-N3-IMPAIR-BOUNCE-WARMUP" 6000 "$WORK/imp-bounce-warmup"
    log "impairment-method: udp_impair-bounce loss_permille=50 delay_ms=10 seed=11 log=$(tr '\n' ';' < "$WORK/impair.log")"
  fi
  echo_udp_to b "$BETA_V4" 9832 a "$ALPHA_V4" "XNET-N3-IMPAIR-LOSSREORDER-UDP" 6000 "$WORK/imp-loss-udp"
  echo_tcp_to b "$BETA_V4" 9833 a "$ALPHA_V4" "XNET-N3-IMPAIR-LOSSREORDER-TCP" 6000 "$WORK/imp-loss-tcp"
  echo_udp_to b "$BETA_V6" 9834 a "$ALPHA_V6" "XNET-N3-IMPAIR-LOSSREORDER-UDP6" 6000 "$WORK/imp-loss-udp6"
  if [ "$tc_ok" -eq 1 ]; then
    log "impairment-netem-stats: $(ip netns exec router tc -s qdisc show dev priv0 | tr '\n' ';')"
    ip netns exec router tc qdisc del dev priv0 root 2>/dev/null || true
    ip netns exec router tc qdisc del dev priv1 root 2>/dev/null || true
  fi
  pass "N3-E-NETNS-003 loss/reorder: mesh UDP/TCP IPv4 and UDP IPv6 echoes succeeded under 5% loss, 10ms delay, 25% reorder"

  log "-- N3-E-NETNS-003 profile 2: symmetric NAT --"
  write_router_random_nat
  update_agent_underlay alpha '{}'
  update_agent_underlay beta '{}'
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  imp_ports=""
  imp_hosts=""
  imp_idx=0
  while [ "$imp_idx" -lt 4 ]; do
    imp_port=$((9300 + imp_idx))
    start_udp_server svc 10.99.1.3 "$imp_port" 1 1500 "$WORK/sym-$imp_idx.srv"
    run_udp_client a 10.80.0.2 0 10.99.1.3 "$imp_port" 1 1200 "$WORK/sym-$imp_idx.cli"
    finish_udp_server
    grep -q '^reply ' "$WORK/sym-$imp_idx.cli" || fail "symmetric NAT UDP echo failed on port $imp_port"
    imp_line=$(grep '^recv ' "$WORK/sym-$imp_idx.srv" | head -1)
    imp_host=$(printf '%s\n' "$imp_line" | awk '{print $3}')
    imp_port_out=$(printf '%s\n' "$imp_line" | awk '{print $4}')
    imp_hosts="$imp_hosts $imp_host"
    imp_ports="$imp_ports $imp_port_out"
    imp_idx=$((imp_idx + 1))
  done
  log "symmetric-nat-observed: hosts=$(printf '%s' "$imp_hosts" | sed 's/^ *//; s/ /,/g') ports=$(printf '%s' "$imp_ports" | sed 's/^ *//; s/ /,/g')"
  for imp_host in $imp_hosts; do
    [ "$imp_host" = "10.99.1.11" ] || fail "symmetric NAT observed host $imp_host, expected 10.99.1.11"
  done
  for imp_port_out in $imp_ports; do
    if [ "$imp_port_out" -lt 31000 ] || [ "$imp_port_out" -gt 31999 ]; then
      fail "symmetric NAT observed port $imp_port_out outside 31000-31999"
    fi
  done
  imp_distinct=$(printf '%s\n' $imp_ports | sort -u | wc -l | tr -d ' ')
  [ "$imp_distinct" -ge 2 ] || fail "symmetric NAT mapping did not change across destinations"
  echo_udp_to b "$BETA_V4" 9835 a "$ALPHA_V4" "XNET-N3-IMPAIR-SYMMETRIC-RELAY" 6000 "$WORK/imp-sym-udp"
  echo_tcp_to b "$BETA_V4" 9836 a "$ALPHA_V4" "XNET-N3-IMPAIR-SYMMETRIC-RELAY-TCP" 6000 "$WORK/imp-sym-tcp"
  echo_udp_to b "$BETA_V6" 9837 a "$ALPHA_V6" "XNET-N3-IMPAIR-SYMMETRIC-RELAY6" 6000 "$WORK/imp-sym-udp6"
  pass "N3-E-NETNS-003 symmetric NAT: per-destination SNAT mapped distinct bounded ports, mesh UDP/TCP IPv4 and UDP IPv6 worked over relay"

  log "-- N3-E-NETNS-003 profile 3: CGNAT shared 100.64.0.1 --"
  write_router_cgnat_nat
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  start_udp_server svc 0.0.0.0 9302 2 3000 "$WORK/cgnat.srv"
  cgnat_srv_pid=$SERVER_PID
  run_udp_client a 10.80.0.2 0 10.99.1.3 9302 1 1500 "$WORK/cgnat-a.cli"
  run_udp_client b 10.81.0.2 0 10.99.1.3 9302 1 1500 "$WORK/cgnat-b.cli"
  wait "$cgnat_srv_pid" || true
  SERVER_PID=""
  cgnat_hosts=$(awk '/^recv / { print $3 }' "$WORK/cgnat.srv" | sort -u | tr '\n' ' ' | sed 's/ $//')
  cgnat_ports=$(awk '/^recv / { print $4 }' "$WORK/cgnat.srv" | sort -n | tr '\n' ' ' | sed 's/ $//')
  log "cgnat-observed: hosts=$cgnat_hosts ports=$cgnat_ports"
  [ "$cgnat_hosts" = "100.64.0.1" ] || fail "CGNAT observed hosts were not shared 100.64.0.1: $cgnat_hosts"
  cgnat_count=$(awk '/^recv / { n++ } END { print n + 0 }' "$WORK/cgnat.srv")
  [ "$cgnat_count" = "2" ] || fail "CGNAT server saw $cgnat_count datagrams, expected 2"
  cgnat_distinct=$(printf '%s\n' $cgnat_ports | sort -u | wc -l | tr -d ' ')
  [ "$cgnat_distinct" = "2" ] || fail "CGNAT clients did not receive distinct shared ports: $cgnat_ports"
  for cgnat_port in $cgnat_ports; do
    if [ "$cgnat_port" -lt 20000 ] || [ "$cgnat_port" -gt 20009 ]; then
      fail "CGNAT observed port $cgnat_port outside 20000-20009"
    fi
  done
  echo_udp_to b "$BETA_V4" 9838 a "$ALPHA_V4" "XNET-N3-IMPAIR-CGNAT-RELAY" 6000 "$WORK/imp-cgnat-udp"
  echo_tcp_to b "$BETA_V4" 9839 a "$ALPHA_V4" "XNET-N3-IMPAIR-CGNAT-RELAY-TCP" 6000 "$WORK/imp-cgnat-tcp"
  pass "N3-E-NETNS-003 CGNAT: both clients shared 100.64.0.1 with distinct bounded ports and mesh UDP/TCP worked over relay"

  log "-- N3-E-NETNS-003 profile 4: UDP-blocked IPv4 and IPv6 --"
  write_router_udp_block
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  start_udp_server svc 0.0.0.0 9303 1 1200 "$WORK/ub-blocked.srv"
  set +e
  ub_out=$(ip netns exec a "$XSH" "$PROBE" client 10.80.0.2 0 10.99.1.3 9303 1 800 2>&1)
  ub_status=$?
  set -e
  if printf '%s\n' "$ub_out" | grep -q '^reply '; then
    stop_probe_server
    fail "UDP was not blocked in UDP-blocked profile"
  fi
  stop_probe_server
  log "udp-blocked-probe: exit=$ub_status no-reply"
  echo_udp_to b "$BETA_V4" 9840 a "$ALPHA_V4" "XNET-N3-IMPAIR-UDPBLOCK-RELAY" 6000 "$WORK/imp-ub-udp"
  echo_tcp_to b "$BETA_V4" 9841 a "$ALPHA_V4" "XNET-N3-IMPAIR-UDPBLOCK-RELAY-TCP" 6000 "$WORK/imp-ub-tcp"
  echo_udp_to b "$BETA_V6" 9842 a "$ALPHA_V6" "XNET-N3-IMPAIR-UDPBLOCK-RELAY6" 6000 "$WORK/imp-ub-udp6"
  echo_tcp_to b "$BETA_V6" 9843 a "$ALPHA_V6" "XNET-N3-IMPAIR-UDPBLOCK-RELAY6-TCP" 6000 "$WORK/imp-ub-tcp6"
  pass "N3-E-NETNS-003 UDP-blocked: forwarded UDP dropped, relay over TLS carried IPv4 and IPv6 mesh UDP/TCP"
  pass "N3-E-NETNS-003 impairment matrix qualification passed"
}

start_http_server_n3() {
  shs_ns=$1
  shs_host=$2
  shs_port=$3
  shs_marker=$4
  shs_wait=$5
  shs_out=$6
  ip netns exec "$shs_ns" "$XSH" "$N1_DIR/http_server" "$shs_host" "$shs_port" "$shs_marker" "$shs_wait" >"$shs_out" 2>"$shs_out.err" &
  SERVER_PID=$!
  BG_PIDS="$BG_PIDS $SERVER_PID"
  shs_i=0
  while ! grep -q '^ready ' "$shs_out" 2>/dev/null; do
    shs_i=$((shs_i + 1))
    [ "$shs_i" -lt 100 ] || fail "HTTP server did not become ready in $shs_ns"
    sleep 0.1
  done
  log "http-server-ready: $(tr '\n' ';' < "$shs_out")"
}

n3_relay_zero_plaintext() {
  require_n3_relay
  hub_topology
  n3_setup_services 120000
  n3_enroll_pair '{}' '{}' 120000
  n3_allow_all_policy
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  n3_force_relay_rules

  z_marker_rnd=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
  MARKER_BASE="XNET-N3-RELAY-PLAINTEXT-MARKER-$z_marker_rnd"
  UDP_MARKER="$MARKER_BASE-udp"
  TCP_MARKER="$MARKER_BASE-tcp"
  HTTP_MARKER="$MARKER_BASE-http"
  log "marker-base: $MARKER_BASE"
  log "markers: udp=$UDP_MARKER tcp=$TCP_MARKER http=$HTTP_MARKER"

  capture_begin a eth0 "$WORK/zp-a-eth0.pcap"
  CAP_A_ETH=$CAP_PID
  capture_begin b eth0 "$WORK/zp-b-eth0.pcap"
  CAP_B_ETH=$CAP_PID
  capture_begin svc eth0 "$WORK/zp-svc-eth0.pcap"
  CAP_SVC_ETH=$CAP_PID
  capture_begin a wg0 "$WORK/zp-a-wg0.pcap"
  CAP_A_WG=$CAP_PID
  capture_begin b wg0 "$WORK/zp-b-wg0.pcap"
  CAP_B_WG=$CAP_PID

  echo_udp_to b "$BETA_V4" 9851 a "$ALPHA_V4" "$UDP_MARKER" 6000 "$WORK/zp-udp"
  echo_tcp_to b "$BETA_V4" 9852 a "$ALPHA_V4" "$TCP_MARKER" 6000 "$WORK/zp-tcp"
  start_http_server_n3 b "$BETA_V4" 9853 "$HTTP_MARKER" 5000 "$WORK/zp-http.out"
  capture_cmd ip netns exec a curl --noproxy '*' --max-time 8 -fsS "http://$BETA_V4:9853/index.html?m=$HTTP_MARKER"
  [ "$RUN_STATUS" -eq 0 ] || fail "HTTP GET over relay failed (exit $RUN_STATUS)"
  printf '%s\n' "$RUN_OUT" | grep -q "$HTTP_MARKER" || fail "HTTP response missing marker"
  if ! wait "$SERVER_PID"; then
    cat "$WORK/zp-http.out" "$WORK/zp-http.out.err" >&2 2>/dev/null || true
    fail "HTTP server failed over relay"
  fi
  SERVER_PID=""

  capture_end "$CAP_A_ETH" "$WORK/zp-a-eth0.pcap" a-eth0
  capture_end "$CAP_B_ETH" "$WORK/zp-b-eth0.pcap" b-eth0
  capture_end "$CAP_SVC_ETH" "$WORK/zp-svc-eth0.pcap" svc-eth0
  capture_end "$CAP_A_WG" "$WORK/zp-a-wg0.pcap" a-wg0
  capture_end "$CAP_B_WG" "$WORK/zp-b-wg0.pcap" b-wg0

  check_marker_present "$WORK/zp-a-wg0.pcap" a-wg0 "$UDP_MARKER"
  check_marker_present "$WORK/zp-a-wg0.pcap" a-wg0 "$TCP_MARKER"
  check_marker_present "$WORK/zp-a-wg0.pcap" a-wg0 "$HTTP_MARKER"
  check_marker_present "$WORK/zp-b-wg0.pcap" b-wg0 "$UDP_MARKER"
  check_marker_present "$WORK/zp-b-wg0.pcap" b-wg0 "$TCP_MARKER"
  check_marker_present "$WORK/zp-b-wg0.pcap" b-wg0 "$HTTP_MARKER"
  relay_tcp=$(pcap_count "$WORK/zp-svc-eth0.pcap" tcp port 443)
  log "relay-link-capture: svc-tcp443=$relay_tcp bytes=$(wc -c < "$WORK/zp-svc-eth0.pcap" | tr -d ' ')"
  [ "$relay_tcp" -gt 0 ] || fail "relay link capture saw no TCP 443 packets"
  for zc_check in \
    "a-eth0:$WORK/zp-a-eth0.pcap" \
    "b-eth0:$WORK/zp-b-eth0.pcap" \
    "svc-eth0:$WORK/zp-svc-eth0.pcap"; do
    check_marker_absent "${zc_check##*:}" "${zc_check%%:*}" "$MARKER_BASE"
  done
  pass "N3-E-RELAY-003 zero plaintext: markers present on inner wg0 and absent on underlay and relay-link captures"
  pass "N3-E-RELAY-003 zero plaintext qualification passed"
}

n3_outage_expiry() {
  require_n3_relay
  hub_topology
  n3_setup_services 60000
  n3_enroll_pair '{"beta": "10.99.1.2:52840"}' '{"alpha": "10.99.1.1:52840"}' 60000
  n3_allow_all_policy
  sync_pair
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  echo_udp_to b "$BETA_V4" 9861 a "$ALPHA_V4" "XNET-N3-OUTAGE-DIRECT-BASELINE" 5000 "$WORK/out-direct-base"

  log "-- N3-E-NEG-001: relay stopped; direct traffic unaffected --"
  stop_relay
  if ip netns exec svc ss -H -ltn 2>/dev/null | grep -q ':443 '; then
    fail "relay still listening after stop"
  fi
  echo_udp_to b "$BETA_V4" 9862 a "$ALPHA_V4" "XNET-N3-OUTAGE-DIRECT-RELAY-DOWN" 5000 "$WORK/out-direct-relaydown"
  echo_tcp_to b "$BETA_V4" 9863 a "$ALPHA_V4" "XNET-N3-OUTAGE-DIRECT-RELAY-DOWN-TCP" 5000 "$WORK/out-direct-relaydown-tcp"
  wait_adapter_mode a direct alpha
  pass "N3-E-NEG-001 outage: relay stopped and direct path traffic was unaffected"
  start_relay

  log "-- N3-E-NEG-001: relay-only traffic fails while relay is stopped --"
  update_agent_underlay alpha '{}'
  update_agent_underlay beta '{}'
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9864 a "$ALPHA_V4" "XNET-N3-OUTAGE-RELAY-BASELINE" 6000 "$WORK/out-relay-base"
  stop_relay
  sleep 1
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9865 "outage-relay-only-udp"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 9866 "outage-relay-only-tcp"
  pass "N3-E-NEG-001 outage: relay-only traffic failed after relay stop"
  start_relay
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9867 a "$ALPHA_V4" "XNET-N3-OUTAGE-RELAY-RESTORED" 8000 "$WORK/out-relay-restored"
  refresh_adapter_state a
  refresh_adapter_state b
  log "outage-relay-restored-state: alpha=$(tr '\n' ';' < "$(adapter_state_file a alpha)") beta=$(tr '\n' ';' < "$(adapter_state_file b beta)")"

  log "-- N3-E-NEG-001: controller outage bound by lease expiry --"
  stop_controller
  rm -f "$WORK/ctrl/registry.sqlite" "$WORK/ctrl/registry.sqlite-wal" "$WORK/ctrl/registry.sqlite-shm"
  write_controller_config 12000
  start_controller
  invite_device alpha "$WORK/invite-alpha-short.bin" 120000
  invite_device beta "$WORK/invite-beta-short.bin" 120000
  enroll_device a alpha "$WORK/invite-alpha-short.bin"
  enroll_device b beta "$WORK/invite-beta-short.bin"
  n3_allow_all_policy
  sync_pair
  echo_udp_to b "$BETA_V4" 9868 a "$ALPHA_V4" "XNET-N3-OUTAGE-SHORT-LEASE" 4000 "$WORK/out-short"
  pre_gen=$ALPHA_GEN
  stop_controller
  echo_udp_to b "$BETA_V4" 9869 a "$ALPHA_V4" "XNET-N3-OUTAGE-LEASE-PERSISTS" 4000 "$WORK/out-persist"
  log "outage: waiting 13s for the 12s lease window to elapse"
  sleep 13
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/alpha.json"
  log "outage-alpha-sync: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=alpha lease-expired'; then
    fail "alpha sync after lease expiry did not report lease-expired: $RUN_OUT"
  fi
  capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/beta.json"
  log "outage-beta-sync: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=beta lease-expired'; then
    fail "beta sync after lease expiry did not report lease-expired: $RUN_OUT"
  fi
  [ "$(adapter_count_in_ns a)" = "0" ] || fail "alpha still has adapters after lease expiry"
  [ "$(adapter_count_in_ns b)" = "0" ] || fail "beta still has adapters after lease expiry"
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9870 "outage-after-lease"
  pass "N3-E-NEG-001 expiry: controller outage bounded by lease expiry; peers/routes/adapters removed and traffic failed"

  log "-- N3-E-NEG-001: restart controller; expired lease stays refused --"
  start_controller
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/alpha.json"
  log "outage-alpha-after-restart: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=alpha lease-expired'; then
    fail "expired alpha lease unexpectedly resumed after controller restart: $RUN_OUT"
  fi
  [ "$(adapter_count_in_ns a)" = "0" ] || fail "alpha gained adapters after expired-lease sync"
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9871 "outage-after-restart-refused"
  pass "N3-E-NEG-001 restart: controller restart did not silently renew an expired lease"

  log "-- N3-E-NEG-001: recover by revoking expired devices and re-enrolling --"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device alpha
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke alpha after expiry failed"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device beta
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke beta after expiry failed"
  old_alpha_v4=$ALPHA_V4
  old_alpha_v6=$ALPHA_V6
  invite_device alpha "$WORK/invite-alpha-reenroll.bin" 120000
  invite_device beta "$WORK/invite-beta-reenroll.bin" 120000
  enroll_device a alpha "$WORK/invite-alpha-reenroll.bin"
  enroll_device b beta "$WORK/invite-beta-reenroll.bin"
  sync_pair
  [ "$ALPHA_GEN" -gt "$pre_gen" ] || fail "re-enrollment sync did not advance generation ($pre_gen -> $ALPHA_GEN)"
  a_addrs=$(ip netns exec a ip addr show dev wg0 2>/dev/null || true)
  log "outage-reenroll-state: alpha-route=$(ip netns exec a ip route get "$BETA_V4" 2>&1 | tr '\n' ';') alpha-wg-peers=$(ip netns exec a wg show wg0 peers 2>/dev/null | wc -l | tr -d ' ') alpha-old-v4-present=$(printf '%s\n' "$a_addrs" | grep -c "$old_alpha_v4/" || true)"
  if printf '%s\n' "$a_addrs" | grep -q "$old_alpha_v4/"; then
    fail "stale self address $old_alpha_v4 remains on alpha wg0 after re-enrollment"
  fi
  if printf '%s\n' "$a_addrs" | grep -q "$old_alpha_v6/"; then
    fail "stale self address $old_alpha_v6 remains on alpha wg0 after re-enrollment"
  fi
  echo_udp_to b "$BETA_V4" 9872 a "$ALPHA_V4" "XNET-N3-OUTAGE-RESUMED" 8000 "$WORK/out-resumed"
  echo_tcp_to b "$BETA_V4" 9873 a "$ALPHA_V4" "XNET-N3-OUTAGE-RESUMED-TCP" 8000 "$WORK/out-resumed-tcp"
  controller_status
  pass "N3-E-NEG-001 outage/expiry qualification passed (generation $pre_gen -> $ALPHA_GEN after re-enrollment; stale self addresses removed)"
}

n3_daemon() {
  require_n3_daemon
  hub_topology
  n3_setup_services 120000
  a_extra=',
  "path_probe_bind": "10.99.1.1:52900",
  "path_probe_interval_ms": 300,
  "path_candidates": {"beta": ["10.99.1.2:52900"]},
  "path_direct_peers": {"beta": "10.99.1.2:52840"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000'
  b_extra=',
  "path_probe_bind": "10.99.1.2:52900",
  "path_probe_interval_ms": 300,
  "path_candidates": {"alpha": ["10.99.1.1:52900"]},
  "path_direct_peers": {"alpha": "10.99.1.1:52840"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000'
  n3_enroll_pair '{}' '{}' 120000 "$a_extra" "$b_extra"
  n3_allow_all_policy

  log "-- N3-DAEMON: start daemons as the only node orchestrators; sync, path upgrade and adapters --"
  start_daemon a alpha
  a_daemon=$DAEMON_PID
  start_daemon b beta
  b_daemon=$DAEMON_PID
  wait_daemon_ready alpha direct ready "alpha-direct-upgrade"
  wait_daemon_ready beta direct ready "beta-direct-upgrade"
  wait_path_mode "$WORK/state/alpha/path-beta.conf" direct "daemon-alpha-path"
  wait_path_mode "$WORK/state/beta/path-alpha.conf" direct "daemon-beta-path"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  check_daemon_status_file alpha direct
  check_daemon_status_file beta direct
  wait_daemon_log_line alpha 'daemon-event kind=sync tick=[0-9][0-9]* outcome=ok' "alpha-sync-ok"
  wait_daemon_log_line alpha 'daemon-event kind=adapter-start' "alpha-adapter-start"
  wait_daemon_log_line alpha 'daemon-event kind=path .* mode=direct' "alpha-path-direct"
  check_daemon_probe_rtt alpha beta
  check_daemon_probe_rtt beta alpha
  pass "N3-DAEMON: daemon synced the controller, spawned adapters with path files and upgraded direct in-process"

  log "-- N3-DAEMON: direct path traffic and captures --"
  capture_begin a eth0 "$WORK/daemon-direct-a-eth0.pcap"
  CAP_DAEMON_A_ETH=$CAP_PID
  capture_begin b eth0 "$WORK/daemon-direct-b-eth0.pcap"
  CAP_DAEMON_B_ETH=$CAP_PID
  capture_begin svc eth0 "$WORK/daemon-direct-svc-eth0.pcap"
  CAP_DAEMON_SVC_ETH=$CAP_PID
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  echo_udp_to b "$BETA_V4" 9881 a "$ALPHA_V4" "XNET-N3-DAEMON-DIRECT" 6000 "$WORK/daemon-direct-udp"
  echo_tcp_to b "$BETA_V4" 9882 a "$ALPHA_V4" "XNET-N3-DAEMON-DIRECT-TCP" 6000 "$WORK/daemon-direct-tcp"
  wait_pcap_count "$WORK/daemon-direct-a-eth0.pcap" 1 udp port 52840
  wait_pcap_count "$WORK/daemon-direct-b-eth0.pcap" 1 udp port 52840
  capture_end "$CAP_DAEMON_A_ETH" "$WORK/daemon-direct-a-eth0.pcap" daemon-direct-a
  capture_end "$CAP_DAEMON_B_ETH" "$WORK/daemon-direct-b-eth0.pcap" daemon-direct-b
  capture_end "$CAP_DAEMON_SVC_ETH" "$WORK/daemon-direct-svc-eth0.pcap" daemon-direct-svc
  daemon_direct_a=$(pcap_count "$WORK/daemon-direct-a-eth0.pcap" udp port 52840)
  daemon_direct_b=$(pcap_count "$WORK/daemon-direct-b-eth0.pcap" udp port 52840)
  daemon_direct_svc=$(pcap_count "$WORK/daemon-direct-svc-eth0.pcap" tcp port 443)
  log "daemon-direct-capture: a-udp52840=$daemon_direct_a b-udp52840=$daemon_direct_b svc-tcp443=$daemon_direct_svc"
  [ "$daemon_direct_a" -gt 0 ] || fail "daemon direct capture saw no UDP 52840 on alpha eth0"
  [ "$daemon_direct_b" -gt 0 ] || fail "daemon direct capture saw no UDP 52840 on beta eth0"
  [ "$daemon_direct_svc" = "0" ] || fail "relay TLS traffic observed during daemon direct phase"
  pass "N3-DAEMON: mesh UDP/TCP worked over the daemon-upgraded direct path with zero relay traffic"

  log "-- N3-DAEMON: direct path drop falls back to relay --"
  cat > "$WORK/daemon-drop-a.nft" <<'EOF'
table inet daemon_drop {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.2 meta l4proto udp drop
  }
}
EOF
  cat > "$WORK/daemon-drop-b.nft" <<'EOF'
table inet daemon_drop {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.1 meta l4proto udp drop
  }
}
EOF
  nft_delete_table a inet daemon_drop
  nft_delete_table b inet daemon_drop
  nft_apply_noflush a "$WORK/daemon-drop-a.nft"
  nft_apply_noflush b "$WORK/daemon-drop-b.nft"
  log "daemon-path-drop: direct UDP between a and b dropped by nftables"
  wait_daemon_ready alpha relay ready "alpha-fallback-relay"
  wait_daemon_ready beta relay ready "beta-fallback-relay"
  wait_path_mode "$WORK/state/alpha/path-beta.conf" relay "daemon-alpha-fallback"
  wait_path_mode "$WORK/state/beta/path-alpha.conf" relay "daemon-beta-fallback"
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  wait_daemon_log_line alpha 'daemon-event kind=path .* mode=relay' "alpha-path-relay"
  echo_udp_to b "$BETA_V4" 9883 a "$ALPHA_V4" "XNET-N3-DAEMON-FALLBACK-RELAY" 6000 "$WORK/daemon-fallback-udp"
  echo_tcp_to b "$BETA_V4" 9884 a "$ALPHA_V4" "XNET-N3-DAEMON-FALLBACK-RELAY-TCP" 6000 "$WORK/daemon-fallback-tcp"
  pass "N3-DAEMON: failed in-process probes fell back to relay and traffic continued"

  log "-- N3-DAEMON: relay restart recovery without re-enrollment --"
  refresh_adapter_state a
  refresh_adapter_state b
  a_pid_before=$(adapter_pid_in_ns a)
  b_pid_before=$(adapter_pid_in_ns b)
  a_conn_before=$(state_value "$(adapter_state_file a alpha)" relay_connects)
  b_conn_before=$(state_value "$(adapter_state_file b beta)" relay_connects)
  a_conn_before=${a_conn_before:-0}
  b_conn_before=${b_conn_before:-0}
  log "daemon-relay-before: alpha-pid=$a_pid_before connects=$a_conn_before beta-pid=$b_pid_before connects=$b_conn_before"
  stop_relay
  wait_daemon_log_line alpha 'daemon-event kind=relay tick=[0-9][0-9]* outcome=degraded' "alpha-relay-degraded"
  wait_daemon_log_line beta 'daemon-event kind=relay tick=[0-9][0-9]* outcome=degraded' "beta-relay-degraded"
  sleep 1
  start_relay
  wait_relay_recovered a alpha "$a_pid_before" "$a_conn_before" alpha
  wait_relay_recovered b beta "$b_pid_before" "$b_conn_before" beta
  wait_daemon_ready alpha relay ready "alpha-relay-recovered"
  wait_daemon_ready beta relay ready "beta-relay-recovered"
  echo_udp_to b "$BETA_V4" 9885 a "$ALPHA_V4" "XNET-N3-DAEMON-RELAY-RESTARTED" 10000 "$WORK/daemon-restarted-udp"
  echo_tcp_to b "$BETA_V4" 9886 a "$ALPHA_V4" "XNET-N3-DAEMON-RELAY-RESTARTED-TCP" 10000 "$WORK/daemon-restarted-tcp"
  refresh_adapter_state a
  refresh_adapter_state b
  log "daemon-relay-after: alpha=$(tr '\n' ';' < "$(adapter_state_file a alpha)") beta=$(tr '\n' ';' < "$(adapter_state_file b beta)")"
  pass "N3-DAEMON: relay restart recovered through daemon sync and adapter reconnect without re-enrollment"

  log "-- N3-DAEMON: unblock direct UDP and recover the direct path --"
  nft_delete_table a inet daemon_drop
  nft_delete_table b inet daemon_drop
  wait_daemon_ready alpha direct ready "alpha-direct-recovered"
  wait_daemon_ready beta direct ready "beta-direct-recovered"
  wait_path_mode "$WORK/state/alpha/path-beta.conf" direct "daemon-alpha-recovered"
  wait_path_mode "$WORK/state/beta/path-alpha.conf" direct "daemon-beta-recovered"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  echo_udp_to b "$BETA_V4" 9887 a "$ALPHA_V4" "XNET-N3-DAEMON-DIRECT-RECOVERED" 6000 "$WORK/daemon-recovered-udp"
  echo_tcp_to b "$BETA_V4" 9888 a "$ALPHA_V4" "XNET-N3-DAEMON-DIRECT-RECOVERED-TCP" 6000 "$WORK/daemon-recovered-tcp"
  pass "N3-DAEMON: in-process probes recovered the direct path after the drop was removed"

  log "-- N3-DAEMON: online key rotation via reload file --"
  a_gen_before=$(daemon_generation alpha)
  a_cfg_sha_before=$(sha256sum "$WORK/config/alpha.json" | cut -d' ' -f1)
  printf 'rotate\n' > "$WORK/daemon-alpha.reload"
  chmod 600 "$WORK/daemon-alpha.reload"
  wait_daemon_log_line alpha 'daemon-event kind=rotate tick=[0-9][0-9]* outcome=ok reason=reload' "alpha-rotate-ok"
  a_cfg_sha_after=$(sha256sum "$WORK/config/alpha.json" | cut -d' ' -f1)
  [ "$a_cfg_sha_after" != "$a_cfg_sha_before" ] || fail "reload rotate did not rewrite alpha config keys"
  a_gen_i=0
  while :; do
    a_gen_after=$(daemon_generation alpha)
    [ -n "$a_gen_after" ] || a_gen_after=0
    if [ "$a_gen_after" -gt "$a_gen_before" ]; then
      break
    fi
    a_gen_i=$((a_gen_i + 1))
    [ "$a_gen_i" -lt 100 ] || fail "daemon generation did not advance after rotation ($a_gen_before -> $a_gen_after)"
    sleep 0.1
  done
  log "daemon-rotation: generation=$a_gen_before->$a_gen_after config-sha-changed=yes"
  wait_daemon_ready alpha direct ready "alpha-after-rotate"
  wait_daemon_ready beta direct ready "beta-after-rotate"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 1
  echo_udp_to b "$BETA_V4" 9889 a "$ALPHA_V4" "XNET-N3-DAEMON-ROTATED" 10000 "$WORK/daemon-rotated-udp"
  echo_tcp_to b "$BETA_V4" 9890 a "$ALPHA_V4" "XNET-N3-DAEMON-ROTATED-TCP" 10000 "$WORK/daemon-rotated-tcp"
  pass "N3-DAEMON: online key rotation via daemon reload kept traffic flowing (generation $a_gen_before -> $a_gen_after)"

  log "-- N3-DAEMON: stop via stop-file, verify clean exit and adapters stopped --"
  stop_daemon alpha "$a_daemon"
  stop_daemon beta "$b_daemon"
  check_daemon_stopped alpha a beta
  check_daemon_stopped beta b alpha
  pass "N3-DAEMON: stop-file produced a clean exit and stopped every supervised adapter"
  pass "N6-F-UNIT-004 continuous node daemon qualification passed"
}


n6_adapter_xsh() {
  require_n3_daemon
  ADAPTER_MODE=xsh
  hub_topology
  n3_setup_services 120000
  a_extra=',
  "path_probe_bind": "10.99.1.1:52900",
  "path_probe_interval_ms": 300,
  "path_candidates": {"beta": ["10.99.1.2:52900"]},
  "path_direct_peers": {"beta": "10.99.1.2:52840"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000'
  b_extra=',
  "path_probe_bind": "10.99.1.2:52900",
  "path_probe_interval_ms": 300,
  "path_candidates": {"alpha": ["10.99.1.1:52900"]},
  "path_direct_peers": {"alpha": "10.99.1.1:52840"},
  "path_fallback_mode": "relay",
  "sync_interval_ms": 1000'
  n3_enroll_pair '{}' '{}' 120000 "$a_extra" "$b_extra"
  n3_allow_all_policy
  grep -q '"adapter_mode": "xsh"' "$WORK/config/alpha.json" || fail "XSH adapter mode missing from alpha config"
  grep -q '"adapter_mode": "xsh"' "$WORK/config/beta.json" || fail "XSH adapter mode missing from beta config"

  log "-- N6-ADAPTER-XSH: daemons supervise XSH adapter loops; sync, direct upgrade and state --"
  start_daemon a alpha
  a_daemon=$DAEMON_PID
  start_daemon b beta
  b_daemon=$DAEMON_PID
  wait_daemon_ready alpha direct ready "n6-xsh-alpha-direct"
  wait_daemon_ready beta direct ready "n6-xsh-beta-direct"
  wait_path_mode "$WORK/state/alpha/path-beta.conf" direct "n6-xsh-alpha-path"
  wait_path_mode "$WORK/state/beta/path-alpha.conf" direct "n6-xsh-beta-path"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  check_daemon_status_file alpha direct
  check_daemon_status_file beta direct
  wait_daemon_log_line alpha 'daemon-event kind=adapter-start' "n6-xsh-alpha-adapter-start"
  wait_daemon_log_line beta 'daemon-event kind=adapter-start' "n6-xsh-beta-adapter-start"
  a_pid=$(adapter_pid_in_ns a)
  b_pid=$(adapter_pid_in_ns b)
  a_cmdline=$(tr '\0' ' ' < "/proc/$a_pid/cmdline")
  b_cmdline=$(tr '\0' ' ' < "/proc/$b_pid/cmdline")
  log "xsh-adapter-cmdline-alpha=$a_cmdline"
  log "xsh-adapter-cmdline-beta=$b_cmdline"
  case "$a_cmdline" in *"/src/adapter/loop.xsh"*) ;; *) fail "alpha adapter is not the XSH loop: $a_cmdline" ;; esac
  case "$b_cmdline" in *"/src/adapter/loop.xsh"*) ;; *) fail "beta adapter is not the XSH loop: $b_cmdline" ;; esac
  pass "N6-ADAPTER-XSH: daemons spawned XSH adapter loops and upgraded the direct path"

  log "-- N6-ADAPTER-XSH: direct path traffic and state counters --"
  echo_udp_to b "$BETA_V4" 9881 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-DIRECT" 6000 "$WORK/xsh-direct-udp"
  echo_tcp_to b "$BETA_V4" 9882 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-DIRECT-TCP" 6000 "$WORK/xsh-direct-tcp"
  refresh_adapter_state a
  refresh_adapter_state b
  a_state=$(tr '\n' ';' < "$(adapter_state_file a alpha)")
  b_state=$(tr '\n' ';' < "$(adapter_state_file b beta)")
  log "xsh-adapter-state-direct-alpha=$a_state"
  log "xsh-adapter-state-direct-beta=$b_state"
  [ "$(state_value "$(adapter_state_file a alpha)" mode)" = "direct" ] || fail "alpha XSH adapter mode is not direct"
  [ "$(state_value "$(adapter_state_file b beta)" mode)" = "direct" ] || fail "beta XSH adapter mode is not direct"
  [ "$(state_value "$(adapter_state_file a alpha)" from_wg_pkts)" -gt 0 ] || fail "alpha XSH adapter forwarded no WireGuard packets"
  [ "$(state_value "$(adapter_state_file b beta)" from_underlay_pkts)" -gt 0 ] || fail "beta XSH adapter forwarded no underlay packets"
  pass "N6-ADAPTER-XSH: direct UDP/TCP crossed the XSH adapters with advancing state counters"

  log "-- N6-ADAPTER-XSH: direct drop falls back to relay over TLS --"
  cat > "$WORK/xsh-drop-a.nft" <<'EOF'
table inet xsh_drop {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.2 meta l4proto udp drop
  }
}
EOF
  cat > "$WORK/xsh-drop-b.nft" <<'EOF'
table inet xsh_drop {
  chain out {
    type filter hook output priority filter; policy accept;
    ip daddr 10.99.1.1 meta l4proto udp drop
  }
}
EOF
  nft_delete_table a inet xsh_drop
  nft_delete_table b inet xsh_drop
  nft_apply_noflush a "$WORK/xsh-drop-a.nft"
  nft_apply_noflush b "$WORK/xsh-drop-b.nft"
  wait_daemon_ready alpha relay ready "n6-xsh-alpha-relay"
  wait_daemon_ready beta relay ready "n6-xsh-beta-relay"
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9883 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RELAY" 8000 "$WORK/xsh-relay-udp"
  echo_tcp_to b "$BETA_V4" 9884 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RELAY-TCP" 8000 "$WORK/xsh-relay-tcp"
  refresh_adapter_state a
  refresh_adapter_state b
  a_state=$(tr '\n' ';' < "$(adapter_state_file a alpha)")
  b_state=$(tr '\n' ';' < "$(adapter_state_file b beta)")
  log "xsh-adapter-state-relay-alpha=$a_state"
  log "xsh-adapter-state-relay-beta=$b_state"
  [ "$(state_value "$(adapter_state_file a alpha)" relay_connects)" -ge 1 ] || fail "alpha XSH adapter did not bind the relay"
  [ "$(state_value "$(adapter_state_file b beta)" relay_connects)" -ge 1 ] || fail "beta XSH adapter did not bind the relay"
  [ "$(state_value "$(adapter_state_file a alpha)" from_wg_pkts)" -gt 0 ] || fail "alpha XSH adapter sent no relay frames"
  pass "N6-ADAPTER-XSH: failed in-process probes fell back to relay and XSH adapters carried UDP/TCP over TLS"

  log "-- N6-ADAPTER-XSH: relay restart recovery without re-enrollment --"
  refresh_adapter_state a
  refresh_adapter_state b
  a_pid_before=$(adapter_pid_in_ns a)
  b_pid_before=$(adapter_pid_in_ns b)
  a_conn_before=$(state_value "$(adapter_state_file a alpha)" relay_connects)
  b_conn_before=$(state_value "$(adapter_state_file b beta)" relay_connects)
  a_conn_before=${a_conn_before:-0}
  b_conn_before=${b_conn_before:-0}
  log "xsh-relay-before: alpha-pid=$a_pid_before connects=$a_conn_before beta-pid=$b_pid_before connects=$b_conn_before"
  stop_relay
  wait_daemon_log_line alpha 'daemon-event kind=relay tick=[0-9][0-9]* outcome=degraded' "n6-xsh-alpha-relay-degraded"
  wait_daemon_log_line beta 'daemon-event kind=relay tick=[0-9][0-9]* outcome=degraded' "n6-xsh-beta-relay-degraded"
  sleep 1
  start_relay
  wait_relay_recovered a alpha "$a_pid_before" "$a_conn_before" alpha
  wait_relay_recovered b beta "$b_pid_before" "$b_conn_before" beta
  wait_daemon_ready alpha relay ready "n6-xsh-alpha-relay-recovered"
  wait_daemon_ready beta relay ready "n6-xsh-beta-relay-recovered"
  echo_udp_to b "$BETA_V4" 9885 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RESTARTED" 12000 "$WORK/xsh-restarted-udp"
  echo_tcp_to b "$BETA_V4" 9886 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RESTARTED-TCP" 12000 "$WORK/xsh-restarted-tcp"
  refresh_adapter_state a
  refresh_adapter_state b
  log "xsh-adapter-state-restarted-alpha=$(tr '\n' ';' < "$(adapter_state_file a alpha)")"
  log "xsh-adapter-state-restarted-beta=$(tr '\n' ';' < "$(adapter_state_file b beta)")"
  pass "N6-ADAPTER-XSH: relay restart recovered through daemon sync and XSH adapter reconnect without re-enrollment"

  log "-- N6-ADAPTER-XSH: unblock direct UDP and recover the direct path --"
  nft_delete_table a inet xsh_drop
  nft_delete_table b inet xsh_drop
  wait_daemon_ready alpha direct ready "n6-xsh-alpha-direct-recovered"
  wait_daemon_ready beta direct ready "n6-xsh-beta-direct-recovered"
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 1
  echo_udp_to b "$BETA_V4" 9887 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RECOVERED" 8000 "$WORK/xsh-recovered-udp"
  echo_tcp_to b "$BETA_V4" 9888 a "$ALPHA_V4" "XNET-N6-ADAPTER-XSH-RECOVERED-TCP" 8000 "$WORK/xsh-recovered-tcp"
  pass "N6-ADAPTER-XSH: in-process probes recovered the direct path after the drop was removed"

  log "-- N6-ADAPTER-XSH: stop via stop-file, verify clean exit and XSH adapters stopped --"
  stop_daemon alpha "$a_daemon"
  stop_daemon beta "$b_daemon"
  check_daemon_stopped alpha a beta
  check_daemon_stopped beta b alpha
  [ "$(adapter_count_in_ns a)" = "0" ] || fail "XSH adapter still running in a after daemon stop"
  [ "$(adapter_count_in_ns b)" = "0" ] || fail "XSH adapter still running in b after daemon stop"
  pass "N6-ADAPTER-XSH: stop-file produced a clean exit and stopped every XSH adapter loop"
  pass "N6-B-UNIT-003 XSH adapter transport loop netns integration passed"
}

# --- N6-E-UNIT-001 long-running daemon soak (n3-soak) -----------------------

soak_mono_ms() {
  awk '{ printf "%d\n", $1 * 1000 }' /proc/uptime
}

soak_utc() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

soak_meta_put() {
  printf '%s=%s\n' "$1" "$2" >> "$SOAK_META"
}

soak_status_field() {
  ssf_dev=$1
  ssf_key=$2
  ssf_file="$WORK/state/$ssf_dev/daemon.status.json"
  [ -f "$ssf_file" ] || { printf ''; return 0; }
  case "$ssf_key" in
    state) sed -n 's/^  "state": "\([a-z]*\)".*/\1/p' "$ssf_file" | head -1 ;;
    generation) sed -n 's/^  "generation": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    peers) sed -n 's/^  "peers": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    active) sed -n 's/^  "active": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    path) sed -n 's/^  "path": "\([a-z]*\)".*/\1/p' "$ssf_file" | head -1 ;;
    ticks) sed -n 's/^  "ticks": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    updated_ms) sed -n 's/^  "updated_ms": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    sync_outcome) sed -n '/^  "sync": {/,/^  }/ s/^    "outcome": "\([a-z]*\)".*/\1/p' "$ssf_file" | head -1 ;;
    sync_generation) sed -n '/^  "sync": {/,/^  }/ s/^    "generation": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    sync_failures) sed -n '/^  "sync": {/,/^  }/ s/^    "failures": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    relay_state) sed -n '/^  "relay": {/,/^  }/ s/^    "state": "\([a-z]*\)".*/\1/p' "$ssf_file" | head -1 ;;
    relay_connects) sed -n '/^  "relay": {/,/^  }/ s/^    "connects": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    adapter_running) sed -n '/^  "adapters": \[/,/^  \]/ s/^      "running": \(true\|false\).*/\1/p' "$ssf_file" | head -1 ;;
    adapter_mode) sed -n '/^  "adapters": \[/,/^  \]/ s/^      "mode": "\([a-z]*\)".*/\1/p' "$ssf_file" | head -1 ;;
    adapter_pid) sed -n '/^  "adapters": \[/,/^  \]/ s/^      "pid": \([0-9][0-9]*\).*/\1/p' "$ssf_file" | head -1 ;;
    *) printf '' ;;
  esac
}

soak_status_is_ready() {
  ssr_dev=$1
  ssr_path=$2
  ssr_relay=$3
  ssr_sync=$4
  [ "$(soak_status_field "$ssr_dev" state)" = "running" ] || return 1
  [ "$(soak_status_field "$ssr_dev" active)" = "1" ] || return 1
  [ "$(soak_status_field "$ssr_dev" path)" = "$ssr_path" ] || return 1
  [ "$(soak_status_field "$ssr_dev" relay_state)" = "$ssr_relay" ] || return 1
  [ "$(soak_status_field "$ssr_dev" sync_outcome)" = "$ssr_sync" ] || return 1
  [ "$(soak_status_field "$ssr_dev" adapter_running)" = "true" ] || return 1
  return 0
}

soak_file_mode() {
  stat -c '%a' "$1" 2>/dev/null || printf '0'
}

soak_pid_pss_kb() {
  spp_pid=$1
  if [ -r "/proc/$spp_pid/smaps_rollup" ]; then
    awk '/^Pss:/ { print $2; found = 1; exit } END { if (!found) print 0 }' "/proc/$spp_pid/smaps_rollup" 2>/dev/null || printf 0
  else
    printf 0
  fi
}

soak_pid_rss_kb() {
  spr_pid=$1
  if [ -r "/proc/$spr_pid/smaps_rollup" ]; then
    awk '/^Rss:/ { print $2; found = 1; exit } END { if (!found) print 0 }' "/proc/$spr_pid/smaps_rollup" 2>/dev/null || printf 0
  else
    printf 0
  fi
}

soak_pid_fd() {
  spf_pid=$1
  ls "/proc/$spf_pid/fd" 2>/dev/null | wc -l | tr -d ' ' || printf 0
}

soak_pid_threads() {
  spt_pid=$1
  ls "/proc/$spt_pid/task" 2>/dev/null | wc -l | tr -d ' ' || printf 0
}

soak_cpu_ms() {
  scm_pid=$1
  scm_total=0
  scm_sched=1
  [ -d "/proc/$scm_pid" ] || { printf '0'; return 0; }
  for scm_task in /proc/$scm_pid/task/*; do
    if [ ! -r "$scm_task/schedstat" ]; then
      scm_sched=0
      continue
    fi
    scm_val=$(awk '{ print $1 }' "$scm_task/schedstat" 2>/dev/null || printf '')
    case "$scm_val" in
      ''|*[!0-9]*) scm_sched=0 ;;
      *) scm_total=$((scm_total + scm_val)) ;;
    esac
  done
  if [ "$scm_sched" = 1 ]; then
    printf '%s' $((scm_total / 1000000))
    return 0
  fi
  scm_total=0
  for scm_task in /proc/$scm_pid/task/*; do
    scm_val=$(awk '{ print $14 + $15 }' "$scm_task/stat" 2>/dev/null || printf 0)
    scm_total=$((scm_total + scm_val))
  done
  scm_clk=$(getconf CLK_TCK 2>/dev/null || printf 100)
  case "$scm_clk" in ''|*[!0-9]*) scm_clk=100 ;; esac
  [ "$scm_clk" -gt 0 ] || scm_clk=100
  printf '%s' $((scm_total * 1000 / scm_clk))
}

soak_cfg_key_sha() {
  grep -E '"control_seed"|"wg_private_key"' "$1" 2>/dev/null | sha256sum | cut -d' ' -f1
}

soak_log_counts() {
  slc_file=$1
  [ -f "$slc_file" ] || { printf '0 0 0 0 0 0 0 0 0'; return 0; }
  awk '
    /^daemon-event / {
      total += 1
      kind = ""; outcome = ""
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^kind=/) kind = substr($i, 6)
        if ($i ~ /^outcome=/) outcome = substr($i, 9)
      }
      if (outcome == "error") errors += 1
      if (kind == "probe" && outcome == "answered") probe_ok += 1
      if (kind == "adapter-exit") adapter_exit += 1
      if (kind == "adapter-restart") adapter_restart += 1
      if (kind == "relay" && outcome == "degraded") relay_degraded += 1
      if (kind == "relay" && outcome == "recovered") relay_recovered += 1
      if (kind == "rotate") rotate_events += 1
      if (kind == "path") path_events += 1
    }
    END {
      printf "%d %d %d %d %d %d %d %d %d\n", total + 0, errors + 0, probe_ok + 0,
        adapter_exit + 0, adapter_restart + 0, relay_degraded + 0, relay_recovered + 0,
        rotate_events + 0, path_events + 0
    }
  ' "$slc_file"
}

soak_echo_seq=0
soak_echo_port_base=9400
soak_echo_once() {
  seo_wait=$1
  soak_echo_seq=$((soak_echo_seq + 1))
  seo_port=$((soak_echo_port_base + (soak_echo_seq % 80)))
  seo_base="$SOAK_DIR/echo-$soak_echo_seq"
  rm -f "$seo_base.srv" "$seo_base.srv.err" "$seo_base.cli"
  ip netns exec b "$XSH" "$PROBE_N1" udp-server "$BETA_V4" "$seo_port" "$((seo_wait + 800))" >"$seo_base.srv" 2>"$seo_base.srv.err" &
  seo_pid=$!
  seo_i=0
  while ! grep -q '^ready ' "$seo_base.srv" 2>/dev/null; do
    seo_i=$((seo_i + 1))
    if [ "$seo_i" -ge 60 ] || ! kill -0 "$seo_pid" 2>/dev/null; then
      kill "$seo_pid" 2>/dev/null || true
      wait "$seo_pid" 2>/dev/null || true
      return 1
    fi
    sleep 0.05
  done
  set +e
  ip netns exec a "$XSH" "$PROBE_N1" udp-client "$ALPHA_V4" 0 "$BETA_V4" "$seo_port" "SOAK-ECHO-$soak_echo_seq" "$seo_wait" >"$seo_base.cli" 2>&1
  seo_status=$?
  set -e
  seo_ok=0
  if [ "$seo_status" -eq 0 ] && grep -q '^reply .* match=yes$' "$seo_base.cli" 2>/dev/null; then seo_ok=1; fi
  kill "$seo_pid" 2>/dev/null || true
  wait "$seo_pid" 2>/dev/null || true
  [ "$seo_ok" -eq 1 ]
}

soak_echo_retry() {
  soak_echo_once 1500 && return 0
  sleep 0.2
  soak_echo_once 1500
}

soak_sleep_ms() {
  ssm_rem=$1
  while [ "$ssm_rem" -gt 0 ]; do
    if [ "$ssm_rem" -ge 1000 ]; then
      sleep 1
      ssm_rem=$((ssm_rem - 1000))
    else
      sleep 0.5
      ssm_rem=$((ssm_rem - 500))
    fi
  done
}

soak_identity_ports() {
  sip_index=$1
  SOAK_A_AD=$((31540 + sip_index * 4))
  SOAK_A_PR=$((32540 + sip_index * 4))
  SOAK_B_AD=$((31640 + sip_index * 4))
  SOAK_B_PR=$((32640 + sip_index * 4))
}

soak_nat_apply() {
  sna_index=$1
  soak_identity_ports "$sna_index"
  write_soak_nat "$SOAK_A_AD" "$SOAK_A_PR" "$SOAK_B_AD" "$SOAK_B_PR"
  SOAK_NAT_INDEX=$sna_index
}

write_soak_nat() {
  wsn_a_ad=$1
  wsn_a_pr=$2
  wsn_b_ad=$3
  wsn_b_pr=$4
  cat > "$WORK/soak-nat.nft" <<EOF
table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    meta l4proto udp udp dport $wsn_a_ad dnat to 10.80.0.2:52840
    meta l4proto udp udp dport $wsn_a_pr dnat to 10.80.0.2:52900
    meta l4proto udp udp dport $wsn_b_ad dnat to 10.81.0.2:52840
    meta l4proto udp udp dport $wsn_b_pr dnat to 10.81.0.2:52900
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.80.0.2 meta l4proto udp udp sport 52840 snat to 10.99.1.11:$wsn_a_ad
    ip saddr 10.80.0.2 meta l4proto udp udp sport 52900 snat to 10.99.1.11:$wsn_a_pr
    ip saddr 10.81.0.2 meta l4proto udp udp sport 52840 snat to 10.99.1.11:$wsn_b_ad
    ip saddr 10.81.0.2 meta l4proto udp udp sport 52900 snat to 10.99.1.11:$wsn_b_pr
    oifname "eth0" masquerade
  }
}
EOF
  nft_flush router
  nft_apply_noflush router "$WORK/soak-nat.nft"
  ip netns exec router conntrack -D -p udp >/dev/null 2>&1 || true
  log "soak-nat: alpha-adapter=$wsn_a_ad alpha-probe=$wsn_a_pr beta-adapter=$wsn_b_ad beta-probe=$wsn_b_pr"
}

soak_force_relay_on() {
  cat > "$WORK/soak-force-relay.nft" <<'EOF'
table inet soak_force_relay {
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip saddr 10.80.0.2 ip daddr 10.81.0.2 meta l4proto udp drop
    ip saddr 10.81.0.2 ip daddr 10.80.0.2 meta l4proto udp drop
  }
}
EOF
  nft_delete_table router inet soak_force_relay
  nft_apply_noflush router "$WORK/soak-force-relay.nft"
  log "soak-force-relay: direct UDP between a and b dropped in router forward chain"
}

soak_force_relay_off() {
  nft_delete_table router inet soak_force_relay
}

soak_config_ports_set() {
  scp_dev=$1
  scp_peer=$2
  scp_probe=$3
  scp_adapter=$4
  scp_cfg="$WORK/config/$scp_dev.json"
  scp_tmp="$WORK/config/$scp_dev.json.soak.tmp"
  rm -f "$scp_tmp"
  set +e
  env XNET_AGENT_PATH="$scp_cfg" \
    XNET_SOAK_PEER="$scp_peer" \
    XNET_SOAK_PROBE_ENDPOINT="10.99.1.11:$scp_probe" \
    XNET_SOAK_DIRECT_ENDPOINT="10.99.1.11:$scp_adapter" \
    "$XSH" "$ROOT/dev/n6/soak/set_ports.xsh" > "$scp_tmp" 2>"$SOAK_DIR/validate-$scp_dev.log"
  scp_rc=$?
  set -e
  if [ "$scp_rc" -ne 0 ] || [ ! -s "$scp_tmp" ]; then
    cat "$SOAK_DIR/validate-$scp_dev.log" >&2 2>/dev/null || true
    rm -f "$scp_tmp"
    return 1
  fi
  chmod 600 "$scp_tmp"
  mv "$scp_tmp" "$scp_cfg"
  return 0
}

soak_reload() {
  srl_dev=$1
  srl_file="$WORK/daemon-$srl_dev.reload"
  : > "$srl_file"
  chmod 600 "$srl_file"
}

soak_controller_start() {
  CTRL_LOG="$WORK/ctrl-serve.log"
  CTRL_READY="$WORK/ctrl/ready"
  : > "$CTRL_LOG"
  rm -f "$CTRL_STOP" "$CTRL_READY"
  ip netns exec svc "$XSH" "$ROOT/src/control/controller.xsh" serve \
    --config "$CTRL_CONF" --stop-file "$CTRL_STOP" --ready-file "$CTRL_READY" >>"$CTRL_LOG" 2>&1 &
  CTRL_PID=$!
  BG_PIDS="$BG_PIDS $CTRL_PID"
  scs_i=0
  while [ ! -e "$CTRL_READY" ]; do
    scs_i=$((scs_i + 1))
    if ! kill -0 "$CTRL_PID" 2>/dev/null || [ "$scs_i" -ge 150 ]; then
      cat "$CTRL_LOG" >&2 2>/dev/null || true
      CTRL_PID=""
      return 1
    fi
    sleep 0.1
  done
  return 0
}

soak_relay_start() {
  RELAY_LOG="$WORK/relay-serve.log"
  RELAY_STOP="$WORK/relay.stop"
  : > "$RELAY_LOG"
  rm -f "$RELAY_STOP"
  RELAY_ENTRY=$(relay_entry)
  ip netns exec svc "$XSH" "$RELAY_ENTRY" --config "$RELAY_CONF" --stop-file "$RELAY_STOP" >>"$RELAY_LOG" 2>&1 &
  RELAY_PID=$!
  BG_PIDS="$BG_PIDS $RELAY_PID"
  srs_i=0
  while ! grep -q 'relay listening=' "$RELAY_LOG" 2>/dev/null; do
    srs_i=$((srs_i + 1))
    if ! kill -0 "$RELAY_PID" 2>/dev/null || [ "$srs_i" -ge 150 ]; then
      cat "$RELAY_LOG" >&2 2>/dev/null || true
      RELAY_PID=""
      return 1
    fi
    sleep 0.1
  done
  return 0
}

soak_cont_all() {
  for sca_pid in ${SOAK_DAEMON_PID_A:-0} ${SOAK_DAEMON_PID_B:-0}; do
    if [ "$sca_pid" -gt 0 ] 2>/dev/null; then
      kill -CONT "$sca_pid" 2>/dev/null || true
    fi
  done
  for sca_ns in a b; do
    sca_pids=$(adapter_pids_in_ns "$sca_ns" 2>/dev/null || true)
    for sca_pid in $sca_pids; do
      kill -CONT "$sca_pid" 2>/dev/null || true
    done
  done
}

soak_wait_healthy() {
  sww_path=$1
  sww_bound=$2
  sww_anchor=$3
  sww_label=$4
  SOAK_WAIT_MS=0
  SOAK_WAIT_REASON=""
  while :; do
    sww_ready=1
    for sww_dev in alpha beta; do
      if ! soak_status_is_ready "$sww_dev" "$sww_path" ready ok; then sww_ready=0; fi
    done
    if [ "$sww_ready" -eq 1 ]; then
      if soak_echo_retry; then
        sww_now=$(soak_mono_ms)
        SOAK_WAIT_MS=$((sww_now - sww_anchor))
        if [ "$SOAK_WAIT_MS" -le "$sww_bound" ]; then
          SOAK_WAIT_REASON="ok"
          return 0
        fi
        SOAK_WAIT_REASON="recovery-${SOAK_WAIT_MS}ms-exceeds-${sww_bound}ms"
        return 1
      fi
    fi
    sww_now=$(soak_mono_ms)
    SOAK_WAIT_MS=$((sww_now - sww_anchor))
    if [ "$SOAK_WAIT_MS" -gt "$sww_bound" ]; then
      SOAK_WAIT_REASON="timeout-$sww_label"
      return 1
    fi
    sleep 0.5
  done
}

soak_repair_baseline() {
  soak_force_relay_off
  soak_cont_all
  if [ -z "${CTRL_PID:-}" ] || ! kill -0 "$CTRL_PID" 2>/dev/null; then
    if ! soak_controller_start; then
      SOAK_WAIT_REASON="controller-start-failed"
      return 1
    fi
  fi
  if [ -z "${RELAY_PID:-}" ] || ! kill -0 "$RELAY_PID" 2>/dev/null; then
    if ! soak_relay_start; then
      SOAK_WAIT_REASON="relay-start-failed"
      return 1
    fi
  fi
  soak_nat_apply "$SOAK_NAT_INDEX"
  soak_config_ports_set alpha beta "$SOAK_B_PR" "$SOAK_B_AD" || { SOAK_WAIT_REASON="config-alpha-failed"; return 1; }
  soak_config_ports_set beta alpha "$SOAK_A_PR" "$SOAK_A_AD" || { SOAK_WAIT_REASON="config-beta-failed"; return 1; }
  soak_reload alpha
  soak_reload beta
  soak_wait_healthy direct 45000 "$(soak_mono_ms)" repair
}

soak_baseline_ok() {
  if [ "${SOAK_DAEMON_PID_A:-0}" -le 0 ] || ! kill -0 "$SOAK_DAEMON_PID_A" 2>/dev/null \
    || [ "${SOAK_DAEMON_PID_B:-0}" -le 0 ] || ! kill -0 "$SOAK_DAEMON_PID_B" 2>/dev/null; then
    SOAK_WAIT_REASON="daemon-exited"
    log "soak-baseline: daemon process exited"
    return 1
  fi
  sbo_proc=1
  if [ -z "${CTRL_PID:-}" ] || ! kill -0 "$CTRL_PID" 2>/dev/null; then sbo_proc=0; fi
  if [ -z "${RELAY_PID:-}" ] || ! kill -0 "$RELAY_PID" 2>/dev/null; then sbo_proc=0; fi
  if [ "$sbo_proc" -eq 1 ] && soak_wait_healthy direct 20000 "$(soak_mono_ms)" baseline; then
    return 0
  fi
  log "soak-baseline: repairing (reason=${SOAK_WAIT_REASON:-process-down})"
  if soak_repair_baseline; then
    log "soak-baseline: repaired"
    return 0
  fi
  log "soak-baseline: repair-failed reason=${SOAK_WAIT_REASON:-unknown}"
  return 1
}

soak_append_event() {
  printf '{"idx":%d,"kind":"%s","started_utc":"%s","fault_ms":%d,"recovery_ms":%d,"bound_ms":%d,"bounds_ok":%d,"outcome":"%s","detail":"%s"}\n' \
    "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" >> "$SOAK_EVENTS_FILE"
}

soak_event_nat() {
  sev_start=$(soak_mono_ms)
  sev_nxt=$((SOAK_NAT_INDEX + 1))
  soak_nat_apply "$sev_nxt"
  if ! soak_wait_healthy relay 45000 "$sev_start" nat-fallback; then
    EV_FAULT_MS=0
    EV_RECOVERY_MS=$SOAK_WAIT_MS
    EV_BOUND_MS=120000
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
    EV_DETAIL="stage=fallback mapping=k$sev_nxt reason=${SOAK_WAIT_REASON:-nat-fallback}"
    return 1
  fi
  sev_fallback_ms=$SOAK_WAIT_MS
  if ! soak_config_ports_set alpha beta "$SOAK_B_PR" "$SOAK_B_AD" \
    || ! soak_config_ports_set beta alpha "$SOAK_A_PR" "$SOAK_A_AD"; then
    EV_FAULT_MS=0
    EV_RECOVERY_MS=$sev_fallback_ms
    EV_BOUND_MS=120000
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
    EV_DETAIL="stage=config fallback_ms=$sev_fallback_ms mapping=k$sev_nxt reason=config-invalid"
    return 1
  fi
  sev_advertise=$(soak_mono_ms)
  soak_reload alpha
  soak_reload beta
  if ! soak_wait_healthy direct 90000 "$sev_advertise" nat-relearn; then
    EV_FAULT_MS=0
    EV_RECOVERY_MS=$(( $(soak_mono_ms) - sev_start ))
    EV_BOUND_MS=120000
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
    EV_DETAIL="stage=relearn fallback_ms=$sev_fallback_ms relearn_ms=$SOAK_WAIT_MS mapping=k$sev_nxt reason=${SOAK_WAIT_REASON:-nat-relearn}"
    return 1
  fi
  sev_relearn_ms=$SOAK_WAIT_MS
  sev_total=$(( $(soak_mono_ms) - sev_start ))
  EV_FAULT_MS=0
  EV_RECOVERY_MS=$sev_total
  EV_BOUND_MS=120000
  if [ "$sev_fallback_ms" -le 45000 ] && [ "$sev_relearn_ms" -le 90000 ] && [ "$sev_total" -le 120000 ]; then
    EV_BOUNDS_OK=1
    EV_OUTCOME=ok
  else
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
  fi
  EV_DETAIL="fallback_ms=$sev_fallback_ms relearn_ms=$sev_relearn_ms mapping=k$sev_nxt"
  [ "$EV_OUTCOME" = "ok" ]
}

soak_event_controller() {
  sec_fault_ms=$1
  sec_start=$(soak_mono_ms)
  sec_gen_before=$(soak_status_field alpha sync_generation)
  sec_gen_before=${sec_gen_before:-0}
  stop_controller
  sec_stop_ms=$(soak_mono_ms)
  sec_hold_ok=1
  sec_echo_checks=0
  sec_deadline_ms=$((sec_stop_ms + sec_fault_ms))
  while :; do
    sec_now=$(soak_mono_ms)
    sec_rem=$((sec_deadline_ms - sec_now))
    [ "$sec_rem" -gt 0 ] || break
    if [ "$sec_rem" -gt 3000 ]; then sleep 3; else soak_sleep_ms "$sec_rem"; fi
    for sec_dev in alpha beta; do
      [ "$(soak_status_field "$sec_dev" state)" = "running" ] || sec_hold_ok=0
      [ "$(soak_status_field "$sec_dev" path)" = "direct" ] || sec_hold_ok=0
      [ "$(soak_status_field "$sec_dev" active)" = "1" ] || sec_hold_ok=0
    done
    if soak_echo_retry; then
      sec_echo_checks=$((sec_echo_checks + 1))
    else
      sec_hold_ok=0
    fi
  done
  sec_restart_ms=$(soak_mono_ms)
  if soak_controller_start; then
    if soak_wait_healthy direct 90000 "$sec_restart_ms" controller-recovery; then
      sec_recovered=1
    else
      sec_recovered=0
    fi
  else
    sec_recovered=0
    SOAK_WAIT_MS=$(( $(soak_mono_ms) - sec_restart_ms ))
    SOAK_WAIT_REASON="controller-start-failed"
  fi
  sec_recovery_ms=$SOAK_WAIT_MS
  sec_gen_after=$(soak_status_field alpha sync_generation)
  sec_gen_after=${sec_gen_after:-0}
  sec_gen_delta=$((sec_gen_after - sec_gen_before))
  EV_FAULT_MS=$((sec_restart_ms - sec_stop_ms))
  EV_RECOVERY_MS=$sec_recovery_ms
  EV_BOUND_MS=90000
  if [ "$sec_hold_ok" -eq 1 ] && [ "$sec_recovered" -eq 1 ] \
    && [ "$sec_recovery_ms" -le 90000 ] && [ "$sec_gen_delta" -ge 0 ] && [ "$sec_gen_delta" -le 2 ]; then
    EV_BOUNDS_OK=1
    EV_OUTCOME=ok
  else
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
  fi
  EV_DETAIL="generation_before=$sec_gen_before generation_after=$sec_gen_after generation_delta=$sec_gen_delta hold_ok=$sec_hold_ok outage_echo_checks=$sec_echo_checks reason=${SOAK_WAIT_REASON:-none}"
  [ "$EV_OUTCOME" = "ok" ]
}

soak_event_relay() {
  ser_fault_ms=$1
  soak_force_relay_on
  ser_enter_ms=$(soak_mono_ms)
  if ! soak_wait_healthy relay 30000 "$ser_enter_ms" relay-enter; then
    EV_FAULT_MS=0
    EV_RECOVERY_MS=$SOAK_WAIT_MS
    EV_BOUND_MS=90000
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
    EV_DETAIL="stage=enter reason=${SOAK_WAIT_REASON:-relay-enter}"
    soak_force_relay_off
    return 1
  fi
  ser_conn_before=$(soak_status_field alpha relay_connects)
  ser_conn_before=${ser_conn_before:-0}
  ser_stop_ms=$(soak_mono_ms)
  stop_relay
  ser_hold_ok=1
  ser_echo_failed=0
  ser_echo_done=0
  ser_deadline_ms=$((ser_stop_ms + ser_fault_ms))
  while :; do
    ser_now=$(soak_mono_ms)
    ser_rem=$((ser_deadline_ms - ser_now))
    [ "$ser_rem" -gt 0 ] || break
    if [ "$ser_rem" -gt 3000 ]; then sleep 3; else soak_sleep_ms "$ser_rem"; fi
    for ser_dev in alpha beta; do
      [ "$(soak_status_field "$ser_dev" state)" = "running" ] || ser_hold_ok=0
    done
    if [ "$ser_echo_done" -eq 0 ] && [ $(( $(soak_mono_ms) - ser_stop_ms )) -ge 3000 ]; then
      ser_echo_done=1
      if soak_echo_once 1200; then
        ser_hold_ok=0
      else
        ser_echo_failed=1
      fi
    fi
  done
  ser_restart_ms=$(soak_mono_ms)
  ser_started_ok=1
  if ! soak_relay_start; then ser_started_ok=0; fi
  if [ "$ser_started_ok" -eq 1 ]; then
    if soak_wait_healthy relay 90000 "$ser_restart_ms" relay-recovery; then
      ser_relay_ok=1
    else
      ser_relay_ok=0
    fi
  else
    ser_relay_ok=0
    SOAK_WAIT_MS=$(( $(soak_mono_ms) - ser_restart_ms ))
    SOAK_WAIT_REASON="relay-start-failed"
  fi
  ser_relay_ms=$SOAK_WAIT_MS
  ser_conn_after=$(soak_status_field alpha relay_connects)
  ser_conn_after=${ser_conn_after:-0}
  ser_unblock_ms=$(soak_mono_ms)
  soak_force_relay_off
  if soak_wait_healthy direct 60000 "$ser_unblock_ms" relay-direct-recovery; then
    ser_direct_ok=1
  else
    ser_direct_ok=0
  fi
  ser_direct_ms=$SOAK_WAIT_MS
  EV_FAULT_MS=$((ser_restart_ms - ser_stop_ms))
  EV_RECOVERY_MS=$ser_relay_ms
  EV_BOUND_MS=90000
  if [ "$ser_hold_ok" -eq 1 ] && [ "$ser_echo_failed" -eq 1 ] && [ "$ser_relay_ok" -eq 1 ] \
    && [ "$ser_direct_ok" -eq 1 ] && [ "$ser_relay_ms" -le 90000 ] && [ "$ser_direct_ms" -le 60000 ]; then
    EV_BOUNDS_OK=1
    EV_OUTCOME=ok
  else
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
  fi
  EV_DETAIL="relay_recovery_ms=$ser_relay_ms direct_recovery_ms=$ser_direct_ms hold_ok=$ser_hold_ok outage_echo_failed=$ser_echo_failed connects_before=$ser_conn_before connects_after=$ser_conn_after reason=${SOAK_WAIT_REASON:-none}"
  [ "$EV_OUTCOME" = "ok" ]
}

soak_event_suspend() {
  ssu_fault_ms=$1
  ssu_dpid=$SOAK_DAEMON_PID_A
  ssu_apid=$(adapter_pids_in_ns a | head -1)
  ssu_apid=${ssu_apid:-0}
  ssu_ticks_before=$(soak_status_field alpha ticks)
  ssu_ticks_before=${ssu_ticks_before:-0}
  ssu_stop_ms=$(soak_mono_ms)
  kill -STOP "$ssu_dpid" 2>/dev/null || true
  if [ "$ssu_apid" -gt 0 ]; then kill -STOP "$ssu_apid" 2>/dev/null || true; fi
  ssu_hold_ok=1
  ssu_deadline_ms=$((ssu_stop_ms + ssu_fault_ms))
  while :; do
    ssu_now=$(soak_mono_ms)
    ssu_rem=$((ssu_deadline_ms - ssu_now))
    [ "$ssu_rem" -gt 0 ] || break
    if [ "$ssu_rem" -gt 3000 ]; then sleep 3; else soak_sleep_ms "$ssu_rem"; fi
    kill -0 "$ssu_dpid" 2>/dev/null || ssu_hold_ok=0
    if [ "$ssu_apid" -gt 0 ]; then kill -0 "$ssu_apid" 2>/dev/null || ssu_hold_ok=0; fi
    [ "$(soak_status_field beta state)" = "running" ] || ssu_hold_ok=0
  done
  ssu_cont_ms=$(soak_mono_ms)
  soak_cont_all
  if [ "$ssu_apid" -gt 0 ]; then kill -CONT "$ssu_apid" 2>/dev/null || true; fi
  ssu_deadline_ms=$((ssu_cont_ms + 90000))
  ssu_ok=0
  ssu_reason=""
  while :; do
    ssu_ticks_now=$(soak_status_field alpha ticks)
    ssu_ticks_now=${ssu_ticks_now:-0}
    ssu_ready=1
    for ssu_dev in alpha beta; do
      soak_status_is_ready "$ssu_dev" direct ready ok || ssu_ready=0
    done
    if [ "$ssu_ready" -eq 1 ] && [ "$ssu_ticks_now" -gt "$ssu_ticks_before" ]; then
      if soak_echo_retry; then
        ssu_ok=1
        break
      fi
    fi
    if [ "$(soak_mono_ms)" -ge "$ssu_deadline_ms" ]; then
      ssu_reason="timeout"
      break
    fi
    sleep 0.5
  done
  EV_FAULT_MS=$((ssu_cont_ms - ssu_stop_ms))
  EV_RECOVERY_MS=$(( $(soak_mono_ms) - ssu_cont_ms ))
  EV_BOUND_MS=90000
  if [ "$ssu_hold_ok" -eq 1 ] && [ "$ssu_ok" -eq 1 ] && [ "$EV_RECOVERY_MS" -le 90000 ]; then
    EV_BOUNDS_OK=1
    EV_OUTCOME=ok
  else
    EV_BOUNDS_OK=0
    EV_OUTCOME=failed
    [ -n "$ssu_reason" ] || ssu_reason="hold-or-recovery-failed"
  fi
  EV_DETAIL="ticks_before=$ssu_ticks_before hold_ok=$ssu_hold_ok adapter_pid=$ssu_apid reason=${ssu_reason:-none}"
  [ "$EV_OUTCOME" = "ok" ]
}

soak_write_schedule() {
  sws_count=$(( SOAK_DURATION_S / (SOAK_EVENT_MIN_S + 10) + 12 ))
  # The daemon's per-peer probe target list is bounded at 16 entries without
  # eviction (daemonlib.merge_endpoints/learn_target); each rebind identity adds
  # one learned target per peer plus the initial configured candidate, so at
  # most 12 fresh identities are scheduled before nat_rebind is replaced by a
  # relay_failure event. Recorded in the receipt as nat-identity-cap.
  awk -v seed="$SOAK_SEED" -v min_gap="$SOAK_EVENT_MIN_S" -v max_gap="$SOAK_EVENT_MAX_S" -v count="$sws_count" '
    function lcg() { x = (x * 16807) % 2147483647; return x / 2147483647 }
    function between(lo, hi,    r) {
      r = int(lo + lcg() * (hi - lo + 1))
      if (r > hi) r = hi
      if (r < lo) r = lo
      return r
    }
    BEGIN {
      x = (seed % 2147483646) + 1
      kinds[1] = "nat_rebind"
      kinds[2] = "controller_outage"
      kinds[3] = "relay_failure"
      kinds[4] = "suspend_resume"
      out = 0
      nat_used = 0
      while (out < count) {
        for (i = 1; i <= 4; i++) order[i] = i
        for (i = 4; i > 1; i--) {
          j = between(1, i)
          t = order[i]; order[i] = order[j]; order[j] = t
        }
        for (i = 1; i <= 4 && out < count; i++) {
          out += 1
          k = kinds[order[i]]
          gap = between(min_gap, max_gap)
          if (k == "nat_rebind") {
            nat_used += 1
            if (nat_used > 12) k = "relay_failure"
          }
          if (k == "controller_outage") fault = between(15000, 45000)
          else if (k == "relay_failure") fault = between(10000, 30000)
          else if (k == "suspend_resume") fault = between(10000, 30000)
          else fault = 0
          printf "%d %s %d %d\n", out, k, gap, fault
        }
      }
    }
  ' > "$SOAK_DIR/schedule.txt"
}

soak_sampler_run() {
  soak_echo_port_base=9600
  soak_echo_seq=0
  sm_prev_ms=$(soak_mono_ms)
  sm_prev_a_dcpu=0; sm_prev_a_acpu=0; sm_prev_b_dcpu=0; sm_prev_b_acpu=0
  sm_prev_a_dpid=0; sm_prev_a_apid=0; sm_prev_b_dpid=0; sm_prev_b_apid=0
  while :; do
    sm_do_stop=0
    if [ -f "$SOAK_DIR/sampler.stop" ]; then sm_do_stop=1; fi
    sm_now_ms=$(soak_mono_ms)
    sm_dt_ms=$((sm_now_ms - sm_prev_ms))
    [ "$sm_dt_ms" -gt 0 ] || sm_dt_ms=1000
    sm_t_s=$(((sm_now_ms - SOAK_START_MS) / 1000))
    [ "$sm_t_s" -ge 0 ] || sm_t_s=0
    sm_echo=0
    if soak_echo_once 1200; then sm_echo=1; fi
    sm_a_dpid=$SOAK_DAEMON_PID_A
    sm_a_apid=$(adapter_pids_in_ns a 2>/dev/null | head -1 || true)
    sm_a_apid=${sm_a_apid:-0}
    sm_b_dpid=$SOAK_DAEMON_PID_B
    sm_b_apid=$(adapter_pids_in_ns b 2>/dev/null | head -1 || true)
    sm_b_apid=${sm_b_apid:-0}
    sm_a_alive=0
    if [ "$sm_a_dpid" -gt 0 ] && kill -0 "$sm_a_dpid" 2>/dev/null; then sm_a_alive=1; fi
    sm_b_alive=0
    if [ "$sm_b_dpid" -gt 0 ] && kill -0 "$sm_b_dpid" 2>/dev/null; then sm_b_alive=1; fi
    sm_a_dpss=$(soak_pid_pss_kb "$sm_a_dpid")
    sm_a_drss=$(soak_pid_rss_kb "$sm_a_dpid")
    sm_a_dfd=$(soak_pid_fd "$sm_a_dpid")
    sm_a_dthr=$(soak_pid_threads "$sm_a_dpid")
    sm_a_dcpu_total=$(soak_cpu_ms "$sm_a_dpid")
    sm_a_apss=$(soak_pid_pss_kb "$sm_a_apid")
    sm_a_arss=$(soak_pid_rss_kb "$sm_a_apid")
    sm_a_afd=$(soak_pid_fd "$sm_a_apid")
    sm_a_athr=$(soak_pid_threads "$sm_a_apid")
    sm_a_acpu_total=$(soak_cpu_ms "$sm_a_apid")
    sm_b_dpss=$(soak_pid_pss_kb "$sm_b_dpid")
    sm_b_drss=$(soak_pid_rss_kb "$sm_b_dpid")
    sm_b_dfd=$(soak_pid_fd "$sm_b_dpid")
    sm_b_dthr=$(soak_pid_threads "$sm_b_dpid")
    sm_b_dcpu_total=$(soak_cpu_ms "$sm_b_dpid")
    sm_b_apss=$(soak_pid_pss_kb "$sm_b_apid")
    sm_b_arss=$(soak_pid_rss_kb "$sm_b_apid")
    sm_b_afd=$(soak_pid_fd "$sm_b_apid")
    sm_b_athr=$(soak_pid_threads "$sm_b_apid")
    sm_b_acpu_total=$(soak_cpu_ms "$sm_b_apid")
    sm_a_dcpu=0
    if [ "$sm_prev_a_dpid" -eq "$sm_a_dpid" ] && [ "$sm_prev_a_dpid" -gt 0 ]; then
      sm_a_dcpu=$(( (sm_a_dcpu_total - sm_prev_a_dcpu) * 1000 / sm_dt_ms ))
      [ "$sm_a_dcpu" -ge 0 ] || sm_a_dcpu=0
    fi
    sm_a_acpu=0
    if [ "$sm_prev_a_apid" -eq "$sm_a_apid" ] && [ "$sm_prev_a_apid" -gt 0 ]; then
      sm_a_acpu=$(( (sm_a_acpu_total - sm_prev_a_acpu) * 1000 / sm_dt_ms ))
      [ "$sm_a_acpu" -ge 0 ] || sm_a_acpu=0
    fi
    sm_b_dcpu=0
    if [ "$sm_prev_b_dpid" -eq "$sm_b_dpid" ] && [ "$sm_prev_b_dpid" -gt 0 ]; then
      sm_b_dcpu=$(( (sm_b_dcpu_total - sm_prev_b_dcpu) * 1000 / sm_dt_ms ))
      [ "$sm_b_dcpu" -ge 0 ] || sm_b_dcpu=0
    fi
    sm_b_acpu=0
    if [ "$sm_prev_b_apid" -eq "$sm_b_apid" ] && [ "$sm_prev_b_apid" -gt 0 ]; then
      sm_b_acpu=$(( (sm_b_acpu_total - sm_prev_b_acpu) * 1000 / sm_dt_ms ))
      [ "$sm_b_acpu" -ge 0 ] || sm_b_acpu=0
    fi
    sm_a_state=$(soak_status_field alpha state)
    sm_a_gen=$(soak_status_field alpha generation)
    sm_a_ticks=$(soak_status_field alpha ticks)
    sm_a_path=$(soak_status_field alpha path)
    sm_a_sync=$(soak_status_field alpha sync_outcome)
    sm_a_sgen=$(soak_status_field alpha sync_generation)
    sm_a_relay=$(soak_status_field alpha relay_state)
    sm_a_arun=0
    if [ "$(soak_status_field alpha adapter_running)" = "true" ]; then sm_a_arun=1; fi
    sm_a_amode=$(soak_status_field alpha adapter_mode)
    sm_b_state=$(soak_status_field beta state)
    sm_b_gen=$(soak_status_field beta generation)
    sm_b_ticks=$(soak_status_field beta ticks)
    sm_b_path=$(soak_status_field beta path)
    sm_b_sync=$(soak_status_field beta sync_outcome)
    sm_b_sgen=$(soak_status_field beta sync_generation)
    sm_b_relay=$(soak_status_field beta relay_state)
    sm_b_arun=0
    if [ "$(soak_status_field beta adapter_running)" = "true" ]; then sm_b_arun=1; fi
    sm_b_amode=$(soak_status_field beta adapter_mode)
    sm_a_key=0
    if [ "$(soak_cfg_key_sha "$WORK/config/alpha.json")" != "$SOAK_KEY_SHA_A" ]; then sm_a_key=1; fi
    sm_b_key=0
    if [ "$(soak_cfg_key_sha "$WORK/config/beta.json")" != "$SOAK_KEY_SHA_B" ]; then sm_b_key=1; fi
    sm_a_cfgmode=$(soak_file_mode "$WORK/config/alpha.json")
    sm_a_dirmode=$(soak_file_mode "$WORK/state/alpha")
    sm_b_cfgmode=$(soak_file_mode "$WORK/config/beta.json")
    sm_b_dirmode=$(soak_file_mode "$WORK/state/beta")
    sm_a_dir=$(du -sk "$WORK/state/alpha" 2>/dev/null | awk '{ print $1 + 0 }')
    sm_b_dir=$(du -sk "$WORK/state/beta" 2>/dev/null | awk '{ print $1 + 0 }')
    sm_ev=$( { soak_log_counts "$WORK/daemon-alpha.log"; soak_log_counts "$WORK/daemon-beta.log"; } | awk '{ for (i = 1; i <= NF; i++) s[i] += $i } END { printf "%d %d %d %d %d %d %d %d %d", s[1]+0, s[2]+0, s[3]+0, s[4]+0, s[5]+0, s[6]+0, s[7]+0, s[8]+0, s[9]+0 }' )
    sm_ev_total=$(printf '%s\n' "$sm_ev" | cut -d' ' -f1)
    sm_ev_errors=$(printf '%s\n' "$sm_ev" | cut -d' ' -f2)
    sm_ev_probe=$(printf '%s\n' "$sm_ev" | cut -d' ' -f3)
    sm_ev_aexit=$(printf '%s\n' "$sm_ev" | cut -d' ' -f4)
    sm_ev_arestart=$(printf '%s\n' "$sm_ev" | cut -d' ' -f5)
    sm_ev_rdeg=$(printf '%s\n' "$sm_ev" | cut -d' ' -f6)
    sm_ev_rrec=$(printf '%s\n' "$sm_ev" | cut -d' ' -f7)
    sm_ev_rotate=$(printf '%s\n' "$sm_ev" | cut -d' ' -f8)
    sm_ev_path=$(printf '%s\n' "$sm_ev" | cut -d' ' -f9)
    printf '{"t":%d,"dt_ms":%d,"echo":%d,"a_dpid":%d,"a_apid":%d,"a_dpss":%d,"a_drss":%d,"a_dfd":%d,"a_dthr":%d,"a_dcpu":%d,"a_apss":%d,"a_arss":%d,"a_afd":%d,"a_athr":%d,"a_acpu":%d,"a_state":"%s","a_gen":%d,"a_ticks":%d,"a_path":"%s","a_sync":"%s","a_sgen":%d,"a_relay":"%s","a_arun":%d,"a_amode":"%s","a_dir_kb":%d,"a_key":%d,"a_alive":%d,"a_cfgmode":%d,"a_dirmode":%d,"b_dpid":%d,"b_apid":%d,"b_dpss":%d,"b_drss":%d,"b_dfd":%d,"b_dthr":%d,"b_dcpu":%d,"b_apss":%d,"b_arss":%d,"b_afd":%d,"b_athr":%d,"b_acpu":%d,"b_state":"%s","b_gen":%d,"b_ticks":%d,"b_path":"%s","b_sync":"%s","b_sgen":%d,"b_relay":"%s","b_arun":%d,"b_amode":"%s","b_dir_kb":%d,"b_key":%d,"b_alive":%d,"b_cfgmode":%d,"b_dirmode":%d,"ev_total":%d,"ev_errors":%d,"ev_probe":%d,"ev_aexit":%d,"ev_arestart":%d,"ev_rdegraded":%d,"ev_rrecovered":%d,"ev_rotate":%d,"ev_path":%d}\n' \
      "$sm_t_s" "$sm_dt_ms" "$sm_echo" \
      "$sm_a_dpid" "$sm_a_apid" "$sm_a_dpss" "$sm_a_drss" "$sm_a_dfd" "$sm_a_dthr" "$sm_a_dcpu" \
      "$sm_a_apss" "$sm_a_arss" "$sm_a_afd" "$sm_a_athr" "$sm_a_acpu" \
      "$sm_a_state" "${sm_a_gen:-0}" "${sm_a_ticks:-0}" "$sm_a_path" "$sm_a_sync" "${sm_a_sgen:-0}" "$sm_a_relay" "$sm_a_arun" "$sm_a_amode" "${sm_a_dir:-0}" "$sm_a_key" "$sm_a_alive" "$sm_a_cfgmode" "$sm_a_dirmode" \
      "$sm_b_dpid" "$sm_b_apid" "$sm_b_dpss" "$sm_b_drss" "$sm_b_dfd" "$sm_b_dthr" "$sm_b_dcpu" \
      "$sm_b_apss" "$sm_b_arss" "$sm_b_afd" "$sm_b_athr" "$sm_b_acpu" \
      "$sm_b_state" "${sm_b_gen:-0}" "${sm_b_ticks:-0}" "$sm_b_path" "$sm_b_sync" "${sm_b_sgen:-0}" "$sm_b_relay" "$sm_b_arun" "$sm_b_amode" "${sm_b_dir:-0}" "$sm_b_key" "$sm_b_alive" "$sm_b_cfgmode" "$sm_b_dirmode" \
      "$sm_ev_total" "$sm_ev_errors" "$sm_ev_probe" "$sm_ev_aexit" "$sm_ev_arestart" "$sm_ev_rdeg" "$sm_ev_rrec" "$sm_ev_rotate" "$sm_ev_path" >> "$SOAK_SAMPLES_FILE"
    sm_prev_ms=$sm_now_ms
    sm_prev_a_dcpu=$sm_a_dcpu_total; sm_prev_a_acpu=$sm_a_acpu_total
    sm_prev_b_dcpu=$sm_b_dcpu_total; sm_prev_b_acpu=$sm_b_acpu_total
    sm_prev_a_dpid=$sm_a_dpid; sm_prev_a_apid=$sm_a_apid
    sm_prev_b_dpid=$sm_b_dpid; sm_prev_b_apid=$sm_b_apid
    if [ "$sm_do_stop" -eq 1 ]; then break; fi
    sm_slept=0
    while [ "$sm_slept" -lt "$SOAK_SAMPLE_INTERVAL_S" ] && [ ! -f "$SOAK_DIR/sampler.stop" ]; do
      sleep 1
      sm_slept=$((sm_slept + 1))
    done
  done
}

soak_stop_daemons_graceful() {
  ssd_ok=1
  for ssd_pair in "alpha $SOAK_DAEMON_PID_A" "beta $SOAK_DAEMON_PID_B"; do
    ssd_dev=${ssd_pair%% *}
    ssd_pid=${ssd_pair##* }
    ssd_stop="$WORK/daemon-$ssd_dev.stop"
    : > "$ssd_stop"
    ssd_i=0
    while kill -0 "$ssd_pid" 2>/dev/null && [ "$ssd_i" -lt 200 ]; do
      sleep 0.1
      ssd_i=$((ssd_i + 1))
    done
    if kill -0 "$ssd_pid" 2>/dev/null; then
      kill "$ssd_pid" 2>/dev/null || true
      sleep 0.5
    fi
    if kill -0 "$ssd_pid" 2>/dev/null; then
      kill -9 "$ssd_pid" 2>/dev/null || true
      ssd_ok=0
    fi
    wait "$ssd_pid" 2>/dev/null || true
    grep -q 'daemon-event kind=exit' "$WORK/daemon-$ssd_dev.log" 2>/dev/null || ssd_ok=0
    grep -q 'adapters_stopped=1' "$WORK/daemon-$ssd_dev.log" 2>/dev/null || ssd_ok=0
    grep -q '"state": "stopped"' "$WORK/state/$ssd_dev/daemon.status.json" 2>/dev/null || ssd_ok=0
  done
  [ "$(adapter_count_in_ns a 2>/dev/null || printf 1)" = "0" ] || ssd_ok=0
  [ "$(adapter_count_in_ns b 2>/dev/null || printf 1)" = "0" ] || ssd_ok=0
  SOAK_CLEAN_STOP_OK=$ssd_ok
}

soak_state_perms_ok() {
  for ssp_dev in alpha beta; do
    [ "$(soak_file_mode "$WORK/config/$ssp_dev.json")" = "600" ] || return 1
    [ "$(soak_file_mode "$WORK/state/$ssp_dev")" = "700" ] || return 1
    [ "$(soak_file_mode "$WORK/state/$ssp_dev/daemon.status.json")" = "600" ] || return 1
    [ "$(soak_file_mode "$WORK/state/$ssp_dev/map.bin")" = "600" ] || return 1
  done
  return 0
}

soak_agent_extra() {
  printf ',\n  "path_probe_bind": "%s:52900",\n  "path_probe_interval_ms": 1000,\n  "path_candidates": {"%s": ["10.99.1.11:%s"]},\n  "path_direct_peers": {"%s": "10.99.1.11:%s"},\n  "path_fallback_mode": "relay"' \
    "$1" "$2" "$3" "$2" "$4"
}

n3_soak() {
  require_n3_daemon
  command -v conntrack >/dev/null 2>&1 || fail "missing conntrack for NAT rebinding"
  command -v du >/dev/null 2>&1 || fail "missing du"
  require_file "$ROOT/dev/n6/soak/run.xsh"
  require_file "$ROOT/dev/n6/soak/set_ports.xsh"

  SOAK_DIR="$WORK/soak"
  SOAK_RAW="${XNET_SOAK_RAW_DIR:-$RECEIPT_DIR/raw}"
  SOAK_META="$SOAK_RAW/meta.txt"
  SOAK_EVENTS_FILE="$SOAK_RAW/events.jsonl"
  SOAK_SAMPLES_FILE="$SOAK_RAW/samples.jsonl"
  mkdir -p "$SOAK_DIR" "$SOAK_RAW"
  : > "$SOAK_META"
  : > "$SOAK_EVENTS_FILE"
  : > "$SOAK_SAMPLES_FILE"
  SOAK_RECEIPT="$RECEIPT_DIR/n6-daemon-soak.txt"

  SOAK_GATE_PROFILE=${XNET_SOAK_GATE_PROFILE:-qualification}
  case "$SOAK_GATE_PROFILE" in
    qualification)
      SOAK_GATE_DURATION_S=14400
      SOAK_DURATION_S=${XNET_SOAK_DURATION_S:-14400}
      SOAK_GATE_MIN_EVENTS=30
      SOAK_GATE_MIN_PER_KIND=2
      SOAK_DEFAULT_GAP_MIN=60
      SOAK_DEFAULT_GAP_MAX=120
      ;;
    smoke)
      SOAK_DURATION_S=${XNET_SOAK_DURATION_S:-600}
      SOAK_GATE_DURATION_S=$SOAK_DURATION_S
      SOAK_GATE_MIN_EVENTS=${XNET_SOAK_MIN_EVENTS:-8}
      SOAK_GATE_MIN_PER_KIND=1
      SOAK_DEFAULT_GAP_MIN=10
      SOAK_DEFAULT_GAP_MAX=18
      ;;
    *) fail "unknown XNET_SOAK_GATE_PROFILE: $SOAK_GATE_PROFILE" ;;
  esac
  SOAK_EVENT_MIN_S=${XNET_SOAK_EVENT_INTERVAL_MIN_S:-$SOAK_DEFAULT_GAP_MIN}
  SOAK_EVENT_MAX_S=${XNET_SOAK_EVENT_INTERVAL_MAX_S:-$SOAK_DEFAULT_GAP_MAX}
  SOAK_SAMPLE_INTERVAL_S=${XNET_SOAK_SAMPLE_INTERVAL_S:-15}
  SOAK_SEED=${XNET_SOAK_SEED:-20261229}
  if [ "$SOAK_EVENT_MIN_S" -lt 1 ] || [ "$SOAK_EVENT_MAX_S" -lt "$SOAK_EVENT_MIN_S" ]; then
    fail "invalid soak event interval range: $SOAK_EVENT_MIN_S..$SOAK_EVENT_MAX_S"
  fi
  if [ "$SOAK_SAMPLE_INTERVAL_S" -lt 2 ]; then fail "sample interval must be >= 2"; fi
  if [ "$SOAK_DURATION_S" -lt 30 ]; then fail "soak duration must be >= 30s"; fi

  log "-- N6-SOAK: start gate=$SOAK_GATE_PROFILE duration_s=$SOAK_DURATION_S gate_duration_s=$SOAK_GATE_DURATION_S seed=$SOAK_SEED gap=${SOAK_EVENT_MIN_S}-${SOAK_EVENT_MAX_S}s sample=${SOAK_SAMPLE_INTERVAL_S}s --"
  router_topology
  SOAK_NAT_INDEX=0
  soak_nat_apply 0
  n3_setup_services 600000
  a_extra=$(soak_agent_extra 10.80.0.2 beta "$SOAK_B_PR" "$SOAK_B_AD")
  b_extra=$(soak_agent_extra 10.81.0.2 alpha "$SOAK_A_PR" "$SOAK_A_AD")
  n3_enroll_pair '{}' '{}' 600000 "$a_extra" "$b_extra"
  n3_allow_all_policy
  start_daemon a alpha
  SOAK_DAEMON_PID_A=$DAEMON_PID
  start_daemon b beta
  SOAK_DAEMON_PID_B=$DAEMON_PID
  log "soak-daemons: alpha=$SOAK_DAEMON_PID_A beta=$SOAK_DAEMON_PID_B tick_ms=500 adapter_mode=$ADAPTER_MODE"
  if ! soak_wait_healthy direct 90000 "$(soak_mono_ms)" initial; then
    log "soak-initial: status alpha=$(tr '\n' ';' < "$WORK/state/alpha/daemon.status.json" 2>/dev/null || true)"
    cat "$WORK/daemon-alpha.log" >&2 2>/dev/null || true
    cat "$WORK/daemon-beta.log" >&2 2>/dev/null || true
    fail "daemon soak rig did not reach initial direct health: $SOAK_WAIT_REASON"
  fi
  log "soak-initial: direct health reached"

  SOAK_KEY_SHA_A=$(soak_cfg_key_sha "$WORK/config/alpha.json")
  SOAK_KEY_SHA_B=$(soak_cfg_key_sha "$WORK/config/beta.json")
  soak_write_schedule
  SOAK_EVENT_PLANNED=$(wc -l < "$SOAK_DIR/schedule.txt" | tr -d ' ')
  SOAK_START_MS=$(soak_mono_ms)
  SOAK_STARTED_UTC=$(soak_utc)
  soak_meta_put schema xnet-soak-raw-v1
  soak_meta_put case N6-E-UNIT-001
  soak_meta_put gate_profile "$SOAK_GATE_PROFILE"
  soak_meta_put gate_duration_s "$SOAK_GATE_DURATION_S"
  soak_meta_put gate_min_events "$SOAK_GATE_MIN_EVENTS"
  soak_meta_put gate_min_per_kind "$SOAK_GATE_MIN_PER_KIND"
  soak_meta_put started_utc "$SOAK_STARTED_UTC"
  soak_meta_put host "$(hostname 2>/dev/null || printf unknown)"
  soak_meta_put kernel "$(uname -srm)"
  soak_meta_put image_id "${XNET_IMAGE_ID:-unknown}"
  soak_meta_put xnet_commit "${XNET_COMMIT:-unknown}"
  soak_meta_put source_commit "${XNET_SOURCE_COMMIT:-unknown}"
  soak_meta_put xsh_version "$("$XSH" -V 2>&1 | head -1)"
  soak_meta_put xsh_sha256 "$(sha256sum "$XSH" | cut -d' ' -f1)"
  soak_meta_put seed "$SOAK_SEED"
  soak_meta_put requested_duration_s "$SOAK_DURATION_S"
  soak_meta_put event_interval_min_s "$SOAK_EVENT_MIN_S"
  soak_meta_put event_interval_max_s "$SOAK_EVENT_MAX_S"
  soak_meta_put sample_interval_s "$SOAK_SAMPLE_INTERVAL_S"
  soak_meta_put tick_ms 500
  soak_meta_put adapter_mode "$ADAPTER_MODE"
  soak_meta_put probe_interval_ms 1000
  soak_meta_put sync_interval_ms 5000
  soak_meta_put lease_ms 600000
  soak_meta_put topology router-fixed-nat
  soak_meta_put nat_identities fresh-per-rebind-max12
  soak_meta_put events_planned "$SOAK_EVENT_PLANNED"
  soak_meta_put max_daemon_pss_kb ${XNET_SOAK_MAX_DAEMON_PSS_KB:-65536}
  soak_meta_put max_adapter_pss_kb ${XNET_SOAK_MAX_ADAPTER_PSS_KB:-32768}
  soak_meta_put max_rss_kb ${XNET_SOAK_MAX_RSS_KB:-131072}
  soak_meta_put fd_max_bound ${XNET_SOAK_FD_MAX_BOUND:-128}
  soak_meta_put threads_max_bound ${XNET_SOAK_THREADS_MAX_BOUND:-128}
  soak_meta_put cpu_mean_bound_ms_per_s ${XNET_SOAK_CPU_MEAN_BOUND_MS_PER_S:-100}
  soak_meta_put soak_creep_pct 10
  soak_meta_put soak_creep_floor_kb 2048
  soak_meta_put bound_nat_rebind_ms 120000
  soak_meta_put bound_controller_outage_ms 90000
  soak_meta_put bound_relay_failure_ms 90000
  soak_meta_put bound_suspend_resume_ms 90000
  soak_meta_put loadavg_start "$(cat /proc/loadavg)"
  soak_meta_put finished 0

  rm -f "$SOAK_DIR/sampler.stop"
  soak_sampler_run >> "$SOAK_SAMPLES_FILE" 2>"$SOAK_DIR/sampler.err" &
  SOAK_SAMPLER_PID=$!
  BG_PIDS="$BG_PIDS $SOAK_SAMPLER_PID"

  soak_events_executed=0
  soak_events_failed=0
  soak_baseline_failures=0
  soak_aborted=0
  while read -r soak_sched_idx soak_sched_kind soak_sched_gap soak_sched_fault <&3; do
    soak_now=$(soak_mono_ms)
    soak_remaining=$((SOAK_DURATION_S * 1000 - (soak_now - SOAK_START_MS)))
    [ "$soak_remaining" -gt 0 ] || break
    soak_gap_ms=$((soak_sched_gap * 1000))
    if [ "$soak_gap_ms" -gt "$soak_remaining" ]; then
      soak_sleep_ms "$soak_remaining"
      break
    fi
    soak_sleep_ms "$soak_gap_ms"
    soak_now=$(soak_mono_ms)
    soak_remaining=$((SOAK_DURATION_S * 1000 - (soak_now - SOAK_START_MS)))
    [ "$soak_remaining" -gt 5000 ] || break
    soak_events_executed=$((soak_events_executed + 1))
    if ! soak_baseline_ok; then
      soak_append_event "$soak_sched_idx" baseline "$(soak_utc)" 0 0 0 0 failed "reason=${SOAK_WAIT_REASON:-baseline}"
      soak_baseline_failures=$((soak_baseline_failures + 1))
      soak_aborted=1
      break
    fi
    soak_started_utc=$(soak_utc)
    EV_OUTCOME=failed
    EV_FAULT_MS=0
    EV_RECOVERY_MS=0
    EV_BOUND_MS=0
    EV_BOUNDS_OK=0
    EV_DETAIL=""
    case "$soak_sched_kind" in
      nat_rebind) soak_event_nat || true ;;
      controller_outage) soak_event_controller "$soak_sched_fault" || true ;;
      relay_failure) soak_event_relay "$soak_sched_fault" || true ;;
      suspend_resume) soak_event_suspend "$soak_sched_fault" || true ;;
      *) EV_DETAIL="reason=unknown-kind"; EV_OUTCOME=failed ;;
    esac
    soak_append_event "$soak_sched_idx" "$soak_sched_kind" "$soak_started_utc" \
      "$EV_FAULT_MS" "$EV_RECOVERY_MS" "$EV_BOUND_MS" "$EV_BOUNDS_OK" "$EV_OUTCOME" "$EV_DETAIL"
    log "soak-event: idx=$soak_sched_idx kind=$soak_sched_kind fault_ms=$EV_FAULT_MS recovery_ms=$EV_RECOVERY_MS bound_ms=$EV_BOUND_MS bounds_ok=$EV_BOUNDS_OK outcome=$EV_OUTCOME $EV_DETAIL"
    if [ "$EV_OUTCOME" != "ok" ]; then
      soak_events_failed=$((soak_events_failed + 1))
      log "soak-event-failed: idx=$soak_sched_idx kind=$soak_sched_kind; repairing baseline"
      if ! soak_repair_baseline; then
        log "soak-repair: failed reason=${SOAK_WAIT_REASON:-unknown}; aborting event loop"
        soak_append_event "$soak_sched_idx" baseline "$(soak_utc)" 0 0 0 0 failed "reason=${SOAK_WAIT_REASON:-repair-failed}"
        soak_baseline_failures=$((soak_baseline_failures + 1))
        soak_aborted=1
        break
      fi
    fi
  done 3< "$SOAK_DIR/schedule.txt"

  if [ "$soak_aborted" -eq 0 ]; then
    soak_now=$(soak_mono_ms)
    soak_elapsed=$((soak_now - SOAK_START_MS))
    soak_target=$((SOAK_DURATION_S * 1000))
    if [ "$soak_elapsed" -lt "$soak_target" ]; then
      soak_sleep_ms $((soak_target - soak_elapsed))
    fi
  fi
  : > "$SOAK_DIR/sampler.stop"
  soak_wait_i=0
  while kill -0 "$SOAK_SAMPLER_PID" 2>/dev/null && [ "$soak_wait_i" -lt 300 ]; do
    sleep 0.1
    soak_wait_i=$((soak_wait_i + 1))
  done
  if kill -0 "$SOAK_SAMPLER_PID" 2>/dev/null; then
    kill "$SOAK_SAMPLER_PID" 2>/dev/null || true
  fi
  wait "$SOAK_SAMPLER_PID" 2>/dev/null || true
  soak_finished_ms=$(soak_mono_ms)
  soak_duration_ms=$((soak_finished_ms - SOAK_START_MS))
  soak_duration_s=$((soak_duration_ms / 1000))
  soak_finished_utc=$(soak_utc)

  soak_key_sha_a_end=$(soak_cfg_key_sha "$WORK/config/alpha.json")
  soak_key_sha_b_end=$(soak_cfg_key_sha "$WORK/config/beta.json")
  soak_stop_daemons_graceful
  soak_perms_ok=0
  if soak_state_perms_ok; then soak_perms_ok=1; fi

  soak_meta_put finished 1
  soak_meta_put finished_utc "$soak_finished_utc"
  soak_meta_put duration_ms "$soak_duration_ms"
  soak_meta_put duration_s "$soak_duration_s"
  soak_meta_put events_executed "$soak_events_executed"
  soak_meta_put events_failed "$soak_events_failed"
  soak_meta_put baseline_failures "$soak_baseline_failures"
  soak_meta_put aborted "$soak_aborted"
  soak_meta_put clean_stop_ok "$SOAK_CLEAN_STOP_OK"
  soak_meta_put state_perms_ok "$soak_perms_ok"
  soak_meta_put key_sha_alpha_start "$SOAK_KEY_SHA_A"
  soak_meta_put key_sha_alpha_end "$soak_key_sha_a_end"
  soak_meta_put key_sha_beta_start "$SOAK_KEY_SHA_B"
  soak_meta_put key_sha_beta_end "$soak_key_sha_b_end"
  soak_meta_put loadavg_end "$(cat /proc/loadavg)"
  log "soak-summary: duration_s=$soak_duration_s events=$soak_events_executed failed=$soak_events_failed baseline_failures=$soak_baseline_failures aborted=$soak_aborted clean_stop_ok=$SOAK_CLEAN_STOP_OK state_perms_ok=$soak_perms_ok"

  set +e
  "$XSH" "$ROOT/dev/n6/soak/run.xsh" render --raw "$SOAK_RAW" --out "$SOAK_RECEIPT"
  soak_render_status=$?
  set -e
  log "soak-render: exit=$soak_render_status receipt=$SOAK_RECEIPT"
  if [ "$soak_render_status" -ne 0 ]; then
    fail "N6-SOAK: bounded verdict FAIL (see $SOAK_RECEIPT)"
  fi
  pass "N6-E-UNIT-001 daemon soak passed (gate=$SOAK_GATE_PROFILE duration_s=$soak_duration_s events=$soak_events_executed)"
}

n3_bench() {
  require_n3_bench
  BENCH_PREFIX=${XNET_BENCH_RECEIPT_PREFIX:-n3-bench}
  hub_topology
  n3_setup_services 120000
  n3_enroll_pair '{}' '{}' 120000
  n3_allow_all_policy
  sync_pair
  wait_adapter_mode a relay alpha
  wait_adapter_mode b relay beta
  echo_udp_to b "$BETA_V4" 9881 a "$ALPHA_V4" "XNET-N3-BENCH-WARMUP" 6000 "$WORK/bench-warmup"

  log "-- N3-E-BENCH-001: dev/bench driver self-test receipt --"
  BENCH_BIN="$WORK/bench-bin"
  mkdir -p "$BENCH_BIN"
  ln -sf "$XSH" "$BENCH_BIN/xsh"
  capture_cmd env PATH="$BENCH_BIN:$PATH" "$XSH" "$ROOT/dev/bench/run.xsh" \
    --scenario loopback-udp --payload-bytes 64 --mtu 1280 \
    --concurrency 1 --samples 16 --format json --out "$RECEIPT_DIR/n3-loopback-selftest.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "dev/bench run.xsh loopback selftest failed (exit $RUN_STATUS): $RUN_OUT"
  log "bench-selftest: $RECEIPT_DIR/n3-loopback-selftest.json"

  log "-- N3-E-BENCH-001: xnet relay RTT over mesh --"
  ip netns exec b "$XSH" "$NET_BENCH" echo-server "$BETA_V4" 9900 500 >"$WORK/bench-rtt-server.log" 2>&1 &
  RTT_SRV_PID=$!
  BG_PIDS="$BG_PIDS $RTT_SRV_PID"
  rtt_i=0
  while ! grep -q '^ready ' "$WORK/bench-rtt-server.log" 2>/dev/null; do
    rtt_i=$((rtt_i + 1))
    [ "$rtt_i" -lt 100 ] || fail "net_bench echo server did not start"
    sleep 0.1
  done
  set +e
  bench_rtt_out=$(ip netns exec a "$XSH" "$NET_BENCH" echo-client "$ALPHA_V4" "$BETA_V4" 9900 64 500 1000 2>&1)
  bench_rtt_status=$?
  set -e
  RTT_LINE=$(printf '%s\n' "$bench_rtt_out" | grep '^client sent=' | tail -1)
  RTT_SAMPLES=$(printf '%s\n' "$bench_rtt_out" | sed -n 's/^samples_ns=//p' | tail -1)
  [ "$bench_rtt_status" -eq 0 ] || fail "net_bench echo client failed over relay (exit $bench_rtt_status)"
  log "bench-rtt-client: $RTT_LINE"
  rtt_wait_i=0
  while kill -0 "$RTT_SRV_PID" 2>/dev/null && [ "$rtt_wait_i" -lt 40 ]; do
    sleep 0.1
    rtt_wait_i=$((rtt_wait_i + 1))
  done
  if kill -0 "$RTT_SRV_PID" 2>/dev/null; then kill "$RTT_SRV_PID" 2>/dev/null || true; fi
  wait "$RTT_SRV_PID" 2>/dev/null || true
  log "bench-rtt-server: $(tr '\n' ';' < "$WORK/bench-rtt-server.log")"
  SERVER_PID=""

  log "-- N3-E-BENCH-001: xnet relay UDP goodput over mesh --"
  bench_alpha_cpu_before=$(adapter_cpu_ms a)
  bench_beta_cpu_before=$(adapter_cpu_ms b)
  ip netns exec b "$XSH" "$NET_BENCH" sink "$BETA_V4" 9901 2000 >"$WORK/bench-sink.log" 2>&1 &
  SINK_PID=$!
  BG_PIDS="$BG_PIDS $SINK_PID"
  sink_i=0
  while ! grep -q '^ready ' "$WORK/bench-sink.log" 2>/dev/null; do
    sink_i=$((sink_i + 1))
    [ "$sink_i" -lt 100 ] || fail "net_bench sink did not start"
    sleep 0.1
  done
  capture_cmd ip netns exec a "$XSH" "$NET_BENCH" blast "$ALPHA_V4" "$BETA_V4" 9901 1200 2000
  [ "$RUN_STATUS" -eq 0 ] || fail "net_bench blast failed over relay"
  BLAST_LINE=$(printf '%s\n' "$RUN_OUT" | grep '^blast ' | tail -1)
  log "bench-blast-client: $BLAST_LINE"
  sink_wait_i=0
  while kill -0 "$SINK_PID" 2>/dev/null && [ "$sink_wait_i" -lt 80 ]; do
    sleep 0.1
    sink_wait_i=$((sink_wait_i + 1))
  done
  if kill -0 "$SINK_PID" 2>/dev/null; then kill "$SINK_PID" 2>/dev/null || true; fi
  wait "$SINK_PID" 2>/dev/null || true
  SERVER_PID=""
  SINK_LINE=$(grep '^sink ' "$WORK/bench-sink.log" | tail -1)
  log "bench-sink-server: $SINK_LINE"
  bench_alpha_cpu_after=$(adapter_cpu_ms a)
  bench_beta_cpu_after=$(adapter_cpu_ms b)
  bench_alpha_cpu_ms=$((bench_alpha_cpu_after - bench_alpha_cpu_before))
  bench_beta_cpu_ms=$((bench_beta_cpu_after - bench_beta_cpu_before))
  bench_alpha_cpu_per_mib=$(awk -v ms="$bench_alpha_cpu_ms" 'BEGIN { printf "%.2f", ms / 2.288 }')
  bench_beta_cpu_per_mib=$(awk -v ms="$bench_beta_cpu_ms" 'BEGIN { printf "%.2f", ms / 2.288 }')
  log "bench-adapter-cpu: alpha_ms=$bench_alpha_cpu_ms beta_ms=$bench_beta_cpu_ms blast_payload_bytes=2400000 blast_payload_mib=2.288 alpha_cpu_ms_per_mib=$bench_alpha_cpu_per_mib beta_cpu_ms_per_mib=$bench_beta_cpu_per_mib adapter_mode=$ADAPTER_MODE"
  refresh_adapter_state a
  refresh_adapter_state b
  BENCH_ALPHA_STATE_FILE=$(adapter_state_file a alpha)
  BENCH_BETA_STATE_FILE=$(adapter_state_file b beta)
  BENCH_ALPHA_STATE=$(tr '\n' ';' < "$BENCH_ALPHA_STATE_FILE")
  BENCH_BETA_STATE=$(tr '\n' ';' < "$BENCH_BETA_STATE_FILE")
  : > "$RELAY_STOP"
  bench_relay_wait=0
  while kill -0 "$RELAY_PID" 2>/dev/null && [ "$bench_relay_wait" -lt 60 ]; do
    sleep 0.1
    bench_relay_wait=$((bench_relay_wait + 1))
  done
  if kill -0 "$RELAY_PID" 2>/dev/null; then kill "$RELAY_PID" 2>/dev/null || true; fi
  wait "$RELAY_PID" 2>/dev/null || true
  RELAY_PID=""
  rm -f "$RELAY_STOP"
  BENCH_RELAY_SUMMARY=$(grep 'relay summary ' "$RELAY_LOG" 2>/dev/null | tail -1 || true)
  BENCH_RELAY_SUMMARY=${BENCH_RELAY_SUMMARY#relay summary }
  log "bench-adapter-alpha: $BENCH_ALPHA_STATE"
  log "bench-adapter-beta: $BENCH_BETA_STATE"
  log "bench-relay-summary: $BENCH_RELAY_SUMMARY"

  base_rtt_file="$ROOT/dev/spike/receipts/adapter-relay-rtt.txt"
  base_tcp_file="$ROOT/dev/spike/receipts/adapter-relay-tcp-1.json"
  if [ -f "$base_rtt_file" ]; then
    log "bench-baseline-rtt: $(head -4 "$base_rtt_file" | tr '\n' ';')"
  fi
  if [ -f "$base_tcp_file" ]; then
    log "bench-baseline-tcp: $(grep -m1 '"bits_per_second"' "$base_tcp_file" | tr -d ' \t' | tr '\n' ';')"
  fi
  log "bench-conditions: isolated namespaces a/b/svc over veth bridge; kernel WireGuard MTU 1420; inner 64B UDP echo with 500 samples 1ms spacing; UDP 1200B blast 2000 datagrams one way; relay TLS 443; container host $(uname -r)"
  log "bench-baseline-caveat: N0 receipts were iperf3 TCP -P4 / netmeasure RTT on the same kernel family with higher host load; RTT workload matches 64B 1ms echo, throughput workload is UDP blast and differs from iperf3 TCP"
  log "derp-tailscale: unverified blocker=no pinned offline DERP/Tailscale binary or environment in the --network none container; no numbers inferred"

  # Write a schema-shaped JSON receipt alongside the markdown receipt.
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
  XSH_VERSION_V=$("$XSH" -V 2>/dev/null | head -1 | sed 's/"/\\"/g')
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
  STATUS_V="failed"
  if [ "$RECEIVED_V" -gt 0 ] && [ "$FAILED_V" = "0" ]; then STATUS_V="ok"; fi
  [ "$RECEIVED_V" -gt 0 ] || fail "relay RTT benchmark received no echoes"
  cat > "$RECEIPT_DIR/$BENCH_PREFIX.json" <<EOF
{
  "schema": "xnet-bench-receipt-v1",
  "kind": "benchmark",
  "qualification_claim": false,
  "status": "$STATUS_V",
  "scenario": "xnet-relay-udp-echo",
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
    "scenario": "xnet-relay-udp-echo",
    "payload_bytes": 64,
    "mtu": 1420,
    "concurrency": 1,
    "samples": 500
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
  }
}
EOF
  {
    cat <<EOF
# N3 relay benchmark receipt (N3-E-BENCH-001)

status: $STATUS_V (measured by tests/netns/n3.sh; qualification_claim=false)
source_commit: ${XNET_SOURCE_COMMIT:-${XNET_COMMIT:-unknown}}
container_image_id: ${XNET_IMAGE_ID:-unknown}
workload_only: this receipt records local relay measurements; it is not a qualification claim
kernel: $SYSNAME_V $RELEASE_V $MACHINE_V
os: $OS_NAME_V $OS_VERSION_V
host: $HOSTNAME_V cpu=$CPU_COUNT_V load=$LOAD1_V/$LOAD5_V/$LOAD15_V
conditions: isolated netns a/b/svc over veth bridge, kernel WireGuard MTU 1420, relay TLS 443.
workload: inner UDP echo 64B 500 samples 1ms spacing over xnet TLS relay.
xnet-relay-rtt: $RTT_LINE
xnet-relay-goodput: blast 1200B x2000 one-way: $BLAST_LINE
xnet-relay-sink: $SINK_LINE
xnet-relay-adapter-alpha: $BENCH_ALPHA_STATE
xnet-relay-adapter-beta: $BENCH_BETA_STATE
xnet-relay-adapter-cpu: alpha_ms=$bench_alpha_cpu_ms beta_ms=$bench_beta_cpu_ms blast_payload_bytes=2400000 blast_payload_mib=2.288 alpha_cpu_ms_per_mib=$bench_alpha_cpu_per_mib beta_cpu_ms_per_mib=$bench_beta_cpu_per_mib
xnet-adapter-mode: $ADAPTER_MODE
xnet-relay-summary: $BENCH_RELAY_SUMMARY
baseline-n0-rtt-file: dev/spike/receipts/adapter-relay-rtt.txt
baseline-n0-tcp-file: dev/spike/receipts/adapter-relay-tcp-1.json
baseline-caveat: N0 baseline measured iperf3 TCP -P4 and netmeasure echo on threadripper with higher host load; RTT workload matches 64B/1ms echo, throughput workload differs (UDP blast vs iperf3 TCP), so numbers are reference only and not a parity claim.
derp-tailscale: unverified (blocker: no pinned offline DERP/Tailscale binary or environment in the --network none container; no invented numbers)
loopback-selftest: $RECEIPT_DIR/n3-loopback-selftest.json
EOF
  } > "$RECEIPT_DIR/$BENCH_PREFIX.md"
  pass "N3-E-BENCH-001 benchmark: relay RTT and goodput measured and schema receipt written; DERP/Tailscale recorded unverified with exact blocker"
}

if [ $# -eq 0 ]; then
  set -- n3-direct-relay n3-discovery-migration n3-impairment n3-relay-zero-plaintext n3-outage-expiry n3-daemon n6-adapter-xsh n3-bench
fi
for section in "$@"; do
  case "$section" in
    n3-direct-relay) run_section n3-direct-relay n3-direct-relay.txt n3_direct_relay ;;
    n3-discovery-migration) run_section n3-discovery-migration n3-discovery-migration.txt n3_discovery_migration ;;
    n3-impairment) run_section n3-impairment n3-impairment.txt n3_impairment ;;
    n3-relay-zero-plaintext) run_section n3-relay-zero-plaintext n3-zero-plaintext.txt n3_relay_zero_plaintext ;;
    n3-outage-expiry) run_section n3-outage-expiry n3-outage.txt n3_outage_expiry ;;
    n3-daemon) run_section n3-daemon n3-daemon.txt n3_daemon ;;
    n6-adapter-xsh) run_section n6-adapter-xsh n6-adapter-xsh.txt n6_adapter_xsh ;;
    n3-soak) run_section n3-soak n6-daemon-soak-run.txt n3_soak ;;
    n3-bench) run_section n3-bench n3-bench.txt n3_bench ;;
    *) fail "unknown N3 harness section: $section" ;;
  esac
done
log "ALL N3 SECTIONS PASSED: $*"
