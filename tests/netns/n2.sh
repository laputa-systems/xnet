#!/bin/sh
# xnet N2 independent qualification harness (lane E). Runs as root inside the
# pinned privileged Alpine container built from tests/netns/Dockerfile, with
# --network none and the repository staged read-only at /xnet.
#
# Sections:
#   n2-enrollment-lifecycle  N2-C-UNIT-001 / N2-C-UNIT-003 integration
#   n2-acl-dataplane         N2-C-NEG-001 controller policy on a real dataplane
#   n2-dns                   N2-C-UNIT-004 split DNS and mesh DNS
#   n2-routes                N2-C-UNIT-005 subnet route install and refusal
#   n2-expiry-outage         lease expiry and controller outage bounds
#
# Usage: sh tests/netns/n2.sh [section ...]
# Receipts are written to $XNET_RECEIPT_DIR (default under $TMPDIR).
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

NETNS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=${XNET_ROOT:-$(CDPATH='' cd -- "$NETNS_DIR/../.." && pwd)}
XSH=${XNET_XSH:-/xsh}
RECEIPT_DIR=${XNET_RECEIPT_DIR:-${TMPDIR:-/tmp}/xnet-n2-receipts}
BASE_IMAGE="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
PROBE="$NETNS_DIR/udp_probe"
N1_DIR="$ROOT/tests/n1"
PROBE_N1="$N1_DIR/probe"
DNS_CLIENT="$NETNS_DIR/dns_client"
DNS_STUB="$NETNS_DIR/dns_stub"
VALIDATE_AGENT="$NETNS_DIR/validate_agent"
export XSH_MODULE_PATH="$ROOT/src"

WORK=""
NETNS_LIST=""
CAPTURE_PIDS=""
CAPTURE_PID=""
SERVER_PID=""
BG_PIDS=""
VETH_COUNTER=0
RUN_OUT=""
RUN_STATUS=0
ADAPTER_BIN=""
KEYTOOL_BIN=""
CERTS_DIR=""
CA_SHA256=""
CTRL_CONF=""
CTRL_PID=""
CTRL_LOG=""
CTRL_STOP=""
CTRL_USES_STOP_FILE=0
INV_COUNTER=0
ALPHA_V4=""
ALPHA_V6=""
BETA_V4=""
BETA_V6=""
GAMMA_V4=""
GAMMA_V6=""
ALPHA_GEN=0
BETA_GEN=0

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
  log "apk-openssl-dev: $(apk info -e openssl-dev 2>/dev/null || printf absent)"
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

require_n2_control() {
  require_tools_base
  require_compiler
  require_file "$ROOT/native/keytool/build.sh"
  require_file "$ROOT/native/adapter/build.sh"
  require_file "$ROOT/src/control/controller.xsh"
  require_file "$ROOT/src/control/server.xsh"
  require_file "$ROOT/src/control/client.xsh"
  require_file "$ROOT/src/node/agent.xsh"
  require_file "$PROBE_N1"
  require_file "$VALIDATE_AGENT"
}

require_n2_dns() {
  require_n2_control
  require_file "$ROOT/src/dns/server.xsh"
  require_file "$ROOT/src/dns/resolver.xsh"
  require_file "$DNS_CLIENT"
  require_file "$DNS_STUB"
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
    if [ -n "$ADAPTER_BIN" ]; then
      aa_cmd=$(tr '\0' ' ' < "$aa_dir/cmdline" 2>/dev/null || true)
      case "$aa_cmd" in
        *"$ADAPTER_BIN"*) printf '%s\n' "${aa_dir#/proc/}" ;;
      esac
    fi
  done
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
    SERVER_PID=""
    BG_PIDS=""
    VETH_COUNTER=0
    WORK=""
    ADAPTER_BIN=""
    KEYTOOL_BIN=""
    CERTS_DIR=""
    CA_SHA256=""
    CTRL_CONF=""
    CTRL_PID=""
    CTRL_LOG=""
    CTRL_STOP=""
    CTRL_USES_STOP_FILE=0
    INV_COUNTER=0
    ALPHA_V4=""
    ALPHA_V6=""
    BETA_V4=""
    BETA_V6=""
    GAMMA_V4=""
    GAMMA_V6=""
    ALPHA_GEN=0
    BETA_GEN=0
    trap cleanup_section EXIT INT TERM
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/xnet-n2-${rs_name}.XXXXXX")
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

n2_topology() {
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
  log "topology: hub bridge br0; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24"
}

hub_attach() {
  ha_ns=$1
  ha_ip=$2
  ns_add "$ha_ns"
  veth_pair hub "p-$ha_ns" "$ha_ns" eth0
  run ip -n hub link set "p-$ha_ns" master br0
  iface_up hub "p-$ha_ns"
  addr_add "$ha_ns" "$ha_ip" eth0
  iface_up "$ha_ns" eth0
}

build_native_tools() {
  BUILD_REPO="$WORK/build-repo"
  mkdir -p "$BUILD_REPO"
  log "staging repository copy for native builds: $ROOT -> $BUILD_REPO"
  cp -R "$ROOT/." "$BUILD_REPO/"
  log "\$ (cd $BUILD_REPO && sh native/keytool/build.sh)"
  set +e
  ( cd "$BUILD_REPO" && sh native/keytool/build.sh ) >"$WORK/keytool-build.log" 2>&1
  kt_status=$?
  set -e
  cat "$WORK/keytool-build.log"
  if [ "$kt_status" -ne 0 ]; then
    log "keytool build.sh failed from repository root (exit $kt_status); trying native/keytool working directory"
    set +e
    ( cd "$BUILD_REPO/native/keytool" && sh ./build.sh ) >"$WORK/keytool-build2.log" 2>&1
    kt_status=$?
    set -e
    cat "$WORK/keytool-build2.log"
    [ "$kt_status" -eq 0 ] || fail "native/keytool/build.sh failed (exit $kt_status)"
  fi
  KEYTOOL_BIN=""
  for kt_cand in \
    "$BUILD_REPO/native/keytool/xnet-keytool" \
    "$BUILD_REPO/native/keytool/bin/xnet-keytool" \
    "$BUILD_REPO/bin/xnet-keytool" \
    "$BUILD_REPO/xnet-keytool"; do
    if [ -f "$kt_cand" ]; then KEYTOOL_BIN=$kt_cand; break; fi
  done
  if [ -z "$KEYTOOL_BIN" ]; then
    KEYTOOL_BIN=$(find "$BUILD_REPO" -type f -name xnet-keytool 2>/dev/null | head -1 || true)
  fi
  [ -n "$KEYTOOL_BIN" ] || fail "native/keytool/build.sh did not produce xnet-keytool"
  [ -x "$KEYTOOL_BIN" ] || fail "xnet-keytool is not executable: $KEYTOOL_BIN"
  log "keytool-binary: $KEYTOOL_BIN bytes=$(wc -c < "$KEYTOOL_BIN")"

  log "\$ (cd $BUILD_REPO && sh native/adapter/build.sh)"
  set +e
  ( cd "$BUILD_REPO" && sh native/adapter/build.sh ) >"$WORK/adapter-build.log" 2>&1
  ad_status=$?
  set -e
  cat "$WORK/adapter-build.log"
  if [ "$ad_status" -ne 0 ]; then
    log "adapter build.sh failed from repository root (exit $ad_status); trying native/adapter working directory"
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
    -subj "/CN=xnet-n2-ca" \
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

write_controller_config() {
  wcc_lease=$1
  mkdir -p "$WORK/ctrl"
  chmod 700 "$WORK/ctrl"
  CTRL_CONF="$WORK/ctrl/controller.json"
  CTRL_STOP="$WORK/ctrl/stop"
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
  "state_db": "$WORK/ctrl/registry.sqlite",
  "lease_ms": $wcc_lease
}
EOF
  chmod 600 "$CTRL_CONF"
  log "controller-config: $CTRL_CONF lease_ms=$wcc_lease"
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

wait_ready_file() {
  wrf_file=$1
  wrf_pid=$2
  wrf_log=$3
  wrf_label=$4
  wrf_i=0
  while [ ! -e "$wrf_file" ]; do
    wrf_i=$((wrf_i + 1))
    if ! kill -0 "$wrf_pid" 2>/dev/null; then
      cat "$wrf_log" >&2 2>/dev/null || true
      fail "$wrf_label exited before writing ready file $wrf_file"
    fi
    if [ "$wrf_i" -ge 150 ]; then
      cat "$wrf_log" >&2 2>/dev/null || true
      fail "$wrf_label did not write ready file $wrf_file"
    fi
    sleep 0.1
  done
  log "$wrf_label-ready: $wrf_file"
}

start_controller() {
  CTRL_LOG="$WORK/ctrl-serve.log"
  CTRL_READY="$WORK/ctrl/ready"
  : > "$CTRL_LOG"
  rm -f "$CTRL_STOP" "$CTRL_READY"
  CTRL_USES_STOP_FILE=1
  log "\$ ip netns exec svc $XSH $ROOT/src/control/controller.xsh serve --config $CTRL_CONF --stop-file $CTRL_STOP --ready-file $CTRL_READY &"
  ip netns exec svc "$XSH" "$ROOT/src/control/controller.xsh" serve \
    --config "$CTRL_CONF" --stop-file "$CTRL_STOP" --ready-file "$CTRL_READY" >"$CTRL_LOG" 2>&1 &
  CTRL_PID=$!
  BG_PIDS="$BG_PIDS $CTRL_PID"
  wait_ready_file "$CTRL_READY" "$CTRL_PID" "$CTRL_LOG" controller
  log "controller-started: pid=$CTRL_PID log=$(tr '\n' ';' < "$CTRL_LOG")"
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

write_agent_config() {
  wac_dev=$1
  wac_wg_base=$2
  wac_underlay_base=$3
  wac_lease=$4
  wac_peers=$5
  wac_dir="$WORK/config"
  wac_state="$WORK/state/$wac_dev"
  mkdir -p "$wac_dir" "$wac_state"
  chmod 700 "$wac_dir" "$WORK/state" "$wac_state"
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
  "keytool_binary": "$KEYTOOL_BIN",
  "state_dir": "$wac_state",
  "wg_bind_base": $wac_wg_base,
  "underlay_bind_base": $wac_underlay_base,
  "lease_ms": $wac_lease,
  "underlay_peers": $wac_peers,
  "relay_ca_file": null
}
EOF
  chmod 600 "$wac_dir/$wac_dev.json"
  check_agent_config_perms "$wac_dir/$wac_dev.json" "$wac_state"
  capture_cmd env XNET_AGENT_PATH="$wac_dir/$wac_dev.json" "$XSH" "$VALIDATE_AGENT"
  [ "$RUN_STATUS" -eq 0 ] || fail "AgentConfig validation failed for $wac_dev"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^agent-ok '; then
    fail "validate_agent produced no agent-ok line for $wac_dev"
  fi
  log "agent-config: device=$wac_dev path=$wac_dir/$wac_dev.json"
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
    gamma) GAMMA_V4=$pea_v4; GAMMA_V6=$pea_v6 ;;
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
  id_kind=$(stat -c '%F' "$id_out")
  id_uid=$(stat -c '%u' "$id_out")
  id_mode=$(stat -c '%a' "$id_out")
  [ "$id_kind" = "regular file" ] || fail "invitation $id_out is $id_kind"
  [ "$id_uid" = "0" ] || fail "invitation $id_out is owned by uid $id_uid"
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
  capture_cmd env XNET_AGENT_PATH="$ed_cfg" XNET_REQUIRE_KEYS=1 "$XSH" "$VALIDATE_AGENT"
  [ "$RUN_STATUS" -eq 0 ] || fail "enrolled AgentConfig validation failed for $ed_dev"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^agent-keys-ok '; then
    fail "validate_agent produced no agent-keys-ok line for $ed_dev"
  fi
  [ -f "$WORK/state/$ed_dev/map.bin" ] || fail "enroll did not persist map.bin for $ed_dev"
  log "enroll: device=$ed_dev ns=$ed_ns config=$ed_cfg"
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

agent_status() {
  ats_ns=$1
  ats_dev=$2
  ats_cfg="$WORK/config/$ats_dev.json"
  capture_cmd ip netns exec "$ats_ns" "$XSH" "$ROOT/src/node/agent.xsh" status --agent "$ats_cfg"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent status did not converge for $ats_dev (exit $RUN_STATUS)"
  printf '%s\n' "$RUN_OUT" | grep -q '^status device=.* converged=true' || fail "agent status for $ats_dev did not report converged=true: $RUN_OUT"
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

agent_sync_expect_refused() {
  asr_ns=$1
  asr_dev=$2
  asr_cfg="$WORK/config/$asr_dev.json"
  capture_cmd ip netns exec "$asr_ns" "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$asr_cfg"
  if [ "$RUN_STATUS" -eq 0 ]; then
    fail "agent sync for $asr_dev unexpectedly succeeded after refusal"
  fi
  log "sync-refused: device=$asr_dev exit=$RUN_STATUS"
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
  while [ "$eu_attempt" -le 3 ]; do
    start_probe_server "$eu_server_ns" udp-server "$eu_server_host" "$eu_server_port" "$eu_wait" "$eu_out.srv"
    capture_cmd ip netns exec "$eu_client_ns" "$XSH" "$PROBE_N1" udp-client "$eu_client_local" 0 "$eu_server_host" "$eu_server_port" "$eu_payload" "$eu_wait"
    if [ "$RUN_STATUS" -eq 0 ] && printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
      log "udp-echo: $eu_client_ns -> $eu_server_ns delivered payload bytes=${#eu_payload}"
      finish_probe_server "$eu_out.srv" '^echoed '
      return 0
    fi
    stop_probe_server
    eu_attempt=$((eu_attempt + 1))
    sleep 0.5
  done
  cat "$eu_out.srv" "$eu_out.srv.err" >&2 2>/dev/null || true
  fail "UDP echo failed after 3 attempts: $eu_client_ns -> $eu_server_host:$eu_server_port"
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
  while [ "$et_attempt" -le 3 ]; do
    start_probe_server "$et_server_ns" tcp-server "$et_server_host" "$et_server_port" "$et_wait" "$et_out.srv"
    capture_cmd ip netns exec "$et_client_ns" "$XSH" "$PROBE_N1" tcp-client "$et_client_local" "$et_server_host" "$et_server_port" "$et_payload" "$et_wait"
    if [ "$RUN_STATUS" -eq 0 ] && printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
      log "tcp-echo: $et_client_ns -> $et_server_ns delivered payload bytes=${#et_payload}"
      finish_probe_server "$et_out.srv" '^echoed '
      return 0
    fi
    stop_probe_server
    et_attempt=$((et_attempt + 1))
    sleep 0.5
  done
  cat "$et_out.srv" "$et_out.srv.err" >&2 2>/dev/null || true
  fail "TCP echo failed after 3 attempts: $et_client_ns -> $et_server_host:$et_server_port"
}

expect_udp_denied() {
  eud_client_ns=$1
  eud_local=$2
  eud_server_ns=$3
  eud_server_host=$4
  eud_port=$5
  eud_label=$6
  start_probe_server "$eud_server_ns" udp-server "$eud_server_host" "$eud_port" 2500 "$WORK/deny-$eud_label.srv"
  set +e
  eud_out=$(ip netns exec "$eud_client_ns" "$XSH" "$PROBE_N1" udp-client "$eud_local" 0 "$eud_server_host" "$eud_port" "XNET-N2-DENY-$eud_label" 1200 2>&1)
  eud_status=$?
  set -e
  log "denied-udp-probe: $eud_label exit=$eud_status output=$(printf '%s' "$eud_out" | tr '\n' ';')"
  if printf '%s\n' "$eud_out" | grep -q '^reply '; then
    stop_probe_server
    fail "UDP traffic was not denied ($eud_label) to $eud_server_host:$eud_port"
  fi
  if grep -q '^echoed ' "$WORK/deny-$eud_label.srv" 2>/dev/null; then
    stop_probe_server
    fail "denied UDP server observed the probe ($eud_label)"
  fi
  stop_probe_server
  pass "denied-udp: $eud_label to $eud_server_host:$eud_port dropped (no reply, server saw no datagram)"
}

expect_tcp_denied() {
  etd_client_ns=$1
  etd_local=$2
  etd_server_ns=$3
  etd_server_host=$4
  etd_port=$5
  etd_label=$6
  start_probe_server "$etd_server_ns" tcp-server "$etd_server_host" "$etd_port" 2500 "$WORK/deny-$etd_label.srv"
  set +e
  etd_out=$(ip netns exec "$etd_client_ns" "$XSH" "$PROBE_N1" tcp-client "$etd_local" "$etd_server_host" "$etd_port" "XNET-N2-DENY-$etd_label" 1200 2>&1)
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
      log "$wh_label-handshake: ts=$wh_value peers=$(ip netns exec "$wh_ns" wg show wg0 peers 2>/dev/null | wc -l | tr -d ' ')"
      return 0
    fi
    wh_i=$((wh_i + 1))
    [ "$wh_i" -lt 100 ] || fail "no WireGuard handshake in $wh_ns ($wh_label)"
    sleep 0.1
  done
}

write_policy_allow_web() {
  cat > "$WORK/policy-web.json" <<EOF
{"rules": [
  {"id": "allow-ssh-http", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 22, "last": 22}, {"first": 80, "last": 80}], "action": "accept"},
  {"id": "allow-return-tcp", "sources": ["beta"], "destinations": ["alpha"], "protocol": "tcp", "ports": [], "action": "accept"},
  {"id": "allow-ping", "sources": ["alpha", "beta"], "destinations": ["alpha", "beta"], "protocol": "icmp", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$WORK/policy-web.json"
}

write_policy_allow_all() {
  cat > "$WORK/policy-all.json" <<EOF
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$WORK/policy-all.json"
}

n2_enrollment_lifecycle() {
  require_n2_control
  n2_topology
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 120000
  start_controller

  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 120000 '{"beta": "10.99.1.2:52840"}'
  write_agent_config beta 51830 52840 120000 '{"alpha": "10.99.1.1:52840"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"
  log "lifecycle: enrolled alpha v4=$ALPHA_V4 v6=$ALPHA_V6 and beta v4=$BETA_V4 v6=$BETA_V6"

  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
  sync_pair
  agent_status a alpha
  agent_status b beta

  log "-- lifecycle: mesh data path over IPv4 and IPv6 --"
  echo_udp_to b "$BETA_V4" 9301 a "$ALPHA_V4" "XNET-N2-LIFECYCLE-UDP-V4" 5000 "$WORK/life-udp-v4"
  echo_tcp_to b "$BETA_V4" 9302 a "$ALPHA_V4" "XNET-N2-LIFECYCLE-TCP-V4" 5000 "$WORK/life-tcp-v4"
  echo_udp_to b "$BETA_V6" 9303 a "$ALPHA_V6" "XNET-N2-LIFECYCLE-UDP-V6" 5000 "$WORK/life-udp-v6"
  echo_tcp_to b "$BETA_V6" 9304 a "$ALPHA_V6" "XNET-N2-LIFECYCLE-TCP-V6" 5000 "$WORK/life-tcp-v6"
  pass "N2-C-UNIT-001 lifecycle: mesh UDP/TCP echo works over IPv4 and IPv6 after enroll and sync"

  log "-- lifecycle: controller policy-set, dns-set and routes-set --"
  write_policy_allow_web
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-web.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set failed (exit $RUN_STATUS)"
  cat > "$WORK/zone.json" <<EOF
{"name": "mesh.xnet", "records": [
  {"name": "alpha.mesh.xnet", "kind": "A", "value": "$ALPHA_V4", "ttl_s": 30},
  {"name": "alpha.mesh.xnet", "kind": "AAAA", "value": "$ALPHA_V6", "ttl_s": 30},
  {"name": "beta.mesh.xnet", "kind": "A", "value": "$BETA_V4", "ttl_s": 30},
  {"name": "beta.mesh.xnet", "kind": "AAAA", "value": "$BETA_V6", "ttl_s": 30},
  {"name": "txt.mesh.xnet", "kind": "TXT", "value": "xnet-n2", "ttl_s": 60}
]}
EOF
  cat > "$WORK/split.json" <<EOF
[{"suffix": "corp.example", "servers": [{"address": "10.99.1.4", "port": 53, "family": "v4"}]}]
EOF
  chmod 600 "$WORK/zone.json" "$WORK/split.json"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" dns-set --config "$CTRL_CONF" --zone "$WORK/zone.json" --split "$WORK/split.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller dns-set failed (exit $RUN_STATUS)"
  cat > "$WORK/routes.json" <<EOF
[{"prefix": "10.30.0.0/24", "device": "beta"}]
EOF
  chmod 600 "$WORK/routes.json"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" routes-set --config "$CTRL_CONF" --routes "$WORK/routes.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller routes-set failed (exit $RUN_STATUS)"
  controller_status
  sync_pair
  for lc_file in policy.json zone.json split.json routes.json; do
    [ -f "$WORK/state/alpha/$lc_file" ] || fail "sync did not write state/alpha/$lc_file"
    [ -f "$WORK/state/beta/$lc_file" ] || fail "sync did not write state/beta/$lc_file"
  done
  log "lifecycle: synced payload files policy/zone/split/routes present for alpha and beta"
  ip netns exec a nft list tables 2>/dev/null | grep -q xnet || fail "policy firewall table xnet missing in alpha"
  ip netns exec b nft list tables 2>/dev/null | grep -q xnet || fail "policy firewall table xnet missing in beta"
  log "lifecycle: nft table xnet present in alpha and beta after policy sync"

  log "-- lifecycle: policy allows ssh/http and denies default --"
  echo_tcp_to b "$BETA_V4" 80 a "$ALPHA_V4" "XNET-N2-LIFECYCLE-HTTP" 5000 "$WORK/life-http"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 9000 "lifecycle-default"
  pass "N2-C-UNIT-001 lifecycle: synced policy allows TCP 80 and denies unlisted TCP 9000"

  log "-- lifecycle: restore allow-all policy before rotation and revocation --"
  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
  sync_pair

  log "-- lifecycle: rotate alpha --"
  al_old_gen=$ALPHA_GEN
  al_before_cfg=$(sha256sum "$WORK/config/alpha.json" | cut -d' ' -f1)
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/agent.xsh" rotate --agent "$WORK/config/alpha.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent rotate failed for alpha (exit $RUN_STATUS)"
  printf '%s\n' "$RUN_OUT" | grep -q '^rotated device=alpha' || fail "rotate output lacks rotated line: $RUN_OUT"
  al_after_cfg=$(sha256sum "$WORK/config/alpha.json" | cut -d' ' -f1)
  [ "$al_before_cfg" != "$al_after_cfg" ] || fail "rotate did not update alpha agent config"
  agent_sync a alpha
  al_new_gen=$ALPHA_GEN
  [ "$al_new_gen" -gt "$al_old_gen" ] || fail "rotation did not advance map generation ($al_old_gen -> $al_new_gen)"
  controller_status
  sync_pair
  echo_tcp_to b "$BETA_V4" 9306 a "$ALPHA_V4" "XNET-N2-LIFECYCLE-ROTATED-TCP" 5000 "$WORK/life-rot-tcp"
  pass "N2-C-UNIT-001 lifecycle: alpha rotation advanced generation ($al_old_gen -> $al_new_gen) and data path still works"

  log "-- lifecycle: revoke beta --"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device beta
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke failed for beta (exit $RUN_STATUS)"
  agent_sync a alpha
  agent_status a alpha
  a_peers=$(ip netns exec a wg show wg0 peers 2>/dev/null || true)
  if [ -n "$a_peers" ]; then
    fail "alpha still has WireGuard peers after beta revocation: $a_peers"
  fi
  a_adapters=$(adapter_count_in_ns a)
  [ "$a_adapters" = "0" ] || fail "alpha still has $a_adapters adapter process(es) after beta revocation"
  if ip netns exec a ip route show 2>/dev/null | grep -q "$BETA_V4"; then
    fail "alpha still routes revoked beta address $BETA_V4"
  fi
  log "lifecycle: alpha map dropped beta; WireGuard peers=0 adapters=0 route to $BETA_V4 removed"
  agent_sync_expect_refused b beta
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 80 "lifecycle-revoked"
  controller_status
  pass "N2-C-UNIT-003 lifecycle: revocation drops beta from alpha map/dataplane and beta sync is refused"
  pass "N2-C-UNIT-001 lifecycle qualification passed"
}

write_acl_policy() {
  cat > "$WORK/policy-acl.json" <<EOF
{"rules": [
  {"id": "alpha-web-tcp", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 9000, "last": 9005}], "action": "accept"},
  {"id": "alpha-udp", "sources": ["alpha"], "destinations": ["beta"], "protocol": "udp", "ports": [{"first": 9100, "last": 9110}], "action": "accept"},
  {"id": "alpha-ping", "sources": ["alpha"], "destinations": ["beta"], "protocol": "icmp", "ports": [], "action": "accept"},
  {"id": "beta-return-tcp", "sources": ["beta"], "destinations": ["alpha"], "protocol": "tcp", "ports": [], "action": "accept"},
  {"id": "beta-return-udp", "sources": ["beta"], "destinations": ["alpha"], "protocol": "udp", "ports": [], "action": "accept"},
  {"id": "beta-return-icmp", "sources": ["beta"], "destinations": ["alpha"], "protocol": "icmp", "ports": [], "action": "accept"},
  {"id": "alpha-deny-db", "sources": ["alpha"], "destinations": ["beta"], "protocol": "tcp", "ports": [{"first": 5432, "last": 5432}], "action": "deny"}
]}
EOF
  chmod 600 "$WORK/policy-acl.json"
}

n2_acl_dataplane() {
  require_n2_control
  n2_topology
  hub_attach g 10.99.1.4/24
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 120000
  start_controller

  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  invite_device gamma "$WORK/invite-gamma.bin" 120000
  write_agent_config alpha 51830 52840 120000 '{"beta": "10.99.1.2:52840", "gamma": "10.99.1.4:52840"}'
  write_agent_config beta 51830 52840 120000 '{"alpha": "10.99.1.1:52840", "gamma": "10.99.1.4:52841"}'
  write_agent_config gamma 51830 52840 120000 '{"alpha": "10.99.1.1:52841", "beta": "10.99.1.2:52841"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"
  enroll_device g gamma "$WORK/invite-gamma.bin"

  agent_sync a alpha
  agent_sync b beta
  agent_sync g gamma
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9310 "acl-default-policy"
  pass "N2-C-NEG-001 ACL: controller default policy (no rules) denies mesh traffic by default"

  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
  agent_sync a alpha
  agent_sync b beta
  agent_sync g gamma
  echo_tcp_to b "$BETA_V4" 9300 g "$GAMMA_V4" "XNET-N2-ACL-GAMMA-PREFLIGHT" 5000 "$WORK/acl-gamma-preflight"
  log "acl: gamma reaches beta under temporary allow-all policy (dataplane path verified)"

  write_acl_policy
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-acl.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set failed (exit $RUN_STATUS)"
  agent_sync a alpha
  agent_sync b beta
  agent_sync g gamma
  ip netns exec b nft list tables 2>/dev/null | grep -q xnet || fail "policy firewall table xnet missing in beta"
  log "acl: synced controller policy to alpha, beta and gamma; nft table xnet applied in beta"

  log "-- N2-C-NEG-001: allowed ports and IPv6 reachability --"
  echo_tcp_to b "$BETA_V4" 9000 a "$ALPHA_V4" "XNET-N2-ACL-ALLOW-TCP4" 5000 "$WORK/acl-tcp4"
  echo_tcp_to b "$BETA_V6" 9005 a "$ALPHA_V6" "XNET-N2-ACL-ALLOW-TCP6" 5000 "$WORK/acl-tcp6"
  echo_udp_to b "$BETA_V4" 9105 a "$ALPHA_V4" "XNET-N2-ACL-ALLOW-UDP4" 5000 "$WORK/acl-udp4"
  echo_udp_to b "$BETA_V6" 9110 a "$ALPHA_V6" "XNET-N2-ACL-ALLOW-UDP6" 5000 "$WORK/acl-udp6"
  pass "N2-C-NEG-001 ACL: allowed TCP/UDP ports reach beta over IPv4 and IPv6 with reply return path"

  log "-- N2-C-NEG-001: denied ports, IPv6 negatives and default deny --"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 9006 "acl-tcp-v4"
  expect_tcp_denied a "$ALPHA_V6" b "$BETA_V6" 9006 "acl-tcp-v6"
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9111 "acl-udp-v4"
  expect_udp_denied a "$ALPHA_V6" b "$BETA_V6" 9111 "acl-udp-v6"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 22 "acl-default-tcp"
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 53 "acl-default-udp"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 5432 "acl-explicit-deny"
  pass "N2-C-NEG-001 ACL: denied ports and default-deny dropped on IPv4 and IPv6"

  log "-- N2-C-NEG-001: unlisted source gamma refused --"
  expect_tcp_denied g "$GAMMA_V4" b "$BETA_V4" 9000 "acl-unlisted-source"
  expect_udp_denied g "$GAMMA_V4" b "$BETA_V4" 9105 "acl-unlisted-source-udp"
  pass "N2-C-NEG-001 ACL: unlisted source gamma is refused to beta allowed ports"

  log "-- N2-C-NEG-001: unbound/spoofed source refused --"
  ip netns exec g ip addr add "$ALPHA_V4/32" dev lo
  expect_udp_denied g "$ALPHA_V4" b "$BETA_V4" 9105 "acl-spoofed-source"
  ip netns exec g ip addr del "$ALPHA_V4/32" dev lo
  pass "N2-C-NEG-001 ACL: source address not bound to the authenticated peer is refused"

  log "-- N2-C-NEG-001: revoked peer denied --"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device gamma
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke failed for gamma (exit $RUN_STATUS)"
  agent_sync b beta
  b_peers=$(ip netns exec b wg show wg0 peers 2>/dev/null | wc -l | tr -d ' ')
  [ "$b_peers" = "1" ] || fail "beta WireGuard peers after gamma revocation should be 1 (alpha), got $b_peers"
  b_adapters=$(adapter_count_in_ns b)
  [ "$b_adapters" = "1" ] || fail "beta adapters after gamma revocation should be 1 (alpha), got $b_adapters"
  agent_sync_expect_refused g gamma
  expect_tcp_denied g "$GAMMA_V4" b "$BETA_V4" 9000 "acl-revoked-peer"
  echo_tcp_to b "$BETA_V4" 9000 a "$ALPHA_V4" "XNET-N2-ACL-REVOKED-STILL-OK" 5000 "$WORK/acl-after-revoke"
  pass "N2-C-NEG-001 ACL: revoked gamma is dropped from beta map/dataplane, refused sync and denied traffic; alpha still works"
  pass "N2-C-NEG-001 ACL dataplane qualification passed"
}

n2_dns() {
  require_n2_dns
  n2_topology
  hub_attach u 10.99.1.4/24
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 120000
  start_controller

  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 120000 '{"beta": "10.99.1.2:52840"}'
  write_agent_config beta 51830 52840 120000 '{"alpha": "10.99.1.1:52840"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"

  cat > "$WORK/zone.json" <<EOF
{"name": "mesh.xnet", "records": [
  {"name": "alpha.mesh.xnet", "kind": "A", "value": "$ALPHA_V4", "ttl_s": 30},
  {"name": "alpha.mesh.xnet", "kind": "AAAA", "value": "$ALPHA_V6", "ttl_s": 30},
  {"name": "beta.mesh.xnet", "kind": "A", "value": "$BETA_V4", "ttl_s": 30},
  {"name": "beta.mesh.xnet", "kind": "AAAA", "value": "$BETA_V6", "ttl_s": 30},
  {"name": "txt.mesh.xnet", "kind": "TXT", "value": "xnet-n2-dns", "ttl_s": 60}
]}
EOF
  cat > "$WORK/split.json" <<EOF
[{"suffix": "corp.example", "servers": [{"address": "10.99.1.4", "port": 5353, "family": "v4"}]}]
EOF
  cat > "$WORK/split-overlap-zone.json" <<EOF
[
  {"suffix": "corp.example", "servers": [{"address": "10.99.1.4", "port": 5353, "family": "v4"}]},
  {"suffix": "mesh.xnet", "servers": [{"address": "10.99.1.4", "port": 5353, "family": "v4"}]}
]
EOF
  cat > "$WORK/split-overlap-nested.json" <<EOF
[
  {"suffix": "corp.example", "servers": [{"address": "10.99.1.4", "port": 5353, "family": "v4"}]},
  {"suffix": "db.corp.example", "servers": [{"address": "10.99.1.4", "port": 5353, "family": "v4"}]}
]
EOF
  chmod 600 "$WORK/zone.json" "$WORK/split.json" "$WORK/split-overlap-zone.json" "$WORK/split-overlap-nested.json"

  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" dns-set --config "$CTRL_CONF" --zone "$WORK/zone.json" --split "$WORK/split.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller dns-set valid configuration failed (exit $RUN_STATUS)"
  controller_status

  log "-- N2-C-UNIT-004: controller overlap refusal --"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" dns-set --config "$CTRL_CONF" --zone "$WORK/zone.json" --split "$WORK/split-overlap-zone.json"
  if [ "$RUN_STATUS" -eq 0 ]; then
    fail "controller accepted split suffix overlapping the mesh zone"
  fi
  log "dns-set-overlap-zone-refused: exit=$RUN_STATUS"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" dns-set --config "$CTRL_CONF" --zone "$WORK/zone.json" --split "$WORK/split-overlap-nested.json"
  if [ "$RUN_STATUS" -eq 0 ]; then
    fail "controller accepted overlapping split suffixes"
  fi
  log "dns-set-overlap-nested-refused: exit=$RUN_STATUS"
  pass "N2-C-UNIT-004 DNS: controller refused overlapping split configurations"

  agent_sync b beta
  for df_file in zone.json split.json; do
    [ -f "$WORK/state/beta/$df_file" ] || fail "sync did not write state/beta/$df_file"
  done
  log "-- N2-C-UNIT-004: mesh DNS server and split upstream --"
  ip netns exec u "$XSH" "$DNS_STUB" 10.99.1.4 5353 192.0.2.99 2001:db8::99 \
    >"$WORK/dns-stub.out" 2>"$WORK/dns-stub.err" &
  STUB_PID=$!
  BG_PIDS="$BG_PIDS $STUB_PID"
  wait_udp_listener u 5353 "$STUB_PID" "$WORK/dns-stub.err" dns-stub
  log "dns-stub-ready: $(tr '\n' ';' < "$WORK/dns-stub.out")"

  ip netns exec b "$XSH" "$ROOT/src/dns/server.xsh" \
    --zone "$WORK/state/beta/zone.json" --split "$WORK/state/beta/split.json" \
    --listen 127.0.0.1:5353 --upstream 10.99.1.4:5353 >"$WORK/dns-server.log" 2>&1 &
  DNS_PID=$!
  BG_PIDS="$BG_PIDS $DNS_PID"
  wait_udp_listener b 5353 "$DNS_PID" "$WORK/dns-server.log" dns-server

  dns_expect() {
    de_name=$1
    de_type=$2
    de_label=$3
    shift 3
    capture_cmd ip netns exec b "$XSH" "$DNS_CLIENT" 127.0.0.1 5353 "$de_name" "$de_type"
    [ "$RUN_STATUS" -eq 0 ] || fail "DNS query failed ($de_label): $de_name $de_type"
    for de_expect in "$@"; do
      if ! printf '%s\n' "$RUN_OUT" | grep -qF "$de_expect"; then
        fail "DNS query ($de_label) missing '$de_expect': $RUN_OUT"
      fi
    done
    log "dns-query-ok: $de_label name=$de_name type=$de_type"
  }

  dns_expect "alpha.mesh.xnet" A "mesh-a" "rcode=0 answers=1" "answer A $ALPHA_V4"
  dns_expect "alpha.mesh.xnet" AAAA "mesh-aaaa" "rcode=0 answers=1" "answer AAAA $ALPHA_V6"
  dns_expect "ALPHA.Mesh.Xnet." A "mesh-canonical" "rcode=0 answers=1" "answer A $ALPHA_V4"
  dns_expect "beta.mesh.xnet" A "mesh-beta" "rcode=0 answers=1" "answer A $BETA_V4"
  dns_expect "missing.mesh.xnet" A "mesh-unknown" "rcode=3 answers=0"
  dns_expect "txt.mesh.xnet" TXT "mesh-txt" "rcode=0 answers=1" "answer TXT xnet-n2-dns"
  dns_expect "db.corp.example" A "split-forward" "rcode=0 answers=1" "answer A 192.0.2.99"
  dns_expect "DB.Corp.Example." A "split-canonical" "rcode=0 answers=1" "answer A 192.0.2.99"
  dns_expect "svc.corp.example" AAAA "split-forward-aaaa" "rcode=0 answers=1" "answer AAAA 2001:db8::99"
  pass "N2-C-UNIT-004 DNS: mesh A/AAAA/TXT answers, NXDOMAIN, canonicalization and split forwarding passed"

  stub_log=$(cat "$WORK/dns-stub.out")
  log "dns-stub-log: $(printf '%s' "$stub_log" | tr '\n' ';')"
  if printf '%s\n' "$stub_log" | grep -q '^query alpha\.mesh\.xnet '; then
    fail "mesh query alpha.mesh.xnet leaked to the split upstream stub"
  fi
  if printf '%s\n' "$stub_log" | grep -q '^query missing\.mesh\.xnet '; then
    fail "unknown mesh query leaked to the split upstream stub"
  fi
  if ! printf '%s\n' "$stub_log" | grep -q '^query db\.corp\.example A$'; then
    fail "split query db.corp.example was not forwarded to the upstream stub"
  fi
  if ! printf '%s\n' "$stub_log" | grep -q '^query svc\.corp\.example AAAA$'; then
    fail "split query svc.corp.example AAAA was not forwarded to the upstream stub"
  fi
  pass "N2-C-UNIT-004 DNS: split queries reached the upstream stub and mesh queries never did"

  kill "$DNS_PID" 2>/dev/null || true
  kill "$STUB_PID" 2>/dev/null || true
  wait "$DNS_PID" 2>/dev/null || true
  wait "$STUB_PID" 2>/dev/null || true
  pass "N2-C-UNIT-004 DNS qualification passed"
}

n2_routes() {
  require_n2_control
  n2_topology
  ns_add lan
  veth_pair b lan0 lan eth0
  addr_add b 10.20.0.1/24 lan0
  iface_up b lan0
  addr_add lan 10.20.0.2/24 eth0
  iface_up lan eth0
  run ip -n lan route add default via 10.20.0.1
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 120000
  start_controller

  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 120000 '{"beta": "10.99.1.2:52840"}'
  write_agent_config beta 51830 52840 120000 '{"alpha": "10.99.1.1:52840"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"

  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set failed (exit $RUN_STATUS)"
  ip netns exec b sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || \
    ip netns exec b sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
  ipf=$(ip netns exec b cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || printf unknown)
  [ "$ipf" = "1" ] || fail "IPv4 forwarding not enabled in beta namespace (got $ipf)"
  log "routes: beta lab ip_forward=1 and lan0=10.20.0.1/24 lan-host=10.20.0.2/24"
  sync_pair

  log "-- N2-C-UNIT-005: controller refuses overlap, shadow, default and unknown-device routes --"
  cat > "$WORK/routes-overlap.json" <<EOF
[{"prefix": "10.20.0.0/16", "device": "beta"}, {"prefix": "10.20.5.0/24", "device": "alpha"}]
EOF
  cat > "$WORK/routes-shadow.json" <<EOF
[{"prefix": "100.64.0.0/16", "device": "beta"}]
EOF
  cat > "$WORK/routes-default.json" <<EOF
[{"prefix": "0.0.0.0/0", "device": "beta"}]
EOF
  cat > "$WORK/routes-default6.json" <<EOF
[{"prefix": "::/0", "device": "beta"}]
EOF
  cat > "$WORK/routes-unknown.json" <<EOF
[{"prefix": "10.20.0.0/24", "device": "ghost"}]
EOF
  cat > "$WORK/routes.json" <<EOF
[{"prefix": "10.20.0.0/24", "device": "beta"}]
EOF
  chmod 600 "$WORK"/routes-*.json "$WORK/routes.json"
  for rr_bad in overlap shadow default default6 unknown; do
    capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" routes-set --config "$CTRL_CONF" --routes "$WORK/routes-$rr_bad.json"
    if [ "$RUN_STATUS" -eq 0 ]; then
      fail "controller accepted invalid route configuration: $rr_bad"
    fi
    log "routes-set-refused: $rr_bad exit=$RUN_STATUS"
  done
  pass "N2-C-UNIT-005 routes: controller refused overlapping, shadowing, default IPv4/IPv6 and unknown-device routes"

  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" routes-set --config "$CTRL_CONF" --routes "$WORK/routes.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller routes-set valid configuration failed (exit $RUN_STATUS)"
  agent_sync b beta
  agent_sync a alpha
  grep -q '10.20.0.0/24' "$WORK/state/alpha/routes.json" || fail "alpha routes.json lacks 10.20.0.0/24"
  grep -q '10.20.0.0/24' "$WORK/state/beta/routes.json" || fail "beta routes.json lacks 10.20.0.0/24"
  a_route_get=$(ip netns exec a ip route get 10.20.0.2 2>&1 || true)
  log "routes-get-alpha: $a_route_get"
  printf '%s\n' "$a_route_get" | grep -q 'dev wg0' || fail "alpha route to 10.20.0.2 does not use wg0: $a_route_get"
  a_allowed=$(ip netns exec a wg show wg0 allowed-ips 2>/dev/null || true)
  log "routes-allowed-ips-alpha: $(printf '%s' "$a_allowed" | tr '\n' ';')"
  printf '%s\n' "$a_allowed" | grep -q '10.20.0.0/24' || fail "alpha WireGuard allowed-ips lacks subnet route 10.20.0.0/24"
  b_lan_addr=$(ip netns exec b ip addr show dev lan0 2>/dev/null || true)
  printf '%s\n' "$b_lan_addr" | grep -q '10.20.0.1/24' || fail "beta lan0 address 10.20.0.1/24 missing"
  b_lan_route=$(ip netns exec b ip route show 2>/dev/null || true)
  printf '%s\n' "$b_lan_route" | grep -q '10.20.0.0/24 dev lan0' || fail "beta lan0 connected route 10.20.0.0/24 missing"
  log "-- N2-C-UNIT-005: a reaches lan host 10.20.0.2 through wg0 --"
  start_udp_server lan 10.20.0.2 9601 1 5000 "$WORK/route-lan-udp.srv"
  run_udp_client a "$ALPHA_V4" 0 10.20.0.2 9601 1 5000 "$WORK/route-lan-udp.cli"
  finish_udp_server
  grep -q '^reply ' "$WORK/route-lan-udp.cli" || fail "UDP echo to lan host failed"
  grep -q "^recv 1 $ALPHA_V4 " "$WORK/route-lan-udp.srv" || {
    cat "$WORK/route-lan-udp.srv" >&2
    fail "lan host did not observe alpha mesh source address $ALPHA_V4"
  }
  echo_tcp_to lan 10.20.0.2 9602 a "$ALPHA_V4" "XNET-N2-ROUTES-LAN-TCP" 5000 "$WORK/route-lan-tcp"
  pass "N2-C-UNIT-005 routes: alpha reached 10.20.0.2 over wg0 with mesh source preserved (UDP/TCP)"
  pass "N2-C-UNIT-005 subnet route qualification passed"
}

n2_expiry_outage() {
  require_n2_control
  n2_topology
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 12000
  start_controller

  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 12000 '{"beta": "10.99.1.2:52840"}'
  write_agent_config beta 51830 52840 12000 '{"alpha": "10.99.1.1:52840"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"
  write_policy_allow_all
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
  sync_pair
  echo_udp_to b "$BETA_V4" 9701 a "$ALPHA_V4" "XNET-N2-EXPIRY-BEFORE" 4000 "$WORK/expiry-before"
  log "expiry: controller lease_ms=12000, baseline mesh echo works"

  log "-- expiry: stop controller; paths persist only within lease --"
  stop_controller
  echo_udp_to b "$BETA_V4" 9702 a "$ALPHA_V4" "XNET-N2-EXPIRY-WITHIN-LEASE" 4000 "$WORK/expiry-within"
  pass "lease expiry: authorized paths remain usable immediately after controller stop"

  log "expiry: waiting 13s for the 12s lease window to elapse"
  sleep 13
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/alpha.json"
  log "expiry-alpha-sync: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=alpha lease-expired'; then
    fail "node sync after lease expiry did not report lease-expired: $RUN_OUT"
  fi
  capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/beta.json"
  log "expiry-beta-sync: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=beta lease-expired'; then
    fail "beta sync after lease expiry did not report lease-expired: $RUN_OUT"
  fi
  a_peers=$(ip netns exec a wg show wg0 peers 2>/dev/null || true)
  if [ -n "$a_peers" ]; then
    fail "alpha still has WireGuard peers after lease expiry: $a_peers"
  fi
  a_adapters=$(adapter_count_in_ns a)
  [ "$a_adapters" = "0" ] || fail "alpha still has $a_adapters adapters after lease expiry"
  if ip netns exec a ip route show 2>/dev/null | grep -q "$BETA_V4"; then
    fail "alpha still routes beta address after lease expiry"
  fi
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9703 "expiry-after-lease"
  expect_tcp_denied a "$ALPHA_V4" b "$BETA_V4" 9704 "expiry-after-lease-tcp"
  pass "lease expiry: peers, routes and adapters removed at lease expiry and traffic fails"

  log "-- expiry: restart controller; expired lease stays refused, no unauthorized resumption --"
  pre_al_gen=$ALPHA_GEN
  start_controller
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/agent.xsh" sync --agent "$WORK/config/alpha.json"
  log "expiry-alpha-after-restart: exit=$RUN_STATUS output=$(printf '%s' "$RUN_OUT" | tr '\n' ';')"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^sync device=alpha lease-expired'; then
    fail "expired alpha lease unexpectedly resumed after controller restart: $RUN_OUT"
  fi
  [ "$(adapter_count_in_ns a)" = "0" ] || fail "alpha gained adapters after expired-lease sync"
  expect_udp_denied a "$ALPHA_V4" b "$BETA_V4" 9705 "expiry-after-restart-refused"
  pass "N3-E-NEG-001 controller side: lease expiry bounded authority; controller restart did not silently renew an expired lease"

  log "-- expiry: recover by revoking expired devices and re-enrolling with fresh invitations --"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device alpha
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke alpha after expiry failed"
  capture_cmd "$XSH" "$ROOT/src/control/controller.xsh" revoke --config "$CTRL_CONF" --device beta
  [ "$RUN_STATUS" -eq 0 ] || fail "controller revoke beta after expiry failed"
  old_alpha_v4=$ALPHA_V4
  old_alpha_v6=$ALPHA_V6
  old_beta_v4=$BETA_V4
  invite_device alpha "$WORK/invite-alpha-reenroll.bin" 120000
  invite_device beta "$WORK/invite-beta-reenroll.bin" 120000
  enroll_device a alpha "$WORK/invite-alpha-reenroll.bin"
  enroll_device b beta "$WORK/invite-beta-reenroll.bin"
  sync_pair
  [ "$ALPHA_GEN" -gt "$pre_al_gen" ] || fail "re-enrollment sync did not advance generation ($pre_al_gen -> $ALPHA_GEN)"
  [ "$ALPHA_V4" != "$old_alpha_v4" ] || fail "re-enrollment did not allocate a fresh alpha address ($ALPHA_V4)"
  [ "$BETA_V4" != "$old_beta_v4" ] || fail "re-enrollment did not allocate a fresh beta address ($BETA_V4)"
  a_addrs=$(ip netns exec a ip addr show dev wg0 2>/dev/null || true)
  log "expiry-reenroll-state: alpha-route=$(ip netns exec a ip route get "$BETA_V4" 2>&1 | tr '\n' ';') alpha-wg-peers=$(ip netns exec a wg show wg0 peers 2>/dev/null | wc -l | tr -d ' ') alpha-old-v4-present=$(printf '%s\n' "$a_addrs" | grep -c "$old_alpha_v4/" || true) alpha-old-v6-present=$(printf '%s\n' "$a_addrs" | grep -c "$old_alpha_v6/" || true) beta-nft=$(ip netns exec b nft list table inet xnet 2>/dev/null | tr '\n' ';')"
  if printf '%s\n' "$a_addrs" | grep -q "$old_alpha_v4/"; then
    fail "stale self address $old_alpha_v4 remains on alpha wg0 after re-enrollment"
  fi
  if printf '%s\n' "$a_addrs" | grep -q "$old_alpha_v6/"; then
    fail "stale self address $old_alpha_v6 remains on alpha wg0 after re-enrollment"
  fi
  printf '%s\n' "$a_addrs" | grep -q "$ALPHA_V4/32" || fail "fresh alpha address $ALPHA_V4 missing on wg0"
  pass "N2 lease expiry recovery: re-enrollment removed stale self addresses ($old_alpha_v4/$old_alpha_v6) and installed fresh ones"
  echo_udp_to b "$BETA_V4" 9706 a "$ALPHA_V4" "XNET-N2-EXPIRY-RESUMED-UDP" 5000 "$WORK/expiry-resumed-udp"
  echo_tcp_to b "$BETA_V4" 9707 a "$ALPHA_V4" "XNET-N2-EXPIRY-RESUMED-TCP" 5000 "$WORK/expiry-resumed-tcp"
  controller_status
  pass "N2 lease expiry recovery: revoke plus fresh enrollment restored access (generation $pre_al_gen -> $ALPHA_GEN)"
  pass "N2 lease expiry and controller outage qualification passed"
}

if [ $# -eq 0 ]; then
  set -- n2-enrollment-lifecycle n2-acl-dataplane n2-dns n2-routes n2-expiry-outage
fi
for section in "$@"; do
  case "$section" in
    n2-enrollment-lifecycle) run_section n2-enrollment-lifecycle n2-enrollment-lifecycle.txt n2_enrollment_lifecycle ;;
    n2-acl-dataplane) run_section n2-acl-dataplane n2-acl.txt n2_acl_dataplane ;;
    n2-dns) run_section n2-dns n2-dns.txt n2_dns ;;
    n2-routes) run_section n2-routes n2-routes.txt n2_routes ;;
    n2-expiry-outage) run_section n2-expiry-outage n2-expiry-outage.txt n2_expiry_outage ;;
    *) fail "unknown N2 harness section: $section" ;;
  esac
done
log "ALL N2 SECTIONS PASSED: $*"
