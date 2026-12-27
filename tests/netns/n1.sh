#!/bin/sh
# xnet N1 independent qualification harness (lane E). Runs as root inside the
# pinned privileged Alpine container built from tests/netns/Dockerfile, with
# --network none and the repository staged read-only at /xnet.
#
# Sections:
#   selfcheck         config fixture validation, harness topology and probe dry run
#   teardown-restart  N1-E-NETNS-004 clean teardown and restart
#   zero-plaintext    N1-E-NEG-001 zero plaintext on physical links
#
# Usage: sh tests/netns/n1.sh [section ...]
# Receipts are written to $XNET_RECEIPT_DIR (default under $TMPDIR).
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

NETNS_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=${XNET_ROOT:-$(CDPATH='' cd -- "$NETNS_DIR/../.." && pwd)}
XSH=${XNET_XSH:-/xsh}
RECEIPT_DIR=${XNET_RECEIPT_DIR:-${TMPDIR:-/tmp}/xnet-n1-receipts}
BASE_IMAGE="alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
PROBE="$NETNS_DIR/udp_probe"
N1_DIR="$ROOT/tests/n1"
PROBE_N1="$N1_DIR/probe"
HTTP_SERVER="$N1_DIR/http_server"
VALIDATE_CONFIG="$N1_DIR/validate_config"
export XSH_MODULE_PATH="$ROOT/src"

WORK=""
NETNS_LIST=""
CAPTURE_PIDS=""
CAPTURE_PID=""
CAP_LAST_PID=""
SERVER_PID=""
HTTP_PID=""
SSHD_PID=""
VETH_COUNTER=0
BG_PIDS=""
RUN_OUT=""
RUN_STATUS=0
ADAPTER_BIN=""
SECTION_CONF_ALPHA=""
SECTION_CONF_BETA=""
KEYS_DIR=""
SSH_DIR=""
POL_DIR=""

. "$NETNS_DIR/lib.sh"

log() { printf '%s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

environment_header() {
  log "== environment =="
  log "xnet-commit: ${XNET_COMMIT:-not-provided}"
  log "xnet-image-id: ${XNET_IMAGE_ID:-not-provided}"
  log "xnet-root: $ROOT"
  log "base-image: $BASE_IMAGE"
  log "kernel: $(uname -s) $(uname -r) $(uname -m)"
  log "alpine-release: $(cat /etc/alpine-release 2>/dev/null || printf unknown)"
  log "host-netns: $(readlink /proc/self/ns/net)"
  log "host-links: $(ip -brief link | tr '\n' ';')"
  log "apk-iproute2: $(apk info -e iproute2 2>/dev/null || printf absent)"
  log "apk-wireguard-tools: $(apk info -e wireguard-tools 2>/dev/null || printf absent)"
  log "apk-nftables: $(apk info -e nftables 2>/dev/null || printf absent)"
  log "apk-tcpdump: $(apk info -e tcpdump 2>/dev/null || printf absent)"
  log "apk-openssh: $(apk info -e openssh 2>/dev/null || printf absent)"
  log "apk-busybox: $(apk info -e busybox 2>/dev/null || printf absent)"
  log "apk-curl: $(apk info -e curl 2>/dev/null || printf absent)"
  log "apk-build-base: $(apk info -e build-base 2>/dev/null || printf absent)"
  log "iproute2-version: $(if command -v ip >/dev/null 2>&1; then ip -V 2>&1 | head -1; else printf absent; fi)"
  log "wg-version: $(if command -v wg >/dev/null 2>&1; then wg --version 2>&1 | head -1; else printf absent; fi)"
  log "nft-version: $(if command -v nft >/dev/null 2>&1; then nft --version 2>&1 | head -1; else printf absent; fi)"
  log "tcpdump-version: $(if command -v tcpdump >/dev/null 2>&1; then tcpdump --version 2>&1 | head -1; else printf absent; fi)"
  log "ssh-version: $(if command -v ssh >/dev/null 2>&1; then ssh -V 2>&1 | head -1; else printf absent; fi)"
  log "curl-version: $(if command -v curl >/dev/null 2>&1; then curl --version 2>&1 | head -1; else printf absent; fi)"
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

require_tools_base() {
  for rt in ip wg nft tcpdump find grep awk sed tr od wc cat ls readlink mktemp sha256sum timeout; do
    require_tool "$rt"
  done
  [ -x "$XSH" ] || fail "missing executable xsh: $XSH"
}

require_compiler() {
  if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
    fail "missing required C compiler (cc/gcc)"
  fi
}

require_tools_node() {
  require_tools_base
  require_compiler
  require_file "$ROOT/native/adapter/build.sh"
  require_file "$ROOT/src/node/node.xsh"
  require_file "$ROOT/src/policy/apply_firewall.xsh"
  require_file "$ROOT/src/policy/firewall.xsh"
  require_file "$PROBE_N1"
  require_file "$HTTP_SERVER"
  require_file "$VALIDATE_CONFIG"
}

require_tools_zero() {
  require_tools_node
  for rt in ssh sshd ssh-keygen curl; do
    require_tool "$rt"
  done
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

adapters_assert_none() {
  an_pids=$(adapter_all_pids)
  if [ -n "$an_pids" ]; then
    log "leftover-adapter-pids: $(printf '%s' "$an_pids" | tr '\n' ',')"
    fail "adapter processes remain in the container"
  fi
  log "adapters-none: container"
}

cleanup_section() {
  cs_status=$?
  trap - EXIT INT TERM
  set +e
  for cs_pid in $BG_PIDS $CAPTURE_PIDS; do
    kill "$cs_pid" 2>/dev/null || true
  done
  if [ -n "$SECTION_CONF_ALPHA" ] && ns_exists a; then
    ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_ALPHA" >/dev/null 2>&1 || true
  fi
  if [ -n "$SECTION_CONF_BETA" ] && ns_exists b; then
    ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_BETA" >/dev/null 2>&1 || true
  fi
  for cs_pid in $(adapter_all_pids); do
    kill "$cs_pid" 2>/dev/null || true
    kill -9 "$cs_pid" 2>/dev/null || true
  done
  for cs_ns in $NETNS_LIST; do
    ip netns del "$cs_ns" 2>/dev/null || true
  done
  for cs_pid in $BG_PIDS $CAPTURE_PIDS; do
    kill -9 "$cs_pid" 2>/dev/null || true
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
    CAP_LAST_PID=""
    SERVER_PID=""
    HTTP_PID=""
    SSHD_PID=""
    VETH_COUNTER=0
    BG_PIDS=""
    WORK=""
    ADAPTER_BIN=""
    SECTION_CONF_ALPHA=""
    SECTION_CONF_BETA=""
    KEYS_DIR=""
    SSH_DIR=""
    POL_DIR=""
    trap cleanup_section EXIT INT TERM
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/xnet-n1-${rs_name}.XXXXXX")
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

n1_topology() {
  top_gamma=$1
  ns_add hub
  ns_add a
  ns_add b
  run ip -n hub link add br0 type bridge
  run ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  iface_up hub br0
  veth_pair hub p-a a eth0
  run ip -n hub link set p-a master br0
  iface_up hub p-a
  veth_pair hub p-b b eth0
  run ip -n hub link set p-b master br0
  iface_up hub p-b
  addr_add a 10.99.1.1/24 eth0
  addr_add b 10.99.1.2/24 eth0
  iface_up a eth0
  iface_up b eth0
  if [ "$top_gamma" = yes ]; then
    ns_add c
    veth_pair hub p-c c eth0
    run ip -n hub link set p-c master br0
    iface_up hub p-c
    addr_add c 10.99.1.3/24 eth0
    iface_up c eth0
    log "topology: hub bridge br0; a=10.99.1.1/24 b=10.99.1.2/24 c=10.99.1.3/24"
  else
    log "topology: hub bridge br0; a=10.99.1.1/24 b=10.99.1.2/24"
  fi
}

n1_generate_keys() {
  KEYS_DIR="$WORK/keys"
  mkdir -p "$KEYS_DIR"
  chmod 700 "$KEYS_DIR"
  for kg_dev in alpha beta gamma; do
    wg genkey > "$KEYS_DIR/$kg_dev.key"
    chmod 600 "$KEYS_DIR/$kg_dev.key"
    wg pubkey < "$KEYS_DIR/$kg_dev.key" > "$KEYS_DIR/$kg_dev.pub"
  done
  log "keys: generated dev-only WireGuard keypairs for alpha, beta, gamma (private keys not recorded)"
}

check_config_perms() {
  ccp_dir=$1
  for ccp_name in alpha.json beta.json; do
    ccp_path="$ccp_dir/$ccp_name"
    ccp_kind=$(stat -c '%F' "$ccp_path")
    ccp_uid=$(stat -c '%u' "$ccp_path")
    ccp_mode=$(stat -c '%a' "$ccp_path")
    [ "$ccp_kind" = "regular file" ] || fail "config $ccp_path is $ccp_kind, expected regular file"
    [ "$ccp_uid" = "0" ] || fail "config $ccp_path is owned by uid $ccp_uid, expected 0"
    [ "$ccp_mode" = "600" ] || fail "config $ccp_path has mode $ccp_mode, expected 600"
  done
  log "config-permissions: alpha.json=$(stat -c '%u:%a %F' "$ccp_dir/alpha.json") beta.json=$(stat -c '%u:%a %F' "$ccp_dir/beta.json")"
}

check_state_dir_perms() {
  csd_dir=$1
  csd_kind=$(stat -c '%F' "$csd_dir")
  csd_uid=$(stat -c '%u' "$csd_dir")
  csd_mode=$(stat -c '%a' "$csd_dir")
  [ "$csd_kind" = "directory" ] || fail "state_dir $csd_dir is $csd_kind, expected directory"
  [ "$csd_uid" = "0" ] || fail "state_dir $csd_dir is owned by uid $csd_uid, expected 0"
  [ "$csd_mode" = "700" ] || fail "state_dir $csd_dir has mode $csd_mode, expected 700"
  log "state-dir-permissions: $csd_dir uid=$csd_uid mode=$csd_mode"
}

check_adapter_binary_perms() {
  cab_kind=$(stat -c '%F' "$ADAPTER_BIN")
  cab_uid=$(stat -c '%u' "$ADAPTER_BIN")
  cab_mode=$(stat -c '%a' "$ADAPTER_BIN")
  cab_perm=$((0$cab_mode))
  [ "$cab_kind" = "regular file" ] || fail "adapter_binary $ADAPTER_BIN is $cab_kind, expected regular file"
  [ "$cab_uid" = "0" ] || fail "adapter_binary $ADAPTER_BIN is owned by uid $cab_uid, expected 0"
  if [ $((cab_perm & 0022)) -ne 0 ]; then
    fail "adapter_binary $ADAPTER_BIN is group or world writable (mode $cab_mode)"
  fi
  if [ $((cab_perm & 0100)) -eq 0 ]; then
    fail "adapter_binary $ADAPTER_BIN is not owner executable (mode $cab_mode)"
  fi
  log "adapter-binary-permissions: $ADAPTER_BIN uid=$cab_uid mode=$cab_mode"
}

n1_write_configs() {
  wc_gamma=$1
  wc_dir=$2
  WC_STATE="$WORK/state"
  mkdir -p "$wc_dir" "$WC_STATE/alpha" "$WC_STATE/beta" "$WC_STATE/gamma"
  chmod 700 "$wc_dir" "$WC_STATE" "$WC_STATE/alpha" "$WC_STATE/beta" "$WC_STATE/gamma"
  if [ "$wc_gamma" = yes ]; then
    wc_alpha_routes='["100.64.0.2/32", "fd00::2/128", "100.64.0.3/32", "fd00::3/128"]'
  else
    wc_alpha_routes='["100.64.0.2/32", "fd00::2/128"]'
  fi
  wc_alpha_priv=$(cat "$KEYS_DIR/alpha.key")
  wc_alpha_pub=$(cat "$KEYS_DIR/alpha.pub")
  wc_beta_priv=$(cat "$KEYS_DIR/beta.key")
  wc_beta_pub=$(cat "$KEYS_DIR/beta.pub")
  wc_gamma_pub=$(cat "$KEYS_DIR/gamma.pub")
  {
    cat <<EOF
{
  "device": "alpha",
  "interface": "wg0",
  "private_key": "$wc_alpha_priv",
  "listen_port": 51820,
  "addresses": ["100.64.0.1/32", "fd00::1/128"],
  "routes": $wc_alpha_routes,
  "peers": [
    {
      "device": "beta",
      "public_key": "$wc_beta_pub",
      "allowed_ips": ["100.64.0.2/32", "fd00::2/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.2:51822"
      }
    }
EOF
    if [ "$wc_gamma" = yes ]; then
      cat <<EOF
    ,
    {
      "device": "gamma",
      "public_key": "$wc_gamma_pub",
      "allowed_ips": ["100.64.0.3/32", "fd00::3/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51833",
        "underlay_bind": "0.0.0.0:51824",
        "underlay_peer": "10.99.1.3:51820"
      }
    }
EOF
    fi
    cat <<EOF
  ],
  "adapter_binary": "$ADAPTER_BIN",
  "state_dir": "$WC_STATE/alpha"
}
EOF
  } > "$wc_dir/alpha.json"
  cat > "$wc_dir/beta.json" <<EOF
{
  "device": "beta",
  "interface": "wg0",
  "private_key": "$wc_beta_priv",
  "listen_port": 51820,
  "addresses": ["100.64.0.2/32", "fd00::2/128"],
  "routes": ["100.64.0.1/32", "fd00::1/128"],
  "peers": [
    {
      "device": "alpha",
      "public_key": "$wc_alpha_pub",
      "allowed_ips": ["100.64.0.1/32", "fd00::1/128"],
      "adapter": {
        "wg_bind": "127.0.0.1:51831",
        "underlay_bind": "0.0.0.0:51822",
        "underlay_peer": "10.99.1.1:51822"
      }
    }
  ],
  "adapter_binary": "$ADAPTER_BIN",
  "state_dir": "$WC_STATE/beta"
}
EOF
  chmod 600 "$wc_dir/alpha.json" "$wc_dir/beta.json"
  check_config_perms "$wc_dir"
  check_state_dir_perms "$WC_STATE/alpha"
  check_state_dir_perms "$WC_STATE/beta"
  log "configs: wrote NodeConfig JSON files for alpha and beta in $wc_dir (gamma_peer=$wc_gamma; private keys not recorded)"
}

n1_write_policy_fixtures() {
  POL_DIR="$WORK/firewall"
  mkdir -p "$POL_DIR"
  cat > "$POL_DIR/devices.json" <<'EOF'
[
  {"device": "alpha", "v4": "100.64.0.1", "v6": "fd00::1", "active": true},
  {"device": "beta", "v4": "100.64.0.2", "v6": "fd00::2", "active": true},
  {"device": "gamma", "v4": "100.64.0.3", "v6": "fd00::3", "active": true}
]
EOF
  cat > "$POL_DIR/policy.json" <<'EOF'
{"rules": [{"id": "n1-allow-all", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}]}
EOF
  log "firewall-fixtures: $POL_DIR/policy.json $POL_DIR/devices.json"
}

prepare_adapter() {
  require_file "$ROOT/native/adapter/build.sh"
  BUILD_REPO="$WORK/build-repo"
  mkdir -p "$BUILD_REPO"
  log "staging repository copy for adapter build: $ROOT -> $BUILD_REPO"
  cp -R "$ROOT/." "$BUILD_REPO/"
  log "\$ (cd $BUILD_REPO && sh native/adapter/build.sh)"
  set +e
  ( cd "$BUILD_REPO" && sh native/adapter/build.sh ) >"$WORK/adapter-build.log" 2>&1
  build_status=$?
  set -e
  cat "$WORK/adapter-build.log"
  if [ "$build_status" -ne 0 ]; then
    log "build.sh failed from repository root (exit $build_status); trying native/adapter working directory"
    log "\$ (cd $BUILD_REPO/native/adapter && sh ./build.sh)"
    set +e
    ( cd "$BUILD_REPO/native/adapter" && sh ./build.sh ) >"$WORK/adapter-build2.log" 2>&1
    build_status=$?
    set -e
    cat "$WORK/adapter-build2.log"
    [ "$build_status" -eq 0 ] || fail "native/adapter/build.sh failed (exit $build_status)"
  fi
  ADAPTER_BIN=""
  for cand in \
    "$BUILD_REPO/native/adapter/xnet-adapter" \
    "$BUILD_REPO/native/adapter/bin/xnet-adapter" \
    "$BUILD_REPO/bin/xnet-adapter" \
    "$BUILD_REPO/xnet-adapter"; do
    if [ -f "$cand" ]; then
      ADAPTER_BIN=$cand
      break
    fi
  done
  if [ -z "$ADAPTER_BIN" ]; then
    ADAPTER_BIN=$(find "$BUILD_REPO" -type f -name xnet-adapter 2>/dev/null | head -1 || true)
  fi
  [ -n "$ADAPTER_BIN" ] || fail "native/adapter/build.sh did not produce xnet-adapter"
  [ -x "$ADAPTER_BIN" ] || fail "xnet-adapter is not executable: $ADAPTER_BIN"
  check_adapter_binary_perms
  log "adapter-binary: $ADAPTER_BIN bytes=$(wc -c < "$ADAPTER_BIN")"
}

setup_stock_gamma() {
  log "-- stock WireGuard peer gamma (dev-only wg/ip setup) --"
  run ip -n c link add wg0 type wireguard
  log "\$ ip netns exec c wg set wg0 private-key $KEYS_DIR/gamma.key listen-port 51820"
  ip netns exec c wg set wg0 private-key "$KEYS_DIR/gamma.key" listen-port 51820
  run ip -n c addr add 100.64.0.3/32 dev wg0
  run ip -n c addr add fd00::3/128 dev wg0
  run ip -n c link set wg0 up
  run ip -n c route add 100.64.0.1/32 dev wg0
  run ip -n c -6 route add fd00::1/128 dev wg0
  log "\$ ip netns exec c wg set wg0 peer <alpha-public-key> endpoint 10.99.1.1:51824 allowed-ips 100.64.0.1/32,fd00::1/128"
  ip netns exec c wg set wg0 peer "$(cat "$KEYS_DIR/alpha.pub")" endpoint 10.99.1.1:51824 allowed-ips 100.64.0.1/32,fd00::1/128
  log "gamma-stock: wg0 up with 100.64.0.3/32 fd00::3/128 peer=alpha endpoint=10.99.1.1:51824"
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

echo_udp() {
  eu_server_ns=$1
  eu_server_host=$2
  eu_server_port=$3
  eu_client_ns=$4
  eu_client_local=$5
  eu_payload=$6
  eu_wait=$7
  eu_out=$8
  start_probe_server "$eu_server_ns" udp-server "$eu_server_host" "$eu_server_port" "$eu_wait" "$eu_out.srv"
  capture_cmd ip netns exec "$eu_client_ns" "$XSH" "$PROBE_N1" udp-client "$eu_client_local" 0 "$eu_server_host" "$eu_server_port" "$eu_payload" "$eu_wait"
  [ "$RUN_STATUS" -eq 0 ] || fail "UDP echo client failed in $eu_client_ns (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
    fail "UDP echo payload mismatch in $eu_client_ns"
  fi
  log "udp-echo: $eu_client_ns -> $eu_server_ns delivered payload bytes=${#eu_payload}"
  finish_probe_server "$eu_out.srv" '^echoed '
}

echo_tcp() {
  et_server_ns=$1
  et_server_host=$2
  et_server_port=$3
  et_client_ns=$4
  et_client_local=$5
  et_payload=$6
  et_wait=$7
  et_out=$8
  start_probe_server "$et_server_ns" tcp-server "$et_server_host" "$et_server_port" "$et_wait" "$et_out.srv"
  capture_cmd ip netns exec "$et_client_ns" "$XSH" "$PROBE_N1" tcp-client "$et_client_local" "$et_server_host" "$et_server_port" "$et_payload" "$et_wait"
  [ "$RUN_STATUS" -eq 0 ] || fail "TCP echo client failed in $et_client_ns (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q '^reply .* match=yes$'; then
    fail "TCP echo payload mismatch in $et_client_ns"
  fi
  log "tcp-echo: $et_client_ns -> $et_server_ns delivered payload bytes=${#et_payload}"
  finish_probe_server "$et_out.srv" '^echoed '
}

start_http_server() {
  shs_ns=$1
  shs_host=$2
  shs_port=$3
  shs_marker=$4
  shs_wait=$5
  shs_out=$6
  log "\$ ip netns exec $shs_ns $XSH $HTTP_SERVER $shs_host $shs_port $shs_marker $shs_wait &"
  ip netns exec "$shs_ns" "$XSH" "$HTTP_SERVER" "$shs_host" "$shs_port" "$shs_marker" "$shs_wait" >"$shs_out" 2>"$shs_out.err" &
  HTTP_PID=$!
  BG_PIDS="$BG_PIDS $HTTP_PID"
  shs_i=0
  while ! grep -q '^ready ' "$shs_out" 2>/dev/null; do
    shs_i=$((shs_i + 1))
    if [ "$shs_i" -ge 100 ]; then
      cat "$shs_out" "$shs_out.err" >&2 2>/dev/null || true
      fail "HTTP server did not become ready in $shs_ns"
    fi
    sleep 0.1
  done
  log "http-server-ready: $(tr '\n' ';' < "$shs_out")"
}

prepare_ssh() {
  SSH_LISTEN_ADDR=$1
  SSH_LISTEN_PORT=$2
  SSH_DIR="$WORK/ssh"
  mkdir -p "$SSH_DIR"
  chmod 700 "$SSH_DIR"
  ssh-keygen -q -t ed25519 -N "" -f "$SSH_DIR/host_ed25519"
  ssh-keygen -q -t ed25519 -N "" -f "$SSH_DIR/id_ed25519"
  cp "$SSH_DIR/id_ed25519.pub" "$SSH_DIR/authorized_keys"
  chmod 600 "$SSH_DIR/id_ed25519" "$SSH_DIR/host_ed25519" "$SSH_DIR/authorized_keys"
  cat > "$SSH_DIR/sshd_config" <<EOF
Port $SSH_LISTEN_PORT
ListenAddress $SSH_LISTEN_ADDR
HostKey $SSH_DIR/host_ed25519
AuthorizedKeysFile $SSH_DIR/authorized_keys
PermitRootLogin yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile $SSH_DIR/sshd.pid
LogLevel VERBOSE
EOF
  mkdir -p /run/sshd
  chmod 755 /run/sshd
  log "ssh: generated host/client keys and sshd config listen=$SSH_LISTEN_ADDR:$SSH_LISTEN_PORT"
}

start_sshd() {
  ss_ns=$1
  ss_bin=$(command -v sshd)
  log "\$ ip netns exec $ss_ns $ss_bin -D -e -f $SSH_DIR/sshd_config &"
  ip netns exec "$ss_ns" "$ss_bin" -D -e -f "$SSH_DIR/sshd_config" >"$SSH_DIR/sshd.log" 2>&1 &
  SSHD_PID=$!
  BG_PIDS="$BG_PIDS $SSHD_PID"
  ss_i=0
  while ! grep -q 'Server listening' "$SSH_DIR/sshd.log" 2>/dev/null; do
    ss_i=$((ss_i + 1))
    if ! kill -0 "$SSHD_PID" 2>/dev/null; then
      cat "$SSH_DIR/sshd.log" >&2 2>/dev/null || true
      fail "sshd exited before listening in $ss_ns"
    fi
    if [ "$ss_i" -ge 100 ]; then
      cat "$SSH_DIR/sshd.log" >&2 2>/dev/null || true
      fail "sshd did not start listening in $ss_ns"
    fi
    sleep 0.1
  done
  log "sshd-ready: $(grep 'Server listening' "$SSH_DIR/sshd.log" | head -1)"
}

stop_pid() {
  sp_pid=$1
  sp_label=$2
  if kill -0 "$sp_pid" 2>/dev/null; then
    kill "$sp_pid" 2>/dev/null || true
  fi
  wait "$sp_pid" 2>/dev/null || true
  log "stopped: $sp_label"
}

run_ssh() {
  ssh_ns=$1
  ssh_addr=$2
  ssh_port=$3
  ssh_remote=$4
  capture_cmd ip netns exec "$ssh_ns" ssh -p "$ssh_port" -i "$SSH_DIR/id_ed25519" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o ConnectTimeout=8 -o LogLevel=ERROR "root@$ssh_addr" "$ssh_remote"
  [ "$RUN_STATUS" -eq 0 ] || fail "ssh command failed in $ssh_ns (exit $RUN_STATUS)"
}

capture_begin() {
  cb_ns=$1
  cb_if=$2
  cb_file=$3
  rm -f "$cb_file" "$cb_file.out" "$cb_file.err"
  log "\$ ip netns exec $cb_ns tcpdump -i $cb_if -n -U -w $cb_file &"
  ip netns exec "$cb_ns" tcpdump -i "$cb_if" -n -U -w "$cb_file" >"$cb_file.out" 2>"$cb_file.err" &
  CAP_LAST_PID=$!
  CAPTURE_PIDS="$CAPTURE_PIDS $CAP_LAST_PID"
  cb_i=0
  while ! grep -q 'listening on' "$cb_file.err" 2>/dev/null || [ ! -s "$cb_file" ]; do
    cb_i=$((cb_i + 1))
    if ! kill -0 "$CAP_LAST_PID" 2>/dev/null; then
      cat "$cb_file.err" >&2 2>/dev/null || true
      fail "tcpdump exited before listening on $cb_ns/$cb_if"
    fi
    if [ "$cb_i" -ge 100 ]; then
      cat "$cb_file.err" >&2 2>/dev/null || true
      fail "tcpdump did not start listening on $cb_ns/$cb_if"
    fi
    sleep 0.1
  done
  log "capture-started: $cb_ns/$cb_if pid=$CAP_LAST_PID"
}

capture_end() {
  ce_pid=$1
  ce_file=$2
  ce_label=$3
  sleep 1
  kill "$ce_pid" 2>/dev/null || true
  wait "$ce_pid" 2>/dev/null || true
  [ -s "$ce_file" ] || fail "capture file is empty: $ce_file"
  log "capture-ended: $ce_label"
}

verify_up_node() {
  vun_ns=$1
  vun_dev=$2
  vun_v4=$3
  vun_v6=$4
  vun_rv4=$5
  vun_rv6=$6
  vun_min=$7
  capture_cmd ip -n "$vun_ns" link show wg0
  [ "$RUN_STATUS" -eq 0 ] || fail "wg0 interface missing in $vun_ns"
  capture_cmd ip -n "$vun_ns" addr show dev wg0
  [ "$RUN_STATUS" -eq 0 ] || fail "addr show wg0 failed in $vun_ns"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "inet $vun_v4/"; then
    fail "address $vun_v4 missing on wg0 in $vun_ns"
  fi
  if ! printf '%s\n' "$RUN_OUT" | grep -q "inet6 $vun_v6/"; then
    fail "address $vun_v6 missing on wg0 in $vun_ns"
  fi
  capture_cmd ip -n "$vun_ns" route show
  [ "$RUN_STATUS" -eq 0 ] || fail "IPv4 route show failed in $vun_ns"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "$vun_rv4"; then
    fail "IPv4 route $vun_rv4 missing in $vun_ns"
  fi
  capture_cmd ip -n "$vun_ns" -6 route show
  [ "$RUN_STATUS" -eq 0 ] || fail "IPv6 route show failed in $vun_ns"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "$vun_rv6"; then
    fail "IPv6 route $vun_rv6 missing in $vun_ns"
  fi
  vun_pids=$(adapter_pids_in_ns "$vun_ns")
  vun_count=$(printf '%s\n' "$vun_pids" | sed '/^$/d' | wc -l | tr -d ' ')
  log "adapters: ns=$vun_ns device=$vun_dev count=$vun_count expected>=$vun_min pids=$(printf '%s' "$vun_pids" | tr '\n' ',')"
  [ "$vun_count" -ge "$vun_min" ] || fail "expected at least $vun_min adapter processes in $vun_ns"
  case "$vun_dev" in
    alpha) vun_cfg=$SECTION_CONF_ALPHA ;;
    beta) vun_cfg=$SECTION_CONF_BETA ;;
    *) fail "no node config recorded for device $vun_dev" ;;
  esac
  capture_cmd ip netns exec "$vun_ns" "$XSH" "$ROOT/src/node/node.xsh" status --config "$vun_cfg"
  [ "$RUN_STATUS" -eq 0 ] || fail "node status did not converge in $vun_ns (exit $RUN_STATUS)"
  log "status-converged: ns=$vun_ns device=$vun_dev exit=0"
}

verify_node_down() {
  vnd_ns=$1
  vnd_dev=$2
  vnd_v4=$3
  vnd_v6=$4
  vnd_rv4=$5
  vnd_rv6=$6
  capture_cmd ip -n "$vnd_ns" link show wg0
  [ "$RUN_STATUS" -ne 0 ] || fail "interface wg0 remains in $vnd_ns"
  log "interface-gone: $vnd_ns wg0"
  capture_cmd ip -n "$vnd_ns" addr show
  [ "$RUN_STATUS" -eq 0 ] || fail "addr show failed in $vnd_ns"
  if printf '%s\n' "$RUN_OUT" | grep -q "$vnd_v4"; then
    fail "IPv4 address $vnd_v4 remains in $vnd_ns"
  fi
  if printf '%s\n' "$RUN_OUT" | grep -q "$vnd_v6"; then
    fail "IPv6 address $vnd_v6 remains in $vnd_ns"
  fi
  log "addresses-gone: $vnd_ns $vnd_v4 $vnd_v6"
  capture_cmd ip -n "$vnd_ns" route show
  [ "$RUN_STATUS" -eq 0 ] || fail "route show failed in $vnd_ns"
  if printf '%s\n' "$RUN_OUT" | grep -q "$vnd_rv4"; then
    fail "IPv4 route $vnd_rv4 remains in $vnd_ns"
  fi
  capture_cmd ip -n "$vnd_ns" -6 route show
  [ "$RUN_STATUS" -eq 0 ] || fail "IPv6 route show failed in $vnd_ns"
  if printf '%s\n' "$RUN_OUT" | grep -q "$vnd_rv6"; then
    fail "IPv6 route $vnd_rv6 remains in $vnd_ns"
  fi
  log "routes-gone: $vnd_ns $vnd_rv4 $vnd_rv6"
  vnd_state="$WORK/state/$vnd_dev"
  if [ -d "$vnd_state" ]; then
    vnd_left=$(find "$vnd_state" -type f \( -name 'adapter-*.state' -o -name 'node-*.json' \) 2>/dev/null | sort | tr '\n' ' ')
    if [ -n "$vnd_left" ]; then
      log "state-left: $vnd_left"
      fail "state files remain in $vnd_state"
    fi
    vnd_other=$(find "$vnd_state" -type f 2>/dev/null | sort | tr '\n' ' ')
    log "state-files-gone: $vnd_dev other-files=${vnd_other:-none}"
  else
    log "state-dir-gone: $vnd_dev"
  fi
  vnd_pids=$(adapter_pids_in_ns "$vnd_ns")
  if [ -n "$vnd_pids" ]; then
    fail "adapter processes remain in $vnd_ns: $(printf '%s' "$vnd_pids" | tr '\n' ',')"
  fi
  log "adapters-gone: $vnd_ns"
}

firewall_table_present() {
  ftp_ns=$1
  capture_cmd ip netns exec "$ftp_ns" nft list tables
  [ "$RUN_STATUS" -eq 0 ] || fail "nft list tables failed in $ftp_ns"
  if printf '%s\n' "$RUN_OUT" | grep -q xnet; then
    log "firewall-table: present in $ftp_ns"
    return 0
  fi
  log "firewall-table: absent in $ftp_ns"
  return 1
}

firewall_assert_absent() {
  faa_ns=$1
  capture_cmd ip netns exec "$faa_ns" nft list tables
  [ "$RUN_STATUS" -eq 0 ] || fail "nft list tables failed in $faa_ns"
  if printf '%s\n' "$RUN_OUT" | grep -q xnet; then
    fail "firewall table xnet remains in $faa_ns"
  fi
  log "firewall-table-absent: $faa_ns"
}

firewall_apply_all() {
  fap_ns=$1
  fap_self=$2
  capture_cmd ip netns exec "$fap_ns" "$XSH" "$ROOT/src/policy/apply_firewall.xsh" \
    --interface wg0 --self "$fap_self" --policy "$POL_DIR/policy.json" --devices "$POL_DIR/devices.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "apply_firewall failed in $fap_ns (exit $RUN_STATUS)"
  firewall_table_present "$fap_ns" || fail "firewall table xnet missing after apply in $fap_ns"
}

firewall_clear_node() {
  fcn_ns=$1
  if firewall_table_present "$fcn_ns"; then
    capture_cmd ip netns exec "$fcn_ns" "$XSH" "$ROOT/src/policy/apply_firewall.xsh" --clear
    [ "$RUN_STATUS" -eq 0 ] || fail "apply_firewall --clear failed in $fcn_ns (exit $RUN_STATUS)"
    log "firewall-cleared: $fcn_ns"
  else
    log "firewall-clear-skipped: $fcn_ns table already absent"
  fi
  firewall_assert_absent "$fcn_ns"
}

expect_route_get_fail() {
  erg_ns=$1
  erg_addr=$2
  if [ "$erg_addr" = "${erg_addr#*:}" ]; then
    capture_cmd ip netns exec "$erg_ns" ip route get "$erg_addr"
  else
    capture_cmd ip netns exec "$erg_ns" ip -6 route get "$erg_addr"
  fi
  [ "$RUN_STATUS" -ne 0 ] || fail "route get $erg_addr unexpectedly succeeded in $erg_ns"
  log "route-get-failed: $erg_ns $erg_addr exit=$RUN_STATUS"
}

stale_packet_check() {
  spc_ns=$1
  spc_dst=$2
  spc_port=$3
  log "\$ ip netns exec $spc_ns $XSH $PROBE client 0.0.0.0 0 $spc_dst $spc_port 1 400"
  set +e
  spc_out=$(ip netns exec "$spc_ns" "$XSH" "$PROBE" client 0.0.0.0 0 "$spc_dst" "$spc_port" 1 400 2>&1)
  spc_status=$?
  set -e
  if [ -n "$spc_out" ]; then
    log "$spc_out"
  fi
  log "stale-packet-exit=$spc_status"
  if printf '%s\n' "$spc_out" | grep -q '^reply '; then
    fail "stale UDP packet to $spc_dst received a reply after teardown"
  fi
  log "stale-packet: no reply from $spc_dst:$spc_port after teardown"
}

n1_teardown_restart() {
  require_tools_node
  n1_topology no
  n1_generate_keys
  prepare_adapter
  n1_write_configs no "$WORK/config"
  n1_write_policy_fixtures
  SECTION_CONF_ALPHA="$WORK/config/alpha.json"
  SECTION_CONF_BETA="$WORK/config/beta.json"

  n1_teardown_cycle_up() {
    tcu_cycle=$1
    log "== N1-E-NETNS-004 cycle $tcu_cycle: bring up alpha and beta =="
    capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" up --config "$SECTION_CONF_ALPHA"
    [ "$RUN_STATUS" -eq 0 ] || fail "node up alpha failed in cycle $tcu_cycle (exit $RUN_STATUS)"
    capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" up --config "$SECTION_CONF_BETA"
    [ "$RUN_STATUS" -eq 0 ] || fail "node up beta failed in cycle $tcu_cycle (exit $RUN_STATUS)"
    verify_up_node a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2 1
    verify_up_node b beta 100.64.0.2 fd00::2 100.64.0.1 fd00::1 1
    firewall_apply_all a alpha
    firewall_apply_all b beta
    log "-- cycle $tcu_cycle: mesh UDP echo (N0 udp_probe) --"
    log "\$ ip netns exec b $XSH $PROBE server 100.64.0.2 9301 1 3000 &"
    log "\$ ip netns exec a $XSH $PROBE client 100.64.0.1 0 100.64.0.2 9301 1 3000"
    start_udp_server b 100.64.0.2 9301 1 3000 "$WORK/udp-srv.out"
    run_udp_client a 100.64.0.1 0 100.64.0.2 9301 1 3000 "$WORK/udp-cli.out"
    finish_udp_server
    log "udp-server: $(tr '\n' ';' < "$WORK/udp-srv.out")"
    log "udp-client: $(tr '\n' ';' < "$WORK/udp-cli.out")"
    [ "$(line_count '^reply ' "$WORK/udp-cli.out")" = 1 ] || fail "mesh UDP echo failed in cycle $tcu_cycle"
    if ! grep -q '^recv 1 100\.64\.0\.1 ' "$WORK/udp-srv.out"; then
      fail "mesh UDP echo source address mismatch in cycle $tcu_cycle"
    fi
    log "-- cycle $tcu_cycle: mesh TCP echo --"
    echo_tcp b 100.64.0.2 9302 a 100.64.0.1 "XNET-N1-TEARDOWN-TCP-CYCLE-$tcu_cycle" 3000 "$WORK/tcp"
    pass "N1-E-NETNS-004 cycle $tcu_cycle: node up converges and mesh UDP/TCP echo works"
  }

  n1_teardown_cycle_down() {
    tcd_cycle=$1
    log "== N1-E-NETNS-004 cycle $tcd_cycle: bring down alpha and beta =="
    capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_ALPHA"
    [ "$RUN_STATUS" -eq 0 ] || fail "node down alpha failed in cycle $tcd_cycle (exit $RUN_STATUS)"
    capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_BETA"
    [ "$RUN_STATUS" -eq 0 ] || fail "node down beta failed in cycle $tcd_cycle (exit $RUN_STATUS)"
    verify_node_down a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2
    verify_node_down b beta 100.64.0.2 fd00::2 100.64.0.1 fd00::1
    adapters_assert_none
    firewall_clear_node a
    firewall_clear_node b
    expect_route_get_fail a 100.64.0.2
    expect_route_get_fail a fd00::2
    stale_packet_check a 100.64.0.2 9301
    pass "N1-E-NETNS-004 cycle $tcd_cycle: node down removes interface, addresses, routes, adapters, state files and firewall table; stale mesh packet fails"
  }

  n1_teardown_cycle_up 1
  n1_teardown_cycle_down 1

  log "== N1-E-NETNS-004: idempotent and misdirected down =="
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_ALPHA"
  [ "$RUN_STATUS" -eq 0 ] || fail "repeat down alpha was not idempotent (exit $RUN_STATUS)"
  capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_BETA"
  [ "$RUN_STATUS" -eq 0 ] || fail "repeat down beta was not idempotent (exit $RUN_STATUS)"
  verify_node_down a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2
  verify_node_down b beta 100.64.0.2 fd00::2 100.64.0.1 fd00::1
  adapters_assert_none
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$WORK/config/does-not-exist.json"
  [ "$RUN_STATUS" -ne 0 ] || fail "down with a missing config unexpectedly succeeded"
  log "failed-down-exit=$RUN_STATUS"
  verify_node_down a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_BETA"
  log "misdirected-down-exit=$RUN_STATUS"
  verify_node_down a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2
  verify_node_down b beta 100.64.0.2 fd00::2 100.64.0.1 fd00::1
  adapters_assert_none
  pass "N1-E-NETNS-004 idempotent, failed and misdirected down are safe with no leftover processes"

  n1_teardown_cycle_up 2
  n1_teardown_cycle_down 2
  adapters_assert_none
  firewall_assert_absent a
  firewall_assert_absent b
  pass "N1-E-NETNS-004 teardown and restart qualification passed"
}

check_underlay_clean() {
  cuc_label=$1
  cuc_file=$2
  [ -s "$cuc_file" ] || fail "underlay capture empty: $cuc_label"
  cuc_packets=$(tcpdump -r "$cuc_file" -nn 2>/dev/null | wc -l | tr -d ' ')
  cuc_bytes=$(wc -c < "$cuc_file" | tr -d ' ')
  cuc_udp=$(tcpdump -r "$cuc_file" -nn udp 2>/dev/null | wc -l | tr -d ' ')
  log "underlay-capture: $cuc_label packets=$cuc_packets bytes=$cuc_bytes udp_packets=$cuc_udp"
  [ "$cuc_packets" -ge 1 ] || fail "underlay capture saw no packets: $cuc_label"
  [ "$cuc_udp" -ge 1 ] || fail "underlay capture saw no UDP packets: $cuc_label"
  if grep -a -F -q "$MARKER_BASE" "$cuc_file"; then
    fail "plaintext marker found in raw pcap on underlay $cuc_label"
  fi
  if tcpdump -r "$cuc_file" -nn -A 2>/dev/null | grep -a -F -q "$MARKER_BASE"; then
    fail "plaintext marker found in tcpdump decode on underlay $cuc_label"
  fi
  log "underlay-scan: $cuc_label raw-pcap=absent tcpdump-decode=absent marker-base=$MARKER_BASE"
}

check_inner_capture() {
  cic_label=$1
  cic_file=$2
  shift 2
  [ -s "$cic_file" ] || fail "inner capture empty: $cic_label"
  cic_packets=$(tcpdump -r "$cic_file" -nn 2>/dev/null | wc -l | tr -d ' ')
  cic_bytes=$(wc -c < "$cic_file" | tr -d ' ')
  log "inner-capture: $cic_label packets=$cic_packets bytes=$cic_bytes"
  [ "$cic_packets" -ge 1 ] || fail "inner capture saw no packets: $cic_label"
  for cic_marker in "$@"; do
    if grep -a -F -q "$cic_marker" "$cic_file"; then
      log "inner-marker: $cic_label $cic_marker present"
    else
      fail "marker missing from inner positive-control capture $cic_label: $cic_marker"
    fi
  done
}

n1_zero_plaintext() {
  require_tools_zero
  n1_topology yes
  n1_generate_keys
  prepare_adapter
  n1_write_configs yes "$WORK/config"
  SECTION_CONF_ALPHA="$WORK/config/alpha.json"
  SECTION_CONF_BETA="$WORK/config/beta.json"
  setup_stock_gamma

  log "== N1-E-NEG-001: bring up alpha and beta =="
  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" up --config "$SECTION_CONF_ALPHA"
  [ "$RUN_STATUS" -eq 0 ] || fail "node up alpha failed (exit $RUN_STATUS)"
  capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" up --config "$SECTION_CONF_BETA"
  [ "$RUN_STATUS" -eq 0 ] || fail "node up beta failed (exit $RUN_STATUS)"
  verify_up_node a alpha 100.64.0.1 fd00::1 100.64.0.2 fd00::2 2
  verify_up_node b beta 100.64.0.2 fd00::2 100.64.0.1 fd00::1 1

  z_marker_rnd=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
  MARKER_BASE="XNET-N1-PLAINTEXT-MARKER-$z_marker_rnd"
  UDP_MARKER="$MARKER_BASE-udp"
  TCP_MARKER="$MARKER_BASE-tcp"
  HTTP_MARKER="$MARKER_BASE-http"
  SSH_MARKER="$MARKER_BASE-ssh"
  STOCK_UDP_MARKER="$MARKER_BASE-stock-udp"
  STOCK_TCP_MARKER="$MARKER_BASE-stock-tcp"
  log "marker-base: $MARKER_BASE"
  log "markers: udp=$UDP_MARKER tcp=$TCP_MARKER http=$HTTP_MARKER ssh=$SSH_MARKER stock-udp=$STOCK_UDP_MARKER stock-tcp=$STOCK_TCP_MARKER"

  prepare_ssh 100.64.0.2 2222

  log "== N1-E-NEG-001: start underlay and inner captures =="
  capture_begin a eth0 "$WORK/pcap-a-eth0.pcap"
  CAP_A_ETH=$CAP_LAST_PID
  capture_begin b eth0 "$WORK/pcap-b-eth0.pcap"
  CAP_B_ETH=$CAP_LAST_PID
  capture_begin c eth0 "$WORK/pcap-c-eth0.pcap"
  CAP_C_ETH=$CAP_LAST_PID
  capture_begin a wg0 "$WORK/pcap-a-wg0.pcap"
  CAP_A_WG=$CAP_LAST_PID
  capture_begin b wg0 "$WORK/pcap-b-wg0.pcap"
  CAP_B_WG=$CAP_LAST_PID
  capture_begin c wg0 "$WORK/pcap-c-wg0.pcap"
  CAP_C_WG=$CAP_LAST_PID

  log "== N1-E-NEG-001: UDP echo marker =="
  echo_udp b 100.64.0.2 9401 a 100.64.0.1 "$UDP_MARKER" 4000 "$WORK/udp-app"
  log "== N1-E-NEG-001: TCP echo marker =="
  echo_tcp b 100.64.0.2 9402 a 100.64.0.1 "$TCP_MARKER" 4000 "$WORK/tcp-app"
  log "== N1-E-NEG-001: HTTP GET marker =="
  start_http_server b 100.64.0.2 9403 "$HTTP_MARKER" 5000 "$WORK/http.out"
  capture_cmd ip netns exec a curl --noproxy '*' --max-time 8 -fsS "http://100.64.0.2:9403/index.html?m=$HTTP_MARKER"
  [ "$RUN_STATUS" -eq 0 ] || fail "HTTP GET failed (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "$HTTP_MARKER"; then
    fail "HTTP GET response missing marker"
  fi
  log "http-response: $RUN_OUT"
  if ! wait "$HTTP_PID"; then
    cat "$WORK/http.out" "$WORK/http.out.err" >&2 2>/dev/null || true
    fail "HTTP server failed"
  fi
  log "http-server-done: $(tr '\n' ';' < "$WORK/http.out")"
  grep -q '^served ' "$WORK/http.out" || fail "HTTP server did not serve a response"
  HTTP_PID=""
  log "== N1-E-NEG-001: SSH command output marker =="
  start_sshd b
  run_ssh a 100.64.0.2 2222 "echo $SSH_MARKER"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "$SSH_MARKER"; then
    fail "SSH command output missing marker"
  fi
  log "ssh-command-output: $RUN_OUT"
  stop_pid "$SSHD_PID" sshd
  SSHD_PID=""
  log "== N1-E-NEG-001: stock WireGuard gamma UDP echo marker =="
  echo_udp c 100.64.0.3 9411 a 100.64.0.1 "$STOCK_UDP_MARKER" 4000 "$WORK/stock-udp-app"
  log "== N1-E-NEG-001: stock WireGuard gamma TCP echo marker =="
  echo_tcp c 100.64.0.3 9412 a 100.64.0.1 "$STOCK_TCP_MARKER" 4000 "$WORK/stock-tcp-app"
  capture_cmd ip netns exec c wg show wg0 latest-handshakes
  [ "$RUN_STATUS" -eq 0 ] || fail "wg show failed on stock gamma"
  log "gamma-handshakes: $RUN_OUT"
  g_handshake=$(printf '%s\n' "$RUN_OUT" | awk '{print $2}' | head -1)
  [ -n "$g_handshake" ] || fail "no stock WireGuard handshake recorded on gamma"
  [ "$g_handshake" != 0 ] || fail "stock WireGuard handshake timestamp on gamma is zero"

  log "== N1-E-NEG-001: stop captures =="
  capture_end "$CAP_A_ETH" "$WORK/pcap-a-eth0.pcap" a-eth0
  capture_end "$CAP_B_ETH" "$WORK/pcap-b-eth0.pcap" b-eth0
  capture_end "$CAP_C_ETH" "$WORK/pcap-c-eth0.pcap" c-eth0
  capture_end "$CAP_A_WG" "$WORK/pcap-a-wg0.pcap" a-wg0
  capture_end "$CAP_B_WG" "$WORK/pcap-b-wg0.pcap" b-wg0
  capture_end "$CAP_C_WG" "$WORK/pcap-c-wg0.pcap" c-wg0

  log "== N1-E-NEG-001: analyse captures =="
  check_inner_capture alpha-wg0 "$WORK/pcap-a-wg0.pcap" "$UDP_MARKER" "$TCP_MARKER" "$HTTP_MARKER" "$STOCK_UDP_MARKER" "$STOCK_TCP_MARKER"
  check_inner_capture beta-wg0 "$WORK/pcap-b-wg0.pcap" "$UDP_MARKER" "$TCP_MARKER" "$HTTP_MARKER"
  check_inner_capture gamma-wg0 "$WORK/pcap-c-wg0.pcap" "$STOCK_UDP_MARKER" "$STOCK_TCP_MARKER"
  ssh_wg0_a=$(tcpdump -r "$WORK/pcap-a-wg0.pcap" -nn 'tcp port 2222' 2>/dev/null | wc -l | tr -d ' ')
  ssh_wg0_b=$(tcpdump -r "$WORK/pcap-b-wg0.pcap" -nn 'tcp port 2222' 2>/dev/null | wc -l | tr -d ' ')
  log "ssh-inner-flow: alpha-wg0-tcp2222-packets=$ssh_wg0_a beta-wg0-tcp2222-packets=$ssh_wg0_b ssh-marker-in-wg0=absent (SSH encrypts its own payload above the tunnel; client output contained the marker)"
  [ "$ssh_wg0_a" -ge 1 ] || fail "no SSH traffic observed on alpha wg0 capture"
  [ "$ssh_wg0_b" -ge 1 ] || fail "no SSH traffic observed on beta wg0 capture"
  check_underlay_clean alpha-eth0 "$WORK/pcap-a-eth0.pcap"
  check_underlay_clean beta-eth0 "$WORK/pcap-b-eth0.pcap"
  check_underlay_clean gamma-eth0 "$WORK/pcap-c-eth0.pcap"

  pass "N1-E-NEG-001 inner capture positive control: unique markers present on wg0 for TCP echo, UDP echo, HTTP GET and stock gamma flows; SSH command output marker delivered and SSH flow observed on wg0 TCP 2222"
  pass "N1-E-NEG-001 zero plaintext: marker absent in raw pcap bytes and tcpdump decode on every underlay capture (alpha, beta, gamma eth0)"
  pass "N1-E-NEG-001 zero plaintext on physical links passed"

  capture_cmd ip netns exec a "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_ALPHA"
  log "cleanup-down: alpha exit=$RUN_STATUS"
  capture_cmd ip netns exec b "$XSH" "$ROOT/src/node/node.xsh" down --config "$SECTION_CONF_BETA"
  log "cleanup-down: beta exit=$RUN_STATUS"
}

n1_selfcheck() {
  require_tools_base
  require_tool wg
  require_file "$ROOT/src/contracts/node.xsh"
  require_file "$PROBE_N1"
  require_file "$HTTP_SERVER"
  require_file "$VALIDATE_CONFIG"
  n1_generate_keys
  ADAPTER_BIN="$WORK/unbuilt/xnet-adapter"
  n1_write_configs no "$WORK/config-base"
  n1_write_configs yes "$WORK/config-gamma"
  for sc_cfg in "$WORK/config-base/alpha.json" "$WORK/config-base/beta.json" "$WORK/config-gamma/alpha.json" "$WORK/config-gamma/beta.json"; do
    capture_cmd env XNET_CONFIG_PATH="$sc_cfg" "$XSH" "$VALIDATE_CONFIG"
    [ "$RUN_STATUS" -eq 0 ] || fail "config validation failed for $sc_cfg"
    if ! printf '%s\n' "$RUN_OUT" | grep -q '^config-ok '; then
      fail "validation produced no config-ok line for $sc_cfg"
    fi
  done
  n1_topology yes
  adapters_assert_none
  log "-- selfcheck: capture hook and underlay UDP/TCP probe --"
  capture_begin a eth0 "$WORK/sc-eth0.pcap"
  SC_CAP=$CAP_LAST_PID
  echo_udp b 10.99.1.2 19501 a 10.99.1.1 "SELFCHECK-UNDERLAY-UDP" 2000 "$WORK/sc-udp"
  echo_tcp b 10.99.1.2 19502 a 10.99.1.1 "SELFCHECK-UNDERLAY-TCP" 2000 "$WORK/sc-tcp"
  capture_end "$SC_CAP" "$WORK/sc-eth0.pcap" selfcheck-eth0
  sc_packets=$(tcpdump -r "$WORK/sc-eth0.pcap" -nn 2>/dev/null | wc -l | tr -d ' ')
  log "selfcheck-capture: packets=$sc_packets bytes=$(wc -c < "$WORK/sc-eth0.pcap" | tr -d ' ')"
  [ "$sc_packets" -ge 2 ] || fail "selfcheck capture saw fewer than two packets"
  if ! grep -a -F -q 'SELFCHECK-UNDERLAY-UDP' "$WORK/sc-eth0.pcap"; then
    fail "selfcheck capture did not see plaintext probe marker"
  fi
  log "selfcheck-capture: marker=SELFCHECK-UNDERLAY-UDP:visible on unencrypted underlay"
  log "-- selfcheck: HTTP and SSH helpers over the underlay --"
  start_http_server b 10.99.1.2 19503 "SELFCHECK-HTTP-MARKER" 3000 "$WORK/sc-http.out"
  capture_cmd ip netns exec a curl --noproxy '*' --max-time 5 -fsS "http://10.99.1.2:19503/?m=SELFCHECK-HTTP-MARKER"
  [ "$RUN_STATUS" -eq 0 ] || fail "selfcheck curl failed (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q 'SELFCHECK-HTTP-MARKER'; then
    fail "selfcheck HTTP response missing marker"
  fi
  if ! wait "$HTTP_PID"; then
    cat "$WORK/sc-http.out" "$WORK/sc-http.out.err" >&2 2>/dev/null || true
    fail "selfcheck HTTP server failed"
  fi
  grep -q '^served ' "$WORK/sc-http.out" || fail "selfcheck HTTP server did not serve"
  HTTP_PID=""
  prepare_ssh 10.99.1.2 12222
  start_sshd b
  run_ssh a 10.99.1.2 12222 "echo SELFCHECK-SSH-MARKER"
  if ! printf '%s\n' "$RUN_OUT" | grep -q 'SELFCHECK-SSH-MARKER'; then
    fail "selfcheck SSH output missing marker"
  fi
  stop_pid "$SSHD_PID" sshd
  SSHD_PID=""
  adapters_assert_none
  pass "N1 harness selfcheck: config fixtures validate; underlay topology, capture hook, probe, HTTP and SSH helpers work"
}

if [ $# -eq 0 ]; then
  set -- selfcheck teardown-restart zero-plaintext
fi
for section in "$@"; do
  case "$section" in
    selfcheck) run_section selfcheck n1-selfcheck.txt n1_selfcheck ;;
    teardown-restart) run_section teardown-restart n1-teardown-restart.txt n1_teardown_restart ;;
    zero-plaintext) run_section zero-plaintext n1-zero-plaintext.txt n1_zero_plaintext ;;
    *) fail "unknown N1 harness section: $section" ;;
  esac
done
log "ALL N1 SECTIONS PASSED: $*"
