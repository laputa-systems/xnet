#!/bin/sh
# In-container measurement for the N5 deployed-closure direct-throughput gate
# (N5-E-BENCH-002, measurement only; qualification_claim=false). Runs as root
# inside the pinned privileged Alpine container (--network none, host kernel
# WireGuard module present) with the repository staged read-only at /xnet.
#
# Measures, on the same namespaces/veth/bridge and matched MTU 1420, inner
# addresses 100.64.0.1/.2, payload and counts:
#   baseline: kernel WireGuard alone (wg0 in ns a/b, endpoint peer eth0:51820)
#   xnet:     controller enrollment + agent sync configuring kernel wg0 plus
#             one xnet-adapter per side in direct mode (--underlay-peer), no
#             relay configured or running
# Workloads: RTT 64 B x 500 at 1 ms spacing; UDP blast 1200 B x 2000 and
# 1200 B x 20000 (net_bench), 3 repeats each per phase.
#
# Prints the receipt body on stdout. Lab-only; nothing outside the container's
# nested namespaces is touched.
set -eu
umask 077

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

repo=${XNET_REPO:-/xnet}
work=${XNET_WORK:-/work}
xsh=${XNET_XSH:-/tools/xsh}
exp_xsh=${XNET_EXPECT_XSH_SHA256:?}
image_name=${XNET_IMAGE_NAME:-unknown}
image_id=${XNET_IMAGE_ID:-unknown}
source_commit=${XNET_SOURCE_COMMIT:-unknown}
ADAPTER_MODE=${XNET_ADAPTER_MODE:-c}
case "$ADAPTER_MODE" in c|xsh) ;; *) printf 'inside-direct-throughput: unknown XNET_ADAPTER_MODE %s\n' "$ADAPTER_MODE" >&2; exit 2 ;; esac
NETNS_DIR="$repo/tests/netns"
NET_BENCH="$NETNS_DIR/net_bench"
AGENT_SET_UNDERLAY="$NETNS_DIR/agent_set_underlay"
VALIDATE_AGENT="$NETNS_DIR/validate_agent"
export XSH_MODULE_PATH="$repo/src"

WORK=""
NETNS_LIST=""
BG_PIDS=""
VETH_COUNTER=0
RUN_OUT=""
RUN_STATUS=0
ADAPTER_BIN=""
CERTS_DIR=""
CA_SHA256=""
CTRL_CONF=""
CTRL_PID=""
CTRL_LOG=""
CTRL_STOP=""
CTRL_READY=""
INV_COUNTER=0
ALPHA_V4=""
BETA_V4=""
RESULTS=""

log() { printf '%s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

sha256_file() {
  sum=$(sha256sum "$1")
  printf '%s\n' "${sum%% *}"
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

# --- minimal namespace helpers (same as tests/netns/lib.sh) ----------------

ns_add() {
  ip netns add "$1"
  NETNS_LIST="$NETNS_LIST $1"
  ip -n "$1" link set lo up
}

veth_pair() {
  vp_left_ns=$1
  vp_left_if=$2
  vp_right_ns=$3
  vp_right_if=$4
  VETH_COUNTER=$((VETH_COUNTER + 1))
  vp_tmp_left="vla$VETH_COUNTER"
  vp_tmp_right="vlb$VETH_COUNTER"
  ip link add "$vp_tmp_left" type veth peer name "$vp_tmp_right"
  ip link set "$vp_tmp_left" netns "$vp_left_ns"
  ip link set "$vp_tmp_right" netns "$vp_right_ns"
  ip -n "$vp_left_ns" link set "$vp_tmp_left" name "$vp_left_if"
  ip -n "$vp_right_ns" link set "$vp_tmp_right" name "$vp_right_if"
}

addr_add() {
  ip -n "$1" addr add "$2" dev "$3"
}

iface_up() {
  ip -n "$1" link set "$2" up
}

# --- adapter state helpers (same as tests/netns/n3.sh) ---------------------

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

adapter_pid_in_ns() {
  api_pid=$(adapter_pids_in_ns "$1" | head -1)
  [ -n "$api_pid" ] || fail "no adapter process in namespace $1"
  printf '%s' "$api_pid"
}

adapter_arg_value_nl() {
  tr '\0' '\n' < "/proc/$1/cmdline" 2>/dev/null |
    awk -v flag="$2" 'prev == flag { print; exit } { prev = $0 }'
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
  asf_pid=$(adapter_pid_in_ns "$1")
  asf_state=$(adapter_arg_value_nl "$asf_pid" --state)
  [ -n "$asf_state" ] || fail "adapter in $1 has no --state argument"
  printf '%s' "$asf_state"
}

refresh_adapter_state() {
  for ras_pid in $(adapter_pids_in_ns "$1"); do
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
    wam_state=$(adapter_state_file "$wam_ns")
    wam_mode=$(state_value "$wam_state" mode)
    if [ "$wam_mode" = "$wam_expected" ]; then
      log "adapter-mode: $wam_label mode=$wam_mode state=$wam_state"
      return 0
    fi
    wam_i=$((wam_i + 1))
    [ "$wam_i" -lt 80 ] || fail "adapter in $wam_ns did not enter mode $wam_expected (state=$wam_state mode=$wam_mode)"
  done
}

cleanup() {
  cs_status=$?
  trap - EXIT INT TERM
  set +e
  for cs_pid in $BG_PIDS; do
    kill "$cs_pid" 2>/dev/null || true
  done
  for cs_pid in $(adapter_all_pids); do
    kill "$cs_pid" 2>/dev/null || true
  done
  sleep 0.2
  for cs_pid in $(adapter_all_pids); do
    kill -9 "$cs_pid" 2>/dev/null || true
  done
  for cs_pid in $BG_PIDS; do
    kill -9 "$cs_pid" 2>/dev/null || true
  done
  for cs_ns in $NETNS_LIST; do
    ip netns del "$cs_ns" 2>/dev/null || true
  done
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    if [ "${XNET_KEEP_WORK:-0}" = 1 ]; then
      log "kept work=$WORK"
    else
      rm -rf "$WORK"
    fi
  fi
  exit "$cs_status"
}
trap cleanup EXIT INT TERM

# --- topology --------------------------------------------------------------

topology_setup() {
  ns_add hub
  ns_add a
  ns_add b
  ns_add svc
  ip -n hub link add br0 type bridge
  ip -n hub link set br0 type bridge stp_state 0 forward_delay 0
  ip -n hub link set br0 mtu 1420
  iface_up hub br0
  veth_pair hub p-a a eth0
  ip -n hub link set p-a master br0 mtu 1420
  iface_up hub p-a
  veth_pair hub p-b b eth0
  ip -n hub link set p-b master br0 mtu 1420
  iface_up hub p-b
  veth_pair hub p-s svc eth0
  ip -n hub link set p-s master br0 mtu 1420
  iface_up hub p-s
  addr_add a 10.99.1.1/24 eth0
  addr_add b 10.99.1.2/24 eth0
  addr_add svc 10.99.1.3/24 eth0
  for top_if in a:eth0 b:eth0 svc:eth0; do
    ip -n "${top_if%%:*}" link set "${top_if##*:}" mtu 1420
    iface_up "${top_if%%:*}" "${top_if##*:}"
  done
  log "topology: hub bridge; a=10.99.1.1/24 b=10.99.1.2/24 svc=10.99.1.3/24; MTU 1420 on veth/bridge"
  log "mtu-a-eth0=$(ip -n a link show eth0 | sed -n '1p')"
  log "mtu-b-eth0=$(ip -n b link show eth0 | sed -n '1p')"
  log "mtu-hub-br0=$(ip -n hub link show br0 | sed -n '1p')"
}

# --- workload helpers ------------------------------------------------------

wait_ready() {
  wr_file=$1
  wr_pid=$2
  wr_label=$3
  wr_i=0
  while ! grep -q '^ready ' "$wr_file" 2>/dev/null; do
    wr_i=$((wr_i + 1))
    if ! kill -0 "$wr_pid" 2>/dev/null; then
      cat "$wr_file" >&2 2>/dev/null || true
      fail "$wr_label exited before ready"
    fi
    if [ "$wr_i" -ge 100 ]; then
      cat "$wr_file" >&2 2>/dev/null || true
      fail "$wr_label did not become ready"
    fi
    sleep 0.1
  done
}

wait_server_exit() {
  wse_pid=$1
  wse_ticks=$2
  wse_label=$3
  wse_i=0
  while kill -0 "$wse_pid" 2>/dev/null && [ "$wse_i" -lt "$wse_ticks" ]; do
    sleep 0.1
    wse_i=$((wse_i + 1))
  done
  if kill -0 "$wse_pid" 2>/dev/null; then
    kill "$wse_pid" 2>/dev/null || true
    fail "$wse_label did not exit"
  fi
  wait "$wse_pid" 2>/dev/null || fail "$wse_label exited nonzero"
}

measure_rtt() {
  mr_phase=$1
  mr_repeat=$2
  mr_local=$3
  mr_dst=$4
  mr_port=$5
  mr_srv_log="$WORK/rtt-$mr_phase-$mr_repeat.server.log"
  rm -f "$mr_srv_log"
  log "\$ ip netns exec b timeout 30 $xsh $NET_BENCH echo-server $mr_dst $mr_port 500 > $mr_srv_log 2>&1 &"
  ip netns exec b timeout 30 "$xsh" "$NET_BENCH" echo-server "$mr_dst" "$mr_port" 500 >"$mr_srv_log" 2>&1 &
  mr_srv_pid=$!
  BG_PIDS="$BG_PIDS $mr_srv_pid"
  wait_ready "$mr_srv_log" "$mr_srv_pid" "echo-server $mr_phase/$mr_repeat"
  log "\$ ip netns exec a timeout 20 $xsh $NET_BENCH echo-client $mr_local $mr_dst $mr_port 64 500 1000"
  set +e
  mr_out=$(ip netns exec a timeout 20 "$xsh" "$NET_BENCH" echo-client "$mr_local" "$mr_dst" "$mr_port" 64 500 1000 2>&1)
  mr_status=$?
  set -e
  if [ "$mr_status" -ne 0 ]; then
    printf '%s\n' "$mr_out" >&2
    kill "$mr_srv_pid" 2>/dev/null || true
    fail "echo-client failed phase=$mr_phase repeat=$mr_repeat status=$mr_status"
  fi
  mr_client_line=$(printf '%s\n' "$mr_out" | grep '^client sent=' | tail -1 || true)
  [ -n "$mr_client_line" ] || fail "echo-client produced no client line phase=$mr_phase repeat=$mr_repeat"
  mr_p50=$(printf '%s\n' "$mr_client_line" | sed -n 's/.* rtt_us_p50=\([0-9][0-9.]*\).*/\1/p')
  mr_p95=$(printf '%s\n' "$mr_client_line" | sed -n 's/.* rtt_us_p95=\([0-9][0-9.]*\).*/\1/p')
  mr_recv=$(printf '%s\n' "$mr_client_line" | sed -n 's/.* received=\([0-9][0-9]*\).*/\1/p')
  mr_failed=$(printf '%s\n' "$mr_client_line" | sed -n 's/.* failed=\([0-9][0-9]*\).*/\1/p')
  if [ -z "$mr_p50" ] || [ -z "$mr_p95" ] || [ "$mr_recv" != "500" ] || [ "$mr_failed" != "0" ]; then
    kill "$mr_srv_pid" 2>/dev/null || true
    fail "echo-client invalid phase=$mr_phase repeat=$mr_repeat line=$mr_client_line"
  fi
  wait_server_exit "$mr_srv_pid" 50 "echo-server $mr_phase/$mr_repeat"
  mr_server_line=$(grep '^server received=' "$mr_srv_log" | tail -1 || true)
  [ "$mr_server_line" = "server received=500" ] || fail "echo-server line invalid phase=$mr_phase repeat=$mr_repeat line=$mr_server_line"
  log "measure phase=$mr_phase workload=rtt_64x500 repeat=$mr_repeat port=$mr_port payload=64 count=500 interval_us=1000 p50_us=$mr_p50 p95_us=$mr_p95 received=$mr_recv failed=$mr_failed"
  log "  raw-client=$mr_client_line"
  log "  raw-server=$mr_server_line"
  printf 'rtt\t%s\t%s\t%s\t%s\t%s\t%s\n' "$mr_phase" "$mr_repeat" "$mr_p50" "$mr_p95" "$mr_recv" "$mr_failed" >>"$RESULTS"
}

measure_blast() {
  mb_phase=$1
  mb_workload=$2
  mb_repeat=$3
  mb_local=$4
  mb_dst=$5
  mb_port=$6
  mb_payload=$7
  mb_count=$8
  mb_srv_log="$WORK/$mb_workload-$mb_phase-$mb_repeat.sink.log"
  rm -f "$mb_srv_log"
  log "\$ ip netns exec b timeout 30 $xsh $NET_BENCH sink $mb_dst $mb_port $mb_count > $mb_srv_log 2>&1 &"
  ip netns exec b timeout 30 "$xsh" "$NET_BENCH" sink "$mb_dst" "$mb_port" "$mb_count" >"$mb_srv_log" 2>&1 &
  mb_srv_pid=$!
  BG_PIDS="$BG_PIDS $mb_srv_pid"
  wait_ready "$mb_srv_log" "$mb_srv_pid" "sink $mb_phase/$mb_workload/$mb_repeat"
  log "\$ ip netns exec a timeout 30 $xsh $NET_BENCH blast $mb_local $mb_dst $mb_port $mb_payload $mb_count"
  set +e
  mb_out=$(ip netns exec a timeout 30 "$xsh" "$NET_BENCH" blast "$mb_local" "$mb_dst" "$mb_port" "$mb_payload" "$mb_count" 2>&1)
  mb_status=$?
  set -e
  if [ "$mb_status" -ne 0 ]; then
    printf '%s\n' "$mb_out" >&2
    kill "$mb_srv_pid" 2>/dev/null || true
    fail "blast failed phase=$mb_phase workload=$mb_workload repeat=$mb_repeat status=$mb_status"
  fi
  mb_blast_line=$(printf '%s\n' "$mb_out" | grep '^blast ' | tail -1 || true)
  if [ -z "$mb_blast_line" ]; then
    kill "$mb_srv_pid" 2>/dev/null || true
    fail "blast produced no blast line phase=$mb_phase workload=$mb_workload repeat=$mb_repeat"
  fi
  wait_server_exit "$mb_srv_pid" 150 "sink $mb_phase/$mb_workload/$mb_repeat"
  mb_sink_line=$(grep '^sink ' "$mb_srv_log" | tail -1 || true)
  [ -n "$mb_sink_line" ] || fail "sink produced no sink line phase=$mb_phase workload=$mb_workload repeat=$mb_repeat"
  mb_offered=$(printf '%s\n' "$mb_blast_line" | sed -n 's/.* offered_mbps=\([0-9][0-9.]*\).*/\1/p')
  mb_b_elapsed=$(printf '%s\n' "$mb_blast_line" | sed -n 's/.* elapsed_ms=\([0-9][0-9.]*\).*/\1/p')
  mb_sink_mbps=$(printf '%s\n' "$mb_sink_line" | sed -n 's/.* mbps=\([0-9][0-9.]*\).*/\1/p')
  mb_sink_recv=$(printf '%s\n' "$mb_sink_line" | sed -n 's/.* received=\([0-9][0-9]*\).*/\1/p')
  mb_sink_elapsed=$(printf '%s\n' "$mb_sink_line" | sed -n 's/.* elapsed_ms=\([0-9][0-9.]*\).*/\1/p')
  if [ -z "$mb_offered" ] || [ -z "$mb_sink_mbps" ] || [ -z "$mb_sink_recv" ]; then
    fail "could not parse blast/sink lines: $mb_blast_line / $mb_sink_line"
  fi
  [ "$mb_sink_recv" -gt 0 ] || fail "sink received zero packets phase=$mb_phase workload=$mb_workload repeat=$mb_repeat"
  log "measure phase=$mb_phase workload=$mb_workload repeat=$mb_repeat port=$mb_port payload=$mb_payload count=$mb_count offered_mbps=$mb_offered sink_mbps=$mb_sink_mbps sink_received=$mb_sink_recv blast_elapsed_ms=$mb_b_elapsed sink_elapsed_ms=$mb_sink_elapsed"
  log "  raw-blast=$mb_blast_line"
  log "  raw-sink=$mb_sink_line"
  printf 'blast\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$mb_phase" "$mb_workload" "$mb_repeat" "$mb_payload" "$mb_count" "$mb_offered" "$mb_sink_mbps" "$mb_sink_recv" "$mb_b_elapsed" "$mb_sink_elapsed" >>"$RESULTS"
}

run_workloads() {
  rw_phase=$1
  rw_local=$2
  rw_dst=$3
  rw_rtt_base=$4
  rw_small_base=$5
  rw_large_base=$6
  run_i=1
  while [ "$run_i" -le 3 ]; do
    measure_rtt "$rw_phase" "$run_i" "$rw_local" "$rw_dst" $((rw_rtt_base + run_i))
    run_i=$((run_i + 1))
  done
  run_i=1
  while [ "$run_i" -le 3 ]; do
    measure_blast "$rw_phase" blast_1200x2000 "$run_i" "$rw_local" "$rw_dst" $((rw_small_base + run_i)) 1200 2000
    run_i=$((run_i + 1))
  done
  run_i=1
  while [ "$run_i" -le 3 ]; do
    measure_blast "$rw_phase" blast_1200x20000 "$run_i" "$rw_local" "$rw_dst" $((rw_large_base + run_i)) 1200 20000
    run_i=$((run_i + 1))
  done
}

# --- baseline: kernel WireGuard alone --------------------------------------

baseline_phase() {
  mkdir -p "$WORK/baseline-keys"
  chmod 700 "$WORK/baseline-keys"
  wg genkey >"$WORK/baseline-keys/a.key"
  wg pubkey <"$WORK/baseline-keys/a.key" >"$WORK/baseline-keys/a.pub"
  wg genkey >"$WORK/baseline-keys/b.key"
  wg pubkey <"$WORK/baseline-keys/b.key" >"$WORK/baseline-keys/b.pub"
  chmod 600 "$WORK/baseline-keys/a.key" "$WORK/baseline-keys/b.key"
  log "-- baseline: kernel WireGuard direct --"
  ip -n a link add wg0 type wireguard
  ip -n a link set wg0 mtu 1420
  ip -n a addr add 100.64.0.1/32 dev wg0
  ip -n a link set wg0 up
  ip -n b link add wg0 type wireguard
  ip -n b link set wg0 mtu 1420
  ip -n b addr add 100.64.0.2/32 dev wg0
  ip -n b link set wg0 up
  ip -n a route add 100.64.0.2/32 dev wg0
  ip -n b route add 100.64.0.1/32 dev wg0
  ip netns exec a wg set wg0 private-key "$WORK/baseline-keys/a.key" listen-port 51820 \
    peer "$(cat "$WORK/baseline-keys/b.pub")" endpoint 10.99.1.2:51820 allowed-ips 100.64.0.2/32
  ip netns exec b wg set wg0 private-key "$WORK/baseline-keys/b.key" listen-port 51820 \
    peer "$(cat "$WORK/baseline-keys/a.pub")" endpoint 10.99.1.1:51820 allowed-ips 100.64.0.1/32
  log "baseline-wg0-a-mtu=$(ip -n a -d link show wg0 | sed -n '1p')"
  log "baseline-wg0-b-mtu=$(ip -n b -d link show wg0 | sed -n '1p')"
  log "baseline-addr-a=$(ip -n a addr show wg0 | tr '\n' ';')"
  log "baseline-addr-b=$(ip -n b addr show wg0 | tr '\n' ';')"
  log "baseline-route-a=$(ip -n a route show | tr '\n' ';')"
  log "baseline-route-b=$(ip -n b route show | tr '\n' ';')"
  log "baseline-wg-a-pre=$(ip netns exec a wg show wg0 | tr '\n' ';')"
  log "baseline-wg-b-pre=$(ip netns exec b wg show wg0 | tr '\n' ';')"
  set +e
  ping_out=$(ip netns exec a ping -c 2 -W 3 100.64.0.2 2>&1)
  ping_status=$?
  set -e
  log "baseline-ping-a-to-b=$(printf '%s\n' "$ping_out" | tr '\n' ';')"
  [ "$ping_status" -eq 0 ] || fail "baseline ping a->b failed: $ping_out"
  case "$ping_out" in
    *"0% packet loss"*) ;;
    *) fail "baseline ping a->b had loss: $ping_out" ;;
  esac
  ping_out=$(ip netns exec b ping -c 1 -W 3 100.64.0.1 2>&1)
  log "baseline-ping-b-to-a=$(printf '%s\n' "$ping_out" | tr '\n' ';')"
  case "$ping_out" in
    *"0% packet loss"*) ;;
    *) fail "baseline ping b->a had loss: $ping_out" ;;
  esac
  base_hs_a=$(ip netns exec a wg show wg0 latest-handshakes | awk 'NR == 1 { print $2 }')
  base_hs_b=$(ip netns exec b wg show wg0 latest-handshakes | awk 'NR == 1 { print $2 }')
  [ -n "$base_hs_a" ] && [ "$base_hs_a" != "0" ] || fail "baseline wg0 in a has no handshake"
  [ -n "$base_hs_b" ] && [ "$base_hs_b" != "0" ] || fail "baseline wg0 in b has no handshake"
  log "baseline-handshake-a=$base_hs_a baseline-handshake-b=$base_hs_b"
  log "baseline-wg-a=$(ip netns exec a wg show wg0 | tr '\n' ';')"
  log "baseline-wg-b=$(ip netns exec b wg show wg0 | tr '\n' ';')"
  run_workloads baseline 100.64.0.1 100.64.0.2 9900 9910 9920
  log "baseline-wg-a-post=$(ip netns exec a wg show wg0 | tr '\n' ';')"
  log "baseline-wg-b-post=$(ip netns exec b wg show wg0 | tr '\n' ';')"
  ip -n a link del wg0
  ip -n b link del wg0
  sleep 0.2
  log "baseline-teardown: wg0 deleted from a and b"
}

# --- xnet control/agent setup (from tests/netns/n3.sh, relay disabled) -----

build_native_tools() {
  BUILD_REPO="$WORK/build-repo"
  mkdir -p "$BUILD_REPO"
  cp -R "$repo/." "$BUILD_REPO/"
  set +e
  ( cd "$BUILD_REPO" && timeout 120 sh native/adapter/build.sh ) >"$WORK/adapter-build.log" 2>&1
  ad_status=$?
  set -e
  if [ "$ad_status" -ne 0 ]; then
    ( cd "$BUILD_REPO/native/adapter" && timeout 120 sh ./build.sh ) >"$WORK/adapter-build2.log" 2>&1
    ad_status=$?
    [ "$ad_status" -eq 0 ] || { cat "$WORK/adapter-build.log" "$WORK/adapter-build2.log" >&2; fail "native/adapter/build.sh failed"; }
  fi
  ADAPTER_BIN=""
  for ad_cand in \
    "$BUILD_REPO/native/adapter/xnet-adapter" \
    "$BUILD_REPO/native/adapter/bin/xnet-adapter" \
    "$BUILD_REPO/bin/xnet-adapter" \
    "$BUILD_REPO/xnet-adapter"; do
    if [ -f "$ad_cand" ]; then ADAPTER_BIN=$ad_cand; break; fi
  done
  [ -n "$ADAPTER_BIN" ] || ADAPTER_BIN=$(find "$BUILD_REPO" -type f -name xnet-adapter 2>/dev/null | head -1 || true)
  [ -n "$ADAPTER_BIN" ] && [ -x "$ADAPTER_BIN" ] || fail "xnet-adapter was not built"
  log "adapter-binary: $ADAPTER_BIN bytes=$(wc -c <"$ADAPTER_BIN" | tr -d ' ')"
}

gen_ca() {
  CERTS_DIR="$WORK/certs"
  mkdir -p "$CERTS_DIR"
  chmod 700 "$CERTS_DIR"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERTS_DIR/ca.key" -out "$CERTS_DIR/ca.pem" -days 365 \
    -subj "/CN=xnet-n5-ca" \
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
  openssl req -newkey rsa:2048 -nodes -keyout "$gl_key" -out "$gl_csr" \
    -subj "/CN=$gl_name" >/dev/null 2>&1 || fail "openssl CSR generation failed for $gl_name"
  cat >"$gl_ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$gl_name
EOF
  openssl x509 -req -in "$gl_csr" -CA "$CERTS_DIR/ca.pem" -CAkey "$CERTS_DIR/ca.key" \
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
  CTRL_READY="$WORK/ctrl/ready"
  cat >"$CTRL_CONF" <<EOF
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
  log "controller-config: $CTRL_CONF lease_ms=$wcc_lease relay=disabled"
}

start_controller() {
  CTRL_LOG="$WORK/ctrl-serve.log"
  CTRL_READY="$WORK/ctrl/ready"
  : >"$CTRL_LOG"
  rm -f "$CTRL_STOP" "$CTRL_READY"
  log "\$ ip netns exec svc $xsh $repo/src/control/controller.xsh serve --config $CTRL_CONF --stop-file $CTRL_STOP --ready-file $CTRL_READY &"
  ip netns exec svc "$xsh" "$repo/src/control/controller.xsh" serve \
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
  log "controller-started: pid=$CTRL_PID ready=$CTRL_READY log=$(tr '\n' ';' <"$CTRL_LOG")"
}

write_agent_config() {
  wac_dev=$1
  wac_wg_base=$2
  wac_underlay_base=$3
  wac_lease=$4
  wac_peers=$5
  wac_dir="$WORK/config"
  wac_state="$WORK/state/$wac_dev"
  wac_mode=""
  if [ "$ADAPTER_MODE" = "xsh" ]; then
    wac_mode=',
  "adapter_mode": "xsh"'
  fi
  mkdir -p "$wac_dir" "$wac_state"
  chmod 700 "$wac_dir" "$WORK/state" "$wac_state"
  cat >"$wac_dir/$wac_dev.json" <<EOF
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
  "relay_ca_file": null$wac_mode
}
EOF
  chmod 600 "$wac_dir/$wac_dev.json"
  check_agent_config_perms "$wac_dir/$wac_dev.json" "$wac_state"
  capture_cmd env XNET_AGENT_PATH="$wac_dir/$wac_dev.json" timeout 20 "$xsh" "$VALIDATE_AGENT"
  [ "$RUN_STATUS" -eq 0 ] || fail "AgentConfig validation failed for $wac_dev"
  log "agent-config: device=$wac_dev path=$wac_dir/$wac_dev.json underlay_peers=$wac_peers"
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

invite_device() {
  id_dev=$1
  id_out=$2
  id_ttl=${3:-120000}
  INV_COUNTER=$((INV_COUNTER + 1))
  capture_cmd timeout 20 "$xsh" "$repo/src/control/controller.xsh" invite \
    --config "$CTRL_CONF" --device "$id_dev" --ttl-ms "$id_ttl" --name "inv-$id_dev-$INV_COUNTER" --out "$id_out"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller invite failed for $id_dev (exit $RUN_STATUS)"
  [ -f "$id_out" ] || fail "invitation file was not written: $id_out"
  id_mode=$(stat -c '%a' "$id_out")
  [ "$id_mode" = "600" ] || fail "invitation $id_out has mode $id_mode"
  log "invitation: device=$id_dev out=$id_out mode=$id_mode bytes=$(wc -c <"$id_out" | tr -d ' ')"
}

parse_enrolled_addresses() {
  pea_dev=$1
  pea_out=$2
  pea_v4=$(printf '%s\n' "$pea_out" | sed -n "s/^enrolled device=$pea_dev v4=\([^ ]*\) .*/\1/p" | head -1)
  pea_v6=$(printf '%s\n' "$pea_out" | sed -n "s/^enrolled device=$pea_dev v4=[^ ]* v6=\([^ ]*\).*/\1/p" | head -1)
  [ -n "$pea_v4" ] || fail "enrollment output for $pea_dev has no v4 address: $pea_out"
  [ -n "$pea_v6" ] || fail "enrollment output for $pea_dev has no v6 address: $pea_out"
  case "$pea_dev" in
    alpha) ALPHA_V4=$pea_v4 ;;
    beta) BETA_V4=$pea_v4 ;;
    *) fail "unexpected enrolled device $pea_dev" ;;
  esac
  log "enrolled-addresses: device=$pea_dev v4=$pea_v4 v6=$pea_v6"
}

enroll_device() {
  ed_ns=$1
  ed_dev=$2
  ed_inv=$3
  ed_cfg="$WORK/config/$ed_dev.json"
  capture_cmd timeout 30 ip netns exec "$ed_ns" "$xsh" "$repo/src/node/agent.xsh" enroll \
    --agent "$ed_cfg" --invitation "$ed_inv"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent enroll failed for $ed_dev in $ed_ns (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "^enrolled device=$ed_dev "; then
    fail "enroll output for $ed_dev lacks enrolled line: $RUN_OUT"
  fi
  parse_enrolled_addresses "$ed_dev" "$RUN_OUT"
  [ -f "$WORK/state/$ed_dev/map.bin" ] || fail "enroll did not persist map.bin for $ed_dev"
  log "enroll: device=$ed_dev ns=$ed_ns"
}

agent_sync() {
  as_ns=$1
  as_dev=$2
  as_cfg="$WORK/config/$as_dev.json"
  capture_cmd timeout 30 ip netns exec "$as_ns" "$xsh" "$repo/src/node/agent.xsh" sync --agent "$as_cfg"
  [ "$RUN_STATUS" -eq 0 ] || fail "agent sync failed for $as_dev (exit $RUN_STATUS)"
  if ! printf '%s\n' "$RUN_OUT" | grep -q "^sync device=$as_dev "; then
    fail "sync output for $as_dev lacks sync line: $RUN_OUT"
  fi
  log "sync: device=$as_dev"
}

write_policy_allow_all() {
  cat >"$WORK/policy-all.json" <<'EOF'
{"rules": [
  {"id": "allow-mesh", "sources": ["*"], "destinations": ["*"], "protocol": "any", "ports": [], "action": "accept"}
]}
EOF
  chmod 600 "$WORK/policy-all.json"
}

allow_all_policy() {
  write_policy_allow_all
  capture_cmd timeout 20 "$xsh" "$repo/src/control/controller.xsh" policy-set --config "$CTRL_CONF" --policy "$WORK/policy-all.json"
  [ "$RUN_STATUS" -eq 0 ] || fail "controller policy-set allow-all failed (exit $RUN_STATUS)"
  log "policy: allow-all stored"
}

xnet_direct_phase() {
  build_native_tools
  gen_ca
  gen_leaf_cert ctrl "$CERTS_DIR/chain.pem" "$CERTS_DIR/srv.key"
  write_controller_config 600000
  start_controller
  invite_device alpha "$WORK/invite-alpha.bin" 120000
  invite_device beta "$WORK/invite-beta.bin" 120000
  write_agent_config alpha 51830 52840 600000 '{"beta": "10.99.1.2:52840"}'
  write_agent_config beta 51830 52840 600000 '{"alpha": "10.99.1.1:52840"}'
  enroll_device a alpha "$WORK/invite-alpha.bin"
  enroll_device b beta "$WORK/invite-beta.bin"
  [ "$ALPHA_V4" = "100.64.0.1" ] || fail "unexpected alpha v4 $ALPHA_V4 (baseline uses 100.64.0.1)"
  [ "$BETA_V4" = "100.64.0.2" ] || fail "unexpected beta v4 $BETA_V4 (baseline uses 100.64.0.2)"
  allow_all_policy
  agent_sync a alpha
  agent_sync b beta
  wait_adapter_mode a direct alpha
  wait_adapter_mode b direct beta
  sleep 0.3
  log "-- xnet direct path: kernel WireGuard + xnet-adapter (agent configured, no relay) --"
  log "xnet-adapter-mode=$ADAPTER_MODE"
  log "xnet-adapter-cmdline-alpha=$(tr '\0' ' ' <"/proc/$(adapter_pid_in_ns a)/cmdline")"
  log "xnet-adapter-cmdline-beta=$(tr '\0' ' ' <"/proc/$(adapter_pid_in_ns b)/cmdline")"
  refresh_adapter_state a
  refresh_adapter_state b
  log "xnet-adapter-state-alpha-pre=$(tr '\n' ';' <"$(adapter_state_file a)")"
  log "xnet-adapter-state-beta-pre=$(tr '\n' ';' <"$(adapter_state_file b)")"
  log "xnet-wg0-a-mtu=$(ip -n a -d link show wg0 | sed -n '1p')"
  log "xnet-wg0-b-mtu=$(ip -n b -d link show wg0 | sed -n '1p')"
  log "xnet-addr-a=$(ip -n a addr show wg0 | tr '\n' ';')"
  log "xnet-addr-b=$(ip -n b addr show wg0 | tr '\n' ';')"
  log "xnet-route-a=$(ip -n a route show | tr '\n' ';')"
  log "xnet-route-b=$(ip -n b route show | tr '\n' ';')"
  set +e
  ping_out=$(ip netns exec a ping -c 2 -W 3 100.64.0.2 2>&1)
  ping_status=$?
  set -e
  log "xnet-ping-a-to-b=$(printf '%s\n' "$ping_out" | tr '\n' ';')"
  [ "$ping_status" -eq 0 ] || fail "xnet ping a->b failed: $ping_out"
  case "$ping_out" in
    *"0% packet loss"*) ;;
    *) fail "xnet ping a->b had loss: $ping_out" ;;
  esac
  ping_out=$(ip netns exec b ping -c 1 -W 3 100.64.0.1 2>&1)
  log "xnet-ping-b-to-a=$(printf '%s\n' "$ping_out" | tr '\n' ';')"
  case "$ping_out" in
    *"0% packet loss"*) ;;
    *) fail "xnet ping b->a had loss: $ping_out" ;;
  esac
  xnet_hs_a=$(ip netns exec a wg show wg0 latest-handshakes | awk 'NR == 1 { print $2 }')
  xnet_hs_b=$(ip netns exec b wg show wg0 latest-handshakes | awk 'NR == 1 { print $2 }')
  [ -n "$xnet_hs_a" ] && [ "$xnet_hs_a" != "0" ] || fail "xnet wg0 in a has no handshake"
  [ -n "$xnet_hs_b" ] && [ "$xnet_hs_b" != "0" ] || fail "xnet wg0 in b has no handshake"
  log "xnet-handshake-a=$xnet_hs_a xnet-handshake-b=$xnet_hs_b"
  log "xnet-wg-a=$(ip netns exec a wg show wg0 | tr '\n' ';')"
  log "xnet-wg-b=$(ip netns exec b wg show wg0 | tr '\n' ';')"
  xnet_cpu_a_before=$(adapter_cpu_ms a)
  xnet_cpu_b_before=$(adapter_cpu_ms b)
  run_workloads xnet 100.64.0.1 100.64.0.2 9930 9940 9950
  xnet_cpu_a_after=$(adapter_cpu_ms a)
  xnet_cpu_b_after=$(adapter_cpu_ms b)
  xnet_cpu_a_ms=$((xnet_cpu_a_after - xnet_cpu_a_before))
  xnet_cpu_b_ms=$((xnet_cpu_b_after - xnet_cpu_b_before))
  xnet_cpu_a_per_mib=$(awk -v ms="$xnet_cpu_a_ms" 'BEGIN { printf "%.2f", ms / 75.527 }')
  xnet_cpu_b_per_mib=$(awk -v ms="$xnet_cpu_b_ms" 'BEGIN { printf "%.2f", ms / 75.527 }')
  log "xnet-adapter-cpu: alpha_ms=$xnet_cpu_a_ms beta_ms=$xnet_cpu_b_ms blast_payload_bytes=79200000 blast_payload_mib=75.527 alpha_cpu_ms_per_mib=$xnet_cpu_a_per_mib beta_cpu_ms_per_mib=$xnet_cpu_b_per_mib window=rtt_64x500_x3_plus_blasts adapter_mode=$ADAPTER_MODE"
  refresh_adapter_state a
  refresh_adapter_state b
  log "xnet-adapter-state-alpha-post=$(tr '\n' ';' <"$(adapter_state_file a)")"
  log "xnet-adapter-state-beta-post=$(tr '\n' ';' <"$(adapter_state_file b)")"
  log "xnet-wg-a-post=$(ip netns exec a wg show wg0 | tr '\n' ';')"
  log "xnet-wg-b-post=$(ip netns exec b wg show wg0 | tr '\n' ';')"
  a_mode=$(state_value "$(adapter_state_file a)" mode)
  b_mode=$(state_value "$(adapter_state_file b)" mode)
  [ "$a_mode" = "direct" ] && [ "$b_mode" = "direct" ] || fail "adapter mode changed after traffic: a=$a_mode b=$b_mode"
  a_relay_tx=$(state_value "$(adapter_state_file a)" relay_frames_tx)
  a_relay_rx=$(state_value "$(adapter_state_file a)" relay_frames_rx)
  b_relay_tx=$(state_value "$(adapter_state_file b)" relay_frames_tx)
  b_relay_rx=$(state_value "$(adapter_state_file b)" relay_frames_rx)
  [ "${a_relay_tx:-0}" = "0" ] && [ "${a_relay_rx:-0}" = "0" ] || fail "alpha adapter relay frames nonzero: tx=$a_relay_tx rx=$a_relay_rx"
  [ "${b_relay_tx:-0}" = "0" ] && [ "${b_relay_rx:-0}" = "0" ] || fail "beta adapter relay frames nonzero: tx=$b_relay_tx rx=$b_relay_rx"
  a_fwg=$(state_value "$(adapter_state_file a)" from_wg_pkts)
  b_fwg=$(state_value "$(adapter_state_file b)" from_wg_pkts)
  [ "${a_fwg:-0}" -gt 0 ] && [ "${b_fwg:-0}" -gt 0 ] || fail "adapter counters did not advance: a=$a_fwg b=$b_fwg"
  log "xnet-path-verified: mode=direct relay_frames=0 alpha_from_wg_pkts=$a_fwg beta_from_wg_pkts=$b_fwg"
}

# --- summary ---------------------------------------------------------------

summarize() {
  awk -F '\t' '
    function sortnum(a, n,   i, j, t) {
      for (i = 2; i <= n; i++) {
        t = a[i]
        for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]
        a[j + 1] = t
      }
    }
    function median(a, n,   b, i) {
      if (n < 1) return 0
      for (i = 1; i <= n; i++) b[i] = a[i]
      sortnum(b, n)
      if (n % 2 == 1) return b[(n + 1) / 2]
      return (b[n / 2] + b[n / 2 + 1]) / 2
    }
    function joinv(a, n,   b, i, s) {
      for (i = 1; i <= n; i++) b[i] = a[i]
      sortnum(b, n)
      s = ""
      for (i = 1; i <= n; i++) {
        if (i > 1) s = s ",";
        s = s b[i]
      }
      return s
    }
    $1 == "rtt" {
      phase = $2
      r = ++rc[phase]
      rp50[phase, r] = $4 + 0
      rp95[phase, r] = $5 + 0
      next
    }
    $1 == "blast" {
      phase = $2
      wl = $3
      k = phase "_" wl
      r = ++bc[k]
      bo[k, r] = $7 + 0
      bs[k, r] = $8 + 0
      br[k, r] = $9 + 0
      next
    }
    END {
      nph = 2
      ph[1] = "baseline"; ph[2] = "xnet"
      nwl = 2
      wls[1] = "blast_1200x2000"; wls[2] = "blast_1200x20000"
      gate_pass = 1
      worst_ratio = 9999.0
      worst_gap = -9999.0
      worst_wl = ""
      for (wi = 1; wi <= nwl; wi++) {
        wl = wls[wi]
        for (pi = 1; pi <= nph; pi++) {
          phase = ph[pi]
          k = phase "_" wl
          n = bc[k]
          if (n < 1) {
            print "summary workload=" wl " phase=" phase " repeats=0 status=MISSING"
            gate_pass = 0
            continue
          }
          for (i = 1; i <= n; i++) {
            so[i] = bo[k, i]; ss[i] = bs[k, i]; sr[i] = br[k, i]
          }
          medoff[phase, wl] = median(so, n)
          medsink[phase, wl] = median(ss, n)
          print "summary workload=" wl " phase=" phase " repeats=" n \
            " offered_mbps_median=" sprintf("%.2f", medoff[phase, wl]) \
            " offered_mbps_repeats=" joinv(so, n) \
            " sink_mbps_median=" sprintf("%.2f", medsink[phase, wl]) \
            " sink_mbps_repeats=" joinv(ss, n) \
            " sink_received_repeats=" joinv(sr, n)
        }
        if (bc["baseline_" wl] >= 1 && bc["xnet_" wl] >= 1 && medsink["baseline", wl] > 0) {
          sratio = medsink["xnet", wl] * 100.0 / medsink["baseline", wl]
          oratio = medoff["xnet", wl] * 100.0 / medoff["baseline", wl]
          gap = sratio - 95.0
          status = (sratio >= 95.0) ? "PASS" : "UNDER-TARGET"
          if (sratio < 95.0) gate_pass = 0
          if (sratio < worst_ratio) {
            worst_ratio = sratio
            worst_gap = gap
            worst_wl = wl
          }
          print "compare workload=" wl \
            " baseline_sink_mbps_median=" sprintf("%.2f", medsink["baseline", wl]) \
            " xnet_sink_mbps_median=" sprintf("%.2f", medsink["xnet", wl]) \
            " sink_ratio_percent=" sprintf("%.2f", sratio) \
            " target_percent=95.00 gap_percent=" sprintf("%.2f", gap) \
            " status=" status \
            " baseline_offered_mbps_median=" sprintf("%.2f", medoff["baseline", wl]) \
            " xnet_offered_mbps_median=" sprintf("%.2f", medoff["xnet", wl]) \
            " offered_ratio_percent=" sprintf("%.2f", oratio)
        } else {
          print "compare workload=" wl " status=MISSING"
          gate_pass = 0
        }
      }
      for (pi = 1; pi <= nph; pi++) {
        phase = ph[pi]
        n = rc[phase]
        if (n < 1) {
          print "summary workload=rtt_64x500 phase=" phase " repeats=0 status=MISSING"
          gate_pass = 0
          continue
        }
        for (i = 1; i <= n; i++) { a50[i] = rp50[phase, i]; a95[i] = rp95[phase, i] }
        m50[phase] = median(a50, n)
        m95[phase] = median(a95, n)
        print "summary workload=rtt_64x500 phase=" phase " repeats=" n \
          " p50_us_median=" sprintf("%.2f", m50[phase]) \
          " p50_us_repeats=" joinv(a50, n) \
          " p95_us_median=" sprintf("%.2f", m95[phase]) \
          " p95_us_repeats=" joinv(a95, n)
      }
      if (rc["baseline"] >= 1 && rc["xnet"] >= 1) {
        print "compare workload=rtt_64x500" \
          " baseline_p50_us_median=" sprintf("%.2f", m50["baseline"]) \
          " xnet_p50_us_median=" sprintf("%.2f", m50["xnet"]) \
          " delta_p50_us=" sprintf("%.2f", m50["xnet"] - m50["baseline"]) \
          " baseline_p95_us_median=" sprintf("%.2f", m95["baseline"]) \
          " xnet_p95_us_median=" sprintf("%.2f", m95["xnet"]) \
          " delta_p95_us=" sprintf("%.2f", m95["xnet"] - m95["baseline"])
      }
      print "GATE direct_throughput=" (gate_pass ? "PASS" : "UNDER-TARGET") \
        " target_percent=95.00 worst_workload=" worst_wl \
        " worst_sink_ratio_percent=" sprintf("%.2f", worst_ratio) \
        " worst_gap_percent=" sprintf("%.2f", worst_gap)
      print "measurement=complete"
      print "qualification_claim=false"
    }
  ' "$RESULTS"
}

# --- main ------------------------------------------------------------------

command -v ip >/dev/null 2>&1 || fail "missing ip"
for tool in wg nft openssl ping ss awk sed tr wc cat readlink sha256sum stat timeout mktemp find grep sort tee; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done
[ -x "$xsh" ] || fail "missing executable xsh: $xsh"
[ -f "$NET_BENCH" ] || fail "missing net_bench: $NET_BENCH"
[ -f "$AGENT_SET_UNDERLAY" ] || fail "missing agent_set_underlay: $AGENT_SET_UNDERLAY"
[ -f "$VALIDATE_AGENT" ] || fail "missing validate_agent: $VALIDATE_AGENT"
[ -f "$repo/native/adapter/build.sh" ] || fail "missing native/adapter/build.sh"
test -d /sys/module/wireguard || fail "kernel WireGuard module is not loaded (/sys/module/wireguard absent)"
actual_xsh_sha=$(sha256_file "$xsh")
[ "$actual_xsh_sha" = "$exp_xsh" ] || fail "xsh digest mismatch: expected $exp_xsh actual $actual_xsh_sha"

mkdir -p "$work"
WORK=$(mktemp -d "$work/xnet-direct-throughput.XXXXXX")
RESULTS="$WORK/results.tsv"
: >"$RESULTS"

log "== environment =="
log "qualification_claim=false"
log "measurement_only=true"
log "source_commit=$source_commit"
log "target=x86_64-linux-musl"
log "kernel=$(uname -s) $(uname -r) $(uname -m)"
log "alpine_release=$(cat /etc/alpine-release 2>/dev/null || printf unknown)"
log "image_name=$image_name"
log "image_id=$image_id"
log "cpu_count=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || printf 0)"
log "loadavg_start=$(cat /proc/loadavg)"
log "xsh_version=$("$xsh" -V 2>&1 | head -1)"
log "xsh_sha256=$actual_xsh_sha"
log "xsh_expected_sha256=$exp_xsh"
log "wireguard_module=loaded"
log "iproute2_version=$(ip -V 2>&1 | head -1)"
log "wg_version=$(wg --version 2>&1 | head -1)"
log "net_bench=$NET_BENCH"
log "workloads=rtt_64Bx500_1ms; blast_1200Bx2000; blast_1200Bx20000; repeats=3_each_phase"
log "mtu=1420 (veth/bridge and both wg0 interfaces)"
log "inner_addresses=100.64.0.1 (a) 100.64.0.2 (b)"
log "baseline=kernel WireGuard alone (wg0 in ns a/b, endpoint peer eth0:51820, allowed-ips /32, keepalive off)"
log "xnet=kernel WireGuard wg0 + one xnet-adapter per side in direct mode (--underlay-peer), agent/controller configured, relay disabled"
log

topology_setup
log
baseline_phase
log
xnet_direct_phase
log
log "-- summary --"
summarize
log
log "loadavg_end=$(cat /proc/loadavg)"
log "qualification_claim=false"
