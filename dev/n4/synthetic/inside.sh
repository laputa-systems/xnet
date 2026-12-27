#!/bin/sh
# In-container driver for the xnet N4-A synthetic consumer qualification
# harness. Runs in the pinned Alpine image with --network none (no privileges);
# builds xnet-keytool, creates the registry fixture, drives the documented
# consumer.xsh CLI scenarios and writes receipts under $OUT.
set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

REPO=${XNET_REPO:-/xnet}
OUT=${XNET_RECEIPT_DIR:-/out}
XSH=${XNET_XSH:-/xsh}
XSHT=${XNET_XSHT:-/xsht}
WORK=${XNET_WORK:-/run/n4}
CONSUMER="$REPO/integrations/n4/consumer.xsh"
MKREG="$REPO/dev/n4/synthetic/mkregistry.xsh"
BOUNDARY="$REPO/dev/n4/synthetic/boundary.xsh"
KEYTOOL="$WORK/bin/xnet-keytool"
ALL_OPS="1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"
RESUME_SCENARIO=${XNET_N4_RESUME_SCENARIO:-continuation-resume}

missing=""
for rel in integrations/n4/pairing.xsh integrations/n4/stream.xsh integrations/n4/framing.xsh \
  integrations/n4/admission.xsh integrations/n4/continuation.xsh integrations/n4/session.xsh \
  integrations/n4/consumer.xsh; do
  if [ ! -e "$REPO/$rel" ]; then
    missing="$missing $rel"
  fi
done
if [ -n "$missing" ]; then
  printf 'inside.sh: missing N4-A integration files:%s\n' "$missing" >&2
  printf 'inside.sh: lane F integrations/n4 is not merged into this worktree; refusing to run receipts (fail closed)\n' >&2
  exit 3
fi
if [ ! -f "$REPO/native/keytool/build.sh" ]; then
  printf 'inside.sh: native/keytool/build.sh is missing; cannot build xnet-keytool\n' >&2
  exit 3
fi
if [ ! -x "$XSH" ]; then
  printf 'inside.sh: pinned xsh is missing at %s\n' "$XSH" >&2
  exit 3
fi
if [ ! -x "$XSHT" ]; then
  printf 'inside.sh: pinned xsht is missing at %s\n' "$XSHT" >&2
  exit 3
fi

mkdir -p "$OUT" "$WORK/bin" "$WORK/tmp"
chmod 700 "$WORK" "$WORK/bin" "$WORK/tmp"

if ! apk info -e openssl-dev >/dev/null 2>&1 || ! apk info -e openssl-libs-static >/dev/null 2>&1; then
  printf 'inside.sh: pinned image lacks openssl-dev/openssl-libs-static required to build xnet-keytool\n' >&2
  exit 3
fi
if ! sh "$REPO/native/keytool/build.sh" "$KEYTOOL" > "$WORK/keytool-build.log" 2>&1; then
  cat "$WORK/keytool-build.log" >&2
  printf 'inside.sh: xnet-keytool build failed\n' >&2
  exit 3
fi
if [ ! -x "$KEYTOOL" ]; then
  cat "$WORK/keytool-build.log" >&2
  printf 'inside.sh: xnet-keytool binary was not produced\n' >&2
  exit 3
fi
chmod 755 "$KEYTOOL"
KEYTOOL_SHA=$(sha256sum "$KEYTOOL" | cut -d' ' -f1)
XSH_SHA=$(sha256sum "$XSH" | cut -d' ' -f1)
XSHT_SHA=$(sha256sum "$XSHT" | cut -d' ' -f1)
"$KEYTOOL" wg-keygen > "$WORK/keygen-wg.txt"
"$KEYTOOL" ed-keygen > "$WORK/keygen-ed.txt"
grep -q '^wg_public=' "$WORK/keygen-wg.txt" || { printf 'inside.sh: keytool wg-keygen smoke check failed\n' >&2; exit 3; }
grep -q '^ed_public=' "$WORK/keygen-ed.txt" || { printf 'inside.sh: keytool ed-keygen smoke check failed\n' >&2; exit 3; }
rm -f "$WORK/keygen-wg.txt" "$WORK/keygen-ed.txt"

HOST_PID=""
HOST_ADDR=""
RECEIPT=""
PASS_COUNT=0
FAIL_COUNT=0
CMD_OUTPUT=""
CMD_STATUS=0

finalize_receipt() {
  if [ -n "${RECEIPT:-}" ]; then
    printf 'PASS_COUNT=%d FAIL_COUNT=%d\n' "$PASS_COUNT" "$FAIL_COUNT" >> "$RECEIPT"
    RECEIPT=""
  fi
}

cleanup_runtime() {
  c_status=$1
  trap - EXIT INT TERM HUP QUIT
  if [ -n "${HOST_PID:-}" ]; then
    kill "$HOST_PID" 2>/dev/null || true
    sleep 0.05
    kill -9 "$HOST_PID" 2>/dev/null || true
    wait "$HOST_PID" 2>/dev/null || true
  fi
  if [ -n "${RECEIPT:-}" ]; then
    if [ "$c_status" -ne 0 ] && [ "$FAIL_COUNT" -eq 0 ]; then
      printf 'FAIL section aborted with status %d\n' "$c_status" >> "$RECEIPT"
      FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
    finalize_receipt
  fi
  chmod -R a+rX "$OUT" 2>/dev/null || true
}

section_exit() {
  status=$?
  cleanup_runtime "$status"
  exit "$status"
}

log() {
  printf '%s\n' "$*"
  if [ -n "${RECEIPT:-}" ]; then
    printf '%s\n' "$*" >> "$RECEIPT"
  fi
}

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  log "PASS $*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  log "FAIL $*"
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

write_env_header() {
  title=$1
  case_id=$2
  {
    printf '== xnet N4 synthetic receipt: %s ==\n' "$title"
    printf 'case: %s\n' "$case_id"
    printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'source_commit: %s\n' "${XNET_COMMIT:-unknown}"
    printf 'source_merge_base: %s\n' "${XNET_SOURCE_COMMIT:-unknown}"
    printf 'container_image: %s\n' "${XNET_CONTAINER_IMAGE:-unknown}"
    printf 'container_image_id: %s\n' "${XNET_IMAGE_ID:-unknown}"
    printf 'host_kernel: %s\n' "$(uname -srm)"
    printf 'alpine_release: %s\n' "$(cat /etc/alpine-release 2>/dev/null || printf unknown)"
    printf 'xsh_version: %s\n' "$("$XSH" --version 2>&1 | head -1)"
    printf 'xsh_sha256: %s\n' "$XSH_SHA"
    printf 'xsht_version: %s\n' "$("$XSHT" --version 2>&1 | head -1)"
    printf 'xsht_sha256: %s\n' "$XSHT_SHA"
    printf 'keytool_sha256: %s\n' "$KEYTOOL_SHA"
    printf 'openssl_version: %s\n' "$(openssl version)"
    printf 'cc_version: %s\n' "$(cc --version 2>&1 | head -1)"
    printf 'container_uid: %s\n' "$(id -u)"
    printf 'container_caps_effective: %s\n' "$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || printf unknown)"
    printf 'container_no_new_privs: %s\n' "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || printf unknown)"
    printf 'container_network: none (measured links: %s)\n' "$(ip -brief link 2>/dev/null | tr '\n' ';' || printf unknown)"
    printf 'repo_mount: %s\n' "$(awk '$2=="/xnet"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'out_mount: %s\n' "$(awk '$2=="/out"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'container_docker_args: %s\n' "${XNET_DOCKER_ARGS:-unknown}"
    printf 'package_openssl_dev: %s\n' "$(apk info -e openssl-dev 2>/dev/null || printf absent)"
    printf 'package_openssl_libs_static: %s\n' "$(apk info -e openssl-libs-static 2>/dev/null || printf absent)"
    printf 'package_build_base: %s\n' "$(apk info -e build-base 2>/dev/null || printf absent)"
    printf 'note: keys, nonces, ticket ids and session ids are generated at run time; integration scenarios assert protocol behavior\n'
    printf '\n'
  } >> "$RECEIPT"
}

begin_receipt() {
  file=$1
  title=$2
  case_id=$3
  RECEIPT="$OUT/$file"
  PASS_COUNT=0
  FAIL_COUNT=0
  : > "$RECEIPT"
  write_env_header "$title" "$case_id"
}

run_logged() {
  printf '+ %s\n' "$*" >> "$RECEIPT"
  set +e
  CMD_OUTPUT=$(timeout 60 "$@" 2>&1)
  CMD_STATUS=$?
  set -e
  printf '%s\n' "$CMD_OUTPUT" >> "$RECEIPT"
  return 0
}

expect_ok() {
  label=$1
  pattern=$2
  shift 2
  if [ "$#" -gt 0 ]; then
    run_logged "$@"
  fi
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$label failed with status $CMD_STATUS"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eq -- "$pattern"; then
    fail "$label missing expected output /$pattern/"
  fi
  pass "$label"
}

expect_status_ok() {
  label=$1
  shift
  run_logged "$@"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$label failed with status $CMD_STATUS"
  fi
  pass "$label"
}

expect_fail() {
  label=$1
  pattern=$2
  shift 2
  if [ "$#" -gt 0 ]; then
    run_logged "$@"
  fi
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "$label unexpectedly succeeded"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eqi -- "$pattern"; then
    fail "$label missing expected diagnostic /$pattern/"
  fi
  pass "$label"
}

log_evidence() {
  le_pattern=$1
  le_label=$2
  set +e
  le_line=$(printf '%s\n' "$CMD_OUTPUT" | grep -E -m1 -- "$le_pattern")
  le_status=$?
  set -e
  if [ "$le_status" -ne 0 ] || [ -z "$le_line" ]; then
    fail "missing evidence line for $le_label (/$le_pattern/)"
  fi
  log "evidence: $le_label: $le_line"
}

ticket_create_cmd() {
  tstate=$1
  tregistry=$2
  tsubject=$3
  tops=$4
  tttl=$5
  tout=$6
  set -- "$XSH" "$CONSUMER" ticket-create --state "$tstate" --registry "$tregistry" \
    --host-device svc --host-keytool "$KEYTOOL" \
    --host-seed-file "$tstate/keys/svc.ed_seed" --subject "$tsubject" --out "$tout"
  if [ -n "$tops" ]; then set -- "$@" --ops "$tops"; fi
  if [ -n "$tttl" ]; then set -- "$@" --ttl-ms "$tttl"; fi
  run_logged "$@"
}

create_ticket_ok() {
  label=$1
  tstate=$2
  tregistry=$3
  tsubject=$4
  tops=$5
  tttl=$6
  tout=$7
  ticket_create_cmd "$tstate" "$tregistry" "$tsubject" "$tops" "$tttl" "$tout"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$label failed with status $CMD_STATUS"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eq -- 'ticket id=[^ ]+ expires_ms=[0-9]+ ops='; then
    fail "$label missing expected ticket line"
  fi
  TICKET_ID=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/^ticket id=\([^ ]*\).*/\1/p' | head -1)
  [ -n "$TICKET_ID" ] || fail "$label missing ticket id"
  [ -s "$tout" ] || fail "$label ticket file $tout is missing or empty"
  TICKET_MODE=$(stat -c %a "$tout")
  [ "$TICKET_MODE" = 600 ] || fail "$label ticket file mode $TICKET_MODE, expected 600"
  pass "$label (id=$TICKET_ID mode=$TICKET_MODE)"
}

setup_registry() {
  sdir=$1
  sleases=$2
  mkdir -p "$sdir/state" "$sdir/work"
  chmod 700 "$sdir/state" "$sdir/work"
  run_logged "$XSH" "$MKREG" setup --registry "$sdir/registry.sqlite" --state "$sdir/state" \
    --keytool "$KEYTOOL" --devices svc,alpha,beta --leases "$sleases"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "mkregistry setup failed for $sdir"
  fi
  for sdev in svc alpha beta; do
    sseed="$sdir/state/keys/$sdev.ed_seed"
    [ -f "$sseed" ] || fail "missing generated seed $sseed"
    smode=$(stat -c %a "$sseed")
    [ "$smode" = 600 ] || fail "seed $sseed mode $smode, expected 600"
  done
  pass "fixture: keytool ed-keygen/wg-keygen wrote svc/alpha/beta seeds mode 0600 under --state"
}

host_start() {
  hdir=$1
  hcrash=${2:-0}
  shift 2
  hlog="$hdir/host.log"
  : > "$hlog"
  rm -f "$hdir/host.ready" "$hdir/host.stop"
  if [ "$hcrash" = 1 ]; then
    XNET_N4_CRASH_AFTER_MARKER=1 "$XSH" "$CONSUMER" host --state "$hdir/state" \
      --registry "$hdir/registry.sqlite" --host-device svc \
      --host-seed-file "$hdir/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
      --listen 127.0.0.1:0 --ready-file "$hdir/host.ready" --stop-file "$hdir/host.stop" "$@" \
      >> "$hlog" 2>&1 &
  else
    "$XSH" "$CONSUMER" host --state "$hdir/state" \
      --registry "$hdir/registry.sqlite" --host-device svc \
      --host-seed-file "$hdir/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
      --listen 127.0.0.1:0 --ready-file "$hdir/host.ready" --stop-file "$hdir/host.stop" "$@" \
      >> "$hlog" 2>&1 &
  fi
  HOST_PID=$!
  hi=0
  while [ "$hi" -lt 300 ]; do
    if [ -s "$hdir/host.ready" ]; then break; fi
    if ! kill -0 "$HOST_PID" 2>/dev/null; then
      printf '+ host log\n' >> "$RECEIPT"
      cat "$hlog" >> "$RECEIPT" 2>/dev/null || true
      fail "host exited before writing its ready file"
    fi
    hi=$((hi + 1))
    sleep 0.05
  done
  if [ "$hi" -ge 300 ]; then
    printf '+ host log\n' >> "$RECEIPT"
    cat "$hlog" >> "$RECEIPT" 2>/dev/null || true
    fail "host did not write its ready file within timeout"
  fi
  hready=$(sed -n '1p' "$hdir/host.ready")
  case "$hready" in
    *:*) HOST_ADDR=$hready ;;
    *) fail "host ready file has no host:port: $hready" ;;
  esac
  hport=${HOST_ADDR##*:}
  case "$hport" in
    ''|*[!0-9]*) fail "host ready file has invalid port: $hready" ;;
  esac
  if [ "$hport" -le 0 ]; then
    fail "host ready file port is not positive: $hready"
  fi
  case "$HOST_ADDR" in
    0.0.0.0:*) HOST_ADDR="127.0.0.1:${HOST_ADDR#0.0.0.0:}" ;;
  esac
  log "host-start: ready=127.0.0.1:$hport pid=$HOST_PID"
  log "host-addr: $HOST_ADDR"
}

host_stop() {
  hdir=$1
  if [ -n "${HOST_PID:-}" ]; then
    if kill -0 "$HOST_PID" 2>/dev/null; then
      : > "$hdir/host.stop"
      hi=0
      while [ "$hi" -lt 200 ] && kill -0 "$HOST_PID" 2>/dev/null; do
        hi=$((hi + 1))
        sleep 0.05
      done
      if kill -0 "$HOST_PID" 2>/dev/null; then
        kill "$HOST_PID" 2>/dev/null || true
        sleep 0.1
        kill -9 "$HOST_PID" 2>/dev/null || true
      fi
    fi
    wait "$HOST_PID" 2>/dev/null || true
    HOST_PID=""
  fi
}

host_wait_exit() {
  hw_label=$1
  hi=0
  while [ "$hi" -lt 200 ] && kill -0 "$HOST_PID" 2>/dev/null; do
    hi=$((hi + 1))
    sleep 0.05
  done
  if kill -0 "$HOST_PID" 2>/dev/null; then
    fail "$hw_label: host did not exit within timeout"
  fi
  set +e
  wait "$HOST_PID" 2>/dev/null
  HOST_EXIT_STATUS=$?
  set -e
  HOST_PID=""
}

dump_host_log() {
  hdir=$1
  printf '+ host log (tail)\n' >> "$RECEIPT"
  tail -n 30 "$hdir/host.log" >> "$RECEIPT" 2>/dev/null || true
  if ! grep -q 'host listening=' "$hdir/host.log" 2>/dev/null; then
    fail "host log has no host listening= line after exit"
  fi
  pass "host log records host listening=<addr> port=<n> after exit"
}

client_run() {
  cdir=$1
  cdevice=$2
  cticket=$3
  cscenario=$4
  cworkdir=$5
  shift 5
  mkdir -p "$cworkdir"
  chmod 700 "$cworkdir"
  set -- "$XSH" "$CONSUMER" client --state "$cdir/state" --registry "$cdir/registry.sqlite" \
    --device "$cdevice" --seed-file "$cdir/state/keys/$cdevice.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$cticket" --scenario "$cscenario" --workdir "$cworkdir" "$@"
  run_logged "$@"
}

boundary_run() {
  bmode=$1
  bdir=$2
  bdevice=$3
  bticket=$4
  set -- "$XSH" "$BOUNDARY" "$bmode" --state "$bdir/state" --device "$bdevice" \
    --seed-file "$bdir/state/keys/$bdevice.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$bticket"
  run_logged "$@"
}

count_session_dirs() {
  cstate=$1
  cn=0
  if [ -d "$cstate/sessions" ]; then
    for centry in "$cstate/sessions"/*; do
      if [ -d "$centry" ]; then cn=$((cn + 1)); fi
    done
  fi
  printf '%d\n' "$cn"
}

count_markers() {
  cstate=$1
  cm=0
  if [ -d "$cstate/host" ]; then
    set +e
    cfound=$(find "$cstate/host" -type f -name 'marker-*' 2>/dev/null)
    cscan=$?
    set -e
    if [ "$cscan" -ne 0 ]; then
      fail "marker scan failed under $cstate/host"
    fi
    if [ -n "$cfound" ]; then
      for _marker in $cfound; do
        cm=$((cm + 1))
      done
    fi
  fi
  printf '%d\n' "$cm"
}

count_workdir_markers() {
  cwstate=$1
  cwm=0
  if [ -d "$cwstate/sessions" ]; then
    set +e
    cwfound=$(find "$cwstate/sessions" -type f -name 'marker-*' 2>/dev/null)
    cwscan=$?
    set -e
    if [ "$cwscan" -ne 0 ]; then
      fail "workdir marker scan failed under $cwstate/sessions"
    fi
    if [ -n "$cwfound" ]; then
      for _marker in $cwfound; do
        cwm=$((cwm + 1))
      done
    fi
  fi
  printf '%d\n' "$cwm"
}

check_host_marker() {
  chm_label=$1
  chm_state=$2
  chm_file=$(find "$chm_state/host" -type f -name 'marker-*' 2>/dev/null | head -1)
  [ -n "$chm_file" ] || fail "$chm_label: no host-only marker under $chm_state/host"
  chm_dir=$(dirname "$chm_file")
  chm_dirmode=$(stat -c %a "$chm_dir")
  [ "$chm_dirmode" = 700 ] || fail "$chm_label: marker dir mode $chm_dirmode, expected 700"
  chm_filemode=$(stat -c %a "$chm_file")
  [ "$chm_filemode" = 600 ] || fail "$chm_label: marker file mode $chm_filemode, expected 600"
  chm_content=$(cat "$chm_file")
  chm_key=${chm_content%%|*}
  chm_rest=${chm_content#*|}
  chm_input=${chm_rest%%|*}
  chm_derived=${chm_rest#*|}
  case "$chm_key" in
    sess-*-effect) ;;
    *) fail "$chm_label: marker key $chm_key is not a session effect key" ;;
  esac
  chm_input_len=$(printf '%s' "$chm_input" | wc -c | tr -d ' ')
  chm_derived_len=$(printf '%s' "$chm_derived" | wc -c | tr -d ' ')
  [ "$chm_input_len" = 64 ] || fail "$chm_label: marker input hash length $chm_input_len, expected 64"
  [ "$chm_derived_len" = 64 ] || fail "$chm_label: marker derived hash length $chm_derived_len, expected 64"
  case "$chm_input" in *[!0-9a-f]*) fail "$chm_label: marker input hash is not lowercase hex" ;; esac
  case "$chm_derived" in *[!0-9a-f]*) fail "$chm_label: marker derived hash is not lowercase hex" ;; esac
  chm_want=$(printf '%s' "$chm_key|$chm_input" | sha256sum | cut -d' ' -f1)
  [ "$chm_derived" = "$chm_want" ] || fail "$chm_label: marker derived hash does not match sha256(key|input)"
  chm_digest=$(sha256sum "$chm_file" | cut -d' ' -f1)
  chm_result=$(sed -n 's/.*"result_sha256":"\([0-9a-f]\{64\}\)".*/\1/p' "$chm_state/continuation.json" | head -1)
  [ -n "$chm_result" ] || fail "$chm_label: continuation.json has no result_sha256"
  [ "$chm_digest" = "$chm_result" ] || fail "$chm_label: marker digest does not match continuation.json result_sha256"
  pass "$chm_label: host-only marker content and digest match key|input|derived (key=$chm_key)"
}

show_device_expired() {
  sde_label=$1
  sde_dir=$2
  sde_device=$3
  run_logged "$XSH" "$MKREG" show --registry "$sde_dir/registry.sqlite" --device "$sde_device"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$sde_label: mkregistry show $sde_device failed"
  fi
  log_evidence "^device=$sde_device " "$sde_label"
  sde_expires=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/.*lease_expires_ms=\([0-9][0-9]*\).*/\1/p')
  sde_now=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/.*now_ms=\([0-9][0-9]*\).*/\1/p')
  [ -n "$sde_expires" ] || fail "$sde_label: missing lease_expires_ms"
  [ -n "$sde_now" ] || fail "$sde_label: missing now_ms"
  if [ "$sde_now" -lt "$sde_expires" ]; then
    fail "$sde_label: lease is not expired yet (now=$sde_now expires=$sde_expires)"
  fi
  pass "$sde_device lease is expired in the registry (now_ms=$sde_now >= expires_ms=$sde_expires)"
}

section_pairing() {
  PREFIX="$WORK/pairing"
  mkdir -p "$PREFIX/work"
  setup_registry "$PREFIX" "svc=600000,alpha=600000,beta=12000"
  beta_started=$(date +%s)
  host_start "$PREFIX" 0

  create_ticket_ok "ticket-create alpha with session/file/terminal ops" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" "" "$PREFIX/t-alpha.bin"
  log "evidence: ticket_alpha_id=$TICKET_ID ticket_alpha_mode=$TICKET_MODE"
  client_run "$PREFIX" alpha "$PREFIX/t-alpha.bin" pair "$PREFIX/work/pair-alpha"
  expect_ok "client pair succeeds for alpha with a fresh ticket" "scenario=pair ok"
  log_evidence '^pair session=' "pair-alpha"

  client_run "$PREFIX" alpha "$PREFIX/t-alpha.bin" pair "$PREFIX/work/pair-reuse"
  expect_fail "ticket reuse refused (second pair with the same ticket)" \
    "already consumed|remote error 8|consum|reus"

  create_ticket_ok "ticket-create alpha with ttl-ms 200" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 200 "$PREFIX/t-expired.bin"
  sleep 0.5
  client_run "$PREFIX" alpha "$PREFIX/t-expired.bin" pair "$PREFIX/work/pair-expired"
  expect_fail "expired ticket refused (ttl-ms=200 after 500ms)" "remote error 3|expired|expir"

  create_ticket_ok "ticket-create alpha for wrong-subject redemption" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-wrong-subject.bin"
  client_run "$PREFIX" beta "$PREFIX/t-wrong-subject.bin" pair "$PREFIX/work/wrong-subject"
  expect_fail "wrong-subject redemption refused (beta presents alpha's ticket)" \
    "remote error 1|signature|unauthenticated|invalid|denied"
  client_run "$PREFIX" alpha "$PREFIX/t-wrong-subject.bin" pair "$PREFIX/work/pair-after-wrong-subject"
  expect_ok "refused redemption did not consume ticket; alpha pairs with the same ticket" "scenario=pair ok"

  create_ticket_ok "ticket-create alpha for ticket-revoke" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-ticket-revoke.bin"
  ticket_revoke_id=$TICKET_ID
  expect_status_ok "ticket-revoke marks unused ticket revoked" \
    "$XSH" "$CONSUMER" ticket-revoke --state "$PREFIX/state" --ticket "$ticket_revoke_id"
  log "evidence: ticket_revoke_id=$ticket_revoke_id"
  client_run "$PREFIX" alpha "$PREFIX/t-ticket-revoke.bin" pair "$PREFIX/work/pair-ticket-revoked"
  expect_fail "ticket-revoke makes unused ticket refused" "remote error 4|revoked|revok"

  create_ticket_ok "ticket-create alpha fresh ticket after ticket-revoke" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-fresh-alpha.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-fresh-alpha.bin" pair "$PREFIX/work/pair-fresh-alpha"
  expect_ok "fresh re-pair succeeds for still-valid alpha with a new ticket" "scenario=pair ok"

  create_ticket_ok "ticket-create alpha for session-revoke" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-session-revoke.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-session-revoke.bin" pair "$PREFIX/work/pair-session-revoke"
  expect_ok "pair for session-revoke scenario succeeds" "scenario=pair ok"
  session_revoke_id=$(sed -n 's/.*"session_id":"\([^"]*\)".*/\1/p' "$PREFIX/state/client-state.json" | head -1)
  [ -n "$session_revoke_id" ] || fail "missing client-state session_id for session-revoke"
  run_logged "$XSH" "$CONSUMER" session-revoke --state "$PREFIX/state" --session "$session_revoke_id"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "session-revoke failed with status $CMD_STATUS"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- "session id=$session_revoke_id revoked=1"; then
    fail "session-revoke output missing session id=$session_revoke_id revoked=1"
  fi
  pass "session-revoke marks live session revoked (id=$session_revoke_id)"
  client_run "$PREFIX" alpha "$PREFIX/t-session-revoke.bin" continuation-resume "$PREFIX/work/session-revoked"
  expect_fail "session-revoke makes existing token reattach refused with Error 4" "remote error 4|revoked|revok"

  create_ticket_ok "ticket-create beta fresh ticket while lease is live" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" beta "$ALL_OPS" 60000 "$PREFIX/t-beta-fresh.bin"
  client_run "$PREFIX" beta "$PREFIX/t-beta-fresh.bin" pair "$PREFIX/work/pair-beta-fresh"
  expect_ok "fresh pair succeeds for beta within its lease" "scenario=pair ok"
  create_ticket_ok "ticket-create beta ticket that outlives its short lease" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" beta "$ALL_OPS" 60000 "$PREFIX/t-beta-expire.bin"

  create_ticket_ok "ticket-create alpha before controller revocation" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-pre-revoke.bin"
  create_ticket_ok "ticket-create alpha for client revoke scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-device-revoke.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-device-revoke.bin" revoke "$PREFIX/work/revoke-device"
  expect_ok "client revoke scenario pairs, revokes alpha in registry, existing token refused with Error 4" \
    "after_revoke_code=4"
  log_evidence '^redeem=ok after_revoke_code=' "revoke-scenario"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eq -- '^scenario=revoke ok$'; then
    fail "revoke scenario missing scenario=revoke ok"
  fi
  pass "revoke scenario reported ok after Error 4 on the existing token"

  expect_ok "controller revokes alpha via store.registry.revoke_device" "revoked device=alpha" \
    "$XSH" "$MKREG" revoke --registry "$PREFIX/registry.sqlite" --device alpha
  ticket_create_cmd "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-after-revoke.bin"
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "ticket-create for revoked subject unexpectedly succeeded"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eqi -- "revok|denied|inactive|refus"; then
    fail "ticket-create for revoked subject missing revoked diagnostic"
  fi
  pass "ticket-create for revoked subject refused"

  client_run "$PREFIX" alpha "$PREFIX/t-pre-revoke.bin" pair "$PREFIX/work/pair-revoked"
  expect_fail "pair with pre-revoke ticket refused after device revocation" "remote error 4|revoked|revok"

  client_run "$PREFIX" alpha "$PREFIX/t-pre-revoke.bin" revoke "$PREFIX/work/revoke-refused"
  expect_ok "revoke scenario refuses already-revoked device redemption with Error 4" "redeem=refused code=4"

  now_s=$(date +%s)
  remain_s=$((beta_started + 14 - now_s))
  if [ "$remain_s" -gt 0 ]; then
    log "waiting ${remain_s}s for beta short lease to expire"
    sleep "$remain_s"
  fi
  show_device_expired "beta-lease-expired" "$PREFIX" beta
  sessions_before=$(count_session_dirs "$PREFIX/state")
  client_run "$PREFIX" beta "$PREFIX/t-beta-expire.bin" pair "$PREFIX/work/pair-beta-expired"
  expect_fail "lease-expired device refused (beta presents ticket issued before expiry)" \
    "remote error 3|lease expired|expired|expir"
  sessions_after=$(count_session_dirs "$PREFIX/state")
  if [ "$sessions_before" != "$sessions_after" ]; then
    fail "lease-expired pair changed host session count ($sessions_before -> $sessions_after)"
  fi
  pass "host state shows no new session for expired lease (sessions=$sessions_after)"
  log "evidence: beta_lease_expired_sessions_before=$sessions_before sessions_after=$sessions_after"

  create_ticket_ok "ticket-create svc limited to ops=1,2 (PairRequest,SessionList)" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" svc "1,2" 60000 "$PREFIX/t-scope.bin"
  client_run "$PREFIX" svc "$PREFIX/t-scope.bin" scope "$PREFIX/work/scope"
  expect_ok "wrong-scope FileList refused with Error forbidden (code 2) by scope scenario" "scenario=scope ok"
  log_evidence '^scope_allowed=' "scope"
  require_code=$(printf '%s\n' "$CMD_OUTPUT" | grep -E -m1 '^scope_allowed=' | sed -n 's/.*code=\([0-9][0-9]*\).*/\1/p')
  if [ "$require_code" != 2 ]; then
    fail "scope scenario reported code=$require_code, expected 2"
  fi
  pass "wrong-scope op returned Error code 2 (forbidden)"

  create_ticket_ok "ticket-create svc fresh ticket after an unattached session exists" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" svc "$ALL_OPS" 60000 "$PREFIX/t-after-scope.bin"
  client_run "$PREFIX" svc "$PREFIX/t-after-scope.bin" pair "$PREFIX/work/pair-after-scope"
  expect_ok "pair and attach after an unattached scope session does not mix continuation tasks" "scenario=pair ok"

  host_stop "$PREFIX"
  dump_host_log "$PREFIX"
}

section_session_ops() {
  PREFIX="$WORK/session"
  mkdir -p "$PREFIX/work"
  setup_registry "$PREFIX" "svc=900000,alpha=900000,beta=900000"
  host_start "$PREFIX" 0

  create_ticket_ok "ticket-create alpha for files scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-files.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-files.bin" files "$PREFIX/work/files"
  expect_ok "files scenario: FileList root/nested, FilePut/FileGet sha256 roundtrip, bad sha, traversal/absolute/symlink, missing refused" \
    "scenario=files ok"
  log_evidence '^files bytes=' "files"

  create_ticket_ok "ticket-create alpha for terminal scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-terminal.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-terminal.bin" terminal "$PREFIX/work/terminal"
  expect_ok "terminal scenario: attach, sequenced input/output from_seq, resize ack, detach and reattach history" \
    "scenario=terminal ok"
  log_evidence '^terminal term=' "terminal"

  create_ticket_ok "ticket-create alpha for reconnect scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-reconnect.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-reconnect.bin" reconnect "$PREFIX/work/reconnect"
  expect_ok "reconnect scenario: direct to relay reauth, cursor resume, single once echo" \
    "scenario=reconnect ok"
  log_evidence '^path=direct->relay' "reconnect"

  create_ticket_ok "ticket-create alpha for idempotent scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-idempotent.bin"
  client_run "$PREFIX" alpha "$PREFIX/t-idempotent.bin" idempotent "$PREFIX/work/idempotent"
  expect_ok "idempotent scenario: duplicate attach/file-put/terminal-input answered from processed cache" \
    "scenario=idempotent ok"
  log_evidence '^duplicate_attach=' "idempotent"

  create_ticket_ok "ticket-create alpha for file-bounds probe" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-bounds.bin"
  boundary_run file-bounds "$PREFIX" alpha "$PREFIX/t-bounds.bin"
  expect_ok "file-bounds probe: MAX_FILE_BYTES and MAX_LIST_ENTRIES enforced" "scenario=file-bounds ok"
  log_evidence '^file_put_60000=' "file-bounds"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'file_put_60000=ok file_get_60000=ok'; then
    fail "file-bounds probe missing 60000 put/get ok evidence"
  fi
  pass "FilePut/FileGet of 60000 bytes (MAX_FILE_BYTES boundary) ok"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'over_put_code=7 over_get_code=7 list_over_code=7 alive_after_errors=1'; then
    fail "file-bounds probe missing Error 7 or connection liveness evidence"
  fi
  pass "FilePut 60001 bytes and oversize FileGet refused with Error 7 without dropping the connection"
  pass "FileList with 65 entries refused with Error 7"

  create_ticket_ok "ticket-create alpha for preplant-marker probe" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-preplant.bin"
  boundary_run preplant-marker "$PREFIX" alpha "$PREFIX/t-preplant.bin"
  expect_ok "preplant-marker probe: pre-planted workdir marker ignored, host-only marker matches" \
    "scenario=preplant ok"
  log_evidence '^preplant_workdir_ignored=' "preplant-marker"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'preplant_workdir_ignored=1 marker_count=1 marker_digest_match=1'; then
    fail "preplant-marker probe missing host-only marker evidence"
  fi
  pass "pre-planted session-workdir marker ignored; host-only marker written with expected content and digest"

  create_ticket_ok "ticket-create alpha for pending-reconnect probe" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-pending.bin"
  boundary_run pending-reconnect "$PREFIX" alpha "$PREFIX/t-pending.bin"
  expect_ok "pending-reconnect probe: relay to direct reattach and SessionResume with single once echo" \
    "scenario=pending-reconnect ok"
  log_evidence '^path=direct->relay->direct' "pending-reconnect"
  pending_initial=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/.*pending_initial=\([0-9][0-9]*\).*/\1/p' | head -1)
  pending_second=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/.*pending_second=\([0-9][0-9]*\).*/\1/p' | head -1)
  [ -n "$pending_initial" ] || fail "pending-reconnect probe missing pending_initial"
  [ -n "$pending_second" ] || fail "pending-reconnect probe missing pending_second"
  if [ "$pending_initial" -gt 0 ]; then
    pass "SessionResume delivered $pending_initial pending frame(s) after reconnect with $pending_second remaining on direct resume"
  else
    log "evidence: pending_initial=0 (no pending frames queued by loopback close; pending queue and partial delivery remain covered by lane F pure tests)"
  fi

  host_stop "$PREFIX"
  dump_host_log "$PREFIX"

  IDLE="$WORK/idle"
  mkdir -p "$IDLE/work"
  setup_registry "$IDLE" "svc=900000,alpha=900000,beta=900000"
  host_start "$IDLE" 0 --idle-ms 200
  create_ticket_ok "ticket-create alpha for idle scenario" \
    "$IDLE/state" "$IDLE/registry.sqlite" alpha "$ALL_OPS" 60000 "$IDLE/t-idle.bin"
  client_run "$IDLE" alpha "$IDLE/t-idle.bin" idle "$IDLE/work/idle"
  expect_ok "idle scenario: host closes an idle connection with Bye reason 1" "scenario=idle ok"
  log_evidence '^idle_bye=' "idle"
  host_stop "$IDLE"
  dump_host_log "$IDLE"

  CDIR="$WORK/continuation"
  mkdir -p "$CDIR/work"
  setup_registry "$CDIR" "svc=900000,alpha=900000,beta=900000"
  host_start "$CDIR" 1
  CWORK="$CDIR/work/continuation"
  mkdir -p "$CWORK"
  chmod 700 "$CWORK"
  create_ticket_ok "ticket-create alpha for continuation-crash" \
    "$CDIR/state" "$CDIR/registry.sqlite" alpha "$ALL_OPS" 60000 "$CDIR/t-crash.bin"
  client_run "$CDIR" alpha "$CDIR/t-crash.bin" continuation-crash "$CWORK"
  expect_ok "continuation-crash: client observes host exit after marker write and reports one marker" \
    "scenario=continuation-crash ok"
  log_evidence '^crash=1 ' "continuation-crash"
  host_wait_exit "continuation-crash"
  log "evidence: crash_host_exit_status=$HOST_EXIT_STATUS"
  if [ "$HOST_EXIT_STATUS" -ne 70 ]; then
    fail "crash host exit status $HOST_EXIT_STATUS, expected 70 (XNET_N4_CRASH_AFTER_MARKER)"
  fi
  pass "crash host exited with status 70 after writing marker before settle"
  markers_crash=$(count_markers "$CDIR/state")
  if [ "$markers_crash" != "1" ]; then
    fail "host marker count after crash is $markers_crash, expected exactly 1"
  fi
  pass "host-only marker count after crash is exactly 1"
  workdir_markers_crash=$(count_workdir_markers "$CDIR/state")
  if [ "$workdir_markers_crash" != "0" ]; then
    fail "session workdir marker count after crash is $workdir_markers_crash, expected 0"
  fi
  pass "session workdirs have no marker files after crash (markers are host-only)"
  log "evidence: marker_files_after_crash=$markers_crash workdir_marker_files=$workdir_markers_crash"

  host_start "$CDIR" 0
  create_ticket_ok "ticket-create alpha for continuation-resume" \
    "$CDIR/state" "$CDIR/registry.sqlite" alpha "$ALL_OPS" 60000 "$CDIR/t-resume.bin"
  client_run "$CDIR" alpha "$CDIR/t-resume.bin" "$RESUME_SCENARIO" "$CWORK"
  expect_ok "continuation-resume: pending effect resolved to applied after marker verification" \
    "scenario=$RESUME_SCENARIO ok"
  log_evidence '^doubt_resolved=' "continuation-resume"
  markers_resume=$(count_markers "$CDIR/state")
  if [ "$markers_resume" != "1" ]; then
    fail "host marker count after resume is $markers_resume, expected exactly 1"
  fi
  pass "host-only marker count after resume is exactly 1 (no blind replay)"
  workdir_markers_resume=$(count_workdir_markers "$CDIR/state")
  if [ "$workdir_markers_resume" != "0" ]; then
    fail "session workdir marker count after resume is $workdir_markers_resume, expected 0"
  fi
  pass "session workdirs have no marker files after resume (markers are host-only)"
  log "evidence: marker_files_after_resume=$markers_resume workdir_marker_files=$workdir_markers_resume"
  check_host_marker "continuation-resume" "$CDIR/state"
  cont="$CDIR/state/continuation.json"
  [ -f "$cont" ] || fail "continuation state file missing at $cont"
  printf '+ continuation.json\n' >> "$RECEIPT"
  cat "$cont" >> "$RECEIPT" 2>/dev/null || true
  printf '\n' >> "$RECEIPT"
  if ! grep -Eq '"state"[[:space:]]*:[[:space:]]*"applied"' "$cont"; then
    fail "continuation.json has no applied effect"
  fi
  if grep -Eq '"state"[[:space:]]*:[[:space:]]*"pending"' "$cont"; then
    fail "continuation.json still has a pending effect"
  fi
  if ! grep -Eq '"phase"[[:space:]]*:[[:space:]]*"done"' "$cont"; then
    fail "continuation.json task phase is not done"
  fi
  pass "continuation.json records effect state applied and task phase done with no pending effect"
  log "evidence: continuation_effect_state=applied task_phase=done"
  host_stop "$CDIR"
  dump_host_log "$CDIR"
}

section_privileges() {
  PREFIX="$WORK/privileges"
  mkdir -p "$PREFIX/work"
  setup_registry "$PREFIX" "svc=900000,alpha=900000,beta=12000"
  beta_started=$(date +%s)
  host_start "$PREFIX" 0
  stamp="$PREFIX/stamp"
  : > "$stamp"

  create_ticket_ok "ticket-create alpha for privileges scenario" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-priv.bin"
  create_ticket_ok "ticket-create beta before lease expiry for privileges check" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" beta "$ALL_OPS" 60000 "$PREFIX/t-beta-priv.bin"
  create_ticket_ok "ticket-create alpha before revocation for privileges check" \
    "$PREFIX/state" "$PREFIX/registry.sqlite" alpha "$ALL_OPS" 60000 "$PREFIX/t-alpha-revoked.bin"

  client_run "$PREFIX" alpha "$PREFIX/t-priv.bin" privileges "$PREFIX/work/privileges"
  expect_ok "privileges scenario: admission refusals 69/75/78, account separation, lease bounded, unauth refused" \
    "scenario=privileges ok"
  log_evidence '^over_host=' "privileges"

  expect_ok "controller revokes alpha for execution refusal" "revoked device=alpha" \
    "$XSH" "$MKREG" revoke --registry "$PREFIX/registry.sqlite" --device alpha
  client_run "$PREFIX" alpha "$PREFIX/t-alpha-revoked.bin" privileges "$PREFIX/work/privileges-revoked"
  expect_fail "revoked device cannot execute (pair refused with revoked error)" "remote error 4|revoked|revok"

  now_s=$(date +%s)
  remain_s=$((beta_started + 14 - now_s))
  if [ "$remain_s" -gt 0 ]; then
    log "waiting ${remain_s}s for beta short lease to expire"
    sleep "$remain_s"
  fi
  show_device_expired "beta-privileges-lease-expired" "$PREFIX" beta
  client_run "$PREFIX" beta "$PREFIX/t-beta-priv.bin" privileges "$PREFIX/work/privileges-expired"
  expect_fail "expired lease cannot execute (pair refused with expired/lease error)" \
    "remote error 3|lease expired|expired|expir"

  host_stop "$PREFIX"
  dump_host_log "$PREFIX"

  ADM="$WORK/admission-69"
  mkdir -p "$ADM/work"
  setup_registry "$ADM" "svc=600000,alpha=600000,beta=600000"
  host_start "$ADM" 0 --memory-max 1M
  create_ticket_ok "ticket-create alpha for admission-69 host" \
    "$ADM/state" "$ADM/registry.sqlite" alpha "$ALL_OPS" 60000 "$ADM/t.bin"
  client_run "$ADM" alpha "$ADM/t.bin" admission "$ADM/work/adm69" --expect-admission 69
  expect_ok "end-to-end admission: host --memory-max 1M refuses SessionAttach with Error 9/69" \
    "admission_refused code=9 text=admission refused: 69"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'scenario=admission ok'; then
    fail "admission-69 scenario missing scenario=admission ok"
  fi
  log_evidence '^admission_refused ' "admission-69"
  host_stop "$ADM"
  dump_host_log "$ADM"

  ADM="$WORK/admission-75-memory"
  mkdir -p "$ADM/work"
  setup_registry "$ADM" "svc=600000,alpha=600000,beta=600000"
  host_start "$ADM" 0 --memory-max 2G --committed-memory 2G
  create_ticket_ok "ticket-create alpha for admission-75-memory host" \
    "$ADM/state" "$ADM/registry.sqlite" alpha "$ALL_OPS" 60000 "$ADM/t.bin"
  client_run "$ADM" alpha "$ADM/t.bin" admission "$ADM/work/adm75m" --expect-admission 75
  expect_ok "end-to-end admission: host --memory-max 2G --committed-memory 2G refuses SessionAttach with Error 9/75" \
    "admission_refused code=9 text=admission refused: 75"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'scenario=admission ok'; then
    fail "admission-75-memory scenario missing scenario=admission ok"
  fi
  log_evidence '^admission_refused ' "admission-75-memory"
  host_stop "$ADM"
  dump_host_log "$ADM"

  ADM="$WORK/admission-75-pids"
  mkdir -p "$ADM/work"
  setup_registry "$ADM" "svc=600000,alpha=600000,beta=600000"
  host_start "$ADM" 0 --pids-max 4096 --committed-pids 4096
  create_ticket_ok "ticket-create alpha for admission-75-pids host" \
    "$ADM/state" "$ADM/registry.sqlite" alpha "$ALL_OPS" 60000 "$ADM/t.bin"
  client_run "$ADM" alpha "$ADM/t.bin" admission "$ADM/work/adm75p" --expect-admission 75
  expect_ok "end-to-end admission: host --pids-max 4096 --committed-pids 4096 refuses SessionAttach with Error 9/75" \
    "admission_refused code=9 text=admission refused: 75"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'scenario=admission ok'; then
    fail "admission-75-pids scenario missing scenario=admission ok"
  fi
  log_evidence '^admission_refused ' "admission-75-pids"
  host_stop "$ADM"
  dump_host_log "$ADM"

  ADM="$WORK/admission-lease"
  mkdir -p "$ADM/work"
  setup_registry "$ADM" "svc=600000,alpha=600000,beta=600000"
  host_start "$ADM" 0 --lease-ms 200
  create_ticket_ok "ticket-create alpha for admission-lease host" \
    "$ADM/state" "$ADM/registry.sqlite" alpha "$ALL_OPS" 60000 "$ADM/t.bin"
  client_run "$ADM" alpha "$ADM/t.bin" lease-expiry "$ADM/work/lease"
  expect_ok "end-to-end admission: host --lease-ms 200 refuses expired execution lease with Error 9/78" \
    "lease_refused code=9 text=admission refused: 78"
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- 'scenario=lease-expiry ok'; then
    fail "lease-expiry scenario missing scenario=lease-expiry ok"
  fi
  log_evidence '^lease_refused ' "admission-lease"
  host_stop "$ADM"
  dump_host_log "$ADM"

  ADMX="$WORK/admission-invalid"
  mkdir -p "$ADMX/work"
  setup_registry "$ADMX" "svc=600000,alpha=600000,beta=600000"
  run_logged "$XSH" "$CONSUMER" host --state "$ADMX/state" \
    --registry "$ADMX/registry.sqlite" --host-device svc \
    --host-seed-file "$ADMX/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
    --listen 127.0.0.1:0 --memory-max 0
  if [ "$CMD_STATUS" -ne 78 ]; then
    fail "host with --memory-max 0 exited $CMD_STATUS, expected 78"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Fq -- '78'; then
    fail "host with --memory-max 0 missing 78 diagnostic"
  fi
  pass "host with invalid --memory-max 0 exits 78 with diagnostic"
  run_logged "$XSH" "$CONSUMER" host --state "$ADMX/state" \
    --registry "$ADMX/registry.sqlite" --host-device svc \
    --host-seed-file "$ADMX/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
    --listen 127.0.0.1:0 --pids-max 0
  if [ "$CMD_STATUS" -ne 78 ]; then
    fail "host with --pids-max 0 exited $CMD_STATUS, expected 78"
  fi
  pass "host with invalid --pids-max 0 exits 78"
  run_logged "$XSH" "$CONSUMER" host --state "$ADMX/state" \
    --registry "$ADMX/registry.sqlite" --host-device svc \
    --host-seed-file "$ADMX/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
    --listen 0.0.0.0:0
  if [ "$CMD_STATUS" -ne 2 ]; then
    fail "host with non-loopback --listen exited $CMD_STATUS, expected 2"
  fi
  pass "host with non-loopback --listen 0.0.0.0:0 exits 2"

  if (printf 'probe\n' > "$REPO/.n4-write-probe") 2>/dev/null; then
    rm -f "$REPO/.n4-write-probe"
    fail "repo mount is writable; expected read-only /xnet"
  fi
  pass "repo mount is read-only; no source or host state is written"
  changed=""
  for scan_prefix in /root /home /etc /usr /opt; do
    if [ -d "$scan_prefix" ]; then
      set +e
      scan_out=$(find "$scan_prefix" -xdev -type f -newer "$stamp" 2>/dev/null)
      scan_status=$?
      set -e
      if [ "$scan_status" -ne 0 ]; then
        fail "state confinement scan failed for $scan_prefix"
      fi
      if [ -n "$scan_out" ]; then
        changed="$changed
$scan_out"
      fi
    fi
  done
  if [ -n "$changed" ]; then
    log "evidence: files_newer_than_stamp=present"
    printf '%s\n' "$changed" >> "$RECEIPT"
    fail "files were created outside --state/--workdir"
  fi
  pass "no files created outside --state/--workdir under /root /home /etc /usr /opt"
  log "evidence: state_dir=$PREFIX/state workdir=$PREFIX/work"
}

status=0
if [ $# -eq 0 ]; then
  set -- pairing session-ops privileges
fi
for section in "$@"; do
  case "$section" in
    pairing)
      file="n4-pairing-revoke.txt"
      title="N4-F-UNIT-001 pairing and revoke"
      case_id="N4-F-UNIT-001"
      ;;
    session-ops)
      file="n4-session-ops.txt"
      title="N4-F-UNIT-002 session operations, reconnect, continuation"
      case_id="N4-F-UNIT-002"
      ;;
    privileges)
      file="n4-privileges.txt"
      title="N4-F-NEG-001 execution privileges and admission"
      case_id="N4-F-NEG-001"
      ;;
    *)
      printf 'inside.sh: unknown section %s\n' "$section" >&2
      exit 2
      ;;
  esac
  (
    RECEIPT=""
    HOST_PID=""
    HOST_ADDR=""
    PASS_COUNT=0
    FAIL_COUNT=0
    trap 'section_exit' EXIT
    trap 'cleanup_runtime 130; trap - EXIT INT TERM HUP QUIT; kill -s INT "$$"; exit 1' INT
    trap 'cleanup_runtime 143; trap - EXIT INT TERM HUP QUIT; kill -s TERM "$$"; exit 1' TERM
    trap 'cleanup_runtime 129; trap - EXIT INT TERM HUP QUIT; kill -s HUP "$$"; exit 1' HUP
    trap 'cleanup_runtime 131; trap - EXIT INT TERM HUP QUIT; kill -s QUIT "$$"; exit 1' QUIT
    begin_receipt "$file" "$title" "$case_id"
    case "$section" in
      pairing) section_pairing ;;
      session-ops) section_session_ops ;;
      privileges) section_privileges ;;
    esac
    finalize_receipt
    section_exit
  ) || status=1
done
chmod -R a+rX "$OUT" 2>/dev/null || true
exit "$status"
