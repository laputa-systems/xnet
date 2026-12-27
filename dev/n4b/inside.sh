#!/bin/sh
# In-container driver for the xnet N4-B qualification harness. Runs in the
# pinned Alpine image with --network none (no privileges), builds xnet-keytool,
# drives the N4-B fixture against the pinned XD checkout and staged usr
# agent-admit, and writes two receipts under $OUT:
#   n4b-xd-session.txt  (N4-F-UNIT-003)
#   n4b-invariants.txt  (N4-F-NEG-002)
set -eu
umask 077
PATH=/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

REPO=${XNET_REPO:-/xnet}
XD=${XNET_XD:-/xd}
USR=${XNET_USR:-/usr-stage}
OUT=${XNET_RECEIPT_DIR:-/out}
XSH=${XNET_XSH:-/tools/xsh}
XSHT=${XNET_XSHT:-/tools/xsht}
WORK=${XNET_WORK:-/run/n4b}

CONSUMER="$REPO/integrations/n4/consumer.xsh"
MKREG="$REPO/dev/n4/synthetic/mkregistry.xsh"
HOST="$REPO/integrations/n4b/host.xsh"
CLIENT="$REPO/integrations/n4b/client.xsh"
PROBE="$REPO/dev/n4b/probe.xsh"
WIRE="$REPO/dev/n4b/wire_probe.xsh"
KEYTOOL="$WORK/bin/xnet-keytool"
AGENT_ADMIT="$USR/dotfiles/base/.local/bin/agent-admit"
ALL_OPS="1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"

missing=""
for rel in integrations/n4b/owner.xsh integrations/n4b/admit.xsh \
  integrations/n4b/host.xsh integrations/n4b/client.xsh \
  integrations/n4/pairing.xsh integrations/n4/stream.xsh integrations/n4/framing.xsh \
  integrations/n4/admission.xsh integrations/n4/continuation.xsh integrations/n4/session.xsh \
  integrations/n4/consumer.xsh dev/n4/synthetic/mkregistry.xsh dev/n4b/probe.xsh dev/n4b/wire_probe.xsh; do
  if [ ! -e "$REPO/$rel" ]; then
    missing="$missing $rel"
  fi
done
if [ -n "$missing" ]; then
  printf 'inside.sh: missing N4-B integration files:%s\n' "$missing" >&2
  printf 'inside.sh: lane F integrations/n4b is not merged into this worktree; refusing to run receipts (fail closed)\n' >&2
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
if [ ! -f "$AGENT_ADMIT" ]; then
  printf 'inside.sh: staged usr agent-admit is missing at %s\n' "$AGENT_ADMIT" >&2
  exit 3
fi
if [ ! -f "$XD/xd.xsh" ]; then
  printf 'inside.sh: staged XD checkout is missing at %s\n' "$XD" >&2
  exit 3
fi

resolved_xsh=$(command -v xsh || true)
resolved_xsht=$(command -v xsht || true)
case "$resolved_xsh" in
  /tools/*) ;;
  *)
    printf 'inside.sh: xsh on PATH resolves to %s, expected /tools (12ec751eb)\n' "${resolved_xsh:-none}" >&2
    exit 3
    ;;
esac
case "$resolved_xsht" in
  /tools/*) ;;
  *)
    printf 'inside.sh: xsht on PATH resolves to %s, expected /tools (12ec751eb)\n' "${resolved_xsht:-none}" >&2
    exit 3
    ;;
esac

mkdir -p "$OUT" "$WORK/bin" "$WORK/tmp" "$WORK/evidence" "$WORK/secrets" "$WORK/xdg" "$WORK/registry" "$WORK/xsh-cache"
chmod 700 "$WORK" "$WORK/bin" "$WORK/tmp" "$WORK/evidence" "$WORK/secrets" "$WORK/xdg" "$WORK/registry" "$WORK/xsh-cache"
XDG_CACHE_HOME="$WORK/xsh-cache"
export XDG_CACHE_HOME
TMPDIR="$WORK/tmp"
export TMPDIR
: > "$WORK/tickets.txt"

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
mkdir -p "$OUT/.tools"
chmod 755 "$OUT/.tools"
cp "$KEYTOOL" "$OUT/.tools/xnet-keytool"
chmod 755 "$OUT/.tools/xnet-keytool"
KEYTOOL_SHA=$(sha256sum "$KEYTOOL" | cut -d' ' -f1)
XSH_SHA=$(sha256sum "$XSH" | cut -d' ' -f1)
XSHT_SHA=$(sha256sum "$XSHT" | cut -d' ' -f1)
"$KEYTOOL" wg-keygen > "$WORK/keygen-wg.txt"
"$KEYTOOL" ed-keygen > "$WORK/keygen-ed.txt"
grep -q '^wg_public=' "$WORK/keygen-wg.txt" || { printf 'inside.sh: keytool wg-keygen smoke check failed\n' >&2; exit 3; }
grep -q '^ed_public=' "$WORK/keygen-ed.txt" || { printf 'inside.sh: keytool ed-keygen smoke check failed\n' >&2; exit 3; }
rm -f "$WORK/keygen-wg.txt" "$WORK/keygen-ed.txt"

tree_digest() {
  find "$1" -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1
}

xd_tree_digest() {
  find "$XD" -type f 2>/dev/null | LC_ALL=C sort | xargs sha256sum 2>/dev/null | sha256sum | cut -d' ' -f1
}

home_fingerprint() {
  home_path=${HOME:-/root}
  count=$(find "$home_path" -type f 2>/dev/null | wc -l | tr -d ' ')
  digest=$(find "$home_path" -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
  printf 'files=%s digest=%s' "$count" "$digest"
}

tmp_fingerprint() {
  count=$(find /tmp -type f 2>/dev/null | wc -l | tr -d ' ')
  digest=$(find /tmp -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
  printf 'files=%s digest=%s' "$count" "$digest"
}

XD_DIGEST_BEFORE=$(xd_tree_digest)
USR_DIGEST_BEFORE=$(tree_digest "$USR")
REPO_DIGEST_BEFORE=$(tree_digest "$REPO")
HOME_FP_BEFORE=$(home_fingerprint)
TMP_FP_BEFORE=$(tmp_fingerprint)

HOST_PID=""
HOST_ADDR=""
RECEIPT=""
PASS_COUNT=0
FAIL_COUNT=0
CMD_OUTPUT=""
CMD_STATUS=0
TICKET_ID=""
SESSION_ID=""
SESSION_PHASE=""
SESSION_MARKER_NAME=""
SESSION_PROBE=""
MARKER_PATH=""
MARKER_SHA=""
MARKER_CONTENT=""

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
  find "$OUT" -type d -exec chmod 755 {} + 2>/dev/null || true
  chmod -R a+r "$OUT" 2>/dev/null || true
}

trap 'cleanup_runtime $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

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

run_logged() {
  printf '+ %s\n' "$*" >> "$RECEIPT"
  set +e
  CMD_OUTPUT=$(timeout 120 "$@" 2>&1)
  CMD_STATUS=$?
  set -e
  printf '%s\n' "$CMD_OUTPUT" >> "$RECEIPT"
  return 0
}

require_match() {
  rm_label=$1
  rm_text=$2
  rm_pattern=$3
  if ! printf '%s\n' "$rm_text" | grep -Eqi -- "$rm_pattern"; then
    fail "$rm_label missing expected output /$rm_pattern/"
  fi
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

write_env_header() {
  title=$1
  case_id=$2
  xd_commit=${XNET_XD_COMMIT:-5a11842052c047b147553ee16e42a96d885f1c93}
  usr_commit=${XNET_USR_COMMIT:-0fea5af06949466ee9bc32de5c1f79682e04f90e}
  admit_sha=$(sha256sum "$AGENT_ADMIT" | cut -d' ' -f1)
  cgroup_exp=absent
  [ -d /sys/fs/cgroup/experimental ] && cgroup_exp=present
  {
    printf '== xnet N4-B receipt: %s ==\n' "$title"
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
    printf 'xsh_expected_sha256: %s\n' "${XNET_XSH_SHA256_EXPECTED:-unknown}"
    printf 'xsht_version: %s\n' "$("$XSHT" --version 2>&1 | head -1)"
    printf 'xsht_sha256: %s\n' "$XSHT_SHA"
    printf 'keytool_sha256: %s\n' "$KEYTOOL_SHA"
    printf 'openssl_version: %s\n' "$(openssl version)"
    printf 'cc_version: %s\n' "$(cc --version 2>&1 | head -1)"
    printf 'xd_commit: %s\n' "$xd_commit"
    printf 'xd_tree_sha256: %s\n' "$XD_DIGEST_BEFORE"
    printf 'usr_commit: %s\n' "$usr_commit"
    printf 'agent_admit_sha256: %s\n' "$admit_sha"
    printf 'path_runtime: %s\n' "$PATH"
    printf 'path_xsh_resolved: %s\n' "$resolved_xsh"
    printf 'path_xsht_resolved: %s\n' "$resolved_xsht"
    printf 'container_flags: %s\n' "${XNET_DOCKER_ARGS:-unknown}"
    printf 'container_uid: %s\n' "$(id -u)"
    printf 'container_caps_effective: %s\n' "$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || printf unknown)"
    printf 'container_no_new_privs: %s\n' "$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || printf unknown)"
    printf 'container_network: none (measured links: %s)\n' "$(ip -brief link 2>/dev/null | tr '\n' ';' || printf unknown)"
    printf 'container_cgroup_experimental: %s\n' "$cgroup_exp"
    printf 'repo_mount: %s\n' "$(awk '$2=="/xnet"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'xd_mount: %s\n' "$(awk '$2=="/xd"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'usr_mount: %s\n' "$(awk '$2=="/usr-stage"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'out_mount: %s\n' "$(awk '$2=="/out"{print $2" "$4}' /proc/mounts 2>/dev/null || printf unknown)"
    printf 'container_home_fingerprint_before: %s\n' "$HOME_FP_BEFORE"
    printf 'container_tmp_fingerprint_before: %s\n' "$TMP_FP_BEFORE"
    printf 'xsh_cache_home: %s\n' "$XDG_CACHE_HOME"
    printf 'tmpdir: %s\n' "$TMPDIR"
    printf 'package_openssl_dev: %s\n' "$(apk info -e openssl-dev 2>/dev/null || printf absent)"
    printf 'package_openssl_libs_static: %s\n' "$(apk info -e openssl-libs-static 2>/dev/null || printf absent)"
    printf 'package_build_base: %s\n' "$(apk info -e build-base 2>/dev/null || printf absent)"
    printf 'honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only\n'
    printf 'note: keys, nonces, ticket bytes, seeds and session tokens are generated at run time and never printed; assertions use ids/digests\n'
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

mode_of() {
  stat -c %a "$1" 2>/dev/null || printf missing
}

setup_registry() {
  sdir=$1
  sleases=${2:-svc=1800000,alpha=1800000,beta=1800000}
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
    [ "$(mode_of "$sseed")" = 600 ] || fail "seed $sseed mode $(mode_of "$sseed"), expected 600"
  done
  pass "fixture: mkregistry enrolled svc/alpha/beta with 0600 seeds under --state"
}

create_ticket() {
  ctprefix=$1
  ctlabel=$2
  ctsubject=$3
  ctout=$4
  ctops=${5:-$ALL_OPS}
  ctttl=${6:-}
  set -- "$XSH" "$CONSUMER" ticket-create --state "$ctprefix/state" \
    --registry "$ctprefix/registry.sqlite" --host-device svc --host-keytool "$KEYTOOL" \
    --host-seed-file "$ctprefix/state/keys/svc.ed_seed" --subject "$ctsubject" \
    --ops "$ctops" --out "$ctout"
  if [ -n "$ctttl" ]; then set -- "$@" --ttl-ms "$ctttl"; fi
  run_logged "$@"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$ctlabel failed with status $CMD_STATUS"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eq -- 'ticket id=[^ ]+ expires_ms=[0-9]+ ops='; then
    fail "$ctlabel missing expected ticket line"
  fi
  TICKET_ID=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/^ticket id=\([^ ]*\).*/\1/p' | head -1)
  [ -n "$TICKET_ID" ] || fail "$ctlabel missing ticket id"
  [ -s "$ctout" ] || fail "$ctlabel ticket file $ctout is missing or empty"
  [ "$(mode_of "$ctout")" = 600 ] || fail "$ctlabel ticket mode $(mode_of "$ctout"), expected 600"
  printf '%s|%s\n' "$TICKET_ID" "$ctout" >> "$WORK/tickets.txt"
  pass "$ctlabel (id=$TICKET_ID mode=600)"
}

host_start() {
  hprefix=$1
  hcrash=$2
  hlog="$hprefix/host.log"
  : > "$hlog"
  rm -f "$hprefix/host.ready" "$hprefix/host.stop"
  mkdir -p "$hprefix/host-state" "$hprefix/xdg-state" "$hprefix/runtime"
  chmod 700 "$hprefix/host-state" "$hprefix/xdg-state" "$hprefix/runtime"
  (
    export XDG_STATE_HOME="$hprefix/xdg-state"
    export XDG_RUNTIME_DIR="$hprefix/runtime"
    if [ -n "${N4B_HOST_ADMIT_REGISTRY:-}" ]; then
      export USR_ADMISSION_REGISTRY="$N4B_HOST_ADMIT_REGISTRY"
    fi
    set -- "$XSH" "$HOST" --enable-n4b --state "$hprefix/host-state" \
      --registry "$hprefix/registry.sqlite" --host-device svc \
      --host-seed-file "$hprefix/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
      --admit-script "${N4B_ADMIT_SCRIPT:-$AGENT_ADMIT}" --xd-root "$XD" --xsh-runtime "$XSH" \
      --listen 127.0.0.1:0 --ready-file "$hprefix/host.ready" --stop-file "$hprefix/host.stop" \
      --memory-max "${N4B_HOST_MEMORY_MAX:-64M}"
    if [ "$hcrash" = 1 ]; then
      set -- "$@" --crash-once
    fi
    exec "$@"
  ) >> "$hlog" 2>&1 &
  HOST_PID=$!
  hi=0
  while [ "$hi" -lt 400 ]; do
    if [ -s "$hprefix/host.ready" ]; then break; fi
    if ! kill -0 "$HOST_PID" 2>/dev/null; then
      printf '+ host log\n' >> "$RECEIPT"
      cat "$hlog" >> "$RECEIPT" 2>/dev/null || true
      fail "host exited before writing its ready file"
    fi
    hi=$((hi + 1))
    sleep 0.05
  done
  if [ "$hi" -ge 400 ]; then
    printf '+ host log\n' >> "$RECEIPT"
    cat "$hlog" >> "$RECEIPT" 2>/dev/null || true
    fail "host did not write its ready file within timeout"
  fi
  hready=$(sed -n '1p' "$hprefix/host.ready")
  case "$hready" in
    *:*) HOST_ADDR=$hready ;;
    *[!0-9]*|'') fail "host ready file has an invalid address: $hready" ;;
    *) HOST_ADDR="127.0.0.1:$hready" ;;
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
  log "host-start: ready=$HOST_ADDR pid=$HOST_PID"
}

host_stop() {
  hprefix=$1
  if [ -n "${HOST_PID:-}" ]; then
    if kill -0 "$HOST_PID" 2>/dev/null; then
      : > "$hprefix/host.stop"
      hi=0
      while [ "$hi" -lt 300 ] && kill -0 "$HOST_PID" 2>/dev/null; do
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
    HOST_ADDR=""
  fi
}

client_wire() {
  cw_cmd=$1
  cw_prefix=$2
  cw_device=$3
  cw_ticket=$4
  shift 4
  mkdir -p "$cw_prefix/state/tmp"
  chmod 700 "$cw_prefix/state"
  run_logged "$XSH" "$CLIENT" "$cw_cmd" --state "$cw_prefix/state" \
    --registry "$cw_prefix/registry.sqlite" --device "$cw_device" \
    --seed-file "$cw_prefix/state/keys/$cw_device.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$cw_ticket" "$@"
}

client_xd() {
  cx_cmd=$1
  cx_store=$2
  shift 2
  run_logged "$XSH" "$CLIENT" "$cx_cmd" --xd-root "$XD" --xsh-runtime "$XSH" \
    --store "$cx_store" "$@"
}

parse_attach_session() {
  pas_out=$1
  pa_session=$(printf '%s\n' "$pas_out" | sed -n 's/^attach session=\(sess-[0-9a-f]*\) .*/\1/p' | head -1)
  if [ -z "$pa_session" ]; then
    fail "could not parse session id from attach output: $pas_out"
  fi
  SESSION_ID=$pa_session
}

session_file() {
  printf '%s/host-state/n4b/sessions/%s.json\n' "$1" "$2"
}

session_inspect() {
  si_label=$1
  si_prefix=$2
  si_id=$3
  si_admitted=$4
  si_file=$(session_file "$si_prefix" "$si_id")
  [ -f "$si_file" ] || fail "$si_label: session record missing at $si_file"
  [ "$(mode_of "$si_file")" = 600 ] || fail "$si_label: session record mode $(mode_of "$si_file"), expected 600"
  [ "$(mode_of "$(dirname "$si_file")")" = 700 ] || fail "$si_label: sessions dir mode $(mode_of "$(dirname "$si_file")"), expected 700"
  run_logged "$XSH" "$PROBE" session "$si_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$si_label: session record probe failed with status $CMD_STATUS"
  fi
  SESSION_PROBE=$CMD_OUTPUT
  require_match "$si_label session record" "$SESSION_PROBE" 'session_keys_exact=1'
  require_match "$si_label session record" "$SESSION_PROBE" 'session_ledger_absent=1'
  require_match "$si_label session record" "$SESSION_PROBE" 'session_expected_digest_len=64'
  require_match "$si_label session record" "$SESSION_PROBE" 'session_operation=session\.script'
  require_match "$si_label session record" "$SESSION_PROBE" "session_admitted=$si_admitted"
  SESSION_PHASE=$(printf '%s\n' "$SESSION_PROBE" | sed -n 's/.* session_phase=\([^ ]*\).*/\1/p' | head -1)
  SESSION_MARKER_NAME=$(printf '%s\n' "$SESSION_PROBE" | sed -n 's/.* session_marker_name=\([^ ]*\).*/\1/p' | head -1)
  [ -n "$SESSION_PHASE" ] || fail "$si_label: could not parse session phase"
  [ -n "$SESSION_MARKER_NAME" ] || fail "$si_label: could not parse session marker name"
  pass "$si_label: session record 0600/dir 0700 exact contract keys, phase=$SESSION_PHASE, admitted=$si_admitted, no ledger"
}

report_check() {
  rc_label=$1
  rc_prefix=$2
  rc_id=$3
  rc_status=$4
  rc_verdict=$5
  rc_markers=$6
  rc_submitted=$7
  rc_file="$rc_prefix/host-state/n4b/host/$rc_id/report.json"
  [ -f "$rc_file" ] || fail "$rc_label: owner report missing at $rc_file"
  [ "$(mode_of "$rc_file")" = 600 ] || fail "$rc_label: owner report mode $(mode_of "$rc_file"), expected 600"
  run_logged "$XSH" "$PROBE" report "$rc_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$rc_label: owner report probe failed with status $CMD_STATUS"
  fi
  require_match "$rc_label owner report" "$CMD_OUTPUT" "report_generation=[1-9][0-9]*"
  require_match "$rc_label owner report" "$CMD_OUTPUT" "report_submitted=$rc_submitted report_status=$rc_status report_verdict=$rc_verdict report_marker_count=$rc_markers"
  REPORT_GENERATION=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/.*report_generation=\([0-9]*\).*/\1/p' | head -1)
  [ -n "$REPORT_GENERATION" ] || fail "$rc_label: could not parse report generation"
  log_evidence '^report_generation=' "$rc_label owner report"
  pass "$rc_label: owner report generation/submitted=$rc_submitted/status=$rc_status/verdict=$rc_verdict/marker_count=$rc_markers"
}

marker_count() {
  mc_prefix=$1
  if [ ! -d "$mc_prefix/host-state/n4b/host" ]; then
    printf '0\n'
    return 0
  fi
  find "$mc_prefix/host-state/n4b/host" -type f -path '*/markers/*' 2>/dev/null | wc -l | tr -d ' '
}

marker_raw_check() {
  mr_label=$1
  mr_prefix=$2
  mr_expected_session=$3
  mr_expected_name=$4
  mr_count=$(marker_count "$mr_prefix")
  if [ "$mr_count" != "1" ]; then
    fail "$mr_label: marker count $mr_count, expected exactly 1"
  fi
  MARKER_PATH=$(find "$mr_prefix/host-state/n4b/host" -type f -path '*/markers/*' 2>/dev/null | head -1)
  [ -n "$MARKER_PATH" ] || fail "$mr_label: host-only marker file missing"
  mr_expected_path="$mr_prefix/host-state/n4b/host/$mr_expected_session/markers/$mr_expected_name"
  if [ "$MARKER_PATH" != "$mr_expected_path" ]; then
    fail "$mr_label: marker at $MARKER_PATH, expected $mr_expected_path"
  fi
  mr_dir=$(dirname "$MARKER_PATH")
  [ "$(mode_of "$mr_dir")" = 700 ] || fail "$mr_label: marker dir mode $(mode_of "$mr_dir"), expected 700"
  [ "$(mode_of "$MARKER_PATH")" = 600 ] || fail "$mr_label: marker file mode $(mode_of "$MARKER_PATH"), expected 600"
  mr_lines=$(wc -l < "$MARKER_PATH" | tr -d ' ')
  [ "$mr_lines" = 1 ] || fail "$mr_label: marker file has $mr_lines lines, expected 1"
  MARKER_CONTENT=$(cat "$MARKER_PATH")
  MARKER_SHA=$(sha256sum "$MARKER_PATH" | cut -d' ' -f1)
  MARKER_STAT=$(stat -c '%i:%s:%y' "$MARKER_PATH")
  log "evidence: marker path=$MARKER_PATH sha256=$MARKER_SHA stat=$MARKER_STAT content=$MARKER_CONTENT"
  pass "$mr_label: exactly one host-only marker $mr_expected_name mode 0600 in 0700 dir"
}

marker_check() {
  mk_label=$1
  mk_prefix=$2
  mk_expected_session=$3
  mk_expected_name=$4
  marker_raw_check "$mk_label raw" "$mk_prefix" "$mk_expected_session" "$mk_expected_name"
  mk_key=${MARKER_CONTENT%%|*}
  mk_rest=${MARKER_CONTENT#*|}
  mk_sid=${mk_rest%%|*}
  mk_op=${mk_rest#*|}
  case "$mk_op" in
    *'|'*) fail "$mk_label: marker content has more than three pipe fields" ;;
  esac
  [ "$mk_sid" = "$mk_expected_session" ] || fail "$mk_label: marker session field $mk_sid does not match session $mk_expected_session"
  [ "$mk_op" = "session.script" ] || fail "$mk_label: marker operation field $mk_op does not match session.script"
  case "$mk_key" in
    */session-task#1|*/session-task#1.*) ;;
    *) fail "$mk_label: marker effect key $mk_key is not <identity>/session-task#1[.digest]" ;;
  esac
  pass "$mk_label: marker content shape ok (key|session|session.script)"
}

store_path() {
  printf '%s/host-state/n4b/xd/fleet.sqlite\n' "$1"
}

store_perms_check() {
  sp_label=$1
  sp_prefix=$2
  sp_store=$(store_path "$sp_prefix")
  [ -f "$sp_store" ] || fail "$sp_label: xd store missing at $sp_store"
  [ "$(mode_of "$sp_store")" = 600 ] || fail "$sp_label: xd store mode $(mode_of "$sp_store"), expected 600"
  [ "$(mode_of "$(dirname "$sp_store")")" = 700 ] || fail "$sp_label: xd store dir mode $(mode_of "$(dirname "$sp_store")"), expected 700"
  pass "$sp_label: xd store $sp_store mode 0600 in 0700 dir"
}

xd_show_file() {
  xs_prefix=$1
  xs_task=$2
  xs_out=$3
  xs_store=$(store_path "$xs_prefix")
  set +e
  timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
    "$XSH" "$XD/xd.xsh" show "$xs_store" "$xs_task" > "$xs_out" 2>&1
  xs_status=$?
  set -e
  return "$xs_status"
}

checkpoint_check() {
  ccp_label=$1
  ccp_file=$2
  run_logged "$XSH" "$PROBE" checkpoint "$ccp_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$ccp_label: checkpoint probe failed with status $CMD_STATUS"
  fi
  ccp_out=$CMD_OUTPUT
  require_match "$ccp_label checkpoint" "$ccp_out" 'task_phase=performing'
  require_match "$ccp_label checkpoint" "$ccp_out" 'checkpoint_present=1'
  ccp_bytes=$(printf '%s\n' "$ccp_out" | sed -n 's/.*checkpoint_bytes=\([0-9]*\).*/\1/p' | head -1)
  [ -n "$ccp_bytes" ] || fail "$ccp_label: checkpoint size missing"
  if [ "$ccp_bytes" -le 0 ] || [ "$ccp_bytes" -ge 65536 ]; then
    fail "$ccp_label: checkpoint size $ccp_bytes is not within (0, 65536)"
  fi
  ccp_keys=$(printf '%s\n' "$ccp_out" | sed -n 's/.*checkpoint_keys=\([^ ]*\).*/\1/p' | head -1)
  ccp_count=$(printf '%s\n' "$ccp_out" | sed -n 's/.*checkpoint_key_count=\([0-9]*\).*/\1/p' | head -1)
  [ "$ccp_count" = 5 ] || fail "$ccp_label: checkpoint key count $ccp_count, expected 5 (keys=$ccp_keys)"
  for ccp_key in $(printf '%s' "$ccp_keys" | tr ',' ' '); do
    case " session_id stage marker_name expected_digest operation " in
      *" $ccp_key "*) ;;
      *) fail "$ccp_label: unexpected checkpoint key $ccp_key" ;;
    esac
  done
  for ccp_req in session_id stage marker_name expected_digest operation; do
    case ",$ccp_keys," in
      *",$ccp_req,"*) ;;
      *) fail "$ccp_label: checkpoint missing key $ccp_req (keys=$ccp_keys)" ;;
    esac
  done
  require_match "$ccp_label checkpoint" "$ccp_out" 'checkpoint_fields_lengths=session_id:21,marker_name:43,expected_digest:64,stage:7,operation:14'
  require_match "$ccp_label checkpoint" "$ccp_out" 'checkpoint_stage=perform checkpoint_operation=session\.script'
  pass "$ccp_label: checkpoint plain JSON ${ccp_bytes}B < 65536B with keys $ccp_keys (ids/digests/state-machine only)"
}

final_show_check() {
  fsc_label=$1
  fsc_prefix=$2
  fsc_task=$3
  fsc_file="$WORK/evidence/show-final-$fsc_label.json"
  if ! xd_show_file "$fsc_prefix" "$fsc_task" "$fsc_file"; then
    cat "$fsc_file" >> "$RECEIPT"
    fail "$fsc_label: xd.xsh show $fsc_task failed"
  fi
  run_logged "$XSH" "$PROBE" checkpoint "$fsc_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$fsc_label: final show probe failed with status $CMD_STATUS"
  fi
  require_match "$fsc_label final show" "$CMD_OUTPUT" 'task_phase=done task_verdict=completed'
  require_match "$fsc_label final show" "$CMD_OUTPUT" 'checkpoint_present=0'
  require_match "$fsc_label final show" "$CMD_OUTPUT" 'effect_states=applied effect_attempts=1 effect_operations=session\.script'
  pass "$fsc_label: xd show shows session-task done/completed with session.script applied (attempt 1) and no checkpoint left"
}

observe_done_check() {
  odc_label=$1
  odc_prefix=$2
  odc_store=$(store_path "$odc_prefix")
  client_xd observe "$odc_store"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$odc_label: client observe failed with status $CMD_STATUS"
  fi
  require_match "$odc_label observe" "$CMD_OUTPUT" 'observe lines=[1-9][0-9]*'
  require_match "$odc_label observe" "$CMD_OUTPUT" 'observe task=session-task kind=xnet\.session phase=done verdict=completed'
  log_evidence '^observe lines=' "$odc_label observe"
  pass "$odc_label: client observe shows session-task kind xnet.session phase done verdict completed"
}

host_log_check() {
  hlc_label=$1
  hlc_prefix=$2
  if ! grep -q 'host listening=127\.0\.0\.1 port=[0-9][0-9]*' "$hlc_prefix/host.log" 2>/dev/null; then
    fail "$hlc_label: host log has no host listening=127.0.0.1 port=<n> line"
  fi
  pass "$hlc_label: host log records host listening=127.0.0.1 port=<n>"
}

section_xd_session() {
  begin_receipt n4b-xd-session.txt "N4-B isolated XD session" N4-F-UNIT-003

  SDIR="$WORK/xd-session"
  mkdir -p "$SDIR/work"
  chmod 700 "$SDIR" "$SDIR/work"
  pass "keytool built and smoke-checked under pinned image (sha256=$KEYTOOL_SHA)"

  run_logged env XSH_MODULE_PATH="$XD" XDG_CACHE_HOME="$XDG_CACHE_HOME" "$XSHT" check --summary "$REPO/integrations/n4b"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "pinned xsht check integrations/n4b failed with status $CMD_STATUS"
  fi
  require_match "xsht check integrations/n4b" "$CMD_OUTPUT" 'xsht check: [1-9][0-9]* files in'
  log_evidence '^xsht check: ' "xsht check integrations/n4b"
  pass "pinned 12ec xsht check integrations/n4b is clean under XSH_MODULE_PATH=/xd"
  run_logged env XSH_MODULE_PATH="$XD" XDG_CACHE_HOME="$XDG_CACHE_HOME" "$XSHT" check --summary "$REPO/integrations/n4b/owner.xsh"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "pinned xsht check owner.xsh failed with status $CMD_STATUS"
  fi
  require_match "xsht check owner.xsh" "$CMD_OUTPUT" 'xsht check: 1 file in'
  log_evidence '^xsht check: ' "xsht check owner.xsh"
  pass "pinned 12ec xsht check type-checks integrations/n4b/owner.xsh with XSH_MODULE_PATH=/xd"

  PREFIX="$SDIR/normal"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  create_ticket "$PREFIX" "ticket-create alpha for normal attach" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client attach (normal) failed with status $CMD_STATUS"
  fi
  pas_attach=$CMD_OUTPUT
  require_match "normal attach" "$pas_attach" 'attach session=sess-[0-9a-f]{16} phase=4 result=ok'
  parse_attach_session "$pas_attach"
  pass "client attach (pair kind 1 + SessionAttach) returned result=ok phase=4 (done) for session $SESSION_ID"
  session_inspect "normal attach session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    done) ;;
    *) fail "normal attach session phase $SESSION_PHASE, expected done" ;;
  esac
  pass "normal attach session record phase is done and admitted=true"
  report_check "normal attach" "$PREFIX" "$SESSION_ID" done completed 1 true
  marker_check "normal attach marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  store_perms_check "normal attach store" "$PREFIX"
  observe_done_check "normal attach" "$PREFIX"
  final_show_check "normal attach" "$PREFIX" session-task

  client_wire list "$PREFIX" alpha "$PREFIX/t-alpha.bin" --resume
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client list (SessionList --resume) failed with status $CMD_STATUS"
  fi
  require_match "client list" "$CMD_OUTPUT" 'list count=[1-9][0-9]*'
  require_match "client list" "$CMD_OUTPUT" "session id=$SESSION_ID phase=4 command=session\.script"
  pass "client list --resume (SessionList over the saved token) exited 0 and lists session $SESSION_ID phase=4 command=session.script"
  client_wire ping "$PREFIX" alpha "$PREFIX/t-alpha.bin" --resume
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client ping --resume failed with status $CMD_STATUS"
  fi
  require_match "client ping" "$CMD_OUTPUT" 'ping session=sess-[0-9a-f]{16} result=ok'
  pass "client ping --resume (PairRequest kind 2 + Ping) echoed the nonce (result=ok)"
  host_stop "$PREFIX"
  host_log_check "normal" "$PREFIX"

  PREFIX="$SDIR/crash"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 1
  create_ticket "$PREFIX" "ticket-create alpha for crash-once" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error11:owner crashed'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "crash-once attach failed with status $CMD_STATUS"
  fi
  pas_crash=$CMD_OUTPUT
  require_match "crash-once attach" "$pas_crash" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:11:owner crashed \(70\); reconcile required'
  parse_attach_session "$pas_crash"
  pass "crash-once attach returned Error 11 owner crashed (70); reconcile required for session $SESSION_ID"
  session_inspect "crash-once session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "crash-once session phase $SESSION_PHASE, expected ready" ;;
  esac
  pass "crash-once session record stays ready (reconcile required), admitted=true"
  marker_check "crash-once marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  CRASH_MARKER_SHA=$MARKER_SHA
  CRASH_MARKER_CONTENT=$MARKER_CONTENT
  CRASH_MARKER_STAT=$MARKER_STAT
  if ! xd_show_file "$PREFIX" session-task "$WORK/evidence/show-crash.json"; then
    cat "$WORK/evidence/show-crash.json" >> "$RECEIPT"
    fail "crash-once xd.xsh show session-task failed"
  fi
  checkpoint_check "crash-once" "$WORK/evidence/show-crash.json"
  CRASH_SHOW=$(cat "$WORK/evidence/show-crash.json")
  require_match "crash-once show" "$CRASH_SHOW" '"state":"(started|doubt|pending)"'
  pass "crash-once store holds the perform checkpoint with the effect in flight before reconcile"

  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --resume
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "re-attach after crash failed with status $CMD_STATUS"
  fi
  require_match "re-attach after crash" "$CMD_OUTPUT" "attach session=$SESSION_ID phase=4 result=ok"
  pass "re-attach (--resume, new owner) reconciled through XD and returned result=ok phase=4"
  session_inspect "reconcile session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    done) ;;
    *) fail "reconcile session phase $SESSION_PHASE, expected done" ;;
  esac
  pass "reconciled session record phase is done and admitted=true"
  report_check "reconcile" "$PREFIX" "$SESSION_ID" done completed 1 false
  marker_check "reconcile marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$CRASH_MARKER_SHA" ]; then
    fail "reconcile rewrote the marker (sha $CRASH_MARKER_SHA -> $MARKER_SHA)"
  fi
  if [ "$MARKER_CONTENT" != "$CRASH_MARKER_CONTENT" ]; then
    fail "reconcile changed marker content"
  fi
  if [ "$MARKER_STAT" != "$CRASH_MARKER_STAT" ]; then
    fail "reconcile replaced the marker file (stat $CRASH_MARKER_STAT -> $MARKER_STAT)"
  fi
  pass "reconcile kept marker count 1, content and inode/mtime/size stat unchanged (no blind replay, effect attempt 1)"
  observe_done_check "reconcile" "$PREFIX"
  final_show_check "reconcile" "$PREFIX" session-task
  host_stop "$PREFIX"

  PREFIX="$SDIR/doubt"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 1
  create_ticket "$PREFIX" "ticket-create alpha for doubt tamper" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error11:owner crashed'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "doubt crash-once attach failed with status $CMD_STATUS"
  fi
  pas_doubt_crash=$CMD_OUTPUT
  require_match "doubt crash-once attach" "$pas_doubt_crash" 'result=error:11:owner crashed \(70\)'
  parse_attach_session "$pas_doubt_crash"
  pass "doubt scenario: crash-once first attach returned Error 11 owner crashed (70) for session $SESSION_ID"
  session_inspect "doubt crash session" "$PREFIX" "$SESSION_ID" true
  marker_check "doubt crash marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  DOUBT_MARKER_PATH=$MARKER_PATH
  printf 'tampered-marker|wrong|content\n' > "$DOUBT_MARKER_PATH"
  chmod 600 "$DOUBT_MARKER_PATH"
  TAMPER_SHA=$(sha256sum "$DOUBT_MARKER_PATH" | cut -d' ' -f1)
  TAMPER_CONTENT=$(cat "$DOUBT_MARKER_PATH")
  TAMPER_STAT=$(stat -c '%i:%s:%y' "$DOUBT_MARKER_PATH")
  log "evidence: tampered_marker path=$DOUBT_MARKER_PATH sha256=$TAMPER_SHA stat=$TAMPER_STAT content=$TAMPER_CONTENT"
  pass "operator tampered the host-only marker content before re-attach (sha256=$TAMPER_SHA)"

  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --resume --expect 'error11:owner did not complete'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "doubt re-attach did not produce the expected Error 11 idle report (status $CMD_STATUS)"
  fi
  pas_doubt=$CMD_OUTPUT
  require_match "doubt re-attach" "$pas_doubt" "attach session=$SESSION_ID phase=2 result=error:11:owner did not complete: status=idle verdict=null"
  pass "doubt re-attach settled Doubt: owner stopped idle and host returned Error 11 owner did not complete"
  session_inspect "doubt session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    running) ;;
    *) fail "doubt session phase $SESSION_PHASE, expected running" ;;
  esac
  pass "doubt session record phase is running (task not done) and admitted=true"
  report_check "doubt idle" "$PREFIX" "$SESSION_ID" idle null 1 false
  DOUBT_IDLE_GEN=$REPORT_GENERATION
  marker_raw_check "doubt marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$TAMPER_SHA" ] || [ "$MARKER_CONTENT" != "$TAMPER_CONTENT" ] || [ "$MARKER_STAT" != "$TAMPER_STAT" ]; then
    fail "doubt owner rewrote the tampered marker (sha/stat changed)"
  fi
  pass "doubt owner did not rewrite the tampered marker (count 1, sha/content/stat unchanged)"
  if ! xd_show_file "$PREFIX" session-task "$WORK/evidence/show-doubt.json"; then
    cat "$WORK/evidence/show-doubt.json" >> "$RECEIPT"
    fail "doubt xd.xsh show session-task failed"
  fi
  checkpoint_check "doubt" "$WORK/evidence/show-doubt.json"
  DOUBT_SHOW=$(cat "$WORK/evidence/show-doubt.json")
  require_match "doubt show" "$DOUBT_SHOW" '"state":"unknown"'
  pass "doubt store leaves the effect unknown and the task not done"

  DOUBT_STORE=$(store_path "$PREFIX")
  client_xd observe "$DOUBT_STORE"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "doubt client observe failed with status $CMD_STATUS"
  fi
  require_match "doubt observe" "$CMD_OUTPUT" 'observe task=session-task kind=xnet\.session phase=performing verdict=null'
  if printf '%s\n' "$CMD_OUTPUT" | grep -Eq 'phase=done'; then
    fail "doubt observe shows the task done before resolve"
  fi
  pass "doubt observe shows session-task performing verdict null (not done)"

  client_xd unresolved "$DOUBT_STORE"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client unresolved failed with status $CMD_STATUS"
  fi
  require_match "doubt unresolved" "$CMD_OUTPUT" 'unresolved lines=[1-9][0-9]*'
  require_match "doubt unresolved" "$CMD_OUTPUT" '"task":"session-task"'
  require_match "doubt unresolved" "$CMD_OUTPUT" '"number":1'
  require_match "doubt unresolved" "$CMD_OUTPUT" '"state":"unknown"'
  pass "client unresolved lists effect session-task#1 in state unknown"

  client_xd resolve "$DOUBT_STORE" --task session-task --number 1 --finding applied --json '{"resolved":"by-operator"}'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client resolve failed with status $CMD_STATUS"
  fi
  require_match "doubt resolve" "$CMD_OUTPUT" 'resolve task=session-task number=1 finding=applied result=ok'
  pass "xd.xsh resolve settled session-task#1 applied with operator note (via client resolve)"
  client_xd unresolved "$DOUBT_STORE"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client unresolved after resolve failed with status $CMD_STATUS"
  fi
  require_match "doubt unresolved after resolve" "$CMD_OUTPUT" 'unresolved lines=0'
  pass "client unresolved lines=0 after resolve"

  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --resume
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "post-resolve attach failed with status $CMD_STATUS"
  fi
  require_match "post-resolve attach" "$CMD_OUTPUT" "attach session=$SESSION_ID phase=4 result=ok"
  pass "new owner attach after resolve completed the task (result=ok phase=4)"
  session_inspect "resolved session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    done) ;;
    *) fail "resolved session phase $SESSION_PHASE, expected done" ;;
  esac
  pass "resolved session record phase is done and admitted=true"
  report_check "resolved" "$PREFIX" "$SESSION_ID" done completed 1 false
  if [ "$REPORT_GENERATION" -le "$DOUBT_IDLE_GEN" ]; then
    fail "owner generation did not grow across reconcile ($DOUBT_IDLE_GEN -> $REPORT_GENERATION)"
  fi
  log "evidence: generation_across_reconcile doubt_idle=$DOUBT_IDLE_GEN resolved=$REPORT_GENERATION"
  pass "owner generation grew across the reconciling attach (doubt idle generation=$DOUBT_IDLE_GEN < resolved generation=$REPORT_GENERATION)"
  marker_raw_check "resolved marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$TAMPER_SHA" ]; then
    fail "resolved owner rewrote the tampered marker (sha $TAMPER_SHA -> $MARKER_SHA)"
  fi
  if [ "$MARKER_CONTENT" != "$TAMPER_CONTENT" ]; then
    fail "resolved owner changed the tampered marker content"
  fi
  if [ "$MARKER_STAT" != "$TAMPER_STAT" ]; then
    fail "resolved owner replaced the tampered marker file (stat $TAMPER_STAT -> $MARKER_STAT)"
  fi
  pass "marker content and inode/mtime/size stat stayed the tampered bytes after resolve and completion (no rewrite, no blind repeat)"
  observe_done_check "resolved" "$PREFIX"
  final_show_check "resolved" "$PREFIX" session-task
  host_stop "$PREFIX"

  finalize_receipt
}

secret_collect_seeds() {
  sc_index=0
  for sc_file in $(find "$WORK" -type f -path '*/state/keys/*.ed_seed' 2>/dev/null | LC_ALL=C sort); do
    sc_value=$(sed -n 's/^ed_seed=//p' "$sc_file" | head -1)
    if [ -z "$sc_value" ]; then
      sc_value=$(head -1 "$sc_file" | tr -d '\n')
    fi
    if [ -n "$sc_value" ]; then
      sc_index=$((sc_index + 1))
      printf '%s' "$sc_value" > "$WORK/secrets/seed-$sc_index.txt"
    fi
  done
  printf '%s\n' "$sc_index"
}

secret_collect_tickets() {
  st_index=0
  if [ -f "$WORK/tickets.txt" ]; then
    while IFS='|' read -r st_id st_path; do
      [ -n "$st_id" ] || continue
      if [ -f "$st_path" ]; then
        st_index=$((st_index + 1))
        openssl base64 -A -in "$st_path" > "$WORK/secrets/ticket-b64-$st_index.txt"
      fi
    done < "$WORK/tickets.txt"
  fi
  printf '%s\n' "$st_index"
}

secret_collect_tokens() {
  sk_index=0
  for sk_file in $(grep -rl '"token_b64"' "$WORK" 2>/dev/null | LC_ALL=C sort); do
    case "$sk_file" in
      "$WORK/secrets/"*) continue ;;
    esac
    sk_index=$((sk_index + 1))
    set +e
    sk_token=$(timeout 30 "$XSH" "$PROBE" token "$sk_file" 2>/dev/null)
    sk_status=$?
    set -e
    if [ "$sk_status" -ne 0 ] || [ -z "$sk_token" ]; then
      fail "could not extract session token from client state $sk_file"
    fi
    printf '%s' "$sk_token" > "$WORK/secrets/token-$sk_index.txt"
  done
  printf '%s\n' "$sk_index"
}

run_negatives() {
  NEG="$IDIR/negatives"
  mkdir -p "$NEG/work"
  chmod 700 "$NEG" "$NEG/work"
  setup_registry "$NEG"

  neg_listen_state="$NEG/listen-state"
  run_logged "$XSH" "$HOST" --enable-n4b --state "$neg_listen_state" \
    --registry "$NEG/registry.sqlite" --host-device svc \
    --host-seed-file "$NEG/state/keys/svc.ed_seed" --keytool "$KEYTOOL" \
    --admit-script "$AGENT_ADMIT" --xd-root "$XD" --xsh-runtime "$XSH" \
    --listen 0.0.0.0:0 --ready-file "$NEG/listen.ready" --stop-file "$NEG/listen.stop"
  if [ "$CMD_STATUS" -ne 2 ]; then
    fail "non-loopback --listen exited $CMD_STATUS, expected 2"
  fi
  require_match "non-loopback listen" "$CMD_OUTPUT" 'host refused: --listen host must be 127\.0\.0\.1'
  if [ -e "$neg_listen_state" ]; then
    fail "non-loopback --listen created state at $neg_listen_state"
  fi
  pass "host refuses a non-loopback --listen with exit 2 and creates nothing"

  run_logged "$XSH" "$HOST" --enable-n4b
  if [ "$CMD_STATUS" -ne 2 ]; then
    fail "host with missing args exited $CMD_STATUS, expected 2"
  fi
  require_match "missing args" "$CMD_OUTPUT" 'host missing required arguments'
  pass "host with missing required args exits 2 (S8)"

  host_start "$NEG" 0

  create_ticket "$NEG" "ticket-create alpha ops=1,2 (PairRequest,SessionList only)" alpha "$NEG/t-scope.bin" "1,2"
  client_wire attach "$NEG" alpha "$NEG/t-scope.bin" --expect 'error2:op is outside the ticket scope'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "out-of-scope SessionAttach did not produce the expected Error 2 (status $CMD_STATUS)"
  fi
  pas_scope=$CMD_OUTPUT
  require_match "out-of-scope attach" "$pas_scope" 'attach session=sess-[0-9a-f]{16} phase=0 result=error:2:op is outside the ticket scope'
  parse_attach_session "$pas_scope"
  pass "SessionAttach outside the ticket op scope refused with Error 2 for session $SESSION_ID"
  session_inspect "out-of-scope session" "$NEG" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "out-of-scope session phase $SESSION_PHASE, expected ready" ;;
  esac
  pass "out-of-scope attach left the session ready and not admitted"

  create_ticket "$NEG" "ticket-create alpha fresh ticket for conflict" alpha "$NEG/t-second.bin"
  neg_ticket_state="$NEG/host-state/n4b/pairing/ticket-state.json"
  [ -f "$neg_ticket_state" ] || fail "ticket state missing at $neg_ticket_state"
  neg_ticket_hash_before=$(sha256sum "$neg_ticket_state" | cut -d' ' -f1)
  neg_records_before=$(find "$NEG/host-state/n4b/sessions" -type f -name '*.json' | wc -l | tr -d ' ')
  client_wire attach "$NEG" alpha "$NEG/t-second.bin" --expect 'error8:state already has a session'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "second PairRequest kind 1 did not return Error 8 (status $CMD_STATUS)"
  fi
  require_match "second session conflict" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:8:state already has a session'
  neg_records_after=$(find "$NEG/host-state/n4b/sessions" -type f -name '*.json' | wc -l | tr -d ' ')
  if [ "$neg_records_after" != "$neg_records_before" ]; then
    fail "second session conflict changed the record count ($neg_records_before -> $neg_records_after)"
  fi
  neg_ticket_hash_after=$(sha256sum "$neg_ticket_state" | cut -d' ' -f1)
  if [ "$neg_ticket_hash_after" != "$neg_ticket_hash_before" ]; then
    fail "second session conflict changed the pairing ticket state"
  fi
  pass "second PairRequest kind 1 refused with Error 8 state already has a session, no session id printed, no record and no ticket-state change"
  client_wire attach "$NEG" alpha "$NEG/t-second.bin" --expect 'error8:state already has a session'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "retrying the conflicted ticket did not return Error 8 again"
  fi
  require_match "conflicted ticket retry" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:8:state already has a session'
  pass "the conflicted ticket is not consumed (retry returns Error 8 again, not already consumed)"

  neg_record="$NEG/host-state/n4b/sessions/$SESSION_ID.json"
  neg_record_orig="$WORK/evidence/neg-record-orig.json"
  cp "$neg_record" "$neg_record_orig"
  chmod 600 "$neg_record_orig"

  sed 's/"device":"alpha"/"device":"beta"/' "$neg_record_orig" > "$neg_record"
  chmod 600 "$neg_record"
  if cmp -s "$neg_record_orig" "$neg_record"; then
    fail "sed did not change the session record device for the mismatch negative"
  fi
  client_wire attach "$NEG" alpha "$NEG/t-second.bin" --resume --expect 'error1:session token device mismatch'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "record/token device mismatch did not return Error 1 (status $CMD_STATUS)"
  fi
  require_match "device mismatch" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:1:session token device mismatch'
  pass "session record device mismatch against the token refused with Error 1"

  sed 's/"ops":\[1,2\]/"ops":[1,2,3]/' "$neg_record_orig" > "$neg_record"
  chmod 600 "$neg_record"
  if cmp -s "$neg_record_orig" "$neg_record"; then
    fail "sed did not change the session record ops for the mismatch negative"
  fi
  client_wire attach "$NEG" alpha "$NEG/t-second.bin" --resume --expect 'error1:session token ops mismatch'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "record/token ops mismatch did not return Error 1 (status $CMD_STATUS)"
  fi
  require_match "ops mismatch" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:1:session token ops mismatch'
  pass "session record ops mismatch against the token refused with Error 1"

  neg_issued=$(sed -n 's/.*"issued_ms":\([0-9]*\).*/\1/p' "$neg_record_orig" | head -1)
  neg_expires=$(sed -n 's/.*"expires_ms":\([0-9]*\).*/\1/p' "$neg_record_orig" | head -1)
  [ -n "$neg_issued" ] || fail "could not parse issued_ms from the session record"
  [ -n "$neg_expires" ] || fail "could not parse expires_ms from the session record"
  neg_new_expires=$((neg_issued + 1000))
  if [ "$neg_new_expires" -eq "$neg_expires" ]; then neg_new_expires=$((neg_issued + 2000)); fi
  if [ "$neg_new_expires" -ge "$neg_expires" ]; then
    fail "cannot build an expiry mismatch shorter than the token expiry ($neg_issued/$neg_expires)"
  fi
  sed "s/\"expires_ms\":[0-9]*/\"expires_ms\":$neg_new_expires/" "$neg_record_orig" > "$neg_record"
  chmod 600 "$neg_record"
  if cmp -s "$neg_record_orig" "$neg_record"; then
    fail "sed did not change the session record expiry for the mismatch negative"
  fi
  client_wire attach "$NEG" alpha "$NEG/t-second.bin" --resume --expect 'error1:session token expiry mismatch'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "record/token expiry mismatch did not return Error 1 (status $CMD_STATUS)"
  fi
  require_match "expiry mismatch" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:1:session token expiry mismatch'
  pass "session record expiry mismatch against the token refused with Error 1"
  cp "$neg_record_orig" "$neg_record"
  chmod 600 "$neg_record"

  neg_forged="$NEG/forged-state"
  mkdir -p "$neg_forged"
  chmod 700 "$neg_forged"
  neg_tok=$(sed -n 's/.*"token_b64":"\([^"]*\)".*/\1/p' "$NEG/state/client-state.json" | head -1)
  [ -n "$neg_tok" ] || fail "client state has no token_b64 for the forged-token negative"
  case "$neg_tok" in
    A*) neg_flipped="B${neg_tok#?}" ;;
    *) neg_flipped="A${neg_tok#?}" ;;
  esac
  sed "s|\"token_b64\":\"[^\"]*\"|\"token_b64\":\"$neg_flipped\"|" "$NEG/state/client-state.json" > "$neg_forged/client-state.json"
  chmod 600 "$neg_forged/client-state.json"
  run_logged "$XSH" "$CLIENT" attach --state "$neg_forged" --registry "$NEG/registry.sqlite" \
    --device alpha --seed-file "$NEG/state/keys/alpha.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$NEG/t-second.bin" --resume
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "forged session token attach unexpectedly succeeded"
  fi
  require_match "forged token" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:(1|11):'
  pass "forged session token refused (no authentication; error code 1 or 11)"

  create_ticket "$NEG" "ticket-create alpha ttl-ms 200 for the expired-ticket negative" alpha "$NEG/t-expired.bin" "$ALL_OPS" 200
  sleep 0.5
  client_wire attach "$NEG" alpha "$NEG/t-expired.bin" --expect 'error3:expire'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "expired ticket did not return Error 3 (status $CMD_STATUS)"
  fi
  require_match "expired ticket" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:3:.*expire'
  pass "expired ticket refused with Error 3"

  create_ticket "$NEG" "ticket-create beta for the wrong-subject negative" beta "$NEG/t-beta.bin"
  neg_records_pre=$(find "$NEG/host-state/n4b/sessions" -type f -name '*.json' | wc -l | tr -d ' ')
  client_wire attach "$NEG" alpha "$NEG/t-beta.bin" --expect 'error1'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "wrong-subject ticket did not return Error 1 (status $CMD_STATUS)"
  fi
  require_match "wrong-subject ticket" "$CMD_OUTPUT" 'attach session=- phase=0 result=error:1:'
  neg_records_post=$(find "$NEG/host-state/n4b/sessions" -type f -name '*.json' | wc -l | tr -d ' ')
  if [ "$neg_records_post" != "$neg_records_pre" ]; then
    fail "wrong-subject ticket changed the record count"
  fi
  pass "ticket issued for beta presented by alpha refused with Error 1 and no session created"

  host_stop "$NEG"
  host_log_check "negatives" "$NEG"
}

run_wire_negatives() {
  WN="$IDIR/wire-probe"
  mkdir -p "$WN/work"
  chmod 700 "$WN" "$WN/work"
  setup_registry "$WN"
  host_start "$WN" 0
  run_logged "$XSH" "$WIRE" unauthenticated --state "$WN/probe-state" --device alpha \
    --seed-file "$WN/state/keys/alpha.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$WN/t-alpha.bin"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "unauthenticated wire probe failed with status $CMD_STATUS"
  fi
  require_match "unauthenticated probe" "$CMD_OUTPUT" 'unauthenticated code=1 text='
  wn_records=$(find "$WN/host-state/n4b/sessions" -type f 2>/dev/null | wc -l | tr -d ' ')
  if [ "$wn_records" != "0" ]; then
    fail "unauthenticated probe created $wn_records session record(s)"
  fi
  pass "unauthenticated SessionList before PairRequest refused with Error 1 and created no session"

  create_ticket "$WN" "ticket-create alpha for the mismatched-id probe" alpha "$WN/t-alpha.bin"
  run_logged "$XSH" "$WIRE" mismatched-id --state "$WN/probe-state" --device alpha \
    --seed-file "$WN/state/keys/alpha.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$WN/t-alpha.bin"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "mismatched-id wire probe failed with status $CMD_STATUS"
  fi
  require_match "mismatched-id probe" "$CMD_OUTPUT" 'mismatched_id code=2 text=.*not bound to this token'
  require_match "mismatched-id probe" "$CMD_OUTPUT" 'after_mismatch_list=ok count=[1-9][0-9]*'
  wn_session=$(printf '%s\n' "$CMD_OUTPUT" | sed -n 's/^session=\(sess-[0-9a-f]*\) .*/\1/p' | head -1)
  [ -n "$wn_session" ] || fail "mismatched-id probe did not print the session id"
  SESSION_ID=$wn_session
  pass "SessionAttach with a mismatched id refused with Error 2 and the connection stayed usable"
  session_inspect "wire-probe session" "$WN" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "wire-probe session phase $SESSION_PHASE, expected ready" ;;
  esac
  pass "wire-probe session stays ready and not admitted after the refused attach"
  host_stop "$WN"
  host_log_check "wire-probe" "$WN"
}

run_resolve_rejected() {
  RR="$IDIR/resolve-rejected"
  mkdir -p "$RR/work"
  chmod 700 "$RR" "$RR/work"
  setup_registry "$RR"
  host_start "$RR" 1
  create_ticket "$RR" "ticket-create alpha for resolve-rejected host" alpha "$RR/t-alpha.bin"
  client_wire attach "$RR" alpha "$RR/t-alpha.bin" --expect 'error11:owner crashed'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected crash attach failed with status $CMD_STATUS"
  fi
  pas_rr=$CMD_OUTPUT
  require_match "resolve-rejected crash attach" "$pas_rr" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:11:owner crashed \(70\); reconcile required'
  parse_attach_session "$pas_rr"
  pass "resolve-rejected scenario: crash-once attach returned Error 11 owner crashed (70) for session $SESSION_ID"
  session_inspect "resolve-rejected crash session" "$RR" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "resolve-rejected crash session phase $SESSION_PHASE, expected ready" ;;
  esac
  marker_check "resolve-rejected crash marker" "$RR" "$SESSION_ID" "$SESSION_MARKER_NAME"
  RR_MARKER_PATH=$MARKER_PATH
  printf 'tampered-marker|wrong|content\n' > "$RR_MARKER_PATH"
  chmod 600 "$RR_MARKER_PATH"
  RR_TAMPER_SHA=$(sha256sum "$RR_MARKER_PATH" | cut -d' ' -f1)
  RR_TAMPER_CONTENT=$(cat "$RR_MARKER_PATH")
  RR_TAMPER_STAT=$(stat -c '%i:%s:%y' "$RR_MARKER_PATH")
  log "evidence: resolve_rejected_tampered_marker path=$RR_MARKER_PATH sha256=$RR_TAMPER_SHA stat=$RR_TAMPER_STAT"
  client_wire attach "$RR" alpha "$RR/t-alpha.bin" --resume --expect 'error11:owner did not complete'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected doubt attach failed with status $CMD_STATUS"
  fi
  require_match "resolve-rejected doubt attach" "$CMD_OUTPUT" "attach session=$SESSION_ID phase=2 result=error:11:owner did not complete: status=idle verdict=null"
  pass "resolve-rejected: tampered marker settled Doubt, effect unknown, task not done"
  session_inspect "resolve-rejected doubt session" "$RR" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    running) ;;
    *) fail "resolve-rejected doubt session phase $SESSION_PHASE, expected running" ;;
  esac
  RR_STORE=$(store_path "$RR")
  client_xd unresolved "$RR_STORE"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected unresolved failed with status $CMD_STATUS"
  fi
  require_match "resolve-rejected unresolved" "$CMD_OUTPUT" 'unresolved lines=[1-9][0-9]*'
  client_xd resolve "$RR_STORE" --task session-task --number 1 --finding rejected --json 'rejected-by-operator'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected resolve failed with status $CMD_STATUS"
  fi
  require_match "resolve-rejected resolve" "$CMD_OUTPUT" 'resolve task=session-task number=1 finding=rejected result=ok'
  pass "xd.xsh resolve rejected settled session-task#1 rejected with operator note"
  client_wire attach "$RR" alpha "$RR/t-alpha.bin" --resume --expect 'error11:owner did not complete'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "post-reject attach did not produce the expected Error 11 (status $CMD_STATUS)"
  fi
  require_match "post-reject attach" "$CMD_OUTPUT" "attach session=$SESSION_ID phase=4 result=error:11:owner did not complete: status=done verdict=failed"
  pass "M1 negative: attach after resolve rejected finished Failed (verdict=failed) and returned Error 11"
  session_inspect "resolve-rejected session" "$RR" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    done) ;;
    *) fail "resolve-rejected session phase $SESSION_PHASE, expected done" ;;
  esac
  pass "resolve-rejected session record phase is done with a non-completed verdict"
  report_check "resolve-rejected" "$RR" "$SESSION_ID" done failed 1 false
  marker_raw_check "resolve-rejected marker" "$RR" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$RR_TAMPER_SHA" ] || [ "$MARKER_CONTENT" != "$RR_TAMPER_CONTENT" ] || [ "$MARKER_STAT" != "$RR_TAMPER_STAT" ]; then
    fail "resolve-rejected owner rewrote the tampered marker"
  fi
  pass "resolve-rejected owner did not rewrite the tampered marker (sha/content/stat unchanged)"
  RR_SHOW="$WORK/evidence/show-rejected.json"
  if ! xd_show_file "$RR" session-task "$RR_SHOW"; then
    cat "$RR_SHOW" >> "$RECEIPT"
    fail "resolve-rejected xd.xsh show failed"
  fi
  run_logged "$XSH" "$PROBE" checkpoint "$RR_SHOW"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected show probe failed with status $CMD_STATUS"
  fi
  require_match "resolve-rejected show" "$CMD_OUTPUT" 'task_phase=done task_verdict=failed'
  require_match "resolve-rejected show" "$CMD_OUTPUT" 'checkpoint_present=0'
  require_match "resolve-rejected show" "$CMD_OUTPUT" 'effect_states=rejected effect_attempts=1 effect_operations=session\.script'
  pass "resolve-rejected store shows task verdict failed, effect rejected (attempt 1), no checkpoint"
  client_xd observe "$RR_STORE"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "resolve-rejected observe failed with status $CMD_STATUS"
  fi
  require_match "resolve-rejected observe" "$CMD_OUTPUT" 'observe lines=[1-9][0-9]*'
  require_match "resolve-rejected observe" "$CMD_OUTPUT" 'observe task=session-task kind=xnet\.session phase=done verdict=failed'
  pass "resolve-rejected observe shows session-task phase done verdict failed"
  client_wire attach "$RR" alpha "$RR/t-alpha.bin" --resume --expect 'error11:owner did not complete'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "repeated attach on the failed session did not return Error 11 (status $CMD_STATUS)"
  fi
  require_match "repeated attach after failure" "$CMD_OUTPUT" "attach session=$SESSION_ID phase=4 result=error:11:owner did not complete: status=done verdict=failed"
  pass "S5 negative: repeated attach on a Done failed session keeps returning Error 11"
  host_stop "$RR"
  host_log_check "resolve-rejected" "$RR"
}

section_invariants() {
  begin_receipt n4b-invariants.txt "N4-B invariants and negatives" N4-F-NEG-002
  IDIR="$WORK/invariants"
  mkdir -p "$IDIR"
  chmod 700 "$IDIR"

  # isolation facts, fail-closed
  caps=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null || true)
  if [ "$caps" != "0000000000000000" ]; then
    fail "container CapEff is '$caps', expected 0000000000000000 (--cap-drop ALL)"
  fi
  pass "isolation: CapEff=0000000000000000 (--cap-drop ALL)"
  nnp=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null || true)
  if [ "$nnp" != "1" ]; then
    fail "container NoNewPrivs is '$nnp', expected 1 (--security-opt no-new-privileges)"
  fi
  pass "isolation: NoNewPrivs=1 (--security-opt no-new-privileges)"
  links=$(ip -brief link 2>/dev/null | grep -c . || true)
  if [ "$links" != "1" ] || ! ip -brief link 2>/dev/null | grep -q '^lo '; then
    fail "container has $links network links, expected only lo (--network none): $(ip -brief link 2>/dev/null | tr '\n' ';')"
  fi
  pass "isolation: --network none leaves only the lo link in the container"
  for mount_path in /xnet /xd /usr-stage /tools; do
    mount_opts=$(awk -v p="$mount_path" '$2 == p { print $4 }' /proc/mounts | head -1)
    case ",$mount_opts," in
      *,ro,*) ;;
      *) fail "$mount_path mount is not read-only (options=$mount_opts)" ;;
    esac
  done
  pass "isolation: /xnet, /xd, /usr-stage and /tools are mounted read-only"

  # (a) default-off
  DEFOFF="$IDIR/default-off"
  mkdir -p "$DEFOFF"
  chmod 700 "$DEFOFF"
  run_logged "$XSH" "$HOST" --state "$DEFOFF/state" --registry "$DEFOFF/missing.sqlite" \
    --host-device svc --host-seed-file "$DEFOFF/missing.seed" --keytool "$KEYTOOL" \
    --admit-script "$AGENT_ADMIT" --xd-root "$XD" --xsh-runtime "$XSH" \
    --listen 127.0.0.1:0 --ready-file "$DEFOFF/host.ready" --stop-file "$DEFOFF/host.stop"
  if [ "$CMD_STATUS" -ne 2 ]; then
    fail "default-off host exited $CMD_STATUS, expected 2"
  fi
  require_match "default-off" "$CMD_OUTPUT" 'N4-B disabled \(default-off\)'
  leftover=$(find "$DEFOFF" -mindepth 1 2>/dev/null | wc -l | tr -d ' ')
  if [ "$leftover" != "0" ]; then
    fail "default-off host created $leftover entries under $DEFOFF"
  fi
  pass "default-off: host without --enable-n4b exits 2 with N4-B disabled (default-off) and creates nothing"

  # (c) admission refusals via the real usr script
  PREFIX="$IDIR/admission-refuse"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  node_name=$(uname -n)
  node_name=${node_name%%.*}
  reg76="$PREFIX/custom-registry.json"
  printf '{"kind":"usr-hosts","hosts":[{"name":"%s","memory_reserved":"448M","cpu_lanes":1}]}\n' "$node_name" > "$reg76"
  if [ -d /sys/fs/cgroup/experimental ]; then
    fail "container unexpectedly has /sys/fs/cgroup/experimental"
  fi
  pass "container has no /sys/fs/cgroup/experimental; custom registry declares memory_reserved/cpu_lanes for host $node_name"
  run_logged env USR_ADMISSION_REGISTRY="$reg76" XDG_STATE_HOME="$PREFIX/xdg-admit" \
    XDG_RUNTIME_DIR="$PREFIX/runtime-admit" sh "$AGENT_ADMIT" \
    --class qualification --name xnet-n4b-refuse --memory-max 64M -- /bin/sh -c 'echo should-not-run'
  if [ "$CMD_STATUS" -ne 78 ]; then
    fail "agent-admit with limits-declaring registry and no tree exited $CMD_STATUS, expected 78"
  fi
  require_match "agent-admit refusal 78" "$CMD_OUTPUT" 'declares admission limits|does not hold work|78'
  if printf '%s\n' "$CMD_OUTPUT" | grep -q 'should-not-run'; then
    fail "refused agent-admit started the command"
  fi
  pass "real usr agent-admit exits 78 with limits-declaring registry and no cgroup tree; command did not start"
  host_start "$PREFIX" 0
  host_stop "$PREFIX"
  [ -f "$PREFIX/host-state/n4b/xd/store-identity.json" ] || fail "store identity was not cached at host-state/n4b/xd/store-identity.json"
  pass "pre-init under the default registry ran init once and cached the XD store identity (store-identity.json)"
  N4B_HOST_ADMIT_REGISTRY="$reg76"
  host_start "$PREFIX" 0
  N4B_HOST_ADMIT_REGISTRY=""
  create_ticket "$PREFIX" "ticket-create alpha for admission-78 host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error9:admission refused'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "admission-78 attach did not produce the expected Error 9 refusal (status $CMD_STATUS)"
  fi
  pas_adm=$CMD_OUTPUT
  require_match "host admission 78" "$pas_adm" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:9:admission refused: 78 '
  require_match "host admission 78" "$pas_adm" 'declares admission limits|does not hold work'
  parse_attach_session "$pas_adm"
  pass "host SessionAttach returned Error 9 admission refused: 78 for session $SESSION_ID"
  session_inspect "admission-78 session" "$PREFIX" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "session phase $SESSION_PHASE after admission refusal, expected ready" ;;
  esac
  pass "session stays ready and not admitted after admission refusal 78"
  adm_markers=$(marker_count "$PREFIX")
  if [ "$adm_markers" != 0 ]; then
    fail "admission refusal 78 created $adm_markers marker file(s)"
  fi
  if [ -e "$PREFIX/host-state/n4b/host/$SESSION_ID/report.json" ]; then
    fail "admission refusal 78 produced an owner report"
  fi
  pass "admission refusal 78 created no marker and no owner report"
  host_stop "$PREFIX"

  PREFIX="$IDIR/admission-69"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  host_stop "$PREFIX"
  N4B_HOST_ADMIT_REGISTRY="$reg76"
  N4B_HOST_MEMORY_MAX="100000T"
  host_start "$PREFIX" 0
  N4B_HOST_ADMIT_REGISTRY=""
  N4B_HOST_MEMORY_MAX=""
  create_ticket "$PREFIX" "ticket-create alpha for admission-69 host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error9:admission refused'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "admission-69 attach did not produce the expected Error 9 refusal (status $CMD_STATUS)"
  fi
  pas_adm69=$CMD_OUTPUT
  require_match "host admission 69" "$pas_adm69" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:9:admission refused: 69 '
  require_match "host admission 69" "$pas_adm69" 'never fits'
  parse_attach_session "$pas_adm69"
  pass "host SessionAttach with --memory-max 100000T returned Error 9 admission refused: 69 never fits for session $SESSION_ID"
  session_inspect "admission-69 session" "$PREFIX" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "session phase $SESSION_PHASE after admission refusal 69, expected ready" ;;
  esac
  pass "session stays ready and not admitted after admission refusal 69"
  adm69_markers=$(marker_count "$PREFIX")
  if [ "$adm69_markers" != 0 ]; then
    fail "admission refusal 69 created $adm69_markers marker file(s)"
  fi
  if [ -e "$PREFIX/host-state/n4b/host/$SESSION_ID/report.json" ]; then
    fail "admission refusal 69 produced an owner report"
  fi
  pass "admission refusal 69 created no marker and no owner report"
  host_stop "$PREFIX"

  PREFIX="$IDIR/admission-75"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  host_stop "$PREFIX"
  wrapper75="$IDIR/admit-75-wrapper.sh"
  cat > "$wrapper75" <<WRAPPER
#!/bin/sh
case " \$* " in
  *" --class qualification "*) printf 'agent-admit: the tree has no room for this leaf; command did not start\\n' >&2; exit 75 ;;
esac
exec "$AGENT_ADMIT" "\$@"
WRAPPER
  chmod 700 "$wrapper75"
  N4B_ADMIT_SCRIPT="$wrapper75"
  host_start "$PREFIX" 0
  N4B_ADMIT_SCRIPT=""
  create_ticket "$PREFIX" "ticket-create alpha for admission-75 host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error9:admission refused'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "admission-75 attach did not produce the expected Error 9 refusal (status $CMD_STATUS)"
  fi
  pas_adm75=$CMD_OUTPUT
  require_match "host admission 75" "$pas_adm75" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:9:admission refused: 75 agent-admit: the tree has no room'
  parse_attach_session "$pas_adm75"
  pass "host SessionAttach maps a wrapper exit 75 to Error 9 admission refused: 75 for session $SESSION_ID"
  log "evidence: admission_75=wrapper_override (a real agent-admit exit 75 needs a full cgroup tree budget or a disk floor below threshold; host mapping of exit 75 exercised through the wrapper)"
  session_inspect "admission-75 session" "$PREFIX" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "session phase $SESSION_PHASE after admission refusal 75, expected ready" ;;
  esac
  adm75_markers=$(marker_count "$PREFIX")
  if [ "$adm75_markers" != 0 ]; then
    fail "admission refusal 75 created $adm75_markers marker file(s)"
  fi
  pass "admission refusal 75 left the session ready and not admitted with no marker"
  host_stop "$PREFIX"

  PREFIX="$IDIR/wrapper-exit-70"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  host_stop "$PREFIX"
  wrapper70="$IDIR/admit-70-wrapper.sh"
  cat > "$wrapper70" <<WRAPPER
#!/bin/sh
case " \$* " in
  *" --class qualification "*) exit 70 ;;
esac
exec "$AGENT_ADMIT" "\$@"
WRAPPER
  chmod 700 "$wrapper70"
  N4B_ADMIT_SCRIPT="$wrapper70"
  host_start "$PREFIX" 0
  N4B_ADMIT_SCRIPT=""
  create_ticket "$PREFIX" "ticket-create alpha for wrapper-exit-70 host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin" --expect 'error11:admission wrapper failed'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "wrapper exit 70 without ready did not produce the expected Error 11 (status $CMD_STATUS)"
  fi
  pas_w70=$CMD_OUTPUT
  require_match "wrapper exit 70" "$pas_w70" 'attach session=sess-[0-9a-f]{16} phase=1 result=error:11:admission wrapper failed \(70\)'
  parse_attach_session "$pas_w70"
  pass "S4 negative: wrapper exit 70 without a ready marker maps to Error 11 admission wrapper failed (70) for session $SESSION_ID"
  session_inspect "wrapper-70 session" "$PREFIX" "$SESSION_ID" false
  case "$SESSION_PHASE" in
    ready) ;;
    *) fail "wrapper-70 session phase $SESSION_PHASE, expected ready" ;;
  esac
  w70_markers=$(marker_count "$PREFIX")
  if [ "$w70_markers" != 0 ]; then
    fail "wrapper exit 70 created $w70_markers marker file(s)"
  fi
  if [ -e "$PREFIX/host-state/n4b/host/$SESSION_ID/report.json" ]; then
    fail "wrapper exit 70 produced an owner report"
  fi
  pass "wrapper exit 70 without ready left the session ready and not admitted with no marker or report"
  host_stop "$PREFIX"

  # (d) usr admission is the only path (wrapper around real agent-admit)
  PREFIX="$IDIR/admit-wrapper"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  wrapper="$IDIR/admit-wrapper.sh"
  admit_log="$IDIR/admit-calls.log"
  : > "$admit_log"
  cat > "$wrapper" <<WRAPPER
#!/bin/sh
printf 'ADMIT-CALLED args=%s\n' "\$*" >> "$admit_log"
exec "$AGENT_ADMIT" "\$@"
WRAPPER
  chmod 700 "$wrapper"
  N4B_ADMIT_SCRIPT="$wrapper"
  host_start "$PREFIX" 0
  N4B_ADMIT_SCRIPT=""
  create_ticket "$PREFIX" "ticket-create alpha for admit-wrapper host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "attach through admit wrapper failed with status $CMD_STATUS"
  fi
  pas_wrap=$CMD_OUTPUT
  require_match "admit-wrapper attach" "$pas_wrap" 'attach session=sess-[0-9a-f]{16} phase=4 result=ok'
  parse_attach_session "$pas_wrap"
  pass "attach through the admit-script wrapper returned result=ok phase=4"
  wrapper_calls=$(wc -l < "$admit_log" | tr -d ' ')
  if [ "$wrapper_calls" -lt 1 ]; then
    fail "admit wrapper log has no ADMIT-CALLED line"
  fi
  printf '+ admit wrapper log\n' >> "$RECEIPT"
  cat "$admit_log" >> "$RECEIPT"
  match_line=$(grep -m1 '^ADMIT-CALLED args=.*--class qualification' "$admit_log" || true)
  if [ -z "$match_line" ]; then
    fail "admit wrapper log has no qualification-class invocation"
  fi
  case "$match_line" in
    *"--name xnet-n4b-"*) ;;
    *) fail "admit wrapper argv missing --name xnet-n4b-<session>" ;;
  esac
  case "$match_line" in
    *"--memory-max "*) ;;
    *) fail "admit wrapper argv missing --memory-max" ;;
  esac
  case "$match_line" in
    *" -- /"*) ;;
    *) fail "admit wrapper argv missing -- command separator" ;;
  esac
  case "$match_line" in
    *"/integrations/n4b/owner.xsh drive"*) ;;
    *) fail "admit wrapper argv does not run owner.xsh drive" ;;
  esac
  case "$match_line" in
    *"--name xnet-n4b-$SESSION_ID "*) ;;
    *) fail "admit wrapper argv does not name the session leaf xnet-n4b-$SESSION_ID" ;;
  esac
  pass "host invoked the real usr agent-admit through the admit-script wrapper (logged args=$match_line)"
  init_line=$(grep -m1 '^ADMIT-CALLED args=.*--class bench --name xnet-n4b-init-' "$admit_log" || true)
  if [ -z "$init_line" ]; then
    fail "admit wrapper log has no bench init invocation (owner.xsh init)"
  fi
  pass "host startup init also ran through the admit-script wrapper (bench class xnet-n4b-init-*)"
  session_inspect "admit-wrapper session" "$PREFIX" "$SESSION_ID" true
  case "$SESSION_PHASE" in
    done) ;;
    *) fail "admit-wrapper session phase $SESSION_PHASE, expected done" ;;
  esac
  report_check "admit-wrapper" "$PREFIX" "$SESSION_ID" done completed 1 true
  marker_check "admit-wrapper marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  pass "wrapper exec'd real agent-admit and the admitted owner completed with one marker"
  if [ -f "$PREFIX/xdg-state/agent-admit/jobs.tsv" ]; then
    log "evidence: container_agent_admit_jobs_lines=$(wc -l < "$PREFIX/xdg-state/agent-admit/jobs.tsv" | tr -d ' ')"
  else
    log "evidence: container agent-admit ran the direct path (registry host unmatched, no cgroup tree); no jobs.tsv line in container, host-side jobs.tsv recorded in the host admission section"
  fi
  host_stop "$PREFIX"

  # (h) rollback
  PREFIX="$IDIR/rollback"
  mkdir -p "$PREFIX/work"
  chmod 700 "$PREFIX" "$PREFIX/work"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  create_ticket "$PREFIX" "ticket-create alpha for rollback host" alpha "$PREFIX/t-alpha.bin"
  client_wire attach "$PREFIX" alpha "$PREFIX/t-alpha.bin"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "rollback attach failed with status $CMD_STATUS"
  fi
  pas_rb=$CMD_OUTPUT
  require_match "rollback attach" "$pas_rb" 'attach session=sess-[0-9a-f]{16} phase=4 result=ok'
  parse_attach_session "$pas_rb"
  store_perms_check "rollback store" "$PREFIX"
  session_inspect "rollback session" "$PREFIX" "$SESSION_ID" true
  marker_check "rollback marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  host_stop "$PREFIX"
  rb_store=$(store_path "$PREFIX")
  [ -f "$rb_store" ] || fail "rollback store missing before rollback at $rb_store"
  rb_ticket_state="$PREFIX/host-state/n4b/pairing/ticket-state.json"
  [ -f "$rb_ticket_state" ] || fail "pairing ticket state missing at $rb_ticket_state"
  rb_stray_ticket=$(find "$PREFIX/host-state" -type f -name 'ticket-state.json' 2>/dev/null | grep -vxF "$rb_ticket_state" | wc -l | tr -d ' ')
  if [ "$rb_stray_ticket" != "0" ]; then
    fail "found $rb_stray_ticket ticket-state.json file(s) outside n4b/pairing"
  fi
  pass "pairing ticket state lives only at host-state/n4b/pairing/ticket-state.json (S7)"
  pass "rollback fixture holds its scratch XD store under the state dir before rollback"
  cp "$rb_store" "$WORK/evidence/rollback-fleet.sqlite"
  for rb_ext in -wal -shm; do
    if [ -f "$rb_store$rb_ext" ]; then cp "$rb_store$rb_ext" "$WORK/evidence/rollback-fleet.sqlite$rb_ext"; fi
  done
  rm -rf "$PREFIX/host-state/n4b"
  if [ -e "$rb_store" ]; then
    fail "rollback did not remove the scratch XD store $rb_store"
  fi
  rb_markers=$(find "$PREFIX/host-state" -type f -path '*/markers/*' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$rb_markers" != "0" ]; then
    fail "rollback left $rb_markers marker file(s) under state"
  fi
  rb_stores=$(find "$PREFIX" -type f -name 'fleet.sqlite' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$rb_stores" != "0" ]; then
    fail "rollback left $rb_stores xd store file(s) under $PREFIX"
  fi
  rb_home_stores=$(find "${HOME:-/root}" -type f -name 'fleet.sqlite' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$rb_home_stores" != "0" ]; then
    fail "rollback found $rb_home_stores xd store file(s) under container HOME"
  fi
  rb_files=$(find "$PREFIX/host-state" -type f 2>/dev/null | wc -l | tr -d ' ')
  if [ "$rb_files" != "0" ]; then
    fail "rollback left $rb_files file(s) under host-state"
  fi
  pass "rollback removed the scratch XD store, ticket state and marker dirs under the state dir; no XD store remains outside scratch"
  run_negatives
  run_wire_negatives
  run_resolve_rejected

  # (g) read-only mounts and consumer fingerprint inside the container
  for mount_path in /xnet /xd /usr-stage /tools; do
    mount_opts=$(awk -v p="$mount_path" '$2 == p { print $4 }' /proc/mounts | head -1)
    case ",$mount_opts," in
      *,ro,*) ;;
      *) fail "$mount_path mount is not read-only (options=$mount_opts)" ;;
    esac
    if touch "$mount_path/.n4b-write-probe" 2>/dev/null; then
      fail "write probe to $mount_path unexpectedly succeeded"
    fi
    if [ -e "$mount_path/.n4b-write-probe" ]; then
      fail "write probe file appeared under $mount_path"
    fi
    pass "mount $mount_path is read-only and rejects writes (options=$mount_opts)"
  done

  # (e) no second ledger
  cont_found=$(find "$WORK" -type f -name 'continuation.json' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$cont_found" != "0" ]; then
    fail "found $cont_found continuation.json file(s) under scratch state"
  fi
  pass "no continuation.json exists anywhere under scratch state ($WORK)"
  ledger_files=$(find "$WORK" -type f \( -name '*ledger*' -o -name 'continuation*' -o -name 'effects.json' \) 2>/dev/null | wc -l | tr -d ' ')
  if [ "$ledger_files" != "0" ]; then
    fail "found $ledger_files ledger-like file(s) under scratch state"
  fi
  record_count=0
  for sf in $(find "$WORK" -type f -path '*/n4b/sessions/*.json' 2>/dev/null | LC_ALL=C sort); do
    record_count=$((record_count + 1))
    run_logged "$XSH" "$PROBE" session "$sf"
    if [ "$CMD_STATUS" -ne 0 ]; then
      fail "session record probe failed for $sf"
    fi
    require_match "session record $sf" "$CMD_OUTPUT" 'session_keys_exact=1'
    require_match "session record $sf" "$CMD_OUTPUT" 'session_ledger_absent=1'
  done
  if [ "$record_count" -lt 1 ]; then
    fail "no session records found under scratch state"
  fi
  pass "no second ledger: $record_count session records hold only contract fields with no effect/continuation ledger"

  # (b) no secrets in checkpoints, stores or receipts; checkpoint shape
  checkpoint_check "invariant crash checkpoint" "$WORK/evidence/show-crash.json"
  checkpoint_check "invariant doubt checkpoint" "$WORK/evidence/show-doubt.json"

  seed_count=$(secret_collect_seeds)
  ticket_count=$(secret_collect_tickets)
  token_count=$(secret_collect_tokens)
  log "evidence: secret_candidates seeds=$seed_count ticket_files=$ticket_count tokens=$token_count (ticket ids are identifiers and printed in receipts; excluded)"
  SCANDIR="$IDIR/scan"
  mkdir -p "$SCANDIR"
  : > "$SCANDIR/exclude.txt"
  : > "$SCANDIR/targets.txt"
  if [ -d "$WORK/secrets" ]; then find "$WORK/secrets" -type f >> "$SCANDIR/exclude.txt"; fi
  if [ -d "$WORK/xsh-cache" ]; then find "$WORK/xsh-cache" -type f >> "$SCANDIR/exclude.txt"; fi
  printf '%s\n' "$WORK/tickets.txt" >> "$SCANDIR/exclude.txt"
  if [ -f "$WORK/tickets.txt" ]; then
    while IFS='|' read -r ex_id ex_path; do
      [ -n "$ex_path" ] || continue
      printf '%s\n' "$ex_path" >> "$SCANDIR/exclude.txt"
    done < "$WORK/tickets.txt"
  fi
  find "$WORK" "$OUT" -type f \( -name 'client-state.json' -o -path '*/state/keys/*' \) 2>/dev/null >> "$SCANDIR/exclude.txt"
  store_count=0
  for scan_store in $(find "$WORK" -type f -name 'fleet.sqlite' 2>/dev/null | LC_ALL=C sort); do
    store_count=$((store_count + 1))
    scan_obs="$SCANDIR/observe-$store_count.jsonl"
    set +e
    timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
      "$XSH" "$XD/xd.xsh" observe "$scan_store" --jsonl > "$scan_obs" 2>&1
    scan_status=$?
    set -e
    if [ "$scan_status" -ne 0 ]; then
      fail "scan observe failed for $scan_store"
    fi
    for scan_task in $(grep -Eo '"task_id"[[:space:]]*:[[:space:]]*"[^"]*"' "$scan_obs" | sed -n 's/.*"\([^"]*\)"$/\1/p' | LC_ALL=C sort -u); do
      scan_show="$SCANDIR/show-$store_count-$scan_task.json"
      set +e
      timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
        "$XSH" "$XD/xd.xsh" show "$scan_store" "$scan_task" > "$scan_show" 2>&1
      scan_status=$?
      set -e
      if [ "$scan_status" -ne 0 ]; then
        fail "scan show failed for $scan_store $scan_task"
      fi
    done
  done
  find "$WORK" "$OUT" -type f 2>/dev/null | LC_ALL=C sort | grep -vxF -f "$SCANDIR/exclude.txt" > "$SCANDIR/targets.txt" || true
  target_count=$(grep -c . "$SCANDIR/targets.txt" || true)
  if [ "$store_count" -lt 1 ] || [ "$target_count" -lt 1 ]; then
    fail "secret scan found no stores or targets (stores=$store_count targets=$target_count)"
  fi
  scan_missing=""
  for scan_pattern in '/n4b/sessions/sess-[0-9a-f]*\.json$' '/report\.json$' '/host\.log$' '/n4b-invariants\.txt$' '/rollback-fleet\.sqlite$' '/admit-calls\.log$' '/custom-registry\.json$' '/observe-[0-9]*\.jsonl$'; do
    if ! grep -Eq "$scan_pattern" "$SCANDIR/targets.txt"; then
      scan_missing="$scan_missing $scan_pattern"
    fi
  done
  if [ -n "$scan_missing" ]; then
    fail "secret scan targets missing:$scan_missing"
  fi
  pass "secret scan covers session records, owner reports, host logs, receipts, wrapper log, limit registry, observe/show JSON and the rollback store copy"
  scanned_values=0
  for sec_file in $(find "$WORK/secrets" -type f 2>/dev/null | LC_ALL=C sort); do
    sec_value=$(cat "$sec_file")
    if [ -z "$sec_value" ]; then continue; fi
    sec_len=${#sec_value}
    if [ "$sec_len" -lt 12 ]; then continue; fi
    scanned_values=$((scanned_values + 1))
    while IFS= read -r scan_target; do
      [ -n "$scan_target" ] || continue
      if grep -aFq -e "$sec_value" "$scan_target" 2>/dev/null; then
        fail "secret leak: value from $(basename "$sec_file") found in $scan_target"
      fi
    done < "$SCANDIR/targets.txt"
  done
  log "evidence: secret_scan stores=$store_count targets=$target_count scanned_values=$scanned_values excluded_secret_sources=seeds,tickets,client-state tokens,xsh-cache"
  pass "no secrets in checkpoints, stores or receipts: $scanned_values seed/ticket/token values absent from $store_count store(s) and $target_count scanned files (observe/show JSON, sqlite/wal/shm, session records, reports, host logs, receipts, wrapper log, registries)"

  # (f) no xd edits and read-only tree digests
  XD_DIGEST_AFTER=$(xd_tree_digest)
  USR_DIGEST_AFTER=$(tree_digest "$USR")
  REPO_DIGEST_AFTER=$(tree_digest "$REPO")
  log "evidence: xd_tree_digest_before=$XD_DIGEST_BEFORE xd_tree_digest_after=$XD_DIGEST_AFTER"
  log "evidence: usr_tree_digest_before=$USR_DIGEST_BEFORE usr_tree_digest_after=$USR_DIGEST_AFTER"
  log "evidence: repo_tree_digest_before=$REPO_DIGEST_BEFORE repo_tree_digest_after=$REPO_DIGEST_AFTER"
  if [ "$XD_DIGEST_AFTER" != "$XD_DIGEST_BEFORE" ]; then
    fail "staged /xd tree digest changed ($XD_DIGEST_BEFORE -> $XD_DIGEST_AFTER)"
  fi
  if [ -e "$XD/.git" ]; then
    fail "staged /xd contains .git; expected a git archive checkout"
  fi
  pass "no xd edits: /xd tree digest identical before/after ($XD_DIGEST_AFTER) and staged tree has no .git"
  if [ "$USR_DIGEST_AFTER" != "$USR_DIGEST_BEFORE" ]; then
    fail "staged usr tree digest changed ($USR_DIGEST_BEFORE -> $USR_DIGEST_AFTER)"
  fi
  pass "staged usr tree digest identical before/after ($USR_DIGEST_AFTER)"
  if [ "$REPO_DIGEST_AFTER" != "$REPO_DIGEST_BEFORE" ]; then
    fail "mounted /xnet tree digest changed ($REPO_DIGEST_BEFORE -> $REPO_DIGEST_AFTER)"
  fi
  pass "mounted /xnet worktree digest identical before/after ($REPO_DIGEST_AFTER)"

  HOME_FP_AFTER=$(home_fingerprint)
  TMP_FP_AFTER=$(tmp_fingerprint)
  cache_files=$(find "$XDG_CACHE_HOME" -type f 2>/dev/null | wc -l | tr -d ' ')
  log "evidence: container_home_fingerprint_before=$HOME_FP_BEFORE container_home_fingerprint_after=$HOME_FP_AFTER"
  log "evidence: container_tmp_fingerprint_before=$TMP_FP_BEFORE container_tmp_fingerprint_after=$TMP_FP_AFTER"
  log "evidence: xsh_cache_home=$XDG_CACHE_HOME xsh_cache_files=$cache_files tmpdir=$TMPDIR"
  if [ "$HOME_FP_AFTER" != "$HOME_FP_BEFORE" ]; then
    fail "container HOME fingerprint changed ($HOME_FP_BEFORE -> $HOME_FP_AFTER)"
  fi
  if [ "$TMP_FP_AFTER" != "$TMP_FP_BEFORE" ]; then
    fail "container /tmp fingerprint changed ($TMP_FP_BEFORE -> $TMP_FP_AFTER)"
  fi
  pass "container HOME and /tmp fingerprints unchanged with XDG_CACHE_HOME and TMPDIR under scratch (no writes outside scratch state and /out)"
  log "evidence: writes confined to /run/n4b (state, xsh module cache, TMPDIR) and /out (receipts); /xnet,/xd,/usr-stage,/tools read-only"

  log "honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only"
  finalize_receipt
}

section_xd_session
section_invariants
log "inside.sh: receipts written under $OUT"
exit 0
