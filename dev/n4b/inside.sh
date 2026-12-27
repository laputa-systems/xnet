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
KEYTOOL="$WORK/bin/xnet-keytool"
AGENT_ADMIT="$USR/dotfiles/base/.local/bin/agent-admit"
ALL_OPS="1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"

missing=""
for rel in integrations/n4b/owner.xsh integrations/n4b/admit.xsh \
  integrations/n4b/host.xsh integrations/n4b/client.xsh \
  integrations/n4/pairing.xsh integrations/n4/stream.xsh integrations/n4/framing.xsh \
  integrations/n4/admission.xsh integrations/n4/continuation.xsh integrations/n4/session.xsh \
  integrations/n4/consumer.xsh dev/n4/synthetic/mkregistry.xsh dev/n4b/probe.xsh; do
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

mkdir -p "$OUT" "$WORK/bin" "$WORK/tmp" "$WORK/evidence" "$WORK/secrets" "$WORK/xdg" "$WORK/registry"
chmod 700 "$WORK" "$WORK/bin" "$WORK/tmp" "$WORK/evidence" "$WORK/secrets" "$WORK/xdg" "$WORK/registry"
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

XD_DIGEST_BEFORE=$(xd_tree_digest)
USR_DIGEST_BEFORE=$(tree_digest "$USR")
REPO_DIGEST_BEFORE=$(tree_digest "$REPO")
HOME_FP_BEFORE=$(home_fingerprint)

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
  chmod -R a+rX "$OUT" 2>/dev/null || true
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

expect_ok() {
  eo_label=$1
  eo_pattern=$2
  shift 2
  if [ "$#" -gt 0 ]; then
    run_logged "$@"
  fi
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$eo_label failed with status $CMD_STATUS"
  fi
  if ! printf '%s\n' "$CMD_OUTPUT" | grep -Eqi -- "$eo_pattern"; then
    fail "$eo_label missing expected output /$eo_pattern/"
  fi
  pass "$eo_label"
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
  run_logged "$XSH" "$CONSUMER" ticket-create --state "$ctprefix/state" \
    --registry "$ctprefix/registry.sqlite" --host-device svc --host-keytool "$KEYTOOL" \
    --host-seed-file "$ctprefix/state/keys/svc.ed_seed" --subject "$ctsubject" \
    --ops "$ctops" --out "$ctout"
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

client_call() {
  cprefix=$1
  cscenario=$2
  cdevice=$3
  cticket=$4
  cwork=$5
  shift 5
  mkdir -p "$cwork"
  chmod 700 "$cwork"
  run_logged "$XSH" "$CLIENT" --state "$cprefix/state" --registry "$cprefix/registry.sqlite" \
    --device "$cdevice" --seed-file "$cprefix/state/keys/$cdevice.ed_seed" --keytool "$KEYTOOL" \
    --host-addr "$HOST_ADDR" --ticket "$cticket" --scenario "$cscenario" --workdir "$cwork" "$@"
}

latest_session_file() {
  lsf_prefix=$1
  if [ ! -d "$lsf_prefix/host-state/n4b/sessions" ]; then
    return 0
  fi
  find "$lsf_prefix/host-state/n4b/sessions" -maxdepth 1 -type f -name '*.json' 2>/dev/null | LC_ALL=C sort | head -1
}

session_inspect() {
  si_label=$1
  si_prefix=$2
  si_file=$(latest_session_file "$si_prefix")
  [ -n "$si_file" ] || fail "$si_label: no session record under $si_prefix/host-state/n4b/sessions"
  [ "$(mode_of "$si_file")" = 600 ] || fail "$si_label: session record mode $(mode_of "$si_file"), expected 600"
  si_dir=$(dirname "$si_file")
  [ "$(mode_of "$si_dir")" = 700 ] || fail "$si_label: sessions dir mode $(mode_of "$si_dir"), expected 700"
  run_logged "$XSH" "$PROBE" session "$si_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$si_label: session record probe failed with status $CMD_STATUS"
  fi
  SESSION_PROBE=$CMD_OUTPUT
  require_match "$si_label session record" "$SESSION_PROBE" 'session_keys_exact=1'
  require_match "$si_label session record" "$SESSION_PROBE" 'session_ledger_absent=1'
  require_match "$si_label session record" "$SESSION_PROBE" 'session_expected_digest_len=64'
  SESSION_ID=$(printf '%s\n' "$SESSION_PROBE" | sed -n 's/^session_id=\([^ ]*\) .*/\1/p' | head -1)
  SESSION_PHASE=$(printf '%s\n' "$SESSION_PROBE" | sed -n 's/.* session_phase=\([^ ]*\).*/\1/p' | head -1)
  SESSION_MARKER_NAME=$(printf '%s\n' "$SESSION_PROBE" | sed -n 's/.* session_marker_name=\([^ ]*\).*/\1/p' | head -1)
  [ -n "$SESSION_ID" ] || fail "$si_label: could not parse session id"
  [ -n "$SESSION_PHASE" ] || fail "$si_label: could not parse session phase"
  [ -n "$SESSION_MARKER_NAME" ] || fail "$si_label: could not parse session marker name"
  pass "$si_label: session record 0600/dir 0700 exact contract keys, phase=$SESSION_PHASE, no ledger"
}

marker_count() {
  mc_prefix=$1
  if [ ! -d "$mc_prefix/host-state/n4b/host" ]; then
    printf '0\n'
    return 0
  fi
  find "$mc_prefix/host-state/n4b/host" -type f -path '*/markers/*' 2>/dev/null | wc -l | tr -d ' '
}

marker_check() {
  mk_label=$1
  mk_prefix=$2
  mk_expected_session=$3
  mk_expected_name=$4
  mk_count=$(marker_count "$mk_prefix")
  if [ "$mk_count" != "1" ]; then
    fail "$mk_label: marker count $mk_count, expected exactly 1"
  fi
  MARKER_PATH=$(find "$mk_prefix/host-state/n4b/host" -type f -path '*/markers/*' 2>/dev/null | head -1)
  [ -n "$MARKER_PATH" ] || fail "$mk_label: host-only marker file missing"
  mk_expected_path="$mk_prefix/host-state/n4b/host/$mk_expected_session/markers/$mk_expected_name"
  if [ "$MARKER_PATH" != "$mk_expected_path" ]; then
    fail "$mk_label: marker at $MARKER_PATH, expected $mk_expected_path"
  fi
  mk_dir=$(dirname "$MARKER_PATH")
  [ "$(mode_of "$mk_dir")" = 700 ] || fail "$mk_label: marker dir mode $(mode_of "$mk_dir"), expected 700"
  [ "$(mode_of "$MARKER_PATH")" = 600 ] || fail "$mk_label: marker file mode $(mode_of "$MARKER_PATH"), expected 600"
  mk_lines=$(wc -l < "$MARKER_PATH" | tr -d ' ')
  [ "$mk_lines" = 1 ] || fail "$mk_label: marker file has $mk_lines lines, expected 1"
  MARKER_CONTENT=$(cat "$MARKER_PATH")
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
  MARKER_SHA=$(sha256sum "$MARKER_PATH" | cut -d' ' -f1)
  log "evidence: marker path=$MARKER_PATH sha256=$MARKER_SHA content=$MARKER_CONTENT"
  pass "$mk_label: exactly one host-only marker $mk_expected_name mode 0600 in 0700 dir, content shape ok"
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

xd_observe_log() {
  xo_label=$1
  xo_prefix=$2
  xo_store=$(store_path "$xo_prefix")
  run_logged timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
    "$XSH" "$XD/xd.xsh" observe "$xo_store" --jsonl
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$xo_label: xd.xsh observe failed with status $CMD_STATUS"
  fi
  XO_OUTPUT=$CMD_OUTPUT
  xo_lines=$(printf '%s\n' "$XO_OUTPUT" | grep -c . || true)
  if [ "$xo_lines" -le 0 ]; then
    fail "$xo_label: xd.xsh observe returned no lines"
  fi
  return 0
}

observe_assert_done() {
  oad_label=$1
  oad_text=$2
  require_match "$oad_label observe" "$oad_text" '"task_id"[[:space:]]*:[[:space:]]*"session-task"'
  require_match "$oad_label observe" "$oad_text" '"kind"[[:space:]]*:[[:space:]]*"xnet\.session"'
  require_match "$oad_label observe" "$oad_text" '"phase"[[:space:]]*:[[:space:]]*"done"'
  require_match "$oad_label observe" "$oad_text" '"verdict"[[:space:]]*:[[:space:]]*"completed"'
  require_match "$oad_label observe" "$oad_text" '"operation"[[:space:]]*:[[:space:]]*"session\.script"'
  require_match "$oad_label observe" "$oad_text" '"state"[[:space:]]*:[[:space:]]*"applied"'
}

checkpoint_check() {
  ccp_label=$1
  ccp_file=$2
  run_logged "$XSH" "$PROBE" checkpoint "$ccp_file"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "$ccp_label: checkpoint probe failed with status $CMD_STATUS"
  fi
  ccp_out=$CMD_OUTPUT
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
  require_match "$ccp_label checkpoint" "$ccp_out" 'checkpoint_fields_lengths=session_id:[1-9][0-9]*,marker_name:[1-9][0-9]*,expected_digest:64,stage:7,operation:14'
  require_match "$ccp_label checkpoint" "$ccp_out" 'checkpoint_stage=perform checkpoint_operation=session\.script'
  pass "$ccp_label: checkpoint plain JSON ${ccp_bytes}B < 65536B with keys $ccp_keys (ids/digests/state-machine only)"
}

section_xd_session() {
  begin_receipt n4b-xd-session.txt "N4-B isolated XD session" N4-F-UNIT-003

  SDIR="$WORK/xd-session"
  mkdir -p "$SDIR/work"
  chmod 700 "$SDIR" "$SDIR/work"
  pass "keytool built and smoke-checked under pinned image (sha256=$KEYTOOL_SHA)"

  PREFIX="$SDIR/normal"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 0
  create_ticket "$PREFIX" "ticket-create alpha for normal attach" alpha "$PREFIX/t-alpha.bin"
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/attach"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client attach (normal) failed with status $CMD_STATUS"
  fi
  pass "client attach (pair+attach) exited 0"
  require_match "normal attach report facts" "$CMD_OUTPUT" 'marker_count["=: ]+1'
  require_match "normal attach report facts" "$CMD_OUTPUT" 'status["=: ]+(done|idle)'
  require_match "normal attach report facts" "$CMD_OUTPUT" '(generation|submitted)'
  pass "client attach printed owner report facts (generation/submitted/status/marker_count=1)"
  session_inspect "normal attach session" "$PREFIX"
  case "$SESSION_PHASE" in
    [Dd]one) ;;
    *) fail "normal attach session phase $SESSION_PHASE, expected Done" ;;
  esac
  pass "normal attach session record phase is Done"
  marker_check "normal attach marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  store_perms_check "normal attach store" "$PREFIX"
  xd_observe_log "normal attach" "$PREFIX"
  observe_assert_done "normal attach" "$XO_OUTPUT"
  pass "xd.xsh observe --jsonl shows session-task done/completed with session.script applied"

  client_call "$PREFIX" list alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/list"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client list (SessionList) failed with status $CMD_STATUS"
  fi
  pass "client list (SessionList) exited 0"
  client_call "$PREFIX" ping alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/ping"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "client ping failed with status $CMD_STATUS"
  fi
  pass "client ping exited 0"
  host_stop "$PREFIX"

  PREFIX="$SDIR/crash"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 1
  create_ticket "$PREFIX" "ticket-create alpha for crash-once" alpha "$PREFIX/t-alpha.bin"
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/crash-attach"
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "crash-once attach unexpectedly succeeded"
  fi
  require_match "crash-once attach" "$CMD_OUTPUT" 'owner crashed \(70\)'
  require_match "crash-once attach" "$CMD_OUTPUT" '(Error 11|error 11|code 11|code=11|code: 11)'
  pass "crash-once attach failed with Error 11 and owner crashed (70)"
  session_inspect "crash-once session" "$PREFIX"
  marker_check "crash-once marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  CRASH_MARKER_SHA=$MARKER_SHA
  CRASH_MARKER_PATH=$MARKER_PATH
  CRASH_MARKER_CONTENT=$MARKER_CONTENT
  if ! xd_show_file "$PREFIX" session-task "$WORK/evidence/show-crash.json"; then
    cat "$WORK/evidence/show-crash.json" >> "$RECEIPT"
    fail "crash-once xd.xsh show session-task failed"
  fi
  checkpoint_check "crash-once" "$WORK/evidence/show-crash.json"
  pass "crash-once store holds the perform checkpoint before reconcile"

  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/reattach"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "re-attach after crash failed with status $CMD_STATUS"
  fi
  pass "re-attach (new owner) completed reconciliation"
  session_inspect "reconcile session" "$PREFIX"
  case "$SESSION_PHASE" in
    [Dd]one) ;;
    *) fail "reconcile session phase $SESSION_PHASE, expected Done" ;;
  esac
  pass "reconciled session record phase is Done"
  marker_check "reconcile marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$CRASH_MARKER_SHA" ]; then
    fail "reconcile rewrote the marker (sha $CRASH_MARKER_SHA -> $MARKER_SHA)"
  fi
  if [ "$MARKER_CONTENT" != "$CRASH_MARKER_CONTENT" ]; then
    fail "reconcile changed marker content"
  fi
  pass "reconcile kept marker count exactly 1 and marker content unchanged (no blind replay)"
  xd_observe_log "reconcile" "$PREFIX"
  observe_assert_done "reconcile" "$XO_OUTPUT"
  pass "reconcile observe shows session-task done/completed and session.script applied"
  host_stop "$PREFIX"

  PREFIX="$SDIR/doubt"
  setup_registry "$PREFIX"
  host_start "$PREFIX" 1
  create_ticket "$PREFIX" "ticket-create alpha for doubt tamper" alpha "$PREFIX/t-alpha.bin"
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/doubt-crash"
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "doubt crash-once attach unexpectedly succeeded"
  fi
  require_match "doubt crash-once attach" "$CMD_OUTPUT" 'owner crashed \(70\)'
  pass "doubt scenario crash-once first attach failed with owner crashed (70)"
  session_inspect "doubt crash session" "$PREFIX"
  marker_check "doubt crash marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  DOUBT_MARKER_PATH=$MARKER_PATH
  printf 'tampered-marker|wrong|content\n' > "$DOUBT_MARKER_PATH"
  chmod 600 "$DOUBT_MARKER_PATH"
  TAMPER_SHA=$(sha256sum "$DOUBT_MARKER_PATH" | cut -d' ' -f1)
  TAMPER_CONTENT=$(cat "$DOUBT_MARKER_PATH")
  log "evidence: tampered_marker path=$DOUBT_MARKER_PATH sha256=$TAMPER_SHA content=$TAMPER_CONTENT"
  pass "operator tampered the host-only marker content before re-attach (sha256=$TAMPER_SHA)"

  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/doubt-attach"
  log "evidence: doubt_attach_exit=$CMD_STATUS"
  if ! xd_show_file "$PREFIX" session-task "$WORK/evidence/show-doubt.json"; then
    cat "$WORK/evidence/show-doubt.json" >> "$RECEIPT"
    fail "doubt xd.xsh show session-task failed"
  fi
  checkpoint_check "doubt" "$WORK/evidence/show-doubt.json"
  run_logged "$XSH" "$PROBE" checkpoint "$WORK/evidence/show-doubt.json"
  require_match "doubt checkpoint state" "$CMD_OUTPUT" 'effect_states=unknown'
  pass "doubt re-attach left the effect unknown and the task not done"
  xd_observe_log "doubt" "$PREFIX"
  if printf '%s\n' "$XO_OUTPUT" | grep -Eqi '"phase"[[:space:]]*:[[:space:]]*"done"'; then
    fail "doubt observe shows task done before resolve"
  fi
  require_match "doubt observe" "$XO_OUTPUT" '"phase"[[:space:]]*:[[:space:]]*"performing"'
  require_match "doubt observe" "$XO_OUTPUT" '"state"[[:space:]]*:[[:space:]]*"unknown"'
  pass "doubt observe shows task performing (not done) with effect state unknown"

  run_logged timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
    "$XSH" "$XD/xd.xsh" unresolved "$(store_path "$PREFIX")"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "xd.xsh unresolved failed with status $CMD_STATUS"
  fi
  require_match "xd.xsh unresolved" "$CMD_OUTPUT" '"task"[[:space:]]*:[[:space:]]*"session-task"'
  require_match "xd.xsh unresolved" "$CMD_OUTPUT" '"number"[[:space:]]*:[[:space:]]*1'
  require_match "xd.xsh unresolved" "$CMD_OUTPUT" '"state"[[:space:]]*:[[:space:]]*"unknown"'
  pass "xd.xsh unresolved lists effect session-task#1 while the task is not done"

  run_logged timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
    "$XSH" "$XD/xd.xsh" resolve "$(store_path "$PREFIX")" session-task 1 applied '{"resolved":"by-operator"}'
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "xd.xsh resolve failed with status $CMD_STATUS"
  fi
  pass "xd.xsh resolve settled session-task#1 applied with operator note"
  run_logged timeout 60 env XSH_MODULE_PATH="$XD" XDG_STATE_HOME="$WORK/xdg" \
    "$XSH" "$XD/xd.xsh" unresolved "$(store_path "$PREFIX")"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "xd.xsh unresolved after resolve failed with status $CMD_STATUS"
  fi
  if [ -n "$(printf '%s' "$CMD_OUTPUT" | tr -d '[:space:]')" ]; then
    fail "xd.xsh unresolved is not empty after resolve"
  fi
  pass "xd.xsh unresolved is empty after resolve"

  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/doubt-resolved"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "post-resolve attach failed with status $CMD_STATUS"
  fi
  pass "new owner attach after resolve completed the task"
  session_inspect "resolved session" "$PREFIX"
  case "$SESSION_PHASE" in
    [Dd]one) ;;
    *) fail "resolved session phase $SESSION_PHASE, expected Done" ;;
  esac
  pass "resolved session record phase is Done"
  marker_check "resolved marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  if [ "$MARKER_SHA" != "$TAMPER_SHA" ]; then
    fail "resolved owner rewrote the tampered marker (sha $TAMPER_SHA -> $MARKER_SHA)"
  fi
  if [ "$MARKER_CONTENT" != "$TAMPER_CONTENT" ]; then
    fail "resolved owner changed the tampered marker content"
  fi
  pass "marker content stayed the tampered bytes after resolve and completion (no rewrite, no blind repeat)"
  xd_observe_log "resolved" "$PREFIX"
  observe_assert_done "resolved" "$XO_OUTPUT"
  pass "resolved observe shows session-task done/completed and effect applied"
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
      st_index=$((st_index + 1))
      printf '%s' "$st_id" > "$WORK/secrets/ticket-id-$st_index.txt"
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

section_invariants() {
  begin_receipt n4b-invariants.txt "N4-B invariants and negatives" N4-F-NEG-002
  IDIR="$WORK/invariants"
  mkdir -p "$IDIR"
  chmod 700 "$IDIR"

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

  # (c) admission refusal 78 via real usr script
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
  N4B_HOST_ADMIT_REGISTRY="$reg76"
  host_start "$PREFIX" 0
  N4B_HOST_ADMIT_REGISTRY=""
  create_ticket "$PREFIX" "ticket-create alpha for admission-78 host" alpha "$PREFIX/t-alpha.bin"
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/adm78"
  if [ "$CMD_STATUS" -eq 0 ]; then
    fail "attach succeeded despite admission refusal 78"
  fi
  require_match "host admission 78" "$CMD_OUTPUT" 'admission refused: 78'
  require_match "host admission 78" "$CMD_OUTPUT" '(Error 9|error 9|code 9|code=9|code: 9)'
  pass "host SessionAttach returns Error 9 admission refused: 78"
  session_inspect "admission-78 session" "$PREFIX"
  case "$SESSION_PHASE" in
    [Rr]eady) ;;
    *) fail "session phase $SESSION_PHASE after admission refusal, expected Ready" ;;
  esac
  pass "session stays Ready after admission refusal 78 (phase=$SESSION_PHASE)"
  adm_markers=$(marker_count "$PREFIX")
  if [ "$adm_markers" != 0 ]; then
    fail "admission refusal 78 created $adm_markers marker file(s)"
  fi
  pass "admission refusal 78 created no marker"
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
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/admit-wrapper"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "attach through admit wrapper failed with status $CMD_STATUS"
  fi
  pass "attach through the admit-script wrapper exited 0"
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
    *" -- "*) ;;
    *) fail "admit wrapper argv missing -- command separator" ;;
  esac
  pass "host invoked the real usr agent-admit through the admit-script wrapper (logged args=$match_line)"
  session_inspect "admit-wrapper session" "$PREFIX"
  case "$SESSION_PHASE" in
    [Dd]one) ;;
    *) fail "admit-wrapper session phase $SESSION_PHASE, expected Done" ;;
  esac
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
  client_call "$PREFIX" attach alpha "$PREFIX/t-alpha.bin" "$PREFIX/work/rollback"
  if [ "$CMD_STATUS" -ne 0 ]; then
    fail "rollback attach failed with status $CMD_STATUS"
  fi
  store_perms_check "rollback store" "$PREFIX"
  session_inspect "rollback session" "$PREFIX"
  marker_check "rollback marker" "$PREFIX" "$SESSION_ID" "$SESSION_MARKER_NAME"
  host_stop "$PREFIX"
  rb_store=$(store_path "$PREFIX")
  [ -f "$rb_store" ] || fail "rollback store missing before rollback at $rb_store"
  pass "rollback fixture holds its scratch XD store under the state dir before rollback"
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
  pass "rollback removed the scratch XD store and marker dirs under the state dir; no XD store remains outside scratch"

  # (g) read-only mounts and consumer fingerprint inside the container
  for mount_path in /xnet /xd /usr-stage; do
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

  # (b) no secrets in checkpoints or stores; checkpoint shape
  checkpoint_check "invariant crash checkpoint" "$WORK/evidence/show-crash.json"
  checkpoint_check "invariant doubt checkpoint" "$WORK/evidence/show-doubt.json"

  seed_count=$(secret_collect_seeds)
  ticket_count=$(secret_collect_tickets)
  token_count=$(secret_collect_tokens)
  log "evidence: secret_candidates seeds=$seed_count ticket_files_or_ids=$ticket_count tokens=$token_count"
  SCANDIR="$IDIR/scan"
  mkdir -p "$SCANDIR"
  : > "$SCANDIR/targets.txt"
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
    printf '%s\n' "$scan_obs" >> "$SCANDIR/targets.txt"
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
      printf '%s\n' "$scan_show" >> "$SCANDIR/targets.txt"
    done
    for scan_raw in "$scan_store" "$scan_store-wal" "$scan_store-shm"; do
      if [ -f "$scan_raw" ]; then
        printf '%s\n' "$scan_raw" >> "$SCANDIR/targets.txt"
      fi
    done
  done
  for scan_ev in "$WORK/evidence/show-crash.json" "$WORK/evidence/show-doubt.json"; do
    if [ -f "$scan_ev" ]; then
      printf '%s\n' "$scan_ev" >> "$SCANDIR/targets.txt"
    fi
  done
  target_count=$(grep -c . "$SCANDIR/targets.txt" || true)
  if [ "$store_count" -lt 1 ] || [ "$target_count" -lt 1 ]; then
    fail "secret scan found no stores or targets (stores=$store_count targets=$target_count)"
  fi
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
  pass "no secrets in checkpoints or stores: $scanned_values ticket/seed/token values absent from $store_count store(s), observe/show JSON and sqlite bytes ($target_count targets)"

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
  log "evidence: container_home_fingerprint_before=$HOME_FP_BEFORE container_home_fingerprint_after=$HOME_FP_AFTER"
  if [ "$HOME_FP_AFTER" != "$HOME_FP_BEFORE" ]; then
    fail "container HOME fingerprint changed ($HOME_FP_BEFORE -> $HOME_FP_AFTER)"
  fi
  pass "container HOME fingerprint unchanged (no writes outside scratch state and /out)"
  log "evidence: writes confined to /run/n4b (state/scratch) and /out (receipts); /xnet,/xd,/usr-stage read-only"

  log "honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only"
  finalize_receipt
}

section_xd_session
section_invariants
log "inside.sh: receipts written under $OUT"
exit 0
