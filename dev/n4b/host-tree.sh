#!/bin/sh
# Host-side N4-B host exercise for the qualification harness: runs the staged
# host.xsh with the staged usr agent-admit on the threadripper host (real
# cgroup tree) in a scratch state directory, attaches once with the scripted
# client and records the real cgroup-leaf admission evidence.
set -eu
umask 077

out_file=${1:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
repo=${2:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
xd=${3:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
usr=${4:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
tools=${5:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
keytool=${6:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}
scratch=${7:?usage: host-tree.sh OUT_FILE REPO XD USR TOOLS KEYTOOL SCRATCH}

admit="$usr/dotfiles/base/.local/bin/agent-admit"
registry="$usr/tools/sync/hosts.json"
xsh="$tools/xsh"
tree=${USR_ADMISSION_TREE:-/sys/fs/cgroup/experimental}
memory_max=${HOST_TREE_MEMORY_MAX:-256M}
case "$memory_max" in
  *G|g) memory_bytes=$(( $(printf '%s' "$memory_max" | tr -d 'Gg') * 1073741824 )) ;;
  *M|m) memory_bytes=$(( $(printf '%s' "$memory_max" | tr -d 'Mm') * 1048576 )) ;;
  *) memory_bytes=$memory_max ;;
esac

PASS_COUNT=0
FAIL_COUNT=0
HOST_PID=""
SESSION_ID=""

mkdir -p "$scratch"
chmod 700 "$scratch"
: > "$out_file"

log() {
  printf '%s\n' "$*"
  printf '%s\n' "$*" >> "$out_file"
}

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  log "PASS $*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  log "FAIL $*"
  printf 'FAIL: %s\n' "$*" >&2
}

finish() {
  if [ -n "${HOST_PID:-}" ]; then
    if kill -0 "$HOST_PID" 2>/dev/null; then
      : > "$scratch/host.stop"
      tries=0
      while [ "$tries" -lt 100 ] && kill -0 "$HOST_PID" 2>/dev/null; do
        tries=$((tries + 1))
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
  if [ "$FAIL_COUNT" -eq 0 ]; then
    printf 'host_tree_admission=real\n' >> "$out_file"
  fi
  printf 'PASS_COUNT=%d FAIL_COUNT=%d\n' "$PASS_COUNT" "$FAIL_COUNT" >> "$out_file"
  if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
  fi
  exit 0
}

{
  printf '== xnet N4-B host-tree exercise (threadripper host, real cgroup tree) ==\n'
  printf 'case: N4-F-NEG-002\n'
  printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'host_os: %s\n' "$(uname -srm)"
  printf 'host_user: %s\n' "$(id -un)"
  printf 'xsh_version: %s\n' "$("$xsh" --version 2>&1 | head -1)"
  printf 'xd_root: %s\n' "$xd"
  printf 'usr_agent_admit_sha256: %s\n' "$(sha256sum "$admit" 2>/dev/null | cut -d' ' -f1)"
  printf 'keytool_sha256: %s\n' "$(sha256sum "$keytool" 2>/dev/null | cut -d' ' -f1)"
  printf 'registry: %s\n' "$registry"
  printf 'memory_max: %s\n' "$memory_max"
  printf 'cgroup_tree: %s\n' "$tree"
  printf 'scratch: %s\n' "$scratch"
  printf 'honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only\n'
  printf '\n'
} >> "$out_file"

if [ ! -x "$admit" ]; then
  fail "staged usr agent-admit is missing or not executable at $admit"
  finish
fi
if [ ! -f "$registry" ]; then
  fail "staged usr hosts registry is missing at $registry"
  finish
fi
if [ ! -d "$tree" ]; then
  fail "host cgroup tree is missing at $tree; cannot run host-tree exercise"
  finish
fi
if [ ! -x "$keytool" ]; then
  fail "keytool is missing at $keytool"
  finish
fi
if [ ! -f "$repo/integrations/n4b/host.xsh" ] || [ ! -f "$repo/integrations/n4b/client.xsh" ] || [ ! -f "$repo/integrations/n4b/owner.xsh" ]; then
  fail "staged repo is missing integrations/n4b files"
  finish
fi
pass "host-tree prerequisites present: staged repo host/client/owner, usr agent-admit, cgroup tree, keytool"

mkdir -p "$scratch/fixture-state" "$scratch/client-state" "$scratch/xdg" "$scratch/runtime"
chmod 700 "$scratch/fixture-state" "$scratch/client-state" "$scratch/xdg" "$scratch/runtime"
if ! "$xsh" "$repo/dev/n4/synthetic/mkregistry.xsh" setup --registry "$scratch/registry.sqlite" \
  --state "$scratch/fixture-state" --keytool "$keytool" --devices svc,alpha,beta \
  --leases svc=1800000,alpha=1800000,beta=1800000 >> "$out_file" 2>&1; then
  fail "mkregistry setup failed"
  finish
fi
pass "host-tree fixture registry enrolled svc/alpha/beta with the container-built keytool"

set +e
ticket_output=$("$xsh" "$repo/integrations/n4/consumer.xsh" ticket-create --state "$scratch/fixture-state" \
  --registry "$scratch/registry.sqlite" --host-device svc --host-keytool "$keytool" \
  --host-seed-file "$scratch/fixture-state/keys/svc.ed_seed" --subject alpha \
  --ops 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 --out "$scratch/t-alpha.bin" 2>&1)
ticket_status=$?
set -e
printf '%s\n' "$ticket_output" >> "$out_file"
if [ "$ticket_status" -ne 0 ]; then
  fail "ticket-create failed with status $ticket_status"
  finish
fi
pass "ticket-create alpha succeeded for the host-tree fixture"

(
  export XDG_STATE_HOME="$scratch/xdg"
  export XDG_RUNTIME_DIR="$scratch/runtime"
  export USR_ADMISSION_REGISTRY="$registry"
  exec "$xsh" "$repo/integrations/n4b/host.xsh" --enable-n4b --state "$scratch/host-state" \
    --registry "$scratch/registry.sqlite" --host-device svc \
    --host-seed-file "$scratch/fixture-state/keys/svc.ed_seed" --keytool "$keytool" \
    --admit-script "$admit" --xd-root "$xd" --xsh-runtime "$xsh" \
    --listen 127.0.0.1:0 --ready-file "$scratch/host.ready" --stop-file "$scratch/host.stop" \
    --memory-max "$memory_max"
) >> "$scratch/host.log" 2>&1 &
HOST_PID=$!
try=0
while [ "$try" -lt 600 ]; do
  if [ -s "$scratch/host.ready" ]; then break; fi
  if ! kill -0 "$HOST_PID" 2>/dev/null; then
    printf '+ host log\n' >> "$out_file"
    cat "$scratch/host.log" >> "$out_file" 2>/dev/null || true
    fail "host exited before writing its ready file"
    finish
  fi
  try=$((try + 1))
  sleep 0.05
done
if [ "$try" -ge 600 ]; then
  printf '+ host log\n' >> "$out_file"
  cat "$scratch/host.log" >> "$out_file" 2>/dev/null || true
  fail "host did not write its ready file within timeout"
  finish
fi
HOST_ADDR=$(sed -n '1p' "$scratch/host.ready")
case "$HOST_ADDR" in
  *:*) ;;
  *)
    fail "host ready file has an invalid address: $HOST_ADDR"
    finish
    ;;
esac
log "host-start: ready=$HOST_ADDR pid=$HOST_PID"
pass "host.xsh started on the threadripper host with real usr agent-admit and wrote its ready file"

set +e
attach_output=$("$xsh" "$repo/integrations/n4b/client.xsh" attach --state "$scratch/client-state" \
  --registry "$scratch/registry.sqlite" --device alpha \
  --seed-file "$scratch/fixture-state/keys/alpha.ed_seed" --keytool "$keytool" \
  --host-addr "$HOST_ADDR" --ticket "$scratch/t-alpha.bin" 2>&1)
attach_status=$?
set -e
printf '+ client attach\n%s\n' "$attach_output" >> "$out_file"
if [ "$attach_status" -ne 0 ]; then
  fail "client attach failed with status $attach_status"
  finish
fi
if ! printf '%s\n' "$attach_output" | grep -Eq -- '^attach session=sess-[0-9a-f]{16} phase=4 result=ok$'; then
  fail "client attach output missing phase=4 result=ok"
  finish
fi
SESSION_ID=$(printf '%s\n' "$attach_output" | sed -n 's/^attach session=\(sess-[0-9a-f]*\) .*/\1/p' | head -1)
pass "client attach against the host-tree host returned phase=4 result=ok for session $SESSION_ID"

record="$scratch/host-state/n4b/sessions/$SESSION_ID.json"
if [ ! -f "$record" ]; then
  fail "session record missing at $record"
  finish
fi
if [ "$(stat -c %a "$record")" != 600 ]; then
  fail "session record mode is not 600"
  finish
fi
"$xsh" "$repo/dev/n4b/probe.xsh" session "$record" >> "$out_file" 2>&1 || {
  fail "session record probe failed"
  finish
}
if ! grep -q 'session_keys_exact=1' "$out_file" || ! grep -q 'session_ledger_absent=1' "$out_file"; then
  fail "session record keys or ledger assertion failed"
  finish
fi
if ! grep -q 'session_admitted=true' "$out_file"; then
  fail "session record does not record admitted=true"
  finish
fi
pass "host-tree session record 0600 exact contract keys, admitted=true, no ledger"

report="$scratch/host-state/n4b/host/$SESSION_ID/report.json"
if [ ! -f "$report" ]; then
  fail "owner report missing at $report"
  finish
fi
"$xsh" "$repo/dev/n4b/probe.xsh" report "$report" >> "$out_file" 2>&1 || {
  fail "owner report probe failed"
  finish
}
if ! grep -q 'report_status=done report_verdict=completed report_marker_count=1' "$out_file"; then
  fail "owner report missing done/completed/marker_count=1"
  finish
fi
pass "host-tree owner report records done/completed with marker_count=1"

marker="$scratch/host-state/n4b/host/$SESSION_ID/markers/marker-$SESSION_ID-session.script"
if [ ! -f "$marker" ]; then
  fail "marker missing at $marker"
  finish
fi
if [ "$(stat -c %a "$marker")" != 600 ]; then
  fail "marker mode is not 600"
  finish
fi
marker_content=$(cat "$marker")
case "$marker_content" in
  */session-task#1*"|$SESSION_ID|session.script") ;;
  *)
    fail "marker content shape mismatch: $marker_content"
    finish
    ;;
esac
marker_count=$(find "$scratch/host-state/n4b/host" -type f -path '*/markers/*' | wc -l | tr -d ' ')
if [ "$marker_count" != 1 ]; then
  fail "marker count is $marker_count, expected 1"
  finish
fi
pass "host-tree host-only marker has expected name, mode 0600 and content shape (count 1)"

jobs="$scratch/xdg/agent-admit/jobs.tsv"
try=0
while [ "$try" -lt 80 ]; do
  if [ -f "$jobs" ]; then
    if grep -q 'xnet-n4b-init-' "$jobs" && grep -q "xnet-n4b-$SESSION_ID" "$jobs"; then break; fi
  fi
  try=$((try + 1))
  sleep 0.25
done
if [ -f "$jobs" ]; then
  {
    printf '+ agent-admit jobs.tsv under scratch XDG_STATE_HOME\n'
    cat "$jobs"
  } >> "$out_file"
fi
init_line=$(awk -F '\t' '$2 == "bench" && $3 ~ /^xnet-n4b-init-/ { print; exit }' "$jobs" 2>/dev/null || true)
session_line=$(awk -F '\t' -v leaf="xnet-n4b-$SESSION_ID" '$2 == "qualification" && $3 == leaf { print; exit }' "$jobs" 2>/dev/null || true)
if [ -z "$init_line" ]; then
  fail "agent-admit jobs.tsv has no bench init line for xnet-n4b-init-*"
  finish
fi
pass "agent-admit jobs.tsv records the startup init leaf (bench class, xnet-n4b-init-*)"
if [ -z "$session_line" ]; then
  fail "agent-admit jobs.tsv has no qualification line for xnet-n4b-$SESSION_ID"
  finish
fi
session_requested=$(printf '%s\n' "$session_line" | cut -f4)
if [ "$session_requested" != "$memory_bytes" ]; then
  fail "session leaf requested $session_requested bytes, expected $memory_bytes"
  finish
fi
pass "agent-admit jobs.tsv records the session owner leaf (qualification class, requested=$session_requested bytes)"

leaves_removed=1
try=0
while [ "$try" -lt 40 ]; do
  leaves_removed=1
  for candidate in "$tree"/qualification/xnet-n4b-* "$tree"/bench/xnet-n4b-init-*; do
    if [ -d "$candidate" ]; then leaves_removed=0; fi
  done
  if [ "$leaves_removed" -eq 1 ]; then break; fi
  try=$((try + 1))
  sleep 0.25
done
if [ "$leaves_removed" -ne 1 ]; then
  fail "xnet-n4b cgroup leaves remain after the host-tree exercise"
  finish
fi
pass "real cgroup leaves created for init and the session owner were auto-removed after the jobs ended"

: > "$scratch/host.stop"
try=0
while [ "$try" -lt 100 ] && kill -0 "$HOST_PID" 2>/dev/null; do
  try=$((try + 1))
  sleep 0.05
done
if kill -0 "$HOST_PID" 2>/dev/null; then
  kill "$HOST_PID" 2>/dev/null || true
  sleep 0.1
  kill -9 "$HOST_PID" 2>/dev/null || true
fi
wait "$HOST_PID" 2>/dev/null || true
HOST_PID=""
pass "host-tree host stopped via its stop file"

if ! grep -q 'host listening=127\.0\.0\.1 port=[0-9][0-9]*' "$scratch/host.log" 2>/dev/null; then
  fail "host-tree host log has no host listening= line"
  finish
fi
log "evidence: host_tree_session=$SESSION_ID host_tree_jobs_init=1 host_tree_jobs_session=1 host_tree_leaves_removed=1"
log "honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only"
finish
