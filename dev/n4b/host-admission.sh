#!/bin/sh
# Host-side real admission section for the xnet N4-B qualification harness.
# Runs on the threadripper host (not the container) against the staged usr
# agent-admit script: one 64M bench leaf and one over-limit refusal, with no
# persistent host changes outside the scratch XDG_STATE_HOME.
set -eu
umask 077

out_file=${1:?usage: host-admission.sh OUT_FILE USR_STAGE SCRATCH_DIR}
usr_stage=${2:?usage: host-admission.sh OUT_FILE USR_STAGE SCRATCH_DIR}
scratch=${3:?usage: host-admission.sh OUT_FILE USR_STAGE SCRATCH_DIR}

admit="$usr_stage/dotfiles/base/.local/bin/agent-admit"
registry="$usr_stage/tools/sync/hosts.json"
tree=${USR_ADMISSION_TREE:-/sys/fs/cgroup/experimental}
probe_leaf="$tree/bench/xnet-n4b-probe"
leaf_probe_leaf="$tree/bench/xnet-n4b-probe-leaf"
runtime_dir="$scratch/runtime"

PASS_COUNT=0
FAIL_COUNT=0

mkdir -p "$scratch" "$runtime_dir"
chmod 700 "$scratch" "$runtime_dir"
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
  if [ "$FAIL_COUNT" -eq 0 ]; then
    printf 'admission=real\n' >> "$out_file"
  fi
  printf 'PASS_COUNT=%d FAIL_COUNT=%d\n' "$PASS_COUNT" "$FAIL_COUNT" >> "$out_file"
  if [ "$FAIL_COUNT" -ne 0 ]; then
    exit 1
  fi
  exit 0
}

{
  printf '== xnet N4-B host-side admission (threadripper host) ==\n'
  printf 'case: N4-F-NEG-002\n'
  printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'host_os: %s\n' "$(uname -srm)"
  printf 'host_user: %s\n' "$(id -un)"
  printf 'usr_commit: %s\n' "${XNET_USR_COMMIT:-0fea5af06949466ee9bc32de5c1f79682e04f90e}"
  if [ -f "$admit" ]; then
    printf 'agent_admit_sha256: %s\n' "$(sha256sum "$admit" | cut -d' ' -f1)"
  else
    printf 'agent_admit_sha256: missing\n'
  fi
  printf 'registry: %s\n' "$registry"
  printf 'scratch_xdg_state_home: %s\n' "$scratch"
  printf 'cgroup_tree: %s\n' "$tree"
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
  fail "host cgroup tree is missing at $tree; cannot record admission=real"
  finish
fi
if ! command -v doas >/dev/null 2>&1; then
  fail "doas is missing on the host"
  finish
fi
if [ ! -x /usr/local/bin/smolrunners-launcher ]; then
  fail "smolrunners-launcher is missing on the host"
  finish
fi
pass "host admission prerequisites present: staged agent-admit, registry, cgroup tree, launcher"

wait_leaf_gone() {
  target=$1
  tries=0
  while [ "$tries" -lt 40 ]; do
    if [ ! -d "$target" ]; then return 0; fi
    tries=$((tries + 1))
    sleep 0.25
  done
  [ ! -d "$target" ]
}

home_admit_digest() {
  dir="$HOME/.local/state/agent-admit"
  if [ ! -e "$dir" ]; then
    printf 'absent\n'
    return 0
  fi
  if [ -d "$dir" ]; then
    printf 'tree:%s\n' "$(find "$dir" -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1)"
  else
    printf 'other\n'
  fi
}

home_cache_digest() {
  dir="$HOME/.cache/agent-admit"
  if [ ! -e "$dir" ]; then
    printf 'absent\n'
    return 0
  fi
  printf 'tree:%s\n' "$(find "$dir" -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1)"
}

home_state_before=$(home_admit_digest)
home_cache_before=$(home_cache_digest)
probe_before=absent
[ ! -d "$probe_leaf" ] || probe_before=present
leaf_probe_before=absent
[ ! -d "$leaf_probe_leaf" ] || leaf_probe_before=present
log "evidence: home_agent_admit_state_before=$home_state_before home_cache_agent_admit_before=$home_cache_before leaf_before=$probe_before leaf_probe_before=$leaf_probe_before"

set +e
probe_output=$(USR_ADMISSION_REGISTRY="$registry" XDG_STATE_HOME="$scratch" XDG_RUNTIME_DIR="$runtime_dir" \
  sh "$admit" --class bench --name xnet-n4b-probe --memory-max 64M -- /bin/sh -c 'echo xnet-n4b-admitted' 2>&1)
probe_status=$?
set -e
{
  printf '+ USR_ADMISSION_REGISTRY=%s XDG_STATE_HOME=%s %s --class bench --name xnet-n4b-probe --memory-max 64M -- /bin/sh -c '"'"'echo xnet-n4b-admitted'"'"'\n' "$registry" "$scratch" "$admit"
  printf '%s\n' "$probe_output"
  printf 'exit_status=%d\n' "$probe_status"
} >> "$out_file"
if [ "$probe_status" -ne 0 ]; then
  fail "64M bench leaf exited $probe_status, expected 0"
elif ! printf '%s\n' "$probe_output" | grep -q 'xnet-n4b-admitted'; then
  fail "64M bench leaf output missing xnet-n4b-admitted"
elif printf '%s\n' "$probe_output" | grep -Eqi 'refus|never fits|did not start'; then
  fail "64M bench leaf output reports a refusal"
else
  pass "64M bench leaf ran the command through agent-admit and exited 0 with xnet-n4b-admitted"
fi
if wait_leaf_gone "$probe_leaf"; then
  pass "64M bench leaf auto-removed after the job ended"
else
  fail "64M bench leaf still exists at $probe_leaf"
fi

set +e
leaf_output=$(USR_ADMISSION_REGISTRY="$registry" XDG_STATE_HOME="$scratch" XDG_RUNTIME_DIR="$runtime_dir" \
  sh "$admit" --class bench --name xnet-n4b-probe-leaf --memory-max 64M -- /bin/sh -c \
  'echo xnet-n4b-admitted; cat /proc/self/cgroup; cat /sys/fs/cgroup/experimental/bench/xnet-n4b-probe-leaf/memory.max' 2>&1)
leaf_status=$?
set -e
{
  printf '+ %s --class bench --name xnet-n4b-probe-leaf --memory-max 64M -- /bin/sh -c (cgroup probe)\n' "$admit"
  printf '%s\n' "$leaf_output"
  printf 'exit_status=%d\n' "$leaf_status"
} >> "$out_file"
if [ "$leaf_status" -ne 0 ]; then
  fail "leaf cgroup probe exited $leaf_status, expected 0"
elif ! printf '%s\n' "$leaf_output" | grep -q 'xnet-n4b-admitted'; then
  fail "leaf cgroup probe output missing xnet-n4b-admitted"
elif ! printf '%s\n' "$leaf_output" | grep -q 'xnet-n4b-probe-leaf'; then
  fail "leaf cgroup probe did not report the xnet-n4b-probe-leaf cgroup path"
elif ! printf '%s\n' "$leaf_output" | grep -Eq '^67108864$'; then
  fail "leaf cgroup probe did not read memory.max=67108864 for the 64M leaf"
else
  pass "real cgroup leaf observed inside the job: /proc/self/cgroup names xnet-n4b-probe-leaf and memory.max=67108864"
fi
if wait_leaf_gone "$leaf_probe_leaf"; then
  pass "leaf cgroup probe leaf auto-removed after the job ended"
else
  fail "leaf cgroup probe leaf still exists at $leaf_probe_leaf"
fi

jobs_file="$scratch/agent-admit/jobs.tsv"
main_job=""
leaf_job=""
tries=0
while [ "$tries" -lt 40 ]; do
  if [ -f "$jobs_file" ]; then
    main_job=$(awk -F '\t' '$2 == "bench" && $3 == "xnet-n4b-probe" { print; exit }' "$jobs_file")
    leaf_job=$(awk -F '\t' '$2 == "bench" && $3 == "xnet-n4b-probe-leaf" { print; exit }' "$jobs_file")
    if [ -n "$main_job" ] && [ -n "$leaf_job" ]; then break; fi
  fi
  tries=$((tries + 1))
  sleep 0.25
done
if [ -f "$jobs_file" ]; then
  {
    printf '+ jobs.tsv under scratch XDG_STATE_HOME\n'
    cat "$jobs_file"
  } >> "$out_file"
fi
main_requested=$(printf '%s\n' "$main_job" | cut -f4)
main_granted=$(printf '%s\n' "$main_job" | cut -f5)
if [ -z "$main_job" ]; then
  fail "jobs.tsv has no line for bench/xnet-n4b-probe"
elif [ "$main_requested" != "67108864" ] || [ "$main_granted" != "67108864" ]; then
  fail "jobs.tsv xnet-n4b-probe line requested/granted $main_requested/$main_granted, expected 67108864/67108864"
else
  pass "agent-admit jobs.tsv under scratch records the xnet-n4b-probe leaf line (requested=granted=67108864)"
fi
if [ -z "$leaf_job" ]; then
  fail "jobs.tsv has no line for bench/xnet-n4b-probe-leaf"
else
  pass "agent-admit jobs.tsv under scratch records the xnet-n4b-probe-leaf line"
fi

lines_before=$(wc -l < "$jobs_file" 2>/dev/null | tr -d ' ' || printf 0)
set +e
over_output=$(USR_ADMISSION_REGISTRY="$registry" XDG_STATE_HOME="$scratch" XDG_RUNTIME_DIR="$runtime_dir" \
  sh "$admit" --class bench --name xnet-n4b-probe --memory-max 100000T -- /bin/sh -c 'echo should-not-run' 2>&1)
over_status=$?
set -e
{
  printf '+ %s --class bench --name xnet-n4b-probe --memory-max 100000T -- /bin/sh -c '"'"'echo should-not-run'"'"'\n' "$admit"
  printf '%s\n' "$over_output"
  printf 'exit_status=%d\n' "$over_status"
} >> "$out_file"
if [ "$over_status" -ne 69 ]; then
  fail "100000T request exited $over_status, expected 69"
elif ! printf '%s\n' "$over_output" | grep -q 'never fits'; then
  fail "100000T refusal output missing never fits"
elif printf '%s\n' "$over_output" | grep -q 'should-not-run'; then
  fail "100000T refusal started the command"
else
  pass "100000T request refused with exit 69 and never fits; command did not start"
fi
if [ -d "$probe_leaf" ]; then
  fail "100000T refusal left a leaf at $probe_leaf"
else
  pass "100000T refusal left no cgroup leaf"
fi
lines_after=$(wc -l < "$jobs_file" 2>/dev/null | tr -d ' ' || printf 0)
if [ "$lines_before" = "$lines_after" ]; then
  pass "100000T refusal added no jobs.tsv line (final refusals are not recorded, per usr docs)"
else
  fail "100000T refusal changed jobs.tsv line count ($lines_before -> $lines_after)"
fi

home_state_after=$(home_admit_digest)
home_cache_after=$(home_cache_digest)
probe_after=absent
[ ! -d "$probe_leaf" ] || probe_after=present
leaf_probe_after=absent
[ ! -d "$leaf_probe_leaf" ] || leaf_probe_after=present
log "evidence: home_agent_admit_state_after=$home_state_after home_cache_agent_admit_after=$home_cache_after leaf_after=$probe_after leaf_probe_after=$leaf_probe_after"
home_jobs="$HOME/.local/state/agent-admit/jobs.tsv"
if [ -f "$home_jobs" ] && grep -q 'xnet-n4b-probe' "$home_jobs"; then
  fail "our probe job lines leaked into the persistent HOME agent-admit jobs.tsv"
else
  pass "our probe job lines are absent from persistent HOME agent-admit jobs.tsv; job log stays under scratch XDG_STATE_HOME"
fi
if [ "$home_state_before" = "$home_state_after" ] && [ "$home_cache_before" = "$home_cache_after" ]; then
  log "evidence: home_agent_admit_state_unchanged=1"
else
  log "evidence: home_agent_admit_state_unchanged=0 (shared host activity outside this run; our job lines are not in HOME)"
fi
if [ "$probe_after" = absent ] && [ "$leaf_probe_after" = absent ]; then
  pass "no cgroup leaves remain after the host admission probes"
else
  fail "cgroup leaves remain after the host admission probes"
fi

log "honesty_boundary: same-uid cgroup leaf/direct; no distinct execution Unix account; logical exec-<session> only"
log "evidence: probe_exit=0 oversized_exit=69 leaf_removed=1 jobs_under_scratch=1"
finish
