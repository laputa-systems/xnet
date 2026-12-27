#!/bin/sh
# Consumer fingerprint for the xnet N4-B qualification harness.
# Prints deterministic lines for staged usr/xd trees, HOME paths and the
# threadripper production consumer paths. Exits 0; callers compare output.
set -eu

usr_stage=${1:?usage: fingerprint.sh USR_STAGE XD_STAGE}
xd_stage=${2:?usage: fingerprint.sh USR_STAGE XD_STAGE}
home=${HOME:-/nonexistent}

dir_digest() {
  find "$1" -type f -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1
}

manifest_digest() {
  find "$1" -type f -exec stat -c '%n|%s|%Y' {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -d' ' -f1
}

emit() {
  name=$1
  path=$2
  mode=$3
  if [ ! -e "$path" ]; then
    printf '%s=absent\n' "$name"
    return 0
  fi
  if [ -f "$path" ]; then
    printf '%s=sha256:%s\n' "$name" "$(sha256sum "$path" | cut -d' ' -f1)"
    return 0
  fi
  if [ -d "$path" ]; then
    if [ "$mode" = manifest ]; then
      count=$(find "$path" -type f 2>/dev/null | wc -l | tr -d ' ')
      printf '%s=manifest:%s:files=%s\n' "$name" "$(manifest_digest "$path")" "$count"
    else
      printf '%s=tree:%s\n' "$name" "$(dir_digest "$path")"
    fi
    return 0
  fi
  printf '%s=other\n' "$name"
}

emit fp_usr_tree "$usr_stage" tree
emit fp_usr_work_worker_bridge "$usr_stage/.work/worker-bridge" tree
emit fp_usr_harnesses_json "$usr_stage/harnesses.json" file
emit fp_usr_tools_policy "$usr_stage/tools/policy" tree
emit fp_xd_tree "$xd_stage" tree
emit fp_xd_work_worker_bridge "$xd_stage/.work/worker-bridge" tree
emit fp_xd_harnesses_json "$xd_stage/harnesses.json" file
emit fp_xd_tools_policy "$xd_stage/tools/policy" tree

emit fp_home_work_worker_bridge "$home/.work/worker-bridge" tree
emit fp_home_harnesses_json "$home/harnesses.json" file
emit fp_home_tools_policy "$home/tools/policy" tree

index=0
for match in "$home"/.claude*; do
  [ -e "$match" ] || continue
  if [ -d "$match" ]; then
    emit "fp_home_claude_glob_${index}_dir" "$match" manifest
  else
    emit "fp_home_claude_glob_${index}_file" "$match" file
  fi
  index=$((index + 1))
done
if [ "$index" -eq 0 ]; then
  printf 'fp_home_claude_glob=absent\n'
fi

emit fp_consumer_boss_worker_bridge "$home/repos/boss/.work/worker-bridge" tree
emit fp_consumer_usr_worker_bridge "$home/repos/usr/.work/worker-bridge" tree
emit fp_consumer_usr_harnesses_json "$home/repos/usr/harnesses.json" file
emit fp_consumer_usr_tools_policy "$home/repos/usr/tools/policy" tree
