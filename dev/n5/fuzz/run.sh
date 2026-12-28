#!/bin/sh
# Bounded N5-E-FUZZ-001 fuzz campaign driver.
#
# Attempts threadripper first and runs dev/n5/fuzz/inside.sh in the pinned
# Alpine x86_64 image (xnet-netns:alpine3.25-n3, --network none, read-only
# /xnet and /tools) under the pinned XSH 12ec751eb Linux pair. When
# threadripper is unavailable it falls back to the local macOS arm64 pair and
# records that fallback in the receipt. Writes the receipt (default
# dev/n5/fuzz/receipts/fuzz-campaign.txt) with the exact commands, budget,
# wall-clock seconds, aggregate counters/digest, per-decoder breakdown and the
# corruption corpus results.
#
# Environment: XNET_FUZZ_SEEDS, XNET_FUZZ_ROUNDS, XNET_FUZZ_TARGET (auto|threadripper|local),
# XNET_FUZZ_RECEIPT, XNET_HOST, XNET_STAGE, XNET_TOOLS_DIR, XNET_N5_FUZZ_IMAGE,
# XNET_LOCAL_TOOLS, XNET_ALLOW_DIRTY.
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
version=release-12ec751eb459b63b7dc98f3336f4f07507a530ba
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/boss/.work/tmp/xnet-n5-fuzz}
tools=${XNET_TOOLS_DIR:-/home/josh/repos/boss/.work/tmp/xnet-n4b-tools/$version}
image=${XNET_N5_FUZZ_IMAGE:-xnet-netns:alpine3.25-n3}
linux_xsh_sha=b45f096f9ef065e94fb0ab8650437fc42a529ec2dfc43b5434a0268946285dfa
linux_xsht_sha=611766bed8f86dac0ed4cc156fe37b1f6f015eb1e4c4c3ead9c1824285f7f807
darwin_xsh_sha=e8b9e337bd7b75e2fe2e7a88faad4620fb7ffe444a32af971cbd27a743ea70a7
darwin_xsht_sha=4cbf6c90eb7f52387f64d04b65e798ab46dfdb820b69b569ef727bce8151b2ef
default_seeds=20261227,20261228,20261229,20261230,20261231,20261232,20261233,20261234,20261235,20261236,20261237,20261238,20261239,20261240,20261241,20261242
default_rounds=1200
seeds=${XNET_FUZZ_SEEDS:-$default_seeds}
rounds=${XNET_FUZZ_ROUNDS:-$default_rounds}
target_mode=${XNET_FUZZ_TARGET:-auto}
receipt=${XNET_FUZZ_RECEIPT:-$root/dev/n5/fuzz/receipts/fuzz-campaign.txt}

case "$seeds" in
  ''|*[!0-9,]*)
    printf 'run.sh: XNET_FUZZ_SEEDS must be comma-separated integers\n' >&2
    exit 2
    ;;
esac
case "$rounds" in
  ''|*[!0-9]*)
    printf 'run.sh: XNET_FUZZ_ROUNDS must be a positive integer\n' >&2
    exit 2
    ;;
esac

dirty=$(git -C "$root" status --porcelain 2>/dev/null || printf unknown)
if [ -n "$dirty" ] && [ "${XNET_ALLOW_DIRTY:-0}" != 1 ]; then
  printf 'run.sh: worktree has uncommitted changes; commit them or set XNET_ALLOW_DIRTY=1\n' >&2
  exit 1
fi

commit=$(git -C "$root" rev-parse HEAD)
source=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf unknown)
branch=$(git -C "$root" rev-parse --abbrev-ref HEAD)

mkdir -p "$(dirname "$receipt")"
: > "$receipt"
log() { printf '%s\n' "$*" | tee -a "$receipt"; }

log "== xnet N5-E-FUZZ-001 fuzz campaign receipt =="
log "case=N5-E-FUZZ-001"
log "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "source_commit=$commit"
log "source_merge_base=$source"
log "branch=$branch"
log "xsh_pin=$version"
log "seeds=$seeds"
log "rounds=$rounds"
log "budget_note=fixed seeds x rounds; deterministic, wall-clock bounded by the recorded budget"

tmp_dir="$root/.work/tmp"
mkdir -p "$tmp_dir"
tmp="$tmp_dir/n5-fuzz-run.$$"
trap 'rm -f "$tmp"' EXIT HUP INT TERM

use_host=0
if [ "$target_mode" != local ]; then
  if ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" true 2>/dev/null; then
    use_host=1
  fi
fi
if [ "$target_mode" = threadripper ] && [ "$use_host" -ne 1 ]; then
  log "target_error=threadripper unreachable from this host"
  exit 3
fi

if [ "$use_host" -eq 1 ]; then
  log "target=threadripper-alpine-x86_64-container"
  log "host=$host"
  log "container_image=$image"
  log "tools_dir=$tools"
  log "pinned_xsh_sha256=$linux_xsh_sha"
  log "pinned_xsht_sha256=$linux_xsht_sha"
  image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'" 2>/dev/null || true)
  if [ -z "$image_id" ]; then
    log "target_error=pinned image $image is not present on $host"
    exit 3
  fi
  log "image_id=$image_id"
  ssh -o BatchMode=yes "$host" "sh -s -- '$stage' '$tools' '$linux_xsh_sha' '$linux_xsht_sha'" <<'REMOTE'
set -eu
stage=$1
tools=$2
xsh_sha=$3
xsht_sha=$4
test -x "$tools/xsh"
test -x "$tools/xsht"
test "$(sha256sum "$tools/xsh" | cut -d' ' -f1)" = "$xsh_sha"
test "$(sha256sum "$tools/xsht" | cut -d' ' -f1)" = "$xsht_sha"
rm -rf "$stage"
mkdir -p "$stage"
REMOTE
  tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
    ssh -o BatchMode=yes "$host" "tar xf - -C '$stage'"
  rc=0
  ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges -v '$stage':/xnet:ro -v '$tools':/tools:ro '$image' sh -c 'export PATH=/tools:\$PATH; exec sh /xnet/dev/n5/fuzz/inside.sh \"$seeds\" \"$rounds\"'" > "$tmp" 2>&1 || rc=$?
  cat "$tmp" >> "$receipt"
  cat "$tmp"
  log "run_rc=$rc"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  log "receipt-done"
  exit 0
fi

log "target=local-macos-arm64"
if [ "$target_mode" = auto ]; then
  log "fallback=threadripper-unavailable"
else
  log "fallback=none"
fi
log "host_os_kernel=$(uname -srm)"
if command -v sw_vers >/dev/null 2>&1; then
  log "macos_version=$(sw_vers -productVersion 2>/dev/null || true)"
fi
local_tools=${XNET_LOCAL_TOOLS:-}
if [ -z "$local_tools" ]; then
  common=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || git -C "$root" rev-parse --git-common-dir 2>/dev/null || true)
  for candidate in "$root/.work/tools/$version" "$(dirname "$common" 2>/dev/null)/.work/tools/$version"; do
    if [ -x "$candidate/xsht" ] && [ -x "$candidate/xsh" ]; then
      local_tools=$candidate
      break
    fi
  done
fi
if [ -z "$local_tools" ] || [ ! -x "$local_tools/xsh" ] || [ ! -x "$local_tools/xsht" ]; then
  log "target_error=local pinned tools not found at version $version"
  exit 3
fi
actual_xsh=$(shasum -a 256 "$local_tools/xsh" | cut -d' ' -f1)
actual_xsht=$(shasum -a 256 "$local_tools/xsht" | cut -d' ' -f1)
log "tools_dir=$local_tools"
log "xsh_sha256=$actual_xsh"
log "xsht_sha256=$actual_xsht"
log "pinned_xsh_sha256=$darwin_xsh_sha"
log "pinned_xsht_sha256=$darwin_xsht_sha"
case "$(uname -sr)" in
  Darwin*)
    if [ "$actual_xsh" != "$darwin_xsh_sha" ] || [ "$actual_xsht" != "$darwin_xsht_sha" ]; then
      log "target_error=local darwin tool digest does not match the pinned pair"
      exit 3
    fi
    ;;
esac
rc=0
PATH="$local_tools:$PATH" sh "$root/dev/n5/fuzz/inside.sh" "$seeds" "$rounds" > "$tmp" 2>&1 || rc=$?
cat "$tmp" >> "$receipt"
cat "$tmp"
log "run_rc=$rc"
if [ "$rc" -ne 0 ]; then
  exit "$rc"
fi
log "receipt-done"
