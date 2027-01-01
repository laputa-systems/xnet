#!/bin/sh
# N5-E-BENCH-001 uncontended performance driver for a quiet host window.
#
# Runs from sentry (macOS arm64) and orchestrates:
#   native-sentry           dev/bench/run.xsh loopback-udp driver self-test on sentry
#   native-local-aarch64    the same self-test in the local ctrs Alpine aarch64 container
#   native-threadripper     the same self-test in the pinned Alpine x86_64 container
#   matched-mtu             tests/netns/tailscale_bench_host.sh with
#                           XNET_REMEASURE_XNET=1, XNET_TSNET_MTU=1420 (matched to
#                           xnet kernel WireGuard MTU), XNET_RELAY_PROBE=1 and
#                           XNET_EXPLORATORY=1; writes
#                           dev/bench/receipts/n3-derp-tailscale-mtu-matched.{md,json}
#
# Records host load1/load5/load15 and CPU counts before and after measurement.
# The measured hosts must satisfy load1 <= CPUs / 4.0 (1.0 per 4 cores) before
# and after; otherwise the run refuses to start unless --allow-contended is
# given, and then records uncontended=false with the measured values.
#
# All loopback-udp receipts are driver self-tests (kind=selftest,
# qualification_claim=false). The DERP/Tailscale rerun is a comparative
# measurement with a recorded environment; it never claims parity.
#
# Usage: sh dev/n5/bench/run.sh [options]
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
root_abs=$root
git_common=$(CDPATH='' cd -- "$(git -C "$root" rev-parse --git-common-dir 2>/dev/null || printf .)" && pwd)
main_checkout=$(CDPATH='' cd -- "$git_common/.." && pwd)
tr_host=${XNET_HOST:-threadripper}
smoke=0
allow_contended=0
allow_dirty=0
only=""
outdir=""
samples=""

usage() {
  cat <<'EOF'
usage: sh dev/n5/bench/run.sh [options]

Options:
  --only STAGES          comma list of native-sentry, native-local-aarch64,
                         native-threadripper, matched-mtu (default: all)
  --out-dir DIR          receipt directory (default dev/bench/receipts)
  --samples N            loopback-udp samples per target (default 200)
  --allow-contended      proceed when the host load gate fails, recording
                         uncontended=false and the measured load values
  --allow-dirty          allow an uncommitted worktree (receipts are not
                         qualification evidence)
  --smoke                tiny loopback samples (4) under .work/tmp/n5-bench-smoke
                         by default; functional smoke only, not a measurement
  --help                 print this usage
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --only) [ $# -ge 2 ] || { usage >&2; exit 2; }; only=$2; shift 2 ;;
    --out-dir) [ $# -ge 2 ] || { usage >&2; exit 2; }; outdir=$2; shift 2 ;;
    --samples) [ $# -ge 2 ] || { usage >&2; exit 2; }; samples=$2; shift 2 ;;
    --allow-contended) allow_contended=1; shift ;;
    --allow-dirty) allow_dirty=1; shift ;;
    --smoke) smoke=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'run.sh: unknown option %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ "$smoke" = 1 ]; then
  [ -n "$samples" ] || samples=4
  [ -n "$outdir" ] || outdir=".work/tmp/n5-bench-smoke"
  [ -n "$only" ] || only="native-sentry"
  allow_dirty=1
else
  [ -n "$samples" ] || samples=200
  [ -n "$outdir" ] || outdir="dev/bench/receipts"
  [ -n "$only" ] || only="native-sentry,native-local-aarch64,native-threadripper,matched-mtu"
fi

case "$samples" in ''|*[!0-9]*) printf 'run.sh: --samples must be an integer\n' >&2; exit 2 ;; esac
[ "$samples" -ge 1 ] || { printf 'run.sh: --samples must be positive\n' >&2; exit 2; }

bad_stage=""
for st in $(printf '%s' "$only" | tr ',' ' '); do
  case "$st" in
    native-sentry|native-local-aarch64|native-threadripper|matched-mtu) : ;;
    *) bad_stage=$st ;;
  esac
done
[ -z "$bad_stage" ] || { printf 'run.sh: unknown stage %s\n' "$bad_stage" >&2; exit 2; }

stage_on() {
  case ",$only," in
    *",$1,"*) return 0 ;;
  esac
  return 1
}

log() { printf '%s\n' "$*"; }
fail() { printf 'run.sh: %s\n' "$*" >&2; exit 1; }

for tool in git jaq tar ssh sysctl awk sed; do
  command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
done
if stage_on native-local-aarch64; then
  command -v docker >/dev/null 2>&1 || fail "missing required tool: docker (for the local ctrs aarch64 stage)"
fi

digest_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

jget() {
  jaq -r "$2" "$1" 2>/dev/null || printf 'unknown'
}

jesc() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

ratio_ok() {
  awk -v l="$1" -v c="$2" 'BEGIN { exit !(l <= c / 4.0) }'
}

threshold_of() {
  awk -v c="$1" 'BEGIN { printf "%.2f", c / 4.0 }'
}

# Pinned tools (8303f25fb) and expected digests per target.
sentry_tools=${XNET_SENTRY_TOOLS_DIR:-$main_checkout/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad}
arm_tools=${XNET_ARM_TOOLS_DIR:-$main_checkout/.work/tools-8303f25fb-arm64}
tr_tools=${XNET_TR_TOOLS_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad}
tr_work=${XNET_TR_WORK:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n5-bench}
tr_image=${XNET_N3_IMAGE:-xnet-netns:alpine3.25-n3}
ctrs_host=${XNET_CTRS_HOST:-unix:///Users/josh/.local/share/ctrs/run/docker.sock}
alpine_arm_ref=${XNET_ALPINE_ARM_REF:-alpine:3.25}

xsh_sha_mac=a3fc774f94e264582c7007576ef2480546f8cd0155ee1f504ece17d588eb4745
xsht_sha_mac=dbf8298dc8d247d4b180d8dab52cc301f2606317c7c5be41ff6e9682e7831729
xsh_sha_arm=80bc6b48f0c9cca38d4b6f6db5f20242ba967aca36f379ef1f02b10a2b8b50fe
xsht_sha_arm=6ed8da6a7b045455ef0c730e57a5eb2f6ad4e5ac41d590ec30cd33366f6312ac
xsh_sha_tr=bd0871b64f165c83db5c4ca4f4af838ede26d2018e5605d4c44f3caff44c90de
xsht_sha_tr=4218a57b2674ce5481bb60469dbd300ffdb4d07b5f82afd78a7442f15435d631

docker_ctrs() {
  DOCKER_HOST="$ctrs_host" docker "$@"
}

snapshot_sentry() {
  sentry_cpus=$(sysctl -n hw.ncpu)
  sentry_load1=$(sysctl -n vm.loadavg | awk '{print $2}')
  sentry_load5=$(sysctl -n vm.loadavg | awk '{print $3}')
  sentry_load15=$(sysctl -n vm.loadavg | awk '{print $4}')
  sentry_uptime=$(uptime | sed 's/^ *//')
}

snapshot_threadripper() {
  tr_line=$(ssh -o BatchMode=yes -o ConnectTimeout=15 "$tr_host" \
    'printf "%s %s %s %s\n" "$(nproc)" "$(cut -d" " -f1 /proc/loadavg)" "$(cut -d" " -f2 /proc/loadavg)" "$(cut -d" " -f3 /proc/loadavg)"')
  tr_cpus=$(printf '%s' "$tr_line" | awk '{print $1}')
  tr_load1=$(printf '%s' "$tr_line" | awk '{print $2}')
  tr_load5=$(printf '%s' "$tr_line" | awk '{print $3}')
  tr_load15=$(printf '%s' "$tr_line" | awk '{print $4}')
  tr_uptime=$(ssh -o BatchMode=yes -o ConnectTimeout=15 "$tr_host" 'uptime | sed "s/^ *//"')
}

snapshot_local_vm() {
  vm_line=$(docker_ctrs info --format '{{.NCPU}} {{.Architecture}} {{.OperatingSystem}}')
  vm_cpus=$(printf '%s' "$vm_line" | awk '{print $1}')
  vm_arch=$(printf '%s' "$vm_line" | awk '{print $2}')
  vm_os=$(printf '%s' "$vm_line" | awk '{print $3}')
  vm_load_line=$(docker_ctrs run --rm --network none "$alpine_arm_ref" cat /proc/loadavg | tr -d '\r\n')
  vm_load1=$(printf '%s' "$vm_load_line" | awk '{print $1}')
  vm_load5=$(printf '%s' "$vm_load_line" | awk '{print $2}')
  vm_load15=$(printf '%s' "$vm_load_line" | awk '{print $3}')
}

verify_pinned_tools() {
  [ -x "$sentry_tools/xsh" ] || fail "missing sentry xsh in $sentry_tools"
  [ "$(digest_file "$sentry_tools/xsh")" = "$xsh_sha_mac" ] || fail "sentry xsh digest mismatch"
  arm_tools_runtime=""
  if stage_on native-local-aarch64; then
    [ -r "$arm_tools/xsh" ] || fail "missing local aarch64 xsh in $arm_tools"
    [ "$(digest_file "$arm_tools/xsh")" = "$xsh_sha_arm" ] || fail "arm64 xsh digest mismatch"
    [ "$(digest_file "$arm_tools/xsht")" = "$xsht_sha_arm" ] || fail "arm64 xsht digest mismatch"
    arm_tools_runtime="$root_abs/.work/tmp/n5-arm-tools"
    mkdir -p "$arm_tools_runtime"
    if [ ! -x "$arm_tools_runtime/xsh" ] || [ "$(digest_file "$arm_tools_runtime/xsh")" != "$xsh_sha_arm" ]; then
      cp "$arm_tools/xsh" "$arm_tools_runtime/xsh"
      chmod 755 "$arm_tools_runtime/xsh"
    fi
    if [ ! -x "$arm_tools_runtime/xsht" ] || [ "$(digest_file "$arm_tools_runtime/xsht")" != "$xsht_sha_arm" ]; then
      cp "$arm_tools/xsht" "$arm_tools_runtime/xsht"
      chmod 755 "$arm_tools_runtime/xsht"
    fi
  fi
  if stage_on native-threadripper || stage_on matched-mtu; then
    ssh -o BatchMode=yes "$tr_host" "set -eu
      test -x '$tr_tools/xsh'
      test -x '$tr_tools/xsht'
      test \"\$(sha256sum '$tr_tools/xsh' | cut -d' ' -f1)\" = '$xsh_sha_tr'
      test \"\$(sha256sum '$tr_tools/xsht' | cut -d' ' -f1)\" = '$xsht_sha_tr'
      sudo -n docker image inspect '$tr_image' --format '{{.Id}}' >/dev/null
    "
  fi
}

# --- preflight ------------------------------------------------------------

commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf unknown)
dirty_state=$(git -C "$root" status --porcelain -- . ':(exclude)dev/bench/receipts' ':(exclude)dev/n5/bench/receipts' 2>/dev/null || printf unknown)
dirty=false
if [ -n "$dirty_state" ]; then dirty=true; fi
if [ "$dirty" = true ] && [ "$allow_dirty" != 1 ]; then
  fail "worktree has uncommitted changes; commit them, pass --allow-dirty, or run --smoke"
fi

verify_pinned_tools

snapshot_sentry
sentry_cpus_b=$sentry_cpus
sentry_load1_b=$sentry_load1
sentry_load5_b=$sentry_load5
sentry_load15_b=$sentry_load15
sentry_uptime_b=$sentry_uptime
sentry_threshold=$(threshold_of "$sentry_cpus_b")
sentry_ok_before=false
if ratio_ok "$sentry_load1_b" "$sentry_cpus_b"; then sentry_ok_before=true; fi

tr_threshold=0
tr_ok_before=false
tr_cpus_b=0 tr_load1_b=0 tr_load5_b=0 tr_load15_b=0 tr_uptime_b=unknown
if stage_on native-threadripper || stage_on matched-mtu; then
  snapshot_threadripper
  tr_cpus_b=$tr_cpus
  tr_load1_b=$tr_load1
  tr_load5_b=$tr_load5
  tr_load15_b=$tr_load15
  tr_uptime_b=$tr_uptime
  tr_threshold=$(threshold_of "$tr_cpus_b")
  if ratio_ok "$tr_load1_b" "$tr_cpus_b"; then tr_ok_before=true; fi
fi

vm_threshold=0
vm_ok_before=false
vm_cpus_b=0 vm_load1_b=0 vm_load5_b=0 vm_load15_b=0 vm_arch=unknown vm_os=unknown
if stage_on native-local-aarch64; then
  snapshot_local_vm
  vm_cpus_b=$vm_cpus
  vm_load1_b=$vm_load1
  vm_load5_b=$vm_load5
  vm_load15_b=$vm_load15
  vm_threshold=$(threshold_of "$vm_cpus_b")
  if ratio_ok "$vm_load1_b" "$vm_cpus_b"; then vm_ok_before=true; fi
fi

log "sentry: cpus=$sentry_cpus_b load=$sentry_load1_b/$sentry_load5_b/$sentry_load15_b threshold=$sentry_threshold uncontended=$sentry_ok_before"
if [ "$tr_threshold" != 0 ]; then
  log "$tr_host: cpus=$tr_cpus_b load=$tr_load1_b/$tr_load5_b/$tr_load15_b threshold=$tr_threshold uncontended=$tr_ok_before"
fi
if [ "$vm_threshold" != 0 ]; then
  log "local aarch64 docker ($ctrs_host): arch=$vm_arch os=$vm_os cpus=$vm_cpus_b load=$vm_load1_b/$vm_load5_b/$vm_load15_b threshold=$vm_threshold uncontended=$vm_ok_before"
fi

contended_reasons=""
add_reason() {
  if [ -z "$contended_reasons" ]; then
    contended_reasons=$1
  else
    contended_reasons="$contended_reasons; $1"
  fi
}
if [ "$sentry_ok_before" != true ]; then
  add_reason "sentry load1=$sentry_load1_b exceeds $sentry_threshold (cpus=$sentry_cpus_b)"
fi
if [ "$tr_threshold" != 0 ] && [ "$tr_ok_before" != true ]; then
  add_reason "$tr_host load1=$tr_load1_b exceeds $tr_threshold (cpus=$tr_cpus_b)"
fi
if [ "$vm_threshold" != 0 ] && [ "$vm_ok_before" != true ]; then
  add_reason "local aarch64 docker load1=$vm_load1_b exceeds $vm_threshold (cpus=$vm_cpus_b)"
fi

if [ -n "$contended_reasons" ]; then
  log "load gate failed before measurement: $contended_reasons"
  if [ "$allow_contended" != 1 ]; then
    printf 'run.sh: refusing to start a measurement on a contended host; wait for a quiet window or pass --allow-contended to record a caveated run\n' >&2
    exit 3
  fi
  log "proceeding with --allow-contended: result will record uncontended=false"
fi

mkdir -p "$outdir"
outdir_abs=$(CDPATH='' cd -- "$outdir" && pwd)

# --- stages ---------------------------------------------------------------

stages_ok=true
sentry_stage_ok=true
arm_stage_ok=true
tr_stage_ok=true
matched_stage_ok=true
run_stage() {
  st_name=$1
  log "== stage: $st_name =="
  if ! "$st_name"; then
    log "stage $st_name failed"
    stages_ok=false
    case "$st_name" in
      stage_native_sentry) sentry_stage_ok=false ;;
      stage_native_local_aarch64) arm_stage_ok=false ;;
      stage_native_threadripper) tr_stage_ok=false ;;
      stage_matched_mtu) matched_stage_ok=false ;;
    esac
  fi
}

stage_native_sentry() {
  PATH="$sentry_tools:$PATH" "$sentry_tools/xsh" "$root/dev/bench/run.xsh" \
    --scenario loopback-udp --payload-bytes 64 --mtu 1280 --concurrency 1 \
    --samples "$samples" --format json \
    --out "$outdir_abs/n5-native-sentry-macos-arm64.json" \
    --contention "sentry macOS arm64 native driver self-test; host load1=$sentry_load1_b on $sentry_cpus_b CPUs (threshold $sentry_threshold) before measurement; kind=selftest, not a product performance claim"
}

stage_native_local_aarch64() {
  docker_ctrs run --rm --network bridge --cap-drop ALL \
    -e PATH=/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    -v "$root_abs:/xnet:ro" \
    -v "$arm_tools_runtime:/tools:ro" \
    -v "$outdir_abs:/out" \
    "$alpine_arm_ref" \
    /tools/xsh /xnet/dev/bench/run.xsh \
      --scenario loopback-udp --payload-bytes 64 --mtu 1280 --concurrency 1 \
      --samples "$samples" --format json \
      --out "/out/n5-native-local-alpine-aarch64.json" \
      --contention "local ctrs Alpine aarch64 container ($alpine_arm_ref, arch=$vm_arch os=$vm_os, cpus=$vm_cpus_b, load1=$vm_load1_b before, threshold $vm_threshold) native driver self-test; kind=selftest, not a product performance claim"
}

stage_native_threadripper() {
  ssh -o BatchMode=yes "$tr_host" "set -eu
    rm -rf '$tr_work/repo' '$tr_work/out'
    mkdir -p '$tr_work/repo' '$tr_work/out'
    chmod 777 '$tr_work/out'
  "
  tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root_abs" . 2>/dev/null |
    ssh -o BatchMode=yes "$tr_host" "tar xf - -C '$tr_work/repo' 2>/dev/null"
  {
    cat <<EOF
#!/bin/sh
set -eu
sudo -n docker run --rm --network none --cap-drop ALL \\
  -e PATH=/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
  -v '$tr_work/repo:/xnet:ro' \\
  -v '$tr_tools:/tools:ro' \\
  -v '$tr_work/out:/out' \\
  '$tr_image' \\
  /tools/xsh /xnet/dev/bench/run.xsh \\
    --scenario loopback-udp --payload-bytes 64 --mtu 1280 --concurrency 1 \\
    --samples $samples --format json --out /out/receipt.json \\
    --contention '$tr_host Alpine x86_64 container ($tr_image, cpus=$tr_cpus_b, load1=$tr_load1_b before, threshold $tr_threshold) native driver self-test; kind=selftest, not a product performance claim'
sudo -n cat '$tr_work/out/receipt.json'
EOF
  } | ssh -o BatchMode=yes "$tr_host" "cat > '$tr_work/run_native.sh'"
  if ! ssh -o BatchMode=yes "$tr_host" "sh '$tr_work/run_native.sh'" > "$outdir_abs/n5-native-threadripper-alpine-x86_64.json"; then
    rm -f "$outdir_abs/n5-native-threadripper-alpine-x86_64.json"
    return 1
  fi
}

stage_matched_mtu() {
  if [ "$smoke" = 1 ]; then
    mr_prefix="smoke-n5-mtu"
    mr_remeasure=0
    mr_echo_samples=3
    mr_echo_warmup=1
    mr_blast_payload=1200
    mr_blast_count=5
    mr_blast_batch=1
    mr_blast_spacing=1000
    mr_exploratory=1
    mr_expl_narrow=5
    mr_expl_paced=5
    mr_expl_batch=1
    mr_expl_spacing=1000
  else
    mr_prefix=${XNET_MTU_RECEIPT_PREFIX:-n3-derp-tailscale-mtu-matched}
    mr_remeasure=1
    mr_echo_samples=500
    mr_echo_warmup=5
    mr_blast_payload=1200
    mr_blast_count=2000
    mr_blast_batch=20
    mr_blast_spacing=1000
    mr_exploratory=1
    mr_expl_narrow=200
    mr_expl_paced=2000
    mr_expl_batch=5
    mr_expl_spacing=1000
  fi
  XNET_REMEASURE_XNET=$mr_remeasure \
  XNET_RECEIPT_PREFIX=$mr_prefix \
  XNET_ADAPTER_MODE=${XNET_ADAPTER_MODE:-c} \
  XNET_RELAY_PROBE=1 \
  XNET_EXPLORATORY=$mr_exploratory \
  XNET_TSNET_MTU=1420 \
  XNET_ECHO_SAMPLES=$mr_echo_samples \
  XNET_ECHO_WARMUP=$mr_echo_warmup \
  XNET_BLAST_PAYLOAD=$mr_blast_payload \
  XNET_BLAST_COUNT=$mr_blast_count \
  XNET_TS_BLAST_BATCH=$mr_blast_batch \
  XNET_TS_BLAST_SPACING_US=$mr_blast_spacing \
  XNET_EXPL_NARROW_COUNT=$mr_expl_narrow \
  XNET_EXPL_PACED_COUNT=$mr_expl_paced \
  XNET_EXPL_PACED_BATCH=$mr_expl_batch \
  XNET_EXPL_PACED_SPACING_US=$mr_expl_spacing \
  XNET_ALLOW_DIRTY=$allow_dirty \
    sh "$root/tests/netns/tailscale_bench_host.sh"
}

if stage_on native-sentry; then run_stage stage_native_sentry; fi
if stage_on native-local-aarch64; then run_stage stage_native_local_aarch64; fi
if stage_on native-threadripper; then run_stage stage_native_threadripper; fi
if stage_on matched-mtu; then run_stage stage_matched_mtu; fi

# --- after snapshots ------------------------------------------------------

snapshot_sentry
sentry_cpus_a=$sentry_cpus
sentry_load1_a=$sentry_load1
sentry_load5_a=$sentry_load5
sentry_load15_a=$sentry_load15
sentry_uptime_a=$sentry_uptime
sentry_ok_after=false
if ratio_ok "$sentry_load1_a" "$sentry_cpus_a"; then sentry_ok_after=true; fi

tr_cpus_a=$tr_cpus_b tr_load1_a=$tr_load1_b tr_load5_a=$tr_load5_b tr_load15_a=$tr_load15_b tr_uptime_a=$tr_uptime_b
tr_ok_after=true
if [ "$tr_threshold" != 0 ]; then
  snapshot_threadripper
  tr_cpus_a=$tr_cpus
  tr_load1_a=$tr_load1
  tr_load5_a=$tr_load5
  tr_load15_a=$tr_load15
  tr_uptime_a=$tr_uptime
  tr_ok_after=false
  if ratio_ok "$tr_load1_a" "$tr_cpus_a"; then tr_ok_after=true; fi
fi

vm_cpus_a=$vm_cpus_b vm_load1_a=$vm_load1_b vm_load5_a=$vm_load5_b vm_load15_a=$vm_load15_b
vm_ok_after=true
if [ "$vm_threshold" != 0 ]; then
  snapshot_local_vm
  vm_cpus_a=$vm_cpus
  vm_load1_a=$vm_load1
  vm_load5_a=$vm_load5
  vm_load15_a=$vm_load15
  vm_ok_after=false
  if ratio_ok "$vm_load1_a" "$vm_cpus_a"; then vm_ok_after=true; fi
fi

if [ "$sentry_ok_after" != true ]; then
  add_reason "sentry load1=$sentry_load1_a after measurement exceeds $sentry_threshold (cpus=$sentry_cpus_a)"
fi
if [ "$tr_threshold" != 0 ] && [ "$tr_ok_after" != true ]; then
  add_reason "$tr_host load1=$tr_load1_a after measurement exceeds $tr_threshold (cpus=$tr_cpus_a)"
fi
if [ "$vm_threshold" != 0 ] && [ "$vm_ok_after" != true ]; then
  add_reason "local aarch64 docker load1=$vm_load1_a after measurement exceeds $vm_threshold (cpus=$vm_cpus_a)"
fi

sentry_uncontended=false
if [ "$sentry_ok_before" = true ] && [ "$sentry_ok_after" = true ]; then sentry_uncontended=true; fi
tr_uncontended=false
if [ "$tr_threshold" != 0 ] && [ "$tr_ok_before" = true ] && [ "$tr_ok_after" = true ]; then tr_uncontended=true; fi
vm_uncontended=false
if [ "$vm_threshold" != 0 ] && [ "$vm_ok_before" = true ] && [ "$vm_ok_after" = true ]; then vm_uncontended=true; fi
uncontended=true
if [ -n "$contended_reasons" ]; then uncontended=false; fi
tr_selected=false
if [ "$tr_threshold" != 0 ]; then tr_selected=true; fi
vm_selected=false
if [ "$vm_threshold" != 0 ]; then vm_selected=true; fi

# --- receipts -------------------------------------------------------------

native_entry() {
  entry_label=$1
  entry_file=$2
  entry_xsh_sha=$3
  entry_xsht_sha=$4
  entry_image=$5
  if [ ! -f "$entry_file" ] || ! jaq -e . "$entry_file" >/dev/null 2>&1; then
    printf 'null'
    return 0
  fi
  entry_kind=$(jget "$entry_file" '.kind')
  entry_qc=$(jget "$entry_file" '.qualification_claim')
  entry_xsh_ver=$(jget "$entry_file" '.environment.xsh_version')
  entry_hostname=$(jget "$entry_file" '.environment.hostname')
  entry_sysname=$(jget "$entry_file" '.environment.sysname')
  entry_machine=$(jget "$entry_file" '.environment.machine')
  entry_kernel=$(jget "$entry_file" '.environment.kernel_release')
  entry_os=$(jget "$entry_file" '.environment.os_name')
  entry_osv=$(jget "$entry_file" '.environment.os_version')
  entry_cpus=$(jget "$entry_file" '.environment.cpu_count')
  entry_load1=$(jget "$entry_file" '.environment.load1')
  entry_load5=$(jget "$entry_file" '.environment.load5')
  entry_load15=$(jget "$entry_file" '.environment.load15')
  entry_contended=$(jget "$entry_file" '.environment.contended')
  entry_note=$(jget "$entry_file" '.environment.contention_note')
  entry_payload=$(jget "$entry_file" '.workload.payload_bytes')
  entry_mtu=$(jget "$entry_file" '.workload.mtu')
  entry_conc=$(jget "$entry_file" '.workload.concurrency')
  entry_samples=$(jget "$entry_file" '.workload.samples')
  entry_completed=$(jget "$entry_file" '.measurements.completed')
  entry_failed=$(jget "$entry_file" '.measurements.failed')
  entry_median=$(jget "$entry_file" '.measurements.median_ns')
  entry_p95=$(jget "$entry_file" '.measurements.p95_ns')
  entry_max=$(jget "$entry_file" '.measurements.max_ns')
  entry_path=$(printf '%s' "$entry_file" | sed "s|^$root_abs/||")
  printf '{"label":"%s","receipt":"%s","kind":"%s","qualification_claim":%s,"xsh_version":"%s","xsh_sha256":"%s","xsht_sha256":"%s","container_image":"%s","environment":{"hostname":"%s","sysname":"%s","machine":"%s","kernel_release":"%s","os_name":"%s","os_version":"%s","cpu_count":%s,"load1":%s,"load5":%s,"load15":%s,"contended":%s,"contention_note":"%s"},"workload":{"payload_bytes":%s,"mtu":%s,"concurrency":%s,"samples":%s},"measurements":{"completed":%s,"failed":%s,"median_ns":%s,"p95_ns":%s,"max_ns":%s}}' \
    "$entry_label" "$(jesc "$entry_path")" "$entry_kind" "$entry_qc" \
    "$(jesc "$entry_xsh_ver")" "$entry_xsh_sha" "$entry_xsht_sha" "$(jesc "$entry_image")" \
    "$(jesc "$entry_hostname")" "$(jesc "$entry_sysname")" "$(jesc "$entry_machine")" \
    "$(jesc "$entry_kernel")" "$(jesc "$entry_os")" "$(jesc "$entry_osv")" "$entry_cpus" \
    "$entry_load1" "$entry_load5" "$entry_load15" "$entry_contended" "$(jesc "$entry_note")" \
    "$entry_payload" "$entry_mtu" "$entry_conc" "$entry_samples" \
    "$entry_completed" "$entry_failed" "$entry_median" "$entry_p95" "$entry_max"
}

sentry_receipt_file="$outdir_abs/n5-native-sentry-macos-arm64.json"
arm_receipt_file="$outdir_abs/n5-native-local-alpine-aarch64.json"
tr_receipt_file="$outdir_abs/n5-native-threadripper-alpine-x86_64.json"

sentry_entry=null
if stage_on native-sentry && [ "$sentry_stage_ok" = true ]; then
  sentry_entry=$(native_entry sentry-macos-arm64 "$sentry_receipt_file" "$xsh_sha_mac" "$xsht_sha_mac" "native macOS arm64 host")
fi
arm_image_id=unavailable
if stage_on native-local-aarch64 && [ "$arm_stage_ok" = true ]; then
  arm_image_id=$(docker_ctrs image inspect "$alpine_arm_ref" --format '{{.Id}}' 2>/dev/null || printf unavailable)
fi
arm_entry=null
if stage_on native-local-aarch64 && [ "$arm_stage_ok" = true ]; then
  arm_entry=$(native_entry local-alpine-aarch64 "$arm_receipt_file" "$xsh_sha_arm" "$xsht_sha_arm" "$alpine_arm_ref id=$arm_image_id")
fi
tr_image_id=unavailable
if stage_on native-threadripper && [ "$tr_stage_ok" = true ]; then
  tr_image_id=$(ssh -o BatchMode=yes "$tr_host" "sudo -n docker image inspect '$tr_image' --format '{{.Id}}'" 2>/dev/null || printf unavailable)
fi
tr_entry=null
if stage_on native-threadripper && [ "$tr_stage_ok" = true ]; then
  tr_entry=$(native_entry threadripper-alpine-x86_64 "$tr_receipt_file" "$xsh_sha_tr" "$xsht_sha_tr" "$tr_image id=$tr_image_id")
fi

matched_md="$root_abs/dev/bench/receipts/n3-derp-tailscale-mtu-matched.md"
matched_json="$root_abs/dev/bench/receipts/n3-derp-tailscale-mtu-matched.json"
matched_probe="$root_abs/dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt"
matched_available=false
if [ -f "$matched_md" ] && [ -f "$matched_json" ]; then matched_available=true; fi

matched_block='{"available":false}'
relay_block='{"available":false}'
probe_block='{"available":false}'
m_xnet_rtt="" m_xnet_goodput="" m_xnet_sink="" m_xnet_conditions="" m_xnet_host=""
m_xnet_env_host="unknown" m_xnet_env_load1="null"
m_derp_rtt=0 m_xnet_rtt_p50=0 m_derp_offered=0 m_xnet_offered=0 m_derp_sink=0 m_xnet_sink_mbps=0
m_mtu=0 m_ts_mtu_req=0 m_ts_mtu_eff=0 m_host=unknown m_load=0 m_status=unknown m_qc=false
if [ "$matched_available" = true ] && stage_on matched-mtu && [ "$matched_stage_ok" = true ]; then
  m_xnet_rtt=$(jget "$matched_json" '.xnet_comparison.xnet_rtt_line')
  m_xnet_goodput=$(jget "$matched_json" '.xnet_comparison.xnet_goodput_line')
  m_xnet_sink=$(jget "$matched_json" '.xnet_comparison.xnet_sink_line')
  m_xnet_conditions=$(jget "$matched_json" '.xnet_comparison.xnet_conditions')
  m_xnet_host=$(jget "$matched_json" '.xnet_comparison.xnet_host')
  m_derp_rtt=$(jget "$matched_json" '.xnet_comparison.derp_rtt_p50_us')
  m_xnet_rtt_p50=$(jget "$matched_json" '.xnet_comparison.xnet_rtt_p50_us')
  m_derp_offered=$(jget "$matched_json" '.xnet_comparison.derp_offered_mbps')
  m_xnet_offered=$(jget "$matched_json" '.xnet_comparison.xnet_offered_mbps')
  m_derp_sink=$(jget "$matched_json" '.xnet_comparison.derp_sink_mbps')
  m_xnet_sink_mbps=$(jget "$matched_json" '.xnet_comparison.xnet_sink_mbps')
  m_mtu=$(jget "$matched_json" '.workload.mtu')
  m_ts_mtu_req=$(jget "$matched_json" '.derp_tailscale.tsnet_mtu_requested')
  m_ts_mtu_eff=$(jget "$matched_json" '.derp_tailscale.tsnet_mtu_effective_client')
  m_host=$(jget "$matched_json" '.environment.hostname')
  m_load=$(jget "$matched_json" '.environment.load1')
  m_status=$(jget "$matched_json" '.status')
  m_qc=$(jget "$matched_json" '.qualification_claim')
  m_xnet_env_host=$(printf '%s' "$m_xnet_host" | awk '{print $1}')
  m_xnet_env_load1=$(printf '%s' "$m_xnet_host" | sed -n 's/.*load=\([0-9.]*\).*/\1/p')
  if [ -z "$m_xnet_env_load1" ]; then m_xnet_env_load1=null; fi
  matched_block=$(printf '{"available":true,"receipt_md":"dev/bench/receipts/n3-derp-tailscale-mtu-matched.md","receipt_json":"dev/bench/receipts/n3-derp-tailscale-mtu-matched.json","status":"%s","qualification_claim":%s,"derp_environment":{"hostname":"%s","load1":%s},"mtu":{"workload_mtu":%s,"tsnet_requested":%s,"tsnet_effective_client":%s},"derp_rtt_p50_us":%s,"xnet_rtt_p50_us":%s,"derp_offered_mbps":%s,"xnet_offered_mbps":%s,"derp_sink_mbps":%s,"xnet_sink_mbps":%s}' \
    "$m_status" "$m_qc" "$(jesc "$m_host")" "$m_load" "$m_mtu" "$m_ts_mtu_req" "$m_ts_mtu_eff" \
    "$m_derp_rtt" "$m_xnet_rtt_p50" "$m_derp_offered" "$m_xnet_offered" "$m_derp_sink" "$m_xnet_sink_mbps")
  relay_block=$(printf '{"kind":"measurement","source":"fresh same-session tests/netns/n3.sh n3-bench run recorded in the matched receipt xnet_comparison","xnet_environment":{"hostname":"%s","load1":%s,"conditions":"%s"},"xnet_relay_rtt_line":"%s","xnet_relay_goodput_line":"%s","xnet_relay_sink_line":"%s"}' \
    "$(jesc "$m_xnet_env_host")" "$m_xnet_env_load1" "$(jesc "$m_xnet_conditions")" \
    "$(jesc "$m_xnet_rtt")" "$(jesc "$m_xnet_goodput")" "$(jesc "$m_xnet_sink")")
  if [ -f "$matched_probe" ]; then
    probe_lines_json=$(jaq -Rs . "$matched_probe")
    probe_block=$(printf '{"available":true,"kind":"exploratory","receipt":"dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt","note":"loopback TLS relay queue/backpressure probe; attributes the sink-delivery shortfall to the bounded outbound queue; not a parity claim","lines":%s}' "$probe_lines_json")
  fi
fi

generated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
source_commit=$commit
origin_main=$(git -C "$root" rev-parse origin/main 2>/dev/null || printf unknown)

status=ok
if [ "$stages_ok" != true ]; then status=failed; fi
if [ "$status" = ok ] && [ "$uncontended" != true ]; then status=contended; fi
contended_reason_json=$(jesc "$contended_reasons")
summary_json="$outdir/n5-native-performance.json"
summary_md="$outdir/n5-native-performance.md"

cat > "$outdir_abs/n5-native-performance.json" <<EOF
{
  "schema": "xnet-n5-bench-summary-v1",
  "case": "N5-E-BENCH-001",
  "kind": "benchmark-summary",
  "qualification_claim": false,
  "status": "$status",
  "generated_at": "$generated_at",
  "source_commit": "$source_commit",
  "origin_main": "$origin_main",
  "worktree_dirty": $dirty,
  "smoke": $([ "$smoke" = 1 ] && printf true || printf false),
  "samples": $samples,
  "uncontended": $uncontended,
  "uncontended_rule": "1-min load <= 1.0 per 4 CPUs (load1 <= cpus / 4.0) on every measurement host before and after; values below",
  "contended_reason": "$contended_reason_json",
  "host_load": {
    "sentry": {
      "selected": true,
      "cpus": $sentry_cpus_b,
      "threshold_load1": $sentry_threshold,
      "uptime_before": "$(jesc "$sentry_uptime_b")",
      "uptime_after": "$(jesc "$sentry_uptime_a")",
      "load_before": {"load1": $sentry_load1_b, "load5": $sentry_load5_b, "load15": $sentry_load15_b},
      "load_after": {"load1": $sentry_load1_a, "load5": $sentry_load5_a, "load15": $sentry_load15_a},
      "uncontended": $sentry_uncontended
    },
    "threadripper": {
      "host": "$(jesc "$tr_host")",
      "selected": $tr_selected,
      "cpus": $tr_cpus_b,
      "threshold_load1": $tr_threshold,
      "uptime_before": "$(jesc "$tr_uptime_b")",
      "uptime_after": "$(jesc "$tr_uptime_a")",
      "load_before": {"load1": $tr_load1_b, "load5": $tr_load5_b, "load15": $tr_load15_b},
      "load_after": {"load1": $tr_load1_a, "load5": $tr_load5_a, "load15": $tr_load15_a},
      "uncontended": $tr_uncontended
    },
    "local_aarch64_docker": {
      "engine": "$(jesc "$ctrs_host")",
      "selected": $vm_selected,
      "arch": "$(jesc "$vm_arch")",
      "os": "$(jesc "$vm_os")",
      "cpus": $vm_cpus_b,
      "threshold_load1": $vm_threshold,
      "load_before": {"load1": $vm_load1_b, "load5": $vm_load5_b, "load15": $vm_load15_b},
      "load_after": {"load1": $vm_load1_a, "load5": $vm_load5_a, "load15": $vm_load15_a},
      "uncontended": $vm_uncontended
    }
  },
  "native_driver_selftests": {
    "note": "loopback-udp receipts are driver sanity self-tests (kind=selftest, qualification_claim=false), not product performance claims",
    "sentry_macos_arm64": $sentry_entry,
    "local_alpine_aarch64": $arm_entry,
    "threadripper_alpine_x86_64": $tr_entry
  },
  "matched_mtu_comparison": $matched_block,
  "xnet_relay_measurement": $relay_block,
  "exploratory_relay_queue_probe": $probe_block,
  "caveats": [
    "native driver selftests are loopback-udp sanity measurements, not product performance claims",
    "matched-MTU DERP/Tailscale comparison is a local single-host loopback measurement with distinct transport stacks (kernel WireGuard vs gVisor netstack/WireGuard-go); qualification_claim=false",
    "exploratory relay queue probe is a loopback TLS relay queue/backpressure diagnostic, not a parity claim",
    "xnet relay RTT/goodput numbers come from the fresh same-session tests/netns/n3.sh n3-bench run recorded in the matched receipt"
  ]
}
EOF

cat > "$outdir_abs/n5-native-performance.md" <<EOF
# N5-E-BENCH-001 performance receipt

status: $status (qualification_claim=false)
case: N5-E-BENCH-001
generated_at: $generated_at
source_commit: $source_commit
origin_main: $origin_main
worktree_dirty: $dirty
smoke: $([ "$smoke" = 1 ] && printf true || printf false)
samples: $samples
uncontended: $uncontended (rule: load1 <= cpus / 4.0 before and after; 1-min load <= 1.0 per 4 cores)
contended_reason: $contended_reasons
sentry: cpus=$sentry_cpus_b load_before=$sentry_load1_b/$sentry_load5_b/$sentry_load15_b load_after=$sentry_load1_a/$sentry_load5_a/$sentry_load15_a threshold=$sentry_threshold uncontended=$sentry_uncontended
EOF
if [ "$tr_selected" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
$tr_host: cpus=$tr_cpus_b load_before=$tr_load1_b/$tr_load5_b/$tr_load15_b load_after=$tr_load1_a/$tr_load5_a/$tr_load15_a threshold=$tr_threshold uncontended=$tr_uncontended
EOF
fi
if [ "$vm_selected" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
local_aarch64_docker: engine=$ctrs_host arch=$vm_arch os=$vm_os cpus=$vm_cpus_b load_before=$vm_load1_b/$vm_load5_b/$vm_load15_b load_after=$vm_load1_a/$vm_load5_a/$vm_load15_a threshold=$vm_threshold uncontended=$vm_uncontended
EOF
fi
cat >> "$outdir_abs/n5-native-performance.md" <<EOF
native-driver-selftests: kind=selftest, qualification_claim=false (loopback-udp driver sanity only, not product performance claims)
EOF
if [ -f "$sentry_receipt_file" ] && [ "$sentry_stage_ok" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
selftest-sentry-macos-arm64: receipt=$outdir/n5-native-sentry-macos-arm64.json xsh=$xsh_sha_mac workload=$(jget "$sentry_receipt_file" '.workload.payload_bytes')B/mtu=$(jget "$sentry_receipt_file" '.workload.mtu')/samples=$(jget "$sentry_receipt_file" '.workload.samples') completed=$(jget "$sentry_receipt_file" '.measurements.completed') failed=$(jget "$sentry_receipt_file" '.measurements.failed') median_ns=$(jget "$sentry_receipt_file" '.measurements.median_ns') p95_ns=$(jget "$sentry_receipt_file" '.measurements.p95_ns')
EOF
fi
if [ -f "$arm_receipt_file" ] && [ "$arm_stage_ok" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
selftest-local-alpine-aarch64: receipt=$outdir/n5-native-local-alpine-aarch64.json image=$alpine_arm_ref id=$arm_image_id xsh=$xsh_sha_arm workload=$(jget "$arm_receipt_file" '.workload.payload_bytes')B/mtu=$(jget "$arm_receipt_file" '.workload.mtu')/samples=$(jget "$arm_receipt_file" '.workload.samples') completed=$(jget "$arm_receipt_file" '.measurements.completed') failed=$(jget "$arm_receipt_file" '.measurements.failed') median_ns=$(jget "$arm_receipt_file" '.measurements.median_ns') p95_ns=$(jget "$arm_receipt_file" '.measurements.p95_ns')
EOF
fi
if [ -f "$tr_receipt_file" ] && [ "$tr_stage_ok" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
selftest-threadripper-alpine-x86_64: receipt=$outdir/n5-native-threadripper-alpine-x86_64.json image=$tr_image id=$tr_image_id xsh=$xsh_sha_tr workload=$(jget "$tr_receipt_file" '.workload.payload_bytes')B/mtu=$(jget "$tr_receipt_file" '.workload.mtu')/samples=$(jget "$tr_receipt_file" '.workload.samples') completed=$(jget "$tr_receipt_file" '.measurements.completed') failed=$(jget "$tr_receipt_file" '.measurements.failed') median_ns=$(jget "$tr_receipt_file" '.measurements.median_ns') p95_ns=$(jget "$tr_receipt_file" '.measurements.p95_ns')
EOF
fi
if [ "$matched_available" = true ] && stage_on matched-mtu && [ "$matched_stage_ok" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
matched-mtu-rerun: receipt=dev/bench/receipts/n3-derp-tailscale-mtu-matched.md json=dev/bench/receipts/n3-derp-tailscale-mtu-matched.json qualification_claim=false mtu=$m_mtu tsnet_requested=$m_ts_mtu_req tsnet_effective=$m_ts_mtu_eff
derp-rtt-p50-us: $m_derp_rtt (host=$m_host load1=$m_load)
xnet-rtt-p50-us: $m_xnet_rtt_p50 (host=$m_xnet_env_host load1=$m_xnet_env_load1)
derp-goodput: offered_mbps=$m_derp_offered sink_mbps=$m_derp_sink
xnet-goodput: offered_mbps=$m_xnet_offered sink_mbps=$m_xnet_sink_mbps
xnet-relay-rtt-line: $m_xnet_rtt
xnet-relay-goodput-line: $m_xnet_goodput
xnet-relay-sink-line: $m_xnet_sink
xnet-relay-conditions: $m_xnet_conditions
EOF
fi
if [ -f "$matched_probe" ] && stage_on matched-mtu && [ "$matched_stage_ok" = true ]; then
  cat >> "$outdir_abs/n5-native-performance.md" <<EOF
exploratory-relay-queue-probe: receipt=dev/n5/bench/receipts/n3-derp-tailscale-mtu-matched-relay-queue-probe.txt kind=exploratory (no parity claim)
EOF
  sed 's/^/exploratory-relay-queue-probe-line: /' "$matched_probe" >> "$outdir_abs/n5-native-performance.md"
fi

log "summary-json: $summary_json"
log "summary-md: $summary_md"
if [ "$stages_ok" != true ]; then
  log "run.sh: one or more stages failed"
  exit 1
fi
if [ "$status" = contended ]; then
  log "run.sh: measurement recorded with uncontended=false: $contended_reasons"
fi
log "run.sh: done (uncontended=$uncontended status=$status)"
