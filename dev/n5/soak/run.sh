#!/bin/sh
# N5-E-MODEL-001 soak driver: long deterministic virtual-clock soak
# (`tests/model/soak.xsh`) plus a bounded repeated netns soak on threadripper
# in the pinned Alpine container (`tests/netns/n3.sh` sections).
#
# Usage: sh dev/n5/soak/run.sh
# Env: XNET_SOAK_CYCLES (default 1500), XNET_SOAK_SKIP_NETNS=1,
#      XNET_SOAK_NETNS_ITERATIONS (default 3), XNET_SOAK_NETNS_SECTIONS,
#      XNET_SOAK_RECEIPT, XNET_SOAK_TOOLS, XNET_SOAK_HOST, XNET_SOAK_STAGE,
#      XNET_SOAK_REMOTE_TOOLS, XNET_SOAK_NETNS_IMAGE, XNET_SOAK_ALLOW_DIRTY=1
set -eu
export COPYFILE_DISABLE=1

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../../.." && pwd)
host=${XNET_SOAK_HOST:-threadripper}
cycles=${XNET_SOAK_CYCLES:-1500}
skip_netns=${XNET_SOAK_SKIP_NETNS:-0}
iterations=${XNET_SOAK_NETNS_ITERATIONS:-3}
sections=${XNET_SOAK_NETNS_SECTIONS:-n3-discovery-migration n3-impairment n3-outage-expiry}
receipt=${XNET_SOAK_RECEIPT:-$root/dev/n5/soak/receipts/soak-model.txt}
raw_receipt=${XNET_SOAK_RAW_RECEIPT:-$root/dev/n5/soak/receipts/soak-model-run.txt}
tool_pin=release-07c42cdadc5a6ecb4aacf157fa3355d5ab8137fb
tools=${XNET_SOAK_TOOLS:-}
if [ -z "$tools" ]; then
  for candidate in "$root/.work/tools/$tool_pin" "$root/../../tools/$tool_pin" "$HOME/repos/laputa-systems/xnet/.work/tools/$tool_pin"; do
    if [ -x "$candidate/xsh" ] && [ -x "$candidate/xsht" ]; then
      tools=$(CDPATH='' cd -- "$candidate" && pwd -P)
      break
    fi
  done
fi
if [ -z "$tools" ] || [ ! -x "$tools/xsh" ] || [ ! -x "$tools/xsht" ]; then
  printf 'run: pinned xsh/xsht pair not found; set XNET_SOAK_TOOLS to the %s directory\n' "$tool_pin" >&2
  exit 1
fi
remote_stage=${XNET_SOAK_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-n5-soak}
remote_tools=${XNET_SOAK_REMOTE_TOOLS:-/home/josh/repos/laputa-systems/xnet/.work/tools/$tool_pin}
image=${XNET_SOAK_NETNS_IMAGE:-xnet-netns:alpine3.25-n3}
allow_dirty=${XNET_SOAK_ALLOW_DIRTY:-0}
run_note=${XNET_SOAK_NOTE:-}
xsh_remote_sha=f3a93bb7f20b83c7bbf1f38fee2abf1546237dfc807b329f457f4083777a7de6
xsht_remote_sha=d022ec7b3406247d65b1c72214b8228ad1c9b2c10e11ef0e511dec2bbc59f7c0

log() { printf '%s\n' "$*" >&2; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

work="$root/.work/tmp/soak-run"
rm -rf "$work"
mkdir -p "$work" "$root/dev/n5/soak/receipts"
commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || printf unknown)
merge_base=$(git -C "$root" merge-base HEAD origin/main 2>/dev/null || printf unknown)
dirty=$(git -C "$root" status --porcelain -- . ':(exclude)dev/n5/soak/receipts' 2>/dev/null || true)
if [ -n "$dirty" ] && [ "$allow_dirty" != 1 ]; then
  printf 'run: source worktree has uncommitted changes outside receipts; commit or set XNET_SOAK_ALLOW_DIRTY=1\n' >&2
  printf '%s\n' "$dirty" >&2
  exit 1
fi

xsh_version=$("$tools/xsh" --version 2>&1)
xsht_version=$("$tools/xsht" --version 2>&1)
xsh_sha=$(sha256_of "$tools/xsh")
xsht_sha=$(sha256_of "$tools/xsht")
uname_local=$(uname -srm)
hostname_local=$(uname -n)

log "local soak cycles=$cycles tools=$tools"
start_s=$(date +%s)
set +e
(cd "$root" && XNET_SOAK_CYCLES="$cycles" PATH="$tools:$PATH" "$tools/xsht" test --nocapture tests/model/soak.xsh) >"$work/soak.log" 2>&1
soak_status=$?
set -e
end_s=$(date +%s)
wall_s=$((end_s - start_s))
cp "$work/soak.log" "$raw_receipt"
if [ "$soak_status" -ne 0 ]; then
  log "local soak failed (exit $soak_status); log $work/soak.log"
  cat "$work/soak.log" >&2
fi

netns_status=0
netns_note=""
image_id=not-built
remote_kernel=not-queried
remote_load_before=not-queried
remote_xsh_version=not-queried
remote_xsh_sha=not-queried
remote_xsht_version=not-queried
remote_xsht_sha=not-queried

if [ "$skip_netns" = 1 ]; then
  netns_note="skipped by XNET_SOAK_SKIP_NETNS=1"
  log "netns soak: $netns_note"
else
  log "netns soak: host=$host iterations=$iterations sections=$sections"
  set +e
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "set -eu
    test -x '$remote_tools/xsh'
    test -x '$remote_tools/xsht'
    xsh_actual=\$(sha256sum '$remote_tools/xsh' | cut -d' ' -f1)
    xsht_actual=\$(sha256sum '$remote_tools/xsht' | cut -d' ' -f1)
    if [ \"\$xsh_actual\" != '$xsh_remote_sha' ]; then
      printf 'remote xsh sha256 mismatch: got %s expected %s\n' \"\$xsh_actual\" '$xsh_remote_sha' >&2
      exit 3
    fi
    if [ \"\$xsht_actual\" != '$xsht_remote_sha' ]; then
      printf 'remote xsht sha256 mismatch: got %s expected %s\n' \"\$xsht_actual\" '$xsht_remote_sha' >&2
      exit 3
    fi
    uname -srm
    cat /proc/loadavg
    rm -rf '$remote_stage'
    mkdir -p '$remote_stage/repo' '$remote_stage/out'
  " > "$work/remote-prepare.log" 2>&1
  prepare_status=$?
  set -e
  if [ "$prepare_status" -ne 0 ]; then
    netns_status=1
    netns_note="remote toolchain verification failed (exit $prepare_status; expected $remote_tools xsh sha256=$xsh_remote_sha)"
    log "netns soak: $netns_note"
    cat "$work/remote-prepare.log" >&2
  else
    remote_kernel=$(sed -n '1p' "$work/remote-prepare.log")
    remote_load_before=$(sed -n '2p' "$work/remote-prepare.log")
    remote_xsh_version=$(ssh -o BatchMode=yes "$host" "'$remote_tools/xsh' --version")
    remote_xsh_sha=$(ssh -o BatchMode=yes "$host" "sha256sum '$remote_tools/xsh' | cut -d' ' -f1")
    remote_xsht_version=$(ssh -o BatchMode=yes "$host" "'$remote_tools/xsht' --version")
    remote_xsht_sha=$(ssh -o BatchMode=yes "$host" "sha256sum '$remote_tools/xsht' | cut -d' ' -f1")
    tar --no-xattrs --exclude='./.work' --exclude='./.git' -cf - -C "$root" . 2>/dev/null |
      ssh -o BatchMode=yes "$host" "tar xf - -C '$remote_stage/repo' 2>/dev/null"
    log "building pinned image $image"
    set +e
    ssh -o BatchMode=yes "$host" "sudo -n docker build --pull=false -t '$image' -f '$remote_stage/repo/tests/netns/Dockerfile' '$remote_stage/repo/tests/netns'" >"$work/image-build.log" 2>&1
    build_status=$?
    set -e
    if [ "$build_status" -ne 0 ]; then
      netns_status=1
      netns_note="image build failed (exit $build_status)"
      log "netns soak: $netns_note"
    else
      image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'")
    fi
  fi
fi

iter=1
while [ "$netns_status" -eq 0 ] && [ "$skip_netns" != 1 ] && [ "$iter" -le "$iterations" ]; do
  log "netns soak iteration $iter/$iterations"
  outdir="$remote_stage/out/iter-$iter"
  ssh -o BatchMode=yes "$host" "mkdir -p '$outdir'"
  load_before=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg")
  iter_start=$(date +%s)
  set +e
  ssh -o BatchMode=yes "$host" "sudo -n docker run --rm --privileged --network none \
    -v '$remote_stage/repo:/xnet:ro' \
    -v '$outdir:/out' \
    -v '$remote_tools/xsh:/xsh:ro' \
    -e XNET_XSH=/xsh \
    -e XNET_RECEIPT_DIR=/out \
    -e XNET_COMMIT='$commit' \
    -e XNET_SOURCE_COMMIT='$merge_base' \
    -e XNET_IMAGE_ID='$image_id' \
    '$image' sh /xnet/tests/netns/n3.sh $sections" >"$work/netns-iter-$iter.log" 2>&1
  iter_status=$?
  set -e
  iter_end=$(date +%s)
  iter_wall=$((iter_end - iter_start))
  load_after=$(ssh -o BatchMode=yes "$host" "cat /proc/loadavg")
  mkdir -p "$root/dev/n5/soak/receipts/netns/iter-$iter"
  if ssh -o BatchMode=yes "$host" "sudo -n chmod -R a+rX '$outdir' 2>/dev/null || true; tar cf - -C '$outdir' ." 2>/dev/null |
    tar xf - -C "$root/dev/n5/soak/receipts/netns/iter-$iter" 2>/dev/null; then
    log "netns iteration $iter receipts copied"
  else
    log "netns iteration $iter receipts copy failed or empty"
  fi
  pass_count=$(grep -c '^PASS:' "$work/netns-iter-$iter.log" 2>/dev/null || true)
  fail_count=$(grep -c '^FAIL:' "$work/netns-iter-$iter.log" 2>/dev/null || true)
  printf 'netns-iter-%s: exit=%s wall_seconds=%s load-avg-before="%s" load-avg-after="%s" pass=%s fail=%s\n' \
    "$iter" "$iter_status" "$iter_wall" "$load_before" "$load_after" "$pass_count" "$fail_count" \
    > "$work/netns-iter-$iter.summary"
  grep -E '^(PASS|FAIL):' "$work/netns-iter-$iter.log" >> "$work/netns-iter-$iter.summary" 2>/dev/null || true
  if [ "$iter_status" -ne 0 ]; then
    netns_status=$iter_status
    netns_note="iteration $iter exited $iter_status"
    log "netns soak failed at iteration $iter (exit $iter_status); log $work/netns-iter-$iter.log"
  fi
  iter=$((iter + 1))
done

if [ "$skip_netns" != 1 ]; then
  if [ "$netns_status" -eq 0 ]; then
    netns_note="passed iterations=$iterations"
  fi
fi

{
  printf '# N5-E-MODEL-001 soak and model gate receipt\n\n'
  printf 'case: N5-E-MODEL-001\n'
  printf 'date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'source-commit: %s\n' "$commit"
  printf 'merge-base-origin-main: %s\n' "$merge_base"
  printf 'source-dirty: %s\n' "$(if [ -n "$dirty" ]; then printf yes; else printf no; fi)"
  if [ -n "$run_note" ]; then printf 'run-note: %s\n' "$run_note"; fi
  printf 'local-host: %s %s\n' "$hostname_local" "$uname_local"
  printf 'local-toolchain: %s\n' "$tools"
  printf 'local-xsh: %s sha256=%s\n' "$xsh_version" "$xsh_sha"
  printf 'local-xsht: %s sha256=%s\n' "$xsht_version" "$xsht_sha"
  printf 'seeds: 20261227 (+ cycle index); XNET_SOAK_CYCLES=%s\n' "$cycles"
  printf 'local-wall-clock-seconds: %s\n' "$wall_s"
  printf 'local-soak-exit: %s\n' "$soak_status"
  printf 'local-raw-log: %s\n\n' "${raw_receipt#$root/}"
  printf '## Virtual-clock soak summary\n'
  grep -E '^soak |^test result:' "$work/soak.log" || true
  printf '\n## Netns soak\n'
  if [ "$skip_netns" = 1 ]; then
    printf 'status: SKIPPED (%s)\n' "$netns_note"
  else
    printf 'status: %s (exit=%s)\n' "$(if [ "$netns_status" -eq 0 ]; then printf PASS; else printf FAIL; fi)" "$netns_status"
    printf 'note: %s\n' "$netns_note"
    printf 'remote-host: %s\n' "$host"
    printf 'remote-kernel-pre: %s\n' "$remote_kernel"
    printf 'remote-load-avg-pre: %s\n' "$remote_load_before"
    printf 'remote-toolchain: %s\n' "$remote_tools"
    printf 'remote-xsh: %s sha256=%s expected-sha256=%s\n' "$remote_xsh_version" "$remote_xsh_sha" "$xsh_remote_sha"
    printf 'remote-xsht: %s sha256=%s expected-sha256=%s\n' "$remote_xsht_version" "$remote_xsht_sha" "$xsht_remote_sha"
    printf 'image: %s built-image-id=%s\n' "$image" "$image_id"
    printf 'sections: %s\n' "$sections"
    printf 'iterations: %s\n' "$iterations"
    i=1
    while [ "$i" -le "$iterations" ]; do
      if [ -f "$work/netns-iter-$i.summary" ]; then
        cat "$work/netns-iter-$i.summary"
      else
        printf 'netns-iter-%s: not-run\n' "$i"
      fi
      i=$((i + 1))
    done
    printf 'raw-netns-receipts: dev/n5/soak/receipts/netns/iter-*\n'
  fi
  printf '\n## Unsupported / not covered\n'
  printf '%s\n' \
    '- Real WAN/internet NAT traversal: the simulator models links/NAT/impairment and the netns soak runs single-host veth/namespace topologies only; no real public underlay or multi-host WAN.' \
    '- macOS dataplane: macOS has no kernel WireGuard/utun adapter in xnet; the macOS receipt covers pure XSH contracts, controller/registry logic and the virtual-clock simulator only. Linux namespace/NAT harnesses require --privileged + kernel WireGuard on threadripper.' \
    '- Long-duration real-time soak: lease/map/path expiry and restart cycles run in deterministic virtual time; netns repeats are bounded real-time runs (n3-outage-expiry uses a 12s lease). Multi-hour wall-clock soak, RSS growth/leak checks, clock drift, NTP steps and host suspend are not measured.' \
    '- No live host enrollment, route, DNS or firewall changes and no production defaults (lab-only, scripted providers only; privileged helper/rootless API are exercised by their own test lanes).' \
    '- Kernel WireGuard/TUN dataplane stress beyond the existing n3 discovery/impairment/outage sections is not covered here (throughput/large-MTU soak belongs to the benchmark lane; multi-relay/HA and synchronous single-connection controller scaling are lab-scope gaps).' \
    '- Other native targets (Alpine aarch64, Linux x86_64 native builds, macOS dataplane) are covered by N5-B, not by this soak receipt; fuzz/parser campaigns are lane F.' \
    '- Simulator tables are per-cycle bounded-state checks (map peers/retired keys, relay bindings/nonces, pending probes, SQLite row counts); OS-level memory limits, allocator behaviour and telemetry are not inspected.'
  printf '\n## Producer defects / observations found\n'
  printf '%s\n' \
    '- Resolved (property vs contract): tests/model/properties.xsh check_relay_ready/check_relay_lost required path counters to stay unchanged across RelayLost/RelayReady even on a kind change, while src/contracts/path.xsh moved() intentionally resets answers/failures to 0 and sets changed_ms == at_ms whenever the kind changes (None<->Relay, and upgrade to Direct). Reproducer from the prior soak run:' \
    '  AssertionError.Failed: assertion failed: violations.is_empty(): cycle=1 path violation at=150 peer=beta trigger=RelayLost relay loss changed counters' \
    '  Fixed in tests/model/properties.xsh to assert the contract (reset on kind change, preserve on no-op ready/lost); regression fixtures in tests/model/path_properties_test.xsh cover Relay(answers>0)->RelayLost->None reset and no-op RelayReady/RelayLost; simulator soak cycles now mix impaired links with a relay outage window in every cycle (profiles 0..3, mixed_cycles counted in the summary line) and assert no path-property violations.' \
    '- Observation: ctrl.update_for returns null when the registry generation matches even if the held map is past its expires_ms; node-side peer lease expiry is enforced from the held map (active_peers/map_live), and recovery requires a registry generation bump (renew). This matches the contract/lease flow and is recorded rather than treated as a defect.' \
    '- Observation: registry route validation (reg.route_config) checks device active/revoked flags but not lease expiry; the controller payload path filters active devices by lease time. The soak refreshes stored routes/zones when a lease expires.'
  printf '\n## Verdict\n'
  overall=PASS
  if [ "$soak_status" -ne 0 ] || [ "$netns_status" -ne 0 ]; then overall=FAIL; fi
  printf 'verdict: %s (local-soak-exit=%s netns-exit=%s)\n' "$overall" "$soak_status" "$netns_status"
} > "$receipt"
printf 'receipt: %s\n' "${receipt#$root/}" >&2
if [ "$soak_status" -ne 0 ] || [ "$netns_status" -ne 0 ]; then
  exit 1
fi
