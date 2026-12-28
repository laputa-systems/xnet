#!/bin/sh
# Runs the N5-E-FUZZ-001 campaign under the pinned XSH/XSHT pair, inside the
# pinned Alpine container or on a local host. Arguments: seeds rounds.
# Records host/tool identity, the focused tests, and the bounded long campaign
# with its wall-clock seconds; any failed command makes the script exit nonzero.
set -eu
seeds=${1:?seeds are required}
rounds=${2:?rounds are required}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"

echo "host_os_kernel=$(uname -srm)"
if [ -f /etc/alpine-release ]; then
  echo "alpine_release=$(cat /etc/alpine-release)"
fi
if command -v sw_vers >/dev/null 2>&1; then
  echo "macos_version=$(sw_vers -productVersion 2>/dev/null || true)"
fi
xsh_path=$(command -v xsh)
xsht_path=$(command -v xsht)
echo "xsh_path=$xsh_path"
echo "xsht_path=$xsht_path"
echo "xsh_version=$(xsh --version 2>&1 | head -1)"
echo "xsht_version=$(xsht --version 2>&1 | head -1)"
if command -v sha256sum >/dev/null 2>&1; then
  echo "xsh_sha256=$(sha256sum "$xsh_path" | cut -d' ' -f1)"
  echo "xsht_sha256=$(sha256sum "$xsht_path" | cut -d' ' -f1)"
else
  echo "xsh_sha256=$(shasum -a 256 "$xsh_path" | cut -d' ' -f1)"
  echo "xsht_sha256=$(shasum -a 256 "$xsht_path" | cut -d' ' -f1)"
fi
echo "repo=$root"

fail=0
echo "--- command: xsht check . ---"
xsht check . 2>&1 || fail=1

echo "--- command: xsht test --nocapture tests/model/fuzz.xsh tests/model/fuzz_campaign.xsh ---"
xsht test --nocapture tests/model/fuzz.xsh tests/model/fuzz_campaign.xsh 2>&1 || fail=1

echo "--- command: XNET_FUZZ_SEEDS=$seeds XNET_FUZZ_ROUNDS=$rounds xsht test --timeout 150s --nocapture tests/model/fuzz_campaign.xsh ---"
started=$(date +%s)
rc=0
XNET_FUZZ_SEEDS="$seeds" XNET_FUZZ_ROUNDS="$rounds" xsht test --timeout 150s --nocapture tests/model/fuzz_campaign.xsh 2>&1 || rc=$?
finished=$(date +%s)
echo "campaign_rc=$rc"
echo "wall_clock_seconds=$((finished - started))"
if [ "$rc" -ne 0 ]; then
  fail=1
fi
exit "$fail"
