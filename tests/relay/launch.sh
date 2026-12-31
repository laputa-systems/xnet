#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
launcher=$root/tests/netns/relay-launch.sh
xsh=${XNET_XSH:-/xsh}
base=${XNET_RELAY_TEST_DIR:-$root/.work/tmp}
mkdir -p "$base"
work=$(mktemp -d "$base/relay-launch-XXXXXX")
relay_pid=
cleanup() {
  if [ -n "$relay_pid" ]; then
    kill "$relay_pid" 2>/dev/null || :
    wait "$relay_pid" 2>/dev/null || :
  fi
  rm -rf "$work"
}
on_signal() {
  cleanup
  trap - EXIT "$1"
  kill -s "$1" "$$"
}
trap cleanup EXIT
trap 'on_signal HUP' HUP
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
export XNET_ROOT="$root" XNET_XSH="$xsh" XSH_MODULE_PATH="$root/src"
if XNET_RELAY_BIN="$work/missing" sh "$launcher" --check >"$work/invalid.log" 2>&1; then
  printf '%s\n' 'missing override was accepted' >&2
  exit 1
fi
printf '%s\n' 'not executable' > "$work/not-executable"
if XNET_RELAY_BIN="$work/not-executable" sh "$launcher" --check >"$work/invalid.log" 2>&1; then
  printf '%s\n' 'non-executable override was accepted' >&2
  exit 1
fi
if XNET_RELAY_BIN='' sh "$launcher" --check >"$work/invalid.log" 2>&1; then
  printf '%s\n' 'empty override was accepted' >&2
  exit 1
fi
printf '%s\n' '#!/bin/sh' 'exit 73' > "$work/bad-executable"
chmod +x "$work/bad-executable"
if (cd "$work" && XNET_RELAY_BIN=./bad-executable sh "$launcher" --check) >"$work/invalid.log" 2>&1; then
  printf '%s\n' 'relative override was accepted' >&2
  exit 1
fi
status=0
XNET_RELAY_BIN="$work/bad-executable" sh "$launcher" --config unused >"$work/invalid.log" 2>&1 || status=$?
if [ "$status" != 73 ]; then
  printf 'selected executable failure returned %s, expected 73\n' "$status" >&2
  exit 1
fi
if XNET_RELAY_BIN="$work/missing" "$xsh" "$root/dev/n6/goodput/measure.xsh" >"$work/invalid.log" 2>&1; then
  printf '%s\n' 'goodput accepted missing override' >&2
  exit 1
fi
grep -F 'relay-selection' "$work/invalid.log" >/dev/null
cp "$root/tests/relay/fixtures/ca.pem" "$work/ca.pem"
cp "$root/tests/relay/fixtures/server.pem" "$work/server.pem"
cp "$root/tests/relay/fixtures/server.key" "$work/server.key"
chmod 600 "$work/server.key"
cat > "$work/relay.json" <<EOF
{"relay":"relay-a","listen_host":"127.0.0.1","listen_port":28753,"cert_chain":"$work/server.pem","key":"$work/server.key","grant_key":"Hx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8=","quota_capacity":100000,"quota_per_second":100000,"binding_ms":10000,"endpoints":{"alpha":"192.0.2.10:51820","beta":"192.0.2.11:51821"},"max_connections":8,"handshake_timeout_ms":2000,"idle_timeout_ms":10000}
EOF
chmod 600 "$work/relay.json"
run_relay() {
  mode=$1
  rm -f "$work/stop"
  if [ "$mode" = interpreted ]; then
    (unset XNET_RELAY_BIN; exec sh "$launcher" --config "$work/relay.json" --stop-file "$work/stop") >"$work/$mode.log" 2>&1 &
  else
    XNET_RELAY_BIN=$2 sh "$launcher" --config "$work/relay.json" --stop-file "$work/stop" >"$work/$mode.log" 2>&1 &
  fi
  relay_pid=$!
  ready=0
  attempt=0
  while [ "$attempt" -lt 20 ]; do
    attempt=$((attempt + 1))
    if grep -F 'relay listening=127.0.0.1:28753' "$work/$mode.log" >/dev/null; then ready=1; break; fi
    kill -0 "$relay_pid"
    sleep 1
  done
  [ "$ready" = 1 ]
  if [ -n "${3:-}" ]; then
    "$3" "$work" >"$work/$mode-client.log" 2>&1
  else
    "$xsh" "$root/dev/n6/goodput/relay-launch-client.xsh" -- "$work" >"$work/$mode-client.log" 2>&1
  fi
  : > "$work/stop"
  wait "$relay_pid"
  relay_pid=
  grep -F 'relay summary accepted=3 binds=2 rejections=1 forwarded_frames=1 forwarded_bytes=27 backpressure=0' "$work/$mode.log" > "$work/$mode-summary"
}
run_relay interpreted
if [ "$#" -gt 0 ]; then
  run_relay compiled "$1"
  cmp "$work/interpreted-client.log" "$work/compiled-client.log"
  cmp "$work/interpreted-summary" "$work/compiled-summary"
fi
if [ "$#" -gt 1 ]; then
  run_relay compiled-client "$1" "$2"
  cmp "$work/interpreted-client.log" "$work/compiled-client-client.log"
  cmp "$work/interpreted-summary" "$work/compiled-client-summary"
fi
printf '%s\n' 'relay launcher: selected modes passed; invalid overrides rejected'
