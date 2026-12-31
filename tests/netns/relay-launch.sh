#!/bin/sh
set -eu

root=${XNET_ROOT:-/xnet}
xsh=${XNET_XSH:-/xsh}
if [ "${XNET_RELAY_BIN+x}" = x ]; then
  case "$XNET_RELAY_BIN" in
    /*) ;;
    *) printf 'XNET_RELAY_BIN must be an absolute path: %s\n' "$XNET_RELAY_BIN" >&2; exit 1 ;;
  esac
  [ -n "$XNET_RELAY_BIN" ] && [ -f "$XNET_RELAY_BIN" ] && [ -x "$XNET_RELAY_BIN" ] || {
    printf 'invalid XNET_RELAY_BIN: %s\n' "$XNET_RELAY_BIN" >&2
    exit 1
  }
  if [ "${1:-}" = --check ]; then
    digest=$(sha256sum "$XNET_RELAY_BIN")
    printf 'relay-mode=compiled relay-bin=%s sha256=%s\n' "$XNET_RELAY_BIN" "${digest%% *}"
    exit 0
  fi
  exec "$XNET_RELAY_BIN" "$@"
fi
[ -f "$xsh" ] && [ -x "$xsh" ] || { printf 'invalid XNET_XSH: %s\n' "$xsh" >&2; exit 1; }
if [ -f "$root/src/relay/relay.xsh" ]; then
  entry=$root/src/relay/relay.xsh
elif [ -f "$root/src/relay/server.xsh" ]; then
  entry=$root/src/relay/server.xsh
else
  printf '%s\n' 'missing interpreted relay entrypoint' >&2
  exit 1
fi
if [ "${1:-}" = --check ]; then
  printf 'relay-mode=interpreted relay-entry=%s\n' "$entry"
  exit 0
fi
exec "$xsh" "$entry" "$@"
