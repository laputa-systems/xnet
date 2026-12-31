#!/bin/sh
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

reject() {
  if output=$(env XNET_VM_HOST=local "$@" 2>&1); then
    printf '%s\n' "expected digest rejection" >&2
    exit 1
  fi
  case "$output" in
    *'must be a lowercase SHA-256 digest'*) ;;
    *) printf '%s\n' "$output" >&2; exit 1 ;;
  esac
}

reject XNET_VM_XSH_SHA256=unknown sh "$here/run.sh" lab2-stage
reject XNET_VM_XSH_SHA256=0123456789abcdef sh "$here/run.sh" lab2-stage
reject XNET_VM_ROLLBACK_GEN1_XSH_SHA256=unknown sh "$here/run.sh" lab3-stage
