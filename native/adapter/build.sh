#!/bin/sh
# Builds the static musl xnet-adapter: cc -O2 -Wall -Wextra -static.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$here/xnet-adapter"}
cc=${CC:-cc}
"$cc" -O2 -Wall -Wextra -static -o "$out" "$here/adapter.c"
