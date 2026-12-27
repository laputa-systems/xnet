#!/bin/sh
# Builds xnet-keytool: static musl over OpenSSL libcrypto on Linux, Homebrew
# OpenSSL dynamic on macOS. Optional argument selects the output path.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ $# -gt 1 ]; then
    echo "usage: build.sh [OUTPUT_PATH]" >&2
    exit 2
fi
out=${1:-"$here/xnet-keytool"}
cc=${CC:-cc}
system=$(uname -s)
case "$system" in
Linux)
    "$cc" -O2 -Wall -Wextra -static -o "$out" "$here/keytool.c" -lcrypto
    ;;
Darwin)
    prefix=${OPENSSL_PREFIX:-}
    if [ -z "$prefix" ] && command -v brew >/dev/null 2>&1; then
        prefix=$(brew --prefix openssl@4 2>/dev/null || brew --prefix openssl 2>/dev/null || true)
    fi
    if [ -z "$prefix" ] || [ ! -d "$prefix/lib" ]; then
        echo "build.sh: Homebrew OpenSSL not found (set OPENSSL_PREFIX)" >&2
        exit 1
    fi
    "$cc" -O2 -Wall -Wextra -I"$prefix/include" -L"$prefix/lib" \
        -Wl,-rpath,"$prefix/lib" -o "$out" "$here/keytool.c" -lcrypto
    ;;
*)
    echo "build.sh: unsupported platform $system" >&2
    exit 1
    ;;
esac
