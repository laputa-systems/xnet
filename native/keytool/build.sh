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
case "$(uname -s)" in
Linux)
    "$cc" -O2 -Wall -Wextra -static -o "$out" "$here/keytool.c" -lcrypto
    ;;
Darwin)
    prefix=""
    for candidate in /opt/homebrew/opt/openssl@4 /opt/homebrew/opt/openssl; do
        if [ -d "$candidate" ]; then
            prefix=$candidate
            break
        fi
    done
    if [ -z "$prefix" ]; then
        for candidate in /opt/homebrew/opt/openssl* /usr/local/opt/openssl*; do
            if [ -d "$candidate" ]; then
                prefix=$candidate
                break
            fi
        done
    fi
    if [ -z "$prefix" ]; then
        echo "build.sh: Homebrew OpenSSL not found" >&2
        exit 1
    fi
    "$cc" -O2 -Wall -Wextra -I"$prefix/include" -L"$prefix/lib" \
        -Wl,-rpath,"$prefix/lib" -o "$out" "$here/keytool.c" -lcrypto
    ;;
*)
    echo "build.sh: unsupported platform $(uname -s)" >&2
    exit 1
    ;;
esac
