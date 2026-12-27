#!/bin/sh
# Builds the dev spike C tools from committed sources with fixed flags.
# Runs in a fresh throwaway Alpine container (/spike is the staged dev/spike).
# Env: SPIKE=/spike, PASS=<label>.
set -eu
SPIKE=${SPIKE:-/spike}
pass=${1:-1}
out="$SPIKE/repro-out/$pass"
mkdir -p "$out"
apk add --no-cache gcc musl-dev openssl-dev >/dev/null

CFLAGS="-O2 -Wall -Wextra"

echo "== pass $pass =="
echo "container_host=$(hostname)"
echo "kernel=$(uname -r)"
echo "arch=$(uname -m)"
echo "gcc=$(gcc --version | head -1)"
echo "libc=$(ldd --version 2>&1 | head -1)"
echo "cflags=$CFLAGS"
echo "packages=$(apk info -v | grep -E '^(gcc|musl|musl-dev|openssl-dev|openssl|binutils|gmp|mpfr|mpc|zlib|zstd|libgcc)-' | sort | tr '\n' ' ')"

build() {
    name=$1
    src=$2
    shift 2
    src_sha=$(sha256sum "$SPIKE/tools/$src" | cut -d' ' -f1)
    # shellcheck disable=SC2086
    gcc $CFLAGS -o "$out/$name" "$SPIKE/tools/$src" "$@"
    bin_sha=$(sha256sum "$out/$name" | cut -d' ' -f1)
    bin_bytes=$(wc -c <"$out/$name")
    echo "tool=$name source=$src source_sha256=$src_sha binary_sha256=$bin_sha binary_bytes=$bin_bytes"
}

build netmeasure netmeasure.c
build pcapcheck pcapcheck.c
build adapter adapter.c -lssl -lcrypto
build relay relay.c -lssl -lcrypto
