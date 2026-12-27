#!/bin/sh
# Rebuilds pinned boringtun-cli in a fresh throwaway Alpine container and prints
# the resulting binary hash, so the recorded spike receipt can be re-checked.
# Env: SPIKE=/spike, PASS=<label>.
set -eu
SPIKE=${SPIKE:-/spike}
pass=${1:-1}
out="$SPIKE/repro-bt/$pass"
mkdir -p "$out" "$SPIKE/cache"
BORINGTUN_COMMIT=6dcc889a95ad82400932f785d874421d70308195
BORINGTUN_SHA256=78e479f0e494e77220921ff778a5e26e63f19d6d1af42d2363f8e9f522322cb4
URL="https://github.com/cloudflare/boringtun/archive/${BORINGTUN_COMMIT}.tar.gz"
if [ ! -s "$SPIKE/cache/boringtun.tar.gz" ]; then
    apk add --no-cache curl ca-certificates >/dev/null
    curl -fsSL --retry 3 --max-time 300 -o "$SPIKE/cache/boringtun.tar.gz" "$URL"
fi
echo "$BORINGTUN_SHA256  $SPIKE/cache/boringtun.tar.gz" | sha256sum -c - >/dev/null
apk add --no-cache cargo rust gcc musl-dev >/dev/null
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar xzf "$SPIKE/cache/boringtun.tar.gz" -C "$work"
src="$work/boringtun-${BORINGTUN_COMMIT}"
lock_sha=$(sha256sum "$src/Cargo.lock" | cut -d' ' -f1)
(
    cd "$src"
    cargo build --release --locked -p boringtun-cli >/dev/null 2>&1
)
cp "$src/target/release/boringtun-cli" "$out/boringtun-cli"
bin_sha=$(sha256sum "$out/boringtun-cli" | cut -d' ' -f1)
bin_bytes=$(wc -c <"$out/boringtun-cli")
echo "== boringtun pass $pass =="
echo "container_host=$(hostname)"
echo "workdir=$work/boringtun-${BORINGTUN_COMMIT}"
echo "commit=$BORINGTUN_COMMIT"
echo "tarball_sha256=$BORINGTUN_SHA256"
echo "cargo_lock_sha256=$lock_sha"
echo "rustc=$(rustc --version)"
echo "cargo=$(cargo --version)"
echo "target=$(rustc -vV | sed -n 's/^host: //p')"
echo "binary_sha256=$bin_sha"
echo "binary_bytes=$bin_bytes"
echo "packages=$(apk info -v | grep -E '^(cargo|rust|gcc|musl-dev|musl)-' | sort | tr '\n' ' ')"
