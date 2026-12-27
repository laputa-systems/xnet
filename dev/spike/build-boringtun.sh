#!/bin/sh
# Builds the pinned boringtun-cli binary inside the throwaway Alpine container.
# Reproducible inputs: Alpine image digest (caller), boringtun commit/tarball
# sha256 below, Cargo.lock from that commit, and the Alpine rust/cargo packages.
set -eu
SPIKE=${SPIKE:-/spike}
OUT=${OUT:-$SPIKE/out}
BORINGTUN_COMMIT=6dcc889a95ad82400932f785d874421d70308195
BORINGTUN_SHA256=78e479f0e494e77220921ff778a5e26e63f19d6d1af42d2363f8e9f522322cb4
URL="https://github.com/cloudflare/boringtun/archive/${BORINGTUN_COMMIT}.tar.gz"
mkdir -p "$SPIKE/cache" "$SPIKE/bin" "$OUT"
if [ ! -s "$SPIKE/cache/boringtun.tar.gz" ]; then
    curl -fsSL --retry 3 --max-time 300 -o "$SPIKE/cache/boringtun.tar.gz" "$URL"
fi
echo "$BORINGTUN_SHA256  $SPIKE/cache/boringtun.tar.gz" | sha256sum -c -
apk add --no-cache cargo rust gcc musl-dev >/dev/null
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar xzf "$SPIKE/cache/boringtun.tar.gz" -C "$work"
src="$work/boringtun-${BORINGTUN_COMMIT}"
lock_sha=$(sha256sum "$src/Cargo.lock" | cut -d' ' -f1)
(
    cd "$src"
    cargo build --release --locked -p boringtun-cli
)
cp "$src/target/release/boringtun-cli" "$SPIKE/bin/boringtun-cli"
chmod 755 "$SPIKE/bin/boringtun-cli"
bin_sha=$(sha256sum "$SPIKE/bin/boringtun-cli" | cut -d' ' -f1)
bin_size=$(wc -c <"$SPIKE/bin/boringtun-cli")
{
    echo "== boringtun build receipt =="
    echo "commit=$BORINGTUN_COMMIT"
    echo "url=$URL"
    echo "tarball_sha256=$BORINGTUN_SHA256"
    echo "cargo_lock_sha256=$lock_sha"
    echo "rustc=$(rustc --version)"
    echo "cargo=$(cargo --version)"
    echo "target=$(rustc -vV | sed -n 's/^host: //p')"
    echo "binary_sha256=$bin_sha"
    echo "binary_bytes=$bin_size"
    apk info -v | grep -E '^(cargo|rust|gcc|musl-dev)-' | sort
} | tee "$OUT/boringtun-build.txt"
