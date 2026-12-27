#!/bin/sh
# Runs inside the throwaway Linux container (mounted at /spike).
set -eu
SPIKE=${SPIKE:-/spike}
OUT=${OUT:-$SPIKE/out}
TOOLS=$SPIKE/tools
export SPIKE OUT TOOLS
cd "$SPIKE"
mkdir -p "$OUT"
cleanup_out() {
    chmod -R a+rX "$OUT" 2>/dev/null || true
    rm -f "$OUT"/*.key "$OUT"/*.csr "$OUT"/*.srl 2>/dev/null || true
}
trap cleanup_out EXIT

echo "== building dev tools =="
gcc -O2 -Wall -Wextra -o "$TOOLS/netmeasure" "$TOOLS/netmeasure.c"
gcc -O2 -Wall -Wextra -o "$TOOLS/pcapcheck" "$TOOLS/pcapcheck.c"
gcc -O2 -Wall -Wextra -o "$TOOLS/adapter" "$TOOLS/adapter.c" -lssl -lcrypto
gcc -O2 -Wall -Wextra -o "$TOOLS/relay" "$TOOLS/relay.c" -lssl -lcrypto
sh "$SPIKE/certs/gen.sh" "$OUT" >"$OUT/cert.txt"

. "$SPIKE/linux/common.sh"
write_full_env >/dev/null

sections=${1:-${SPIKE_SECTIONS:-env interop baseline adapter-direct adapter-relay path-change relay-xsh xsh-adapter userspace userspace-relay}}
for section in $sections; do
    echo "== section: $section =="
    if [ "$section" = env ]; then
        record_env env
        continue
    fi
    script=$(printf '%s' "$section" | tr '-' '_')
    if [ ! -f "$SPIKE/linux/$script.sh" ]; then
        echo "no such section: $section" >&2
        exit 2
    fi
    sh "$SPIKE/linux/$script.sh"
done
echo "== done =="
