#!/bin/sh
# Regenerates the N0-B-UNIT-001 reproducible-build receipt:
#   dev/spike/receipts/reproducible-build.txt
# Builds the dev spike C tools twice in fresh throwaway Alpine containers at
# the pinned digest, rebuilds pinned boringtun-cli in a fresh container, and
# records the XSH pinned-tool SHA-256 boundary verified by dev/check-runtime.xsh.
# Env: XNET_HOST (default threadripper), XNET_STAGE, XSH_DIR, XSH_LINUX_DIR,
#      SKIP_BORINGTUN=1 to skip the (slower) fresh boringtun rebuild.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../.." && pwd)
host=${XNET_HOST:-threadripper}
stage=${XNET_STAGE:-/home/josh/repos/laputa-systems/xnet/.work/tmp/xnet-repro-lane-b}
linux_tools=${XSH_LINUX_DIR:-/home/josh/repos/laputa-systems/xnet/.work/tools/release-34d13701b43f9850420efc98e68b0f87bec74565}
image="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
receipt="$here/receipts/reproducible-build.txt"
raw="$here/receipts/reproducible-build-raw.txt"

version=release-34d13701b43f9850420efc98e68b0f87bec74565
xsh_dir=${XSH_DIR:-}
if [ -z "$xsh_dir" ] && command -v xsh >/dev/null 2>&1 && command -v xsht >/dev/null 2>&1; then
    xsh_dir=$(dirname "$(command -v xsh)")
fi
for cand in "$repo/.work/tools/$version" "$repo/../../../.work/tools/$version" "$HOME/repos/laputa-systems/xnet/.work/tools/$version"; do
    if [ -z "$xsh_dir" ] && [ -x "$cand/xsh" ] && [ -x "$cand/xsht" ]; then
        xsh_dir=$cand
    fi
done

echo "== syncing dev/spike to $host:$stage =="
ssh -o BatchMode=yes "$host" "mkdir -p '$stage'"
tar cf - -C "$here" tools repro-build-inner.sh repro-boringtun-inner.sh README.md | ssh -o BatchMode=yes "$host" "tar xf - -C '$stage' 2>/dev/null"

echo "== verifying pinned image digest =="
image_id=$(ssh -o BatchMode=yes "$host" "sudo -n docker image inspect '$image' --format '{{.Id}}'")
[ "$image_id" = "sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e" ]

run_container() {
    # run_container SCRIPT ARG
    ssh -o BatchMode=yes "$host" \
        "sudo -n docker run --rm --privileged -v '$stage:/spike' -w /spike '$image' sh /spike/$1 $2"
}

echo "== building C tools pass 1 and pass 2 in fresh containers =="
: >"$raw"
run_container repro-build-inner.sh 1 >>"$raw"
run_container repro-build-inner.sh 2 >>"$raw"

bt_line=""
if [ "${SKIP_BORINGTUN:-0}" = 1 ]; then
    bt_line="fresh_boringtun_rebuild=skipped"
else
    echo "== building boringtun-cli in a fresh container =="
    run_container repro-boringtun-inner.sh fresh >>"$raw"
fi

echo "== recording XSH pinned-tool boundary =="
lock_pin() {
    # lock_pin NAME -> prints "name= sha256= version= target= "
    awk -F'"' -v n="$1" '
        $2 == "name" { name = $4 }
        $2 == "version" { ver = $4 }
        $2 == "sha256" { sha = $4 }
        $2 == "target" {
            if (name == n) { print "name=" name " sha256=" sha " version=" ver " target=" $4 }
            name = ""
        }
    ' "$repo/sources.lock.json"
}
xsh_pins=$(lock_pin xsh-x86_64-linux-musl; lock_pin xsh-aarch64-apple-darwin; lock_pin xsht-x86_64-linux-musl; lock_pin xsht-aarch64-apple-darwin)
linux_pins=$(lock_pin xsh-x86_64-linux-musl; lock_pin xsht-x86_64-linux-musl)
host_xsh_sha="missing"
host_xsht_sha="missing"
runtime_check="skipped"
if [ -n "$xsh_dir" ] && [ -x "$xsh_dir/xsh" ] && [ -x "$xsh_dir/xsht" ]; then
    host_xsh_sha=$(shasum -a 256 "$xsh_dir/xsh" | cut -d' ' -f1)
    host_xsht_sha=$(shasum -a 256 "$xsh_dir/xsht" | cut -d' ' -f1)
    if PATH="$xsh_dir:$PATH" "$xsh_dir/xsh" "$repo/dev/check-runtime.xsh" >/dev/null 2>&1; then
        runtime_check="ok exit=0"
    else
        runtime_check="failed"
    fi
fi

# Compare pass 1 and pass 2 tool hashes.
compare_tools() {
    for tool in netmeasure pcapcheck adapter relay; do
        a=$(awk -v t="$tool" '$0 ~ "^tool="t" " { for (i=1;i<=NF;i++) { split($i,kv,"="); if (kv[1]=="binary_sha256") print kv[2] } }' "$raw" | sed -n '1p')
        b=$(awk -v t="$tool" '$0 ~ "^tool="t" " { for (i=1;i<=NF;i++) { split($i,kv,"="); if (kv[1]=="binary_sha256") print kv[2] } }' "$raw" | sed -n '2p')
        asz=$(awk -v t="$tool" '$0 ~ "^tool="t" " { for (i=1;i<=NF;i++) { split($i,kv,"="); if (kv[1]=="binary_bytes") print kv[2] } }' "$raw" | sed -n '1p')
        bsz=$(awk -v t="$tool" '$0 ~ "^tool="t" " { for (i=1;i<=NF;i++) { split($i,kv,"="); if (kv[1]=="binary_bytes") print kv[2] } }' "$raw" | sed -n '2p')
        srcsha=$(awk -v t="$tool" '$0 ~ "^tool="t" " { for (i=1;i<=NF;i++) { split($i,kv,"="); if (kv[1]=="source_sha256") print kv[2] } }' "$raw" | sed -n '1p')
        if [ -n "$a" ] && [ "$a" = "$b" ] && [ "$asz" = "$bsz" ]; then
            match="match"
        else
            match="DIFFER"
        fi
        echo "c_tool tool=$tool source_sha256=$srcsha pass1_sha256=$a pass2_sha256=$b bytes=$asz match=$match"
    done
}

bt_old=03cae4f5f27d090d0f7f94097141105cc53cbb020c5adbb2c562b8a39670b72e
bt_fresh=$(awk -F= '$1 == "binary_sha256" { print $2 }' "$raw" | tail -1)
bt_fresh_bytes=$(awk -F= '$1 == "binary_bytes" { print $2 }' "$raw" | tail -1)
if [ -z "$bt_fresh" ]; then
    bt_match="not-built"
elif [ "$bt_fresh" = "$bt_old" ]; then
    bt_match="match"
else
    bt_match="DIFFER"
fi

{
    echo "== N0-B-UNIT-001 reproducible native build receipt =="
    echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "image=$image"
    echo "image_id=$image_id"
    echo "host=${host}"
    echo "regenerate=sh dev/spike/reproducible-build.sh"
    echo "source_sha256_manifest:"
    sha256sum "$here/tools/adapter.c" "$here/tools/relay.c" "$here/tools/netmeasure.c" "$here/tools/pcapcheck.c" \
        "$here/repro-build-inner.sh" "$here/repro-boringtun-inner.sh" | sed 's|'"$here"'/||'
    echo "c_tool_flags=-O2 -Wall -Wextra"
    echo "c_tool_comparison:"
    compare_tools
    echo "boringtun_recorded_binary_sha256=$bt_old"
    echo "boringtun_fresh_binary_sha256=${bt_fresh:-not-built}"
    echo "boringtun_fresh_binary_bytes=${bt_fresh_bytes:-not-built}"
    echo "boringtun_match=$bt_match"
    echo "xsh_pins:"
    printf '%s\n' "$xsh_pins" | sed 's/^/  /'
    echo "host_xsh_sha256=$host_xsh_sha"
    echo "host_xsht_sha256=$host_xsht_sha"
    echo "dev_check_runtime=$runtime_check"
    echo "raw_passes:"
    sed 's/^/  /' "$raw"
} >"$receipt"

rm -f "$raw"
cat "$receipt"
echo "wrote $receipt"
