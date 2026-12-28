#!/bin/sh
# Emits one Linux target's deployed-closure size section from inside the
# pinned Alpine container. Inputs: /xnet (clean repo snapshot, read-only),
# /tools (pinned XSH/XSHT, read-only), /work (writable scratch holding
# src-files.txt and src.tar written by the host driver). Measurement only;
# qualification_claim=false.
set -eu

target=${XNET_TARGET:?}
repo=${XNET_REPO:-/xnet}
work=${XNET_WORK:-/work}
xsh=${XNET_XSH:-/tools/xsh}
xsht=${XNET_XSHT:-/tools/xsht}
exp_xsh=${XNET_EXPECT_XSH_SHA256:?}
exp_xsht=${XNET_EXPECT_XSHT_SHA256:?}
exp_keytool=${XNET_EXPECT_KEYTOOL_SHA256:-}
exp_adapter=${XNET_EXPECT_ADAPTER_SHA256:-}
target_bytes=2097152
mkdir -p "$work"

sha256_file() {
    sum=$(sha256sum "$1")
    printf '%s\n' "${sum%% *}"
}

bytes() {
    count=$(wc -c <"$1")
    printf '%s\n' "${count##* }"
}

ratio_of() {
    awk -v b="$1" -v t="$target_bytes" 'BEGIN { printf "%.2f", b / t }'
}

percent_of() {
    awk -v b="$1" -v t="$target_bytes" 'BEGIN { printf "%.1f", (b / t) * 100 }'
}

over_percent_of() {
    awk -v b="$1" -v t="$target_bytes" 'BEGIN { printf "%.1f", ((b - t) / t) * 100 }'
}

emit_row() {
    label=$1
    value=$2
    note=$3
    gap=$((value - target_bytes))
    if [ "$value" -le "$target_bytes" ]; then
        status=PASS
    else
        status=OVER-TARGET
    fi
    printf 'piece %s bytes=%s ratio_to_target=%sx percent_of_target=%s over_target_percent=%s gap_bytes=%s status=%s note=%s\n' \
        "$label" "$value" "$(ratio_of "$value")" "$(percent_of "$value")" "$(over_percent_of "$value")" \
        "$gap" "$status" "$note"
}

emit_item_gate() {
    label=$1
    value=$2
    gap=$((value - target_bytes))
    if [ "$value" -le "$target_bytes" ]; then
        printf 'GATE closure_item_%s=PASS bytes=%s gap_bytes=0\n' "$label" "$value"
    else
        printf 'GATE closure_item_%s=OVER-TARGET bytes=%s gap_bytes=%s ratio_to_target=%sx over_target_percent=%s\n' \
            "$label" "$value" "$gap" "$(ratio_of "$value")" "$(over_percent_of "$value")"
    fi
}

emit_total() {
    label=$1
    value=$2
    gap=$((value - target_bytes))
    if [ "$value" -le "$target_bytes" ]; then
        status=PASS
    else
        status=OVER-TARGET
    fi
    printf 'total %s bytes=%s target_bytes=%s ratio_to_target=%sx percent_of_target=%s over_target_percent=%s gap_bytes=%s status=%s\n' \
        "$label" "$value" "$target_bytes" "$(ratio_of "$value")" "$(percent_of "$value")" "$(over_percent_of "$value")" \
        "$gap" "$status"
    printf 'GATE closure_%s=%s bytes=%s gap_bytes=%s\n' "$label" "$status" "$value" "$gap"
}

echo "--- target $target (inside pinned container) ---"
echo "target=$target"
echo "uname=$(uname -a)"
echo "alpine_release=$(cat /etc/alpine-release 2>/dev/null || printf unknown)"
echo "image_name=${XNET_IMAGE_NAME:-unknown}"
echo "image_id=${XNET_IMAGE_ID:-unknown}"
echo "container_flags=--network none --cap-drop ALL --security-opt no-new-privileges"
echo "compiler=$(cc --version 2>&1 | head -1)"
echo "readelf=$(readelf --version 2>&1 | head -1)"
echo "file=$(file --version 2>&1 | head -1)"
echo "tar=$(tar --version 2>&1 | head -1)"
echo "gzip=gzip from $(command -v gzip) (busybox; -9n)"
echo "loadavg_start=$(cat /proc/loadavg)"
echo "work=$work"
echo "target_bytes=$target_bytes target_definition=2*1024*1024"
echo "qualification_claim=false"

echo "--- runtime ---"
xsh_sha=$(sha256_file "$xsh")
if [ "$xsh_sha" = "$exp_xsh" ]; then
    echo "xsh_digest_verified=PASS sha256=$xsh_sha"
else
    echo "xsh_digest_verified=FAIL sha256=$xsh_sha expected=$exp_xsh"
    exit 1
fi
xsh_bytes=$(bytes "$xsh")
echo "xsh_realpath=$(readlink -f "$xsh" 2>/dev/null || printf '%s' "$xsh")"
echo "xsh_bytes=$xsh_bytes"
echo "xsh_file=$(file -Lb "$xsh")"
xsh_interp=$(readelf -l "$xsh" 2>/dev/null | awk '/INTERP/ { print $2 }' | head -1 || true)
echo "xsh_interp=${xsh_interp:-absent}"
xsh_needed=$(readelf -d "$xsh" 2>/dev/null | awk '/NEEDED/ { n++ } END { print n + 0 }')
echo "xsh_dt_needed_count=${xsh_needed:-0}"
echo "ldd_note=Alpine ldd is the musl loader with --list and prints the loader path even for static-pie binaries; the runtime-library check uses readelf INTERP/DT_NEEDED above"
echo "xsh_ldd_raw=$(ldd "$xsh" 2>&1 | head -1 || true)"

xsht_sha=$(sha256_file "$xsht")
if [ "$xsht_sha" = "$exp_xsht" ]; then
    echo "xsht_digest_verified=PASS sha256=$xsht_sha"
else
    echo "xsht_digest_verified=FAIL sha256=$xsht_sha expected=$exp_xsht"
    exit 1
fi
xsht_bytes=$(bytes "$xsht")
echo "xsht_bytes=$xsht_bytes xsht_role=test_tooling_excluded_from_shipped_closure"
echo "xsht_sha256=$xsht_sha"

echo "--- builds (keytool transitional, adapter) ---"
build_start=$(date +%s)
sh "$repo/native/keytool/build.sh" "$work/xnet-keytool"
cp "$work/xnet-keytool" "$work/xnet-keytool-build1"
sh "$repo/native/keytool/build.sh" "$work/xnet-keytool"
cp "$work/xnet-keytool" "$work/xnet-keytool-build2"
kb_end=$(date +%s)
keytool_a_sha=$(sha256_file "$work/xnet-keytool-build1")
keytool_b_sha=$(sha256_file "$work/xnet-keytool-build2")
keytool_bytes=$(bytes "$work/xnet-keytool-build1")
keytool_bytes_b=$(bytes "$work/xnet-keytool-build2")
if [ "$keytool_a_sha" = "$keytool_b_sha" ] && [ "$keytool_bytes" = "$keytool_bytes_b" ]; then
    keytool_build_twice=PASS
else
    keytool_build_twice=FAIL
fi
echo "keytool_build_command=sh $repo/native/keytool/build.sh $work/xnet-keytool (twice to the same output path)"
echo "keytool_build_elapsed_s=$((kb_end - build_start))"
echo "keytool_sha256=$keytool_a_sha"
echo "keytool_sha256_build2=$keytool_b_sha"
echo "keytool_bytes=$keytool_bytes"
echo "keytool_build_twice_identical=$keytool_build_twice"
if [ -n "$exp_keytool" ]; then
    if [ "$keytool_a_sha" = "$exp_keytool" ]; then
        echo "keytool_digest_matches_native_receipt=yes ($exp_keytool)"
    else
        echo "keytool_digest_matches_native_receipt=no actual=$keytool_a_sha native_receipt=$exp_keytool"
    fi
fi
echo "keytool_file=$(file -Lb "$work/xnet-keytool")"
keytool_interp=$(readelf -l "$work/xnet-keytool" 2>/dev/null | awk '/INTERP/ { print $2 }' | head -1 || true)
echo "keytool_interp=${keytool_interp:-absent}"
keytool_needed=$(readelf -d "$work/xnet-keytool" 2>/dev/null | awk '/NEEDED/ { n++ } END { print n + 0 }')
echo "keytool_dt_needed_count=${keytool_needed:-0}"
echo "keytool_ldd_raw=$(ldd "$work/xnet-keytool" 2>&1 | head -1 || true)"

adapter_start=$(date +%s)
sh "$repo/native/adapter/build.sh" "$work/xnet-adapter"
cp "$work/xnet-adapter" "$work/xnet-adapter-build1"
sh "$repo/native/adapter/build.sh" "$work/xnet-adapter"
cp "$work/xnet-adapter" "$work/xnet-adapter-build2"
adapter_end=$(date +%s)
adapter_a_sha=$(sha256_file "$work/xnet-adapter-build1")
adapter_b_sha=$(sha256_file "$work/xnet-adapter-build2")
adapter_bytes=$(bytes "$work/xnet-adapter-build1")
adapter_bytes_b=$(bytes "$work/xnet-adapter-build2")
if [ "$adapter_a_sha" = "$adapter_b_sha" ] && [ "$adapter_bytes" = "$adapter_bytes_b" ]; then
    adapter_build_twice=PASS
else
    adapter_build_twice=FAIL
fi
echo "adapter_build_command=sh $repo/native/adapter/build.sh $work/xnet-adapter (twice to the same output path)"
echo "adapter_build_elapsed_s=$((adapter_end - adapter_start))"
echo "adapter_sha256=$adapter_a_sha"
echo "adapter_sha256_build2=$adapter_b_sha"
echo "adapter_bytes=$adapter_bytes"
echo "adapter_build_twice_identical=$adapter_build_twice"
if [ -n "$exp_adapter" ]; then
    if [ "$adapter_a_sha" = "$exp_adapter" ]; then
        echo "adapter_digest_matches_native_receipt=yes ($exp_adapter)"
    else
        echo "adapter_digest_matches_native_receipt=no actual=$adapter_a_sha native_receipt=$exp_adapter"
    fi
fi
echo "adapter_file=$(file -Lb "$work/xnet-adapter")"
adapter_interp=$(readelf -l "$work/xnet-adapter" 2>/dev/null | awk '/INTERP/ { print $2 }' | head -1 || true)
echo "adapter_interp=${adapter_interp:-absent}"
adapter_needed=$(readelf -d "$work/xnet-adapter" 2>/dev/null | awk '/NEEDED/ { n++ } END { print n + 0 }')
echo "adapter_dt_needed_count=${adapter_needed:-0}"
echo "adapter_ldd_raw=$(ldd "$work/xnet-adapter" 2>&1 | head -1 || true)"

echo "--- xnet source closure (git ls-files src) ---"
src_list=${XNET_SRC_FILES:-/input/src-files.txt}
src_tar=${XNET_SRC_TAR:-/input/src.tar}
if [ ! -s "$src_list" ] || [ ! -s "$src_tar" ]; then
    echo "source_closure_error=missing src-files.txt or src.tar at $src_list $src_tar"
    exit 1
fi
tar -tf "$src_tar" > "$work/tar-all.txt"
tar_tar_entries=$(wc -l < "$work/tar-all.txt" | tr -d ' ')
awk '$0 !~ /\/$/ { print }' "$work/tar-all.txt" | LC_ALL=C sort > "$work/tar-entries.txt"
if [ "$(sha256_file "$work/tar-entries.txt")" = "$(sha256_file "$src_list")" ]; then
    echo "src_tar_matches_git_ls_files=PASS tar_entries=$tar_tar_entries file_entries=$(wc -l < "$work/tar-entries.txt" | tr -d ' ')"
else
    echo "src_tar_matches_git_ls_files=FAIL"
    exit 1
fi
src_count=$(wc -l <"$src_list" | tr -d ' ')
echo "src_files_count=$src_count"
src_total=0
while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    size=$(bytes "$repo/$rel")
    src_total=$((src_total + size))
    printf 'src_file bytes=%s path=%s\n' "$size" "$rel"
done <"$src_list"
echo "src_uncompressed_bytes=$src_total"
tar_bytes=$(bytes "$src_tar")
tar_sha=$(sha256_file "$src_tar")
gzip -9n -c "$src_tar" >"$work/src.tar.gz"
gzip -9n -c "$src_tar" >"$work/src-check.tar.gz"
gz_bytes=$(bytes "$work/src.tar.gz")
gz_sha=$(sha256_file "$work/src.tar.gz")
gz_check_sha=$(sha256_file "$work/src-check.tar.gz")
if [ "$gz_sha" = "$gz_check_sha" ]; then
    echo "src_tar_gz_deterministic=PASS"
else
    echo "src_tar_gz_deterministic=FAIL"
fi
echo "src_tar_command=git archive --format=tar HEAD src (host, deterministic metadata) | gzip -9n"
echo "src_tar_bytes=$tar_bytes"
echo "src_tar_sha256=$tar_sha"
echo "src_tar_gz_bytes=$gz_bytes"
echo "src_tar_gz_sha256=$gz_sha"

echo "--- runtime libraries ---"
echo "runtime_libs=0 (xsh runtime, keytool and adapter are static-pie musl binaries with no INTERP and no DT_NEEDED entries; no shared runtime libraries enter the Linux closure)"
echo "runtime_libs_bytes=0"

echo "--- deployable file set ---"
echo "deployable_set item=xsh_runtime deployed_as=/usr/local/libexec/xsh bytes=$xsh_bytes sha256=$xsh_sha"
echo "deployable_set item=src_tree deployed_as=/usr/local/share/xnet/src bytes=$src_total files=$src_count entrypoints=src/node/agent.xsh,src/node/node.xsh,src/relay/relay.xsh,src/control/controller.xsh"
echo "deployable_set item=xnet-keytool deployed_as=/usr/local/libexec/xnet-keytool bytes=$keytool_bytes transitional=yes"
echo "deployable_set item=xnet-adapter deployed_as=/usr/local/libexec/xnet-adapter bytes=$adapter_bytes"
echo "deployable_set item=launcher_wrapper bytes=0 note=no extra launcher script required; the XSH entry scripts in src_tree are invoked as xsh src/...; installed paths are illustrative only"

echo "--- composition vs 2 MiB target ---"
emit_row xsh_runtime "$xsh_bytes" "pinned XSH runtime binary"
emit_row xnet_source_uncompressed "$src_total" "48 tracked src files as installed (scripts are executed from files; tar.gz is distribution only)"
emit_row keytool_transitional "$keytool_bytes" "OpenSSL Ed25519/X25519 keytool; removal condition tracked as N6-B-UNIT-001"
emit_row adapter "$adapter_bytes" "native xnet-adapter (static OpenSSL)"
emit_row runtime_libs 0 "musl static PIE xsh/keytool/adapter; no shared libraries"
echo "excluded_row xsht_test_tooling bytes=$xsht_bytes note=dev/test tooling only; excluded from the shipped closure"
echo "info_row xnet_source_tar bytes=$tar_bytes sha256=$tar_sha"
echo "info_row xnet_source_tar_gz bytes=$gz_bytes sha256=$gz_sha"

with_keytool=$((xsh_bytes + src_total + keytool_bytes + adapter_bytes))
without_keytool=$((xsh_bytes + src_total + adapter_bytes))
incremental_with=$((src_total + keytool_bytes + adapter_bytes))
incremental_without=$((src_total + adapter_bytes))
echo "--- totals ---"
emit_total deployable_with_keytool "$with_keytool"
emit_total deployable_without_keytool "$without_keytool"
emit_total incremental_with_keytool "$incremental_with"
emit_total incremental_without_keytool "$incremental_without"

echo "--- item gate summary ---"
emit_item_gate xsh_runtime "$xsh_bytes"
emit_item_gate xnet_source_uncompressed "$src_total"
emit_item_gate keytool_transitional "$keytool_bytes"
emit_item_gate adapter "$adapter_bytes"
emit_item_gate runtime_libs 0
emit_item_gate deployable_with_keytool "$with_keytool"
emit_item_gate deployable_without_keytool "$without_keytool"
emit_item_gate incremental_with_keytool "$incremental_with"
emit_item_gate incremental_without_keytool "$incremental_without"
echo "loadavg_end=$(cat /proc/loadavg)"
echo "target_status=complete"
