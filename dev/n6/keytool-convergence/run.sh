#!/bin/sh
# Keytool convergence feature probe driver (case N6-B-UNIT-001).
#
# Single candidate:
#   XSH_BIN=/path/to/xsh [OUT=receipt.txt] dev/n6/keytool-convergence/run.sh
#   Prints the feature/check table; writes a full receipt to OUT when set.
# Default (no XSH_BIN):
#   Probes the pinned 8303f25fb darwin pair and the latest published XSH
#   release darwin pair, writing receipts/probe-8303f25fb.txt and
#   receipts/probe-latest.txt.
# Optional overrides: XSHT_BIN, XSH_PINNED_DIR, XSH_LATEST_TAG, XSH_LATEST_DIR,
# XSH_TOOLS_DIR.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$here/../../.." && pwd)
probe="$here/feature-probe.xsh"
receipts="$here/receipts"

common=$(git -C "$repo" rev-parse --git-common-dir 2>/dev/null || true)
main_root=$repo
if [ -n "$common" ]; then
    case "$common" in
    /*) main_root=$(CDPATH='' cd -- "$(dirname -- "$common")" && pwd) ;;
    *) main_root=$(CDPATH='' cd -- "$repo/$(dirname -- "$common")" && pwd) ;;
    esac
fi

scratch="$repo/.work/tmp/keytool-convergence-$$"
probe_tmp="$scratch/tmp"
mkdir -p "$probe_tmp"
trap 'rm -rf "$scratch"' 0 1 2 15

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

verify_sha256() {
    dir=$1
    file=$2
    if command -v shasum >/dev/null 2>&1; then
        (cd "$dir" && shasum -a 256 -c "$file")
    else
        (cd "$dir" && sha256sum -c "$file")
    fi
}

find_xsht() {
    candidate_xsh=$1
    if [ -n "${XSHT_BIN:-}" ]; then
        printf '%s\n' "$XSHT_BIN"
        return 0
    fi
    dir=$(dirname -- "$candidate_xsh")
    base=$(basename -- "$candidate_xsh")
    if [ -x "$dir/xsht" ]; then
        printf '%s\n' "$dir/xsht"
        return 0
    fi
    case "$base" in
    xsh-*) paired="xsht-${base#xsh-}" ;;
    *) paired="" ;;
    esac
    if [ -n "$paired" ] && [ -x "$dir/$paired" ]; then
        printf '%s\n' "$dir/$paired"
        return 0
    fi
    printf '%s\n' ""
}

keytool_bin=""
keytool_build_status=failed
if (cd "$repo" && sh native/keytool/build.sh "$scratch/xnet-keytool" \
    >"$scratch/keytool-build.out" 2>"$scratch/keytool-build.err"); then
    keytool_bin="$scratch/xnet-keytool"
    keytool_build_status=ok
fi

# run_probe LABEL XSH XSHT KEYTOOL OUT
# Writes the full receipt to OUT and stores the table body at $scratch/LABEL.body.
run_probe() {
    label=$1
    xsh=$2
    xsht=$3
    keytool=$4
    out=$5
    body="$scratch/$label.body"
    err="$scratch/$label.err"
    if [ -n "$keytool" ]; then
        probe_cmd_literal="TMPDIR=$probe_tmp \"$xsh\" \"$probe\" -- \"$xsh\" \"$keytool\""
        if TMPDIR="$probe_tmp" "$xsh" "$probe" -- "$xsh" "$keytool" >"$body" 2>"$err"; then
            code=0
        else
            code=$?
        fi
    else
        probe_cmd_literal="TMPDIR=$probe_tmp \"$xsh\" \"$probe\" -- \"$xsh\""
        if TMPDIR="$probe_tmp" "$xsh" "$probe" -- "$xsh" >"$body" 2>"$err"; then
            code=0
        else
            code=$?
        fi
    fi

    mkdir -p "$(dirname -- "$out")"
    {
        echo "== xnet N6 keytool convergence feature probe =="
        echo "label=$label"
        echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "xnet-commit=$(git -C "$repo" rev-parse HEAD)"
        echo "xnet-branch=$(git -C "$repo" rev-parse --abbrev-ref HEAD)"
        echo "host=$(uname -srm)"
        echo "host-arch=$(uname -m)"
        echo "xsh-bin=$xsh"
        xsh_version=$("$xsh" --version 2>&1 | awk 'NR==1 {print; exit}' || true)
        echo "xsh-version=$xsh_version"
        echo "sha256-xsh=$(hash_file "$xsh")"
        if [ -n "$xsht" ] && [ -x "$xsht" ]; then
            echo "xsht-bin=$xsht"
            xsht_version=$("$xsht" --version 2>&1 | awk 'NR==1 {print; exit}' || true)
            echo "xsht-version=$xsht_version"
            echo "sha256-xsht=$(hash_file "$xsht")"
        else
            echo "xsht-bin=absent"
        fi
        if [ -n "$keytool" ]; then
            echo "keytool-bin=$keytool"
            echo "sha256-keytool=$(hash_file "$keytool")"
        else
            echo "keytool-bin=absent"
        fi
        echo "keytool-build=$keytool_build_status"
        if [ -s "$scratch/keytool-build.err" ]; then
            keytool_error=$(tr '\n' ' ' <"$scratch/keytool-build.err")
            echo "keytool-build-stderr=$keytool_error"
        fi
        echo "keytool-contract=wg-keygen(wg_private,wg_public); wg-public(wg_public); ed-keygen(ed_seed,ed_public); ed-public(ed_public); ed-sign(signature); base64 key=value stdout lines"
        echo "keytool-clamping=wg-keygen clamps private in keytool.c; wg-public loads raw 32 bytes and OpenSSL X25519 clamps per RFC 7748"
        if [ "$label" = latest ]; then
            echo "latest-tag=$latest_tag"
            echo "latest-asset-dir=$latest_dir"
            echo "latest-source=$latest_source"
            echo "latest-sidecar-verify=$latest_verified"
            echo "latest-fetch-command=gh release download -R laputa-systems/xsh $latest_tag -D $latest_dir -p xsh-$latest_tag-$darwin_suffix -p xsh-$latest_tag-$darwin_suffix.sha256 -p xsht-$latest_tag-$darwin_suffix -p xsht-$latest_tag-$darwin_suffix.sha256"
            echo "latest-verify-command=(cd $latest_dir && shasum -a 256 -c xsh-$latest_tag-$darwin_suffix.sha256 xsht-$latest_tag-$darwin_suffix.sha256)"
        fi
        echo "commands:"
        echo "  cd $repo && sh native/keytool/build.sh $scratch/xnet-keytool"
        echo "  $probe_cmd_literal"
        if [ -n "$xsht" ] && [ -x "$xsht" ]; then
            for query in module:crypto search:ed25519 search:x25519 search:chacha search:poly1305; do
                echo "  \"$xsht\" api $query"
            done
        fi
        if [ "$label" = latest ] && [ "$latest_source" = download ]; then
            echo "  gh release download -R laputa-systems/xsh $latest_tag -D $latest_dir -p xsh-$latest_tag-$darwin_suffix -p xsh-$latest_tag-$darwin_suffix.sha256 -p xsht-$latest_tag-$darwin_suffix -p xsht-$latest_tag-$darwin_suffix.sha256"
            echo "  chmod +x $latest_dir/xsh-$latest_tag-$darwin_suffix $latest_dir/xsht-$latest_tag-$darwin_suffix"
        fi
        if [ "$label" = latest ] && [ "$latest_verified" = ok ]; then
            echo "  (cd $latest_dir && shasum -a 256 -c xsh-$latest_tag-$darwin_suffix.sha256 xsht-$latest_tag-$darwin_suffix.sha256)"
        fi
        echo "== xsht api surface =="
        if [ -n "$xsht" ] && [ -x "$xsht" ]; then
            for query in module:crypto search:ed25519 search:x25519 search:chacha search:poly1305; do
                echo "# query: xsht api $query"
                if "$xsht" api "$query" 2>&1; then
                    :
                else
                    echo "# query-exit=$?"
                fi
            done
        else
            echo "xsht=absent"
        fi
        echo "== feature probe stdout =="
        cat "$body"
        if [ -s "$err" ]; then
            echo "== feature probe stderr =="
            cat "$err"
        fi
        echo "probe-exit=$code"
    } >"$out"
    return "$code"
}

xsh_in=${XSH_BIN:-}
out_in=${OUT:-}
if [ $# -ge 1 ] && [ -z "$xsh_in" ]; then
    xsh_in=$1
fi
if [ $# -ge 2 ] && [ -z "$out_in" ]; then
    out_in=$2
fi

if [ -n "$xsh_in" ]; then
    xsht_in=$(find_xsht "$xsh_in")
    out_path=$out_in
    if [ -z "$out_path" ]; then
        out_path="$scratch/single-receipt.txt"
    fi
    if run_probe candidate "$xsh_in" "$xsht_in" "$keytool_bin" "$out_path"; then
        rc=0
    else
        rc=$?
    fi
    cat "$scratch/candidate.body"
    exit "$rc"
fi

pinned_dir=${XSH_PINNED_DIR:-}
if [ -z "$pinned_dir" ]; then
    for candidate in \
        "$repo/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad" \
        "$main_root/.work/tools/release-8303f25fb8bbb90a7e740ec895511c4a959f67ad"; do
        if [ -x "$candidate/xsh" ]; then
            pinned_dir=$candidate
            break
        fi
    done
fi
if [ -z "$pinned_dir" ] || [ ! -x "$pinned_dir/xsh" ]; then
    echo "run.sh: pinned 8303f25fb xsh pair not found; set XSH_PINNED_DIR" >&2
    exit 2
fi

latest_tag=${XSH_LATEST_TAG:-}
if [ -z "$latest_tag" ]; then
    latest_tag=$(gh release list -R laputa-systems/xsh --limit 1 2>/dev/null | awk 'NR==1 {print $1}' || true)
fi
if [ -z "$latest_tag" ]; then
    latest_tag=release-1686b0f62c31e0207204fd186e3462ca664cea28
fi

host_system=$(uname -s)
host_arch=$(uname -m)
if [ "$host_system" = Darwin ] && [ "$host_arch" = arm64 ]; then
    darwin_suffix=aarch64-apple-darwin
else
    echo "run.sh: latest darwin pair probe requires Darwin arm64 (host is $host_system $host_arch)" >&2
    exit 2
fi

latest_dir=${XSH_LATEST_DIR:-}
if [ -z "$latest_dir" ]; then
    for candidate in \
        "$repo/.work/tools/$latest_tag" \
        "$main_root/.work/tools/$latest_tag"; do
        if [ -x "$candidate/xsh-$latest_tag-$darwin_suffix" ]; then
            latest_dir=$candidate
            break
        fi
    done
fi
latest_source=cached
if [ -z "$latest_dir" ]; then
    latest_dir="$main_root/.work/tools/$latest_tag"
    latest_source=download
    mkdir -p "$latest_dir"
    gh release download -R laputa-systems/xsh "$latest_tag" -D "$latest_dir" \
        -p "xsh-$latest_tag-$darwin_suffix" \
        -p "xsh-$latest_tag-$darwin_suffix.sha256" \
        -p "xsht-$latest_tag-$darwin_suffix" \
        -p "xsht-$latest_tag-$darwin_suffix.sha256"
    chmod +x "$latest_dir/xsh-$latest_tag-$darwin_suffix" "$latest_dir/xsht-$latest_tag-$darwin_suffix"
fi
latest_verified=absent
if [ -f "$latest_dir/xsh-$latest_tag-$darwin_suffix.sha256" ] && [ -f "$latest_dir/xsht-$latest_tag-$darwin_suffix.sha256" ]; then
    verify_sha256 "$latest_dir" "xsh-$latest_tag-$darwin_suffix.sha256"
    verify_sha256 "$latest_dir" "xsht-$latest_tag-$darwin_suffix.sha256"
    latest_verified=ok
fi
latest_xsh="$latest_dir/xsh-$latest_tag-$darwin_suffix"
latest_xsht="$latest_dir/xsht-$latest_tag-$darwin_suffix"

overall=0
if run_probe 8303f25fb "$pinned_dir/xsh" "$pinned_dir/xsht" "$keytool_bin" "$receipts/probe-8303f25fb.txt"; then
    :
else
    overall=$?
fi
if run_probe latest "$latest_xsh" "$latest_xsht" "$keytool_bin" "$receipts/probe-latest.txt"; then
    :
else
    overall=$?
fi

echo "--- probe-8303f25fb ---"
cat "$scratch/8303f25fb.body"
echo "--- probe-latest ---"
cat "$scratch/latest.body"
echo "receipts: $receipts/probe-8303f25fb.txt $receipts/probe-latest.txt"
exit "$overall"
