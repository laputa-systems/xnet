#!/bin/sh
# Dev-only keytool selftest: builds twice, runs RFC 8032/7748 vectors,
# keygen consistency, strict base64 failures and an OpenSSL signature check.
# Usage: keytool-checks.sh ROOT WORKDIR
set -eu
root=${1:?root}
work=${2:?workdir}
mkdir -p "$work"
w="$work/keytool-check"
rm -rf "$w"
mkdir -p "$w"

passes=0
failures=0
pass() {
    passes=$((passes + 1))
    echo "PASS $1"
}
fail() {
    failures=$((failures + 1))
    echo "FAIL $1"
}

sha256_file() {
    sum=$(sha256sum "$1")
    printf '%s\n' "${sum%% *}"
}

file_size() {
    count=$(wc -c <"$1")
    printf '%s\n' "${count##* }"
}

first_line() {
    IFS= read -r line <"$1" || true
    printf '%s\n' "$line"
}

expect_eq() {
    label=$1
    expected=$2
    actual=$3
    if [ "$expected" = "$actual" ]; then
        pass "$label"
    else
        echo "  expected=[$expected] actual=[$actual]"
        fail "$label"
    fi
}

expect_reject() {
    label=$1
    shift
    if "$@" >"$w/reject.out" 2>"$w/reject.err"; then
        fail "$label accepted"
    elif [ ! -s "$w/reject.err" ]; then
        fail "$label missing stderr"
    else
        pass "$label"
    fi
}

os_name=$(uname -s)
arch_name=$(uname -m)
kernel_name=$(uname -r)
printf 'platform=%s %s kernel=%s\n' "$os_name" "$arch_name" "$kernel_name"
if command -v gcc >/dev/null 2>&1; then
    gcc --version >"$w/cc.version" 2>/dev/null || true
    cc_version=$(first_line "$w/cc.version")
    printf 'gcc_version=%s\n' "$cc_version"
elif command -v cc >/dev/null 2>&1; then
    cc --version >"$w/cc.version" 2>/dev/null || true
    cc_version=$(first_line "$w/cc.version")
    printf 'cc_version=%s\n' "$cc_version"
fi

sh "$root/native/keytool/build.sh" "$w/xnet-keytool"
hash1=$(sha256_file "$w/xnet-keytool")
rm -f "$w/xnet-keytool"
sh "$root/native/keytool/build.sh" "$w/xnet-keytool"
hash2=$(sha256_file "$w/xnet-keytool")
echo "keytool_sha256_build1=$hash1"
echo "keytool_sha256_build2=$hash2"
if [ "$hash1" = "$hash2" ]; then
    pass "build_twice_identical"
else
    fail "build_twice_identical"
fi
KT=$w/xnet-keytool
keytool_size=$(file_size "$KT")
echo "keytool_size=$keytool_size"
if command -v readelf >/dev/null 2>&1; then
    readelf_out=$(readelf -l "$KT" 2>/dev/null || true)
    case "$readelf_out" in
    *INTERP*)
        echo "keytool_interp=present"
        fail "keytool_static_link"
        ;;
    *)
        echo "keytool_interp=absent"
        pass "keytool_static_link"
        ;;
    esac
else
    echo "SKIP keytool_static_link reason=no_readelf"
fi

if [ "$os_name" = Darwin ]; then
    ossl_prefix=${OPENSSL_PREFIX:-}
    if [ -z "$ossl_prefix" ] && command -v brew >/dev/null 2>&1; then
        ossl_prefix=$(brew --prefix openssl@4 2>/dev/null || brew --prefix openssl 2>/dev/null || true)
    fi
    if [ -z "$ossl_prefix" ]; then
        echo "keytool-checks: Homebrew OpenSSL prefix not found" >&2
        exit 1
    fi
    ${CC:-cc} -O2 -Wall -Wextra -I"$root/native/keytool" -I"$ossl_prefix/include" \
        -L"$ossl_prefix/lib" -Wl,-rpath,"$ossl_prefix/lib" -o "$w/base64_checks" \
        "$root/dev/native/base64_checks.c" -lcrypto
else
    ${CC:-cc} -O2 -Wall -Wextra -I"$root/native/keytool" -o "$w/base64_checks" \
        "$root/dev/native/base64_checks.c" -lcrypto
fi
if "$w/base64_checks" >"$w/base64_checks.log" 2>&1; then
    cat "$w/base64_checks.log"
    pass "base64_checks_overall"
else
    cat "$w/base64_checks.log"
    fail "base64_checks_overall"
fi

ED_SEED='nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A='
ED_PUBLIC='11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='
ED_SIGNATURE='5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw=='
X25519_PRIVATE='dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo='
X25519_PUBLIC='hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo='

got=$("$KT" ed-public "$ED_SEED")
expect_eq "rfc8032_vector1_ed_public" "ed_public=$ED_PUBLIC" "$got"
: >"$w/empty.bin"
got=$("$KT" ed-sign "$ED_SEED" "$w/empty.bin")
expect_eq "rfc8032_vector1_empty_signature" "signature=$ED_SIGNATURE" "$got"
got=$("$KT" wg-public "$X25519_PRIVATE")
expect_eq "rfc7748_x25519_vector" "wg_public=$X25519_PUBLIC" "$got"

expect_reject "reject_wrong_length_base64" "$KT" wg-public 'AAAA'
expect_reject "reject_invalid_base64_char" "$KT" wg-public \
    'dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo!'
expect_reject "reject_noncanonical_base64_padding" "$KT" wg-public \
    'dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCp='
expect_reject "reject_unknown_command" "$KT" unknown-command

"$KT" ed-keygen >"$w/edgen.txt"
seed2=$(sed -n 's/^ed_seed=//p' "$w/edgen.txt")
public2=$(sed -n 's/^ed_public=//p' "$w/edgen.txt")
if [ -n "$seed2" ] && [ -n "$public2" ]; then
    pass "ed_keygen_fields_present"
else
    fail "ed_keygen_fields_present"
fi
got=$("$KT" ed-public "$seed2")
expect_eq "ed_keygen_public_matches_seed" "ed_public=$public2" "$got"
printf 'xnet-keytool-selftest message\n' >"$w/message.bin"
sig_out=$("$KT" ed-sign "$seed2" "$w/message.bin")
sig2=${sig_out#signature=}
sig_out=$("$KT" ed-sign "$seed2" "$w/message.bin")
sig2b=${sig_out#signature=}
if [ "${#sig2}" -eq 88 ]; then
    pass "ed_sign_base64_length_88"
else
    fail "ed_sign_base64_length_88"
fi
expect_eq "ed_sign_deterministic" "$sig2" "$sig2b"
expect_reject "ed_sign_missing_file" "$KT" ed-sign "$seed2" "$w/missing.bin"

OSSL=""
if [ -n "${OPENSSL_BIN:-}" ] && [ -x "${OPENSSL_BIN}" ]; then
    OSSL=$OPENSSL_BIN
elif [ "$os_name" = Darwin ] && command -v brew >/dev/null 2>&1; then
    ossl_cli=$(brew --prefix openssl@4 2>/dev/null || true)
    if [ -n "$ossl_cli" ] && [ -x "$ossl_cli/bin/openssl" ]; then
        OSSL=$ossl_cli/bin/openssl
    fi
fi
if [ -z "$OSSL" ] && command -v openssl >/dev/null 2>&1; then
    OSSL=$(command -v openssl)
fi
if [ -n "$OSSL" ]; then
    ossl_version=$("$OSSL" version)
    echo "openssl_cli=$ossl_version"
    case "$ossl_version" in
    *LibreSSL*)
        echo "SKIP openssl_signature_verify reason=libressl"
        ;;
    *)
        printf '%s' "$public2" >"$w/pub.b64"
        base64 -d <"$w/pub.b64" >"$w/pub.raw"
        {
            printf '\060\052\060\005\006\003\053\145\160\003\041\000'
            cat "$w/pub.raw"
        } >"$w/pub.der"
        if "$OSSL" pkey -pubin -inform DER -in "$w/pub.der" -out "$w/pub.pem" \
            >/dev/null 2>&1; then
            printf '%s' "$sig2" >"$w/sig.b64"
            base64 -d <"$w/sig.b64" >"$w/sig.bin"
            if "$OSSL" pkeyutl -verify -pubin -inkey "$w/pub.pem" -rawin \
                -in "$w/message.bin" -sigfile "$w/sig.bin" >/dev/null 2>&1; then
                pass "openssl_verify_generated_signature"
            else
                fail "openssl_verify_generated_signature"
            fi
            printf 'different message\n' >"$w/other.bin"
            if "$OSSL" pkeyutl -verify -pubin -inkey "$w/pub.pem" -rawin \
                -in "$w/other.bin" -sigfile "$w/sig.bin" >/dev/null 2>&1; then
                fail "openssl_reject_wrong_message"
            else
                pass "openssl_reject_wrong_message"
            fi
        else
            echo "SKIP openssl_signature_verify reason=no_ed25519_key_import"
        fi
        ;;
    esac
else
    echo "SKIP openssl_signature_verify reason=no_openssl_cli"
fi

"$KT" wg-keygen >"$w/wggen.txt"
wg_private=$(sed -n 's/^wg_private=//p' "$w/wggen.txt")
wg_public=$(sed -n 's/^wg_public=//p' "$w/wggen.txt")
if [ -n "$wg_private" ] && [ -n "$wg_public" ]; then
    pass "wg_keygen_fields_present"
else
    fail "wg_keygen_fields_present"
fi
got=$("$KT" wg-public "$wg_private")
expect_eq "wg_keygen_public_matches_private" "wg_public=$wg_public" "$got"
if [ "${#wg_private}" -eq 44 ] && [ "${#wg_public}" -eq 44 ]; then
    pass "wg_keygen_base64_length_44"
else
    fail "wg_keygen_base64_length_44"
fi

if command -v wg >/dev/null 2>&1; then
    wg --version >"$w/wg.version" 2>/dev/null || true
    wg_version=$(first_line "$w/wg.version")
    printf 'wg_version=%s\n' "$wg_version"
    wg_gen_private=$(wg genkey)
    printf '%s' "$wg_gen_private" >"$w/wg_gen.txt"
    wg_gen_public=$(wg pubkey <"$w/wg_gen.txt")
    got=$("$KT" wg-public "$wg_gen_private")
    expect_eq "wg_pubkey_crosscheck" "wg_public=$wg_gen_public" "$got"
    printf '%s' "$wg_private" >"$w/wg_own.txt"
    wg_accept=$(wg pubkey <"$w/wg_own.txt")
    expect_eq "wg_pubkey_accepts_keytool_private" "$wg_public" "$wg_accept"
else
    echo "SKIP wg_pubkey_crosscheck reason=no_wg_tool"
fi

echo "PASS_COUNT=$passes FAIL_COUNT=$failures"
if [ "$failures" -eq 0 ]; then
    echo "keytool_checks=PASS"
    exit 0
fi
echo "keytool_checks=FAIL"
exit 1
