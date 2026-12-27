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
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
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

if printf '' | base64 -d >/dev/null 2>&1; then
    b64_decode() { base64 -d; }
else
    b64_decode() { base64 -D; }
fi

echo "platform=$(uname -s) $(uname -m) kernel=$(uname -r)"
if command -v gcc >/dev/null 2>&1; then
    echo "gcc_version=$(gcc --version | head -1)"
elif command -v cc >/dev/null 2>&1; then
    echo "cc_version=$(cc --version | head -1)"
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

if [ "$(uname -s)" = Darwin ]; then
    ossl_prefix=""
    for candidate in /opt/homebrew/opt/openssl@4 /opt/homebrew/opt/openssl; do
        if [ -d "$candidate" ]; then
            ossl_prefix=$candidate
            break
        fi
    done
    if [ -z "$ossl_prefix" ]; then
        for candidate in /opt/homebrew/opt/openssl* /usr/local/opt/openssl*; do
            if [ -d "$candidate" ]; then
                ossl_prefix=$candidate
                break
            fi
        done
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

expect_eq "rfc8032_vector1_ed_public" "ed_public=$ED_PUBLIC" \
    "$("$KT" ed-public "$ED_SEED")"
: >"$w/empty.bin"
expect_eq "rfc8032_vector1_empty_signature" "signature=$ED_SIGNATURE" \
    "$("$KT" ed-sign "$ED_SEED" "$w/empty.bin")"
expect_eq "rfc7748_x25519_vector" "wg_public=$X25519_PUBLIC" \
    "$("$KT" wg-public "$X25519_PRIVATE")"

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
expect_eq "ed_keygen_public_matches_seed" "ed_public=$public2" \
    "$("$KT" ed-public "$seed2")"
printf 'xnet-keytool-selftest message\n' >"$w/message.bin"
sig2=$("$KT" ed-sign "$seed2" "$w/message.bin" | sed -n 's/^signature=//p')
sig2b=$("$KT" ed-sign "$seed2" "$w/message.bin" | sed -n 's/^signature=//p')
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
elif [ -x /opt/homebrew/opt/openssl@4/bin/openssl ]; then
    OSSL=/opt/homebrew/opt/openssl@4/bin/openssl
elif command -v openssl >/dev/null 2>&1; then
    OSSL=$(command -v openssl)
fi
if [ -n "$OSSL" ]; then
    echo "openssl_cli=$("$OSSL" version)"
    case "$("$OSSL" version)" in
    *LibreSSL*)
        echo "SKIP openssl_signature_verify reason=libressl"
        ;;
    *)
        printf '%s' "$public2" | b64_decode >"$w/pub.raw"
        {
            printf '\060\052\060\005\006\003\053\145\160\003\041\000'
            cat "$w/pub.raw"
        } >"$w/pub.der"
        if "$OSSL" pkey -pubin -inform DER -in "$w/pub.der" -out "$w/pub.pem" \
            >/dev/null 2>&1; then
            printf '%s' "$sig2" | b64_decode >"$w/sig.bin"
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
expect_eq "wg_keygen_public_matches_private" "wg_public=$wg_public" \
    "$("$KT" wg-public "$wg_private")"
if [ "${#wg_private}" -eq 44 ] && [ "${#wg_public}" -eq 44 ]; then
    pass "wg_keygen_base64_length_44"
else
    fail "wg_keygen_base64_length_44"
fi

if command -v wg >/dev/null 2>&1; then
    echo "wg_version=$(wg --version | head -1)"
    wg_gen_private=$(wg genkey)
    wg_gen_public=$(printf '%s' "$wg_gen_private" | wg pubkey)
    expect_eq "wg_pubkey_crosscheck" "wg_public=$wg_gen_public" \
        "$("$KT" wg-public "$wg_gen_private")"
    expect_eq "wg_pubkey_accepts_keytool_private" "$wg_public" \
        "$(printf '%s' "$wg_private" | wg pubkey)"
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
