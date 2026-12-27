/* Dev-only unit checks for the keytool strict base64 helpers. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define main keytool_cli_main
#include "keytool.c"
#undef main

static int failures = 0;

static void check(int condition, const char *label) {
    if (condition) {
        printf("PASS %s\n", label);
    } else {
        printf("FAIL %s\n", label);
        failures++;
    }
}

static int decodes_fail(const char *text, unsigned char *out, size_t capacity) {
    size_t length = 0;
    return base64_decode(text, out, capacity, &length) != 0;
}

static void encode_sizes_and_roundtrip(void) {
    int ok = 1;
    char empty[8];
    if (base64_encode((const unsigned char *)"", 0, empty, sizeof(empty)) != 0
        || empty[0] != '\0') {
        ok = 0;
    }
    for (size_t length = 1; length <= 64 && ok; length++) {
        unsigned char input[64];
        unsigned char output[128];
        char encoded[128];
        for (size_t index = 0; index < length; index++) {
            input[index] = (unsigned char)(index * 73 + length * 19 + 7);
        }
        int produced = base64_encode(input, length, encoded, sizeof(encoded));
        size_t expected_chars = ((length + 2) / 3) * 4;
        if (produced != (int)expected_chars || strlen(encoded) != expected_chars) {
            ok = 0;
            break;
        }
        size_t decoded_length = 0;
        if (base64_decode(encoded, output, sizeof(output), &decoded_length) != 0
            || decoded_length != length
            || (length > 0 && memcmp(input, output, length) != 0)) {
            ok = 0;
            break;
        }
    }
    check(ok, "base64_roundtrip_lengths_0_to_64");
}

static void binary_values_roundtrip(void) {
    unsigned char input[64];
    unsigned char output[64];
    char encoded[128];
    for (size_t index = 0; index < sizeof(input); index++) {
        input[index] = (unsigned char)(255 - index);
    }
    int ok = 1;
    for (size_t length = 1; length <= 64; length++) {
        if (base64_encode(input, length, encoded, sizeof(encoded)) < 0) {
            ok = 0;
            break;
        }
        size_t decoded = 0;
        if (base64_decode(encoded, output, length, &decoded) != 0 || decoded != length
            || memcmp(input, output, length) != 0) {
            ok = 0;
            break;
        }
    }
    check(ok, "base64_exact_capacity_roundtrip_all_lengths");
    check(base64_encode(input, 64, encoded, 16) < 0, "base64_encode_rejects_short_capacity");
}

static void strict_rejections(void) {
    unsigned char output[64];
    check(decodes_fail("", output, sizeof(output)), "base64_reject_empty");
    check(decodes_fail("A", output, sizeof(output)), "base64_reject_short");
    check(decodes_fail("AAA", output, sizeof(output)), "base64_reject_non_multiple_of_4");
    check(decodes_fail("AA!A", output, sizeof(output)), "base64_reject_invalid_char");
    check(decodes_fail("AA=A", output, sizeof(output)), "base64_reject_padding_middle");
    check(decodes_fail("A===", output, sizeof(output)), "base64_reject_bad_padding_count");
    check(decodes_fail("AB==", output, sizeof(output)), "base64_reject_noncanonical_1");
    check(decodes_fail("AAB=", output, sizeof(output)), "base64_reject_noncanonical_2");
    check(decodes_fail("AA A", output, sizeof(output)), "base64_reject_whitespace");
    size_t decoded = 0;
    check(base64_decode("AAAA", output, 2, &decoded) != 0, "base64_reject_small_output");
    check(base64_decode("AA==", output, sizeof(output), &decoded) == 0 && decoded == 1,
          "base64_accept_valid_padding");
    check(base64_decode("AAA=", output, sizeof(output), &decoded) == 0 && decoded == 2,
          "base64_accept_valid_two_char_padding");
}

int main(void) {
    encode_sizes_and_roundtrip();
    binary_values_roundtrip();
    strict_rejections();
    if (failures == 0) {
        printf("base64_checks=PASS\n");
        return 0;
    }
    printf("base64_checks=FAIL failures=%d\n", failures);
    return 1;
}
