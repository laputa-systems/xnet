/* Dev-only unit checks for the adapter relay frame codec. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "relay_frame.h"

static int failures = 0;

static void check(int condition, const char *label) {
    if (condition) {
        printf("PASS %s\n", label);
    } else {
        printf("FAIL %s\n", label);
        failures++;
    }
}

static unsigned char big_buffer[XNET_RELAY_FRAME_MAX + 64];
static unsigned char payload_buffer[XNET_RELAY_BYTES + 8];
static unsigned char output_buffer[XNET_RELAY_FRAME_MAX + 64];

static void fill_payload(void) {
    for (size_t index = 0; index < sizeof(payload_buffer); index++) {
        payload_buffer[index] = (unsigned char)((index * 37 + 11) & 255);
    }
}

static void test_bind_frame(void) {
    unsigned char frame[64];
    size_t length = xnet_relay_encode(frame, sizeof(frame), XNET_RELAY_BIND, "a", NULL,
                                      (const unsigned char *)"grant", 5);
    const unsigned char expected[] = {0x00, 0x00, 0x00, 0x09, 0x01, 0x01, 0x00,
                                      'a',  'g',  'r',  'a',  'n',  't'};
    check(length == sizeof(expected), "bind_encode_length_13");
    check(length == sizeof(expected) && memcmp(frame, expected, length) == 0,
          "bind_encode_exact_bytes");
    XnetRelayFrame decoded;
    int status = xnet_relay_decode(frame, length, &decoded);
    check(status == XNET_RELAY_DECODE_OK, "bind_decode_ok");
    check(decoded.kind == XNET_RELAY_BIND && strcmp(decoded.device, "a") == 0
              && decoded.peer[0] == '\0' && decoded.payload_len == 5
              && decoded.payload_offset == 8 && decoded.frame_len == 13,
          "bind_decode_fields");
}

static void test_max_send_frame(void) {
    fill_payload();
    size_t length = xnet_relay_encode(big_buffer, sizeof(big_buffer), XNET_RELAY_SEND,
                                      "alpha", "beta", payload_buffer, XNET_RELAY_BYTES);
    check(length == 4 + 3 + 5 + 4 + XNET_RELAY_BYTES, "send_max_encode_length");
    check(length == 65584, "send_max_length_65584");
    check(big_buffer[0] == 0x00 && big_buffer[1] == 0x01 && big_buffer[2] == 0x00
              && big_buffer[3] == 0x2c,
          "send_max_body_length_bytes");
    check(big_buffer[4] == XNET_RELAY_SEND && big_buffer[5] == 5 && big_buffer[6] == 4,
          "send_max_header_fields");
    XnetRelayFrame decoded;
    int status = xnet_relay_decode(big_buffer, length, &decoded);
    check(status == XNET_RELAY_DECODE_OK, "send_max_decode_ok");
    check(decoded.kind == XNET_RELAY_SEND && strcmp(decoded.device, "alpha") == 0
              && strcmp(decoded.peer, "beta") == 0
              && decoded.payload_len == XNET_RELAY_BYTES
              && decoded.payload_offset == 16 && decoded.frame_len == length,
          "send_max_decode_fields");
    check(memcmp(big_buffer + decoded.payload_offset, payload_buffer, XNET_RELAY_BYTES) == 0,
          "send_max_payload_opaque");
    check(xnet_relay_encode(output_buffer, sizeof(output_buffer), XNET_RELAY_SEND, "alpha",
                            "beta", payload_buffer, XNET_RELAY_BYTES + 1)
              == 0,
          "encode_rejects_payload_over_bound");
    check(xnet_relay_encode(output_buffer, sizeof(output_buffer), XNET_RELAY_REJECTED,
                            "alpha", NULL, payload_buffer, 257)
              == 0,
          "encode_rejects_rejected_reason_over_256");
}

static void test_max_names_frame(void) {
    char long_device[XNET_NAME_BYTES + 1];
    char long_peer[XNET_NAME_BYTES + 1];
    memset(long_device, 'a', XNET_NAME_BYTES);
    long_device[XNET_NAME_BYTES] = '\0';
    memset(long_peer, 'b', XNET_NAME_BYTES);
    long_peer[XNET_NAME_BYTES] = '\0';
    size_t length = xnet_relay_encode(big_buffer, sizeof(big_buffer), XNET_RELAY_DELIVER,
                                      long_device, long_peer, payload_buffer,
                                      XNET_RELAY_BYTES);
    check(length == XNET_RELAY_FRAME_MAX, "max_frame_length_65701");
    check(big_buffer[0] == 0x00 && big_buffer[1] == 0x01 && big_buffer[2] == 0x00
              && big_buffer[3] == 0xa1,
          "max_frame_body_length_bytes");
    check(big_buffer[5] == XNET_NAME_BYTES && big_buffer[6] == XNET_NAME_BYTES,
          "max_frame_name_lengths");
    XnetRelayFrame decoded;
    int status = xnet_relay_decode(big_buffer, length, &decoded);
    check(status == XNET_RELAY_DECODE_OK, "max_frame_decode_ok");
    check(decoded.kind == XNET_RELAY_DELIVER && decoded.payload_len == XNET_RELAY_BYTES
              && decoded.frame_len == XNET_RELAY_FRAME_MAX
              && decoded.payload_offset == 7 + 2 * XNET_NAME_BYTES,
          "max_frame_decode_fields");
}

static void test_small_frames_and_stream(void) {
    unsigned char bind_ack[32];
    size_t ack_length = xnet_relay_encode(bind_ack, sizeof(bind_ack), XNET_RELAY_BIND_ACK,
                                          "b", NULL, NULL, 0);
    check(ack_length == 8, "bind_ack_length_8");
    XnetRelayFrame decoded;
    check(xnet_relay_decode(bind_ack, ack_length, &decoded) == XNET_RELAY_DECODE_OK
              && decoded.kind == XNET_RELAY_BIND_ACK && decoded.payload_len == 0,
          "bind_ack_decode");
    unsigned char keepalive[32];
    size_t keepalive_length = xnet_relay_encode(keepalive, sizeof(keepalive),
                                                XNET_RELAY_KEEPALIVE, "alpha", NULL, NULL, 0);
    check(keepalive_length == 12, "keepalive_length_12");
    check(xnet_relay_decode(keepalive, keepalive_length, &decoded) == XNET_RELAY_DECODE_OK
              && decoded.kind == XNET_RELAY_KEEPALIVE && decoded.payload_len == 0,
          "keepalive_decode");
    unsigned char rejected[512];
    size_t rejected_length = xnet_relay_encode(rejected, sizeof(rejected), XNET_RELAY_REJECTED,
                                               "alpha", NULL,
                                               (const unsigned char *)"bad grant", 9);
    check(rejected_length == 4 + 3 + 5 + 9, "rejected_length");
    check(xnet_relay_decode(rejected, rejected_length, &decoded) == XNET_RELAY_DECODE_OK
              && decoded.payload_len == 9,
          "rejected_decode");

    unsigned char stream[64];
    memcpy(stream, bind_ack, ack_length);
    memcpy(stream + ack_length, keepalive, keepalive_length);
    check(xnet_relay_decode(stream, ack_length + keepalive_length, &decoded)
                  == XNET_RELAY_DECODE_OK
              && decoded.frame_len == ack_length,
          "stream_first_frame");
    check(xnet_relay_decode(stream + ack_length, keepalive_length, &decoded)
                  == XNET_RELAY_DECODE_OK
              && decoded.kind == XNET_RELAY_KEEPALIVE,
          "stream_second_frame");
    check(xnet_relay_decode(stream, 3, &decoded) == XNET_RELAY_DECODE_INCOMPLETE,
          "decode_incomplete_header");
    check(xnet_relay_decode(stream, ack_length - 1, &decoded)
              == XNET_RELAY_DECODE_INCOMPLETE,
          "decode_incomplete_body");
}

static void test_malformed_frames(void) {
    XnetRelayFrame decoded;
    unsigned char bad_length[16] = {0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00};
    check(xnet_relay_decode(bad_length, sizeof(bad_length), &decoded)
              == XNET_RELAY_DECODE_BAD_LENGTH,
          "decode_reject_declared_below_3");
    memset(bad_length, 0, sizeof(bad_length));
    bad_length[1] = 0x01;
    bad_length[2] = 0x01;
    bad_length[5] = XNET_RELAY_BIND;
    check(xnet_relay_decode(bad_length, sizeof(bad_length), &decoded)
              == XNET_RELAY_DECODE_BAD_LENGTH,
          "decode_reject_declared_over_bound");

    unsigned char unknown_kind[16] = {0x00, 0x00, 0x00, 0x04, 0x07, 0x01, 0x00, 'a'};
    check(xnet_relay_decode(unknown_kind, sizeof(unknown_kind), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME
              && decoded.frame_len == 8,
          "decode_reject_unknown_kind");

    unsigned char empty_device[16] = {0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00};
    check(xnet_relay_decode(empty_device, sizeof(empty_device), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME
              && decoded.frame_len == 7,
          "decode_reject_missing_device");

    unsigned char bad_name[16] = {0x00, 0x00, 0x00, 0x05, 0x01, 0x02, 0x00, 'A', 'a'};
    check(xnet_relay_decode(bad_name, sizeof(bad_name), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_invalid_device_name");

    unsigned char bind_with_peer[32] = {0x00, 0x00, 0x00, 0x07, 0x01, 0x01, 0x01,
                                        'a',  'b',  'x'};
    check(xnet_relay_decode(bind_with_peer, sizeof(bind_with_peer), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_bind_with_peer");

    unsigned char send_empty_payload[16] = {0x00, 0x00, 0x00, 0x05, 0x03, 0x01, 0x01,
                                            'a',  'b'};
    check(xnet_relay_decode(send_empty_payload, sizeof(send_empty_payload), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_send_empty_payload");

    unsigned char keepalive_payload[16] = {0x00, 0x00, 0x00, 0x05, 0x05, 0x01, 0x00,
                                           'a',  'x'};
    check(xnet_relay_decode(keepalive_payload, sizeof(keepalive_payload), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_keepalive_payload");

    memset(big_buffer, 0, 64);
    size_t declared = 3 + 1 + 1 + XNET_RELAY_BYTES + 1;
    big_buffer[0] = (unsigned char)(declared >> 24);
    big_buffer[1] = (unsigned char)(declared >> 16);
    big_buffer[2] = (unsigned char)(declared >> 8);
    big_buffer[3] = (unsigned char)declared;
    big_buffer[4] = XNET_RELAY_DELIVER;
    big_buffer[5] = 1;
    big_buffer[6] = 1;
    big_buffer[7] = 'a';
    big_buffer[8] = 'b';
    size_t total = 4 + declared;
    check(xnet_relay_decode(big_buffer, total, &decoded) == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_payload_over_bound");

    unsigned char embedded_nul[16] = {0x00, 0x00, 0x00, 0x06, 0x02, 0x03, 0x00,
                                       'a',  '\0', 'b'};
    check(xnet_relay_decode(embedded_nul, sizeof(embedded_nul), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_embedded_nul_name");
    unsigned char trailing_hyphen[16] = {0x00, 0x00, 0x00, 0x05, 0x02, 0x02, 0x00,
                                         'a',  '-'};
    check(xnet_relay_decode(trailing_hyphen, sizeof(trailing_hyphen), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_trailing_hyphen_name");
    unsigned char leading_digit[16] = {0x00, 0x00, 0x00, 0x05, 0x02, 0x02, 0x00,
                                       '1',  'a'};
    check(xnet_relay_decode(leading_digit, sizeof(leading_digit), &decoded)
              == XNET_RELAY_DECODE_BAD_FRAME,
          "decode_reject_leading_digit_name");
    check(!xnet_relay_name_ok("") && !xnet_relay_name_ok("A") && !xnet_relay_name_ok("-a")
              && !xnet_relay_name_ok("a-") && !xnet_relay_name_ok("a_b")
              && !xnet_relay_name_ok("a.b") && !xnet_relay_name_ok("1a"),
          "name_rules_reject_invalid");
    check(xnet_relay_name_ok("a") && xnet_relay_name_ok("alpha") && xnet_relay_name_ok("a-1b"),
          "name_rules_accept_valid");
    char too_long[XNET_NAME_BYTES + 2];
    memset(too_long, 'a', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';
    check(!xnet_relay_name_ok(too_long), "name_rules_reject_64_bytes");
}

int main(void) {
    test_bind_frame();
    test_max_send_frame();
    test_max_names_frame();
    test_small_frames_and_stream();
    test_malformed_frames();
    if (failures == 0) {
        printf("frame_checks=PASS\n");
        return 0;
    }
    printf("frame_checks=FAIL failures=%d\n", failures);
    return 1;
}
