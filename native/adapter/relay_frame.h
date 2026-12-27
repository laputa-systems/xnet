/* Relay frame codec matching contracts.wire encode_relay/decode_relay. */
#ifndef XNET_RELAY_FRAME_H
#define XNET_RELAY_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define XNET_RELAY_BYTES 65568
#define XNET_NAME_BYTES 63
#define XNET_RELAY_BODY_MAX (3 + 2 * XNET_NAME_BYTES + XNET_RELAY_BYTES)
#define XNET_RELAY_FRAME_MAX (4 + XNET_RELAY_BODY_MAX)

enum {
    XNET_RELAY_BIND = 1,
    XNET_RELAY_BIND_ACK = 2,
    XNET_RELAY_SEND = 3,
    XNET_RELAY_DELIVER = 4,
    XNET_RELAY_KEEPALIVE = 5,
    XNET_RELAY_REJECTED = 6
};

enum {
    XNET_RELAY_DECODE_BAD_LENGTH = -1,
    XNET_RELAY_DECODE_INCOMPLETE = 0,
    XNET_RELAY_DECODE_OK = 1,
    XNET_RELAY_DECODE_BAD_FRAME = -2
};

typedef struct {
    int kind;
    char device[XNET_NAME_BYTES + 1];
    char peer[XNET_NAME_BYTES + 1];
    size_t payload_offset;
    size_t payload_len;
    size_t frame_len;
} XnetRelayFrame;

static int xnet_relay_name_bytes_ok(const unsigned char *bytes, size_t length) {
    if (!bytes || length == 0 || length > XNET_NAME_BYTES) return 0;
    if (bytes[0] < 'a' || bytes[0] > 'z') return 0;
    for (size_t index = 0; index < length; index++) {
        unsigned char character = bytes[index];
        int valid = (character >= 'a' && character <= 'z')
                 || (character >= '0' && character <= '9') || character == '-';
        if (!valid) return 0;
    }
    return bytes[length - 1] != '-';
}

static int xnet_relay_name_ok(const char *name) {
    if (!name) return 0;
    return xnet_relay_name_bytes_ok((const unsigned char *)name, strlen(name));
}

static int xnet_relay_shape_ok(int kind, const char *device, const char *peer,
                               size_t payload_len) {
    if (!device) return 0;
    switch (kind) {
    case XNET_RELAY_BIND:
        return peer == NULL && payload_len > 0;
    case XNET_RELAY_BIND_ACK:
        return peer == NULL;
    case XNET_RELAY_SEND:
    case XNET_RELAY_DELIVER:
        return peer != NULL && payload_len > 0;
    case XNET_RELAY_KEEPALIVE:
        return peer == NULL && payload_len == 0;
    case XNET_RELAY_REJECTED:
        return peer == NULL && payload_len > 0 && payload_len <= 256;
    default:
        return 0;
    }
}

static size_t xnet_relay_encode(unsigned char *out, size_t capacity, int kind,
                                const char *device, const char *peer,
                                const unsigned char *payload, size_t payload_len) {
    if (!out || !xnet_relay_name_ok(device)) return 0;
    if (peer && !xnet_relay_name_ok(peer)) return 0;
    if (payload_len > XNET_RELAY_BYTES) return 0;
    if (payload_len > 0 && !payload) return 0;
    if (!xnet_relay_shape_ok(kind, device, peer, payload_len)) return 0;
    size_t device_len = strlen(device);
    size_t peer_len = peer ? strlen(peer) : 0;
    size_t body_len = 3 + device_len + peer_len + payload_len;
    if (body_len > XNET_RELAY_BODY_MAX) return 0;
    size_t total = 4 + body_len;
    if (total > capacity) return 0;
    out[0] = (unsigned char)(body_len >> 24);
    out[1] = (unsigned char)(body_len >> 16);
    out[2] = (unsigned char)(body_len >> 8);
    out[3] = (unsigned char)body_len;
    out[4] = (unsigned char)kind;
    out[5] = (unsigned char)device_len;
    out[6] = (unsigned char)peer_len;
    memcpy(out + 7, device, device_len);
    if (peer_len > 0) memcpy(out + 7 + device_len, peer, peer_len);
    if (payload_len > 0) memcpy(out + 7 + device_len + peer_len, payload, payload_len);
    return total;
}

static int xnet_relay_decode(const unsigned char *data, size_t available,
                             XnetRelayFrame *frame) {
    if (!frame) return XNET_RELAY_DECODE_BAD_LENGTH;
    memset(frame, 0, sizeof(*frame));
    if (available < 4) return XNET_RELAY_DECODE_INCOMPLETE;
    size_t declared = ((size_t)data[0] << 24) | ((size_t)data[1] << 16)
                    | ((size_t)data[2] << 8) | (size_t)data[3];
    if (declared < 3 || declared - 3 > 2 * XNET_NAME_BYTES + XNET_RELAY_BYTES) {
        return XNET_RELAY_DECODE_BAD_LENGTH;
    }
    size_t total = 4 + declared;
    if (available < total) return XNET_RELAY_DECODE_INCOMPLETE;
    frame->frame_len = total;
    int kind = data[4];
    size_t device_len = data[5];
    size_t peer_len = data[6];
    if (kind < XNET_RELAY_BIND || kind > XNET_RELAY_REJECTED) {
        return XNET_RELAY_DECODE_BAD_FRAME;
    }
    if (device_len > XNET_NAME_BYTES || peer_len > XNET_NAME_BYTES) {
        return XNET_RELAY_DECODE_BAD_FRAME;
    }
    size_t names_end = 7 + device_len + peer_len;
    if (names_end > total) return XNET_RELAY_DECODE_BAD_FRAME;
    size_t payload_len = total - names_end;
    if (payload_len > XNET_RELAY_BYTES) return XNET_RELAY_DECODE_BAD_FRAME;
    if (!xnet_relay_name_bytes_ok(data + 7, device_len)) {
        return XNET_RELAY_DECODE_BAD_FRAME;
    }
    if (peer_len > 0
        && !xnet_relay_name_bytes_ok(data + 7 + device_len, peer_len)) {
        return XNET_RELAY_DECODE_BAD_FRAME;
    }
    memcpy(frame->device, data + 7, device_len);
    frame->device[device_len] = '\0';
    if (peer_len > 0) {
        memcpy(frame->peer, data + 7 + device_len, peer_len);
        frame->peer[peer_len] = '\0';
    }
    const char *peer = peer_len > 0 ? frame->peer : NULL;
    if (!xnet_relay_shape_ok(kind, frame->device, peer, payload_len)) {
        return XNET_RELAY_DECODE_BAD_FRAME;
    }
    frame->kind = kind;
    frame->payload_offset = names_end;
    frame->payload_len = payload_len;
    return XNET_RELAY_DECODE_OK;
}

#endif
