/* Dev-only TLS relay stub for adapter selftests. Speaks the contract relay
 * framing for two bound devices and forwards Send to Deliver. Not shipped.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RELAY_BYTES 65568
#define NAME_BYTES 63
#define BODY_MAX (3 + 2 * NAME_BYTES + RELAY_BYTES)
#define FRAME_MAX (4 + BODY_MAX)
#define RX_CAP (2 * FRAME_MAX)
#define TX_CAP (2 * FRAME_MAX)
#define GRANT_MAX 1024
#define MAX_CLIENTS 4

enum { KIND_BIND = 1, KIND_BIND_ACK = 2, KIND_SEND = 3, KIND_DELIVER = 4, KIND_KEEPALIVE = 5,
       KIND_REJECTED = 6 };
enum { STATE_HANDSHAKE = 0, STATE_READY = 1, STATE_BOUND = 2 };

typedef struct {
    int fd;
    SSL *ssl;
    int state;
    int want_write;
    char device[NAME_BYTES + 1];
    unsigned char rx[RX_CAP];
    size_t rx_len;
    unsigned char tx[TX_CAP];
    size_t tx_len, tx_off;
    int used;
    int reset_after_flush;
    int close_after_flush;
} Client;

static volatile sig_atomic_t g_stop;
static int g_inject_bad_frame = 0;
static int g_injected_bad_frame = 0;
static int g_inject_forged_deliver = 0;
static int g_injected_forged_deliver = 0;
static int g_reject_binds = 0;
static int g_binds_seen = 0;
static int g_reset_binds_remaining = 0;
static int g_close_binds_remaining = 0;
static int g_reset_on_send_remaining = 0;
static int g_reject_on_send_remaining = 0;
static const char *g_grant_path = NULL;

static void on_stop(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static int parse_endpoint(const char *spec, struct sockaddr_in *out) {
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec || colon[1] == '\0') return -1;
    char host[64];
    size_t host_len = (size_t)(colon - spec);
    if (host_len >= sizeof(host)) return -1;
    memcpy(host, spec, host_len);
    host[host_len] = '\0';
    char *end = NULL;
    long port = strtol(colon + 1, &end, 10);
    if (!end || *end != '\0' || port < 0 || port > 65535) return -1;
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, host, &out->sin_addr) != 1) return -1;
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    return 0;
}

static int name_ok(const char *name) {
    if (!name) return 0;
    size_t length = strlen(name);
    if (length == 0 || length > NAME_BYTES) return 0;
    if (name[0] < 'a' || name[0] > 'z') return 0;
    for (size_t index = 0; index < length; index++) {
        char character = name[index];
        int valid = (character >= 'a' && character <= 'z')
                 || (character >= '0' && character <= '9') || character == '-';
        if (!valid) return 0;
    }
    return name[length - 1] != '-';
}

static int shape_ok(int kind, const char *device, const char *peer, size_t payload_len) {
    if (!device || !name_ok(device)) return 0;
    if (peer && !name_ok(peer)) return 0;
    switch (kind) {
    case KIND_BIND:
        return peer == NULL && payload_len > 0;
    case KIND_BIND_ACK:
        return peer == NULL;
    case KIND_SEND:
    case KIND_DELIVER:
        return peer != NULL && payload_len > 0;
    case KIND_KEEPALIVE:
        return peer == NULL && payload_len == 0;
    case KIND_REJECTED:
        return peer == NULL && payload_len > 0 && payload_len <= 256;
    default:
        return 0;
    }
}

static const char *kind_name(int kind) {
    switch (kind) {
    case KIND_BIND:
        return "bind";
    case KIND_BIND_ACK:
        return "bind-ack";
    case KIND_SEND:
        return "send";
    case KIND_DELIVER:
        return "deliver";
    case KIND_KEEPALIVE:
        return "keepalive";
    case KIND_REJECTED:
        return "rejected";
    default:
        return "unknown";
    }
}

static size_t encode_frame(unsigned char *out, size_t capacity, int kind, const char *device,
                           const char *peer, const unsigned char *payload, size_t payload_len) {
    if (!out || !name_ok(device) || !shape_ok(kind, device, peer, payload_len)) return 0;
    if (payload_len > RELAY_BYTES) return 0;
    size_t device_len = strlen(device);
    size_t peer_len = peer ? strlen(peer) : 0;
    size_t body_len = 3 + device_len + peer_len + payload_len;
    if (body_len > BODY_MAX) return 0;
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

typedef struct {
    int kind;
    char device[NAME_BYTES + 1];
    char peer[NAME_BYTES + 1];
    int has_peer;
    size_t payload_offset;
    size_t payload_len;
    size_t frame_len;
} Parsed;

static int parse_frame(const unsigned char *data, size_t available, Parsed *out) {
    memset(out, 0, sizeof(*out));
    if (available < 4) return 0;
    size_t declared = ((size_t)data[0] << 24) | ((size_t)data[1] << 16)
                    | ((size_t)data[2] << 8) | (size_t)data[3];
    if (declared < 3 || declared - 3 > 2 * NAME_BYTES + RELAY_BYTES) return -1;
    size_t total = 4 + declared;
    if (available < total) return 0;
    out->frame_len = total;
    int kind = data[4];
    size_t device_len = data[5];
    size_t peer_len = data[6];
    if (kind < KIND_BIND || kind > KIND_REJECTED) return -2;
    if (device_len > NAME_BYTES || peer_len > NAME_BYTES) return -2;
    size_t names_end = 7 + device_len + peer_len;
    if (names_end > total) return -2;
    size_t payload_len = total - names_end;
    if (payload_len > RELAY_BYTES || device_len == 0) return -2;
    memcpy(out->device, data + 7, device_len);
    out->device[device_len] = '\0';
    if (peer_len > 0) {
        memcpy(out->peer, data + 7 + device_len, peer_len);
        out->peer[peer_len] = '\0';
        out->has_peer = 1;
    }
    const char *peer = out->has_peer ? out->peer : NULL;
    if (!shape_ok(kind, out->device, peer, payload_len)) return -2;
    out->kind = kind;
    out->payload_offset = names_end;
    out->payload_len = payload_len;
    return 1;
}

static void log_frame(const char *direction, const Parsed *frame) {
    printf("frame %s kind=%s device=%s peer=%s payload_len=%zu\n", direction,
           kind_name(frame->kind), frame->device, frame->has_peer ? frame->peer : "-",
           frame->payload_len);
}

static int read_grant_file(const char *path, unsigned char *buffer, size_t maximum,
                           size_t *length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0
        || (unsigned long long)info.st_size > maximum) {
        close(fd);
        return -1;
    }
    size_t expected = (size_t)info.st_size;
    size_t received = 0;
    while (received < expected) {
        ssize_t step = read(fd, buffer + received, expected - received);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) {
            close(fd);
            return -1;
        }
        received += (size_t)step;
    }
    close(fd);
    *length = expected;
    return 0;
}

static void close_client(Client *client) {
    if (!client->used) return;
    if (client->ssl) {
        SSL_free(client->ssl);
        client->ssl = NULL;
    }
    if (client->fd >= 0) close(client->fd);
    client->fd = -1;
    client->used = 0;
    client->state = STATE_HANDSHAKE;
    client->rx_len = 0;
    client->tx_len = 0;
    client->tx_off = 0;
    client->want_write = 0;
    client->reset_after_flush = 0;
    client->close_after_flush = 0;
    client->device[0] = '\0';
}

static void reset_client(Client *client, const char *reason) {
    if (!client->used) return;
    struct linger linger = {.l_onoff = 1, .l_linger = 0};
    (void)setsockopt(client->fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger));
    printf("reset reason=%s device=%s\n", reason, client->device);
    close_client(client);
}

static void compact_tx(Client *client) {
    if (client->tx_len > client->tx_off) {
        if (client->tx_off > 0) {
            memmove(client->tx, client->tx + client->tx_off, client->tx_len - client->tx_off);
            client->tx_len -= client->tx_off;
            client->tx_off = 0;
        }
    } else {
        client->tx_len = 0;
        client->tx_off = 0;
    }
}

static int queue_raw(Client *client, const unsigned char *bytes, size_t length) {
    compact_tx(client);
    if (length > sizeof(client->tx) - client->tx_len) return -1;
    memcpy(client->tx + client->tx_len, bytes, length);
    client->tx_len += length;
    return 0;
}

static int queue_frame(Client *client, int kind, const char *device, const char *peer,
                       const unsigned char *payload, size_t payload_len) {
    compact_tx(client);
    if (client->tx_len >= sizeof(client->tx)) return -1;
    size_t length = encode_frame(client->tx + client->tx_len, sizeof(client->tx) - client->tx_len,
                                 kind, device, peer, payload, payload_len);
    if (length == 0) return -1;
    client->tx_len += length;
    Parsed frame;
    memset(&frame, 0, sizeof(frame));
    frame.kind = kind;
    snprintf(frame.device, sizeof(frame.device), "%s", device);
    if (peer) {
        snprintf(frame.peer, sizeof(frame.peer), "%s", peer);
        frame.has_peer = 1;
    }
    frame.payload_len = payload_len;
    log_frame("tx", &frame);
    return 0;
}

static void flush_client(Client *client) {
    while (client->tx_off < client->tx_len) {
        int written = SSL_write(client->ssl, client->tx + client->tx_off,
                                (int)(client->tx_len - client->tx_off));
        if (written > 0) {
            client->tx_off += (size_t)written;
            continue;
        }
        int error = SSL_get_error(client->ssl, written);
        if (error == SSL_ERROR_WANT_WRITE) {
            client->want_write = 1;
            return;
        }
        if (error == SSL_ERROR_WANT_READ) return;
        close_client(client);
        return;
    }
    client->tx_len = 0;
    client->tx_off = 0;
    client->want_write = 0;
    if (client->reset_after_flush) {
        reset_client(client, "after_bind");
    } else if (client->close_after_flush) {
        printf("close after bind device=%s\n", client->device);
        close_client(client);
    }
}

static void process_rx(Client *clients, Client *client) {
    while (client->used && client->rx_len > 0) {
        Parsed frame;
        int parsed = parse_frame(client->rx, client->rx_len, &frame);
        if (parsed == 0) return;
        if (parsed == -1) {
            printf("drop reason=bad_length\n");
            close_client(client);
            return;
        }
        if (parsed == -2) {
            printf("drop reason=bad_frame\n");
            if (frame.frame_len >= client->rx_len) {
                client->rx_len = 0;
            } else {
                memmove(client->rx, client->rx + frame.frame_len,
                        client->rx_len - frame.frame_len);
                client->rx_len -= frame.frame_len;
            }
            continue;
        }
        log_frame("rx", &frame);
        const unsigned char *payload = client->rx + frame.payload_offset;
        if (frame.kind == KIND_BIND) {
            unsigned char current_grant[GRANT_MAX];
            size_t current_len = 0;
            if (client->state != STATE_READY) {
                printf("drop reason=bind_state\n");
            } else if (g_binds_seen < g_reject_binds) {
                g_binds_seen++;
                printf("reject reason=forced_reject device=%s\n", frame.device);
                const unsigned char *reason = (const unsigned char *)"forced reject";
                (void)queue_frame(client, KIND_REJECTED, frame.device, NULL, reason, 13);
            } else if (read_grant_file(g_grant_path, current_grant, sizeof(current_grant),
                                       &current_len)
                       != 0) {
                printf("reject reason=no_grant device=%s\n", frame.device);
                const unsigned char *reason = (const unsigned char *)"no grant";
                (void)queue_frame(client, KIND_REJECTED, frame.device, NULL, reason, 8);
            } else if (frame.payload_len != current_len
                       || memcmp(payload, current_grant, current_len) != 0) {
                printf("reject reason=bad_grant device=%s\n", frame.device);
                const unsigned char *reason = (const unsigned char *)"bad grant";
                (void)queue_frame(client, KIND_REJECTED, frame.device, NULL, reason, 9);
            } else {
                g_binds_seen++;
                snprintf(client->device, sizeof(client->device), "%s", frame.device);
                client->state = STATE_BOUND;
                (void)queue_frame(client, KIND_BIND_ACK, frame.device, NULL, NULL, 0);
                if (g_inject_forged_deliver && !g_injected_forged_deliver) {
                    const unsigned char *forged_payload = (const unsigned char *)"forged";
                    (void)queue_frame(client, KIND_DELIVER, "ghost", frame.device,
                                      forged_payload, 6);
                    (void)queue_frame(client, KIND_DELIVER, "peer-a", "ghost",
                                      forged_payload, 6);
                    g_injected_forged_deliver = 1;
                    printf("inject forged-deliver\n");
                }
                if (g_inject_bad_frame && !g_injected_bad_frame) {
                    const unsigned char bad_header[7] = {0x00, 0x02, 0x00, 0x00,
                                                         KIND_SEND, 0x01, 0x00};
                    (void)queue_raw(client, bad_header, sizeof(bad_header));
                    g_injected_bad_frame = 1;
                    printf("inject bad-length-frame\n");
                }
                if (g_reset_binds_remaining > 0) {
                    g_reset_binds_remaining--;
                    client->reset_after_flush = 1;
                }
                if (g_close_binds_remaining > 0) {
                    g_close_binds_remaining--;
                    client->close_after_flush = 1;
                }
            }
        } else if (frame.kind == KIND_SEND) {
            if (client->state != STATE_BOUND || strcmp(client->device, frame.device) != 0) {
                printf("drop reason=send_unbound device=%s\n", frame.device);
            } else if (g_reject_on_send_remaining > 0) {
                g_reject_on_send_remaining--;
                const char *reason = "relay outbound queue is full";
                printf("inject reject-on-send device=%s\n", frame.device);
                (void)queue_frame(client, KIND_REJECTED, frame.device, NULL,
                                  (const unsigned char *)reason, strlen(reason));
            } else if (g_reset_on_send_remaining > 0) {
                g_reset_on_send_remaining--;
                reset_client(client, "on_send");
                return;
            } else {
                Client *target = NULL;
                for (int index = 0; index < MAX_CLIENTS; index++) {
                    if (&clients[index] != client && clients[index].used
                        && clients[index].state == STATE_BOUND
                        && strcmp(clients[index].device, frame.peer) == 0) {
                        target = &clients[index];
                        break;
                    }
                }
                if (!target) {
                    printf("drop reason=peer_unbound peer=%s\n", frame.peer);
                } else if (queue_frame(target, KIND_DELIVER, frame.device, frame.peer, payload,
                                       frame.payload_len)
                           != 0) {
                    printf("drop reason=queue_full peer=%s\n", frame.peer);
                }
            }
        } else if (frame.kind == KIND_KEEPALIVE) {
            /* keepalive is logged and otherwise ignored */
        } else {
            printf("drop reason=unexpected_kind kind=%s\n", kind_name(frame.kind));
        }
        if (frame.frame_len >= client->rx_len) {
            client->rx_len = 0;
        } else {
            memmove(client->rx, client->rx + frame.frame_len,
                    client->rx_len - frame.frame_len);
            client->rx_len -= frame.frame_len;
        }
    }
}

static void read_client(Client *clients, Client *client) {
    for (int rounds = 0; rounds < 16 && client->used; rounds++) {
        if (client->rx_len >= sizeof(client->rx)) {
            close_client(client);
            return;
        }
        int received = SSL_read(client->ssl, client->rx + client->rx_len,
                                (int)(sizeof(client->rx) - client->rx_len));
        if (received > 0) {
            client->rx_len += (size_t)received;
            client->want_write = 0;
            process_rx(clients, client);
            continue;
        }
        int error = SSL_get_error(client->ssl, received);
        if (error == SSL_ERROR_WANT_READ) {
            client->want_write = 0;
            return;
        }
        if (error == SSL_ERROR_WANT_WRITE) {
            client->want_write = 1;
            return;
        }
        close_client(client);
        return;
    }
}

static void accept_step(Client *client) {
    int result = SSL_accept(client->ssl);
    if (result == 1) {
        client->state = STATE_READY;
        client->want_write = 0;
        return;
    }
    int error = SSL_get_error(client->ssl, result);
    if (error == SSL_ERROR_WANT_WRITE) {
        client->want_write = 1;
        return;
    }
    if (error == SSL_ERROR_WANT_READ) {
        client->want_write = 0;
        return;
    }
    close_client(client);
}

static int start_client(Client *clients, SSL_CTX *context, int fd) {
    for (int index = 0; index < MAX_CLIENTS; index++) {
        if (clients[index].used) continue;
        Client *client = &clients[index];
        memset(client, 0, sizeof(*client));
        client->used = 1;
        client->fd = fd;
        client->ssl = SSL_new(context);
        if (!client->ssl) {
            close_client(client);
            return -1;
        }
        SSL_set_fd(client->ssl, fd);
        client->state = STATE_HANDSHAKE;
        accept_step(client);
        if (!client->used) return -1;
        return 0;
    }
    close(fd);
    return -1;
}

int main(int argc, char **argv) {
    const char *listen_spec = NULL, *cert_path = NULL, *key_path = NULL, *grant_path = NULL;
    for (int index = 1; index < argc; index++) {
        if (strcmp(argv[index], "--listen") == 0 && index + 1 < argc) {
            listen_spec = argv[++index];
        } else if (strcmp(argv[index], "--cert") == 0 && index + 1 < argc) {
            cert_path = argv[++index];
        } else if (strcmp(argv[index], "--key") == 0 && index + 1 < argc) {
            key_path = argv[++index];
        } else if (strcmp(argv[index], "--grant-file") == 0 && index + 1 < argc) {
            grant_path = argv[++index];
        } else if (strcmp(argv[index], "--inject-bad-frame") == 0) {
            g_inject_bad_frame = 1;
        } else if (strcmp(argv[index], "--inject-forged-deliver") == 0) {
            g_inject_forged_deliver = 1;
        } else if (strcmp(argv[index], "--reject-binds") == 0 && index + 1 < argc) {
            g_reject_binds = (int)strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--reset-binds") == 0 && index + 1 < argc) {
            g_reset_binds_remaining = (int)strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--close-binds") == 0 && index + 1 < argc) {
            g_close_binds_remaining = (int)strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--reset-on-send") == 0 && index + 1 < argc) {
            g_reset_on_send_remaining = (int)strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--reject-on-send") == 0 && index + 1 < argc) {
            g_reject_on_send_remaining = (int)strtol(argv[++index], NULL, 10);
        } else {
            fprintf(stderr,
                    "usage: relay_stub --listen HOST:PORT --cert PEM --key PEM --grant-file "
                    "PATH [--inject-bad-frame] [--inject-forged-deliver] "
                    "[--reject-binds N] [--reset-binds N] [--close-binds N] "
                    "[--reset-on-send N] [--reject-on-send N]\n");
            return 2;
        }
    }
    if (!listen_spec || !cert_path || !key_path || !grant_path) {
        fprintf(stderr, "relay_stub: missing argument\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_grant_path = grant_path;
    unsigned char grant[GRANT_MAX];
    size_t grant_len = 0;
    if (read_grant_file(grant_path, grant, sizeof(grant), &grant_len) != 0) {
        fprintf(stderr, "relay_stub: invalid grant file\n");
        return 2;
    }
    struct sockaddr_in listen_address;
    if (parse_endpoint(listen_spec, &listen_address) != 0) {
        fprintf(stderr, "relay_stub: invalid listen endpoint\n");
        return 2;
    }
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (!context) return 1;
    SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(context, cert_path) != 1
        || SSL_CTX_use_PrivateKey_file(context, key_path, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key(context) != 1) {
        fprintf(stderr, "relay_stub: certificate or key load failed\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(context);
        return 1;
    }
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("relay_stub: socket");
        SSL_CTX_free(context);
        return 1;
    }
    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(listen_fd, (const struct sockaddr *)&listen_address, sizeof(listen_address)) != 0
        || listen(listen_fd, 8) != 0) {
        perror("relay_stub: bind/listen");
        close(listen_fd);
        SSL_CTX_free(context);
        return 1;
    }
    int flags = fcntl(listen_fd, F_GETFL, 0);
    if (flags >= 0) fcntl(listen_fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in bound;
    socklen_t bound_len = sizeof(bound);
    if (getsockname(listen_fd, (struct sockaddr *)&bound, &bound_len) != 0) {
        perror("relay_stub: getsockname");
        close(listen_fd);
        SSL_CTX_free(context);
        return 1;
    }
    printf("READY port=%u\n", (unsigned)ntohs(bound.sin_port));

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    Client clients[MAX_CLIENTS];
    memset(clients, 0, sizeof(clients));
    for (int index = 0; index < MAX_CLIENTS; index++) {
        clients[index].fd = -1;
    }
    while (!g_stop) {
        struct pollfd fds[MAX_CLIENTS + 1];
        int map[MAX_CLIENTS + 1];
        int count = 0;
        fds[count] = (struct pollfd){.fd = listen_fd, .events = POLLIN, .revents = 0};
        map[count++] = -1;
        for (int index = 0; index < MAX_CLIENTS; index++) {
            Client *client = &clients[index];
            if (!client->used) continue;
            short events = POLLIN;
            if (client->state == STATE_HANDSHAKE) {
                if (client->want_write) events |= POLLOUT;
            } else if (client->tx_len > client->tx_off || client->want_write) {
                events |= POLLOUT;
            }
            fds[count] = (struct pollfd){.fd = client->fd, .events = events, .revents = 0};
            map[count++] = index;
        }
        int ready = poll(fds, (nfds_t)count, 200);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("relay_stub: poll");
            break;
        }
        if (ready == 0) continue;
        for (int slot = 0; slot < count; slot++) {
            short revents = fds[slot].revents;
            if (!revents) continue;
            if (map[slot] == -1) {
                if (revents & POLLIN) {
                    for (;;) {
                        int client_fd = accept(listen_fd, NULL, NULL);
                        if (client_fd < 0) break;
                        int client_flags = fcntl(client_fd, F_GETFL, 0);
                        if (client_flags >= 0) {
                            fcntl(client_fd, F_SETFL, client_flags | O_NONBLOCK);
                        }
                        if (start_client(clients, context, client_fd) != 0) {
                            /* closed on error or full */
                        }
                    }
                }
                continue;
            }
            Client *client = &clients[map[slot]];
            if (!client->used) continue;
            if (revents & POLLNVAL) {
                close_client(client);
                continue;
            }
            if (client->state == STATE_HANDSHAKE) {
                if (revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) accept_step(client);
                continue;
            }
            if ((revents & (POLLIN | POLLERR | POLLHUP))
                || (client->want_write && (revents & POLLOUT))) {
                read_client(clients, client);
            }
            if (client->used && (revents & POLLOUT || client->tx_len > client->tx_off)) {
                flush_client(client);
            }
        }
        for (int index = 0; index < MAX_CLIENTS; index++) {
            flush_client(&clients[index]);
        }
    }
    for (int index = 0; index < MAX_CLIENTS; index++) close_client(&clients[index]);
    close(listen_fd);
    SSL_CTX_free(context);
    return 0;
}
