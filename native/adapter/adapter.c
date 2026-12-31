/* xnet-adapter: N1 direct UDP forwarding and N3 TLS relay path.
 * CLI: --wg-bind --wg-upstream --underlay-bind --underlay-peer --state
 * plus --peer-device --relay --relay-ca --relay-name --relay-device
 * --grant-file --mode direct|relay --path-file.
 * Path file accepts mode=direct|relay|none and peer=host:port; mode=none
 * drops datagrams in both directions and suspends new relay connects while
 * keeping an existing relay session. Grant and path files must be owner-only
 * regular non-symlink files; grants are re-read on every relay reconnect.
 * While bound, a non-closing Rejected drops that frame and keeps the session;
 * a fatal rejection closes the connection and the next read reconnects.
 * Opaque WireGuard datagrams only; datagrams and relay payloads over
 * RELAY_BYTES are dropped and counted. No dynamic allocation in the data path.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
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

#include "relay_frame.h"

#define RELAY_BYTES XNET_RELAY_BYTES
#define RELAY_RX_CAPACITY (2 * XNET_RELAY_FRAME_MAX)
#define GRANT_MAX_BYTES 1024
#define PATH_FILE_MAX_BYTES 4096
#define PATH_POLL_MS 200
#define RELAY_RETRY_MIN_MS 200
#define RELAY_RETRY_MAX_MS 2000
#define RELAY_TIMEOUT_MS 5000
#define STATE_PATH_MAX 512
#define STATE_BUFFER_BYTES 2048
#define STATE_WRITE_SECONDS 5
#define DRAIN_BUDGET 64
#define RELAY_CONFIG_PATH_MAX 512

enum { MODE_DIRECT = 0, MODE_RELAY = 1, MODE_NONE = 2 };
enum { RELAY_IDLE = 0, RELAY_CONNECTING, RELAY_HANDSHAKE, RELAY_BINDING, RELAY_BOUND };

typedef struct {
    unsigned long long from_wg_pkts, from_wg_bytes;
    unsigned long long from_underlay_pkts, from_underlay_bytes;
    unsigned long long drops, oversized;
    unsigned long long relay_connects, relay_errors;
    unsigned long long relay_frames_tx, relay_frames_rx;
    int dirty;
} Stats;

typedef struct {
    int input_fd, output_fd;
    const struct sockaddr_in *expected_source, *destination;
    unsigned long long *packets, *bytes;
} Direction;

typedef struct {
    int configured;
    struct sockaddr_in endpoint;
    const char *ca_path;
    const char *server_name;
    const char *device;
    const char *peer_device;
    const char *grant_file;
} RelayConfig;

typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    int fd;
    int state;
    int want_write;
    long long deadline_ms;
    long long next_attempt_ms;
    unsigned char rx[RELAY_RX_CAPACITY];
    size_t rx_len;
    unsigned char tx[XNET_RELAY_FRAME_MAX];
    size_t tx_len, tx_off;
    int tx_kind;
    size_t tx_payload_bytes;
    int retry_delay_ms;
    unsigned char grant[GRANT_MAX_BYTES];
    size_t grant_len;
} Relay;

static volatile sig_atomic_t g_stop, g_dump;

static const char *mode_name(int mode) {
    if (mode == MODE_RELAY) return "relay";
    if (mode == MODE_NONE) return "none";
    return "direct";
}

static int read_grant_file(const char *path, unsigned char *buffer, size_t maximum,
                           size_t *length, int noisy);

static void on_stop(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static void on_hup(int signal_number) {
    (void)signal_number;
    g_dump = 1;
}

static long long monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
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
    if (!end || *end != '\0' || port < 1 || port > 65535) return -1;
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, host, &out->sin_addr) != 1) return -1;
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    return 0;
}

static void format_endpoint(const struct sockaddr_in *address, char *out, size_t capacity) {
    char host[INET_ADDRSTRLEN];
    if (!address || !inet_ntop(AF_INET, &address->sin_addr, host, sizeof(host))) {
        if (capacity > 0) out[0] = '\0';
        return;
    }
    snprintf(out, capacity, "%s:%u", host, (unsigned)ntohs(address->sin_port));
}

static int open_socket(int type) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) return -1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static int udp_socket(const struct sockaddr_in *address) {
    int fd = open_socket(SOCK_DGRAM);
    if (fd < 0) {
        perror("xnet-adapter: socket");
        return -1;
    }
    int buffer = 4 << 20;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer));
    if (bind(fd, (const struct sockaddr *)address, sizeof(*address)) != 0) {
        perror("xnet-adapter: bind");
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        perror("xnet-adapter: fcntl");
        close(fd);
        return -1;
    }
    return fd;
}

static int same_address(const struct sockaddr_in *left, const struct sockaddr_in *right) {
    return left->sin_family == right->sin_family && left->sin_port == right->sin_port
        && left->sin_addr.s_addr == right->sin_addr.s_addr;
}

static int dump_state(const char *path, const Stats *stats, const char *mode, const char *peer) {
    char content[STATE_BUFFER_BYTES];
    int content_length = snprintf(content, sizeof(content),
                                  "from_wg_pkts=%llu\nfrom_wg_bytes=%llu\n"
                                  "from_underlay_pkts=%llu\nfrom_underlay_bytes=%llu\n"
                                  "drops=%llu\noversized=%llu\n"
                                  "relay_connects=%llu\nrelay_errors=%llu\n"
                                  "relay_frames_tx=%llu\nrelay_frames_rx=%llu\n"
                                  "mode=%s\npeer=%s\n",
                                  stats->from_wg_pkts, stats->from_wg_bytes,
                                  stats->from_underlay_pkts, stats->from_underlay_bytes,
                                  stats->drops, stats->oversized, stats->relay_connects,
                                  stats->relay_errors, stats->relay_frames_tx,
                                  stats->relay_frames_rx, mode, peer);
    if (content_length <= 0 || (size_t)content_length >= sizeof(content)) return 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        char temporary[STATE_BUFFER_BYTES];
        int path_length = snprintf(temporary, sizeof(temporary), "%s.tmp.%ld.%d", path,
                                   (long)getpid(), attempt);
        if (path_length <= 0 || (size_t)path_length >= sizeof(temporary)) return 0;
        int fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0) {
            if (errno == EEXIST || errno == ELOOP) continue;
            return 0;
        }
        ssize_t written = 0;
        while (written < content_length) {
            ssize_t step = write(fd, content + written, (size_t)(content_length - written));
            if (step < 0 && errno == EINTR) continue;
            if (step <= 0) break;
            written += step;
        }
        if (close(fd) != 0 || written != content_length) {
            unlink(temporary);
            return 0;
        }
        if (rename(temporary, path) != 0) {
            unlink(temporary);
            return 0;
        }
        return 1;
    }
    return 0;
}

static int install_handler(int signal_number, void (*handler)(int)) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    return sigaction(signal_number, &action, NULL) == 0 ? 0 : -1;
}

static int send_datagram(int fd, const unsigned char *buffer, size_t length,
                         const struct sockaddr_in *destination) {
    for (;;) {
        ssize_t sent = sendto(fd, buffer, length, 0, (const struct sockaddr *)destination,
                              sizeof(*destination));
        if (sent < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        return sent == (ssize_t)length ? 0 : -1;
    }
}

static void forward_direction(Direction *direction, unsigned char *buffer, Stats *stats) {
    for (int processed = 0; processed < DRAIN_BUDGET; processed++) {
        struct sockaddr_in source;
        socklen_t source_length = sizeof(source);
        ssize_t received = recvfrom(direction->input_fd, buffer, RELAY_BYTES, MSG_TRUNC,
                                    (struct sockaddr *)&source, &source_length);
        if (received < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                stats->drops++;
                stats->dirty = 1;
            }
            return;
        }
        if (received > RELAY_BYTES) {
            stats->oversized++;
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        if (!direction->expected_source || !direction->destination
            || !same_address(&source, direction->expected_source)) {
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        if (send_datagram(direction->output_fd, buffer, (size_t)received, direction->destination)
            == 0) {
            (*direction->packets)++;
            *direction->bytes += (unsigned long long)received;
        } else {
            stats->drops++;
        }
        stats->dirty = 1;
    }
}

static void relay_clear_transport(Relay *relay) {
    if (relay->ssl) {
        SSL_free(relay->ssl);
        relay->ssl = NULL;
    }
    if (relay->fd >= 0) {
        close(relay->fd);
        relay->fd = -1;
    }
    relay->state = RELAY_IDLE;
    relay->want_write = 0;
    relay->rx_len = 0;
    relay->tx_len = 0;
    relay->tx_off = 0;
    relay->tx_kind = 0;
    relay->tx_payload_bytes = 0;
    relay->deadline_ms = 0;
    relay->grant_len = 0;
    OPENSSL_cleanse(relay->grant, sizeof(relay->grant));
}

static void relay_fail(Relay *relay, Stats *stats) {
    if (relay->tx_len > relay->tx_off && relay->tx_kind == XNET_RELAY_SEND) {
        stats->drops++;
    }
    stats->relay_errors++;
    stats->dirty = 1;
    /* The daemon samples this state file for relay health each tick. */
    g_dump = 1;
    relay_clear_transport(relay);
    if (relay->retry_delay_ms <= 0) {
        relay->retry_delay_ms = RELAY_RETRY_MIN_MS;
    } else if (relay->retry_delay_ms < RELAY_RETRY_MAX_MS) {
        relay->retry_delay_ms *= 2;
        if (relay->retry_delay_ms > RELAY_RETRY_MAX_MS) {
            relay->retry_delay_ms = RELAY_RETRY_MAX_MS;
        }
    }
    relay->next_attempt_ms = monotonic_ms() + relay->retry_delay_ms;
}

static void relay_flush_tx(Relay *relay, Stats *stats) {
    while (relay->tx_off < relay->tx_len) {
        int written = SSL_write(relay->ssl, relay->tx + relay->tx_off,
                                (int)(relay->tx_len - relay->tx_off));
        if (written > 0) {
            relay->tx_off += (size_t)written;
            continue;
        }
        int error = SSL_get_error(relay->ssl, written);
        if (error == SSL_ERROR_WANT_WRITE) {
            relay->want_write = 1;
            return;
        }
        if (error == SSL_ERROR_WANT_READ) {
            relay->want_write = 0;
            return;
        }
        relay_fail(relay, stats);
        return;
    }
    if (relay->tx_kind == XNET_RELAY_BIND) {
        stats->relay_frames_tx++;
        stats->dirty = 1;
    } else if (relay->tx_kind == XNET_RELAY_SEND) {
        stats->relay_frames_tx++;
        stats->from_wg_pkts++;
        stats->from_wg_bytes += relay->tx_payload_bytes;
        stats->dirty = 1;
    }
    relay->tx_len = 0;
    relay->tx_off = 0;
    relay->tx_kind = 0;
    relay->tx_payload_bytes = 0;
    relay->want_write = 0;
}

static void relay_consume(Relay *relay, size_t bytes) {
    if (bytes >= relay->rx_len) {
        relay->rx_len = 0;
        return;
    }
    memmove(relay->rx, relay->rx + bytes, relay->rx_len - bytes);
    relay->rx_len -= bytes;
}

static int relay_process_rx(Relay *relay, const RelayConfig *config, Stats *stats,
                            int wg_fd, const struct sockaddr_in *wg_upstream, int active_mode) {
    while (relay->rx_len > 0) {
        XnetRelayFrame frame;
        int decoded = xnet_relay_decode(relay->rx, relay->rx_len, &frame);
        if (decoded == XNET_RELAY_DECODE_INCOMPLETE) return 0;
        if (decoded == XNET_RELAY_DECODE_BAD_LENGTH) {
            stats->drops++;
            relay_fail(relay, stats);
            return 1;
        }
        if (decoded == XNET_RELAY_DECODE_BAD_FRAME) {
            stats->drops++;
            stats->dirty = 1;
            relay_consume(relay, frame.frame_len);
            continue;
        }
        if (frame.kind == XNET_RELAY_BIND_ACK) {
            if (strcmp(frame.device, config->device) != 0) {
                stats->drops++;
                stats->dirty = 1;
            } else if (relay->state == RELAY_BINDING) {
                relay->state = RELAY_BOUND;
                relay->deadline_ms = 0;
                relay->retry_delay_ms = 0;
                stats->relay_connects++;
                stats->relay_frames_rx++;
                stats->dirty = 1;
                g_dump = 1;
            } else if (relay->state == RELAY_BOUND) {
                stats->relay_frames_rx++;
                stats->dirty = 1;
            } else {
                stats->drops++;
                stats->dirty = 1;
            }
        } else if (frame.kind == XNET_RELAY_DELIVER) {
            if (relay->state != RELAY_BOUND || active_mode != MODE_RELAY
                || strcmp(frame.peer, config->device) != 0
                || strcmp(frame.device, config->peer_device) != 0) {
                stats->drops++;
                stats->dirty = 1;
            } else if (send_datagram(wg_fd, relay->rx + frame.payload_offset,
                                     frame.payload_len, wg_upstream)
                       == 0) {
                stats->from_underlay_pkts++;
                stats->from_underlay_bytes += frame.payload_len;
                stats->relay_frames_rx++;
                stats->dirty = 1;
            } else {
                stats->drops++;
                stats->dirty = 1;
            }
        } else if (frame.kind == XNET_RELAY_KEEPALIVE) {
            if (relay->state == RELAY_BOUND) {
                stats->relay_frames_rx++;
            } else {
                stats->drops++;
            }
            stats->dirty = 1;
        } else if (frame.kind == XNET_RELAY_REJECTED) {
            stats->relay_frames_rx++;
            if (relay->state == RELAY_BOUND) {
                /* The relay sends a non-closing Rejected when it drops one Send
                 * (for example a full target outbound queue); the frame is lost
                 * but the session stays usable. A fatal rejection closes the
                 * connection right after, which the next read reports. */
                stats->drops++;
                stats->dirty = 1;
            } else {
                relay_fail(relay, stats);
                return 1;
            }
        } else {
            stats->drops++;
            stats->dirty = 1;
        }
        relay_consume(relay, frame.frame_len);
    }
    return 0;
}

static void relay_read_step(Relay *relay, const RelayConfig *config, Stats *stats,
                            int wg_fd, const struct sockaddr_in *wg_upstream, int active_mode) {
    for (int rounds = 0; rounds < 16; rounds++) {
        if (relay->rx_len >= sizeof(relay->rx)) {
            relay_fail(relay, stats);
            return;
        }
        int received = SSL_read(relay->ssl, relay->rx + relay->rx_len,
                                (int)(sizeof(relay->rx) - relay->rx_len));
        if (received > 0) {
            relay->rx_len += (size_t)received;
            relay->want_write = 0;
            if (relay_process_rx(relay, config, stats, wg_fd, wg_upstream, active_mode) != 0) {
                return;
            }
            continue;
        }
        int error = SSL_get_error(relay->ssl, received);
        if (error == SSL_ERROR_WANT_READ) {
            relay->want_write = 0;
            return;
        }
        if (error == SSL_ERROR_WANT_WRITE) {
            relay->want_write = 1;
            return;
        }
        relay_fail(relay, stats);
        return;
    }
}

static void relay_handshake_step(Relay *relay, const RelayConfig *config, Stats *stats) {
    int result = SSL_connect(relay->ssl);
    if (result == 1) {
        if (SSL_get_verify_result(relay->ssl) != X509_V_OK) {
            relay_fail(relay, stats);
            return;
        }
        if (read_grant_file(config->grant_file, relay->grant, sizeof(relay->grant),
                            &relay->grant_len, 0)
            != 0) {
            fprintf(stderr, "xnet-adapter: relay grant refresh failed\n");
            relay_fail(relay, stats);
            return;
        }
        size_t length = xnet_relay_encode(relay->tx, sizeof(relay->tx), XNET_RELAY_BIND,
                                          config->device, NULL, relay->grant,
                                          relay->grant_len);
        if (length == 0) {
            relay_fail(relay, stats);
            return;
        }
        relay->tx_len = length;
        relay->tx_off = 0;
        relay->tx_kind = XNET_RELAY_BIND;
        relay->tx_payload_bytes = relay->grant_len;
        relay->state = RELAY_BINDING;
        relay->deadline_ms = monotonic_ms() + RELAY_TIMEOUT_MS;
        relay->want_write = 0;
        relay_flush_tx(relay, stats);
        return;
    }
    int error = SSL_get_error(relay->ssl, result);
    if (error == SSL_ERROR_WANT_WRITE) {
        relay->want_write = 1;
        return;
    }
    if (error == SSL_ERROR_WANT_READ) {
        relay->want_write = 0;
        return;
    }
    relay_fail(relay, stats);
}

static void relay_tcp_connected(Relay *relay, const RelayConfig *config, Stats *stats) {
    SSL *ssl = SSL_new(relay->ctx);
    if (!ssl) {
        relay_fail(relay, stats);
        return;
    }
    relay->ssl = ssl;
    if (SSL_set_fd(ssl, relay->fd) != 1
        || SSL_set_tlsext_host_name(ssl, config->server_name) != 1
        || X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), config->server_name, 0)
               != 1) {
        relay_fail(relay, stats);
        return;
    }
    relay->state = RELAY_HANDSHAKE;
    relay->deadline_ms = monotonic_ms() + RELAY_TIMEOUT_MS;
    relay->want_write = 0;
    relay_handshake_step(relay, config, stats);
}

static void relay_begin_connect(Relay *relay, const RelayConfig *config, Stats *stats) {
    relay_clear_transport(relay);
    int fd = open_socket(SOCK_STREAM);
    if (fd < 0) {
        relay_fail(relay, stats);
        return;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        relay_fail(relay, stats);
        return;
    }
    int result = connect(fd, (const struct sockaddr *)&config->endpoint,
                         sizeof(config->endpoint));
    if (result == 0) {
        relay->fd = fd;
        relay->state = RELAY_CONNECTING;
        relay_tcp_connected(relay, config, stats);
        return;
    }
    if (errno == EINPROGRESS) {
        relay->fd = fd;
        relay->state = RELAY_CONNECTING;
        relay->deadline_ms = monotonic_ms() + RELAY_TIMEOUT_MS;
        return;
    }
    close(fd);
    relay_fail(relay, stats);
}

static void relay_io_event(Relay *relay, const RelayConfig *config, Stats *stats, int wg_fd,
                           const struct sockaddr_in *wg_upstream, short revents, int active_mode) {
    if (relay->state == RELAY_IDLE) return;
    if (revents & POLLNVAL) {
        relay_fail(relay, stats);
        return;
    }
    if (relay->state == RELAY_CONNECTING) {
        if (revents & (POLLOUT | POLLERR | POLLHUP)) {
            int socket_error = 0;
            socklen_t length = sizeof(socket_error);
            if (getsockopt(relay->fd, SOL_SOCKET, SO_ERROR, &socket_error, &length) != 0
                || socket_error != 0) {
                relay_fail(relay, stats);
                return;
            }
            relay_tcp_connected(relay, config, stats);
        }
        return;
    }
    if (relay->state == RELAY_HANDSHAKE) {
        if (revents & (POLLIN | POLLOUT | POLLERR | POLLHUP)) {
            relay_handshake_step(relay, config, stats);
        }
        return;
    }
    if (revents & (POLLIN | POLLHUP | POLLERR)) {
        relay_read_step(relay, config, stats, wg_fd, wg_upstream, active_mode);
        if (relay->state == RELAY_IDLE) return;
    } else if (relay->want_write && (revents & POLLOUT)) {
        relay_read_step(relay, config, stats, wg_fd, wg_upstream, active_mode);
        if (relay->state == RELAY_IDLE) return;
    }
    if (relay->tx_len > relay->tx_off && (revents & (POLLOUT | POLLIN))) {
        relay_flush_tx(relay, stats);
    }
}

static void relay_receive_wg(Relay *relay, const RelayConfig *config, Stats *stats, int wg_fd,
                             const struct sockaddr_in *wg_upstream, int active_mode,
                             unsigned char *buffer) {
    for (int processed = 0; processed < DRAIN_BUDGET; processed++) {
        if (relay->tx_len > relay->tx_off) return;
        struct sockaddr_in source;
        socklen_t source_length = sizeof(source);
        ssize_t received = recvfrom(wg_fd, buffer, RELAY_BYTES, MSG_TRUNC,
                                    (struct sockaddr *)&source, &source_length);
        if (received < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                stats->drops++;
                stats->dirty = 1;
            }
            return;
        }
        if (received > RELAY_BYTES) {
            stats->oversized++;
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        if (!same_address(&source, wg_upstream)) {
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        if (active_mode != MODE_RELAY || relay->state != RELAY_BOUND || received == 0) {
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        size_t length = xnet_relay_encode(relay->tx, sizeof(relay->tx), XNET_RELAY_SEND,
                                          config->device, config->peer_device, buffer,
                                          (size_t)received);
        if (length == 0) {
            stats->drops++;
            stats->dirty = 1;
            continue;
        }
        relay->tx_len = length;
        relay->tx_off = 0;
        relay->tx_kind = XNET_RELAY_SEND;
        relay->tx_payload_bytes = (size_t)received;
        relay_flush_tx(relay, stats);
        if (relay->state == RELAY_IDLE || relay->tx_len > relay->tx_off) return;
    }
}

static void drop_direction(int fd, unsigned char *buffer, Stats *stats) {
    for (int processed = 0; processed < DRAIN_BUDGET; processed++) {
        ssize_t received = recvfrom(fd, buffer, RELAY_BYTES, MSG_TRUNC, NULL, NULL);
        if (received < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                stats->drops++;
                stats->dirty = 1;
            }
            return;
        }
        if (received > RELAY_BYTES) stats->oversized++;
        stats->drops++;
        stats->dirty = 1;
    }
}

static int read_grant_file(const char *path, unsigned char *buffer, size_t maximum,
                           size_t *length, int noisy) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (noisy) {
            fprintf(stderr, "xnet-adapter: cannot open grant file: %s\n", strerror(errno));
        }
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != geteuid() || (info.st_mode & 077) != 0
        || info.st_size <= 0 || (unsigned long long)info.st_size > maximum) {
        if (noisy) {
            fprintf(stderr,
                    "xnet-adapter: grant file must be an owner-only regular file of 1..%zu "
                    "bytes\n",
                    maximum);
        }
        close(fd);
        return -1;
    }
    size_t expected = (size_t)info.st_size;
    size_t received = 0;
    while (received < expected) {
        ssize_t step = read(fd, buffer + received, expected - received);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) {
            if (noisy) fprintf(stderr, "xnet-adapter: short read on grant file\n");
            OPENSSL_cleanse(buffer, received);
            close(fd);
            return -1;
        }
        received += (size_t)step;
    }
    unsigned char extra;
    ssize_t more = read(fd, &extra, 1);
    if (more < 0 && errno == EINTR) more = read(fd, &extra, 1);
    if (more != 0) {
        if (noisy) fprintf(stderr, "xnet-adapter: grant file changed while reading\n");
        OPENSSL_cleanse(buffer, received);
        close(fd);
        return -1;
    }
    close(fd);
    *length = expected;
    return 0;
}

static int parse_token_mode(const char *value, size_t length, int relay_configured,
                            int *active_mode, Stats *stats) {
    if (length == 6 && memcmp(value, "direct", 6) == 0) {
        if (*active_mode != MODE_DIRECT) {
            *active_mode = MODE_DIRECT;
            stats->dirty = 1;
        }
        return 0;
    }
    if (length == 5 && memcmp(value, "relay", 5) == 0) {
        if (!relay_configured) return 0;
        if (*active_mode != MODE_RELAY) {
            *active_mode = MODE_RELAY;
            stats->dirty = 1;
        }
        return 0;
    }
    if (length == 4 && memcmp(value, "none", 4) == 0) {
        if (*active_mode != MODE_NONE) {
            *active_mode = MODE_NONE;
            stats->dirty = 1;
        }
        return 0;
    }
    return -1;
}

static void parse_path_tokens(const char *content, size_t start, size_t end,
                              int relay_configured, int *active_mode,
                              struct sockaddr_in *peer_address, int *peer_set,
                              char *peer_text, size_t peer_text_capacity, Stats *stats) {
    size_t index = start;
    while (index < end) {
        while (index < end && (content[index] == ' ' || content[index] == '\t')) index++;
        size_t token_end = index;
        while (token_end < end && content[token_end] != ' ' && content[token_end] != '\t') {
            token_end++;
        }
        size_t token_length = token_end - index;
        if (token_length > 0 && token_length < 160) {
            char token[160];
            for (size_t copy = 0; copy < token_length; copy++) {
                token[copy] = content[index + copy];
            }
            token[token_length] = '\0';
            if (token[token_length - 1] == '\r') {
                token[--token_length] = '\0';
            }
            if (token_length > 5 && memcmp(token, "mode=", 5) == 0) {
                (void)parse_token_mode(token + 5, token_length - 5, relay_configured,
                                       active_mode, stats);
            } else if (token_length > 5 && memcmp(token, "peer=", 5) == 0) {
                struct sockaddr_in parsed;
                if (parse_endpoint(token + 5, &parsed) == 0) {
                    *peer_address = parsed;
                    *peer_set = 1;
                    format_endpoint(&parsed, peer_text, peer_text_capacity);
                    stats->dirty = 1;
                }
            }
        }
        index = token_end;
    }
}

static void read_path_file(const char *path, int relay_configured, int *active_mode,
                           struct sockaddr_in *peer_address, int *peer_set, char *peer_text,
                           size_t peer_text_capacity, Stats *stats) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return;
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != geteuid() || (info.st_mode & 077) != 0
        || info.st_size < 0 || info.st_size > PATH_FILE_MAX_BYTES) {
        close(fd);
        return;
    }
    char content[PATH_FILE_MAX_BYTES];
    size_t length = 0;
    while (length < sizeof(content)) {
        ssize_t step = read(fd, content + length, sizeof(content) - length);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) break;
        length += (size_t)step;
    }
    close(fd);
    size_t start = 0;
    while (start < length) {
        size_t end = start;
        while (end < length && content[end] != '\n') end++;
        parse_path_tokens(content, start, end, relay_configured, active_mode, peer_address,
                          peer_set, peer_text, peer_text_capacity, stats);
        start = end < length ? end + 1 : end;
    }
}

static int open_relay_context(Relay *relay, const RelayConfig *config) {
    SSL_CTX *context = SSL_CTX_new(TLS_client_method());
    if (!context) return -1;
    if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1
        || SSL_CTX_load_verify_locations(context, config->ca_path, NULL) != 1) {
        SSL_CTX_free(context);
        return -1;
    }
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_mode(context, SSL_MODE_ENABLE_PARTIAL_WRITE
                                  | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    relay->ctx = context;
    return 0;
}

static void usage(void) {
    fprintf(stderr,
            "usage: xnet-adapter --wg-bind HOST:PORT --wg-upstream HOST:PORT "
            "--underlay-bind HOST:PORT --underlay-peer HOST:PORT --state PATH "
            "[--peer-device NAME --relay HOST:PORT --relay-ca PEM --relay-name NAME "
            "--relay-device NAME --grant-file PATH] [--mode direct|relay] "
            "[--path-file PATH]\n");
}

int main(int argc, char **argv) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("xnet-adapter: signal");
        return 1;
    }
    const char *wg_bind_spec = NULL, *wg_upstream_spec = NULL;
    const char *underlay_bind_spec = NULL, *underlay_peer_spec = NULL, *state_path = NULL;
    const char *peer_device = NULL, *relay_spec = NULL, *relay_ca = NULL, *relay_name = NULL;
    const char *relay_device = NULL, *grant_file = NULL, *mode_spec = NULL;
    const char *path_file_spec = NULL;
    for (int index = 1; index < argc; index++) {
        const char *option = argv[index];
        if (strcmp(option, "--wg-bind") == 0 && index + 1 < argc) {
            wg_bind_spec = argv[++index];
        } else if (strcmp(option, "--wg-upstream") == 0 && index + 1 < argc) {
            wg_upstream_spec = argv[++index];
        } else if (strcmp(option, "--underlay-bind") == 0 && index + 1 < argc) {
            underlay_bind_spec = argv[++index];
        } else if (strcmp(option, "--underlay-peer") == 0 && index + 1 < argc) {
            underlay_peer_spec = argv[++index];
        } else if (strcmp(option, "--state") == 0 && index + 1 < argc) {
            state_path = argv[++index];
        } else if (strcmp(option, "--peer-device") == 0 && index + 1 < argc) {
            peer_device = argv[++index];
        } else if (strcmp(option, "--relay") == 0 && index + 1 < argc) {
            relay_spec = argv[++index];
        } else if (strcmp(option, "--relay-ca") == 0 && index + 1 < argc) {
            relay_ca = argv[++index];
        } else if (strcmp(option, "--relay-name") == 0 && index + 1 < argc) {
            relay_name = argv[++index];
        } else if (strcmp(option, "--relay-device") == 0 && index + 1 < argc) {
            relay_device = argv[++index];
        } else if (strcmp(option, "--grant-file") == 0 && index + 1 < argc) {
            grant_file = argv[++index];
        } else if (strcmp(option, "--mode") == 0 && index + 1 < argc) {
            mode_spec = argv[++index];
        } else if (strcmp(option, "--path-file") == 0 && index + 1 < argc) {
            path_file_spec = argv[++index];
        } else if (strcmp(option, "--help") == 0 || strcmp(option, "-h") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    int any_relay = peer_device || relay_spec || relay_ca || relay_name || relay_device
                 || grant_file;
    int relay_configured = peer_device && relay_spec && relay_ca && relay_name && relay_device
                        && grant_file;
    if (any_relay && !relay_configured) {
        fprintf(stderr, "xnet-adapter: relay options must be provided together\n");
        return 2;
    }
    int active_mode = MODE_DIRECT;
    if (mode_spec) {
        if (strcmp(mode_spec, "direct") == 0) {
            active_mode = MODE_DIRECT;
        } else if (strcmp(mode_spec, "relay") == 0) {
            active_mode = MODE_RELAY;
        } else {
            fprintf(stderr, "xnet-adapter: mode must be direct or relay\n");
            return 2;
        }
    }
    if (active_mode == MODE_RELAY && !relay_configured) {
        fprintf(stderr, "xnet-adapter: relay mode requires relay options\n");
        return 2;
    }
    if (!wg_bind_spec || !wg_upstream_spec || !underlay_bind_spec || !state_path
        || (!underlay_peer_spec && !relay_configured)) {
        usage();
        return 2;
    }
    if (strlen(state_path) >= STATE_PATH_MAX) {
        fprintf(stderr, "xnet-adapter: state path is too long\n");
        return 2;
    }
    if (path_file_spec && strlen(path_file_spec) >= RELAY_CONFIG_PATH_MAX) {
        fprintf(stderr, "xnet-adapter: path file path is too long\n");
        return 2;
    }
    if (relay_configured) {
        if (!xnet_relay_name_ok(relay_device) || !xnet_relay_name_ok(peer_device)) {
            fprintf(stderr, "xnet-adapter: invalid relay device name\n");
            return 2;
        }
        if (!relay_name || relay_name[0] == '\0' || strlen(relay_name) > 255) {
            fprintf(stderr, "xnet-adapter: invalid relay server name\n");
            return 2;
        }
    }
    struct sockaddr_in wg_bind, wg_upstream, underlay_bind, underlay_peer;
    if (parse_endpoint(wg_bind_spec, &wg_bind) != 0
        || parse_endpoint(wg_upstream_spec, &wg_upstream) != 0
        || parse_endpoint(underlay_bind_spec, &underlay_bind) != 0
        || (underlay_peer_spec && parse_endpoint(underlay_peer_spec, &underlay_peer) != 0)) {
        fprintf(stderr, "xnet-adapter: endpoint arguments must be IPv4 host:port\n");
        return 2;
    }
    Relay relay;
    memset(&relay, 0, sizeof(relay));
    relay.fd = -1;
    relay.state = RELAY_IDLE;
    RelayConfig relay_config;
    memset(&relay_config, 0, sizeof(relay_config));
    if (relay_configured) {
        relay_config.configured = 1;
        relay_config.ca_path = relay_ca;
        relay_config.server_name = relay_name;
        relay_config.device = relay_device;
        relay_config.peer_device = peer_device;
        relay_config.grant_file = grant_file;
        if (parse_endpoint(relay_spec, &relay_config.endpoint) != 0) {
            fprintf(stderr, "xnet-adapter: relay endpoint must be IPv4 host:port\n");
            return 2;
        }
        unsigned char grant_check[GRANT_MAX_BYTES];
        size_t grant_check_len = 0;
        int grant_ok = read_grant_file(grant_file, grant_check, sizeof(grant_check),
                                       &grant_check_len, 1)
                    == 0;
        OPENSSL_cleanse(grant_check, sizeof(grant_check));
        if (!grant_ok) return 2;
        if (open_relay_context(&relay, &relay_config) != 0) {
            fprintf(stderr, "xnet-adapter: relay TLS context setup failed\n");
            ERR_print_errors_fp(stderr);
            return 1;
        }
    }
    int wg_fd = udp_socket(&wg_bind);
    int underlay_fd = udp_socket(&underlay_bind);
    if (wg_fd < 0 || underlay_fd < 0) {
        if (wg_fd >= 0) close(wg_fd);
        if (underlay_fd >= 0) close(underlay_fd);
        if (relay.ctx) SSL_CTX_free(relay.ctx);
        return 1;
    }
    if (install_handler(SIGTERM, on_stop) != 0 || install_handler(SIGINT, on_stop) != 0
        || install_handler(SIGHUP, on_hup) != 0) {
        perror("xnet-adapter: sigaction");
        close(wg_fd);
        close(underlay_fd);
        if (relay.ctx) SSL_CTX_free(relay.ctx);
        return 1;
    }

    Stats stats;
    memset(&stats, 0, sizeof(stats));
    struct sockaddr_in peer_address;
    memset(&peer_address, 0, sizeof(peer_address));
    int peer_set = 0;
    char peer_text[64];
    peer_text[0] = '\0';
    if (underlay_peer_spec) {
        peer_address = underlay_peer;
        peer_set = 1;
        format_endpoint(&peer_address, peer_text, sizeof(peer_text));
    }
    long long last_path_ms = monotonic_ms();
    if (path_file_spec) {
        read_path_file(path_file_spec, relay_config.configured, &active_mode, &peer_address,
                       &peer_set, peer_text, sizeof(peer_text), &stats);
        last_path_ms = monotonic_ms();
    }
    time_t last_write = time(NULL);
    if (dump_state(state_path, &stats, mode_name(active_mode), peer_text) == 1) {
        stats.dirty = 0;
    }
    unsigned char buffer[RELAY_BYTES];
    while (!g_stop) {
        long long now_ms = monotonic_ms();
        if (path_file_spec && now_ms - last_path_ms >= PATH_POLL_MS) {
            read_path_file(path_file_spec, relay_config.configured, &active_mode,
                           &peer_address, &peer_set, peer_text, sizeof(peer_text), &stats);
            last_path_ms = now_ms;
        }
        if (relay_config.configured) {
            if (active_mode == MODE_RELAY && relay.state == RELAY_IDLE
                && now_ms >= relay.next_attempt_ms) {
                relay_begin_connect(&relay, &relay_config, &stats);
            }
            if (relay.state == RELAY_CONNECTING || relay.state == RELAY_HANDSHAKE
                || relay.state == RELAY_BINDING) {
                if (relay.deadline_ms > 0 && now_ms >= relay.deadline_ms) {
                    relay_fail(&relay, &stats);
                }
            }
        }
        time_t now = time(NULL);
        if (g_dump || (stats.dirty && (now < last_write || now - last_write >= STATE_WRITE_SECONDS))) {
            if (dump_state(state_path, &stats, mode_name(active_mode), peer_text) == 1) {
                stats.dirty = 0;
                last_write = time(NULL);
            }
            g_dump = 0;
        }
        Direction from_wg = {
            .input_fd = wg_fd, .output_fd = underlay_fd,
            .expected_source = &wg_upstream,
            .destination = peer_set ? &peer_address : NULL,
            .packets = &stats.from_wg_pkts, .bytes = &stats.from_wg_bytes,
        };
        Direction from_underlay = {
            .input_fd = underlay_fd, .output_fd = wg_fd,
            .expected_source = peer_set ? &peer_address : NULL,
            .destination = &wg_upstream,
            .packets = &stats.from_underlay_pkts, .bytes = &stats.from_underlay_bytes,
        };
        struct pollfd fds[3];
        int count = 0;
        int wg_index = -1, underlay_index = -1, relay_index = -1;
        int poll_wg = 1;
        if (active_mode == MODE_RELAY && relay.state == RELAY_BOUND
            && relay.tx_len > relay.tx_off) {
            poll_wg = 0;
        }
        if (poll_wg) {
            fds[count] = (struct pollfd){.fd = wg_fd, .events = POLLIN, .revents = 0};
            wg_index = count++;
        }
        fds[count] = (struct pollfd){.fd = underlay_fd, .events = POLLIN, .revents = 0};
        underlay_index = count++;
        if (relay_config.configured && relay.state != RELAY_IDLE) {
            short events = POLLIN;
            if (relay.state == RELAY_CONNECTING) {
                events |= POLLOUT;
            } else if (relay.state == RELAY_HANDSHAKE) {
                if (relay.want_write) events |= POLLOUT;
            } else if (relay.tx_len > relay.tx_off || relay.want_write) {
                events |= POLLOUT;
            }
            fds[count] = (struct pollfd){.fd = relay.fd, .events = events, .revents = 0};
            relay_index = count++;
        }
        int timeout_ms = (path_file_spec || relay_config.configured) ? 100 : 1000;
        int ready = poll(fds, (nfds_t)count, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("xnet-adapter: poll");
            break;
        }
        if (ready == 0) continue;
        int fatal = 0;
        if (wg_index >= 0 && fds[wg_index].revents) {
            short revents = fds[wg_index].revents;
            if (revents & POLLNVAL) fatal = 1;
            if (revents & (POLLIN | POLLERR)) {
                if (active_mode == MODE_DIRECT) {
                    forward_direction(&from_wg, buffer, &stats);
                } else if (active_mode == MODE_RELAY) {
                    relay_receive_wg(&relay, &relay_config, &stats, wg_fd, &wg_upstream,
                                     active_mode, buffer);
                } else {
                    drop_direction(wg_fd, buffer, &stats);
                }
            }
            if (revents & POLLHUP) fatal = 1;
        }
        if (fds[underlay_index].revents) {
            short revents = fds[underlay_index].revents;
            if (revents & POLLNVAL) fatal = 1;
            if (revents & (POLLIN | POLLERR)) {
                if (active_mode == MODE_NONE) {
                    drop_direction(underlay_fd, buffer, &stats);
                } else {
                    forward_direction(&from_underlay, buffer, &stats);
                }
            }
            if (revents & POLLHUP) fatal = 1;
        }
        if (relay_index >= 0 && fds[relay_index].revents) {
            relay_io_event(&relay, &relay_config, &stats, wg_fd, &wg_upstream,
                           fds[relay_index].revents, active_mode);
        }
        if (fatal) break;
    }
    (void)dump_state(state_path, &stats, mode_name(active_mode), peer_text);
    relay_clear_transport(&relay);
    if (relay.ctx) SSL_CTX_free(relay.ctx);
    close(wg_fd);
    close(underlay_fd);
    return 0;
}
