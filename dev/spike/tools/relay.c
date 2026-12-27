// Dev-only minimal TLS relay for the xnet N0 packet-backend spike.
// Terminates TLS with generated dev PEMs, binds two devices (a/b), and forwards
// opaque relay-framed payloads using the framing contract (4-byte BE length,
// 1-byte kind, payload). Payload bytes are never parsed or decrypted.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RELAY_BYTES 65536
#define RXBUF_SIZE (4 * (5 + RELAY_BYTES))
#define MAX_CLIENTS 2

enum { KIND_BIND = 1, KIND_BIND_ACK = 2, KIND_SEND = 3, KIND_DELIVER = 4, KIND_KEEPALIVE = 5, KIND_REJECTED = 6 };

static volatile sig_atomic_t g_dump = 0;
static volatile sig_atomic_t g_quit = 0;
static void on_hup(int sig) { (void)sig; g_dump = 1; }
static void on_term(int sig) { (void)sig; g_quit = 1; }

typedef struct {
    int fd;
    SSL *ssl;
    char name[64];
    unsigned char rx[RXBUF_SIZE];
    size_t rx_len;
    unsigned long long frames_rx, frames_tx;
    unsigned long long bytes_rx, bytes_tx;
} Client;

typedef struct {
    unsigned long long frames_rx, frames_tx;
    unsigned long long bytes_rx, bytes_tx;
    unsigned long long marker_hits;
    unsigned long long malformed;
    unsigned long long dropped;
    const char *marker;
    size_t marker_len;
    unsigned long long sample_frames;
    char samples[1024];
    size_t samples_len;
} Stats;

static Stats g_stats;
static const char *g_stats_path = NULL;
static unsigned long long g_sample_limit = 8;

static long proc_cpu_ms(long *stime_out) {
    FILE *f = fopen("/proc/self/stat", "r");
    if (!f) return -1;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    if (!p) return -1;
    p++;
    unsigned long utime = 0, stime = 0;
    char *save = NULL;
    int idx = 0;
    for (char *tok = strtok_r(p, " ", &save); tok; tok = strtok_r(NULL, " ", &save), idx++) {
        if (idx == 11) utime = strtoul(tok, NULL, 10);
        else if (idx == 12) { stime = strtoul(tok, NULL, 10); break; }
    }
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    if (stime_out) *stime_out = (long)(stime * 1000 / (unsigned long)hz);
    return (long)(utime * 1000 / (unsigned long)hz);
}

static void dump_stats(const char *reason) {
    if (!g_stats_path) return;
    long stime = 0;
    long utime = proc_cpu_ms(&stime);
    char buf[4096];
    int n = snprintf(buf, sizeof(buf),
                     "reason=%s frames_rx=%llu frames_tx=%llu bytes_rx=%llu bytes_tx=%llu "
                     "marker_hits=%llu malformed=%llu dropped=%llu sample_frames=%llu "
                     "utime_ms=%ld stime_ms=%ld\nsamples=%s\n",
                     reason, g_stats.frames_rx, g_stats.frames_tx, g_stats.bytes_rx, g_stats.bytes_tx,
                     g_stats.marker_hits, g_stats.malformed, g_stats.dropped, g_stats.sample_frames,
                     utime, stime, g_stats.samples);
    if (n <= 0) return;
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_stats_path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fwrite(buf, 1, (size_t)n, f);
    fclose(f);
    rename(tmp, g_stats_path);
}

static void put_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}
static uint32_t get_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static size_t encode_frame(unsigned char *out, int kind, const unsigned char *payload, size_t len) {
    put_be32(out, (uint32_t)(len + 1));
    out[4] = (unsigned char)kind;
    if (len > 0) memcpy(out + 5, payload, len);
    return 5 + len;
}

static int poll_wait(int fd, short events, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = events, .revents = 0};
    int rc;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc > 0 ? 0 : -1;
}

static int ssl_write_all(SSL *ssl, const unsigned char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, data + off, (int)(len - off));
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_WRITE) {
            if (poll_wait(SSL_get_fd(ssl), POLLOUT, 2000) != 0) return -1;
            continue;
        }
        if (err == SSL_ERROR_WANT_READ) {
            if (poll_wait(SSL_get_fd(ssl), POLLIN, 2000) != 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *bind_host = "0.0.0.0";
    const char *port = "443";
    const char *cert = NULL;
    const char *key = NULL;
    const char *marker = "";
    const char *device_a = "a";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) bind_host = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = argv[++i];
        else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) cert = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key = argv[++i];
        else if (strcmp(argv[i], "--stats") == 0 && i + 1 < argc) g_stats_path = argv[++i];
        else if (strcmp(argv[i], "--marker") == 0 && i + 1 < argc) marker = argv[++i];
        else if (strcmp(argv[i], "--device-a") == 0 && i + 1 < argc) device_a = argv[++i];
        else if (strcmp(argv[i], "--sample-frames") == 0 && i + 1 < argc) g_sample_limit = (unsigned long long)atoi(argv[++i]);
        else { fprintf(stderr, "unknown arg %s\n", argv[i]); return 2; }
    }
    if (!cert || !key) {
        fprintf(stderr, "relay: --cert --key required\n");
        return 2;
    }
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.marker = marker;
    g_stats.marker_len = strlen(marker);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_hup;
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 1;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo *res = NULL;
    if (getaddrinfo(bind_host, port, &hints, &res) != 0 || !res) {
        fprintf(stderr, "relay: getaddrinfo failed\n");
        return 1;
    }
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(lfd, res->ai_addr, res->ai_addrlen) != 0 || listen(lfd, 8) != 0) {
        perror("relay bind/listen");
        return 1;
    }
    freeaddrinfo(res);
    printf("READY relay port=%s\n", port);
    fflush(stdout);

    Client clients[MAX_CLIENTS];
    memset(clients, 0, sizeof(clients));
    for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;

    // Accept one client at a time, blocking until two are bound (or quit).
    int accepted = 0;
    while (accepted < MAX_CLIENTS && !g_quit) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN, .revents = 0};
        int pr = poll(&pfd, 1, 200);
        if (pr <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(cfd);
            continue;
        }
        clients[accepted].fd = cfd;
        clients[accepted].ssl = ssl;
        clients[accepted].name[0] = 0;
        clients[accepted].rx_len = 0;
        // Read Bind frame blocking with a 10s timeout.
        struct timeval tv = {.tv_sec = 10, .tv_usec = 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int bound = 0;
        while (!bound && !g_quit) {
            int n = SSL_read(ssl, clients[accepted].rx + clients[accepted].rx_len,
                             (int)(sizeof(clients[accepted].rx) - clients[accepted].rx_len));
            if (n <= 0) break;
            clients[accepted].rx_len += (size_t)n;
            while (clients[accepted].rx_len >= 5) {
                uint32_t declared = get_be32(clients[accepted].rx);
                if (declared < 1 || declared - 1 > RELAY_BYTES || 4 + declared > clients[accepted].rx_len) {
                    break;
                }
                int kind = clients[accepted].rx[4];
                size_t plen = declared - 1;
                if (kind == KIND_BIND && plen < sizeof(clients[accepted].name)) {
                    memcpy(clients[accepted].name, clients[accepted].rx + 5, plen);
                    clients[accepted].name[plen] = 0;
                    bound = 1;
                    unsigned char ack[5];
                    size_t alen = encode_frame(ack, KIND_BIND_ACK, NULL, 0);
                    if (ssl_write_all(ssl, ack, alen) != 0) {
                        bound = 0;
                    }
                    fprintf(stderr, "relay bind slot=%d device=%s\n", accepted, clients[accepted].name);
                    fflush(stderr);
                }
                memmove(clients[accepted].rx, clients[accepted].rx + 4 + declared,
                        clients[accepted].rx_len - (4 + declared));
                clients[accepted].rx_len -= 4 + declared;
                if (bound) break;
            }
        }
        tv.tv_sec = 0;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (!bound) {
            SSL_free(ssl);
            close(cfd);
            continue;
        }
        int flags = fcntl(cfd, F_GETFL, 0);
        if (flags >= 0) fcntl(cfd, F_SETFL, flags | O_NONBLOCK);
        accepted++;
    }
    fprintf(stderr, "relay ready clients=%d\n", accepted);
    fflush(stderr);

    unsigned char outframe[5 + RELAY_BYTES];
    while (!g_quit && accepted == MAX_CLIENTS) {
        if (g_dump) {
            dump_stats("signal");
            g_dump = 0;
        }
        struct pollfd pfds[2];
        for (int i = 0; i < MAX_CLIENTS; i++) {
            pfds[i] = (struct pollfd){.fd = clients[i].fd, .events = POLLIN, .revents = 0};
        }
        int pr = poll(pfds, MAX_CLIENTS, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            Client *c = &clients[i];
            for (;;) {
                int n = SSL_read(c->ssl, c->rx + c->rx_len, (int)(sizeof(c->rx) - c->rx_len));
                if (n <= 0) {
                    int err = SSL_get_error(c->ssl, n);
                    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
                    if (n == 0 || err == SSL_ERROR_ZERO_RETURN) {
                        fprintf(stderr, "relay peer closed slot=%d\n", i);
                        accepted = 0;
                    }
                    break;
                }
                c->rx_len += (size_t)n;
                while (c->rx_len >= 5) {
                    uint32_t declared = get_be32(c->rx);
                    if (declared < 1 || declared - 1 > RELAY_BYTES) {
                        g_stats.malformed++;
                        c->rx_len = 0;
                        break;
                    }
                    size_t total = 4 + declared;
                    if (total > c->rx_len) break;
                    int kind = c->rx[4];
                    const unsigned char *payload = c->rx + 5;
                    size_t plen = declared - 1;
                    if (kind == KIND_SEND || kind == KIND_DELIVER) {
                        c->frames_rx++;
                        c->bytes_rx += plen;
                        g_stats.frames_rx++;
                        g_stats.bytes_rx += plen;
                        if (g_stats.marker_len > 0 && plen >= g_stats.marker_len) {
                            for (size_t k = 0; k + g_stats.marker_len <= plen; k++) {
                                if (memcmp(payload + k, g_stats.marker, g_stats.marker_len) == 0) {
                                    g_stats.marker_hits++;
                                }
                            }
                        }
                        if (g_stats.sample_frames < g_sample_limit) {
                            char hex[128];
                            size_t take = plen < 32 ? plen : 32;
                            size_t pos = 0;
                            for (size_t k = 0; k < take && pos + 3 < sizeof(hex); k++) {
                                pos += (size_t)snprintf(hex + pos, sizeof(hex) - pos, "%02x", payload[k]);
                            }
                            hex[pos] = 0;
                            g_stats.samples_len += (size_t)snprintf(
                                g_stats.samples + g_stats.samples_len,
                                sizeof(g_stats.samples) - g_stats.samples_len,
                                "sample_frame_%llu=kind:%d,len:%zu,first%zu:%s ",
                                g_stats.sample_frames, kind, plen, take, hex);
                            g_stats.sample_frames++;
                        }
                        int peer = 1 - i;
                        if (clients[peer].fd >= 0) {
                            size_t flen = encode_frame(outframe, KIND_DELIVER, payload, plen);
                            if (ssl_write_all(clients[peer].ssl, outframe, flen) == 0) {
                                clients[peer].frames_tx++;
                                clients[peer].bytes_tx += plen;
                                g_stats.frames_tx++;
                                g_stats.bytes_tx += plen;
                            } else {
                                g_stats.dropped++;
                            }
                        } else {
                            g_stats.dropped++;
                        }
                    } else if (kind == KIND_KEEPALIVE) {
                        // ignore
                    } else {
                        g_stats.malformed++;
                    }
                    memmove(c->rx, c->rx + total, c->rx_len - total);
                    c->rx_len -= total;
                }
            }
        }
    }
    dump_stats("exit");
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].ssl) SSL_free(clients[i].ssl);
        if (clients[i].fd >= 0) close(clients[i].fd);
    }
    close(lfd);
    SSL_CTX_free(ctx);
    (void)device_a;
    return 0;
}
