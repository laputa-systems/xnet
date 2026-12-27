// Dev-only local UDP adapter for the xnet N0 packet-backend spike.
// Exposes a loopback UDP endpoint to kernel WireGuard, forwards opaque
// WireGuard datagrams directly over UDP or through a framed TLS relay.
// Path switch: SIGUSR1 -> relay, SIGUSR2 -> direct, SIGHUP -> dump stats, SIGTERM -> exit.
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
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RELAY_BYTES 65536
#define FRAME_MAX (4 + 1 + RELAY_BYTES)
#define RXBUF_SIZE (3 * FRAME_MAX)

enum { KIND_BIND = 1, KIND_BIND_ACK = 2, KIND_SEND = 3, KIND_DELIVER = 4, KIND_KEEPALIVE = 5, KIND_REJECTED = 6 };
enum { MODE_DIRECT = 0, MODE_RELAY = 1 };

static volatile sig_atomic_t g_mode_req = -1;
static volatile sig_atomic_t g_dump = 0;
static volatile sig_atomic_t g_quit = 0;

static void on_usr1(int sig) { (void)sig; g_mode_req = MODE_RELAY; }
static void on_usr2(int sig) { (void)sig; g_mode_req = MODE_DIRECT; }
static void on_hup(int sig) { (void)sig; g_dump = 1; }
static void on_term(int sig) { (void)sig; g_quit = 1; }

typedef struct {
    int mode;
    int switches;
    int relay_connected;
    unsigned long long from_wg_pkts, from_wg_bytes;
    unsigned long long direct_tx_pkts, direct_tx_bytes;
    unsigned long long direct_rx_pkts, direct_rx_bytes;
    unsigned long long relay_tx_frames, relay_tx_bytes;
    unsigned long long relay_rx_frames, relay_rx_bytes;
    unsigned long long to_wg_pkts, to_wg_bytes;
    unsigned long long wg_init_seen, wg_response_seen, wg_transport_seen, wg_other_seen;
    unsigned long long drops, marker_hits;
    const char *marker;
    size_t marker_len;
} Stats;

static Stats g_stats;
static const char *g_stats_path = NULL;

static void proc_io_bytes(unsigned long long *rchar, unsigned long long *wchar) {
    *rchar = 0;
    *wchar = 0;
    FILE *f = fopen("/proc/self/io", "r");
    if (!f) {
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        if (sscanf(line, "rchar: %llu", &v) == 1) *rchar = v;
        else if (sscanf(line, "wchar: %llu", &v) == 1) *wchar = v;
    }
    fclose(f);
}

static void classify_wg(Stats *s, const unsigned char *data, size_t len) {
    if (len >= 4 && data[1] == 0 && data[2] == 0 && data[3] == 0) {
        if (data[0] == 1 && len == 148) { s->wg_init_seen++; return; }
        if (data[0] == 2 && len == 92) { s->wg_response_seen++; return; }
        if (data[0] == 4 && len >= 32) { s->wg_transport_seen++; return; }
    }
    s->wg_other_seen++;
}

static long proc_cpu_ms(long *stime_out) {
    FILE *f = fopen("/proc/self/stat", "r");
    if (!f) {
        return -1;
    }
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    char *p = strrchr(buf, ')');
    if (!p) {
        return -1;
    }
    p++;
    unsigned long utime = 0, stime = 0;
    // fields after comm: state(3) ppid(4) ... utime=14 stime=15 => 12th and 13th tokens after comm
    char *save = NULL;
    int idx = 0;
    for (char *tok = strtok_r(p, " ", &save); tok; tok = strtok_r(NULL, " ", &save), idx++) {
        if (idx == 11) {
            utime = strtoul(tok, NULL, 10);
        } else if (idx == 12) {
            stime = strtoul(tok, NULL, 10);
            break;
        }
    }
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) {
        hz = 100;
    }
    if (stime_out) {
        *stime_out = (long)(stime * 1000 / (unsigned long)hz);
    }
    return (long)(utime * 1000 / (unsigned long)hz);
}

static void dump_stats(const char *path, const Stats *s, const char *reason) {
    if (!path) {
        return;
    }
    long stime = 0;
    long utime = proc_cpu_ms(&stime);
    unsigned long long rchar = 0, wchar = 0;
    proc_io_bytes(&rchar, &wchar);
    char buf[3072];
    int n = snprintf(buf, sizeof(buf),
                     "reason=%s mode=%s switches=%d relay_connected=%d\n"
                     "from_wg_pkts=%llu from_wg_bytes=%llu\n"
                     "direct_tx_pkts=%llu direct_tx_bytes=%llu\n"
                     "direct_rx_pkts=%llu direct_rx_bytes=%llu\n"
                     "relay_tx_frames=%llu relay_tx_bytes=%llu\n"
                     "relay_rx_frames=%llu relay_rx_bytes=%llu\n"
                     "to_wg_pkts=%llu to_wg_bytes=%llu\n"
                     "wg_init_seen=%llu wg_response_seen=%llu wg_transport_seen=%llu wg_other_seen=%llu\n"
                     "drops=%llu marker_hits=%llu utime_ms=%ld stime_ms=%ld rchar=%llu wchar=%llu\n",
                     reason, s->mode == MODE_RELAY ? "relay" : "direct", s->switches, s->relay_connected,
                     s->from_wg_pkts, s->from_wg_bytes, s->direct_tx_pkts, s->direct_tx_bytes,
                     s->direct_rx_pkts, s->direct_rx_bytes, s->relay_tx_frames, s->relay_tx_bytes,
                     s->relay_rx_frames, s->relay_rx_bytes, s->to_wg_pkts, s->to_wg_bytes,
                     s->wg_init_seen, s->wg_response_seen, s->wg_transport_seen, s->wg_other_seen,
                     s->drops, s->marker_hits, utime, stime, rchar, wchar);
    if (n <= 0) {
        return;
    }
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) {
        return;
    }
    fwrite(buf, 1, (size_t)n, f);
    fclose(f);
    rename(tmp, path);
}

static int resolve_udp(const char *spec, int passive, struct sockaddr_storage *out, socklen_t *out_len) {
    char host[128];
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec) {
        return -1;
    }
    size_t hlen = (size_t)(colon - spec);
    if (hlen >= sizeof(host)) {
        return -1;
    }
    memcpy(host, spec, hlen);
    host[hlen] = 0;
    const char *port = colon + 1;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (passive) {
        hints.ai_flags = AI_PASSIVE;
    }
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res) {
        fprintf(stderr, "resolve %s: %s\n", spec, gai_strerror(rc));
        return -1;
    }
    if (res->ai_addrlen > sizeof(*out)) {
        freeaddrinfo(res);
        return -1;
    }
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *out_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int same_sockaddr(const struct sockaddr_storage *a, socklen_t alen, const struct sockaddr_storage *b, socklen_t blen) {
    if (alen != blen || a->ss_family != b->ss_family) {
        return 0;
    }
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    return memcmp(a, b, alen) == 0;
}

static int udp_socket(const char *bind_spec) {
    struct sockaddr_storage addr;
    socklen_t len = 0;
    if (resolve_udp(bind_spec, 1, &addr, &len) != 0) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int bufsz = 4 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    if (bind(fd, (struct sockaddr *)&addr, len) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    return fd;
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
    if (len > 0) {
        memcpy(out + 5, payload, len);
    }
    return 5 + len;
}

static int poll_wait(int fd, short events, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = events, .revents = 0};
    int rc;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0) {
        return -1;
    }
    return 0;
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
            if (poll_wait(SSL_get_fd(ssl), POLLOUT, 2000) != 0) {
                return -1;
            }
            continue;
        }
        if (err == SSL_ERROR_WANT_READ) {
            if (poll_wait(SSL_get_fd(ssl), POLLIN, 2000) != 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static int ssl_read_some(SSL *ssl, unsigned char *buf, size_t cap) {
    int n = SSL_read(ssl, buf, (int)cap);
    if (n > 0) {
        return n;
    }
    int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return 0;
    }
    return -1;
}

static void scan_marker(Stats *s, const unsigned char *data, size_t len) {
    if (s->marker_len == 0 || len < s->marker_len) {
        return;
    }
    for (size_t i = 0; i + s->marker_len <= len; i++) {
        if (memcmp(data + i, s->marker, s->marker_len) == 0) {
            s->marker_hits++;
        }
    }
}

typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    int fd;
    unsigned char rx[RXBUF_SIZE];
    size_t rx_len;
    unsigned char tx[FRAME_MAX];
} Relay;

static int relay_connect(Relay *r, const char *spec, const char *server_name, const char *ca_path, const char *device) {
    memset(r, 0, sizeof(*r));
    r->fd = -1;
    char host[128];
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec) {
        return -1;
    }
    size_t hlen = (size_t)(colon - spec);
    if (hlen >= sizeof(host)) {
        return -1;
    }
    memcpy(host, spec, hlen);
    host[hlen] = 0;
    const char *port = colon + 1;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res) {
        fprintf(stderr, "relay resolve %s: %s\n", spec, gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    int one = 1;
    for (int attempt = 0; attempt < 100; attempt++) {
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            freeaddrinfo(res);
            return -1;
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, res->ai_addr, res->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 100000000L};
        nanosleep(&pause, NULL);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        fprintf(stderr, "relay connect: %s\n", strerror(errno));
        return -1;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        return -1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_load_verify_locations(ctx, ca_path, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, server_name);
    SSL_set1_host(ssl, server_name);
    if (SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        fprintf(stderr, "relay certificate verification failed\n");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    unsigned char frame[256];
    size_t flen = encode_frame(frame, KIND_BIND, (const unsigned char *)device, strlen(device));
    if (ssl_write_all(ssl, frame, flen) != 0) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    // Wait for BindAck.
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    unsigned char ack[1024];
    size_t ack_len = 0;
    for (int tries = 0; tries < 20; tries++) {
        int n = SSL_read(ssl, ack + ack_len, (int)(sizeof(ack) - ack_len));
        if (n <= 0) {
            break;
        }
        ack_len += (size_t)n;
        if (ack_len >= 5) {
            uint32_t declared = get_be32(ack);
            if (declared >= 1 && 4 + declared <= ack_len) {
                if (ack[4] != KIND_BIND_ACK) {
                    fprintf(stderr, "relay expected BindAck, got kind %u\n", ack[4]);
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    close(fd);
                    return -1;
                }
                goto bound;
            }
        }
    }
    fprintf(stderr, "relay BindAck missing\n");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return -1;
bound:
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    r->ctx = ctx;
    r->ssl = ssl;
    r->fd = fd;
    return 0;
}

static int handle_relay_frames(Stats *s, Relay *r, int wg_fd, const struct sockaddr_storage *wg_addr, socklen_t wg_len) {
    while (r->rx_len >= 5) {
        uint32_t declared = get_be32(r->rx);
        if (declared < 1 || declared - 1 > RELAY_BYTES) {
            s->drops++;
            return -1;
        }
        size_t total = 4 + declared;
        if (total > r->rx_len) {
            break;
        }
        int kind = r->rx[4];
        const unsigned char *payload = r->rx + 5;
        size_t plen = declared - 1;
        if (kind == KIND_DELIVER || kind == KIND_SEND) {
            scan_marker(s, payload, plen);
            ssize_t sent = sendto(wg_fd, payload, plen, 0, (const struct sockaddr *)wg_addr, wg_len);
            if (sent == (ssize_t)plen) {
                s->to_wg_pkts++;
                s->to_wg_bytes += plen;
                s->relay_rx_frames++;
                s->relay_rx_bytes += plen;
            } else {
                s->drops++;
            }
        } else if (kind == KIND_KEEPALIVE || kind == KIND_BIND_ACK) {
            // ignore
        } else {
            s->drops++;
        }
        memmove(r->rx, r->rx + total, r->rx_len - total);
        r->rx_len -= total;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *bind_spec = NULL;   // adapter loopback endpoint exposed to kernel WG
    const char *net_spec = NULL;    // adapter underlay UDP bind endpoint
    const char *wg_spec = NULL;     // kernel WG listen endpoint
    const char *peer_spec = NULL;   // remote adapter underlay endpoint
    const char *relay_spec = NULL;
    const char *server_name = "relay.xnet.test";
    const char *ca_path = NULL;
    const char *device = "a";
    const char *mode = "direct";
    const char *marker = "";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) bind_spec = argv[++i];
        else if (strcmp(argv[i], "--net") == 0 && i + 1 < argc) net_spec = argv[++i];
        else if (strcmp(argv[i], "--wg") == 0 && i + 1 < argc) wg_spec = argv[++i];
        else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) peer_spec = argv[++i];
        else if (strcmp(argv[i], "--relay") == 0 && i + 1 < argc) relay_spec = argv[++i];
        else if (strcmp(argv[i], "--server-name") == 0 && i + 1 < argc) server_name = argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca_path = argv[++i];
        else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) device = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (strcmp(argv[i], "--stats") == 0 && i + 1 < argc) g_stats_path = argv[++i];
        else if (strcmp(argv[i], "--marker") == 0 && i + 1 < argc) marker = argv[++i];
        else {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (!bind_spec || !net_spec || !wg_spec || !peer_spec) {
        fprintf(stderr, "adapter: --bind --net --wg --peer required\n");
        return 2;
    }
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.mode = strcmp(mode, "relay") == 0 ? MODE_RELAY : MODE_DIRECT;
    g_stats.marker = marker;
    g_stats.marker_len = strlen(marker);

    struct sockaddr_storage wg_addr, peer_addr;
    socklen_t wg_len = 0, peer_len = 0;
    if (resolve_udp(wg_spec, 0, &wg_addr, &wg_len) != 0 || resolve_udp(peer_spec, 0, &peer_addr, &peer_len) != 0) {
        return 1;
    }
    int wg_fd = udp_socket(bind_spec);
    int net_fd = udp_socket(net_spec);
    if (wg_fd < 0 || net_fd < 0) {
        return 1;
    }
    Relay relay;
    memset(&relay, 0, sizeof(relay));
    relay.fd = -1;
    if (relay_spec) {
        if (!ca_path) {
            fprintf(stderr, "adapter: --relay requires --ca\n");
            return 2;
        }
        if (relay_connect(&relay, relay_spec, server_name, ca_path, device) != 0) {
            fprintf(stderr, "adapter: relay connect failed\n");
            return 1;
        }
        g_stats.relay_connected = 1;
    }
    if (g_stats.mode == MODE_RELAY && relay.fd < 0) {
        fprintf(stderr, "adapter: relay mode without relay\n");
        return 2;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    sa.sa_handler = on_usr2;
    sigaction(SIGUSR2, &sa, NULL);
    sa.sa_handler = on_hup;
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    unsigned char buf[65536];
    unsigned char frame[FRAME_MAX];
    dump_stats(g_stats_path, &g_stats, "start");
    printf("READY adapter device=%s mode=%s relay=%d\n", device, g_stats.mode == MODE_RELAY ? "relay" : "direct",
           g_stats.relay_connected);
    fflush(stdout);
    while (!g_quit) {
        if (g_mode_req >= 0) {
            if (g_stats.mode != g_mode_req) {
                g_stats.mode = g_mode_req;
                g_stats.switches++;
            }
            g_mode_req = -1;
        }
        if (g_dump) {
            dump_stats(g_stats_path, &g_stats, "signal");
            g_dump = 0;
        }
        struct pollfd pfds[3];
        int nfds = 0;
        int idx_wg = nfds;
        pfds[nfds++] = (struct pollfd){.fd = wg_fd, .events = POLLIN, .revents = 0};
        int idx_net = nfds;
        pfds[nfds++] = (struct pollfd){.fd = net_fd, .events = POLLIN, .revents = 0};
        int idx_relay = -1;
        if (relay.fd >= 0) {
            idx_relay = nfds;
            pfds[nfds++] = (struct pollfd){.fd = relay.fd, .events = POLLIN, .revents = 0};
        }
        int pr = poll(pfds, (nfds_t)nfds, 100);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("poll");
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfds[idx_wg].revents & POLLIN) {
            for (int k = 0; k < 256; k++) {
                struct sockaddr_storage src;
                socklen_t src_len = sizeof(src);
                ssize_t n = recvfrom(wg_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &src_len);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        break;
                    }
                    break;
                }
                if (!same_sockaddr(&src, src_len, &wg_addr, wg_len)) {
                    g_stats.drops++;
                    continue;
                }
                g_stats.from_wg_pkts++;
                g_stats.from_wg_bytes += (size_t)n;
                classify_wg(&g_stats, buf, (size_t)n);
                scan_marker(&g_stats, buf, (size_t)n);
                if (g_stats.mode == MODE_DIRECT) {
                    ssize_t sent = sendto(net_fd, buf, (size_t)n, 0, (struct sockaddr *)&peer_addr, peer_len);
                    if (sent == n) {
                        g_stats.direct_tx_pkts++;
                        g_stats.direct_tx_bytes += (size_t)n;
                    } else {
                        g_stats.drops++;
                    }
                } else {
                    size_t flen = encode_frame(frame, KIND_SEND, buf, (size_t)n);
                    if (relay.fd >= 0 && ssl_write_all(relay.ssl, frame, flen) == 0) {
                        g_stats.relay_tx_frames++;
                        g_stats.relay_tx_bytes += (size_t)n;
                    } else {
                        g_stats.drops++;
                    }
                }
            }
        }
        if (pfds[idx_net].revents & POLLIN) {
            for (int k = 0; k < 256; k++) {
                struct sockaddr_storage src;
                socklen_t src_len = sizeof(src);
                ssize_t n = recvfrom(net_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &src_len);
                if (n < 0) {
                    break;
                }
                if (!same_sockaddr(&src, src_len, &peer_addr, peer_len)) {
                    g_stats.drops++;
                    continue;
                }
                scan_marker(&g_stats, buf, (size_t)n);
                ssize_t sent = sendto(wg_fd, buf, (size_t)n, 0, (struct sockaddr *)&wg_addr, wg_len);
                if (sent == n) {
                    g_stats.direct_rx_pkts++;
                    g_stats.direct_rx_bytes += (size_t)n;
                    g_stats.to_wg_pkts++;
                    g_stats.to_wg_bytes += (size_t)n;
                } else {
                    g_stats.drops++;
                }
            }
        }
        if (idx_relay >= 0 && (pfds[idx_relay].revents & (POLLIN | POLLHUP | POLLERR))) {
            for (;;) {
                int n = ssl_read_some(relay.ssl, relay.rx + relay.rx_len, sizeof(relay.rx) - relay.rx_len);
                if (n <= 0) {
                    break;
                }
                relay.rx_len += (size_t)n;
                if (handle_relay_frames(&g_stats, &relay, wg_fd, &wg_addr, wg_len) != 0) {
                    break;
                }
                if (relay.rx_len == sizeof(relay.rx)) {
                    g_stats.drops++;
                    relay.rx_len = 0;
                    break;
                }
            }
        }
    }
    dump_stats(g_stats_path, &g_stats, "exit");
    if (relay.ssl) {
        SSL_free(relay.ssl);
    }
    if (relay.ctx) {
        SSL_CTX_free(relay.ctx);
    }
    if (relay.fd >= 0) {
        close(relay.fd);
    }
    close(wg_fd);
    close(net_fd);
    return 0;
}
