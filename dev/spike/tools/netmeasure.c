// Dev-only measurement helper for the xnet N0 packet-backend spike.
// Echo server and round-trip latency sampler for TCP and UDP.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop_flag;

static void on_signal(int sig) {
    (void)sig;
    stop_flag = 1;
}

static void usage(void) {
    fprintf(stderr,
            "usage:\n"
            "  netmeasure server --proto tcp|udp --bind ADDR --port PORT\n"
            "  netmeasure rtt --proto tcp|udp --host ADDR --port PORT --samples N --payload B\n"
            "                  [--interval-us US] [--timeout-ms MS] [--warmup W]\n"
            "  netmeasure once --proto tcp|udp --host ADDR --port PORT --text STR [--timeout-ms MS]\n");
    exit(2);
}

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1000.0;
}

static int resolve(const char *host, const char *port, int passive, struct sockaddr_storage *out, socklen_t *out_len) {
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
        fprintf(stderr, "getaddrinfo(%s:%s): %s\n", host, port, gai_strerror(rc));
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

static int send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int recv_full(int fd, char *buf, size_t len, int timeout_ms) {
    size_t off = 0;
    while (off < len) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                return -2;
            }
            return -1;
        }
        if (pr == 0) {
            return -3;
        }
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -4;
        }
        off += (size_t)n;
    }
    return 0;
}

static int run_once(const char *proto, const char *host, const char *port, const char *text, int timeout_ms) {
    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    if (resolve(host, port, 0, &addr, &addr_len) != 0) {
        return 1;
    }
    int udp = strcmp(proto, "udp") == 0;
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&addr, addr_len) != 0) {
        perror("connect");
        return 1;
    }
    size_t len = strlen(text);
    char *send_buf = malloc(len ? len : 1);
    char *recv_buf = malloc(len ? len : 1);
    memcpy(send_buf, text, len);
    int rc;
    if (udp) {
        ssize_t sent = send(fd, send_buf, len, 0);
        if (sent != (ssize_t)len) {
            perror("send");
            return 1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            fprintf(stderr, "once: timeout\n");
            return 1;
        }
        ssize_t n = recv(fd, recv_buf, len, 0);
        rc = n == (ssize_t)len ? 0 : -1;
    } else {
        rc = send_all(fd, send_buf, len);
        if (rc == 0) {
            rc = recv_full(fd, recv_buf, len, timeout_ms);
        }
    }
    int match = rc == 0 && memcmp(send_buf, recv_buf, len) == 0;
    printf("once proto=%s sent=%zu received=%zu match=%d text=%.*s\n", proto, len, rc == 0 ? len : 0,
           match, (int)len, send_buf);
    free(send_buf);
    free(recv_buf);
    close(fd);
    return match ? 0 : 1;
}

static int run_server(const char *proto, const char *bind_host, const char *port) {
    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    if (resolve(bind_host, port, 1, &addr, &addr_len) != 0) {
        return 1;
    }
    int udp = strcmp(proto, "udp") == 0;
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (!udp) {
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    if (bind(fd, (struct sockaddr *)&addr, addr_len) != 0) {
        perror("bind");
        return 1;
    }
    if (!udp && listen(fd, 16) != 0) {
        perror("listen");
        return 1;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)&addr;
    printf("READY proto=%s host=%s port=%u\n", proto, bind_host, ntohs(sin->sin_port));
    fflush(stdout);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    if (udp) {
        char buf[65536];
        while (!stop_flag) {
            struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
            int pr = poll(&pfd, 1, 500);
            if (pr <= 0) {
                continue;
            }
            struct sockaddr_storage src;
            socklen_t src_len = sizeof(src);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &src_len);
            if (n > 0) {
                sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&src, src_len);
            }
        }
    } else {
        while (!stop_flag) {
            struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
            int pr = poll(&pfd, 1, 500);
            if (pr <= 0) {
                continue;
            }
            int conn = accept(fd, NULL, NULL);
            if (conn < 0) {
                continue;
            }
            setsockopt(conn, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            char buf[65536];
            while (!stop_flag) {
                ssize_t n = recv(conn, buf, sizeof(buf), 0);
                if (n <= 0) {
                    break;
                }
                if (send_all(conn, buf, (size_t)n) != 0) {
                    break;
                }
            }
            close(conn);
        }
    }
    close(fd);
    return 0;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static double percentile(const double *sorted, int count, double pct) {
    if (count <= 0) {
        return 0.0;
    }
    double rank = pct / 100.0 * (double)(count - 1);
    int lo = (int)rank;
    int hi = lo + 1 < count ? lo + 1 : lo;
    double frac = rank - (double)lo;
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

static int run_rtt(const char *proto, const char *host, const char *port, int samples, int payload,
                   int interval_us, int timeout_ms, int warmup) {
    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    if (resolve(host, port, 0, &addr, &addr_len) != 0) {
        return 1;
    }
    int udp = strcmp(proto, "udp") == 0;
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&addr, addr_len) != 0) {
        perror("connect");
        return 1;
    }
    char *send_buf = malloc((size_t)payload);
    char *recv_buf = malloc((size_t)payload);
    if (!send_buf || !recv_buf) {
        fprintf(stderr, "malloc failed\n");
        return 1;
    }
    for (int i = 0; i < payload; i++) {
        send_buf[i] = (char)('a' + (i % 26));
    }
    double *rtts = malloc(sizeof(double) * (size_t)samples);
    if (!rtts) {
        return 1;
    }
    int received = 0;
    int failed = 0;
    int total = warmup + samples;
    int timed_out = 0;
    for (int i = 0; i < total; i++) {
        double t0 = now_us();
        ssize_t sent;
        if (udp) {
            sent = send(fd, send_buf, (size_t)payload, 0);
        } else {
            sent = send_all(fd, send_buf, (size_t)payload) == 0 ? payload : -1;
        }
        if (sent != payload) {
            failed++;
            continue;
        }
        int rc;
        if (udp) {
            struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr <= 0) {
                rc = -3;
            } else {
                ssize_t n = recv(fd, recv_buf, (size_t)payload, 0);
                rc = n == payload ? 0 : -1;
            }
        } else {
            rc = recv_full(fd, recv_buf, (size_t)payload, timeout_ms);
        }
        double t1 = now_us();
        if (rc != 0) {
            failed++;
            timed_out++;
            if (!udp) {
                break;
            }
            continue;
        }
        if (memcmp(send_buf, recv_buf, (size_t)payload) != 0) {
            failed++;
            continue;
        }
        if (i >= warmup) {
            rtts[received++] = t1 - t0;
        }
        if (interval_us > 0 && i + 1 < total) {
            struct timespec ts = {.tv_sec = interval_us / 1000000, .tv_nsec = (long)(interval_us % 1000000) * 1000L};
            nanosleep(&ts, NULL);
        }
    }
    double sum = 0.0;
    double min = received ? rtts[0] : 0.0;
    double max = received ? rtts[0] : 0.0;
    for (int i = 0; i < received; i++) {
        sum += rtts[i];
        if (rtts[i] < min) {
            min = rtts[i];
        }
        if (rtts[i] > max) {
            max = rtts[i];
        }
    }
    qsort(rtts, (size_t)received, sizeof(double), cmp_double);
    printf("rtt proto=%s samples=%d received=%d failed=%d timeout=%d payload=%d interval_us=%d "
           "min_us=%.2f p50_us=%.2f p95_us=%.2f p99_us=%.2f max_us=%.2f mean_us=%.2f\n",
           proto, samples, received, failed, timed_out, payload, interval_us, min,
           percentile(rtts, received, 50.0), percentile(rtts, received, 95.0),
           percentile(rtts, received, 99.0), max, received ? sum / received : 0.0);
    free(rtts);
    free(send_buf);
    free(recv_buf);
    close(fd);
    return (received == samples && failed == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
    }
    const char *cmd = argv[1];
    const char *proto = "udp";
    const char *bind_host = "127.0.0.1";
    const char *host = NULL;
    const char *port = NULL;
    const char *text = NULL;
    int samples = 500;
    int payload = 64;
    int interval_us = 1000;
    int timeout_ms = 2000;
    int warmup = 20;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--proto") == 0 && i + 1 < argc) {
            proto = argv[++i];
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_host = argv[++i];
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = argv[++i];
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            samples = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) {
            payload = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--interval-us") == 0 && i + 1 < argc) {
            interval_us = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--text") == 0 && i + 1 < argc) {
            text = argv[++i];
        } else {
            usage();
        }
    }
    if (!port || payload <= 0 || payload > 65536) {
        usage();
    }
    if (strcmp(cmd, "server") == 0) {
        return run_server(proto, bind_host, port);
    }
    if (strcmp(cmd, "rtt") == 0) {
        if (!host) {
            usage();
        }
        return run_rtt(proto, host, port, samples, payload, interval_us, timeout_ms, warmup);
    }
    if (strcmp(cmd, "once") == 0) {
        if (!host || !text) {
            usage();
        }
        return run_once(proto, host, port, text, timeout_ms);
    }
    usage();
    return 2;
}
