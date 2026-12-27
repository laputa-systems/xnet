/* xnet-adapter N1 direct mode: forwards opaque WireGuard UDP datagrams
 * between a loopback endpoint exposed to kernel WireGuard and one underlay peer.
 * CLI contract: --wg-bind --wg-upstream --underlay-bind --underlay-peer --state.
 * Datagrams larger than RELAY_BYTES (contracts/wire.xsh) are dropped and counted.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RELAY_BYTES 65568
#define STATE_TMP_BYTES 1024

typedef struct {
    unsigned long long from_wg_pkts, from_wg_bytes;
    unsigned long long from_underlay_pkts, from_underlay_bytes;
    unsigned long long drops, oversized;
} Stats;

typedef struct {
    int input_fd, output_fd;
    const struct sockaddr_in *expected_source, *destination;
    unsigned long long *packets, *bytes;
} Direction;

static volatile sig_atomic_t g_stop, g_dump;

static void on_stop(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static void on_hup(int signal_number) {
    (void)signal_number;
    g_dump = 1;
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

static int udp_socket(const struct sockaddr_in *address) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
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

static void dump_state(const char *path, const Stats *stats) {
    char temporary[STATE_TMP_BYTES];
    int length = snprintf(temporary, sizeof(temporary), "%s.tmp.%ld", path, (long)getpid());
    if (length <= 0 || (size_t)length >= sizeof(temporary)) return;
    FILE *file = fopen(temporary, "w");
    if (!file) return;
    fprintf(file,
            "from_wg_pkts=%llu\nfrom_wg_bytes=%llu\n"
            "from_underlay_pkts=%llu\nfrom_underlay_bytes=%llu\n"
            "drops=%llu\noversized=%llu\n",
            stats->from_wg_pkts, stats->from_wg_bytes, stats->from_underlay_pkts,
            stats->from_underlay_bytes, stats->drops, stats->oversized);
    if (fclose(file) != 0 || rename(temporary, path) != 0) unlink(temporary);
}

static void install_handler(int signal_number, void (*handler)(int)) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    (void)sigaction(signal_number, &action, NULL);
}

static void forward_direction(Direction *direction, unsigned char *buffer, Stats *stats) {
    for (;;) {
        struct sockaddr_in source;
        socklen_t source_length = sizeof(source);
        ssize_t received = recvfrom(direction->input_fd, buffer, RELAY_BYTES, MSG_TRUNC,
                                    (struct sockaddr *)&source, &source_length);
        if (received < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) stats->drops++;
            return;
        }
        if (received > RELAY_BYTES) {
            stats->oversized++;
            stats->drops++;
            continue;
        }
        if (!same_address(&source, direction->expected_source)) {
            stats->drops++;
            continue;
        }
        (*direction->packets)++;
        *direction->bytes += (unsigned long long)received;
        ssize_t sent = sendto(direction->output_fd, buffer, (size_t)received, 0,
                              (const struct sockaddr *)direction->destination,
                              sizeof(*direction->destination));
        if (sent != received) stats->drops++;
    }
}

static void usage(void) {
    fprintf(stderr,
            "usage: xnet-adapter --wg-bind HOST:PORT --wg-upstream HOST:PORT "
            "--underlay-bind HOST:PORT --underlay-peer HOST:PORT --state PATH\n");
}

int main(int argc, char **argv) {
    const char *wg_bind_spec = NULL, *wg_upstream_spec = NULL;
    const char *underlay_bind_spec = NULL, *underlay_peer_spec = NULL, *state_path = NULL;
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
        } else if (strcmp(option, "--help") == 0 || strcmp(option, "-h") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    if (!wg_bind_spec || !wg_upstream_spec || !underlay_bind_spec || !underlay_peer_spec
        || !state_path) {
        usage();
        return 2;
    }
    if (strlen(state_path) >= STATE_TMP_BYTES - 32) {
        fprintf(stderr, "xnet-adapter: state path is too long\n");
        return 2;
    }

    struct sockaddr_in wg_bind, wg_upstream, underlay_bind, underlay_peer;
    if (parse_endpoint(wg_bind_spec, &wg_bind) != 0
        || parse_endpoint(wg_upstream_spec, &wg_upstream) != 0
        || parse_endpoint(underlay_bind_spec, &underlay_bind) != 0
        || parse_endpoint(underlay_peer_spec, &underlay_peer) != 0) {
        fprintf(stderr, "xnet-adapter: endpoint arguments must be IPv4 host:port\n");
        return 2;
    }
    int wg_fd = udp_socket(&wg_bind);
    int underlay_fd = udp_socket(&underlay_bind);
    if (wg_fd < 0 || underlay_fd < 0) {
        if (wg_fd >= 0) close(wg_fd);
        if (underlay_fd >= 0) close(underlay_fd);
        return 1;
    }
    install_handler(SIGTERM, on_stop);
    install_handler(SIGINT, on_stop);
    install_handler(SIGHUP, on_hup);

    Stats stats;
    memset(&stats, 0, sizeof(stats));
    dump_state(state_path, &stats);
    unsigned char buffer[RELAY_BYTES];
    Direction from_wg = {
        .input_fd = wg_fd, .output_fd = underlay_fd,
        .expected_source = &wg_upstream, .destination = &underlay_peer,
        .packets = &stats.from_wg_pkts, .bytes = &stats.from_wg_bytes,
    };
    Direction from_underlay = {
        .input_fd = underlay_fd, .output_fd = wg_fd,
        .expected_source = &underlay_peer, .destination = &wg_upstream,
        .packets = &stats.from_underlay_pkts, .bytes = &stats.from_underlay_bytes,
    };
    struct pollfd descriptors[2];
    while (!g_stop) {
        if (g_dump) {
            dump_state(state_path, &stats);
            g_dump = 0;
        }
        descriptors[0] = (struct pollfd){.fd = wg_fd, .events = POLLIN, .revents = 0};
        descriptors[1] = (struct pollfd){.fd = underlay_fd, .events = POLLIN, .revents = 0};
        int ready = poll(descriptors, 2, 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("xnet-adapter: poll");
            break;
        }
        if (ready == 0) {
            dump_state(state_path, &stats);
            continue;
        }
        if (descriptors[0].revents & POLLIN) forward_direction(&from_wg, buffer, &stats);
        if (descriptors[1].revents & POLLIN) forward_direction(&from_underlay, buffer, &stats);
    }
    dump_state(state_path, &stats);
    close(wg_fd);
    close(underlay_fd);
    return 0;
}
