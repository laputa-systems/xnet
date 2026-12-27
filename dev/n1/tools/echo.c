/* dev-only TCP/UDP echo helper for N1 lab receipts; not shipped. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_stop(int signal_number) {
    (void)signal_number;
    g_stop = 1;
}

static int resolve_numeric(const char *host, const char *port, int socktype,
                           struct sockaddr_storage *out, socklen_t *out_len) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    struct addrinfo *result = NULL;
    if (getaddrinfo(host, port, &hints, &result) != 0 || !result) {
        return -1;
    }
    if (result->ai_addrlen > sizeof(*out)) {
        freeaddrinfo(result);
        return -1;
    }
    memcpy(out, result->ai_addr, result->ai_addrlen);
    *out_len = (socklen_t)result->ai_addrlen;
    freeaddrinfo(result);
    return 0;
}

static void format_endpoint(const struct sockaddr_storage *address, char *buffer, size_t size) {
    char host[INET6_ADDRSTRLEN];
    unsigned port = 0;
    if (address->ss_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
        inet_ntop(AF_INET, &v4->sin_addr, host, sizeof(host));
        port = ntohs(v4->sin_port);
        snprintf(buffer, size, "%s:%u", host, port);
    } else if (address->ss_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)address;
        inet_ntop(AF_INET6, &v6->sin6_addr, host, sizeof(host));
        port = ntohs(v6->sin6_port);
        snprintf(buffer, size, "[%s]:%u", host, port);
    } else {
        snprintf(buffer, size, "unknown");
    }
}

static int bind_socket(const struct sockaddr_storage *address, socklen_t length, int socktype) {
    int fd = socket(address->ss_family, socktype | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    if (address->ss_family == AF_INET6) {
        int only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only));
    }
    if (bind(fd, (const struct sockaddr *)address, length) != 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (socktype == SOCK_STREAM && listen(fd, 16) != 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static int run_server(const char *host, const char *tcp_port, const char *udp_port) {
    struct sockaddr_storage tcp_address;
    struct sockaddr_storage udp_address;
    socklen_t tcp_len = 0;
    socklen_t udp_len = 0;
    if (resolve_numeric(host, tcp_port, SOCK_STREAM, &tcp_address, &tcp_len) != 0
        || resolve_numeric(host, udp_port, SOCK_DGRAM, &udp_address, &udp_len) != 0) {
        fprintf(stderr, "echo-server: invalid numeric endpoint\n");
        return 2;
    }
    int tcp_fd = bind_socket(&tcp_address, tcp_len, SOCK_STREAM);
    int udp_fd = bind_socket(&udp_address, udp_len, SOCK_DGRAM);
    if (tcp_fd < 0 || udp_fd < 0) {
        if (tcp_fd >= 0) close(tcp_fd);
        if (udp_fd >= 0) close(udp_fd);
        return 1;
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    char endpoint[128];
    format_endpoint(&tcp_address, endpoint, sizeof(endpoint));
    printf("READY tcp=%s udp=%s\n", endpoint, endpoint);
    fflush(stdout);
    unsigned char buffer[65536];
    while (!g_stop) {
        struct pollfd descriptors[2];
        descriptors[0].fd = tcp_fd;
        descriptors[0].events = POLLIN;
        descriptors[0].revents = 0;
        descriptors[1].fd = udp_fd;
        descriptors[1].events = POLLIN;
        descriptors[1].revents = 0;
        int ready = poll(descriptors, 2, 500);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (descriptors[0].revents & POLLIN) {
            int client = accept(tcp_fd, NULL, NULL);
            if (client >= 0) {
                size_t total = 0;
                while (total < sizeof(buffer)) {
                    ssize_t got = read(client, buffer + total, sizeof(buffer) - total);
                    if (got <= 0) break;
                    total += (size_t)got;
                }
                size_t sent = 0;
                while (sent < total) {
                    ssize_t wrote = write(client, buffer + sent, total - sent);
                    if (wrote <= 0) break;
                    sent += (size_t)wrote;
                }
                close(client);
            }
        }
        if (descriptors[1].revents & POLLIN) {
            struct sockaddr_storage source;
            socklen_t source_len = sizeof(source);
            ssize_t got = recvfrom(udp_fd, buffer, sizeof(buffer), 0,
                                   (struct sockaddr *)&source, &source_len);
            if (got >= 0) {
                sendto(udp_fd, buffer, (size_t)got, 0, (const struct sockaddr *)&source, source_len);
            }
        }
    }
    close(tcp_fd);
    close(udp_fd);
    return 0;
}

static int run_client(const char *protocol, const char *host, const char *port, const char *text) {
    int socktype = strcmp(protocol, "tcp") == 0 ? SOCK_STREAM : SOCK_DGRAM;
    if (strcmp(protocol, "tcp") != 0 && strcmp(protocol, "udp") != 0) {
        fprintf(stderr, "echo-client: protocol must be tcp or udp\n");
        return 2;
    }
    struct sockaddr_storage target;
    socklen_t target_len = 0;
    if (resolve_numeric(host, port, socktype, &target, &target_len) != 0) {
        fprintf(stderr, "echo-client: invalid numeric endpoint\n");
        return 2;
    }
    int fd = socket(target.ss_family, socktype | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    size_t length = strlen(text);
    if (socktype == SOCK_STREAM) {
        if (connect(fd, (const struct sockaddr *)&target, target_len) != 0) {
            perror("connect");
            close(fd);
            return 1;
        }
        if (send(fd, text, length, 0) != (ssize_t)length) {
            perror("send");
            close(fd);
            return 1;
        }
        shutdown(fd, SHUT_WR);
    } else if (sendto(fd, text, length, 0, (const struct sockaddr *)&target, target_len) != (ssize_t)length) {
        perror("sendto");
        close(fd);
        return 1;
    }
    struct pollfd descriptor = {.fd = fd, .events = POLLIN, .revents = 0};
    int ready = poll(&descriptor, 1, 5000);
    if (ready <= 0) {
        fprintf(stderr, "echo-client: echo timed out\n");
        close(fd);
        return 1;
    }
    unsigned char reply[65536];
    ssize_t got = recv(fd, reply, sizeof(reply), 0);
    close(fd);
    if (got < 0 || (size_t)got != length || memcmp(reply, text, length) != 0) {
        fprintf(stderr, "echo-client: echo reply mismatch\n");
        return 1;
    }
    printf("reply=%s proto=%s dst=%s:%s bytes=%zd\n", text, protocol, host, port, got);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc == 5 && strcmp(argv[1], "server") == 0) {
        return run_server(argv[2], argv[3], argv[4]);
    }
    if (argc == 6 && strcmp(argv[1], "client") == 0) {
        return run_client(argv[2], argv[3], argv[4], argv[5]);
    }
    fprintf(stderr, "usage: echo server HOST TCP_PORT UDP_PORT | echo client tcp|udp HOST PORT TEXT\n");
    return 2;
}
