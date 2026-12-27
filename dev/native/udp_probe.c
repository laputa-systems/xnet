/* Dev-only UDP probe used by the adapter selftest as a scripted WG/underlay side. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD_MAX 131072

static long long monotonic_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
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

static int bind_udp(const char *spec) {
    struct sockaddr_in address;
    if (parse_endpoint(spec, &address) != 0) {
        fprintf(stderr, "udp_probe: invalid bind endpoint %s\n", spec);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("udp_probe: socket");
        return -1;
    }
    int buffer = 4 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer));
    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
        fprintf(stderr, "udp_probe: bind %s: %s\n", spec, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int read_file(const char *path, unsigned char **data, size_t *length) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "udp_probe: cannot open %s\n", path);
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0
        || info.st_size > PAYLOAD_MAX) {
        fprintf(stderr, "udp_probe: payload file must be a bounded regular file\n");
        close(fd);
        return -1;
    }
    size_t expected = (size_t)info.st_size;
    unsigned char *buffer = malloc(expected ? expected : 1);
    if (!buffer) {
        close(fd);
        return -1;
    }
    size_t received = 0;
    while (received < expected) {
        ssize_t step = read(fd, buffer + received, expected - received);
        if (step < 0 && errno == EINTR) continue;
        if (step <= 0) {
            free(buffer);
            close(fd);
            return -1;
        }
        received += (size_t)step;
    }
    close(fd);
    *data = buffer;
    *length = expected;
    return 0;
}

static int send_bytes(int fd, const struct sockaddr_in *destination, const unsigned char *data,
                      size_t length) {
    ssize_t sent = sendto(fd, data, length, 0, (const struct sockaddr *)destination,
                          sizeof(*destination));
    if (sent < 0) {
        printf("send_result=error errno=%s len=%zu\n", strerror(errno), length);
        return -1;
    }
    printf("send_result=ok len=%zu\n", length);
    return sent == (ssize_t)length ? 0 : -1;
}

static int receive_match(int fd, const unsigned char *expected, size_t expected_len,
                         int timeout_ms) {
    unsigned char *buffer = malloc(131072);
    if (!buffer) return 1;
    long long deadline = monotonic_ms() + timeout_ms;
    for (;;) {
        long long remaining = deadline - monotonic_ms();
        if (remaining <= 0) {
            printf("recv_result=timeout\n");
            free(buffer);
            return 1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
        int ready = poll(&pfd, 1, (int)remaining);
        if (ready < 0) {
            if (errno == EINTR) continue;
            free(buffer);
            return 1;
        }
        if (ready == 0) continue;
        ssize_t received = recvfrom(fd, buffer, 131072, MSG_TRUNC, NULL, NULL);
        if (received < 0) {
            if (errno == EINTR) continue;
            printf("recv_result=error errno=%s\n", strerror(errno));
            free(buffer);
            return 1;
        }
        if ((size_t)received != expected_len
            || (expected_len > 0 && memcmp(buffer, expected, expected_len) != 0)) {
            printf("recv_result=mismatch len=%zd expected=%zu\n", received, expected_len);
            free(buffer);
            return 1;
        }
        printf("recv_result=match len=%zu\n", expected_len);
        free(buffer);
        return 0;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: udp_probe send|send-len|expect|send-expect|echo ...\n");
        return 2;
    }
    const char *command = argv[1];
    const char *bind_spec = NULL, *to_spec = NULL, *file_path = NULL, *reply_spec = NULL;
    long timeout_ms = 3000;
    long count = 1;
    size_t length = 0;
    for (int index = 2; index < argc; index++) {
        if (strcmp(argv[index], "--bind") == 0 && index + 1 < argc) {
            bind_spec = argv[++index];
        } else if (strcmp(argv[index], "--to") == 0 && index + 1 < argc) {
            to_spec = argv[++index];
        } else if (strcmp(argv[index], "--file") == 0 && index + 1 < argc) {
            file_path = argv[++index];
        } else if (strcmp(argv[index], "--reply-to") == 0 && index + 1 < argc) {
            reply_spec = argv[++index];
        } else if (strcmp(argv[index], "--timeout-ms") == 0 && index + 1 < argc) {
            timeout_ms = strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--count") == 0 && index + 1 < argc) {
            count = strtol(argv[++index], NULL, 10);
        } else if (strcmp(argv[index], "--len") == 0 && index + 1 < argc) {
            length = (size_t)strtoul(argv[++index], NULL, 10);
        } else {
            fprintf(stderr, "udp_probe: unknown argument %s\n", argv[index]);
            return 2;
        }
    }
    if (!bind_spec) {
        fprintf(stderr, "udp_probe: --bind required\n");
        return 2;
    }
    int fd = bind_udp(bind_spec);
    if (fd < 0) return 1;
    unsigned char *file_data = NULL;
    size_t file_len = 0;
    if (file_path) {
        if (read_file(file_path, &file_data, &file_len) != 0) {
            close(fd);
            return 1;
        }
    }
    int status = 0;
    if (strcmp(command, "send") == 0) {
        struct sockaddr_in destination;
        if (!to_spec || !file_path || parse_endpoint(to_spec, &destination) != 0) {
            fprintf(stderr, "udp_probe: send needs --to and --file\n");
            status = 2;
        } else if (send_bytes(fd, &destination, file_data, file_len) != 0) {
            status = 1;
        }
    } else if (strcmp(command, "send-len") == 0) {
        struct sockaddr_in destination;
        if (!to_spec || length == 0 || length > PAYLOAD_MAX
            || parse_endpoint(to_spec, &destination) != 0) {
            fprintf(stderr, "udp_probe: send-len needs --to and --len\n");
            status = 2;
        } else {
            unsigned char *zeros = calloc(length, 1);
            if (!zeros) {
                status = 1;
            } else {
                (void)send_bytes(fd, &destination, zeros, length);
                free(zeros);
            }
        }
    } else if (strcmp(command, "expect") == 0) {
        if (!file_path) {
            fprintf(stderr, "udp_probe: expect needs --file\n");
            status = 2;
        } else {
            status = receive_match(fd, file_data, file_len, (int)timeout_ms);
        }
    } else if (strcmp(command, "send-expect") == 0) {
        struct sockaddr_in destination;
        if (!to_spec || !file_path || parse_endpoint(to_spec, &destination) != 0) {
            fprintf(stderr, "udp_probe: send-expect needs --to and --file\n");
            status = 2;
        } else if (send_bytes(fd, &destination, file_data, file_len) != 0) {
            status = 1;
        } else {
            status = receive_match(fd, file_data, file_len, (int)timeout_ms);
        }
    } else if (strcmp(command, "flood") == 0) {
        struct sockaddr_in destination;
        if (!to_spec || !file_path || count <= 0 || parse_endpoint(to_spec, &destination) != 0) {
            fprintf(stderr, "udp_probe: flood needs --to, --file and --count\n");
            status = 2;
        } else {
            long sent_count = 0;
            for (long index = 0; index < count; index++) {
                if (send_bytes(fd, &destination, file_data, file_len) != 0) {
                    status = 1;
                    break;
                }
                sent_count++;
                if (index + 1 < count && timeout_ms > 0) {
                    struct timespec pause = {.tv_sec = 0,
                                             .tv_nsec = timeout_ms * 1000000L};
                    nanosleep(&pause, NULL);
                }
            }
            printf("flood_result=sent count=%ld\n", sent_count);
        }
    } else if (strcmp(command, "echo") == 0) {
        struct sockaddr_in reply;
        if (!reply_spec || parse_endpoint(reply_spec, &reply) != 0 || count <= 0) {
            fprintf(stderr, "udp_probe: echo needs --reply-to and --count\n");
            status = 2;
        } else {
            unsigned char *buffer = malloc(131072);
            long seen = 0;
            long long deadline = monotonic_ms() + timeout_ms;
            while (seen < count && status == 0) {
                long long remaining = deadline - monotonic_ms();
                if (remaining <= 0) {
                    printf("echo_result=timeout seen=%ld\n", seen);
                    status = 1;
                    break;
                }
                struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
                int ready = poll(&pfd, 1, (int)remaining);
                if (ready < 0) {
                    if (errno == EINTR) continue;
                    status = 1;
                    break;
                }
                if (ready == 0) continue;
                ssize_t received = recvfrom(fd, buffer, 131072, 0, NULL, NULL);
                if (received < 0) {
                    if (errno == EINTR) continue;
                    status = 1;
                    break;
                }
                ssize_t sent = sendto(fd, buffer, (size_t)received, 0,
                                      (const struct sockaddr *)&reply, sizeof(reply));
                if (sent != received) {
                    status = 1;
                    break;
                }
                seen++;
                printf("echo_result=sent len=%zd\n", received);
            }
            free(buffer);
        }
    } else {
        fprintf(stderr, "udp_probe: unknown command %s\n", command);
        status = 2;
    }
    free(file_data);
    close(fd);
    return status;
}
