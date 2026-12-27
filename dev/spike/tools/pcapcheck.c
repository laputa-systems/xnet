// Dev-only pcap inspector for the xnet N0 packet-backend spike.
// Reads classic pcap captures, classifies UDP payloads as WireGuard messages,
// and proves whether a plaintext marker appears anywhere in captured bytes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rd32(const unsigned char *p, int be) {
    return be ? ((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3])
              : ((uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]);
}

typedef struct {
    int be;
    unsigned long long packets;
    unsigned long long bytes;
    unsigned long long udp_packets;
    unsigned long long tcp_packets;
    unsigned long long wg_init;
    unsigned long long wg_response;
    unsigned long long wg_cookie;
    unsigned long long wg_transport;
    unsigned long long wg_transport_bytes;
    unsigned long long wg_bad;
    unsigned long long udp_other;
    unsigned long long marker_hits;
    const char *marker;
    size_t marker_len;
    int udp_port_filter;  // 0 = any
    int want_port;
} Summary;

static void scan_marker(Summary *s, const unsigned char *data, size_t len, const char *where) {
    (void)where;
    if (s->marker_len == 0 || len < s->marker_len) {
        return;
    }
    for (size_t i = 0; i + s->marker_len <= len; i++) {
        if (memcmp(data + i, s->marker, s->marker_len) == 0) {
            s->marker_hits++;
        }
    }
}

static void classify_udp(Summary *s, const unsigned char *payload, size_t len) {
    s->udp_packets++;
    if (len >= 4 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0) {
        uint8_t type = payload[0];
        if (type == 1 && len == 148) {
            s->wg_init++;
            return;
        }
        if (type == 2 && len == 92) {
            s->wg_response++;
            return;
        }
        if (type == 3 && len == 80) {
            s->wg_cookie++;
            return;
        }
        if (type == 4 && len >= 32) {
            s->wg_transport++;
            s->wg_transport_bytes += len;
            return;
        }
        if (type >= 1 && type <= 4) {
            s->wg_bad++;
            return;
        }
    }
    s->udp_other++;
}

static void parse_packet(Summary *s, const unsigned char *pkt, size_t caplen, int linktype) {
    const unsigned char *ip = NULL;
    size_t ip_len = 0;
    int ethertype = 0;
    if (linktype == 1) {  // Ethernet
        if (caplen < 14) {
            return;
        }
        ethertype = (pkt[12] << 8) | pkt[13];
        size_t off = 14;
        if (ethertype == 0x8100 && caplen >= 18) {
            ethertype = (pkt[16] << 8) | pkt[17];
            off = 18;
        }
        ip = pkt + off;
        ip_len = caplen - off;
    } else if (linktype == 113) {  // Linux cooked SLL
        if (caplen < 16) {
            return;
        }
        ethertype = (pkt[14] << 8) | pkt[15];
        ip = pkt + 16;
        ip_len = caplen - 16;
    } else if (linktype == 101 || linktype == 12) {  // raw IP
        if (caplen < 1) {
            return;
        }
        ethertype = (pkt[0] >> 4) == 6 ? 0x86dd : 0x0800;
        ip = pkt;
        ip_len = caplen;
    } else if (linktype == 0) {  // BSD loopback / null
        if (caplen < 4) {
            return;
        }
        uint32_t fam = rd32(pkt, 0);
        ethertype = (fam == 2 || fam == 24 || fam == 28 || fam == 30) ? 0x0800 : 0x86dd;
        ip = pkt + 4;
        ip_len = caplen - 4;
    } else {
        return;
    }
    if (ethertype == 0x0800) {
        if (ip_len < 20) {
            return;
        }
        size_t ihl = (size_t)(ip[0] & 0x0f) * 4;
        if (ihl < 20 || ip_len < ihl) {
            return;
        }
        uint8_t proto = ip[9];
        size_t total = ((size_t)ip[2] << 8) | ip[3];
        if (total < ihl) {
            return;
        }
        if (total > ip_len) {
            total = ip_len;
        }
        const unsigned char *l4 = ip + ihl;
        size_t l4_len = total - ihl;
        if (proto == 17 && l4_len >= 8) {
            uint16_t sport = (uint16_t)((l4[0] << 8) | l4[1]);
            uint16_t dport = (uint16_t)((l4[2] << 8) | l4[3]);
            uint16_t ulen = (uint16_t)((l4[4] << 8) | l4[5]);
            size_t plen = ulen >= 8 ? (size_t)ulen - 8 : 0;
            if (plen > l4_len - 8) {
                plen = l4_len - 8;
            }
            if (s->udp_port_filter == 0 || sport == s->udp_port_filter || dport == s->udp_port_filter) {
                classify_udp(s, l4 + 8, plen);
            }
        } else if (proto == 6 && l4_len >= 20) {
            s->tcp_packets++;
        }
    } else if (ethertype == 0x86dd) {
        if (ip_len < 40) {
            return;
        }
        uint8_t next = ip[6];
        size_t plen_total = ((size_t)ip[4] << 8) | ip[5];
        if (40 + plen_total > ip_len) {
            plen_total = ip_len - 40;
        }
        const unsigned char *l4 = ip + 40;
        size_t l4_len = plen_total;
        if (next == 17 && l4_len >= 8) {
            uint16_t sport = (uint16_t)((l4[0] << 8) | l4[1]);
            uint16_t dport = (uint16_t)((l4[2] << 8) | l4[3]);
            uint16_t ulen = (uint16_t)((l4[4] << 8) | l4[5]);
            size_t plen = ulen >= 8 ? (size_t)ulen - 8 : 0;
            if (plen > l4_len - 8) {
                plen = l4_len - 8;
            }
            if (s->udp_port_filter == 0 || sport == s->udp_port_filter || dport == s->udp_port_filter) {
                classify_udp(s, l4 + 8, plen);
            }
        } else if (next == 6 && l4_len >= 20) {
            s->tcp_packets++;
        }
    }
}

int main(int argc, char **argv) {
    const char *path = NULL;
    const char *label = "capture";
    const char *marker = "";
    const char *expect = "absent";
    int require_wg = 0;
    int forbid_wg = 0;
    int require_tcp = 0;
    int forbid_udp = 0;
    int port_filter = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pcap") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            label = argv[++i];
        } else if (strcmp(argv[i], "--marker") == 0 && i + 1 < argc) {
            marker = argv[++i];
        } else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc) {
            expect = argv[++i];
        } else if (strcmp(argv[i], "--udp-port") == 0 && i + 1 < argc) {
            port_filter = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--require-wg") == 0) {
            require_wg = 1;
        } else if (strcmp(argv[i], "--forbid-wg") == 0) {
            forbid_wg = 1;
        } else if (strcmp(argv[i], "--require-tcp") == 0) {
            require_tcp = 1;
        } else if (strcmp(argv[i], "--forbid-udp") == 0) {
            forbid_udp = 1;
        } else {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (!path) {
        fprintf(stderr, "usage: pcapcheck --pcap FILE --marker STR --expect absent|present [--udp-port N] [--require-wg|--forbid-wg] [--require-tcp] [--forbid-udp]\n");
        return 2;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        return 1;
    }
    long fsize = ftell(f);
    if (fsize < 24 || fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "%s: not a pcap\n", path);
        return 1;
    }
    unsigned char *raw = malloc((size_t)fsize);
    if (!raw || fread(raw, 1, (size_t)fsize, f) != (size_t)fsize) {
        fprintf(stderr, "read failed\n");
        return 1;
    }
    fclose(f);
    unsigned char *b = raw;
    int be = 1;
    if (b[0] == 0xd4 && b[1] == 0xc3 && b[2] == 0xb2 && b[3] == 0xa1) {
        be = 0;
    } else if (b[0] == 0xa1 && b[1] == 0xb2 && b[2] == 0xc3 && b[3] == 0xd4) {
        be = 1;
    } else if (b[0] == 0x4d && b[1] == 0x3c && b[2] == 0xb2 && b[3] == 0xa1) {
        be = 0;
    } else if (b[0] == 0xa1 && b[1] == 0xb2 && b[2] == 0x3c && b[3] == 0x4d) {
        be = 1;
    } else {
        fprintf(stderr, "%s: unknown pcap magic\n", path);
        return 1;
    }
    int linktype = (int)rd32(b + 20, be);
    Summary s;
    memset(&s, 0, sizeof(s));
    s.be = be;
    s.marker = marker;
    s.marker_len = strlen(marker);
    s.udp_port_filter = port_filter;
    size_t off = 24;
    while (off + 16 <= (size_t)fsize) {
        uint32_t incl = rd32(b + off + 8, be);
        if (off + 16 + incl > (size_t)fsize) {
            break;
        }
        const unsigned char *pkt = b + off + 16;
        s.packets++;
        s.bytes += incl;
        scan_marker(&s, pkt, incl, "packet");
        parse_packet(&s, pkt, incl, linktype);
        off += 16 + incl;
    }
    // Also verify the marker cannot hide in pcap headers/whole file.
    unsigned long long file_hits = 0;
    if (s.marker_len > 0) {
        for (size_t i = 0; i + s.marker_len <= (size_t)fsize; i++) {
            if (memcmp(b + i, marker, s.marker_len) == 0) {
                file_hits++;
            }
        }
    }
    s.marker_hits = file_hits;
    int fail = 0;
    if (strcmp(expect, "absent") == 0 && file_hits != 0) {
        fail = 1;
    }
    if (strcmp(expect, "present") == 0 && file_hits == 0) {
        fail = 1;
    }
    if (require_wg && (s.wg_init + s.wg_response + s.wg_transport) == 0) {
        fail = 1;
    }
    if (forbid_wg && (s.wg_init + s.wg_response + s.wg_transport + s.wg_cookie) != 0) {
        fail = 1;
    }
    if (require_tcp && s.tcp_packets == 0) {
        fail = 1;
    }
    if (forbid_udp && (s.udp_packets + s.udp_other) != 0) {
        fail = 1;
    }
    printf("pcapcheck label=%s file=%s linktype=%d packets=%llu captured_bytes=%llu marker=%s marker_hits=%llu "
           "udp_packets=%llu wg_init=%llu wg_response=%llu wg_cookie=%llu wg_transport=%llu "
           "wg_transport_bytes=%llu wg_bad=%llu udp_other=%llu tcp_packets=%llu result=%s\n",
           label, path, linktype, s.packets, s.bytes, marker, file_hits, s.udp_packets, s.wg_init,
           s.wg_response, s.wg_cookie, s.wg_transport, s.wg_transport_bytes, s.wg_bad, s.udp_other,
           s.tcp_packets, fail ? "FAIL" : "PASS");
    free(raw);
    return fail;
}
