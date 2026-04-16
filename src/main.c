#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <string.h>

#if __has_include(<pcap.h>)
#include <pcap.h>
#elif __has_include(<pcap/pcap.h>)
#include <pcap/pcap.h>
#else
#error "libpcap headers not found (expected pcap.h)"
#endif

#if __has_include(<ndpi_api.h>)
#include <ndpi_api.h>
#elif __has_include(<ndpi/ndpi_api.h>)
#include <ndpi/ndpi_api.h>
#else
#error "nDPI headers not found (expected ndpi_api.h)"
#endif

#define FLOW_BUCKETS 4096U
#define FLOW_TIMEOUT_MS 60000ULL
#define LAYER_1 0x01U
#define LAYER_2 0x02U
#define LAYER_3 0x04U
#define LAYER_4 0x08U
#define LAYER_7 0x10U

struct app_cfg {
    const char *iface;
    const char *pcap_path;
    uint64_t max_pkts;
    uint64_t print_every;
    uint32_t alert_threshold;
    int json_output;
    int promisc;
    int snaplen;
};

struct flow_key {
    uint8_t ip_version;
    uint8_t l4_proto;
    uint8_t addr_a[16];
    uint8_t addr_b[16];
    uint16_t port_a;
    uint16_t port_b;
};

struct flow_state {
    struct flow_key key;
    struct ndpi_flow_struct *ndpi_flow;
    uint64_t flow_id;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    uint64_t packets[2];
    uint64_t bytes[2];
    uint64_t suspicious_packets;
    uint64_t syn_only_packets;
    uint64_t unknown_packets;
    uint32_t anomaly_score;
    uint32_t layer_mask;
    uint8_t alert_emitted;
    ndpi_protocol detected_proto;
    struct flow_state *next;
};

struct app_ctx {
    struct app_cfg cfg;
    pcap_t *pcap;
    struct ndpi_detection_module_struct *ndpi;
    struct flow_state *flows[FLOW_BUCKETS];
    uint64_t next_flow_id;
    uint64_t processed;
};

struct packet_meta {
    struct flow_key key;
    const uint8_t *l3;
    uint16_t l3_len;
    uint16_t packet_len;
    uint8_t dir;
    uint8_t ip_version;
    uint8_t l4_proto;
    uint8_t ttl;
    uint8_t tcp_flags;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t l4_payload_len;
    uint16_t eth_type;
    uint8_t is_fragment;
    uint8_t is_broadcast;
    uint8_t is_multicast;
};

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s -i <iface> [--max-pkts N] [--print-every N] [--alert-threshold N] [--json]\n"
            "  %s -p <pcap> [--max-pkts N] [--print-every N] [--alert-threshold N] [--json]\n",
            prog, prog);
}

static int parse_args(int argc, char **argv, struct app_cfg *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->print_every = 100;
    cfg->alert_threshold = 60;
    cfg->promisc = 1;
    cfg->snaplen = 65535;

    static const struct option long_opts[] = {
        {"iface", required_argument, NULL, 'i'},
        {"pcap", required_argument, NULL, 'p'},
        {"max-pkts", required_argument, NULL, 'm'},
        {"print-every", required_argument, NULL, 'n'},
        {"alert-threshold", required_argument, NULL, 'a'},
        {"snaplen", required_argument, NULL, 's'},
        {"json", no_argument, NULL, 'j'},
        {"no-promisc", no_argument, NULL, 'P'},
        {0, 0, 0, 0},
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "i:p:m:n:a:s:jP", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'i':
                cfg->iface = optarg;
                break;
            case 'p':
                cfg->pcap_path = optarg;
                break;
            case 'm':
                cfg->max_pkts = strtoull(optarg, NULL, 10);
                break;
            case 'n':
                cfg->print_every = strtoull(optarg, NULL, 10);
                if (cfg->print_every == 0)
                    cfg->print_every = 1;
                break;
            case 'a':
                cfg->alert_threshold = (uint32_t)strtoul(optarg, NULL, 10);
                break;
            case 's':
                cfg->snaplen = (int)strtol(optarg, NULL, 10);
                break;
            case 'j':
                cfg->json_output = 1;
                break;
            case 'P':
                cfg->promisc = 0;
                break;
            default:
                return -1;
        }
    }

    if ((cfg->iface == NULL && cfg->pcap_path == NULL) ||
        (cfg->iface != NULL && cfg->pcap_path != NULL)) {
        return -1;
    }
    return 0;
}

static uint64_t ts_to_ms(const struct timeval *tv) {
    return ((uint64_t)tv->tv_sec * 1000ULL) + ((uint64_t)tv->tv_usec / 1000ULL);
}

static uint32_t hash_flow_key(const struct flow_key *key) {
    const uint8_t *raw = (const uint8_t *)key;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof(*key); i++) {
        h ^= raw[i];
        h *= 16777619u;
    }
    return h % FLOW_BUCKETS;
}

static int flow_key_equal(const struct flow_key *a, const struct flow_key *b) {
    return memcmp(a, b, sizeof(*a)) == 0;
}

static const char *layer_mask_to_str(uint32_t mask) {
    static char buf[64];
    buf[0] = '\0';
    if (mask & LAYER_1)
        strcat(buf, "L1|");
    if (mask & LAYER_2)
        strcat(buf, "L2|");
    if (mask & LAYER_3)
        strcat(buf, "L3|");
    if (mask & LAYER_4)
        strcat(buf, "L4|");
    if (mask & LAYER_7)
        strcat(buf, "L7|");
    if (buf[0] == '\0') {
        strcpy(buf, "none");
    } else {
        buf[strlen(buf) - 1] = '\0';
    }
    return buf;
}

static const char *proto_name(struct app_ctx *ctx, ndpi_protocol proto) {
    uint16_t id = proto.app_protocol;
    if (id == NDPI_PROTOCOL_UNKNOWN)
        id = proto.master_protocol;
    const char *name = ndpi_get_proto_name(ctx->ndpi, id);
    return name ? name : "Unknown";
}

static void format_addr(uint8_t ip_version, const uint8_t *addr, char *out, size_t out_len) {
    if (ip_version == 4) {
        inet_ntop(AF_INET, addr, out, out_len);
    } else {
        inet_ntop(AF_INET6, addr, out, out_len);
    }
}

static void emit_alert(struct app_ctx *ctx,
                       const struct flow_state *flow,
                       const char *reason,
                       uint64_t packet_idx) {
    char a[INET6_ADDRSTRLEN];
    char b[INET6_ADDRSTRLEN];
    format_addr(flow->key.ip_version, flow->key.addr_a, a, sizeof(a));
    format_addr(flow->key.ip_version, flow->key.addr_b, b, sizeof(b));
    if (ctx->cfg.json_output) {
        printf("{\"event\":\"alert\",\"flow\":%" PRIu64 ",\"pkt\":%" PRIu64
               ",\"score\":%u,\"layers\":\"%s\",\"proto\":\"%s\","
               "\"a\":\"%s\",\"a_port\":%u,\"b\":\"%s\",\"b_port\":%u,"
               "\"tx_pkts\":%" PRIu64 ",\"rx_pkts\":%" PRIu64 ",\"reason\":\"%s\"}\n",
               flow->flow_id,
               packet_idx,
               flow->anomaly_score,
               layer_mask_to_str(flow->layer_mask),
               proto_name(ctx, flow->detected_proto),
               a,
               flow->key.port_a,
               b,
               flow->key.port_b,
               flow->packets[0],
               flow->packets[1],
               reason);
    } else {
        printf("ALERT flow=%" PRIu64 " pkt=%" PRIu64 " score=%u layers=%s proto=%s "
               "a=%s:%u b=%s:%u tx_pkts=%" PRIu64 " rx_pkts=%" PRIu64 " reason=%s\n",
               flow->flow_id,
               packet_idx,
               flow->anomaly_score,
               layer_mask_to_str(flow->layer_mask),
               proto_name(ctx, flow->detected_proto),
               a,
               flow->key.port_a,
               b,
               flow->key.port_b,
               flow->packets[0],
               flow->packets[1],
               reason);
    }
}

static void add_signal(struct flow_state *flow, uint32_t score, uint32_t layer_mask) {
    flow->anomaly_score += score;
    flow->layer_mask |= layer_mask;
}

static int suspicious_l7_name(const char *name) {
    return !strcasecmp(name, "Telnet") ||
           !strcasecmp(name, "SMBv1") ||
           !strcasecmp(name, "Tor") ||
           !strcasecmp(name, "RDP") ||
           !strcasecmp(name, "AnyDesk") ||
           !strcasecmp(name, "Radmin");
}

static int looks_like_benign_encrypted_web(const struct flow_state *flow, const struct packet_meta *m) {
    uint16_t port_a = flow->key.port_a;
    uint16_t port_b = flow->key.port_b;
    uint64_t total_bytes = flow->bytes[0] + flow->bytes[1];
    int web_tls_port = (port_a == 443 || port_a == 8443 || port_b == 443 || port_b == 8443);
    int bidirectional = (flow->packets[0] > 5 && flow->packets[1] > 5);
    int bytes_reasonable = (total_bytes > 4096);

    return web_tls_port && bidirectional && bytes_reasonable && m->l4_proto == IPPROTO_TCP;
}

static struct flow_state *flow_get_or_create(struct app_ctx *ctx,
                                             const struct flow_key *key,
                                             uint64_t now_ms) {
    uint32_t slot = hash_flow_key(key);
    struct flow_state *cur = ctx->flows[slot];
    while (cur != NULL) {
        if (flow_key_equal(&cur->key, key))
            return cur;
        cur = cur->next;
    }

    cur = calloc(1, sizeof(*cur));
    if (!cur)
        return NULL;

    cur->key = *key;
    cur->flow_id = ++ctx->next_flow_id;
    cur->first_seen_ms = now_ms;
    cur->last_seen_ms = now_ms;
    cur->ndpi_flow = (struct ndpi_flow_struct *)ndpi_flow_malloc(
        ndpi_detection_get_sizeof_ndpi_flow_struct());
    if (!cur->ndpi_flow) {
        free(cur);
        return NULL;
    }
    memset(cur->ndpi_flow, 0, ndpi_detection_get_sizeof_ndpi_flow_struct());
    cur->detected_proto.master_protocol = NDPI_PROTOCOL_UNKNOWN;
    cur->detected_proto.app_protocol = NDPI_PROTOCOL_UNKNOWN;
    cur->next = ctx->flows[slot];
    ctx->flows[slot] = cur;
    return cur;
}

static void free_flows(struct app_ctx *ctx) {
    for (size_t i = 0; i < FLOW_BUCKETS; i++) {
        struct flow_state *cur = ctx->flows[i];
        while (cur) {
            struct flow_state *next = cur->next;
            if (cur->ndpi_flow)
                ndpi_free_flow(cur->ndpi_flow);
            free(cur);
            cur = next;
        }
    }
}

static void expire_old_flows(struct app_ctx *ctx, uint64_t now_ms) {
    for (size_t i = 0; i < FLOW_BUCKETS; i++) {
        struct flow_state **pp = &ctx->flows[i];
        while (*pp) {
            struct flow_state *cur = *pp;
            if (now_ms > cur->last_seen_ms && (now_ms - cur->last_seen_ms) > FLOW_TIMEOUT_MS) {
                *pp = cur->next;
                if (cur->ndpi_flow)
                    ndpi_free_flow(cur->ndpi_flow);
                free(cur);
            } else {
                pp = &cur->next;
            }
        }
    }
}

static int canonicalize_addrs_ports(struct flow_key *key,
                                    uint8_t ip_version,
                                    uint8_t l4_proto,
                                    const uint8_t *src,
                                    const uint8_t *dst,
                                    uint16_t src_port,
                                    uint16_t dst_port,
                                    uint8_t *dir_out) {
    int cmp = memcmp(src, dst, ip_version == 4 ? 4 : 16);
    int src_first = (cmp < 0) || (cmp == 0 && src_port <= dst_port);

    memset(key, 0, sizeof(*key));
    key->ip_version = ip_version;
    key->l4_proto = l4_proto;
    if (src_first) {
        memcpy(key->addr_a, src, ip_version == 4 ? 4 : 16);
        memcpy(key->addr_b, dst, ip_version == 4 ? 4 : 16);
        key->port_a = src_port;
        key->port_b = dst_port;
        *dir_out = 0;
    } else {
        memcpy(key->addr_a, dst, ip_version == 4 ? 4 : 16);
        memcpy(key->addr_b, src, ip_version == 4 ? 4 : 16);
        key->port_a = dst_port;
        key->port_b = src_port;
        *dir_out = 1;
    }
    return 0;
}

static int parse_packet(const struct pcap_pkthdr *hdr, const uint8_t *pkt, struct packet_meta *m) {
    memset(m, 0, sizeof(*m));
    m->packet_len = hdr->caplen;

    if (hdr->caplen < sizeof(struct ether_header))
        return -1;

    const struct ether_header *eth = (const struct ether_header *)pkt;
    m->is_broadcast = 1;
    for (int i = 0; i < ETH_ALEN; i++) {
        if (eth->ether_dhost[i] != 0xff) {
            m->is_broadcast = 0;
            break;
        }
    }
    m->is_multicast = ((eth->ether_dhost[0] & 0x01U) != 0);
    m->eth_type = ntohs(eth->ether_type);

    const uint8_t *l3 = pkt + sizeof(struct ether_header);
    uint16_t l3_len = hdr->caplen - sizeof(struct ether_header);

    if (m->eth_type == ETHERTYPE_IP) {
        if (l3_len < sizeof(struct ip))
            return -1;
        const struct ip *ip = (const struct ip *)l3;
        uint16_t ip_hl = (uint16_t)ip->ip_hl * 4U;
        if (l3_len < ip_hl)
            return -1;
        m->ip_version = 4;
        m->ttl = ip->ip_ttl;
        m->l4_proto = ip->ip_p;
        m->is_fragment = ((ntohs(ip->ip_off) & (IP_MF | IP_OFFMASK)) != 0);
        m->l3 = l3;
        m->l3_len = ntohs(ip->ip_len);
        if (m->l3_len == 0 || m->l3_len > l3_len)
            m->l3_len = l3_len;

        const uint8_t *src = (const uint8_t *)&ip->ip_src;
        const uint8_t *dst = (const uint8_t *)&ip->ip_dst;
        uint16_t src_port = 0, dst_port = 0;

        if (m->l4_proto == IPPROTO_TCP) {
            if (l3_len < ip_hl + sizeof(struct tcphdr))
                return -1;
            const struct tcphdr *tcp = (const struct tcphdr *)(l3 + ip_hl);
            src_port = ntohs(tcp->th_sport);
            dst_port = ntohs(tcp->th_dport);
            m->tcp_flags = tcp->th_flags;
            uint16_t tcp_hl = (uint16_t)tcp->th_off * 4U;
            if (m->l3_len >= ip_hl + tcp_hl)
                m->l4_payload_len = (uint16_t)(m->l3_len - ip_hl - tcp_hl);
        } else if (m->l4_proto == IPPROTO_UDP) {
            if (l3_len < ip_hl + sizeof(struct udphdr))
                return -1;
            const struct udphdr *udp = (const struct udphdr *)(l3 + ip_hl);
            src_port = ntohs(udp->uh_sport);
            dst_port = ntohs(udp->uh_dport);
            if (m->l3_len >= ip_hl + sizeof(struct udphdr))
                m->l4_payload_len = (uint16_t)(m->l3_len - ip_hl - sizeof(struct udphdr));
        }

        m->src_port = src_port;
        m->dst_port = dst_port;
        canonicalize_addrs_ports(&m->key, 4, m->l4_proto, src, dst, src_port, dst_port, &m->dir);
        return 0;
    }

    if (m->eth_type == ETHERTYPE_IPV6) {
        if (l3_len < sizeof(struct ip6_hdr))
            return -1;
        const struct ip6_hdr *ip6 = (const struct ip6_hdr *)l3;
        m->ip_version = 6;
        m->ttl = ip6->ip6_hops;
        m->l4_proto = ip6->ip6_nxt;
        m->l3 = l3;
        m->l3_len = (uint16_t)(sizeof(struct ip6_hdr) + ntohs(ip6->ip6_plen));
        if (m->l3_len > l3_len)
            m->l3_len = l3_len;

        const uint8_t *src = (const uint8_t *)&ip6->ip6_src;
        const uint8_t *dst = (const uint8_t *)&ip6->ip6_dst;
        uint16_t src_port = 0, dst_port = 0;
        size_t off = sizeof(struct ip6_hdr);

        if (m->l4_proto == IPPROTO_TCP) {
            if (l3_len < off + sizeof(struct tcphdr))
                return -1;
            const struct tcphdr *tcp = (const struct tcphdr *)(l3 + off);
            src_port = ntohs(tcp->th_sport);
            dst_port = ntohs(tcp->th_dport);
            m->tcp_flags = tcp->th_flags;
            uint16_t tcp_hl = (uint16_t)tcp->th_off * 4U;
            if (m->l3_len >= off + tcp_hl)
                m->l4_payload_len = (uint16_t)(m->l3_len - off - tcp_hl);
        } else if (m->l4_proto == IPPROTO_UDP) {
            if (l3_len < off + sizeof(struct udphdr))
                return -1;
            const struct udphdr *udp = (const struct udphdr *)(l3 + off);
            src_port = ntohs(udp->uh_sport);
            dst_port = ntohs(udp->uh_dport);
            if (m->l3_len >= off + sizeof(struct udphdr))
                m->l4_payload_len = (uint16_t)(m->l3_len - off - sizeof(struct udphdr));
        }

        m->src_port = src_port;
        m->dst_port = dst_port;
        canonicalize_addrs_ports(&m->key, 6, m->l4_proto, src, dst, src_port, dst_port, &m->dir);
        return 0;
    }

    return -1;
}

static void score_packet(struct app_ctx *ctx,
                         struct flow_state *flow,
                         const struct packet_meta *m,
                         uint64_t ts_ms,
                         uint64_t packet_idx) {
    const char *reason = NULL;

    if (flow->last_seen_ms != 0) {
        uint64_t delta = ts_ms > flow->last_seen_ms ? (ts_ms - flow->last_seen_ms) : 0;
        uint64_t total_pkts = flow->packets[0] + flow->packets[1];
        uint64_t total_bytes = flow->bytes[0] + flow->bytes[1];
        if (delta == 0 &&
            m->packet_len > 1400 &&
            total_pkts > 40 &&
            total_bytes > 100000) {
            add_signal(flow, 4, LAYER_1);
            reason = "wire_timing_microburst";
        }
    }

    if (m->is_broadcast || m->is_multicast) {
        add_signal(flow, 3, LAYER_2);
        reason = "broadcast_or_multicast_traffic";
    }
    if (m->eth_type != ETHERTYPE_IP && m->eth_type != ETHERTYPE_IPV6 && m->eth_type != ETHERTYPE_ARP) {
        add_signal(flow, 4, LAYER_2);
        reason = "unusual_ethertype";
    }

    if (m->ttl <= 2 || m->ttl >= 250) {
        add_signal(flow, 6, LAYER_3);
        reason = "ttl_anomaly";
    }
    if (m->is_fragment) {
        add_signal(flow, 10, LAYER_3);
        reason = "ip_fragmentation";
    }
    if (memcmp(m->key.addr_a, m->key.addr_b, m->ip_version == 4 ? 4 : 16) == 0 && m->src_port == m->dst_port) {
        add_signal(flow, 15, LAYER_3 | LAYER_4);
        reason = "same_src_dst_tuple";
    }

    if (m->l4_proto == IPPROTO_TCP) {
        if ((m->tcp_flags & (TH_SYN | TH_ACK)) == TH_SYN) {
            flow->syn_only_packets++;
            if (flow->syn_only_packets > 10) {
                add_signal(flow, 12, LAYER_4);
                reason = "syn_heavy_behavior";
            }
        }
        if ((m->tcp_flags & (TH_SYN | TH_FIN | TH_RST | TH_ACK | TH_PUSH | TH_URG)) == 0) {
            add_signal(flow, 18, LAYER_4);
            reason = "tcp_null_scan_pattern";
        }
        if ((m->tcp_flags & (TH_FIN | TH_PUSH | TH_URG)) == (TH_FIN | TH_PUSH | TH_URG)) {
            add_signal(flow, 18, LAYER_4);
            reason = "tcp_xmas_scan_pattern";
        }
    } else if (m->l4_proto == IPPROTO_UDP) {
        if (m->l4_payload_len > 1200) {
            add_signal(flow, 8, LAYER_4);
            reason = "large_udp_payload";
        }
    }

    if (ndpi_is_protocol_detected(ctx->ndpi, flow->detected_proto) != 0) {
        const char *name = proto_name(ctx, flow->detected_proto);
        if (suspicious_l7_name(name)) {
            add_signal(flow, 25, LAYER_7);
            reason = "sensitive_or_remote_admin_protocol";
        }
        if ((!strcasecmp(name, "DNS") || !strcasecmp(name, "MDNS")) && m->l4_payload_len > 180) {
            add_signal(flow, 14, LAYER_7);
            reason = "dns_tunneling_like_payload";
        }
        if (!strcasecmp(name, "Unknown")) {
            flow->unknown_packets++;
        }
    } else if (flow->packets[0] + flow->packets[1] > 8 &&
               flow->bytes[0] + flow->bytes[1] > 4096 &&
               !looks_like_benign_encrypted_web(flow, m)) {
        flow->unknown_packets++;
        add_signal(flow, 10, LAYER_7);
        reason = "persistent_unknown_application";
    }

    if (reason != NULL && flow->anomaly_score >= ctx->cfg.alert_threshold && !flow->alert_emitted) {
        flow->alert_emitted = 1;
        emit_alert(ctx, flow, reason, packet_idx);
    }
}

static void log_periodic(struct app_ctx *ctx,
                         const struct flow_state *flow,
                         const struct packet_meta *m,
                         uint64_t packet_idx) {
    if (ctx->cfg.print_every == 0 || (packet_idx % ctx->cfg.print_every) != 0)
        return;

    char a[INET6_ADDRSTRLEN];
    char b[INET6_ADDRSTRLEN];
    format_addr(flow->key.ip_version, flow->key.addr_a, a, sizeof(a));
    format_addr(flow->key.ip_version, flow->key.addr_b, b, sizeof(b));
    printf("pkt=%" PRIu64 " flow=%" PRIu64 " proto=%s score=%u dir=%s "
           "a=%s:%u b=%s:%u tx=%" PRIu64 "/%" PRIu64 "B rx=%" PRIu64 "/%" PRIu64 "B\n",
           packet_idx,
           flow->flow_id,
           proto_name(ctx, flow->detected_proto),
           flow->anomaly_score,
           m->dir == 0 ? "send" : "recv",
           a,
           flow->key.port_a,
           b,
           flow->key.port_b,
           flow->packets[0],
           flow->bytes[0],
           flow->packets[1],
           flow->bytes[1]);
}

static int open_capture(struct app_ctx *ctx) {
    char errbuf[PCAP_ERRBUF_SIZE];
    if (ctx->cfg.pcap_path) {
        ctx->pcap = pcap_open_offline(ctx->cfg.pcap_path, errbuf);
    } else {
        ctx->pcap = pcap_open_live(ctx->cfg.iface, ctx->cfg.snaplen, ctx->cfg.promisc, 1000, errbuf);
    }
    if (!ctx->pcap) {
        fprintf(stderr, "pcap open failed: %s\n", errbuf);
        return -1;
    }

    if (pcap_datalink(ctx->pcap) != DLT_EN10MB) {
        fprintf(stderr, "Only Ethernet captures are supported in this build.\n");
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    struct app_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));

    if (parse_args(argc, argv, &ctx.cfg) != 0) {
        usage(argv[0]);
        return 1;
    }

    if (open_capture(&ctx) != 0)
        return 1;

    ctx.ndpi = ndpi_init_detection_module(0);
    if (!ctx.ndpi) {
        fprintf(stderr, "ndpi_init_detection_module failed\n");
        pcap_close(ctx.pcap);
        return 1;
    }
    ndpi_finalize_initialization(ctx.ndpi);

    const uint8_t *pkt = NULL;
    struct pcap_pkthdr *hdr = NULL;

    while (ctx.cfg.max_pkts == 0 || ctx.processed < ctx.cfg.max_pkts) {
        int rc = pcap_next_ex(ctx.pcap, &hdr, &pkt);
        if (rc == 0)
            continue;
        if (rc < 0)
            break;

        uint64_t ts_ms = ts_to_ms(&hdr->ts);
        struct packet_meta m;
        if (parse_packet(hdr, pkt, &m) != 0) {
            ctx.processed++;
            continue;
        }

        struct flow_state *flow = flow_get_or_create(&ctx, &m.key, ts_ms);
        if (!flow) {
            fprintf(stderr, "failed to allocate flow state\n");
            break;
        }

        flow->last_seen_ms = ts_ms;
        flow->packets[m.dir]++;
        flow->bytes[m.dir] += m.packet_len;

        flow->detected_proto = ndpi_detection_process_packet(
            ctx.ndpi,
            flow->ndpi_flow,
            m.l3,
            m.l3_len,
            ts_ms);

        score_packet(&ctx, flow, &m, ts_ms, ctx.processed);
        log_periodic(&ctx, flow, &m, ctx.processed);

        if ((ctx.processed % 256) == 0)
            expire_old_flows(&ctx, ts_ms);

        ctx.processed++;
    }

    if (ctx.cfg.json_output) {
        printf("{\"event\":\"summary\",\"processed\":%" PRIu64 ",\"mode\":\"%s\",\"source\":\"%s\"}\n",
               ctx.processed,
               ctx.cfg.pcap_path ? "offline" : "live",
               ctx.cfg.pcap_path ? ctx.cfg.pcap_path : ctx.cfg.iface);
    } else {
        printf("Done: processed=%" PRIu64 " mode=%s source=%s\n",
               ctx.processed,
               ctx.cfg.pcap_path ? "offline" : "live",
               ctx.cfg.pcap_path ? ctx.cfg.pcap_path : ctx.cfg.iface);
    }

    free_flows(&ctx);
    ndpi_exit_detection_module(ctx.ndpi);
    pcap_close(ctx.pcap);
    return 0;
}

