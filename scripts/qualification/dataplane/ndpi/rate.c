/* Isolated VPP/memif lab only.
 * cc -O3 -std=gnu11 -pthread rate.c -o /lab/rate
 * GFW_AUDIT_LAB=isolated GFW_DIRECT_LAB=1 GFW_RATE_FLOWS=64 GFW_RATE_CPUS=2,3 \
 *     /lab/rate <IPv4 Mbit/s per direction> <seconds>
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#define SECOND UINT64_C(1000000000)

/* The pacer or connected relay writes Q_TX, the responder writes
 * Q_RX and R_TX, and the sole response reader (or pacer) writes R_RX.
 * The four arrays have disjoint cache lines. Publish only the time origin
 * to the already-running receivers, and read the bins after both joins.
 * 4 * 3600 * 8 bytes, no per-packet allocations or periodic timers. */
enum { Q_TX, Q_RX, R_TX, R_RX, WINDOW_COUNTERS, MAX_SECONDS = 3600 };
static unsigned window_seconds;
static _Atomic uint64_t window_start = UINT64_MAX;
static _Alignas(64) uint64_t windows[WINDOW_COUNTERS][MAX_SECONDS];

static inline void window_add(unsigned counter, uint64_t at, uint64_t count) {
    uint64_t start = atomic_load_explicit(&window_start, memory_order_acquire);
    if (at < start) return;
    uint64_t index = (at - start) / SECOND;
    if (index < window_seconds) windows[counter][index] += count;
}

/* Keep stdout strictly one rate.log record per trial. Late deliveries
 * remain in the final totals only, never in the last one-second interval. */
static void window_report(FILE *out, uint32_t tag) {
    uint64_t sum[WINDOW_COUNTERS] = {0};
    for (unsigned i = 0; i < window_seconds; ++i) {
        for (unsigned k = 0; k < WINDOW_COUNTERS; ++k) sum[k] += windows[k][i];
        fprintf(out, "window tag=%08" PRIx32 " sec=%u q_tx=%" PRIu64 " q_rx=%" PRIu64
                " r_tx=%" PRIu64 " r_rx=%" PRIu64 "\n",
                tag, i+1, sum[Q_TX], sum[Q_RX], sum[R_TX], sum[R_RX]);
    }
}

#ifndef GFW_RATE_WINDOW_TEST
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/udp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum { SIZE = 1400, BITS = (SIZE + 28) * 8, BURST = 8, RX_BATCH = 16, MAX_FLOWS = 256 };
#define LAN "192.0.2.2"
#define WAN "198.51.100.2"
#define NAT "198.51.100.10"

struct counts {
    _Alignas(64) uint8_t *sent;
    uint64_t tx, txerr;
    _Alignas(64) uint8_t *seen;
    uint64_t unique, dup, bad, peer, rxerr, live, last_rx;
};

static struct counts query, reply;
static unsigned flows;
static int clients[MAX_FLOWS];
static int client_cpu = 2, server_cpu = 3;
static int64_t server_drops;
/* Optional connected UDP descriptor passed only to this test process.
 * The VPP and IPS processes never receive a host network descriptor. */
static int relay = -1;
static int relay_spread;
static unsigned lanes = 1;
static uint64_t remote_replies, remote_errors;
static int udp_gso;
static uint64_t gso_batches, gso_segments;
static uint64_t slow_batches, max_batch_ns;
enum { RELAY_TIMEOUT_MS = 100 };
/* One snapshot per thread at exit. Includes initialisation and the
 * duplicate guard, excludes sleep from runnable wait. No per-packet I/O. */
struct task_time { uint64_t cpu, wait; };
static struct task_time tx_time, rx_time, server_time;

static void task_time_read(struct task_time *result) {
    FILE *s = fopen("/proc/thread-self/schedstat", "r");
    if (!s) return;
    struct task_time t;
    if (fscanf(s, "%" SCNu64 " %" SCNu64, &t.cpu, &t.wait) == 2 && t.cpu)
        *result = t;
    fclose(s);
}
/* Written by WAN only. Each SNAT port identifies exactly one active flow. */
static uint16_t nat_port[MAX_FLOWS], port_owner[65536];
static uint32_t total;
static uint8_t question[SIZE], answer[SIZE];
static _Atomic int ready, server_done;
static int server_fd;
static _Atomic uint64_t end;

static void die(const char *what) {
    perror(what);
    exit(2);
}

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) die("clock_gettime");
    return (uint64_t)ts.tv_sec * SECOND + ts.tv_nsec;
}

/* Local application RTT, including both endpoints' scheduling. The QNAME
 * carries the full 32-bit sequence and run tag even as the DNS ID wraps.
 * Cap timestamps at 8 MiB. A slot holds the top 12 sequence bits and a
 * 52-bit relative clock in ns (>52 days). Reject stale slots rather than
 * attributing an old response to a newer request. No packet changes. */
enum { RTT_SLOTS = 1U << 20, RTT_BINS = 1024 };
static _Atomic uint64_t *sent_at;
static uint64_t rtt_epoch;
/* Only the reply reader writes this histogram. Each octave has 1024
 * buckets; report nearest-rank upper bounds with <0.1% quantization. */
static struct {
    uint64_t count, missed, maximum;
    uint32_t bins[53 * RTT_BINS];
} rtt;

static void rtt_init(uint32_t planned) {
    unsigned n = planned < RTT_SLOTS ? planned : RTT_SLOTS;
    sent_at = calloc(n, sizeof *sent_at);
    if (!sent_at) die("RTT timestamps");
    for (unsigned i = 0; i < n; ++i) atomic_init(&sent_at[i], 0);
    rtt_epoch = now() - 1; /* reserve zero for an unused slot */
}

static inline void rtt_send(uint32_t seq, uint64_t at) {
    uint64_t entry = ((at - rtt_epoch) << 12) | (seq >> 20);
    atomic_store_explicit(&sent_at[seq % RTT_SLOTS], entry, memory_order_release);
}

static void rtt_receive(uint32_t seq, uint64_t at) {
    uint64_t entry = atomic_load_explicit(&sent_at[seq % RTT_SLOTS], memory_order_acquire);
    uint64_t elapsed = at - rtt_epoch;
    if (!entry || (entry & 4095) != (seq >> 20) || elapsed < (entry >> 12) || elapsed >> 52) {
        ++rtt.missed;
        return;
    }
    uint64_t ns = elapsed - (entry >> 12);
    unsigned exponent = 63U - __builtin_clzll(ns | UINT64_C(1));
    unsigned shift = exponent > 10 ? exponent - 10 : 0;
    ++rtt.bins[shift * RTT_BINS + (ns >> shift)];
    ++rtt.count;
    if (ns > rtt.maximum) rtt.maximum = ns;
}

static uint64_t rtt_permille(unsigned permille) {
    uint64_t rank = (rtt.count * permille + 999) / 1000;
    for (unsigned i = 0; i < sizeof rtt.bins / sizeof rtt.bins[0]; ++i) {
        if (rank > rtt.bins[i]) {
            rank -= rtt.bins[i];
            continue;
        }
        unsigned shift = i < RTT_BINS ? 0 : i / RTT_BINS - 1;
        uint64_t end = i - shift * RTT_BINS + 1;
        uint64_t upper = (end << shift) - 1;
        return upper < rtt.maximum ? upper : rtt.maximum;
    }
    return rtt.maximum;
}

/* stdout is the rate.log input for readDirectRates, one row per trial. */
static void rtt_report(unsigned rate, unsigned seconds) {
    fprintf(stderr, "RTT %s rate=%u:%u measured=%" PRIu64 " missed=%" PRIu64,
            relay>=0?"relay_dns":"local_dns", rate, seconds, rtt.count, rtt.missed);
    if (rtt.count && !rtt.missed)
        fprintf(stderr, " p50_us=%.3f p95_us=%.3f p99_us=%.3f p999_us=%.3f max_us=%.3f percentile_upper_pct=0.1",
                rtt_permille(500)/1000., rtt_permille(950)/1000.,
                rtt_permille(990)/1000., rtt_permille(999)/1000., rtt.maximum/1000.);
    else
        fprintf(stderr, " percentiles=unavailable");
    fputc('\n', stderr);
    free(sent_at);
}

static struct sockaddr_in addr(const char *ip, int port) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) die("inet_pton");
    return a;
}

static void enter(const char *ns) {
    int fd = open(ns, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || setns(fd, CLONE_NEWNET)) die(ns);
    close(fd);
}

static int udp(const char *ip, int port) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) die("socket");
    int buf = 8 << 20, df = IP_PMTUDISC_DO;
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf) ||
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf) ||
        setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &df, sizeof df))
        die("UDP socket options");
    socklen_t len = sizeof df;
    if (getsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &df, &len)) die("IP_MTU_DISCOVER");
    if (df != IP_PMTUDISC_DO) {
        fprintf(stderr, "expected DF on %s:%d\n", ip, port);
        exit(2);
    }
    /* Protect against short scheduling stalls without changing sysctls. */
    /* A single test responder receives all flows. A VPP worker sharing
     * its CPU can flush a large burst on resuming from IPS backpressure.
     * Bound this allowance to the external test, on that one socket. */
    int minimum = port == 53 ? (relay >= 0 ? 256 : 64) << 20 : (64 << 20) / (int)flows;
    len = sizeof buf;
    if (getsockopt(s, SOL_SOCKET, SO_RCVBUF, &buf, &len)) die("SO_RCVBUF");
    if (buf < 2 * minimum) {
        buf = minimum;
        if (setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &buf, sizeof buf)) die("receiver buffer");
        if (getsockopt(s, SOL_SOCKET, SO_RCVBUF, &buf, &len)) die("receiver buffer readback");
        if (buf < 2 * minimum) {
            fprintf(stderr, "insufficient UDP receive buffer on port %d\n", port);
            exit(2);
        }
    }
    struct sockaddr_in a = addr(ip, port);
    if (bind(s, (struct sockaddr *)&a, sizeof a)) die(ip);
    return s;
}

/* Read per-socket drops once, before close. Unlike ancillary SO_RXQ_OVFL
 * data this includes tail drops even if no subsequent packet arrived.
 * The two threads are in different namespaces; /proc/self would be wrong. */
static int64_t udp_drops(const int *fds, unsigned count) {
    uint64_t inode[MAX_FLOWS];
    for (unsigned i = 0; i < count; ++i) {
        struct stat st;
        if (fstat(fds[i], &st)) return -1;
        inode[i] = st.st_ino;
    }
    FILE *f = fopen("/proc/thread-self/net/udp", "r");
    if (!f) return -1;
    char line[1024];
    int64_t drops = 0;
    unsigned found = 0;
    while (fgets(line, sizeof line, f)) {
        uint64_t id;
        uint32_t n;
        if (sscanf(line, "%*s %*s %*s %*s %*s %*s %*s %*s %*s %" SCNu64
                         " %*s %*s %" SCNu32, &id, &n) != 2 || !id) continue;
        for (unsigned i = 0; i < count; ++i) {
            if (id == inode[i]) {
                inode[i] = 0;
                drops += n;
                ++found;
                break;
            }
        }
    }
    fclose(f);
    return found == count ? drops : -1;
}

static void put16(uint8_t *p, unsigned n) {
    p[0] = n >> 8;
    p[1] = n;
}

static void hex8(uint8_t *p, uint32_t n) {
    for (int i = 7; i >= 0; --i, n >>= 4)
        p[i] = "0123456789abcdef"[n & 15];
}

/* ID wraps after 65536 queries per flow. The QNAME carries the full global
 * counter and a run tag.
 * EDNS padding consists entirely of zero octets in both directions. */
static void dns(uint8_t *p, int response, uint32_t tag) {
    static const uint8_t name[] = {
        5,'a','u','d','i','t',7,'e','x','a','m','p','l','e',0, 0,1, 0,1
    };
    static const uint8_t rr[] = {
        0xc0,12, 0,1, 0,1, 0,0,0,60, 0,4, 192,0,2,42
    };
    put16(p+2, response ? 0x8180 : 0x0100);
    put16(p+4, 1);
    put16(p+6, response);
    put16(p+10, 1);
    p[12] = p[21] = 8;
    hex8(p+22, tag);
    memcpy(p+30, name, sizeof name);
    unsigned off = 30 + sizeof name;
    if (response) {
        memcpy(p+off, rr, sizeof rr);
        off += sizeof rr;
    }
    put16(p+off+1, 41);
    put16(p+off+3, SIZE);
    put16(p+off+9, SIZE-off-11);
    put16(p+off+11, 12);
    put16(p+off+13, SIZE-off-15);
}

static void stamp(uint8_t *p, uint32_t seq) {
    put16(p, seq / flows);
    hex8(p+13, seq);
}

static int member(const uint8_t *bits, uint32_t i) {
    return (bits[i >> 3] >> (i & 7)) & 1;
}

static void mark(uint8_t *bits, uint32_t i) {
    bits[i >> 3] |= (uint8_t)(1U << (i & 7));
}

/* Optional per-run evidence for reconciliation. The launcher starts with
 * no file. Append two bitmaps (requests then replies), each ceil(planned/8)
 * bytes and indexed by the global zero-based sequence, least bit first. */
static void save_maps(size_t bytes) {
    const char *enabled = getenv("GFW_RATE_MAPS");
    if (!enabled || strcmp(enabled, "1")) return;
    const char *path = "/tmp/rate.sent";
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW |
                        O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) die(path);
    struct stat st;
    if (fstat(fd, &st)) die(path);
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 0022)) {
        fprintf(stderr, "unsafe lab bitmap destination\n");
        exit(2);
    }
    if (flock(fd, LOCK_EX | LOCK_NB)) die(path);
    const uint8_t *maps[2] = { query.sent, reply.sent };
    for (unsigned i = 0; i < 2; ++i) {
        for (size_t off = 0; off < bytes;) {
            ssize_t n = write(fd, maps[i] + off, bytes - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) die(path);
            off += (size_t)n;
        }
    }
    if (fsync(fd) || close(fd)) die(path);
}

static int sequence(const uint8_t *expected, const uint8_t *p, uint32_t *seq) {
    uint32_t n = 0;
    for (int i = 13; i < 21; ++i) {
        uint8_t b = p[i];
        if (b >= '0' && b <= '9') n = (n << 4) | (b - '0');
        else if (b >= 'a' && b <= 'f') n = (n << 4) | (b - 'a' + 10);
        else return 0;
    }
    /* The lowercase hex label was fully validated above. Check the ID
     * and both immutable spans including every byte of the EDNS padding. */
    uint16_t id = (uint16_t)(n / flows);
    if (n >= total || p[0] != (uint8_t)(id >> 8) || p[1] != (uint8_t)id ||
        memcmp(p+2, expected+2, 11) || memcmp(p+21, expected+21, SIZE-21)) return 0;
    *seq = n;
    return 1;
}

static int valid(struct counts *c, const uint8_t *expected, const uint8_t *p,
                 uint16_t port, unsigned client, uint32_t *seq) {
    uint32_t n;
    if (!sequence(expected, p, &n)) { ++c->bad; return 0; }
    unsigned flow = n % flows;
    if (c == &query) {
        if ((nat_port[flow] && nat_port[flow] != port) ||
            (port_owner[port] && port_owner[port] != flow + 1)) {
            ++c->peer;
            return 0;
        }
        nat_port[flow] = port;
        port_owner[port] = flow + 1;
    } else if (flow != client) {
        ++c->peer; /* Correct DNS response delivered to the wrong LAN port. */
        return 0;
    }
    if (member(c->seen, n)) { ++c->dup; return 0; }
    mark(c->seen, n);
    ++c->unique;
    *seq = n;
    return 1;
}

static void send_request(uint32_t seq, const struct sockaddr_in *dst, const uint8_t *payload) {
    /* Keep both sockets unconnected. A connected UDP socket can allocate
     * sequential IPv4 IDs even for DF datagrams, changing the audit trace. */
    int fd = clients[seq % flows];
    uint64_t at = sent_at || window_seconds ? now() : 0;
    if (sent_at) rtt_send(seq, at); /* a reply can beat sendto's return */
    ssize_t n = sendto(fd, payload, SIZE, MSG_DONTWAIT,
                       (const struct sockaddr *)dst, sizeof *dst);
    if (n != SIZE) { ++query.txerr; return; }
    if (window_seconds) window_add(Q_TX, at, 1);
    mark(query.sent, seq);
    ++query.tx;
}

static void wait_rx(int fd, int ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, ms) < 0 && errno != EINTR) die("poll");
}

static int pending(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int n;
    do { n = poll(&p, 1, 0); } while (n < 0 && errno == EINTR);
    if (n < 0) die("poll pending");
    return n != 0;
}

static void verify_relay(uint32_t *tag, const char *text, unsigned rate, unsigned seconds) {
    static const unsigned stages[][2] = {
        {10,1}, {100,5}, {100,30}, {250,4}, {250,60},
        {350,30}, {400,30}, {500,2}, {500,30}, {750,15},
        {1000,1}, {1000,5}, {1000,15}, {1000,30}
    };
    int allowed = 0;
    for (size_t i = 0; i < sizeof stages / sizeof *stages; ++i)
        if (rate == stages[i][0] && seconds == stages[i][1]) allowed = 1;
    if (strlen(text) != 8 || strspn(text,"0123456789abcdef") != 8 ||
        flows != 64 || !allowed || total > flows * 65536U) {
        fprintf(stderr, "invalid external trial\n");
        exit(2);
    }
    const char *outer = getenv("GFW_OUTER_FLOWS");
    if (outer && !strcmp(outer, "4")) lanes = 4;
    else if (outer && strcmp(outer, "1")) exit(2);
    const char *opt = getenv("GFW_LAB_UDP_GSO");
    udp_gso = opt && !strcmp(opt, "1");
    if (lanes > 1 && !udp_gso) exit(2);
    *tag = (uint32_t)strtoul(text, NULL, 16);
    relay = 3;
    const char *spread = getenv("GFW_LAB_RELAY_SPREAD");
    relay_spread = spread && !strcmp(spread, "irq6") ? 2 : spread && !strcmp(spread, "1");
    const char *pair = getenv("GFW_RATE_PAIR");
    int test_pair = pair && !strcmp(pair, "ubuntu-debian");
    int debian = test_pair || (pair && !strcmp(pair, "gateway-debian"));
    if (pair && !debian && strcmp(pair, "default")) exit(2);
    for (unsigned i = 0; i < lanes; ++i) {
        int fd = relay + i;
        struct sockaddr_in local, peer;
        socklen_t len = sizeof local;
        int type = 0;
        socklen_t optlen = sizeof type;
        if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&optlen) || type != SOCK_DGRAM ||
            getsockname(fd,(struct sockaddr *)&local,&len) || len != sizeof local ||
            getpeername(fd,(struct sockaddr *)&peer,&len) || len != sizeof peer ||
            local.sin_family != AF_INET || peer.sin_family != AF_INET ||
            local.sin_addr.s_addr != inet_addr(debian ? "10.2.0.30" : "10.2.0.36") || ntohs(local.sin_port) != 41236 ||
            peer.sin_addr.s_addr != inet_addr(test_pair ? "10.2.0.36" : "10.2.0.4") || ntohs(peer.sin_port) != 41204+i) {
            fprintf(stderr, "expected connected private test socket\n");
            exit(2);
        }
        /* Only the external reply reader may wait for socket space.
         * Never repeat a datagram accepted by the kernel. */
        struct timeval limit = {.tv_usec=RELAY_TIMEOUT_MS*1000};
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || (flags & O_NONBLOCK) ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit))
            die("expected blocking relay with SO_SNDTIMEO");
        if (udp_gso) {
            int size = SIZE;
            if (setsockopt(fd, IPPROTO_UDP, UDP_SEGMENT, &size, sizeof size))
                die("UDP_SEGMENT");
        }
    }
}

struct messages {
    struct mmsghdr msg[RX_BATCH];
    struct iovec vec[RX_BATCH];
    struct sockaddr_in peer[RX_BATCH];
    uint8_t data[RX_BATCH][SIZE];
};

static void init_messages(struct messages *m, const uint8_t *template) {
    memset(m, 0, sizeof *m);
    for (unsigned i = 0; i < RX_BATCH; ++i) {
        m->vec[i] = (struct iovec){ .iov_base = m->data[i], .iov_len = SIZE };
        m->msg[i].msg_hdr = (struct msghdr){
            .msg_name = &m->peer[i], .msg_namelen = sizeof m->peer[i],
            .msg_iov = &m->vec[i], .msg_iovlen = 1
        };
        if (template) memcpy(m->data[i], template, SIZE);
    }
}

/* Preserve the entire payload from the external generator. Forward each
 * validated sequence once, with the same 64-port mapping as the local test.
 * There is no local substitute for an absent or damaged packet. */
static uint32_t relay_requests(const struct sockaddr_in *dst, uint64_t *start,
                               uint64_t *deadline, unsigned seconds) {
    struct messages in;
    init_messages(&in, NULL);
    for (int i = 0; i < RX_BATCH; ++i) {
        in.msg[i].msg_hdr.msg_name = NULL; /* connected to the expected peer */
        in.msg[i].msg_hdr.msg_namelen = 0;
    }
    uint32_t count = 0;
    uint64_t limit = now() + 40*SECOND;
    fprintf(stderr, "RELAY_READY\n");
    fflush(stderr);
    struct pollfd fds[4];
    for (unsigned i=0;i<lanes;i++)
        fds[i] = (struct pollfd){.fd=relay+i,.events=POLLIN};
    unsigned lane = 0, empty = 0;
    while (count < total && now() < limit) {
        lane = (lane + 1) & (lanes-1);
        int n = recvmmsg(fds[lane].fd, in.msg, RX_BATCH, MSG_DONTWAIT | MSG_TRUNC, NULL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (++empty == lanes) {
                if (poll(fds, lanes, 10) < 0 && errno != EINTR) die("relay poll");
                empty = 0;
            }
            continue;
        }
        if (n < 0) die("relay recvmmsg");
        empty = 0;
        if (!count && n) {
            *start = now();
            if (window_seconds) atomic_store_explicit(&window_start, *start, memory_order_release);
            *deadline = *start + seconds*SECOND;
            limit = *deadline + 6*SECOND;
        }
        for (int i = 0; i < n; ++i) {
            uint32_t seq;
            if (in.msg[i].msg_len != SIZE || !sequence(question, in.data[i], &seq) ||
                ((seq >> 4) & (lanes-1)) != lane || member(query.sent,seq)) {
                fprintf(stderr, "invalid, duplicate or wrong trial datagram\n");
                exit(2);
            }
            send_request(seq, dst, in.data[i]);
            count++;
        }
    }
    return count;
}

static int check_peer(struct counts *c, const struct sockaddr_in *peer,
                      const struct sockaddr_in *from, socklen_t len, unsigned size) {
    if (len != sizeof *from || from->sin_family != AF_INET ||
        from->sin_addr.s_addr != peer->sin_addr.s_addr ||
        !from->sin_port || (peer->sin_port && from->sin_port != peer->sin_port)) {
        ++c->peer;
        return 0;
    }
    if (size != SIZE) { ++c->bad; return 0; }
    return 1;
}

static int receive_many(int fd, struct mmsghdr *msg, unsigned count, struct counts *c) {
    int n = recvmmsg(fd, msg, count, MSG_DONTWAIT | MSG_TRUNC, NULL);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ++c->rxerr;
    return n;
}

/* Sample the same send/drain boundary on both receivers immediately after
 * the non-blocking read. Only count verified unique packets in that batch.
 * Receiver-local fields are read by main only after joining both threads. */
static void received(struct counts *c, uint64_t before, int sending) {
    if (before == c->unique) return;
    if (sending) c->live = c->unique;
    else c->last_rx = now();
}

static void send_answers(int fd, struct messages *out, const uint32_t *seq, int count) {
    for (int i = 0; i < count; ) {
        /* A receive can complete before sendmmsg returns. Timestamp each
         * attempt, attribute only its successful prefix to this interval. */
        uint64_t at = window_seconds ? now() : 0;
        int n = sendmmsg(fd, out->msg+i, count-i, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ++reply.txerr; ++i; continue; }
        uint64_t before = reply.tx;
        for (int j = 0; j < n; ++j, ++i) {
            if (out->msg[i].msg_len != SIZE) { ++reply.txerr; continue; }
            mark(reply.sent, seq[i]);
            ++reply.tx;
        }
        if (window_seconds) window_add(R_TX, at, reply.tx - before);
    }
}

static void parse_cpus(const char *s) {
    if (!s) return;
    char *comma, *tail = NULL;
    long a = strtol(s, &comma, 10);
    long b = *comma == ',' ? strtol(comma+1, &tail, 10) : 0;
    if (a <= 0 || a >= CPU_SETSIZE || b <= 0 || b >= CPU_SETSIZE || a == b || !tail || *tail) {
        fprintf(stderr, "GFW_RATE_CPUS needs two distinct positive CPUs (client,server)\n");
        exit(2);
    }
    client_cpu = (int)a;
    server_cpu = (int)b;
}

static void pin(int cpu) {
    cpu_set_t set, actual;
    CPU_ZERO(&set);
    CPU_SET(cpu,&set);
    if (relay_spread == 1) {
        /* Permit Linux to borrow idle ClickHouse CPUs during packet
         * bursts. Exclude management (0) and both VPP workers (2,3). */
        if (cpu != 1 && cpu != 6 && cpu != 7) exit(2);
        CPU_SET(4,&set);
        CPU_SET(5,&set);
    }
    if (sched_setaffinity(0,sizeof set,&set)) die("affinity");
    if (sched_getaffinity(0,sizeof actual,&actual)) die("affinity readback");
    if (!CPU_EQUAL(&set,&actual)) {
        fprintf(stderr, "requested CPU mask not available\n");
        exit(2);
    }
}

static void *responder(void *unused) {
    (void)unused;
    pin(server_cpu);
    enter("/run/netns/wan");
    int fd = udp(WAN, 53);
    server_fd = fd;
    struct sockaddr_in peer = addr(NAT, 0); /* SNAT may remap the source port. */
    uint8_t expected[SIZE];
    struct messages in, out;
    uint32_t seq[RX_BATCH];
    memcpy(expected, question, SIZE);
    init_messages(&in, NULL);
    init_messages(&out, answer);
    atomic_store(&ready, 1);
    while (now() < atomic_load(&end)) {
        int n = receive_many(fd, in.msg, RX_BATCH, &query);
        if (n <= 0) {
            wait_rx(fd, 10);
            continue;
        }
        uint64_t at = window_seconds ? now() : 0;
        int sending = atomic_load(&end) == UINT64_MAX;
        uint64_t before = query.unique;
        int count = 0;
        for (int i = 0; i < n; ++i) {
            struct sockaddr_in *from = &in.peer[i];
            if (!check_peer(&query, &peer, from, in.msg[i].msg_hdr.msg_namelen, in.msg[i].msg_len) ||
                !valid(&query, expected, in.data[i], ntohs(from->sin_port), 0, &seq[count])) continue;
            out.peer[count] = *from;
            stamp(out.data[count], seq[count]);
            ++count;
        }
        received(&query, before, sending);
        if (window_seconds) window_add(Q_RX, at, query.unique - before);
        send_answers(fd, &out, seq, count);
    }
    /* No further sends after this point. Let the client finish its last
     * read first. Both sockets remain open until the final backlog check. */
    atomic_store(&server_done, 1);
    server_drops = udp_drops(&fd, 1);
    if (relay >= 0) task_time_read(&server_time);
    return NULL;
}

/* Level-triggered epoll rotates ready sockets. Bound receive work per
 * iteration so a busy LAN queue cannot starve the next send deadline. */
static void responses(int ep, const struct sockaddr_in *peer, struct messages *in, int wait_ms) {
    struct epoll_event events[RX_BATCH];
    int n = epoll_wait(ep, events, RX_BATCH, wait_ms);
    if (n < 0 && errno != EINTR) die("epoll_wait");
    /* Hold disjoint receive slots until the connected outer socket has
     * consumed the whole batch. Never reuse the inner peer address. */
    struct mmsghdr out[RX_BATCH];
    struct iovec segments[4][RX_BATCH];
    unsigned used[4] = {0};
    int offset = 0, queued = 0;
    for (int i = 0; i < n; ++i) {
        unsigned flow = events[i].data.u32;
        /* With many round-robin flows most ready sockets carry one reply.
         * Never issue another syscall just to discover an empty socket. */
        int count = receive_many(clients[flow], in->msg + offset, RX_BATCH / n, &reply);
        if (count <= 0) continue;
        uint64_t at = sent_at || window_seconds ? now() : 0; /* once per completed recvmmsg */
        int sending = atomic_load(&end) == UINT64_MAX;
        uint64_t before = reply.unique;
        for (int j = offset; j < offset + count; ++j) {
            uint32_t seq;
            if (!check_peer(&reply, peer, &in->peer[j], in->msg[j].msg_hdr.msg_namelen, in->msg[j].msg_len) ||
                !valid(&reply, answer, in->data[j], ntohs(in->peer[j].sin_port), flow, &seq)) continue;
            if (sent_at) rtt_receive(seq, at);
            if (udp_gso) {
                unsigned lane = (seq >> 4) & (lanes-1);
                segments[lane][used[lane]++] = in->vec[j];
                ++queued;
            } else if (relay >= 0) {
                out[queued++] = (struct mmsghdr){
                    .msg_hdr = {.msg_iov = &in->vec[j], .msg_iovlen = 1}
                };
            }
        }
        received(&reply, before, sending);
        if (window_seconds) window_add(R_RX, at, reply.unique - before);
        offset += count; /* at most n * floor(RX_BATCH / n) */
    }
    if (!queued) return;
    uint64_t before_send = now();
    if (udp_gso) {
        for (unsigned i=0;i<lanes;i++) {
            if (!used[i]) continue;
            struct msghdr datagrams = {.msg_iov = segments[i], .msg_iovlen = used[i]};
            ssize_t sent;
            do { sent = sendmsg(relay+i, &datagrams, 0); } while (sent < 0 && errno == EINTR);
            if (sent != (ssize_t)SIZE*used[i]) remote_errors += used[i];
            else {
                remote_replies += used[i];
                if (used[i] > 1) { ++gso_batches; gso_segments += used[i]; }
            }
        }
    } else for (int i = 0; i < queued; ) {
        int sent = sendmmsg(relay, out+i, queued-i, 0);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) { remote_errors += queued-i; break; }
        for (int j = 0; j < sent; ++j, ++i) {
            if (out[i].msg_len == SIZE) ++remote_replies;
            else ++remote_errors;
        }
    }
    uint64_t elapsed = now() - before_send;
    if (elapsed >= 1000000) ++slow_batches;
    if (elapsed > max_batch_ns) max_batch_ns = elapsed;
}

/* For the high-rate test the pacer only transmits. The reader is the
 * sole owner of reply.seen and the receive counters until pthread_join. */
struct reply_reader {
    int ep, cpu;
    struct sockaddr_in peer;
    _Atomic uint32_t received;
};

static void *read_replies(void *arg) {
    struct reply_reader *rx = arg;
    struct messages in;
    pin(rx->cpu);
    init_messages(&in, NULL);
    while (!atomic_load(&server_done)) {
        responses(rx->ep, &rx->peer, &in, 10);
        atomic_store(&rx->received, (uint32_t)reply.unique);
    }
    if (relay >= 0) task_time_read(&rx_time);
    return NULL;
}

static int report(const char *name, const struct counts *c) {
    uint64_t lost = 0, extra = 0;
    uint32_t by_flow[MAX_FLOWS] = {0};
    uint8_t incomplete[MAX_FLOWS] = {0};
    for (uint32_t i = 0; i < total; ++i) {
        int sent = member(c->sent, i), seen = member(c->seen, i);
        lost += sent && !seen;
        extra += seen && !sent;
        unsigned flow = i % flows;
        by_flow[flow] += sent;
        if (!sent || !seen) incomplete[flow] = 1;
    }
    unsigned complete = 0;
    for (unsigned i = 0; i < flows; ++i) complete += !incomplete[i];
    printf(" %s_complete_flows=%u", name, complete);
    printf(" %s_by_flow=", name);
    for (unsigned i = 0; i < flows; ++i) printf("%s%u", i ? "," : "", by_flow[i]);
    printf(" %s_tx=%" PRIu64 " %s_unique=%" PRIu64 " %s_lost=%" PRIu64
           " %s_dup=%" PRIu64 " %s_extra=%" PRIu64 " %s_bad=%" PRIu64
           " %s_peer=%" PRIu64 " %s_txerr=%" PRIu64 " %s_rxerr=%" PRIu64,
           name,c->tx, name,c->unique, name,lost, name,c->dup, name,extra,
           name,c->bad, name,c->peer, name,c->txerr, name,c->rxerr);
    return lost || extra || c->dup || c->bad || c->peer || c->txerr || c->rxerr;
}

static unsigned number(const char *arg, unsigned max) {
    char *endptr;
    unsigned long n = strtoul(arg, &endptr, 10);
    if (!n || n > max || *endptr) {
        fprintf(stderr, "expected integer in 1..%u\n", max);
        exit(2);
    }
    return (unsigned)n;
}

int main(int argc, char **argv) {
    const char *lab = getenv("GFW_AUDIT_LAB"), *direct = getenv("GFW_DIRECT_LAB");
    if (!lab || strcmp(lab, "isolated") || !direct || strcmp(direct, "1")) {
        fprintf(stderr, "requires GFW_AUDIT_LAB=isolated GFW_DIRECT_LAB=1\n");
        return 2;
    }
    if (argc != 3 || geteuid() != 0) {
        fprintf(stderr, "usage (isolated lab, root): %s Mbps seconds\n", argv[0]);
        return 2;
    }
    unsigned rate = number(argv[1], 10000), seconds = number(argv[2], MAX_SECONDS);
    parse_cpus(getenv("GFW_RATE_CPUS"));
    const char *count = getenv("GFW_RATE_FLOWS");
    flows = count ? number(count, MAX_FLOWS) : 1;
    uint64_t target = (uint64_t)rate * 1000000 * seconds / BITS;
    if (target < flows || target > UINT32_MAX) {
        fprintf(stderr, "need at least one request per flow and 32-bit serials\n");
        return 2;
    }
    total = (uint32_t)target;
    const unsigned drain = 60;
    const char *external = getenv("GFW_RATE_RELAY");
    alarm(seconds + drain + (external ? 52 : 8));
    struct stat lan, wan;
    if (stat("/run/netns/lan", &lan) || stat("/run/netns/wan", &wan)) die("netns");
    if (lan.st_dev == wan.st_dev && lan.st_ino == wan.st_ino) {
        fprintf(stderr, "lan and wan namespaces must be distinct\n");
        return 2;
    }
    size_t bytes = (target + 7) / 8;
    uint8_t *maps = calloc(4, bytes);
    if (!maps) die("calloc");
    query.sent = maps;
    query.seen = maps + bytes;
    reply.sent = maps + 2*bytes;
    reply.seen = maps + 3*bytes;
    uint32_t tag = (uint32_t)now() ^ (uint32_t)getpid();
    if (external) verify_relay(&tag, external, rate, seconds);
    const char *identity = getenv("GFW_LAB_IDENTITY");
    int tagged = identity && !strcmp(identity, "1");
    if (tagged) window_seconds = seconds;
    const char *shadow = getenv("GFW_LAB_SHADOW");
    if (tagged || (!external && shadow && !strcmp(shadow, "1"))) rtt_init(total);
    dns(question, 0, tag);
    dns(answer, 1, tag);
    enter("/run/netns/lan");
    struct sockaddr_in dst = addr(WAN, 53);
    struct messages in;
    init_messages(&in, NULL);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) die("epoll_create1");
    for (unsigned i = 0; i < flows; ++i) {
        clients[i] = udp(LAN, flows == 1 ? 8044 : 20000 + i);
        struct epoll_event ev = { .events = EPOLLIN, .data.u32 = i };
        if (epoll_ctl(ep, EPOLL_CTL_ADD, clients[i], &ev)) die("epoll_ctl");
    }
    pthread_t thread, reader;
    const char *cpu = getenv("GFW_RATE_RX_CPU");
    struct reply_reader rx = {.ep=ep, .cpu=cpu ? (int)number(cpu,CPU_SETSIZE-1) : 0, .peer=dst};
    if (relay_spread == 2) {
        if (rx.cpu != 6 || client_cpu != 1 || server_cpu != 7) return 2;
        rx.cpu = 5;
    }
    atomic_store(&end, UINT64_MAX);
    int err = pthread_create(&thread, NULL, responder, NULL);
    if (err) { errno = err; die("pthread_create"); }
    if (rx.cpu) {
        err = pthread_create(&reader, NULL, read_replies, &rx);
        if (err) { errno = err; die("pthread_create receiver"); }
    }
    pin(client_cpu);
    /* Only the pacer's thread uses a fine-grained timer. */
    if (prctl(PR_SET_TIMERSLACK, 1UL, 0UL, 0UL, 0UL)) die("PR_SET_TIMERSLACK");
    while (!atomic_load(&ready)) usleep(1000);

    /* Absolute per-packet deadlines with integer remainder carry. Never
     * transmit ahead of schedule, even while catching up after preemption. */
    const unsigned step = BITS * 1000 / rate, remainder = BITS * 1000 % rate;
    const unsigned slack = step > 75000 ? 0 : (step > 15000 ? 75000 : step * 5);
    uint64_t start = now(), deadline = start + (uint64_t)seconds * SECOND;
    if (window_seconds && !external) atomic_store_explicit(&window_start, start, memory_order_release);
    uint64_t next = start;
    unsigned fraction = 0;
    uint32_t sent = 0;
    if (external) {
        if (!rx.cpu) { fprintf(stderr,"external mode needs a reply reader\n"); return 2; }
        sent = relay_requests(&dst, &start, &deadline, seconds);
    }
    while (!external && sent < total) {
        uint64_t t = now();
        if (t >= deadline + SECOND/10) break;
        if (t < next) {
            /* Let IPS run on shared cores while packets are not due. At
             * 1 Gbit/s one interval is 11424 ns, up to 6 packets per wake. */
            uint64_t wake = next + slack < deadline ? next + slack : next;
            struct timespec ts = { .tv_sec = wake / SECOND, .tv_nsec = wake % SECOND };
            int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
            if (rc && rc != EINTR) { errno = rc; die("clock_nanosleep"); }
            continue;
        }
        for (int i = 0; i < BURST && sent < total && t >= next; ++i) {
            stamp(question, sent);
            send_request(sent++, &dst, question);
            next += step;
            fraction += remainder;
            if (fraction >= rate) {
                fraction -= rate;
                ++next;
            }
        }
        if (!rx.cpu && sent < total) responses(ep, &dst, &in, 0);
    }
    uint64_t finished = now();
    /* Keep the responder and all client ports alive for delayed packets.
     * Shorten the drain only after every successful request has a reply.
     * Leave a quiet window to catch duplicates after the last reply. */
    uint64_t stop = finished + drain*SECOND, complete = 0;
    atomic_store(&end, stop);
    if (getenv("GFW_RATE_NOTIFY") && write(3, "sent\n", 5) != 5)
        die("notify sender completion");
    while (!atomic_load(&server_done)) {
        if (!complete && query.tx == (rx.cpu ? atomic_load(&rx.received) : reply.unique)) {
            complete = now();
            if (complete + SECOND/10 < stop) {
                stop = complete + SECOND/10;
                atomic_store(&end, stop);
            }
        }
        if (rx.cpu) usleep(1000);
        else responses(ep, &dst, &in, 10);
    }
    if (rx.cpu) {
        err = pthread_join(reader, NULL);
        if (err) { errno = err; die("pthread_join receiver"); }
    }
    err = pthread_join(thread, NULL);
    if (err) { errno = err; die("pthread_join"); }
    uint64_t joined = now();
    if (external) task_time_read(&tx_time);
    int server_pending = pending(server_fd), client_pending = pending(ep);
    close(server_fd);
    close(ep);
    int64_t client_drops = udp_drops(clients, flows);
    unsigned mapped = 0;
    for (unsigned i = 0; i < flows; ++i) {
        close(clients[i]);
        mapped += nat_port[i] != 0;
    }
    alarm(0);
    if (sent_at) rtt_report(rate, seconds);
    save_maps(bytes);
    if (window_seconds) window_report(stderr, tag);
    double elapsed = (finished > deadline ? finished-start : deadline-start)/1e9;
    printf("mbps=%u seconds=%u planned=%u unsent=%u send_ms=%.2f q_mbps=%.3f r_mbps=%.3f",
           rate, seconds, total, total-sent, (finished-start)/1e6,
           (double)query.tx * BITS / 1e6 / elapsed, (double)reply.unique * BITS / 1e6 / elapsed);
    printf(" live_replies=%" PRIu64 " live_mbps=%.3f", reply.live, (double)reply.live * BITS / 1e6 / elapsed);
    printf(" drain_ms=%.2f rx_cpu=%d", ((complete ? complete : stop) - finished) / 1e6,
           rx.cpu ? rx.cpu : client_cpu);
    /* Legacy r_mbps uses the send interval. For end-to-end goodput include
     * the delayed tail or the full timeout, excluding the duplicate guard. */
    uint64_t last = query.last_rx > reply.last_rx ? query.last_rx : reply.last_rx;
    if (last < finished) last = finished;
    if (last < deadline) last = deadline;
    if (!complete && last < stop) last = stop;
    double delivery = (last-start)/1e9;
    printf(" live_queries=%" PRIu64 " q_live_mbps=%.3f r_live_mbps=%.3f"
           " tail_queries=%" PRIu64 " tail_replies=%" PRIu64
           " total_ms=%.2f q_avg_mbps=%.3f r_avg_mbps=%.3f wall_ms=%.2f"
           " drain_timeout=%d server_pending=%d client_pending=%d",
           query.live, query.live * BITS / 1e6 / elapsed, reply.live * BITS / 1e6 / elapsed,
           query.unique-query.live, reply.unique-reply.live,
           delivery*1000, query.unique * BITS / 1e6 / delivery, reply.unique * BITS / 1e6 / delivery,
           (joined-start)/1e6, !complete, server_pending, client_pending);
    int failed = report("q", &query);
    failed |= report("r", &reply);
    if (external) {
        printf(" relay_tx=%" PRIu64 " relay_errors=%" PRIu64,remote_replies,remote_errors);
        printf(" relay_timeout_ms=%d relay_slow_batches=%" PRIu64 " relay_max_us=%" PRIu64,
               RELAY_TIMEOUT_MS, slow_batches, max_batch_ns/1000);
        if (tx_time.cpu && rx_time.cpu && server_time.cpu) {
            printf(" tx_cpu_us=%" PRIu64 " tx_wait_us=%" PRIu64
                   " rx_cpu_us=%" PRIu64 " rx_wait_us=%" PRIu64
                   " server_cpu_us=%" PRIu64 " server_wait_us=%" PRIu64,
                   tx_time.cpu/1000, tx_time.wait/1000, rx_time.cpu/1000,
                   rx_time.wait/1000, server_time.cpu/1000, server_time.wait/1000);
        }
        printf(" relay_spread=%d outer_flows=%u",relay_spread,lanes);
        printf(" udp_gso=%d gso_batches=%" PRIu64 " gso_segments=%" PRIu64,
               udp_gso, gso_batches, gso_segments);
        failed |= remote_errors || remote_replies != total;
        for (unsigned i=0;i<lanes;i++) {
            failed |= pending(relay+i);
            close(relay+i);
        }
    }
    if (tagged) printf(" tag=%08" PRIx32, tag);
    printf(" flows=%u nat_flows=%u nat_errors=%" PRIu64
           " client_cpu=%d server_cpu=%d client_udp_drops=%" PRId64
           " server_udp_drops=%" PRId64 "\n", flows, mapped, query.peer,
           client_cpu, server_cpu, client_drops, server_drops);
    free(maps);
    return failed || !complete || server_pending || client_pending ||
           mapped != flows || sent < total || query.tx != total || reply.tx != total ||
           client_drops > 0 || server_drops > 0;
}
#endif
