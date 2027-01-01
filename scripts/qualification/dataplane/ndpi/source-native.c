/* Linux hot loops for source.py's guarded gateway -> Debian trial only.
 * No socket creation, target selection, retransmission or policy control.
 * Return to Python regularly so its SIGTERM/SIGHUP handler can stop the run. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { SIZE = 1400, LANES = 4, TX = 8, RX = 16, WINDOWS = 26 };
#define NS 1000000000ULL
#define COST (1428ULL * 8 * 1000)
#define LIMIT (2 * TX * COST)

typedef struct {
    uint64_t stop, armed, checked, start, finish, sent, received, last, live;
    uint64_t duplicates, invalid, unexpected, done, windows[WINDOWS];
    uint64_t tx_calls, rx_calls, waits, limited, max_gap, credit, tick, quiet;
    uint64_t highest, rx_cpu;
} State;

#define read_once(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)
#define publish(field, value) __atomic_store_n(&(field), (value), __ATOMIC_RELEASE)

static inline uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * NS + t.tv_nsec;
}

int gfw_check(size_t size, int *fds, unsigned rate, unsigned seconds) {
    if (size != sizeof(State) || getuid() == 0 || geteuid() == 0)
        return -1;
    if (!fds)
        return 0; /* ABI check during preflight */
    if (!((rate == 100 && seconds == 5) || (rate == 500 && seconds == 2) ||
          (rate == 1000 && (seconds == 5 || seconds == 30))))
        return -1;
    for (int i = 0; i < LANES; i++) {
        struct sockaddr_in local, peer;
        int proto;
        socklen_t len = sizeof(proto);
        if (getsockopt(fds[i], SOL_SOCKET, SO_PROTOCOL, &proto, &len) || proto != IPPROTO_UDP)
            return -1;
        len = sizeof(local);
        if (getsockname(fds[i], (struct sockaddr *)&local, &len) || len != sizeof(local) ||
            local.sin_family != AF_INET || local.sin_addr.s_addr != inet_addr("10.2.0.4") ||
            local.sin_port != htons(41204 + i))
            return -1;
        if (getpeername(fds[i], (struct sockaddr *)&peer, &len) || len != sizeof(peer) ||
            peer.sin_family != AF_INET || peer.sin_addr.s_addr != inet_addr("10.2.0.30") ||
            peer.sin_port != htons(41236))
            return -1;
    }
    return 0;
}

static inline void stamp(unsigned char *p, uint32_t seq) {
    p[0] = seq >> 14;
    p[1] = seq >> 6;
    for (int j = 20; j >= 13; j--, seq >>= 4)
        p[j] = "0123456789abcdef"[seq & 15];
}

typedef struct {
    struct mmsghdr msg[RX];
    struct iovec vec[RX];
    unsigned char data[RX][SIZE];
} Batch;

static void prepare(Batch *b, const unsigned char *request) {
    int width = request ? TX : RX;
    memset(b->msg, 0, width * sizeof(*b->msg));
    for (int j = 0; j < width; j++) {
        if (request)
            memcpy(b->data[j], request, SIZE);
        b->vec[j] = (struct iovec){b->data[j], SIZE};
        b->msg[j].msg_hdr.msg_iov = b->vec + j;
        b->msg[j].msg_hdr.msg_iovlen = 1;
    }
}

/* One call spans at most ~2 ms of work. Epoch, pacing balance and the
 * absolute deadline survive all calls, including a partial sendmmsg. */
int gfw_tx(State *s, int *fds, const unsigned char *request, unsigned rate, unsigned seconds) {
    Batch b;
    prepare(&b, request);
    const uint64_t count = rate * seconds * 1000000ULL / (COST / 1000);
    const uint64_t until = now() + NS / 500;
    if (!s->start) {
        s->tick = now();
        s->credit = LIMIT;
        publish(s->start, s->tick);
    }
    while (!read_once(s->stop) && s->sent < count) {
        uint64_t last = read_once(s->last), checked = read_once(s->checked);
        uint64_t t = now();
        if (t >= s->start + seconds * NS + NS / 100 ||
            t - checked > NS / 2 || t - (last ? last : s->start) > NS) {
            publish(s->stop, 1);
            break;
        }
        if (t >= until)
            return 1;
        uint64_t gap = t - s->tick;
        if (gap > s->max_gap)
            s->max_gap = gap;
        s->tick = t;
        s->credit += gap * rate * 11 / 10;
        if (s->credit > LIMIT)
            s->credit = LIMIT;
        uint64_t due = 1 + (t - s->start) * rate / COST;
        if (due > count)
            due = count;
        if (due > s->sent + TX)
            due = s->sent + TX;
        if (due > s->sent + s->credit / COST) {
            s->limited++;
            due = s->sent + s->credit / COST;
        }
        unsigned width = 16 - (s->sent & 15);
        if (width > TX)
            width = TX;
        if (width > count - s->sent)
            width = count - s->sent;
        unsigned n = width < 4 ? width : 4;
        if (due < s->sent + n) {
            uint64_t slot = s->start + (s->sent + n - 1) * COST / rate;
            uint64_t delay = slot > t ? slot - t : 0;
            if (n * COST > s->credit) {
                uint64_t refill = (n * COST - s->credit) * 10 / (11 * rate);
                if (refill > delay)
                    delay = refill;
            }
            if (delay > 7000) {
                struct timespec nap = {0, delay > 90000 ? delay - 40000 : delay / 2};
                nanosleep(&nap, NULL);
            }
            continue;
        }
        n = due - s->sent;
        if (n > width)
            n = width;
        int fd = fds[(s->sent >> 4) & 3];
        for (unsigned j = 0; j < n; j++)
            stamp(b.data[j], s->sent + j);
        if (read_once(s->stop))
            break;
        int accepted = sendmmsg(fd, b.msg, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (accepted < 0 && errno == EINTR)
            continue;
        if (accepted < 0 && errno == EAGAIN) {
            s->waits++;
            struct pollfd writable = {fd, POLLOUT, 0};
            poll(&writable, 1, 1);
            continue;
        }
        if (accepted <= 0)
            return -1;
        s->sent += accepted;
        s->tx_calls++;
        s->credit -= accepted * COST;
        for (int i = 0; i < accepted; i++)
            if (b.msg[i].msg_len != SIZE)
                return -1;
    }
    publish(s->finish, now());
    return 0;
}

static void reply(State *s, const unsigned char *p, unsigned size, unsigned lane,
                  unsigned char *expected, unsigned char *seen, unsigned count, uint64_t at) {
    uint64_t start = read_once(s->start);
    if (size != SIZE || !start || at <= start || at - start > WINDOWS * 5 * NS)
        goto invalid;
    uint32_t seq = 0;
    for (int j = 13; j <= 20; j++) {
        unsigned c = p[j];
        unsigned digit = c - '0';
        if (digit > 9) {
            if (c < 'a' || c > 'f')
                goto invalid;
            digit = c - 'a' + 10;
        }
        seq = seq * 16 + digit;
    }
    if (seq >= count || ((seq >> 4) & 3) != lane)
        goto invalid;
    stamp(expected, seq);
    if (memcmp(expected, p, SIZE))
        goto invalid;
    if (seen[seq]) {
        s->duplicates++;
        publish(s->stop, 1);
        return;
    }
    seen[seq] = 1;
    s->received++;
    if (seq >= s->highest)
        s->highest = seq + 1;
    publish(s->last, at);
    uint64_t finish = read_once(s->finish);
    if (!finish || at <= finish)
        s->live++;
    s->windows[(at - start - 1) / (5 * NS)]++;
    return;
invalid:
    s->invalid++;
    publish(s->stop, 1);
}

int gfw_rx(State *s, int *fds, unsigned char *expected, unsigned char *seen, unsigned count) {
    Batch b;
    prepare(&b, NULL);
    struct pollfd readfds[LANES];
    for (int i = 0; i < LANES; i++)
        readfds[i] = (struct pollfd){fds[i], POLLIN, 0};
    uint64_t until = now() + NS / 500;
    for (;;) {
        uint64_t finish = read_once(s->finish), start = read_once(s->start);
        uint64_t t = now();
        if (finish) {
            if (s->received >= s->sent && !s->quiet)
                s->quiet = t + NS / 10;
            if ((s->quiet && t >= s->quiet) || t >= finish + (read_once(s->stop) ? 2 : 60) * NS)
                return 0;
        } else if (start && t - (s->last ? s->last : start) > NS) {
            publish(s->stop, 1);
        }
        if (t >= until)
            return 1;
        int n = poll(readfds, LANES, 10);
        if (n < 0 && errno != EINTR)
            return -1;
        if (n <= 0)
            continue;
        for (int i = 0; i < LANES; i++) {
            if (!readfds[i].revents)
                continue;
            int k = recvmmsg(fds[i], b.msg, RX, MSG_DONTWAIT | MSG_TRUNC, NULL);
            if (k < 0 && (errno == EAGAIN || errno == EINTR))
                continue;
            if (k <= 0)
                return -1;
            s->rx_calls++;
            for (int j = 0; j < k; j++)
                reply(s, b.data[j], b.msg[j].msg_len, i, expected, seen, count, now());
        }
    }
}
