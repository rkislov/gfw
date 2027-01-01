/* Linux, offline. cc -O2 -Wall -Wextra -Werror native-fixture.c -o /tmp/gfw-native-test */
#define sendmmsg mock_send
#include "../ndpi/source-native.c"
#undef sendmmsg
#include <assert.h>

static unsigned next, peak;
static State s;

int mock_send(int fd, struct mmsghdr *msg, unsigned n, int flags) {
    assert(flags == (MSG_DONTWAIT | MSG_NOSIGNAL));
    assert(n && n <= TX);
    assert(next / 16 == (next + n - 1) / 16);
    assert(fd == (int)((next >> 4) & 3));
    if (n > peak)
        peak = n;
    /* Partial send. The next batch must resume on the first unaccepted ID. */
    if (n > 3)
        n = 3;
    for (unsigned j = 0; j < n; j++) {
        unsigned char *p = msg[j].msg_hdr.msg_iov->iov_base;
        assert(msg[j].msg_hdr.msg_iov->iov_len == SIZE);
        unsigned id = 0;
        for (int k = 13; k <= 20; k++) {
            id = (id << 4) | (p[k] <= '9' ? p[k] - '0' : p[k] - 'a' + 10);
        }
        assert(id == next && ((p[0] << 8) | p[1]) == (int)(next / 64));
        next++;
        msg[j].msg_len = SIZE;
    }
    if (next >= 80)
        s.stop = 1;
    return n;
}

int main(void) {
    int fds[4] = {0, 1, 2, 3};
    unsigned char seen[100] = {0}, expected[SIZE] = {0}, p[SIZE] = {0};
    s.start = 100;
    stamp(p, 64);
    reply(&s, p, SIZE, 0, expected, seen, 100, 100 + 5 * NS);
    assert(s.received == 1 && s.windows[0] == 1 && s.live == 1);
    s.finish = 100 + 5 * NS;
    reply(&s, p, SIZE, 0, expected, seen, 100, 101 + 5 * NS);
    assert(s.stop && s.duplicates == 1 && s.received == 1);
    s.stop = 0;
    stamp(p, 49);
    reply(&s, p, SIZE, 2, expected, seen, 100, 101 + 5 * NS);
    assert(s.stop && s.invalid == 1);
    reply(&s, p, SIZE + 1, 3, expected, seen, 100, 101 + 5 * NS);
    p[SIZE - 1]++;
    reply(&s, p, SIZE, 3, expected, seen, 100, 101 + 5 * NS);
    assert(s.invalid == 3 && !seen[49]);
    p[SIZE - 1]--;
    reply(&s, p, SIZE, 3, expected, seen, 100, 101 + 5 * NS);
    assert(s.windows[1] == 1 && s.live == 1 && seen[49]);
    stamp(p, 100);
    reply(&s, p, SIZE, 2, expected, seen, 100, 101 + 5 * NS);
    assert(s.invalid == 4);
    s = (State){.checked = now() - NS};
    assert(!gfw_tx(&s, fds, p, 1000, 5) && s.stop && !next);
    s = (State){.start = now() - 6 * NS, .checked = now(), .last = now()};
    assert(!gfw_tx(&s, fds, p, 1000, 5) && s.stop && !next);
    s = (State){.start = now() - NS / 500, .checked = now(), .tick = now() - NS / 500};
    while (gfw_tx(&s, fds, p, 1000, 5) == 1) {}
    assert(next >= 80 && s.sent == next && s.credit <= LIMIT && peak == TX);
    return 0;
}
