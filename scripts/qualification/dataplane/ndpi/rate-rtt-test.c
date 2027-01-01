/* Linux, cc -O2 -std=gnu11 -pthread rate-rtt-test.c -o rate-rtt-test.
 * Uses the sender's actual histogram, without opening any sockets. */
#define main rate_lab_main
#include "rate.c"
#undef main
#include <assert.h>

int main(void) {
    rtt_init(1001);
    for (unsigned i = 0; i < 1000; i++) {
        rtt_send(i, rtt_epoch + 100);
        rtt_receive(i, rtt_epoch + 101 + i);
    }
    assert(rtt.count == 1000 && !rtt.missed);
    assert(rtt_permille(500) == 500 && rtt_permille(950) == 950);
    assert(rtt_permille(990) == 990 && rtt_permille(999) == 999);
    assert(rtt.maximum == 1000);
    rtt_send(1000, rtt_epoch + 100);
    rtt_receive(1000, rtt_epoch + 100 + 1000000000);
    assert(rtt_permille(999) == 1000);
    assert(rtt_permille(1000) == 1000000000);
    rtt_receive(1000, rtt_epoch + 99);
    assert(rtt.missed == 1 && rtt.count == 1001);
    free(sent_at);
    return 0;
}
