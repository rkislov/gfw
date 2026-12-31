/* cc -std=gnu11 -Wall -Wextra -Werror -pthread rate-window-test.c -o rate-window-test
 * No network, sockets, timers or elevated permissions needed. */
#define GFW_RATE_WINDOW_TEST
#include "rate.c"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>

static const uint64_t start = UINT64_C(123456789987654);
static _Atomic unsigned ready;

static void *events(void *arg) {
    unsigned k = *(unsigned *)arg;
    window_add(k, start, 999); /* before pacer publishes the epoch */
    atomic_fetch_add(&ready, 1);
    while (atomic_load_explicit(&window_start, memory_order_acquire) == UINT64_MAX)
        sched_yield();
    window_add(k, start - 1, 999);
    window_add(k, start, 4 - k);
    window_add(k, start + SECOND - 1, 2);
    window_add(k, start + SECOND, 1);
    window_add(k, start + SECOND + 1, 0); /* no successful datagrams */
    /* A whole empty third second, then a late burst. */
    for (unsigned i = 0; i < 1000; i++) window_add(k, start + 3*SECOND + i, 1);
    window_add(k, start + 4*SECOND - 1, k);
    window_add(k, start + 4*SECOND, 999); /* drain, excluded */
    return NULL;
}

int main(void) {
    FILE *f = tmpfile();
    assert(f);
    window_report(f, 0);
    assert(ftell(f) == 0);
    window_seconds = 4;
    pthread_t threads[WINDOW_COUNTERS];
    unsigned lanes[WINDOW_COUNTERS];
    for (unsigned i = 0; i < WINDOW_COUNTERS; i++) {
        lanes[i] = i;
        assert(!pthread_create(&threads[i], NULL, events, &lanes[i]));
    }
    while (atomic_load(&ready) < WINDOW_COUNTERS) sched_yield();
    atomic_store_explicit(&window_start, start, memory_order_release);
    for (unsigned i = 0; i < WINDOW_COUNTERS; i++)
        assert(!pthread_join(threads[i], NULL));
    window_report(f, 0xab);
    rewind(f);
    char text[1024] = {0};
    assert(fread(text, 1, sizeof text, f) < sizeof text && feof(f));
    assert(!strcmp(text,
        "window tag=000000ab sec=1 q_tx=6 q_rx=5 r_tx=4 r_rx=3\n"
        "window tag=000000ab sec=2 q_tx=7 q_rx=6 r_tx=5 r_rx=4\n"
        "window tag=000000ab sec=3 q_tx=7 q_rx=6 r_tx=5 r_rx=4\n"
        "window tag=000000ab sec=4 q_tx=1007 q_rx=1007 r_tx=1007 r_rx=1007\n"));
    fclose(f);

    /* Max duration without sleeping an hour. */
    memset(windows, 0, sizeof windows);
    window_seconds = MAX_SECONDS;
    window_add(Q_TX, start + 3600*SECOND - 1, 123);
    window_add(Q_TX, start + 3600*SECOND, 456);
    f = tmpfile();
    assert(f);
    window_report(f, 0xabcdef01);
    rewind(f);
    for (unsigned i = 1; i <= 3600; ++i) assert(fgets(text, sizeof text, f));
    assert(!strcmp(text, "window tag=abcdef01 sec=3600 q_tx=123 q_rx=0 r_tx=0 r_rx=0\n"));
    assert(fgetc(f) == EOF && feof(f));
    fclose(f);
    puts("rate windows OK");
    return 0;
}
