/* Suricata 7.0.3 DPDK release harness. Run via check-batch.sh. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FatalError(...) exit(61)
#define SCLogError(...) ((void)0)
#define SCLogDebug(...) ((void)0)
#define BUG_ON(x) assert(!(x))
#define PKT_IS_PSEUDOPKT(p) false
#define unlikely(x) (x)
#define DPDK_COPY_MODE_TAP 1
#define DPDK_COPY_MODE_IPS 2
#define DPDK_BURST_TX_WAIT_US 1
#define PacketCheckAction(p, a) (p)->drop
#define BURST_SIZE 32

struct rte_mbuf {
    unsigned consumed;
};
typedef struct {
    struct {
        unsigned copy_mode, out_port_id, out_queue_id;
        struct rte_mbuf *mbuf;
    } dpdk_v;
    unsigned drop;
} Packet;
typedef struct {
    uint16_t out_port_id, queue_id;
    struct rte_mbuf *tx_mbufs[BURST_SIZE];
    uint16_t tx_count;
} DPDKThreadVars;
static _Thread_local DPDKThreadVars *gfw_batch;
static unsigned sends, frees, releases, accepted, suricata_ctl_flags;
static unsigned tick, stop, cap, block, frozen;

static int rte_eth_tx_burst(int port, int queue, struct rte_mbuf **pkts, unsigned count)
{
    assert(count >= 1 && count <= BURST_SIZE && (port == 1 || port == 0) &&
            (queue == 1 || queue == 0));
    sends++;
    /* No duplicate, including a retry that resubmits the accepted prefix. */
    for (unsigned i = 0; i < count; ++i)
        assert(pkts[i] && !pkts[i]->consumed);
    unsigned sent = count > cap ? cap : count;
    if (block && sends >= block)
        sent = 0;
    for (unsigned i = 0; i < sent; ++i) {
        pkts[i]->consumed = 1;
        accepted++;
    }
    return sent;
}

static void rte_pktmbuf_free(struct rte_mbuf *p)
{
    assert(p && !p->consumed);
    p->consumed = 2;
    frees++;
}

static void PacketFreeOrRelease(Packet *p)
{
    (void)p;
    releases++;
}

static void rte_delay_us(unsigned d)
{
    if (!frozen)
        tick += d;
    if (sends == stop)
        suricata_ctl_flags = 1;
}

static uint64_t rte_get_tsc_hz(void) { return 1000000; }
static uint64_t rte_get_tsc_cycles(void) { return tick; }

static unsigned sleeps, pauses;
#define nanosleep(delay, remain) do { assert((delay)->tv_nsec == 1000); ++sleeps; } while (0)
#define rte_pause() (++pauses)
#include "gfw-test.inc"

static void check_idle(void)
{
#ifdef GFW_TEST_IDLE
    assert(GFWSharedCPU(NULL, 4) == 0 && GFWSharedCPU("", 5) == 0);
    assert(GFWSharedCPU("4,5,6,7", 4) == 1 && GFWSharedCPU("4,5,6,7", 7) == 1);
    assert(GFWSharedCPU("14,15", 4) == 0 && GFWSharedCPU("1,4,50", 5) == 0);
    assert(GFWSharedCPU("0,6", 6) < 0 && GFWSharedCPU("4,5,", 5) < 0);
    assert(GFWSharedCPU("4-7", 5) < 0 && GFWSharedCPU("4,1024", 4) < 0);
    GFWWorker w = { .spin_cycles = 20 };
    GFWIdle(&w, 1);
    GFWIdle(&w, 1000);
    assert(sleeps == 0 && pauses == 2);
    w.shared = true;
    GFWIdle(&w, 1001);
    GFWIdle(&w, 1020);
    assert(sleeps == 0 && pauses == 4);
    GFWIdle(&w, 1021);
    GFWIdle(&w, 1100);
    assert(sleeps == 2 && pauses == 4);
    w.empty_since = 0; /* A productive RX burst resets the polling window. */
    GFWIdle(&w, 3000);
    assert(sleeps == 2 && pauses == 5);
#else
    assert(sleeps == 0 && pauses == 0);
#endif
}

static void run(unsigned count, unsigned capacity, unsigned block_at, unsigned halt,
        unsigned drop, unsigned expect_sends, unsigned expect_free)
{
    struct rte_mbuf mb[64] = { 0 };
    DPDKThreadVars owner = { .out_port_id = 1, .queue_id = 1 };
    uint64_t *c = gfw_credits;
    if (c)
        gfw_batch = &owner;
    sends = frees = releases = tick = suricata_ctl_flags = accepted = 0;
    cap = capacity;
    block = block_at;
    stop = halt;
    const uint64_t r = c ? c[65] : 0, e = c ? c[97] : 0, a = c ? c[129] : 0;
    const uint64_t tx = c ? c[161] : 0, d = c ? c[193] : 0;
    for (unsigned i = 0; i < count; ++i) {
        Packet p = { { DPDK_COPY_MODE_IPS, 1, 1, &mb[i] }, drop };
        DPDKReleasePacket(&p);
        assert(!gfw_batch || !p.dpdk_v.mbuf);
    }
    if (count < BURST_SIZE && gfw_batch)
        assert(!sends);
    gfw_batch = NULL;
    GFWFlushTx(&owner);
    assert(releases == count && sends == expect_sends && frees == expect_free &&
            accepted == count - expect_free && owner.tx_count == 0);
    for (unsigned i = 0; i < count; ++i)
        assert(mb[i].consumed == (i < accepted ? 1 : 2));
    if (c) {
        assert(c[65] == r + (drop ? 0 : sends - (count + 31) / 32));
        assert(c[97] == e + (drop ? 0 : frees));
        assert(c[129] == a + accepted && c[161] == tx + sends);
        assert(c[193] == d + (drop ? count : 0));
        for (int i = 0; i < 224; ++i) {
            if (i != 65 && i != 97 && i != 129 && i != 161 && i != 193)
                assert(c[i] == 0);
        }
    }
}

static void *other(void *v)
{
    assert(gfw_batch == NULL);
    Packet p = { { DPDK_COPY_MODE_IPS, 1, 1, v }, 0 };
    DPDKReleasePacket(&p);
    return NULL;
}

int main(void)
{
    check_idle();
    GFWOpenCredits();
    if (!gfw_credits) {
        run(32, 32, 0, 0, 0, 32, 0);
        return 0;
    }
    assert(__atomic_load_n(gfw_credits + 224, __ATOMIC_ACQUIRE) == 2);
    run(1, 1, 0, 0, 0, 1, 0);
    run(32, 32, 0, 0, 0, 1, 0);
    run(33, 32, 0, 0, 0, 2, 0);
    run(32, 3, 0, 0, 0, 11, 0);
    run(9, 2, 2, 4, 0, 4, 7);       /* Stop with an unaccepted tail. */
    run(32, 0, 0, 0, 0, 6264, 32);  /* 50 ms deadline. */
    run(32, 1, 0, 0, 1, 0, 32);     /* Policy drops are not TX failures. */
    frozen = 1;
    run(17, 4, 3, 0, 0, 8193, 9);   /* Retry cap even if the TSC stalls. */

    DPDKThreadVars owner = { .out_port_id = 1, .queue_id = 1 };
    gfw_batch = &owner;
    cap = 3;
    block = 0;
    /* A policy drop in the middle must not create a hole in the TX array. */
    struct rte_mbuf mixed[8] = { 0 };
    const uint64_t before_tx = gfw_credits[129], before_calls = gfw_credits[161];
    const uint64_t before_drop = gfw_credits[193];
    for (unsigned i = 0; i < 8; ++i) {
        Packet p = { { DPDK_COPY_MODE_IPS, 1, 1, &mixed[i] }, i == 2 };
        DPDKReleasePacket(&p);
    }
    assert(owner.tx_count == 7 && mixed[2].consumed == 2);
    for (unsigned i = 0; i < 7; ++i)
        assert(owner.tx_mbufs[i] == &mixed[i + (i >= 2)]);
    GFWFlushTx(&owner);
    assert(gfw_credits[129] == before_tx + 7 && gfw_credits[161] == before_calls + 3);
    assert(gfw_credits[193] == before_drop + 1);
    for (unsigned i = 0; i < 8; ++i)
        assert(mixed[i].consumed == (i == 2 ? 2 : 1));

    cap = 32;
    struct rte_mbuf m[3] = { 0 };
    Packet p1 = { { DPDK_COPY_MODE_IPS, 0, 1, &m[0] }, 0 };
    Packet p2 = { { DPDK_COPY_MODE_IPS, 1, 0, &m[1] }, 0 };
    DPDKReleasePacket(&p1);
    DPDKReleasePacket(&p2);
    assert(m[0].consumed && m[1].consumed && !owner.tx_count);
    assert(gfw_credits[128 + 17] == 1 && gfw_credits[128] == 1);
    pthread_t tid;
    assert(!pthread_create(&tid, NULL, other, &m[2]));
    assert(!pthread_join(tid, NULL));
    assert(m[2].consumed && !owner.tx_count);
    gfw_batch = NULL;
    return 0;
}
