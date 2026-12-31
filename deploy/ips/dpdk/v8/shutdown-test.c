/* Exercise the 8.x worker shutdown and main-thread close paths without DPDK. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define HAVE_DPDK 1
#define RUNMODE_DPDK 1
#define SCRunmodeGet() RUNMODE_DPDK
#define SCLogPerf(...) ((void)0)
#define SCLogError(...) assert(false)
#define SCLogDebug(...) ((void)0)
#define SCLogNotice(...) ((void)0)
#define FatalError(...) exit(61)
#define DPDK_COPY_MODE_TAP 1
#define DPDK_COPY_MODE_IPS 2
#define SC_ATOMIC_ADD(a, b) ((a) += (b))
#define SC_ATOMIC_SET(a, b) ((a) = (b))
#define SC_ATOMIC_GET(a) (a)
#define rte_delay_us(us) assert(false)

typedef struct {
    const char *dev;
} LiveDevice;
typedef struct {
    int worker_checked_in, worker_cnt;
} DPDKWorkerSync;
typedef struct {
    LiveDevice *livedev;
    DPDKWorkerSync *workers_sync;
    unsigned copy_mode, queue_id;
    uint16_t port_id, out_port_id;
} DPDKThreadVars;
static unsigned dumps, xstats[2], stops[2], closes[2];
static uint64_t page[512], *gfw_credits = page;
static int rte_eth_dev_get_port_by_name(const char *dev, uint16_t *port)
{
    *port = (uint16_t)(dev[0] - '0');
    assert(*port < 2);
    return 0;
}
static void DPDKDumpCounters(DPDKThreadVars *p)
{
    assert(p->port_id < 2);
    dumps++;
}
static void PrintDPDKPortXstats(uint16_t port, const char *dev)
{
    assert(dev[0] - '0' == port);
    xstats[port]++;
}
static int rte_eth_dev_stop(uint16_t port)
{
    assert(dumps == 4 && !closes[port] && !stops[port]);
    stops[port]++;
    return getenv("TEST_FAIL_STOP") ? -1 : 0;
}
static int rte_eth_dev_close(uint16_t port)
{
    assert(dumps == 4 && stops[port] == 1 && !closes[port]);
    closes[port]++;
    return getenv("TEST_FAIL_CLOSE") ? -1 : 0;
}
#include "gfw-stop.inc"

int main(void)
{
    LiveDevice dev[] = { { "0" }, { "1" } };
    assert(getenv("GFW_IPS_CREDITS"));
    for (unsigned q = 0; q < 2; q++) {
        for (unsigned i = 0; i < 2; i++) {
            DPDKThreadVars worker = {
                .livedev = &dev[i], .copy_mode = DPDK_COPY_MODE_IPS,
                .queue_id = q, .port_id = i, .out_port_id = i ^ 1
            };
            HandleShutdown(&worker);
            assert(!stops[i] && !closes[i]);
        }
    }
    for (unsigned i = 0; i < 2; i++) {
        assert(xstats[i] == 1);
        DPDKCloseDevice(&dev[i]);
        assert(stops[i] == 1 && closes[i] == 1);
    }
    return 0;
}
