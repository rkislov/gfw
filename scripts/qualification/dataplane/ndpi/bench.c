/*
 * cc -O3 -std=c11 -Wall -Wextra -Werror bench.c -ldl -o /tmp/gfw-ndpi-bench
 * /tmp/gfw-ndpi-bench [query_reply_pairs [source_ports]]
 * /tmp/gfw-ndpi-bench --capacity
 * Synthetic IP buffers only. No sockets, captures, external DNS or verdicts.
 */
#define _POSIX_C_SOURCE 200809L
#include "gfw_ndpi.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

static void be16(uint8_t *p, uint16_t x)
{
    p[0] = (uint8_t)(x >> 8);
    p[1] = (uint8_t)x;
}

static size_t dns_packet(uint8_t packet[96], int reply)
{
    static const uint8_t client[4] = {192, 0, 2, 10};
    static const uint8_t server[4] = {198, 51, 100, 53};
    static const uint8_t question[] = {
        3,'w','w','w',7,'e','x','a','m','p','l','e',4,'t','e','s','t',0,
        0,1,0,1
    };
    static const uint8_t answer[] = {
        0xc0,12,0,1,0,1,0,0,0,60,0,4,203,0,113,7
    };
    size_t len = 40 + sizeof(question) + (reply ? sizeof(answer) : 0);
    memset(packet, 0, 96);
    packet[0] = 0x45;
    be16(packet + 2, (uint16_t)len);
    packet[8] = 64;
    packet[9] = 17;
    memcpy(packet + 12, reply ? server : client, 4);
    memcpy(packet + 16, reply ? client : server, 4);
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) sum += gfw_ndpi_be16(packet + i);
    while (sum >> 16) sum = (sum & 65535u) + (sum >> 16);
    be16(packet + 10, (uint16_t)~sum);
    be16(packet + 20, reply ? 53 : 53000);
    be16(packet + 22, reply ? 53000 : 53);
    be16(packet + 24, (uint16_t)(len - 20));
    /* IPv4 UDP checksum intentionally absent. */
    be16(packet + 28, 1);
    be16(packet + 30, reply ? 0x8180 : 0x0100);
    be16(packet + 32, 1);
    be16(packet + 34, (uint16_t)reply);
    memcpy(packet + 40, question, sizeof(question));
    if (reply) memcpy(packet + 40 + sizeof(question), answer, sizeof(answer));
    return len;
}

static uint64_t nanos(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static uint32_t count(const char *arg, uint32_t maximum)
{
    char *end;
    unsigned long n = strtoul(arg, &end, 10);
    return *end || !n || n > maximum ? 0 : (uint32_t)n;
}

/* All timestamps deliberately coincide. A reply refreshes the oldest
 * flow, so port 53001 must be the one evicted by the extra query. */
static int capacity_test(gfw_ndpi_ctx *ctx, uint8_t *q, size_t qlen,
                         uint8_t *r, size_t rlen)
{
    gfw_ndpi_result result;
    for (uint32_t i = 0; i < ctx->capacity; ++i) {
        be16(q + 20, (uint16_t)(53000 + i));
        if (gfw_ndpi_classify(ctx, q, qlen, 1002, &result) != 1 ||
            ctx->active != i + 1 || ctx->evictions || ctx->expired) return 1;
    }
    if (gfw_ndpi_classify(ctx, r, rlen, 1002, &result) != 1 ||
        ctx->evictions || ctx->expired) return 1;
    be16(q + 20, (uint16_t)(53000 + ctx->capacity));
    if (gfw_ndpi_classify(ctx, q, qlen, 1002, &result) != 1 ||
        ctx->evictions != 1 || ctx->active != ctx->capacity) return 1;
    /* Each surviving key must still match in the reverse direction. */
    for (uint32_t i = 0; i <= ctx->capacity; ++i) {
        if (i == 1) continue;
        be16(r + 22, (uint16_t)(53000 + i));
        if (gfw_ndpi_classify(ctx, r, rlen, 1002, &result) != 1 ||
            ctx->evictions != 1 || ctx->expired) return 1;
    }
    be16(q + 20, 53001);
    if (gfw_ndpi_classify(ctx, q, qlen, 1002, &result) != 1 ||
        ctx->evictions != 2 || ctx->expired || ctx->active != ctx->capacity) return 1;
    printf("PASS capacity=%" PRIu32 " evictions_at_capacity=0 first_victim=53001\n",
           ctx->capacity);
    return 0;
}

int main(int argc, char **argv)
{
    int boundary = argc == 2 && !strcmp(argv[1], "--capacity");
    uint32_t pairs = argc > 1 && !boundary ? count(argv[1], 10000000) : 100000;
    uint32_t ports = argc > 2 ? count(argv[2], GFW_NDPI_CAPACITY) : 1;
    if (argc > 3 || !pairs || !ports) {
        fprintf(stderr, "usage: %s [--capacity | pairs:1..10000000 [ports:1..8192]]\n", argv[0]);
        return 2;
    }
    gfw_ndpi_ctx ctx = {0};
    const char *err = gfw_ndpi_init(&ctx, GFW_NDPI_CAPACITY);
    if (err) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }

    int rc = 1;
    uint8_t q[96], r[96];
    size_t qlen = dns_packet(q, 0), rlen = dns_packet(r, 1);
    gfw_ndpi_result a, b;
    if (gfw_ndpi_classify(&ctx, q, qlen - 1, 1, &a) != 0 || ctx.active) {
        fprintf(stderr, "truncated input entered the flow table\n");
        goto done;
    }
    if (gfw_ndpi_classify(&ctx, q, qlen, 1000, &a) != 1 ||
        gfw_ndpi_classify(&ctx, r, rlen, 1001, &b) != 1 ||
        ctx.active != 1 || ctx.evictions || ctx.expired) {
        fprintf(stderr, "expected one bidirectional flow\n");
        goto done;
    }
    uint16_t dns = !strcmp(gfw_ndpi_name(&ctx, a.app), "DNS") ? a.app : a.master;
    if (!dns || strcmp(gfw_ndpi_name(&ctx, dns), "DNS") ||
        (b.master != dns && b.app != dns)) {
        fprintf(stderr, "nDPI failed DNS classification, query=%u/%u reply=%u/%u\n",
                a.master, a.app, b.master, b.app);
        goto done;
    }
    if (boundary) {
        rc = capacity_test(&ctx, q, qlen, r, rlen);
        if (rc) fprintf(stderr, "capacity or LRU invariant violated\n");
        goto done;
    }
    uint64_t start = nanos();
    for (uint32_t i = 0; i < pairs; ++i) {
        uint16_t port = (uint16_t)(53000 + i % ports);
        be16(q + 20, port);
        be16(r + 22, port);
        be16(q + 28, (uint16_t)(i + 2));
        be16(r + 28, (uint16_t)(i + 2));
        uint64_t ms = 1002 + i / 1024;
        if (gfw_ndpi_classify(&ctx, q, qlen, ms, &a) != 1 ||
            gfw_ndpi_classify(&ctx, r, rlen, ms, &b) != 1 ||
            (a.master != dns && a.app != dns) || (b.master != dns && b.app != dns)) {
            fprintf(stderr, "classification mismatch at pair %" PRIu32 "\n", i);
            goto done;
        }
    }
    uint64_t end = nanos();
    if (!start || end <= start || ctx.active != (pairs < ports ? pairs : ports) ||
        ctx.evictions || ctx.expired) {
        fprintf(stderr, "invalid clock or flow accounting\n");
        goto done;
    }
    double packets = 2.0 * pairs;
    printf("PASS api=%u flow_bytes=%" PRIu32 " DNS=%u query=%u/%u reply=%u/%u "
           "pairs=%" PRIu32 " ports=%" PRIu32 " active=%" PRIu32
           " evictions=%" PRIu64 " ns/packet=%.1f packets/s=%.0f\n",
           ctx.api_version(), ctx.size, dns, a.master, a.app, b.master, b.app,
           pairs, ports, ctx.active, ctx.evictions,
           (double)(end - start) / packets, packets * 1e9 / (double)(end - start));
    rc = 0;
done:
    gfw_ndpi_close(&ctx);
    return rc;
}
