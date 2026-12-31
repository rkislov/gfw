/* SPDX-License-Identifier: GPL-2.0-only
 * Linux: cc -std=gnu11 -O2 -Wall -Wextra -Werror -pthread test.c -o test && ./test
 * No privileges, installed Suricata, Netfilter queues or external traffic. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <inttypes.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Restrict stubs to Suricata's API. The ring, parser and syscalls are real. */
typedef struct { int ready; } ThreadVars;
typedef struct { uint64_t gfw_verdicts, gfw_verdict_errors; } NFQThreadVars;
typedef struct { int fd; unsigned queue_num; void *h; } NFQQueueVars;
typedef enum { TM_ECODE_OK, TM_ECODE_FAILED } TmEcode;
static int suricata_ctl_flags;
#define TmThreadsSetFlag(tv, flag) ((tv)->ready = 1)
#define StatsSyncCountersIfSignalled(tv) ((void)(tv))
#define TmThreadsCaptureHandleTimeout(tv, q) ((void)(tv))
#define FatalError(...) abort()
#define SCLogError(...) fprintf(stderr, __VA_ARGS__)
#define SCLogNotice(...) do { printf(__VA_ARGS__); puts(""); } while (0)
static int nfq_handle_packet(void *h, char *data, int len)
{
    (void)h; (void)data; (void)len;
    abort(); /* an AF_UNIX peer must never reach the verdict callback */
}
#include "gfw-nfq-worker.h"

static void check_packet(void)
{
    GFWNFQSlot s = {0};
    struct sockaddr_nl *src = (struct sockaddr_nl *)&s.sender;
    s.sender_len = sizeof(*src);
    src->nl_family = AF_NETLINK;
    struct nlmsghdr *msg = (struct nlmsghdr *)s.data;
    msg->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
    struct nfgenmsg *nf = NLMSG_DATA(msg);
    nf->res_id = htons(44000);
    unsigned off = NLMSG_LENGTH(sizeof(*nf));
    struct nlattr *a = (struct nlattr *)(s.data + off);
    a->nla_len = sizeof(*a) + sizeof(struct nfqnl_msg_packet_hdr);
    a->nla_type = NFQA_PACKET_HDR;
    off += NLA_ALIGN(a->nla_len);
    a = (struct nlattr *)(s.data + off);
    a->nla_type = NFQA_CAP_LEN;
    a->nla_len = sizeof(*a) + 4;
    uint32_t cap = htonl(29);
    memcpy(a+1, &cap, 4);
    off += NLA_ALIGN(a->nla_len);
    a = (struct nlattr *)(s.data + off);
    a->nla_type = NFQA_PAYLOAD;
    a->nla_len = sizeof(*a) + 29;
    s.length = msg->nlmsg_len = off + a->nla_len;
    assert(GFWNFQPacket(&s, 44000)); /* unpadded payload and packet ID zero */
    assert(!GFWNFQPacket(&s, 44001));
    s.length = msg->nlmsg_len = off + NLA_ALIGN(a->nla_len);
    assert(GFWNFQPacket(&s, 44000));
    src->nl_pid = 4;
    assert(!GFWNFQPacket(&s, 44000));
    src->nl_pid = 0;
    s.flags = MSG_TRUNC;
    assert(!GFWNFQPacket(&s, 44000));
    s.flags = 0;
    --a->nla_len;
    assert(!GFWNFQPacket(&s, 44000));
    a->nla_len = 0;
    assert(!GFWNFQPacket(&s, 44000));
}

enum { packets = 65537 };
static void *send_packets(void *arg)
{
    int fd = *(int *)arg;
    for (uint64_t i = 0; i < packets; ++i) {
        uint64_t pair[2] = {i, ~i};
        assert(send(fd, pair, sizeof(pair), 0) == sizeof(pair));
    }
    return NULL;
}

static void wait_full(GFWNFQRing *r)
{
    for (;;) {
        pthread_mutex_lock(&r->lock);
        int full = r->waits != 0;
        pthread_mutex_unlock(&r->lock);
        if (full) return;
        usleep(1000);
    }
}

int main(void)
{
    alarm(30);
    check_packet();
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, fd) == 0);
    GFWNFQRing *r;
    assert(GFWNFQStart(-1, &r) == EBADF && !r);
    assert(!GFWNFQStart(fd[0], &r));
    pthread_t writer;
    assert(!pthread_create(&writer, NULL, send_packets, &fd[1]));
    wait_full(r);
    GFWNFQSlot *s;
    for (uint64_t expected = 0; expected < packets;) {
        int n = GFWNFQNext(r, &s);
        assert(n > 0 && n <= (int)GFW_NFQ_BATCH);
        for (int i = 0; i < n; ++i, ++expected) {
            uint64_t pair[2];
            assert(s[i].length == sizeof(pair) && !s[i].flags);
            memcpy(pair, s[i].data, sizeof(pair));
            assert(pair[0] == expected && pair[1] == ~expected);
        }
        GFWNFQRelease(r, n);
    }
    assert(!pthread_join(writer, NULL));
    assert(!GFWNFQStop(r));
    assert(!r->error && r->produced == packets && r->consumed == packets);
    assert(r->high == GFW_NFQ_SLOTS && r->batches < packets);
    printf("FIFO: %" PRIu64 " datagrams, %" PRIu64 " batches, high=%" PRIu64
           ", waits=%" PRIu64 "\n", r->consumed, r->batches, r->high, r->waits);
    GFWNFQFree(r);

    /* Stop with a full ring. No wakeups lost, no overwrite or abandonment. */
    assert(!GFWNFQStart(fd[0], &r));
    for (unsigned i = 0; i < GFW_NFQ_SLOTS; ++i)
        assert(send(fd[1], &i, sizeof(i), 0) == sizeof(i));
    wait_full(r);
    assert(!GFWNFQStop(r));
    int n;
    while ((n = GFWNFQNext(r, &s)) > 0) GFWNFQRelease(r, n);
    assert(!n && r->consumed == GFW_NFQ_SLOTS);
    GFWNFQFree(r);

    char big[GFW_NFQ_BYTES + 1] = {0};
    assert(!GFWNFQStart(fd[0], &r));
    assert(send(fd[1], big, sizeof(big), 0) == sizeof(big));
    assert(GFWNFQNext(r, &s) == 1 && (s->flags & MSG_TRUNC));
    GFWNFQRelease(r, 1);
    assert(!GFWNFQStop(r));
    GFWNFQFree(r);

    ThreadVars tv = {0};
    NFQThreadVars ntv = {0};
    NFQQueueVars q = {.fd = fd[0], .queue_num = 44000};
    assert(send(fd[1], "x", 1, 0) == 1);
    assert(GFWNFQLoop(&tv, &ntv, &q) == TM_ECODE_FAILED);
    assert(tv.ready && !ntv.gfw_verdicts);
    close(fd[0]);
    close(fd[1]);
    puts("PASS (one deliberate invalid-sender failure)");
    return 0;
}
