/* SPDX-License-Identifier: GPL-2.0-only
 * Included by Suricata 7.0.3 source-nfq.c, after the stock NFQRecvPkt.
 * The existing callback, packet pool, profile and verdict path stay intact. */
#include "gfw-nfq-ring.h"
#include <linux/netlink.h>

static int GFWNFQPacket(const GFWNFQSlot *s, uint16_t queue)
{
    const struct sockaddr_nl *src = (const struct sockaddr_nl *)&s->sender;
    if (s->sender_len != sizeof(*src) || src->nl_family != AF_NETLINK || src->nl_pid != 0 ||
            (s->flags & (MSG_TRUNC | MSG_CTRUNC)) || s->length > GFW_NFQ_BYTES ||
            s->length < NLMSG_LENGTH(sizeof(struct nfgenmsg))) return 0;
    const struct nlmsghdr *msg = (const struct nlmsghdr *)s->data;
    const struct nfgenmsg *nf = NLMSG_DATA(msg);
    if (msg->nlmsg_len != s->length ||
            msg->nlmsg_type != ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) ||
            ntohs(nf->res_id) != queue) return 0;
    /* A partial payload must not pass as a complete inspected packet. */
    unsigned off = NLMSG_LENGTH(sizeof(*nf));
    uint32_t payload = 0, original = 0;
    int header = 0;
    while (off < s->length) {
        const struct nlattr *a = (const struct nlattr *)(s->data + off);
        if (s->length - off < sizeof(*a) || a->nla_len < sizeof(*a) ||
                a->nla_len > s->length - off) return 0;
        unsigned size = a->nla_len - sizeof(*a);
        switch (a->nla_type & NLA_TYPE_MASK) {
            case NFQA_PACKET_HDR:
                if (header || size < sizeof(struct nfqnl_msg_packet_hdr)) return 0;
                header = 1;
                break;
            case NFQA_PAYLOAD:
                if (!size || payload) return 0;
                payload = size;
                break;
            case NFQA_CAP_LEN:
                if (size != 4) return 0;
                memcpy(&original, a + 1, 4);
                original = ntohl(original);
                break;
        }
        /* Linux appends the final NFQA_PAYLOAD via skb_zerocopy and may
         * omit the last alignment bytes. Earlier attributes are padded. */
        off += a->nla_len == s->length - off ? a->nla_len : NLA_ALIGN(a->nla_len);
    }
    return off == s->length && header && payload && (!original || original == payload);
}

static TmEcode GFWNFQLoop(ThreadVars *tv, NFQThreadVars *ntv, NFQQueueVars *q)
{
    GFWNFQRing *r;
    int e = GFWNFQStart(q->fd, &r);
    if (e) {
        SCLogError("GFW_IPS_SHARED queue=%u start failed: %s", q->queue_num, strerror(e));
        return TM_ECODE_FAILED;
    }
    SCLogNotice("GFW_IPS_SHARED started queue=%u slots=%u batch=%u",
            q->queue_num, GFW_NFQ_SLOTS, GFW_NFQ_BATCH);
    TmThreadsSetFlag(tv, THV_RUNNING);
    int stopped = 0;
    unsigned malformed = 0, failed = 0;
    for (;;) {
        if (suricata_ctl_flags && !stopped) {
            if (GFWNFQStop(r)) FatalError("GFW_IPS_SHARED cannot join NFQ reader");
            stopped = 1; /* drain data already dequeued from the socket */
        }
        GFWNFQSlot *slots;
        int n = GFWNFQNext(r, &slots);
        if (n < 0 || (!n && stopped)) break;
        if (!n) TmThreadsCaptureHandleTimeout(tv, NULL);
        for (int i = 0; i < n; ++i) {
            GFWNFQSlot *s = &slots[i];
            if (!GFWNFQPacket(s, q->queue_num)) {
                ++malformed;
                continue;
            }
            /* workers mode uses PacketSetData. The slot stays pinned
             * throughout detection and the original nfq_set_verdict*. */
            if (nfq_handle_packet(q->h, s->data, (int)s->length) != 0) ++failed;
        }
        if (n) GFWNFQRelease(r, (unsigned)n);
        StatsSyncCountersIfSignalled(tv);
        if (malformed || failed || ntv->gfw_verdict_errors) break;
    }
    if (!stopped && GFWNFQStop(r)) FatalError("GFW_IPS_SHARED cannot join NFQ reader");
    const int ok = !r->error && !malformed && !failed && !ntv->gfw_verdict_errors &&
            r->produced == r->consumed && r->consumed == ntv->gfw_verdicts;
    SCLogNotice("GFW_IPS_SHARED queue=%u received=%" PRIu64 " consumed=%" PRIu64
                " verdicts=%" PRIu64 " batches=%" PRIu64 " high_water=%" PRIu64
                " full_waits=%" PRIu64 " rx_errno=%d malformed=%u callback_errors=%u"
                " verdict_errors=%" PRIu64 " ok=%d", q->queue_num, r->produced, r->consumed,
            ntv->gfw_verdicts, r->batches, r->high, r->waits, r->error, malformed, failed,
            ntv->gfw_verdict_errors, ok);
    if (!ok) {
        SCLogError("GFW_IPS_SHARED fail closed queue=%u, receive error=%d", q->queue_num, r->error);
    }
    GFWNFQFree(r);
    return ok ? TM_ECODE_OK : TM_ECODE_FAILED;
}
