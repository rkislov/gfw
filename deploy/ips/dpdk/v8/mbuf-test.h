/* Mock Suricata 8.x helpers, included immediately before DPDKReleasePacket. */
#define PKT_STREAM_MODIFIED 1
#define PKT_ZERO_COPY 2
static struct rte_mbuf *shared;
static unsigned written;
static bool DPDKMbufIsPrivate(struct rte_mbuf *mbuf)
{
    return mbuf != shared;
}
static void DPDKMbufSharedDrop(Packet *p)
{
    rte_pktmbuf_free(p->dpdk_v.mbuf);
    p->dpdk_v.mbuf = NULL;
}
static void DPDKMbufWriteBack(Packet *p)
{
    assert(p->dpdk_v.mbuf && p->dpdk_v.mbuf != shared);
    written++;
}
