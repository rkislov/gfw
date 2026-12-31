/* SPDX-License-Identifier: GPL-2.0-only
 * Linux NFQUEUE receive transport. One reader and one Suricata worker per
 * socket. Only the worker calls libnetfilter_queue or runs detection. */
#ifndef GFW_NFQ_RING_H
#define GFW_NFQ_RING_H
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>

#define GFW_NFQ_SLOTS 128u
#define GFW_NFQ_BATCH 32u
#define GFW_NFQ_BYTES 70000u /* same as Suricata 7 T_DATA_SIZE */

typedef struct {
    uint32_t length;
    int flags;
    struct sockaddr_storage sender;
    socklen_t sender_len;
    uint32_t align;
    char data[GFW_NFQ_BYTES];
} GFWNFQSlot;

typedef struct {
    int fd;
    pthread_t reader;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int stop, error;
    uint64_t produced, consumed, batches, waits, high;
    GFWNFQSlot slots[GFW_NFQ_SLOTS];
} GFWNFQRing;

/* The producer reserves only free slots. The worker keeps ownership until
 * the last synchronous packet callback in the batch has returned. Neither
 * the syscall nor any packet processing runs under the publication lock. */
static void *GFWNFQReceive(void *arg)
{
    GFWNFQRing *r = arg;
    struct mmsghdr msg[GFW_NFQ_BATCH] = {0};
    struct iovec vec[GFW_NFQ_BATCH];
    pthread_setname_np(pthread_self(), "gfw-nfq-rx");
    pthread_mutex_lock(&r->lock);
    while (!r->stop) {
        uint64_t used = r->produced - r->consumed;
        if (used == GFW_NFQ_SLOTS) {
            ++r->waits;
            pthread_cond_wait(&r->changed, &r->lock);
            continue;
        }
        unsigned off = r->produced % GFW_NFQ_SLOTS;
        unsigned n = GFW_NFQ_SLOTS - used;
        if (n > GFW_NFQ_BATCH) n = GFW_NFQ_BATCH;
        if (n > GFW_NFQ_SLOTS - off) n = GFW_NFQ_SLOTS - off;
        pthread_mutex_unlock(&r->lock);
        for (unsigned i = 0; i < n; ++i) {
            GFWNFQSlot *s = &r->slots[off+i];
            vec[i] = (struct iovec){s->data, sizeof(s->data)};
            msg[i].msg_hdr.msg_iov = &vec[i];
            msg[i].msg_hdr.msg_iovlen = 1;
            msg[i].msg_hdr.msg_name = &s->sender;
            msg[i].msg_hdr.msg_namelen = sizeof(s->sender);
            msg[i].msg_hdr.msg_flags = 0;
        }
        /* Wait for only the first packet, then drain up to n. SO_RCVTIMEO
         * bounds shutdown even on an idle socket (no recvmmsg timeout). */
        int got = recvmmsg(r->fd, msg, n, MSG_WAITFORONE, NULL);
        int saved = errno;
        for (int i = 0; i < got; ++i) {
            GFWNFQSlot *s = &r->slots[off+i];
            s->length = msg[i].msg_len;
            s->flags = msg[i].msg_hdr.msg_flags;
            s->sender_len = msg[i].msg_hdr.msg_namelen;
        }
        pthread_mutex_lock(&r->lock);
        if (got <= 0) {
            if (got < 0 && (saved == EAGAIN || saved == EWOULDBLOCK || saved == EINTR))
                continue;
            r->error = got ? saved : EIO;
            pthread_cond_signal(&r->changed);
            break;
        }
        /* Publish even if a concurrent stop arrived during recvmmsg. */
        if (r->produced == r->consumed) pthread_cond_signal(&r->changed);
        r->produced += (unsigned)got;
        ++r->batches;
        used = r->produced - r->consumed;
        if (used > r->high) r->high = used;
    }
    pthread_mutex_unlock(&r->lock);
    return NULL;
}

static int GFWNFQStart(int fd, GFWNFQRing **out)
{
    *out = NULL;
    GFWNFQRing *r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (r == MAP_FAILED) return errno;
    r->fd = fd;
    struct timeval timeout = { .tv_usec = 50000 };
    pthread_condattr_t attr;
    int e = pthread_mutex_init(&r->lock, NULL);
    if (e) goto unmap;
    e = pthread_condattr_init(&attr);
    if (e) goto destroy_lock;
    e = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (!e) e = pthread_cond_init(&r->changed, &attr);
    pthread_condattr_destroy(&attr);
    if (e) goto destroy_lock;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
        e = errno;
    else
        e = pthread_create(&r->reader, NULL, GFWNFQReceive, r);
    if (!e) {
        *out = r;
        return 0;
    }
    pthread_cond_destroy(&r->changed);
destroy_lock:
    pthread_mutex_destroy(&r->lock);
unmap:
    munmap(r, sizeof(*r));
    return e;
}

/* Return a contiguous readable span, zero for idle/fully drained on stop,
 * or a negative errno after every complete received batch has been seen. */
static int GFWNFQNext(GFWNFQRing *r, GFWNFQSlot **slots)
{
    pthread_mutex_lock(&r->lock);
    if (r->produced == r->consumed && !r->error && !r->stop) {
        struct timespec deadline;
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        ++deadline.tv_sec;
        int e = pthread_cond_timedwait(&r->changed, &r->lock, &deadline);
        if (e && e != ETIMEDOUT) r->error = e;
    }
    unsigned off = r->consumed % GFW_NFQ_SLOTS;
    unsigned n = r->produced - r->consumed;
    if (n > GFW_NFQ_BATCH) n = GFW_NFQ_BATCH;
    if (n > GFW_NFQ_SLOTS - off) n = GFW_NFQ_SLOTS - off;
    *slots = &r->slots[off];
    int result = n ? (int)n : -r->error;
    pthread_mutex_unlock(&r->lock);
    return result;
}

static void GFWNFQRelease(GFWNFQRing *r, unsigned n)
{
    pthread_mutex_lock(&r->lock);
    if (r->produced - r->consumed == GFW_NFQ_SLOTS) pthread_cond_signal(&r->changed);
    r->consumed += n;
    pthread_mutex_unlock(&r->lock);
}

/* Stop the only socket reader before draining and destroying the NFQ handle. */
static int GFWNFQStop(GFWNFQRing *r)
{
    pthread_mutex_lock(&r->lock);
    r->stop = 1;
    pthread_cond_signal(&r->changed);
    pthread_mutex_unlock(&r->lock);
    return pthread_join(r->reader, NULL);
}

static void GFWNFQFree(GFWNFQRing *r)
{
    pthread_cond_destroy(&r->changed);
    pthread_mutex_destroy(&r->lock);
    munmap(r, sizeof(*r));
}
#endif
