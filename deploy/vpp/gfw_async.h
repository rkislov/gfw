#ifndef GFW_ASYNC_H
#define GFW_ASYNC_H
#include <pthread.h>
#include <poll.h>
#include <sys/eventfd.h>

// One producer per VPP thread. Only the sender thread touches the socket,
// mapping and serial. No VPP buffers or pointers survive the output node.
#define GFW_BACKLOG 32768u
#define GFW_READ(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define GFW_WRITE(x,v) __atomic_store_n(&(x),(v),__ATOMIC_RELEASE)
typedef struct {
  u64 head, lost;
  u8 scratch[256*256];
  u64 tail, acked, uncertain, errors, peak;
  u32 waiting, stopping;
  int notify;
  unsigned worker, capacity;
  u64 high_water;
  u64 batches;
  pthread_t sender;
  u8 data[];
} gfw_async_lane;
static gfw_async_lane *async_lanes[33];
static int async_enabled;

static void
async_notify (gfw_async_lane *q)
{
  u64 tick=1;
  ssize_t n;
  do n=write(q->notify,&tick,sizeof tick); while(n<0 && errno==EINTR);
  // A full eventfd already has a pending wakeup. Poll also has a timeout.
}

// A lane has a single producer. The sender only reads slots below the
// published head and releases them after copying to its own mapping.
// Reserve the whole vector before decoding it. If ARP or malformed packets
// shrink it, only the populated prefix will become visible.
static inline u8 *
async_reserve (gfw_async_lane *q, unsigned count)
{
  u64 head=GFW_READ(q->head);
  unsigned off=head & (q->capacity-1);
  if (count<=q->capacity-off && head-GFW_READ(q->tail)+count<=q->capacity)
    return q->data+off*GFW_WIDTH;
  return q->scratch;
}

static inline void
async_publish (gfw_async_lane *q, const u8 *rows, unsigned count)
{
  u64 head=GFW_READ(q->head);
  u64 queued=head-GFW_READ(q->tail)+count;
  if (queued>q->capacity) {
    __atomic_fetch_add(&q->lost,count,__ATOMIC_RELAXED);
    return;
  }
  if (queued>GFW_READ(q->high_water)) GFW_WRITE(q->high_water,queued);
  if (rows==q->scratch) {
    unsigned off=head & (q->capacity-1), first=clib_min(count,q->capacity-off);
    clib_memcpy(q->data+off*GFW_WIDTH,rows,first*GFW_WIDTH);
    if (first<count)
      clib_memcpy(q->data,rows+first*GFW_WIDTH,(count-first)*GFW_WIDTH);
  }
  __atomic_store_n(&q->head,head+count,__ATOMIC_SEQ_CST);
  if (__atomic_load_n(&q->waiting,__ATOMIC_SEQ_CST) &&
      __atomic_exchange_n(&q->waiting,0,__ATOMIC_SEQ_CST)) async_notify(q);
}

#ifndef GFW_VPP_WAL
static void *
async_sender (void *arg)
{
  gfw_async_lane *q=arg;
  unsigned used=0, pending[4]={0};
  u32 first=1;
  u64 inflight=0;
  while (!GFW_READ(q->stopping)) {
    if (GFW_READ(q->tail)!=GFW_READ(q->head) && fd<0) {
      if (!connect_ring(q->worker)) goto fault;
      first=1;
    }
    while (used<4 && serial<UINT32_MAX && fd>=0) {
      u64 tail=GFW_READ(q->tail);
      unsigned avail=GFW_READ(q->head)-tail;
      if (!avail) break;
      unsigned off=tail & (q->capacity-1), slot=serial%4;
      unsigned n=clib_min(avail,256u), a=clib_min(n,q->capacity-off);
      u8 *dest=ring+slot*GFW_SLOT;
      clib_memcpy(dest,q->data+off*GFW_WIDTH,a*GFW_WIDTH);
      if (a<n) clib_memcpy(dest+a*GFW_WIDTH,q->data,(n-a)*GFW_WIDTH);
      u32 desc[2]={clib_host_to_net_u32(serial+1),clib_host_to_net_u32(n*GFW_WIDTH)};
      if (send(fd,desc,sizeof desc,MSG_NOSIGNAL)!=sizeof desc) goto fault;
      __atomic_fetch_add(&q->batches,1,__ATOMIC_RELAXED);
      serial++;
      pending[slot]=n;
      inflight+=n;
      used++;
      if (used>GFW_READ(q->peak)) GFW_WRITE(q->peak,used);
      GFW_WRITE(q->tail,tail+n);
    }
    if (!used && serial==UINT32_MAX) {close_ring();continue;}
    int room=used<4 && serial<UINT32_MAX;
    struct pollfd fds[2]={{q->notify,POLLIN,0},{used?fd:-1,POLLIN,0}};
    if (room) {
      __atomic_store_n(&q->waiting,1,__ATOMIC_SEQ_CST);
      if (__atomic_load_n(&q->head,__ATOMIC_SEQ_CST)!=GFW_READ(q->tail)) {
        GFW_WRITE(q->waiting,0);
        continue;
      }
    }
    int rc=poll(fds,2,used?8000:100);
    GFW_WRITE(q->waiting,0);
    if (rc<0 && errno==EINTR) continue;
    if (rc<0 || (!rc && used)) goto fault;
    if (fds[0].revents&POLLIN) {
      u64 tick;
      if (read(q->notify,&tick,sizeof tick)<0 && errno!=EAGAIN && errno!=EINTR) goto fault;
    }
    if (fds[1].revents) {
      do {
        u32 ack[2];
        ssize_t got=recv(fd,ack,sizeof ack,MSG_TRUNC|MSG_DONTWAIT);
        if (got<0 && (errno==EAGAIN || errno==EINTR)) break;
        unsigned n=pending[(first-1)%4];
        if (got!=sizeof ack || ack[0]!=clib_host_to_net_u32(first) ||
            ack[1]!=clib_host_to_net_u32(n*GFW_WIDTH)) goto fault;
        __atomic_fetch_add(&q->acked,n,__ATOMIC_RELEASE);
        inflight-=n;
        used--;
        first++;
      } while (used);
    }
    continue;
fault:
    // The collector may already own the sent records. Never resend them
    // under new IDs. Rows still in the local FIFO are safe to retry.
    __atomic_fetch_add(&q->uncertain,inflight,__ATOMIC_RELAXED);
    __atomic_fetch_add(&q->errors,1,__ATOMIC_RELAXED);
    inflight=0; used=0;
    close_ring();
    const struct timespec delay={.tv_nsec=10000000};
    nanosleep(&delay,NULL);
  }
  close_ring();
  return NULL;
}

static int
async_start (unsigned workers, unsigned backlog)
{
  if (async_enabled || !workers || workers>=33) return 0;
  if (backlog<GFW_BACKLOG || backlog>524288u || (backlog & (backlog-1))) return 0;
  // Bound the combined data allocation to 512 MiB, including the main lane.
  if ((u64)workers*backlog+GFW_BACKLOG > (512u<<20)/GFW_WIDTH) return 0;
  unsigned i=0;
  for (;i<=workers;i++) {
    unsigned capacity=i ? backlog : GFW_BACKLOG;
    gfw_async_lane *q=calloc(1,sizeof *q+capacity*GFW_WIDTH);
    if (!q) break;
    q->worker=i;
    q->capacity=capacity;
    q->notify=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if (q->notify<0 || pthread_create(&q->sender,NULL,async_sender,q)) {
      if (q->notify>=0) close(q->notify);
      free(q);break;
    }
    async_lanes[i]=q;
  }
  if (i>workers) {
    async_enabled=1;
    return 1;
  }
  while (i) {
    gfw_async_lane *q=async_lanes[--i];
    GFW_WRITE(q->stopping,1);
    async_notify(q);
    pthread_join(q->sender,NULL);
    close(q->notify);free(q);async_lanes[i]=NULL;
  }
  return 0;
}
#endif
#endif
