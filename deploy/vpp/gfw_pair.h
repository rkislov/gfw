#ifndef GFW_PAIR_H
#define GFW_PAIR_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// One unicast TX producer, one VPP consumer. The storage covers the
// complete buffer pool. Only buffer indices cross the CPU boundary.
typedef struct {
  uint32_t *ids;
  uint32_t size;
  uint64_t head __attribute__((aligned(64)));
  uint64_t tail __attribute__((aligned(64)));
} gfw_tx_ring;

static inline int
gfw_tx_push(gfw_tx_ring *q, const uint32_t *ids, uint32_t n)
{
  uint64_t h=__atomic_load_n(&q->head,__ATOMIC_RELAXED);
  uint64_t t=__atomic_load_n(&q->tail,__ATOMIC_ACQUIRE);
  if (!n || n>q->size || h-t>q->size-n) return 0;
  uint32_t pos=h&(q->size-1), first=q->size-pos;
  if (first>n) first=n;
  memcpy(q->ids+pos,ids,first*sizeof(*ids));
  if (n>first) memcpy(q->ids,ids+first,(n-first)*sizeof(*ids));
  __atomic_store_n(&q->head,h+n,__ATOMIC_RELEASE);
  return 1;
}

static inline uint32_t
gfw_tx_pop(gfw_tx_ring *q, uint32_t *ids, uint32_t limit)
{
  uint64_t t=__atomic_load_n(&q->tail,__ATOMIC_RELAXED);
  uint64_t ready=__atomic_load_n(&q->head,__ATOMIC_ACQUIRE)-t;
  if (!ready || !limit) return 0;
  uint32_t n=ready>limit?limit:(uint32_t)ready;
  uint32_t pos=t&(q->size-1), first=q->size-pos;
  if (first>n) first=n;
  memcpy(ids,q->ids+pos,first*sizeof(*ids));
  if (n>first) memcpy(ids+first,q->ids,(n-first)*sizeof(*ids));
  __atomic_store_n(&q->tail,t+n,__ATOMIC_RELEASE);
  return n;
}

// Select by the low bit of the canonical state bucket. FNV's offset
// basis and multiplier are both odd, so this bit is XOR, independent of
// direction. Equal state buckets (including four-way eviction conflicts)
// are always visited in frame order. Called on the inside tuple before
// synthetic identifiers are written into the IPv4 padding.
static inline unsigned
gfw_pair_shard(const uint8_t *row)
{
  if (row[3]!=6 && row[3]!=17) return 0;
  unsigned parity=1u^row[2]^row[3]^row[40]^row[41]^row[42]^row[43];
  for (unsigned i=8;i<40;i++) parity^=row[i];
  return parity&1;
}

// Exactly one producer (the NAT owner) and one opportunistic worker.
// Only read the descriptor after a successful claim. A stale poll may
// claim a later offer, but can never dereference the withdrawn pointer.
enum { GFW_FREE, GFW_OFFER, GFW_TAKEN };
typedef struct {
  unsigned state;
  void *work;
} gfw_pair_slot;

static inline void gfw_pair_offer(gfw_pair_slot *slot,void *work)
{
  slot->work=work;
  __atomic_store_n(&slot->state,GFW_OFFER,__ATOMIC_RELEASE);
}

static inline void *gfw_pair_claim(gfw_pair_slot *slot)
{
  unsigned state=GFW_OFFER;
  if (__atomic_load_n(&slot->state,__ATOMIC_RELAXED)!=state ||
      !__atomic_compare_exchange_n(&slot->state,&state,GFW_TAKEN,0,
                                   __ATOMIC_ACQUIRE,__ATOMIC_RELAXED)) return NULL;
  return slot->work;
}

static inline void gfw_pair_finish(gfw_pair_slot *slot)
{
  __atomic_store_n(&slot->state,GFW_FREE,__ATOMIC_RELEASE);
}

// Owner must join before publishing audit rows or releasing VPP buffers.
// Reclaim a job that has not started, including at a VPP worker barrier.
// A claimed job does no I/O and calls no VPP barrier or graph functions.
static inline int gfw_pair_join(gfw_pair_slot *slot)
{
  unsigned state=__atomic_load_n(&slot->state,__ATOMIC_ACQUIRE);
  if (state==GFW_OFFER &&
      __atomic_compare_exchange_n(&slot->state,&state,GFW_FREE,0,
                                  __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return 1;
  while (__atomic_load_n(&slot->state,__ATOMIC_ACQUIRE)!=GFW_FREE) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    __asm__ volatile ("yield");
#endif
  }
  return 0;
}
#endif
