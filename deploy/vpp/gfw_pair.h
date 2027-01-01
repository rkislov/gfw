#ifndef GFW_PAIR_H
#define GFW_PAIR_H
#include <stddef.h>
#include <stdint.h>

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
