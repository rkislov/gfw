#ifndef GFW_MEMIF_H
#define GFW_MEMIF_H
#include <stdint.h>

// One private page per direct test, shared with the two net_memif ports.
// Count DPDK RX and the completion of the inline traversal (return to
// VPP or explicit IPS drop). No ACK depends on a client response or I/O.
enum {
  GFW_IPS_STRIDE = 16, GFW_IPS_READY = 32, GFW_IPS_RETRY = 64,
  GFW_IPS_FAILED = 96, GFW_IPS_BLOCKED = 192, GFW_IPS_VERSION = 224,
  GFW_IPS_BYTES = 4096,
  // One hot flow may occupy just one of the 8192-slot rings. Leave room
  // for the input vector and work already dispatched through the graph.
  GFW_IPS_HIGH = 4096, GFW_IPS_LOW = 3072,
};

typedef struct __attribute__((aligned(64))) {
  uint64_t issued, consumed, completed, peak, pauses, fault;
  unsigned paused;
} gfw_ips_gate;

static inline int
gfw_ips_poll (gfw_ips_gate *gate, const uint64_t *rx, unsigned count, uint64_t returned)
{
  uint64_t total = 0;
  for (unsigned q = 0; q < count; ++q) {
    total += __atomic_load_n (&rx[q], __ATOMIC_ACQUIRE);
    returned += __atomic_load_n (&rx[GFW_IPS_BLOCKED+q], __ATOMIC_ACQUIRE);
    if (__atomic_load_n (&rx[GFW_IPS_READY+q], __ATOMIC_ACQUIRE) != 1 ||
        __atomic_load_n (&rx[GFW_IPS_FAILED+q], __ATOMIC_ACQUIRE))
      gate->fault = 1;
  }
  // The page belongs to a single connection epoch. Never treat a reset
  // or an impossible count as free capacity. A failed trial must restart.
  if (total < gate->consumed || total > gate->issued ||
      returned < gate->completed || returned > gate->issued)
    gate->fault = 1;
  if (gate->fault) return 1;
  gate->consumed = total;
  // RX and completion can be sampled on either side of one burst.
  gate->completed = total < returned ? total : returned;
  uint64_t pending = gate->issued - gate->completed;
  if (pending > gate->peak) gate->peak = pending;
  if (!gate->paused && pending >= GFW_IPS_HIGH) {
    gate->paused = 1;
    gate->pauses++;
  } else if (pending <= GFW_IPS_LOW)
    gate->paused = 0;
  return gate->paused;
}

// Direct IPS links carry untagged Ethernet. Only validated IPv4 TCP/UDP
// packets reach this TX hash from gfw-audit. The caller supplies the start
// of a VPP data buffer, including the contiguous Ethernet and L4 headers.
// A pair of flows (A:a -> B:b, B:b -> A:a) must use the same ring index.
// VPP selects queues by masking low bits. Fold the upper bits into them,
// retaining a permutation of low source port bits for consecutive clients.
static inline uint32_t
gfw_memif_hash (const uint8_t *frame)
{
  if (frame[12] != 8 || frame[13] != 0) return 0;
  const uint8_t *ip = frame + 14;
  unsigned ihl = (ip[0] & 15) * 4;
  if (ip[0] >> 4 != 4 || ihl < 20 || ((ip[6] & 63) | ip[7]) ||
      (ip[9] != 6 && ip[9] != 17) || ip[2]*256u+ip[3] < ihl+4)
    return 0;
  uint32_t h = ip[9];
  for (int i = 0; i < 4; i++)
    h = (h ^ ip[12+i] ^ ip[16+i]) * 16777619u;
  const uint8_t *ports = ip + ihl;
  h ^= (ports[0] ^ ports[2]) << 8;
  h ^= h >> 16;
  h ^= h >> 8;
  return (h ^ ports[1] ^ ports[3]) * 0x9e3779b1u;
}
#endif
