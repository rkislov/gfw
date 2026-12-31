#ifndef GFW_SHADOW_H
#define GFW_SHADOW_H

// Observation only. No VPP types, packet writes, stream state or forwarding
// verdicts. The offline comparator and the real node use this exact matcher.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "gfw_shadow_dns.h"

enum {
  GFW_SHADOW_MAX = 64, GFW_SHADOW_BYTES = 8 + GFW_SHADOW_MAX * 80,
  GFW_SHADOW_ALERT = 1, GFW_SHADOW_DROP = 2,
};

typedef struct {
  uint32_t sid;
  uint16_t src, dst;
  uint8_t action, size, content[64];
} gfw_shadow_rule;

typedef struct {
  unsigned count;
  uint64_t drops, tcp;
  gfw_shadow_rule rules[GFW_SHADOW_MAX];
  // One bit per original rule, split by octet to avoid two 65536-entry tables.
  // Only fully decoded, immutable policies use the index.
  uint64_t udp_ports[2][2][256], udp_any;
  unsigned indexed;
} gfw_shadow_policy;

static inline void
gfw_shadow_index_udp (gfw_shadow_policy *p)
{
  memset (p->udp_ports, 0, sizeof p->udp_ports);
  p->udp_any = 0;
  for (unsigned i = 0; i < p->count; i++) {
    uint64_t bit = UINT64_C(1) << i;
    if (p->tcp & bit) continue;
    const gfw_shadow_rule *r = p->rules + i;
    // The decoder permits at most one constrained endpoint.
    unsigned side = r->src ? 0 : 1;
    unsigned port = r->src ? r->src : r->dst;
    if (!port) p->udp_any |= bit;
    else {
      p->udp_ports[side][0][port >> 8] |= bit;
      p->udp_ports[side][1][port & 255] |= bit;
    }
  }
  p->indexed = 1;
}

static inline uint64_t
gfw_shadow_udp_mask (const gfw_shadow_policy *p, const uint8_t *udp)
{
  if (!p->indexed) {
    uint64_t all = p->count < 64 ? (UINT64_C(1) << p->count) - 1 : UINT64_MAX;
    return all & ~p->tcp;
  }
  return p->udp_any |
         (p->udp_ports[0][0][udp[0]] & p->udp_ports[0][1][udp[1]]) |
         (p->udp_ports[1][0][udp[2]] & p->udp_ports[1][1][udp[3]]);
}

typedef struct __attribute__((aligned(64))) {
  uint64_t checked, skipped, would_drop, fallbacks, hits[GFW_SHADOW_MAX];
} gfw_shadow_stats;

typedef int (*gfw_shadow_prefilter) (void *, unsigned, const uint8_t *, size_t, uint64_t *);

// Optional, explicitly bounded qualification trace. The test corpus assigns a
// unique IPv4 ID within a run. Record saturation, never overwrite a result.
enum { GFW_SHADOW_SAMPLES = 128 };
typedef struct __attribute__((aligned(64))) {
  unsigned used;
  uint64_t overflow;
  struct { uint64_t mask; uint16_t id; uint8_t side, dns; } events[GFW_SHADOW_SAMPLES];
} gfw_shadow_log;

static inline uint16_t
gfw_shadow_u16 (const uint8_t *p)
{
  return (uint16_t) ((p[0] << 8) | p[1]);
}

static inline uint32_t
gfw_shadow_u32 (const uint8_t *p)
{
  return ((uint32_t) gfw_shadow_u16 (p) << 16) | gfw_shadow_u16 (p + 2);
}

// Same literal subset as internal/shadowips. Compare decoded bytes exactly.
static inline int
gfw_shadow_literal (const uint8_t *p, unsigned n)
{
  for (unsigned i = 0; i < n;) {
    unsigned c = p[i++];
    if (c < 128) {
      if (c < 32 || c == 127 || c == '"' || c == '\\' || c == ';' || c == '|')
        return 0;
      continue;
    }
    unsigned more = c < 224 ? 1 : c < 240 ? 2 : 3;
    if (c < 194 || c > 244 || more > n-i ||
        (c == 224 && p[i] < 160) || (c == 237 && p[i] >= 160) ||
        (c == 240 && p[i] < 144) || (c == 244 && p[i] >= 144)) return 0;
    while (more--) if ((p[i++] & 192) != 128) return 0;
  }
  return 1;
}

// Do not change the supplied policy on any error, including the last record.
static inline int
gfw_shadow_decode (gfw_shadow_policy *out, const uint8_t *p, size_t n)
{
  if (!out || !p || n < 8 || (memcmp (p, "GFS1", 4) && memcmp (p, "GFS2", 4))) return 0;
  int v2 = p[3] == '2';
  uint32_t count = gfw_shadow_u32 (p+4);
  if (!count || count > GFW_SHADOW_MAX || n != 8 + count*80) return 0;
  gfw_shadow_policy next = { .count = count };
  p += 8;
  for (unsigned i = 0; i < count; i++, p += 80) {
    gfw_shadow_rule *r = &next.rules[i];
    r->sid = gfw_shadow_u32 (p);
    r->src = gfw_shadow_u16 (p+4);
    r->dst = gfw_shadow_u16 (p+6);
    r->action = p[8];
    r->size = p[9];
    if (!r->sid || (r->src && r->dst) || !r->size || r->size > 64 ||
        (r->action != GFW_SHADOW_ALERT && r->action != GFW_SHADOW_DROP) ||
        !gfw_shadow_literal (p+16, r->size)) return 0;
    for (unsigned j = 0; j < i; j++) if (next.rules[j].sid == r->sid) return 0;
    if (v2 && p[10] == 6) next.tcp |= UINT64_C(1) << i;
    else if (p[10]) return 0;
    for (unsigned j = 11; j < 16; j++) if (p[j]) return 0;
    for (unsigned j = 16 + r->size; j < 80; j++) if (p[j]) return 0;
    memcpy (r->content, p+16, r->size);
    if (r->action == GFW_SHADOW_DROP) next.drops |= UINT64_C(1) << i;
  }
  if (v2 && !next.tcp) return 0;
  gfw_shadow_index_udp (&next);
  *out = next;
  return 1;
}

static inline int
gfw_shadow_contains (const uint8_t *data, size_t n, const gfw_shadow_rule *r)
{
  if (n < r->size) return 0;
  const uint8_t *end = data + (n - r->size + 1);
  while (data < end) {
    data = memchr (data, r->content[0], (size_t) (end - data));
    if (!data) return 0;
    if (!memcmp (data, r->content, r->size)) return 1;
    data++;
  }
  return 0;
}

static inline void
gfw_shadow_record (gfw_shadow_log *log, const uint8_t *ip, uint64_t hits, unsigned side, uint8_t dns)
{
  if (log) {
    if (log->used < GFW_SHADOW_SAMPLES) {
      log->events[log->used].id = gfw_shadow_u16 (ip+4);
      log->events[log->used].mask = hits;
      log->events[log->used].dns = dns;
      log->events[log->used++].side = (uint8_t) side;
    } else log->overflow++;
  }
}

// n is the contiguous extent from the IP header. Count an unsupported or
// incomplete packet separately, never as a successful negative comparison.
static inline uint64_t
gfw_shadow_scan (const gfw_shadow_policy *policy, gfw_shadow_stats *stats,
                 const uint8_t *ip, size_t n, unsigned worker, unsigned side,
                 gfw_shadow_prefilter prefilter, void *db, gfw_shadow_log *log)
{
  if (!ip || n < 20 || (ip[0] >> 4) != 4 || ip[9] != 17 ||
      (ip[6] & 0xbf) || ip[7]) goto skip;
  unsigned off = (ip[0] & 15u) * 4, len = gfw_shadow_u16 (ip+2);
  if (off < 20 || len < off + 8 || len > n) goto skip;
  const uint8_t *udp = ip + off;
  if (gfw_shadow_u16 (udp+4) != len - off) goto skip;
  uint16_t src = gfw_shadow_u16 (udp), dst = gfw_shadow_u16 (udp+2);
  uint64_t hits = 0, candidates = gfw_shadow_udp_mask (policy, udp);
  stats->checked++;
  if (candidates && prefilter) {
    // Discard any partial mask on error and check all eligible literals.
    uint64_t matches = 0;
    if (prefilter (db, worker, udp+8, len - off - 8, &matches))
      candidates &= matches;
    else
      stats->fallbacks++;
  }
  while (candidates) {
    unsigned i = (unsigned) __builtin_ctzll (candidates);
    candidates &= candidates - 1;
    const gfw_shadow_rule *r = &policy->rules[i];
    if ((r->src && r->src != src) || (r->dst && r->dst != dst)) continue;
    if (gfw_shadow_contains (udp+8, len - off - 8, r)) {
      stats->hits[i]++;
      hits |= UINT64_C(1) << i;
    }
  }
  if (hits & policy->drops) stats->would_drop++;
  if (log) gfw_shadow_record (log, ip, hits, side, (uint8_t) gfw_shadow_dns (udp+8, len-off-8, src, dst));
  return hits;
skip:
  stats->skipped++;
  return 0;
}

static inline uint64_t
gfw_shadow_observe (const gfw_shadow_policy *policy, gfw_shadow_stats *stats,
                    const uint8_t *ip, size_t n)
{
  return gfw_shadow_scan (policy, stats, ip, n, 0, 0, NULL, NULL, NULL);
}

#endif
