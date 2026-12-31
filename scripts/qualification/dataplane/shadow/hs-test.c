// cc -O3 -std=c11 -Wall -Wextra -Werror -Ideploy/vpp scripts/qualification/dataplane/shadow/hs-test.c -o hs-test -ldl
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "gfw_shadow.h"
#include "gfw_shadow_hs.h"

#define CHECK(expr) do { if (!(expr)) {                                        \
  fprintf (stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit (1);        \
} } while (0)

static int
shadow_candidates (void *db, unsigned worker, const uint8_t *data, size_t len, uint64_t *bits)
{
  return gfw_shadow_hs_candidates (db, worker, data, len, bits);
}

enum { HEADER = 28, PAYLOAD = 1400, SIZE = HEADER + PAYLOAD, CORPUS = 64 };

static void
packet (uint8_t *ip, unsigned len)
{
  unsigned n = len + HEADER;
  memset (ip, 0, HEADER);
  ip[0] = 0x45;
  ip[2] = n >> 8;
  ip[3] = (uint8_t) n;
  ip[9] = 17;
  ip[21] = 123;
  ip[23] = 53;
  ip[24] = (len + 8) >> 8;
  ip[25] = (uint8_t) (len + 8);
}

static gfw_shadow_policy
policy (unsigned count)
{
  gfw_shadow_policy p = { .count = count };
  for (unsigned i = 0; i < count; i++) {
    gfw_shadow_rule *r = &p.rules[i];
    r->sid = 100 + i;
    r->action = (i & 1) ? GFW_SHADOW_DROP : GFW_SHADOW_ALERT;
    if (r->action == GFW_SHADOW_DROP) p.drops |= UINT64_C(1) << i;
    r->size = (uint8_t) snprintf ((char *) r->content, sizeof (r->content),
                                  "Example%02u.*[abc]?", i);
  }
  return p;
}

static void
same_stats (const gfw_shadow_stats *a, const gfw_shadow_stats *b)
{
  CHECK (a->checked == b->checked && a->skipped == b->skipped);
  CHECK (a->would_drop == b->would_drop && a->fallbacks == b->fallbacks);
  CHECK (!memcmp (a->hits, b->hits, sizeof (a->hits)));
}

// Check the exact candidate mask before ports, then the full observation
// including ports, action, counters and the optional trace after filtering.
static void
compare (const gfw_shadow_policy *p, gfw_shadow_hs *hs, unsigned worker,
         const uint8_t *ip, size_t n)
{
  uint64_t want = 0, bits;
  for (unsigned i = 0; i < p->count; i++)
    if (gfw_shadow_contains (ip + HEADER, n - HEADER, &p->rules[i]))
      want |= UINT64_C(1) << i;
  CHECK (gfw_shadow_hs_candidates (hs, worker, ip + HEADER, n - HEADER, &bits));
  CHECK (want == bits);
  gfw_shadow_stats a = {0}, b = {0};
  gfw_shadow_log log = {0};
  uint64_t mask = gfw_shadow_observe (p, &a, ip, n);
  CHECK (mask == gfw_shadow_scan (p, &b, ip, n, worker, 1, shadow_candidates, hs, &log));
  CHECK (a.checked == 1 && log.used == 1 && log.events[0].mask == mask);
  same_stats (&a, &b);
}

static int
partial_scan (const struct hs_database *db, const char *data, unsigned len, unsigned flags,
              struct hs_scratch *scratch, gfw_shadow_hs_callback hit, void *ctx)
{
  (void) db; (void) data; (void) len; (void) flags; (void) scratch;
  CHECK (hit (0, 0, 1, 0, ctx) == 0);
  CHECK (hit (64, 0, 2, 0, ctx) != 0);
  return -3;  // HS_SCAN_TERMINATED, partial candidates must be discarded
}

static void
port_index (void)
{
  gfw_shadow_policy p = policy (64);
  uint8_t ip[SIZE] = {0};
  packet (ip, PAYLOAD);
  for (unsigned i = 0; i < p.count; i++) {
    // Include repeated octets, repeated ports, opposite directions and bit 63.
    uint16_t port = (uint16_t) (1 + (i % 5) * 256 + ((i / 4) % 4));
    if (i & 1) p.rules[i].dst = port;
    else p.rules[i].src = port;
  }
  p.rules[63].dst = UINT16_MAX;
  p.tcp = (UINT64_C(1) << 28) | 2;
  gfw_shadow_index_udp (&p);
  for (uint32_t port = 0; port <= UINT16_MAX; port++) {
    uint16_t other = (uint16_t) (UINT16_MAX - port);
    ip[20] = port >> 8; ip[21] = (uint8_t) port;
    ip[22] = other >> 8; ip[23] = (uint8_t) other;
    uint64_t expected = 0;
    for (unsigned i = 0; i < p.count; i++) {
      const gfw_shadow_rule *r = p.rules+i;
      if ((!r->src || r->src == port) && (!r->dst || r->dst == other))
        expected |= UINT64_C(1) << i;
    }
    CHECK (gfw_shadow_udp_mask (&p, ip+20) == (expected & ~p.tcp));
  }
  gfw_shadow_stats s = {0};
  gfw_shadow_log log = {0};
  gfw_shadow_hs hs = {0};
  memcpy (ip+HEADER, p.rules[63].content, p.rules[63].size);
  CHECK (!gfw_shadow_scan (&p, &s, ip, SIZE, 0, 0, shadow_candidates, &hs, &log));
  CHECK (s.checked == 1 && !s.fallbacks && log.used == 1 && !log.events[0].mask);
  p.rules[63].dst = 0;
  gfw_shadow_index_udp (&p);
  CHECK (gfw_shadow_scan (&p, &s, ip, SIZE, 0, 0, shadow_candidates, &hs, &log) ==
         (UINT64_C(1) << 63));
  CHECK (s.checked == 2 && s.fallbacks == 1 && s.would_drop == 1);
}

static void
fallback (void)
{
  gfw_shadow_hs hs = {0};
  gfw_shadow_policy p = policy (2);
  CHECK (!gfw_shadow_hs_init (&hs, &p, 0));
  CHECK (!gfw_shadow_hs_init (&hs, &p, 34));
  p.count = 65;
  CHECK (!gfw_shadow_hs_init (&hs, &p, 1));
  p.count = 2;
  uint8_t ip[SIZE] = {0};
  packet (ip, PAYLOAD);
  memcpy (ip + HEADER, p.rules[1].content, p.rules[1].size);
  gfw_shadow_stats s = {0};
  CHECK (gfw_shadow_scan (&p, &s, ip, SIZE, 0, 0, shadow_candidates, &hs, NULL) == 2);

  // The stub never dereferences either opaque handle.
  hs.db = (void *) &p;
  hs.scratch[0] = (void *) &s;
  hs.threads = 1;
  hs.groups = 2;
  hs.rules[0] = 1;
  hs.scan = partial_scan;
  uint64_t bits = 42;
  CHECK (!gfw_shadow_hs_candidates (&hs, 0, ip + HEADER, PAYLOAD, &bits) && bits == 42);
  CHECK (!gfw_shadow_hs_candidates (&hs, 1, ip + HEADER, PAYLOAD, &bits));
  CHECK (!gfw_shadow_hs_candidates (&hs, 0, NULL, 1, &bits));
#if SIZE_MAX > UINT_MAX
  CHECK (!gfw_shadow_hs_candidates (&hs, 0, ip, SIZE_MAX, &bits));
#endif
  CHECK (gfw_shadow_scan (&p, &s, ip, SIZE, 0, 0, shadow_candidates, &hs, NULL) == 2);
  CHECK (s.checked == 2 && s.would_drop == 2 && s.fallbacks == 2);
  CHECK (!s.hits[0] && s.hits[1] == 2);
}

static void
edge_cases (void)
{
  gfw_shadow_hs hs = {0};
  uint8_t ip[SIZE] = {0};
  memset (ip + HEADER, 'a', 65);
  for (unsigned count = 1; count <= 64; count++) {
    gfw_shadow_policy p = policy (count);
    for (unsigned i = 0; i < count; i++) {
      p.rules[i].size = i + 1;
      memset (p.rules[i].content, 'a', i + 1);
    }
    CHECK (gfw_shadow_hs_init (&hs, &p, 1));
    for (unsigned len = count - 1; len <= count + 1; len++) {
      packet (ip, len);
      compare (&p, &hs, 0, ip, HEADER + len);
    }
    gfw_shadow_hs_free (&hs);
  }

  gfw_shadow_policy p = policy (64);
  const char literal[] = "Ж.*[a]?$";
  for (unsigned i = 0; i < 64; i++) {
    gfw_shadow_rule *r = &p.rules[i];
    memcpy (r->content, literal, sizeof (literal) - 1);
    r->size = sizeof (literal) - 1;
  }
  p.rules[1].src = 124;
  p.rules[2].dst = 54;
  p.rules[62].dst = 53;
  p.rules[63].src = 123;
  CHECK (gfw_shadow_hs_init (&hs, &p, 33));
  CHECK (!gfw_shadow_hs_init (&hs, &p, 1)); // preserve a live context
  uint64_t bits;
  packet (ip, PAYLOAD);
  memcpy (ip + SIZE - sizeof (literal) + 1, literal, sizeof (literal) - 1);
  CHECK (gfw_shadow_hs_candidates (&hs, 32, ip + HEADER, PAYLOAD, &bits));
  CHECK (bits == UINT64_MAX);
  CHECK (!gfw_shadow_hs_candidates (&hs, 33, ip + HEADER, PAYLOAD, &bits));
  for (unsigned i = 0; i < 33; i++) {
    for (unsigned j = 0; j < i; j++) CHECK (hs.scratch[i] != hs.scratch[j]);
    compare (&p, &hs, i, ip, SIZE);
  }
  ip[SIZE - 4] = 'A';
  compare (&p, &hs, 0, ip, SIZE);
  packet (ip, 0);
  compare (&p, &hs, 0, ip, HEADER);
  gfw_shadow_hs_free (&hs);
  gfw_shadow_hs_free (&hs);
  CHECK (!gfw_shadow_hs_candidates (&hs, 0, ip, SIZE, &bits));
}

static uint64_t
now_ns (void)
{
  struct timespec t;
  CHECK (!clock_gettime (CLOCK_MONOTONIC, &t));
  return (uint64_t) t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}

static void
bench (unsigned count)
{
  enum { N = 65536 };
  gfw_shadow_policy p = policy (count);
  gfw_shadow_hs hs = {0};
  CHECK (gfw_shadow_hs_init (&hs, &p, 1));
  static uint8_t corpus[CORPUS][SIZE];
  uint32_t seed = 43;
  for (unsigned i = 0; i < CORPUS; i++) {
    uint8_t *ip = corpus[i];
    packet (ip, PAYLOAD);
    for (unsigned j = HEADER; j < SIZE; j++) {
      seed = seed * 1664525u + 1013904223u;
      ip[j] = (uint8_t) (seed >> 24);
    }
    if (i & 1) {
      const gfw_shadow_rule *r = &p.rules[(i / 2) % count];
      memcpy (ip + SIZE - r->size, r->content, r->size);
    }
    compare (&p, &hs, 0, ip, SIZE);
  }
  gfw_shadow_stats a = {0}, b = {0};
  uint64_t start = now_ns ();
  for (unsigned i = 0; i < N; i++)
    gfw_shadow_observe (&p, &a, corpus[i % CORPUS], SIZE);
  uint64_t middle = now_ns ();
  for (unsigned i = 0; i < N; i++)
    gfw_shadow_scan (&p, &b, corpus[i % CORPUS], SIZE, 0, 0, shadow_candidates, &hs, NULL);
  uint64_t end = now_ns ();
  CHECK (a.checked == N && !a.fallbacks);
  same_stats (&a, &b);
  printf ("rules=%u payload=%u packets=%u scalar_ns_packet=%.2f hs_ns_packet=%.2f\n",
          count, PAYLOAD, N, (double) (middle - start) / N, (double) (end - middle) / N);
  gfw_shadow_hs_free (&hs);
}

int
main (void)
{
  port_index ();
  fallback ();
  gfw_shadow_policy p = policy (1);
  gfw_shadow_hs hs = {0};
  if (!gfw_shadow_hs_init (&hs, &p, 1)) {
    CHECK (!hs.lib && !hs.db && !hs.threads);
    fprintf (stderr, "fallback=ok Hyperscan initialization failed, real scans not tested\n");
    return 77;
  }
  gfw_shadow_hs_free (&hs);
  edge_cases ();
  bench (2);
  bench (64);
  return 0;
}
