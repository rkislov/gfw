// cc -std=c11 -O2 -Wall -Wextra -Werror -Ideploy/vpp scripts/qualification/dataplane/shadow/tcp-test.c -o tcp-test -ldl
// ./tcp-test [--hs]    Add --hs to require the real Hyperscan prefilter.
#include <stdio.h>
#include <stdlib.h>
#include "gfw_shadow.h"
#include "gfw_shadow_hs.h"
#include "gfw_shadow_tcp.h"

#define CHECK(expr) do { if (!(expr)) {                                          \
  fprintf (stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit (1);          \
} } while (0)

static gfw_shadow_policy policy = {
  .count = 5, .tcp = 0x1b, .drops = 1,
  .rules = {
    { .sid = 1001, .action = GFW_SHADOW_DROP, .dst = 443, .content = "abc", .size = 3 },
    { .sid = 1002, .action = GFW_SHADOW_ALERT, .src = 443, .content = "xyz", .size = 3 },
    { .sid = 1003, .action = GFW_SHADOW_ALERT, .content = "abc", .size = 3 }, // UDP
    { .sid = 1004, .action = GFW_SHADOW_ALERT, .dst = 80, .content = "abc", .size = 3 },
    { .sid = 1005, .action = GFW_SHADOW_ALERT, .size = 64 },
  }
};
static gfw_shadow_hs hs;
static gfw_shadow_tcp_table table;
static int fail_filter, real_hs;
static uint64_t now = 1;
static uint8_t ip[1600];
static unsigned port = 10000;
enum { FIN = 1, SYN = 2, RST = 4, ACK = 16 };

static int
filter (void *db, unsigned worker, const uint8_t *data, size_t n, uint64_t *bits)
{
  CHECK (db == &hs && worker < 2);
  *bits = 0;
  if (fail_filter) return 0;
  if (real_hs) return gfw_shadow_hs_candidates (&hs, worker, data, n, bits);
  // Like HS, this filter knows nothing about ports, TCP or the boundary.
  for (unsigned i = 0; i < policy.count; i++)
    if (gfw_shadow_contains (data, n, &policy.rules[i])) *bits |= UINT64_C(1) << i;
  return 1;
}

static void
put32 (uint8_t *p, uint32_t v)
{
  for (unsigned i = 0; i < 4; i++) p[i] = v >> (24 - i * 8);
}

static size_t
packet (unsigned reverse, uint32_t seq, uint32_t ack, unsigned flags,
        const uint8_t *data, size_t size)
{
  size_t len = size + 40;
  CHECK (len <= sizeof ip);
  memset (ip, 0, 40);
  ip[0] = 0x45; ip[2] = len >> 8; ip[3] = len; ip[9] = 6;
  // Client IP sorts after server IP, opposite to client port direction.
  put32 (ip + 12, 0xc0000202 - reverse);
  put32 (ip + 16, 0xc0000201 + reverse);
  put32 (ip + 20, reverse ? (443u << 16) | port : (port << 16) | 443u);
  put32 (ip + 24, seq); put32 (ip + 28, ack);
  ip[32] = 0x50; ip[33] = flags;
  if (size) memcpy (ip + 40, data, size);
  return len;
}

static void
scan (unsigned line, unsigned side, size_t n, int expect, uint64_t mask)
{
  uint64_t hits = UINT64_MAX;
  int rc = gfw_shadow_tcp_scan (&table, &policy, ip, n, side, now, side,
                                filter, &hs, &hits);
  if (rc != expect || hits != mask) {
    fprintf (stderr, "line %u: status %d, hits %llu\n", line, rc, (unsigned long long) hits);
    exit (1);
  }
}

#define SEND(dir, seq, ack, flags, text, expect, mask) \
  scan (__LINE__, dir, packet (dir, seq, ack, flags, (const uint8_t *) text, \
                                sizeof (text) - 1), expect, mask)

static void
open_flow (void)
{
  port++;
  SEND (0, 0, 0, SYN, "", 1, 0);
  unsigned shard = gfw_shadow_tcp_shard (ip, 40, 13);
  SEND (1, 0, 1, SYN | ACK, "", 1, 0);
  CHECK (shard < 13 && shard == gfw_shadow_tcp_shard (ip, 40, 13));
  SEND (0, 1, 1, ACK, "", 1, 0);
}

static void
streams (void)
{
  // Both initial sequence numbers wrap. Retries never produce new matches.
  SEND (0, UINT32_MAX-2, 0, SYN, "", 1, 0);
  SEND (0, UINT32_MAX-2, 0, SYN, "", 1, 0);
  SEND (1, UINT32_MAX, UINT32_MAX-1, SYN | ACK, "", 1, 0);
  SEND (1, UINT32_MAX, UINT32_MAX-1, SYN | ACK, "", 1, 0);
  SEND (0, UINT32_MAX-1, 0, ACK, "ab", 1, 0);
  SEND (1, 0, 0, ACK, "cx", 1, 0);
  SEND (0, 0, 2, ACK, "c", 1, 1);
  SEND (0, 0, 2, ACK, "c", 1, 0);
  SEND (0, 1, 2, ACK, "xyz", 1, 0);
  SEND (1, 2, 4, ACK, "yzabc", 1, 2);
  SEND (1, 7, 4, ACK, "xyz", 1, 2);
  CHECK (table.stats.replays == 3);
  SEND (0, 4, 10, FIN | ACK, "", 1, 0);
  SEND (0, 4, 10, FIN | ACK, "", 1, 0);
  SEND (1, 10, 5, FIN | ACK, "xyz", 1, 2);
  SEND (0, 5, 14, ACK, "", 1, 0);
  SEND (0, 5, 14, ACK, "", 0, 0);
  CHECK (table.stats.fin == 2 && table.stats.closed == 1);

  open_flow ();
  for (unsigned i = 1; i <= 64; i++)
    SEND (0, i, 1, ACK, "q", 1, i == 64 ? 16 : 0);
  SEND (0, 65, 1, ACK, "ab", 1, 0);
  uint8_t large[GFW_TCP_DATA];
  memset (large, 'x', sizeof large);
  large[0] = 'c';
  scan (__LINE__, 0, packet (0, 67, 1, ACK, large, sizeof large), 1, 1);
  scan (__LINE__, 0, packet (0, 67, 1, ACK, large, sizeof large), 1, 0);
  large[1] = 'd';
  scan (__LINE__, 0, packet (0, 67, 1, ACK, large, sizeof large), 0, 0);
  CHECK (table.stats.overlaps == 1);

  open_flow ();
  SEND (0, 1, 1, ACK, "ab", 1, 0);
  open_flow ();
  SEND (0, 1, 1, ACK, "c", 1, 0); // independent port
  port--;
  fail_filter = 1;
  SEND (0, 3, 1, ACK, "cab", -1, 1);
  fail_filter = 0;
  SEND (0, 6, 1, ACK, "c", 1, 1);
  CHECK (table.stats.prefilter_errors == 1);
  SEND (1, 1, 7, RST | ACK, "", 1, 0);
  SEND (0, 7, 1, ACK, "abc", 0, 0);
  CHECK (table.stats.rst == 1);
  port++;
}

static void
reject_ambiguous (void)
{
  open_flow ();
  SEND (0, 1, 1, ACK, "ab", 1, 0);
  SEND (0, 4, 1, ACK, "c", 0, 0);
  SEND (0, 3, 1, ACK, "c", 0, 0); // no silent recovery after a hole
  open_flow ();
  SEND (0, 1, 1, ACK, "ab", 1, 0);
  SEND (0, 2, 1, ACK, "bc", 0, 0);
  open_flow ();
  scan (__LINE__, 1, packet (0, 1, 1, ACK, NULL, 0), 0, 0);
  open_flow ();
  SEND (0, 1, 2, ACK, "", 0, 0);
  CHECK (table.stats.gaps == 1 && table.stats.overlaps == 2 &&
         table.stats.wrong_side == 1 && table.stats.bad_ack == 1);
  open_flow ();
  SEND (0, 1, 1, ACK, "ab", 1, 0);
  now += GFW_TCP_IDLE_MS;
  SEND (0, 3, 1, ACK, "c", 0, 0);
  CHECK (table.stats.expired);
  port++;
  SEND (0, 10, 0, SYN, "", 1, 0);
  SEND (0, 11, 0, ACK, "abc", 0, 0);
  port++;
  SEND (0, 10, 0, SYN, "", 1, 0);
  SEND (1, 0, 10, SYN | ACK, "", 0, 0);
  port++;
  SEND (0, 0, 0, SYN, "abc", 0, 0);
  packet (0, 0, 0, SYN, NULL, 0);
  for (unsigned i = 0; i < 40; i++) scan (__LINE__, 0, i, 0, 0);
  ip[6] = 32;
  scan (__LINE__, 0, 40, 0, 0);
  ip[6] = 0; ip[32] = 0x60;
  scan (__LINE__, 0, 40, 0, 0);
}

static void
capacity (void)
{
  // Force the fifth distinct SYN into one set, preserving all live entries.
  memset (&table, 0, sizeof table);
  unsigned first = 0, found = 0;
  for (port = 1024; port < 65536 && found <= GFW_TCP_WAYS; port++) {
    uint64_t key[2];
    unsigned dir;
    packet (0, 0, 0, SYN, NULL, 0);
    if (gfw_shadow_tcp_key (ip, ip + 20, key, &dir) % GFW_TCP_BUCKETS) continue;
    if (!first) first = port;
    scan (__LINE__, 0, 40, found < GFW_TCP_WAYS, 0);
    found++;
  }
  CHECK (found == GFW_TCP_WAYS + 1 && table.stats.full == 1);
  port = first;
  SEND (1, 0, 1, SYN | ACK, "", 1, 0);
  SEND (0, 1, 1, ACK, "abc", 1, 1);
}

int
main (int argc, char **argv)
{
  memset (policy.rules[4].content, 'q', 64);
  real_hs = argc == 2 && !strcmp (argv[1], "--hs");
  CHECK (argc == 1 || real_hs);
  if (real_hs) CHECK (gfw_shadow_hs_init (&hs, &policy, 2));
  streams ();
  reject_ambiguous ();
  capacity ();
  gfw_shadow_hs_free (&hs);
  printf ("TCP shadow OK, prefilter=%s shard=%zu bytes slots=%d\n",
          real_hs ? "hs" : "test", sizeof table, GFW_TCP_BUCKETS * GFW_TCP_WAYS);
  return 0;
}
