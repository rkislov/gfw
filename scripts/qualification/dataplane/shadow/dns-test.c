// cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -Ideploy/vpp scripts/qualification/dataplane/shadow/dns-test.c -o dns-test
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gfw_shadow_dns.h"

#define CHECK(x) do { if (!(x)) {                                    \
  fprintf (stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit (1);  \
} } while (0)

enum { CAP = 600, CLIENT = 8044, QUERY = 1, POINTER, FULL, NX };
static const uint8_t name[] = {3,'w','w','w',7,'e','x','a','m','p','l','e',0};

static size_t
message (uint8_t *p, unsigned kind, unsigned type, const uint8_t *q, size_t qlen)
{
  memset (p, 0, CAP);
  p[0] = 0xfe;
  p[1] = 0x43;
  p[2] = kind == QUERY ? 1 : 0x81;
  p[3] = kind == QUERY ? 0 : kind == NX ? 0x83 : 0x80;
  p[5] = 1;
  p[7] = kind == POINTER || kind == FULL;
  memcpy (p + 12, q, qlen);
  size_t end = 12 + qlen;
  p[end + 1] = type;
  p[end + 3] = 1;
  end += 4;
  if (!p[7]) return end;
  if (kind == POINTER) {
    p[end++] = 0xc0;
    p[end++] = 12;
  } else {
    memcpy (p + end, q, qlen);
    end += qlen;
  }
  p[end + 1] = type;
  p[end + 3] = 1;
  p[end + 7] = 60;
  p[end + 9] = type == 1 ? 4 : 16;
  p[end + 10] = 0x20;
  return end + 10 + p[end + 9];
}

static void
padding (void)
{
  uint8_t p[1400];
  for (unsigned kind = QUERY; kind <= NX; ++kind) {
    uint16_t src = kind == QUERY ? CLIENT : 53, dst = kind == QUERY ? 53 : CLIENT;
    memset (p, 0, sizeof p);
    size_t off = message (p, kind, 1, name, sizeof name);
    uint8_t *o = p+off;
    size_t size = sizeof p-off;
    p[11] = 1;
    o[2] = 41;
    o[3] = 5; o[4] = 120;
    o[9] = (size-11)>>8; o[10] = (uint8_t) (size-11);
    o[12] = 12;
    o[13] = (size-15)>>8; o[14] = (uint8_t) (size-15);
    CHECK (gfw_dns_parse (p, sizeof p, src, dst, 1) == (kind == QUERY ? 1 : 2));
    CHECK (!gfw_shadow_dns (p, sizeof p, src, dst));
    for (size_t i = 0; i < sizeof p; ++i)
      CHECK (!gfw_dns_parse (p, i, src, dst, 1));
    for (unsigned i = 0; i < 15; ++i) {
      if (i == 3 || i == 4) continue;
      o[i] ^= 1;
      CHECK (!gfw_dns_parse (p, sizeof p, src, dst, 1));
      o[i] ^= 1;
    }
    p[11] = 2;
    CHECK (!gfw_dns_parse (p, sizeof p, src, dst, 1));
  }
}

static void
check_message (const uint8_t *p, size_t n, unsigned kind)
{
  uint16_t src = kind == QUERY ? CLIENT : 53;
  uint16_t dst = kind == QUERY ? 53 : CLIENT;
  CHECK (gfw_shadow_dns (p, n, src, dst) == (kind == QUERY ? 1 : 2));
  CHECK (!gfw_shadow_dns (p, n, dst, src));
  CHECK (!gfw_shadow_dns (p, n, CLIENT, 5353));
  CHECK (!gfw_shadow_dns (p, n, src, 0));
  CHECK (!gfw_shadow_dns (p, n, 0, dst));
  CHECK (!gfw_shadow_dns (p, n + 1, src, dst));
  // Place every prefix immediately before the ASan red zone.
  uint8_t buf[CAP];
  for (size_t i = 0; i < n; i++) {
    uint8_t *start = buf + sizeof (buf) - i;
    memcpy (start, p, i);
    CHECK (!gfw_shadow_dns (start, i, src, dst));
  }
}

static void
bad_field (uint8_t *p, size_t n, size_t offset, uint8_t value)
{
  uint8_t orig = p[offset];
  p[offset] = value;
  CHECK (!gfw_shadow_dns (p, n, CLIENT, 53));
  CHECK (!gfw_shadow_dns (p, n, 53, CLIENT));
  p[offset] = orig;
}

int
main (void)
{
  padding ();
  uint8_t p[CAP] = {0};
  CHECK (!gfw_shadow_dns (NULL, 20, CLIENT, 53));
  CHECK (!gfw_shadow_dns (p, SIZE_MAX, CLIENT, 53));
  const size_t qt = 12 + sizeof (name), answer = qt + 4;
  for (unsigned kind = QUERY; kind <= NX; kind++) {
    for (unsigned type = 1; type <= 28; type += 27) {
      size_t n = message (p, kind, type, name, sizeof (name));
      check_message (p, n, kind);
      bad_field (p, n, 2, p[2] | 2);    // TC
      bad_field (p, n, 2, p[2] | 8);    // opcode
      bad_field (p, n, 3, p[3] | 0x40); // reserved
      bad_field (p, n, 3, 2);           // SERVFAIL
      bad_field (p, n, 4, 1);
      bad_field (p, n, 5, 0);
      bad_field (p, n, 5, 2);
      bad_field (p, n, 7, !p[7]);
      bad_field (p, n, 9, 1);
      bad_field (p, n, 11, 1);
      bad_field (p, n, 12, 0xc0);
      bad_field (p, n, 12, 64);
      bad_field (p, n, 16, 0xff);
      bad_field (p, n, qt - 1, 63);
      bad_field (p, n, qt + 1, 15);
      bad_field (p, n, qt + 3, 3);
      if (kind == QUERY) {
        p[2] = 0;
        CHECK (gfw_shadow_dns (p, n, CLIENT, 53) == 1);
        bad_field (p, n, 2, 4);
        bad_field (p, n, 3, 0x80);
      } else if (kind == POINTER || kind == FULL) {
        if (kind == POINTER) {
          bad_field (p, n, answer + 1, 13);
          bad_field (p, n, answer + 1, answer);
        } else {
          p[answer + 1] = 'W';
          CHECK (gfw_shadow_dns (p, n, 53, CLIENT) == 2);
          bad_field (p, n, answer + 1, 'x');
          bad_field (p, n, answer + 4, 8);
          bad_field (p, n, answer + sizeof (name) - 1, 1);
        }
        size_t rr = answer + (kind == POINTER ? 2 : sizeof (name));
        bad_field (p, n, rr + 1, type == 1 ? 28 : 1);
        bad_field (p, n, rr + 3, 2);
        bad_field (p, n, rr + 8, 1);
        bad_field (p, n, rr + 9, type == 1 ? 16 : 4);
      }
    }
  }

  uint8_t q[256];
  memset (q, 'a', sizeof (q));
  q[0] = q[64] = q[128] = 63;
  q[192] = 61;
  q[254] = 0;
  for (unsigned kind = QUERY; kind <= NX; kind++) {
    size_t n = message (p, kind, 28, q, 255);
    check_message (p, n, kind);
  }
  q[192] = 62;
  q[254] = 'a';
  q[255] = 0;
  size_t n = message (p, QUERY, 1, q, 256);
  CHECK (!gfw_shadow_dns (p, n, CLIENT, 53));
  n = message (p, QUERY, 1, q + 255, 1);
  CHECK (!gfw_shadow_dns (p, n, CLIENT, 53));
  puts ("dns=ok A AAAA pointer full NXDOMAIN flags lengths truncation ports");
  return 0;
}
