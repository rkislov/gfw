#ifndef GFW_SHADOW_DNS_H
#define GFW_SHADOW_DNS_H

#include <stddef.h>
#include <stdint.h>

static inline uint16_t
gfw_shadow_dns_u16 (const uint8_t *p)
{
  return (uint16_t) ((p[0] << 8) | p[1]);
}

// Inspect exactly one complete UDP payload. No flow correlation or verdict.
// 1 = ordinary IN A/AAAA question, 2 = matching answer format or bare
// NXDOMAIN, 0 = unsupported or malformed. Never follow arbitrary pointers.
static inline int
gfw_shadow_dns (const uint8_t *p, size_t len, uint16_t sport, uint16_t dport)
{
  if (!p || !sport || !dport || len < 12 || len > 12 + 255 + 4 + 255 + 10 + 16)
    return 0;
  unsigned flags = gfw_shadow_dns_u16 (p + 2);
  unsigned response = flags >> 15, rcode = flags & 15;
  if (gfw_shadow_dns_u16 (p + 4) != 1 || gfw_shadow_dns_u16 (p + 8) ||
      gfw_shadow_dns_u16 (p + 10)) return 0;
  unsigned answers = gfw_shadow_dns_u16 (p + 6);
  if (response) {
    // QR, AA, RD, RA, RCODE. No TC, nonzero opcode or DNSSEC extensions.
    if (sport != 53 || (flags & ~0x858fu) || (rcode != 0 && rcode != 3) ||
        answers != (rcode == 0)) return 0;
  } else if (dport != 53 || (flags & ~0x0100u) || answers) return 0;

  // The uncompressed, non-root QNAME may use at most 255 wire bytes,
  // including label lengths and the final zero. Label data is opaque.
  size_t pos = 12;
  for (;;) {
    if (pos >= len || pos - 12 >= 255) return 0;
    unsigned n = p[pos++];
    if (!n) break;
    if (n > 63 || n > len - pos) return 0;
    pos += n;
  }
  size_t name_len = pos - 12;
  if (name_len == 1 || len - pos < 4) return 0;
  unsigned type = gfw_shadow_dns_u16 (p + pos);
  if ((type != 1 && type != 28) || gfw_shadow_dns_u16 (p + pos + 2) != 1)
    return 0;
  pos += 4;
  if (!answers) return pos == len ? (response ? 2 : 1) : 0;

  if (len - pos >= 2 && gfw_shadow_dns_u16 (p + pos) == 0xc00c) {
    pos += 2;
  } else {
    if (len - pos < name_len) return 0;
    for (size_t i = 0; i < name_len; i++) {
      // Only ASCII letters fold. Valid label lengths are below 'A'.
      unsigned a = p[12 + i], b = p[pos + i];
      if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
      if (b >= 'A' && b <= 'Z') b += 'a' - 'A';
      if (a != b) return 0;
    }
    pos += name_len;
  }
  unsigned bytes = type == 1 ? 4 : 16;
  if (len - pos != 10 + bytes || gfw_shadow_dns_u16 (p + pos) != type ||
      gfw_shadow_dns_u16 (p + pos + 2) != 1 ||
      gfw_shadow_dns_u16 (p + pos + 8) != bytes) return 0;
  return 2;
}

#endif
