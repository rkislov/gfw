// Feed a GFS1 image and one contiguous IPv4 datagram per line (hex).
// Fail comparisons on unsupported input instead of treating it as clean.
#include <inttypes.h>
#include <stdio.h>
#include "gfw_shadow.h"

int main (int argc, char **argv)
{
  if (argc != 2) return 2;
  FILE *f = fopen (argv[1], "rb");
  if (!f) return 2;
  gfw_shadow_policy policy;
  uint8_t bytes[GFW_SHADOW_BYTES+1];
  size_t size = fread (bytes, 1, sizeof bytes, f);
  int valid = !ferror (f) && gfw_shadow_decode (&policy, bytes, size);
  if (fclose (f) || !valid || policy.tcp) return 2;
  gfw_shadow_stats stats = {0};
  static char line[2*65535+2];
  static uint8_t ip[65535];
  const char *digits = "0123456789abcdef";
  while (fgets (line, sizeof line, stdin)) {
    size_t n = strcspn (line, "\n");
    if (line[n] != '\n' || n % 2) return 2;
    for (size_t j = 0; j < n; j += 2) {
      const char *a = strchr (digits, line[j]), *b = strchr (digits, line[j+1]);
      if (!a || !b) return 2;
      ip[j/2] = (uint8_t) ((a-digits)*16 + (b-digits));
    }
    uint64_t hits = gfw_shadow_observe (&policy, &stats, ip, n/2);
    if (stats.skipped) return 3;
    if (!hits) putchar ('0');
    for (unsigned j = 0; hits; j++) {
      uint64_t bit = UINT64_C(1) << j;
      if (!(hits & bit)) continue;
      hits &= ~bit;
      printf ("%" PRIu32 "%s", policy.rules[j].sid, hits ? "," : "");
    }
    putchar ('\n');
  }
  return ferror (stdin) || fflush (stdout) || ferror (stdout);
}
