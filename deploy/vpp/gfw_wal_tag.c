// Optional x86-64 qualification object. Only this file is built with
// -msha -mssse3 -msse4.2 -mno-popcnt. The caller checks CPUID before the first call.
#if !defined(__x86_64__) || !defined(__SHA__) || !defined(__SSSE3__) || !defined(__SSE4_2__)
#error "build the optional WAL tag object with SHA, SSSE3 and SSE4.2"
#endif
#include <vppinfra/crypto/sha2.h>

__attribute__((visibility("hidden"))) void
gfw_wal_tag_sha256(const u8 *src,u8 *digest)
{
  clib_sha256((u8 *)src,16,digest);
}
