#ifndef GFW_NATIVE_FILE_H
#define GFW_NATIVE_FILE_H

// Narrow first-response HTTP/1 qualification profile. Never hash a
// fragment, unframed bytes or an object after a gap as a whole file.
// Header parsing and buffering are bounded, preallocated and per owner.
#include "gfw_native_index.h"

enum { GFW_HTTP_LIMIT=32768, GFW_HTTP_HEADER=4096, GFW_HTTP_SLOTS=64 };
typedef struct {
  uint8_t tuple[12];
  uint32_t first,used,body,expected;
  uint64_t seen_ms;
  uint8_t bytes[GFW_HTTP_LIMIT];
} gfw_http_object;
typedef struct {
  uint64_t complete,unsupported;
  gfw_http_object slots[GFW_HTTP_SLOTS];
} gfw_http_table;

static inline int gfw_http_prefix(const uint8_t *p,size_t n,const char *prefix)
{
  size_t len=strlen(prefix);
  if (len>n) return 0;
  for (size_t i=0;i<len;i++) if (gfw_fold(p[i])!=(uint8_t)prefix[i]) return 0;
  return 1;
}

// 0 incomplete, -1 unsupported, 1 exactly one Content-Length.
static inline int gfw_http_header(gfw_http_object *f)
{
  unsigned start=0;
  uint32_t len=0;
  for (unsigned i=0;i<f->used && i<GFW_HTTP_HEADER;i++) {
    if (f->bytes[i]!='\n') continue;
    if (i<=start || f->bytes[i-1]!='\r') return -1;
    const uint8_t *p=f->bytes+start;
    unsigned n=i-1-start;
    if (!start) {
      if (n!=15 || memcmp(p,"HTTP/1.1 200 OK",15)) return -1;
    } else if (!n) {
      if (!len || len>GFW_HTTP_LIMIT-i-1) return -1;
      f->body=i+1; f->expected=len+f->body;
      return 1;
    } else if (gfw_http_prefix(p,n,"content-length:")) {
      if (len) return -1;
      unsigned j=15;
      while (j<n && p[j]==' ') j++;
      for (;j<n;j++) {
        if (p[j]<'0' || p[j]>'9' || len>GFW_HTTP_LIMIT) return -1;
        len=10*len+(p[j]-'0');
      }
      if (!len) return -1;
    } else if (!gfw_http_prefix(p,n,"content-type:") && !gfw_http_prefix(p,n,"connection:"))
      return -1;
    for (unsigned j=0;j<n;j++) if (p[j]<32 || p[j]>126) return -1;
    start=i+1;
  }
  return f->used>=GFW_HTTP_HEADER ? -1:0;
}

// Feed one unfragmented IPv4 response segment. A new SYN/ACK is the only
// start point, including when a 4-tuple is reused. Return a complete body
// valid until the next call for this flow, or NULL.
static inline const uint8_t *
gfw_http_segment(gfw_http_table *t,const uint8_t *ip,unsigned n,uint64_t now,unsigned *size)
{
  if (n<40 || ip[0]!=0x45 || ip[9]!=6 || (ip[6]&0xbf) || ip[7] ||
      gfw_shadow_u16(ip+2)!=n) return NULL;
  const uint8_t *tcp=ip+20;
  unsigned hdr=4*(tcp[12]>>4), flags=tcp[13];
  if (hdr<20 || hdr>n-20) { t->unsupported++;return NULL; }
  uint32_t seq=gfw_shadow_u32(tcp+4);
  unsigned bytes=n-20-hdr;
  const uint8_t *tuple=ip+12;
  unsigned index=gfw_ioc_hash(6,0,tuple,12)%GFW_HTTP_SLOTS;
  gfw_http_object *f=t->slots+index;
  if ((flags&0x17)==0x12) {
    if (f->seen_ms && f->used) t->unsupported++;
    memcpy(f->tuple,tuple,12);
    f->used=f->body=f->expected=0;
    f->first=seq+1;f->seen_ms=now;
    if (bytes) goto fail;
    return NULL;
  }
  if (!f->seen_ms || memcmp(f->tuple,tuple,12)) {
    if (bytes) t->unsupported++;
    return NULL;
  }
  if ((flags&6) || !now || now-f->seen_ms>30000) goto fail;
  if (!bytes) {
    if (flags&1) goto fail;
    return NULL;
  }
  uint32_t offset=seq-f->first;
  if (offset>f->used || bytes>GFW_HTTP_LIMIT-offset) goto fail;
  unsigned overlap=f->used-offset;
  if (overlap>bytes) overlap=bytes;
  if (memcmp(f->bytes+offset,tcp+hdr,overlap)) goto fail;
  memcpy(f->bytes+offset+overlap,tcp+hdr+overlap,bytes-overlap);
  f->used+=bytes-overlap;
  f->seen_ms=now;
  if (!f->body && gfw_http_header(f)<0) goto fail;
  if (f->body && f->used>=f->expected) {
    if (f->used!=f->expected) goto fail;
    *size=f->expected-f->body;
    t->complete++;f->seen_ms=0;
    return f->bytes+f->body;
  }
  if (!(flags&1)) return NULL;
fail:
  t->unsupported++; f->seen_ms=0;
  return NULL;
}
#endif
