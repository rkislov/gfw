#ifndef GFW_NATIVE_FILE_H
#define GFW_NATIVE_FILE_H

// First HTTP/1.1 response, on one owner, with bounded TCP history. Never
// retain packet pointers. Only a complete, unambiguous object can publish
// a digest. The consumer must discard partial state on a new offset zero.
#include "gfw_native_index.h"
#include <stddef.h>

enum {
  GFW_HTTP_WINDOW=32768, GFW_HTTP_HEADER=4096, GFW_HTTP_BODY=8u<<20,
  GFW_HTTP_WIRE=2*GFW_HTTP_BODY, GFW_HTTP_SLOTS=64, GFW_HTTP_WAYS=4
};
enum {
  GH_HEAD, GH_LENGTH, GH_SIZE, GH_SIZE_LF, GH_CHUNK, GH_CR, GH_LF,
  GH_LAST_CR, GH_LAST_LF, GH_END, GH_INVALID
};

typedef struct {
  uint64_t seen_ms;
  uint8_t tuple[12];
  uint32_t first,used,high,fin,length,remaining;
  uint8_t phase,digits,chunked;
  // Only used while high > used. The common in-order case does not
  // initialise or iterate this bitmap.
  uint8_t pending[GFW_HTTP_WINDOW/8];
  uint8_t bytes[GFW_HTTP_WINDOW];
} gfw_http_object;
typedef struct {
  uint64_t complete,unsupported,chunked,reordered,repeated,conflicts,body_bytes;
  gfw_http_object slots[GFW_HTTP_SLOTS];
} gfw_http_table;
typedef void (*gfw_http_consume)(unsigned slot,unsigned offset,const uint8_t *p,unsigned n);

static inline int gfw_http_eq(const uint8_t *p,unsigned n,const char *s)
{
  if (strlen(s)!=n) return 0;
  for (unsigned i=0;i<n;i++) if (gfw_fold(p[i])!=(uint8_t)s[i]) return 0;
  return 1;
}

// Parse once at CRLF CRLF. RFC 9112, deliberately strict subset: no
// extension codings, content transformations, folded fields or trailers.
static inline int gfw_http_header(gfw_http_object *f)
{
  unsigned start=0;
  for (unsigned i=0;i<f->used;i++) {
    if (f->bytes[i]!='\n') continue;
    if (i<=start || f->bytes[i-1]!='\r') return 0;
    const uint8_t *p=f->bytes+start;
    unsigned n=i-1-start;
    if (!start) {
      if (n!=15 || memcmp(p,"HTTP/1.1 200 OK",15)) return 0;
    } else if (!n) {
      if (!f->remaining && !f->chunked) return 0;
      f->phase=f->chunked?GH_SIZE:GH_LENGTH;
      return 1;
    } else {
      unsigned key=0;
      while (key<n && p[key]!=':') key++;
      if (!key || key==n) return 0;
      unsigned j=key+1;
      for (unsigned k=j;k<n;k++)
        if ((p[k]<32 && p[k]!='\t') || p[k]>126) return 0;
      while (j<n && (p[j]==' ' || p[j]=='\t')) j++;
      while (j<n && (p[n-1]==' ' || p[n-1]=='\t')) n--;
      if (gfw_http_eq(p,key,"content-length")) {
        if (f->remaining || f->chunked) return 0;
        for (;j<n;j++) {
          if (p[j]<'0' || p[j]>'9') return 0;
          f->remaining=f->remaining*10u+p[j]-'0';
          if (f->remaining>GFW_HTTP_BODY) return 0;
        }
        if (!f->remaining) return 0;
      } else if (gfw_http_eq(p,key,"transfer-encoding")) {
        if (f->remaining || f->chunked || !gfw_http_eq(p+j,n-j,"chunked")) return 0;
        f->chunked=1;
      } else if (!gfw_http_eq(p,key,"content-type") && !gfw_http_eq(p,key,"connection") &&
                 !gfw_http_eq(p,key,"date") && !gfw_http_eq(p,key,"server"))
        return 0;
    }
    start=i+1;
  }
  return 0;
}

// Consume a contiguous TCP prefix once. No chunk metadata is passed to the
// consumer, even when CR/LF, the size, or the data straddle the ring seam.
static inline int
gfw_http_feed(gfw_http_object *f,unsigned slot,unsigned end,gfw_http_consume consume)
{
  while (f->used<end) {
    unsigned at=f->used%GFW_HTTP_WINDOW;
    if (f->phase==GH_LENGTH || f->phase==GH_CHUNK) {
      unsigned n=end-f->used;
      if (n>f->remaining) n=f->remaining;
      if (n>GFW_HTTP_WINDOW-at) n=GFW_HTTP_WINDOW-at;
      consume(slot,f->length,f->bytes+at,n);
      f->used+=n;
      f->length+=n;
      f->remaining-=n;
      if (!f->remaining) f->phase=f->chunked?GH_CR:GH_END;
      continue;
    }
    uint8_t c=f->bytes[at];
    f->used++;
    switch (f->phase) {
    case GH_HEAD:
      if (f->used>=4 && c=='\n' && !memcmp(f->bytes+f->used-4,"\r\n\r\n",4)) {
        if (!gfw_http_header(f)) return 0;
      } else if (f->used>=GFW_HTTP_HEADER) return 0;
      break;
    case GH_SIZE:
      if (c=='\r' && f->digits) { f->phase=GH_SIZE_LF; break; }
      c=gfw_fold(c);
      if (c>='0' && c<='9') c-='0';
      else if (c>='a' && c<='f') c=c-'a'+10;
      else return 0;
      if (++f->digits>8) return 0;
      f->remaining=f->remaining*16u+c;
      if (f->remaining>GFW_HTTP_BODY-f->length) return 0;
      break;
    case GH_SIZE_LF:
      if (c!='\n') return 0;
      f->phase=f->remaining?GH_CHUNK:GH_LAST_CR;
      f->digits=0;
      break;
    case GH_CR: case GH_LAST_CR:
      if (c!='\r') return 0;
      f->phase=f->phase==GH_CR?GH_LF:GH_LAST_LF;
      break;
    case GH_LF: case GH_LAST_LF:
      if (c!='\n') return 0;
      f->phase=f->phase==GH_LF?GH_SIZE:GH_END;
      break;
    default: return 0; // bytes past the first object
    }
  }
  return 1;
}

// 1 on acceptance, 0 outside the retained window, -1 on conflicting data.
// The window covers both outstanding holes and already consumed history.
static inline int
gfw_http_store(gfw_http_table *t,gfw_http_object *f,unsigned at,const uint8_t *p,
               unsigned n,unsigned *end)
{
  if (at>GFW_HTTP_WIRE || n>GFW_HTTP_WIRE-at ||
      at+GFW_HTTP_WINDOW<f->high || at+n>f->used+GFW_HTTP_WINDOW) return 0;
  int repeated=0;
  while (at<f->used && n) {
    unsigned k=at%GFW_HTTP_WINDOW, take=f->used-at;
    if (take>n) take=n;
    if (take>GFW_HTTP_WINDOW-k) take=GFW_HTTP_WINDOW-k;
    if (memcmp(f->bytes+k,p,take)) return -1;
    repeated=1;
    at+=take; p+=take; n-=take;
  }
  *end=f->used;
  if (n && at==f->used && f->high==at) {
    unsigned k=at%GFW_HTTP_WINDOW, first=GFW_HTTP_WINDOW-k;
    if (first>n) first=n;
    memcpy(f->bytes+k,p,first);
    if (first<n) memcpy(f->bytes,p+first,n-first);
    *end=f->high=at+n;
  } else if (n) {
    if (at>f->used) t->reordered++;
    if (f->high==f->used) memset(f->pending,0,sizeof f->pending);
    if (at+n>f->high) f->high=at+n;
    for (unsigned i=0;i<n;i++) {
      unsigned k=(at+i)%GFW_HTTP_WINDOW, mask=1u<<(k&7);
      if (f->pending[k>>3]&mask) {
        if (f->bytes[k]!=p[i]) return -1;
        repeated=1;
      } else {
        f->pending[k>>3]|=mask;
        f->bytes[k]=p[i];
      }
    }
    while (*end<f->high) {
      unsigned k=*end%GFW_HTTP_WINDOW, mask=1u<<(k&7);
      if (!(f->pending[k>>3]&mask)) break;
      f->pending[k>>3]&=~mask;
      (*end)++;
    }
  }
  if (repeated) t->repeated++;
  return 1;
}

// Called for unfragmented IPv4 responses. Return the completed slot plus
// one exactly once. SYN/ACK is the only supported stream start. A failed
// stream stays failed until a new connection, even across retransmits.
static inline unsigned
gfw_http_segment(gfw_http_table *t,const uint8_t *ip,unsigned n,uint64_t now,gfw_http_consume consume)
{
  if (n<40 || ip[0]!=0x45 || ip[9]!=6 || (ip[6]&0xbf) || ip[7] ||
      gfw_shadow_u16(ip+2)!=n) return 0;
  const uint8_t *tcp=ip+20, *tuple=ip+12;
  unsigned hdr=4*(tcp[12]>>4), flags=tcp[13];
  uint32_t seq=gfw_shadow_u32(tcp+4);
  unsigned start=gfw_ioc_hash(6,0,tuple,12)%(GFW_HTTP_SLOTS/GFW_HTTP_WAYS)*GFW_HTTP_WAYS;
  gfw_http_object *f=NULL, *idle=NULL;
  for (unsigned i=0;i<GFW_HTTP_WAYS;i++) {
    gfw_http_object *slot=&t->slots[start+i];
    if (slot->seen_ms && !memcmp(slot->tuple,tuple,12)) { f=slot; break; }
    if (!idle || slot->seen_ms<idle->seen_ms) idle=slot;
  }
  if ((flags&0x17)==0x12) {
    if (f && f->first==seq+1 && now-f->seen_ms<=30000) return 0;
    if (!f) f=idle;
    if (f->seen_ms && f->phase<GH_END) t->unsupported++;
    memset(f,0,offsetof(gfw_http_object,pending));
    memcpy(f->tuple,tuple,12);
    f->first=seq+1; f->seen_ms=now;
    if (hdr<20 || hdr!=n-20 || !now || flags&32) goto fail;
    return 0;
  }
  if (!f) {
    if (hdr<20 || hdr!=n-20) t->unsupported++;
    return 0;
  }
  if (f->phase==GH_INVALID) return 0;
  if (hdr<20 || hdr>n-20) goto fail;
  unsigned bytes=n-20-hdr, at=seq-f->first;
  if (f->phase==GH_END) {
    // A retransmit cannot publish a second digest. Still account for
    // ambiguous bytes after completion, including those outside history.
    if (bytes) {
      if (at>=f->used || bytes>f->used-at) goto fail;
      unsigned end;
      int ok=gfw_http_store(t,f,at,tcp+hdr,bytes,&end);
      if (ok<0) t->conflicts++;
      if (ok!=1) goto fail;
    }
    return 0;
  }
  if ((flags&0x26) || !(flags&16) || !now || now-f->seen_ms>30000) goto fail;
  if (!bytes && !(flags&1)) return 0;
  if (at>GFW_HTTP_WIRE || bytes>GFW_HTTP_WIRE-at) goto fail;
  unsigned last=at+bytes;
  if (f->fin && last>f->fin) goto fail;
  if (flags&1) {
    if (!last || last<f->high || (f->fin && f->fin!=last)) goto fail;
    f->fin=last;
  }
  unsigned end;
  int ok=gfw_http_store(t,f,at,tcp+hdr,bytes,&end);
  if (ok<0) t->conflicts++;
  unsigned slot=(unsigned)(f-t->slots);
  if (ok!=1 || !gfw_http_feed(f,slot,end,consume)) goto fail;
  f->seen_ms=now;
  if (f->phase==GH_END) {
    if (!f->length || f->used!=f->high || (f->fin && f->fin!=f->used)) goto fail;
    t->complete++;
    t->body_bytes+=f->length;
    t->chunked+=f->chunked;
    return slot+1;
  }
  if (!f->fin || f->used<f->fin) return 0;
fail:
  t->unsupported++;
  f->phase=GH_INVALID;
  return 0;
}
#endif
