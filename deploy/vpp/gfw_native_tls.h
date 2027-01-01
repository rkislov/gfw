#ifndef GFW_NATIVE_TLS_H
#define GFW_NATIVE_TLS_H
#include <stddef.h>

#include "gfw_native_index.h"
#include "gfw_shadow_tcp.h"

// First cleartext ClientHello on an established IPv4 TCP stream. Only
// application bytes accepted by the shared TCP observer may enter here.
// This is an alert-only projection. No decryption or inference from IPs.
enum { GT_MORE, GT_OTHER, GT_NAME, GT_NO_NAME, GT_ECH, GT_BAD, GT_LIMIT };
enum { GT_MAX=8192, GT_RECORDS=32 };
// Per-stream cursor for the GFUC projection. Retain offsets only, never
// borrowed VPP packet pointers. Saturation is reported as incomplete.
enum { GFW_WEB_RECENT=16, GFW_WEB_WINDOW=2560, GFW_WEB_DEPTH=1u<<20 };
typedef struct {
  gfw_mp_stream cursor;
  struct { uint32_t id,start; } recent[GFW_WEB_RECENT];
  unsigned count, deferred;
} gfw_web_stream;
typedef struct {
  uint16_t used, remaining,first_size,line_end;
  uint8_t head[5], have, records, result;
  uint8_t http, extra,uri_wait,headers,uri_pending;
  gfw_web_stream raw;
  // GFUD owns the unused tail of payload for the first marked response.
  uint64_t bits;
  uint16_t reply_used,reply_line,reply_header,reply_length,reply_status;
  uint8_t reply_done;
  uint8_t payload[GT_MAX];
} gfw_tls_stream;
#include "gfw_native_host.h"

typedef struct {
  uint64_t outcomes[GT_LIMIT+1], matches, alerts, multiple, incomplete, extra, omitted, reply_incomplete;
} gfw_host_stats;

typedef struct {
  gfw_shadow_tcp_table tcp;
  gfw_host_stats tls,http;
  gfw_tls_stream stream[GFW_TCP_BUCKETS*GFW_TCP_WAYS];
} gfw_tls_table;
_Static_assert(sizeof(gfw_tls_table)<(12u<<20),"TLS table budget");

// Validate the entire extension vector before reporting any name. Reject
// repeated extensions, multiple names, and ambiguous or non-DNS host bytes.
static inline int
gfw_tls_hello_parse(const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len,int strip_root,int outer_app)
{
  *len=0;
  if (n<35 || p[0]!=3 || p[1]<1 || p[1]>3 || p[34]>32) return GT_BAD;
  unsigned i=35+p[34];
  if (i+2>n) return GT_BAD;
  unsigned ciphers=gfw_shadow_u16(p+i);
  if (!ciphers || (ciphers&1) || i+2+ciphers>=n) return GT_BAD;
  i+=2+ciphers;
  unsigned methods=p[i++];
  if (!methods || i+methods>n) return GT_BAD;
  i+=methods;
  if (i==n) return GT_NO_NAME;
  if (i+2>n || gfw_shadow_u16(p+i)!=n-i-2) return GT_BAD;
  i+=2;
  const uint8_t *host=NULL;
  uint16_t seen[128];
  unsigned count=0, size=0, ech=0;
  while (i<n) {
    if (n-i<4) return GT_BAD;
    unsigned kind=gfw_shadow_u16(p+i), bytes=gfw_shadow_u16(p+i+2);
    i+=4;
    if (bytes>n-i) return GT_BAD;
    if (count>=128) return GT_LIMIT;
    for (unsigned j=0;j<count;j++) if (seen[j]==kind) return GT_BAD;
    seen[count++]=kind;
    if (kind==0xfe0d) ech=1;
    if (kind==0) {
      if (bytes<6 || gfw_shadow_u16(p+i)!=bytes-2 || p[i+2]!=0 ||
          gfw_shadow_u16(p+i+3)!=bytes-5 || bytes>258u+(unsigned)strip_root) return GT_BAD;
      host=p+i+5;
      size=bytes-5;
    }
    i+=bytes;
  }
  if (ech && !outer_app) return GT_ECH;
  if (outer_app && !ech) return GT_BAD;
  if (!host) return GT_NO_NAME;
  if (strip_root && size && host[size-1]=='.') size--;
  return gfw_visible_name(host,size,0,name,len);
}

static inline int
gfw_tls_hello_mode(const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len,int strip_root)
{
  return gfw_tls_hello_parse(p,n,name,len,strip_root,0);
}

static inline int
gfw_tls_hello(const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len)
{
  return gfw_tls_hello_mode(p,n,name,len,0);
}

// Consume split record headers and handshake bodies in one pass. No packet
// pointers survive this call. Wait for the full closing TLS record.
static inline int
gfw_tls_feed(gfw_tls_stream *s,const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len)
{
  *len=0;
  while (n) {
    if (!s->remaining) {
      if (!s->have && *p!=22) return s->records ? GT_BAD : GT_OTHER;
      while (n && s->have<5) {s->head[s->have++]=*p++;n--;}
      if (s->have<5) return GT_MORE;
      s->have=0;
      if (++s->records>GT_RECORDS) return GT_LIMIT;
      if (s->head[1]!=3 || s->head[2]>3) return GT_BAD;
      s->remaining=gfw_shadow_u16(s->head+3);
      if (!s->remaining || s->remaining>16384) return GT_BAD;
      if (s->remaining>GT_MAX-s->used) return GT_LIMIT;
    }
    unsigned take=n<s->remaining ? n:s->remaining;
    memcpy(s->payload+s->used,p,take);
    s->used+=take; s->remaining-=take;
    p+=take; n-=take;
    if (s->used && s->payload[0]!=1) return GT_BAD;
    if (s->used<4) continue;
    unsigned size=(unsigned)s->payload[1]<<16 | gfw_shadow_u16(s->payload+2);
    if (size>GT_MAX-4) return GT_LIMIT;
    if (!s->remaining && size+4<=s->used)
      return gfw_tls_hello(s->payload+4,size,name,len);
  }
  return GT_MORE;
}

typedef struct {
  unsigned outcome,http,len,split,line_end;
  // Zero means the TCP observer could not certify this packet. Preserve
  // lifecycle metadata for both directions even without new payload.
  unsigned slot_plus_one,created,closed;
  unsigned fresh,replay,reply_size;
  uint8_t name[254];
} gfw_host_observation;

// Keep the ET buffer and counters intact. Linux accepts a final DNS root
// dot, but only one complete ClientHello in the first record.
static inline void
gfw_host_project(gfw_host_observation *o,const gfw_tls_stream *s,unsigned len,unsigned version)
{
  o->http=s->http;
  o->outcome=s->result;
  if (!s->http && s->result!=GT_OTHER && s->result!=GT_MORE &&
      (s->records!=1 || s->remaining || s->used<4 || s->payload[0]!=1 ||
       s->payload[1] || gfw_shadow_u16(s->payload+2)+4!=s->used)) {
    o->outcome=GT_LIMIT;
  } else if (s->result==GT_BAD) {
    o->outcome=s->http ? gfw_host_request(version,s->payload,s->used,o->name,&len,1,NULL):
                         gfw_tls_hello_mode(s->payload+4,s->used-4,o->name,&len,1);
  }
  o->len=o->outcome==GT_NAME ? len:0;
}

// Only a contiguous HTTP request retains the original wire bytes. TLS
// removes record headers, and after extra data the offsets no longer align.
static inline int
gfw_http_history(const void *ctx,unsigned slot,uint32_t back,const uint8_t *data,unsigned n)
{
  const gfw_tls_table *t=ctx;
  const gfw_tls_stream *s=t->stream+slot;
  return s->http && !s->extra && (s->result==GT_MORE || s->result==GT_NAME) &&
         n<=back && back<=s->used && !memcmp(s->payload+(s->used-back),data,n);
}

// The caller owns this table and hit set. The TCP key includes both
// endpoints. Reusing an expired or closed slot never reuses SNI bytes.
static inline uint32_t
gfw_host_scan_observed(gfw_tls_table *t,const gfw_dns_index *tls,const gfw_dns_index *http,
              const uint8_t *ip,size_t n,unsigned side,uint64_t now,gfw_dns_hits *hits,
              unsigned *is_http,gfw_host_observation *observed)
{
  if (observed) { observed->outcome=GT_MORE; observed->slot_plus_one=0; observed->line_end=0;
                  observed->fresh=observed->replay=observed->reply_size=0; }
  *is_http=0;
  hits->count=0;
  memset(hits->used,0,sizeof hits->used);
  gfw_tcp_observation obs;
  uint64_t ignored;
  if (!gfw_shadow_tcp_observe_history(&t->tcp,NULL,ip,n,side,now,0,NULL,NULL,&ignored,&obs,gfw_http_history,t)) return 0;
  if (observed) {
    observed->slot_plus_one=obs.slot+1;
    observed->created=obs.created;
    observed->closed=obs.closed;
    observed->fresh=obs.size;
    observed->replay=obs.replay;
    observed->reply_size=obs.reply_size;
  }
  gfw_tls_stream *s=t->stream+obs.slot;
  if (obs.created || obs.closed) {
    if (s->reply_used && !s->reply_done) t->http.reply_incomplete++;
    if (!s->result && (s->used || s->have || s->remaining)) {
      if (s->http) t->http.incomplete++;
      else t->tls.incomplete++;
    }
    memset(s,0,offsetof(gfw_tls_stream,payload));
  }
  if (!obs.size) return 0;
  if (!s->first_size) s->first_size=obs.size;
  if (s->result) {
    if (s->http && !s->extra) { t->http.extra++; s->extra=1; }
    return 0;
  }
  // HTTP and TLS share the very same TCP observation and 8 KiB slot.
  // Choose only on the first byte. Never rescan opaque data for Host.
  if (!s->used && !s->have && !s->records && http && (*obs.data=='G' || *obs.data=='H' || *obs.data=='P')) {
    s->http=1;
    t->tls.outcomes[GT_OTHER]++;
  }
  gfw_host_stats *stats=s->http ? &t->http:&t->tls;
  if (observed) observed->split=s->http && s->used;
  unsigned len=0;
  uint8_t local[254];
  uint8_t *name=observed ? observed->name:local;
  unsigned prior=s->line_end && !s->uri_wait;
  s->result=s->http ? gfw_host_feed(http->http_version,s,obs.data,obs.size,name,&len):
                      gfw_tls_feed(s,obs.data,obs.size,name,&len);
  if (observed && (!prior || (s->uri_pending && s->result==GT_NAME)) && !s->uri_wait) observed->line_end=s->line_end;
  if (s->result) stats->outcomes[s->result]++;
  if (observed && s->result)
    gfw_host_project(observed,s,len,http ? http->http_version:0);
  if (s->result!=GT_NAME) return 0;
  *is_http=s->http;
  const gfw_dns_index *db=s->http ? http:tls;
  if (!db) return 0;
  uint32_t sid=gfw_name_match_headers(db,ip+12,ip+16,name,len,hits,s->headers);
  stats->alerts+=hits->count;
  stats->matches+=!!sid;
  stats->multiple+=hits->count>1;
  return sid;
}
static inline uint32_t
gfw_host_scan(gfw_tls_table *t,const gfw_dns_index *tls,const gfw_dns_index *http,
              const uint8_t *ip,size_t n,unsigned side,uint64_t now,gfw_dns_hits *hits,
              unsigned *is_http)
{
  return gfw_host_scan_observed(t,tls,http,ip,n,side,now,hits,is_http,NULL);
}
#endif
