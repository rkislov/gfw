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
typedef struct {
  uint16_t used, remaining;
  uint8_t head[5], have, records, result;
  uint8_t hello[GT_MAX];
} gfw_tls_stream;
typedef struct {
  gfw_shadow_tcp_table tcp;
  uint64_t outcomes[GT_LIMIT+1], matches, alerts, multiple, incomplete;
  gfw_tls_stream stream[GFW_TCP_BUCKETS*GFW_TCP_WAYS];
} gfw_tls_table;
_Static_assert(sizeof(gfw_tls_table)<(12u<<20),"TLS table budget");

// Validate the entire extension vector before reporting any name. Reject
// repeated extensions, multiple names, and ambiguous or non-DNS host bytes.
static inline int
gfw_tls_hello(const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len)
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
          gfw_shadow_u16(p+i+3)!=bytes-5 || bytes>258) return GT_BAD;
      host=p+i+5;
      size=bytes-5;
    }
    i+=bytes;
  }
  if (ech) return GT_ECH;
  if (!host) return GT_NO_NAME;
  unsigned label=0;
  for (i=0;i<size;i++) {
    unsigned c=host[i];
    if (c=='.') {
      if (!label || host[i-1]=='-') return GT_BAD;
      label=0;
    } else {
      if (!(('a'<=c && c<='z') || ('A'<=c && c<='Z') ||
            ('0'<=c && c<='9') || (label && c=='-')) || ++label>63) return GT_BAD;
    }
  }
  if (!label || host[size-1]=='-') return GT_BAD;
  // Preserve case for rules without nocase. dotprefix is synthetic.
  name[0]='.';
  memcpy(name+1,host,size);
  *len=size+1;
  return GT_NAME;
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
    memcpy(s->hello+s->used,p,take);
    s->used+=take; s->remaining-=take;
    p+=take; n-=take;
    if (s->used && s->hello[0]!=1) return GT_BAD;
    if (s->used<4) continue;
    unsigned size=(unsigned)s->hello[1]<<16 | gfw_shadow_u16(s->hello+2);
    if (size>GT_MAX-4) return GT_LIMIT;
    if (!s->remaining && size+4<=s->used)
      return gfw_tls_hello(s->hello+4,size,name,len);
  }
  return GT_MORE;
}

// The caller owns this table and hit set. The TCP key includes both
// endpoints. Reusing an expired or closed slot never reuses SNI bytes.
static inline uint32_t
gfw_tls_scan(gfw_tls_table *t,const gfw_dns_index *db,const uint8_t *ip,
             size_t n,unsigned side,uint64_t now,gfw_dns_hits *hits)
{
  hits->count=0;
  memset(hits->used,0,sizeof hits->used);
  gfw_tcp_observation obs;
  uint64_t ignored;
  if (!gfw_shadow_tcp_observe(&t->tcp,NULL,ip,n,side,now,0,NULL,NULL,&ignored,&obs)) return 0;
  gfw_tls_stream *s=t->stream+obs.slot;
  if (obs.created || obs.closed) {
    if (!s->result && (s->used || s->have || s->remaining)) t->incomplete++;
    memset(s,0,offsetof(gfw_tls_stream,hello));
  }
  if (!obs.size || s->result) return 0;
  unsigned len;
  uint8_t name[254];
  s->result=gfw_tls_feed(s,obs.data,obs.size,name,&len);
  if (s->result) t->outcomes[s->result]++;
  if (s->result!=GT_NAME) return 0;
  uint32_t sid=gfw_name_match(db,ip+12,ip+16,name,len,hits);
  t->alerts+=hits->count;
  t->matches+=!!sid;
  t->multiple+=hits->count>1;
  return sid;
}
#endif
