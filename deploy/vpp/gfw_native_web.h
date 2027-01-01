#ifndef GFW_NATIVE_WEB_H
#define GFW_NATIVE_WEB_H
#include "gfw_native_flow.h"

// Observation only. A single pass over newly accepted client bytes advances
// the two-root AC cursor. Each SID needs only the latest occurrence start
// to decide membership in the trailing inline inspection window.
typedef struct {
  const gfw_uri_index *index;
  gfw_web_stream *stream;
  gfw_dns_hits *hits;
  unsigned scopes;
} gfw_web_scan;

static inline void gfw_web_emit(void *arg,uint32_t id,uint64_t end)
{
  gfw_web_scan *scan=arg;
  const gfw_dns_predicate *rule=scan->index->rules+id;
  if (!(scan->scopes&(1u<<rule->flags))) return;
  gfw_web_stream *s=scan->stream;
  if (!s) {
    // Older, verified retransmission. Inspect its own bytes, without
    // introducing a second copy into the contiguous stream.
    gfw_dns_record(scan->hits,id);
    return;
  }
  unsigned k=0;
  while (k<s->count && s->recent[k].id!=id) k++;
  if (k==GFW_WEB_RECENT) { s->deferred=1;return; }
  if (k==s->count) s->count++;
  s->recent[k].id=id;
  s->recent[k].start=(uint32_t)(end-rule->length);
}

static inline int
gfw_web_advance(gfw_web_scan *scan,const uint8_t *data,unsigned n)
{
  const gfw_uri_index *d=scan->index;
  gfw_mp_stream *cursor=&scan->stream->cursor;
  if (!d->raw_fast) return gfw_mp_scan(&d->raw,cursor,data,n,gfw_web_emit,scan);
  unsigned a=d->raw.active-1;
  unsigned state=cursor->at[a] ? cursor->at[a]:a+1;
  for (unsigned j=0;j<n;j++) {
    unsigned code=d->raw_fast[state][data[j]];
    state=code&255;
    if (code&0x8000) {
      for (unsigned k=state;k;k=d->raw.nodes[k].suffix)
        for (unsigned p=d->raw.nodes[k].emit;p;p=d->raw.out[p].next)
          gfw_web_emit(scan,d->raw.out[p].id,cursor->off+j+1);
    }
  }
  cursor->at[a]=state;
  cursor->off+=n;
  return 1;
}

static inline unsigned
gfw_web_raw(const gfw_uri_index *d,gfw_tls_stream *slot,const gfw_host_observation *o,
            const uint8_t *ip,gfw_dns_hits *hits,gfw_web_stats *stats)
{
  // All lengths and sequence numbers were verified by the TCP observer.
  const uint8_t *tcp=ip+4*(ip[0]&15u);
  unsigned port=gfw_shadow_u16(tcp+2);
  if (port!=80 && port!=8080) return 0;
  unsigned from_home=(gfw_shadow_u32(ip+12)&d->mask)==d->home;
  unsigned to_home=(gfw_shadow_u32(ip+16)&d->mask)==d->home;
  unsigned scopes=to_home ? (1u<<3)|(!from_home<<1) : from_home<<2;
  if (!(scopes&d->raw_scopes)) return 0;
  const uint8_t *data=tcp+4*(tcp[12]>>4);
  unsigned size=(unsigned)(ip+gfw_shadow_u16(ip+2)-data);
  gfw_web_stream *s=&slot->raw;
  stats->scanned++;
  stats->replays+=!!o->replay;
  hits->count=0;
  memset(hits->used,0,sizeof hits->used);
  gfw_web_scan scan={d,s,hits,scopes};
  if (s->deferred) goto incomplete;
  if (o->replay==2) {
    gfw_mp_stream cursor={0};
    scan.stream=NULL;
    if (!gfw_mp_scan(&d->raw,&cursor,data,size,gfw_web_emit,&scan)) goto incomplete;
  } else {
    if (o->fresh) {
      if (s->cursor.off+size>GFW_WEB_DEPTH) goto incomplete;
      unsigned end=(unsigned)s->cursor.off+size;
      unsigned left=end>GFW_WEB_WINDOW ? end-GFW_WEB_WINDOW:0;
      for (unsigned i=0;i<s->count;) {
        if (s->recent[i].start<left) s->recent[i]=s->recent[--s->count];
        else i++;
      }
      stats->bytes+=size;
      if (!gfw_web_advance(&scan,data,size) || s->deferred) goto incomplete;
    }
    for (unsigned i=0;i<s->count;i++) gfw_dns_record(hits,s->recent[i].id);
  }
  stats->alerts+=hits->count;
  return hits->count;
incomplete:
  s->deferred=1;
  stats->deferred++;
  return 0;
}

// Merge positions, not SIDs. Host, URI and stream rules may be interleaved.
// Leave the TLS label intact when both projections observe the same packet.
static inline int
gfw_web_match(const gfw_uri_index *d,gfw_tls_table *table,const gfw_host_observation *o,
              const uint8_t *ip,const gfw_dns_hits *hits,unsigned http,gfw_uri_work *w,
              gfw_uri_stats *uri,gfw_web_stats *raw)
{
  if (!o->slot_plus_one) return 0;
  gfw_tls_stream *s=table->stream+o->slot_plus_one-1;
  if (o->reply_size && d->reads)
    return gfw_flow_response(d,s,ip,o->reply_size,&w->combined,uri)!=0;
  int parsed=o->line_end || (hits->count && http);
  if (parsed) gfw_uri_match(d,o->line_end?s:NULL,ip,hits,w,uri);
  if (!d->raw.ready || (!o->fresh && !o->replay) ||
      !gfw_web_raw(d,s,o,ip,&w->candidates,raw)) return parsed;
  if (hits->count && !http) {
    table->tls.omitted+=w->candidates.count;
    return 0;
  }
  if (!parsed || !w->combined.count) {
    w->combined=w->candidates;
    return 2;
  }
  raw->overlap++;
  for (unsigned i=0;i<sizeof w->candidates.used/sizeof *w->candidates.used;i++)
    for (uint64_t a=w->candidates.used[i];a;a&=a-1) {
      unsigned word=64*i+__builtin_ctzll(a);
      for (uint64_t b=w->candidates.words[word];b;b&=b-1)
        gfw_dns_record(&w->combined,64*word+__builtin_ctzll(b));
    }
  return 3;
}
#endif
