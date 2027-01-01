#ifndef GFW_NATIVE_URI_H
#define GFW_NATIVE_URI_H
#include "gfw_native_tls.h"

#include "gfw_regex.h"

// GFUB. The byte DFA and exclusion strings are immutable after loading.
// Only matching anchor candidates consult the sparse condition table.
typedef struct {
  gfw_rx suffix;
  const uint8_t *header,*hosts,*setter;
  unsigned within;
} gfw_uri_condition;

static inline const uint8_t *
gfw_uri_load_condition(gfw_uri_condition *c,const uint8_t *p,const uint8_t *end,
                       unsigned sid,unsigned parts,unsigned criteria,const uint8_t *last)
{
  if (end-p<4 || !last || gfw_shadow_u16(last+2)==UINT16_MAX) return NULL;
  c->within=gfw_shadow_u16(p);p+=2;
  if (c->within && (parts!=2 || !(criteria&32) || !gfw_shadow_u16(last+2) ||
                    c->within>GT_MAX || c->within<last[0])) return NULL;
  if (*p>64 || end-p<2+*p) return NULL;
  if (*p) c->header=p;
  unsigned word=*p++;
  for (unsigned i=0;i<word;i++) {
    unsigned v=gfw_host_lower(*p++);
    if (!(('a'<=v && v<='z') || ('0'<=v && v<='9'))) return NULL;
  }
  if (*p>8) return NULL;
  if (*p) c->hosts=p;
  unsigned hosts=*p++;
  for (unsigned i=0;i<hosts;i++) {
    if (p==end || !*p || *p>253 || end-p<1+*p) return NULL;
    unsigned len=*p++;
    for (unsigned j=0;j<len;j++) {
      unsigned v=*p++;
      if (!(('a'<=v && v<='z') || ('0'<=v && v<='9') || v=='.' || v=='-')) return NULL;
    }
  }
  if (end-p<4) return NULL;
  uint32_t size=gfw_shadow_u32(p);p+=4;
  if (size>(size_t)(end-p) || !gfw_rx_build(&c->suffix,p,size) ||
      c->suffix.count!=1 || c->suffix.ids[0]!=sid) return NULL;
  unsigned accepting=0;
  for (unsigned i=0;i<c->suffix.states;i++) {
    if (c->suffix.masks[i].accept) return NULL; // only an end anchor may emit
    accepting|=c->suffix.masks[i].final;
  }
  return accepting?p+size:NULL;
}

static inline int
gfw_uri_exclusions(const gfw_uri_condition *c,const gfw_tls_stream *s)
{
  if (c->hosts) {
    uint8_t name[254];
    unsigned len;
    if (gfw_host_request(8,s->payload,s->used,name,&len,0,NULL)!=GT_NAME) return 0;
    const uint8_t *p=c->hosts+1;
    for (unsigned i=0;i<c->hosts[0];i++,p+=1+p[0])
      if (p[0]<len && !memcmp(name+len-p[0],p+1,p[0])) return 0; // omit synthetic dot
  }
  if (c->header) {
    // GT_NAME guarantees complete, unambiguous CRLF-delimited headers.
    // libhtp has a separate request Cookie buffer.
    unsigned n=c->header[0];
    for (unsigned pos=s->line_end;pos<s->used && s->payload[pos]!='\r';) {
      unsigned start=pos;
      while (pos<s->used && s->payload[pos]!='\r') pos++;
      const uint8_t *line=s->payload+start;
      unsigned len=pos-start;
      pos+=2;
      if (len>=7 && gfw_header_is(line,7,"cookie:")) continue;
      for (unsigned j=0;j+n<=len;j++)
        if (line[j]==c->header[1] && !memcmp(line+j,c->header+1,n)) return 0;
    }
  }
  return 1;
}

// GFU8, GFU9, GFUA and GFUB augment GFH8. All offsets are into one immutable policy image.
// GFUA reuses the otherwise unused length and size fields of URI predicates
// for the extension bitmap and exclusive lower bound on normalized URI size.
enum { GFW_URI_RAW_LINE=1, GFW_URI_LONGER=2, GFW_URI_EXTERNAL_ANY=4 };
// One longest anchor per rule feeds the shared GFW multiple-pattern scanner.
typedef struct {
  gfw_mp mp,raw;
  uint16_t (*raw_fast)[256];
  unsigned raw_scopes;
  uint8_t *image;
  uint32_t *offset,*host_ids;
  gfw_dns_predicate *rules;
  gfw_uri_condition **conditions;
  uint32_t count,unsupported,home,mask,extensions;
  uint64_t writers,readers;
  unsigned sets,reads,reply_ids[64];
} gfw_uri_index;
typedef struct { uint64_t checked,skipped,matched,alerts,overlap,sets,reply_alerts,deferred; } gfw_uri_stats;
typedef struct { uint64_t scanned,bytes,replays,alerts,overlap,deferred; } gfw_web_stats;
typedef struct { gfw_dns_hits candidates,combined; uint8_t scratch[GT_MAX]; } gfw_uri_work;

static inline void gfw_uri_free(gfw_uri_index *d)
{
  gfw_mp_free(&d->mp);
  gfw_mp_free(&d->raw);
  free(d->raw_fast);
  if (d->conditions) {
    for (unsigned i=0;i<d->count;i++) if (d->conditions[i]) {
      gfw_rx_free(&d->conditions[i]->suffix);
      free(d->conditions[i]);
    }
    free(d->conditions);
  }
  free(d->rules);free(d->image);free(d->offset);free(d->host_ids);
  memset(d,0,sizeof *d);
}

static inline int gfw_uri_sid_cmp(const void *a,const void *b)
{
  uint32_t x=*(const uint32_t *)a,y=*(const uint32_t *)b;
  return (x>y)-(x<y);
}

// Check all Host positions, address scope and snapshot size before accepting
// a pair of indexes. Duplicated SIDs across the two buffers are invalid.
static inline int
gfw_uri_build(gfw_uri_index *d,const uint8_t *image,size_t n,const gfw_dns_index *host)
{
  if (!d || d->image || !host || !host->rules || host->http_version!=8 ||
      !image || n<20 || n>(16u<<20) || (memcmp(image,"GFU8",4) && memcmp(image,"GFU9",4) && memcmp(image,"GFUA",4) && memcmp(image,"GFUB",4) && memcmp(image,"GFUC",4) && memcmp(image,"GFUD",4)) ||
      !image[16] || image[16]>32 || image[17]>64 || (image[3]!='D' && image[17])) return 0;
  unsigned streams=gfw_shadow_u16(image+18);
  unsigned readers=image[17];
  if (image[3]!='D' && (image[3]=='C')!=!!streams) return 0;
  unsigned count=gfw_shadow_u32(image+4),unsupported=gfw_shadow_u32(image+8);
  unsigned hosts=host->mp.count;
  if (count<=hosts+streams+readers || count>GFW_MP_MAX_IDS ||
      (uint64_t)count+unsupported!=(uint64_t)hosts+host->unsupported ||
      gfw_shadow_u32(image+12)!=host->home || (UINT32_MAX<<(32-image[16]))!=host->mask) return 0;
  uint32_t *sids=calloc(count,sizeof *sids);
  d->rules=calloc(count,sizeof *d->rules);
  d->offset=calloc(count,sizeof *d->offset);
  d->host_ids=calloc(hosts,sizeof *d->host_ids);
  d->image=malloc(n);
  if (!sids || !d->rules || !d->offset || !d->host_ids || !d->image ||
      !gfw_mp_init(&d->mp,count-hosts-streams-readers) ||
      (streams && !gfw_mp_init(&d->raw,streams))) goto fail;
  d->count=count;
  if (image[3]>='B' && !(d->conditions=calloc(count,sizeof *d->conditions))) goto fail;
  memcpy(d->image,image,n);
  const uint8_t *p=d->image+20,*end=d->image+n;
  unsigned k=0;
  for (unsigned id=0;id<count;id++) {
    if (end-p<5 || (image[3]=='8' ? p[0]>2 : (image[3]=='9' && p[0]>127) || (p[0] && !(p[0]&3))) ||
        !(sids[id]=gfw_shadow_u32(p+1))) goto fail;
    d->rules[id].sid=sids[id];
    if (!p[0]) {
      if (k>=hosts || host->rules[k].sid!=sids[id]) goto fail;
      d->host_ids[k++]=id;
      p+=5;
      continue;
    }
    if (end-p<6) goto fail;
    if (p[5]==32) {
      // TCP rule in source order. The raw MPM has its own cursor and never
      // examines normalized URI bytes or server replies.
      if (!streams || p[0]>3 || end-p<8 || !p[6] || p[7]>1 || end-p<8+p[6]) goto fail;
      for (unsigned j=0;j<p[6];j++)
        if (p[8+j]<32 || p[8+j]>126 || p[8+j]=='|' || p[8+j]=='"' || p[8+j]=='\\') goto fail;
      if (!gfw_mp_add(&d->raw,p+8,p[6],p[7],id)) goto fail;
      d->raw_scopes|=1u<<p[0];
      d->rules[id].flags=p[0];
      d->rules[id].length=p[6];
      p+=8+p[6];
      continue;
    }
    if (p[5]==33) {
      // Response predicate. Retain its exact position even if it precedes
      // the request setter in the policy.
      if (d->reads>=readers || end-p<11 || p[0]>3 || p[6]>=64 ||
          gfw_shadow_u16(p+7)<200 || gfw_shadow_u16(p+7)>599 ||
          p[9]>1 || (!p[10] && p[9]) || p[10]>128 || end-p<11+p[10]) goto fail;
      for (unsigned j=0;j<p[10];j++) if (p[11+j]<32 || p[11+j]>126) goto fail;
      d->readers|=UINT64_C(1)<<p[6];
      d->reply_ids[d->reads++]=id;
      d->offset[id]=p-d->image;
      p+=11+p[10];
      continue;
    }
    unsigned parts=p[5]&15,compound=p[5]&128,setter=p[5]&16;
    if ((p[5]&32) || (setter && image[3]!='D')) goto fail;
    if (!parts || parts>8 || ((p[5]&192) && image[3]<'B') ||
        ((p[5]&64) && (p[0]&3)!=2)) goto fail;
    d->offset[id]=p-d->image;
    const uint8_t *anchor=NULL,*prior=NULL;
    unsigned criteria=p[0];
    p+=6;
    for (unsigned j=0;j<parts;j++) {
      if (end-p<4 || !p[0] || end-p<4+p[0] || p[1]>1) goto fail;
      unsigned distance=gfw_shadow_u16(p+2);
      if (distance==UINT16_MAX) {
        if ((criteria&32) || j<2 || j+1!=parts || !prior || gfw_shadow_u16(prior+2) || p[1]!=prior[1]) goto fail;
      } else if (distance>(j?8193:0)) goto fail;
      for (unsigned z=0;z<p[0];z++) {
        unsigned c=p[4+z];
        if (c<33 || c>126 || c=='|' || c=='%' || c=='+' || c=='#' || c=='\\' || c=='"') goto fail;
      }
      if (!j && (criteria&16) && p[4]!='/') goto fail;
      if (!anchor || p[0]>anchor[0]) anchor=p;
      prior=p;
      p+=4+p[0];
    }
    if (criteria&64) {
      if (p==end || !*p || *p>63) goto fail;
      d->rules[id].flags=*p++;
    }
    if (criteria&128) {
      if (p==end || !*p || *p>7) goto fail;
      unsigned ext=*p++;
      if ((ext&GFW_URI_RAW_LINE) && ((criteria&124) || (ext&GFW_URI_LONGER))) goto fail;
      if ((ext&GFW_URI_EXTERNAL_ANY) && (criteria&3)!=1) goto fail;
      d->rules[id].length=ext;
      d->extensions|=ext;
      if (ext&GFW_URI_LONGER) {
        if (end-p<2 || !(d->rules[id].size=gfw_shadow_u16(p)) || d->rules[id].size>=GT_MAX) goto fail;
        p+=2;
      }
    }
    if (compound) {
      if ((d->rules[id].length&GFW_URI_RAW_LINE) ||
          !(d->conditions[id]=calloc(1,sizeof *d->conditions[id]))) goto fail;
      p=gfw_uri_load_condition(d->conditions[id],p,end,sids[id],parts,criteria,prior);
      if (!p) goto fail;
    }
    if (setter) {
      if (end-p<3 || p[0]>=64 || p[1]>2 || !!p[1]!=!!p[2] ||
          p[2]>128 || end-p<3+p[2] || (d->rules[id].length&GFW_URI_RAW_LINE)) goto fail;
      for (unsigned j=0;j<p[2];j++) if (p[3+j]<33 || p[3+j]>126) goto fail;
      if (!compound && !(d->conditions[id]=calloc(1,sizeof *d->conditions[id]))) goto fail;
      d->conditions[id]->setter=p;
      d->writers|=UINT64_C(1)<<p[0];
      d->sets++;
      p+=3+p[2];
    }
    if (!anchor || !gfw_mp_add(&d->mp,anchor+4,anchor[0],anchor[1],id)) goto fail;
  }
  if (d->reads!=readers || (d->readers&~d->writers) || (image[3]=='D' && !d->sets)) goto fail;
  if (k!=hosts || p!=end || !gfw_mp_finish(&d->mp) || (streams && !gfw_mp_finish(&d->raw))) goto fail;
  // Small single-alphabet sets fit a closed table of at most 128 KiB.
  // Cache case folding, failure links and the output bit outside the worker.
  // Mixed or larger projections use the sparse AC cursor unchanged.
  if (streams && d->raw.active!=3 && d->raw.used<=256) {
    const gfw_mp *m=&d->raw;
    d->raw_fast=calloc(m->used,sizeof *d->raw_fast);
    if (!d->raw_fast) goto fail;
    for (unsigned state=1;state<m->used;state++) for (unsigned c=0;c<256;c++) {
      uint8_t byte=m->active==2 ? gfw_fold(c):c;
      unsigned at=state,next;
      while (!(next=gfw_mp_edge(m,at,byte))) at=m->nodes[at].fail;
      d->raw_fast[state][c]=next | ((m->nodes[next].emit || m->nodes[next].suffix) ? 0x8000:0);
    }
  }
  qsort(sids,count,sizeof *sids,gfw_uri_sid_cmp);
  for (unsigned j=1;j<count;j++) if (sids[j-1]==sids[j]) goto fail;
  free(sids);
  d->count=count;d->unsupported=unsupported;d->home=host->home;d->mask=host->mask;
  return 1;
fail:
  free(sids);gfw_uri_free(d);return 0;
}

// Compact dot segments of the path only. The query has different rules.
// Read and write may alias the same per-worker scratch, never the TCP slot.
// Each copied segment can be removed at most once.
static inline unsigned
gfw_uri_path(const uint8_t *src,unsigned n,uint8_t *dest)
{
  unsigned i=0,out=0;
  while (i<n && src[i]!='?') {
    unsigned begin=i++;
    while (i<n && src[i]!='/' && src[i]!='?') i++;
    unsigned len=i-begin;
    if (len==2 && src[begin+1]=='.') continue;
    if (len==3 && src[begin+1]=='.' && src[begin+2]=='.') {
      // Defer empty-segment and trailing parent cases to the full parser.
      if ((out && dest[out-1]=='/') ||
          (i<n && src[i]=='/' && (i+1==n || src[i+1]=='?'))) return 0;
      while (out && dest[--out]!='/') {}
      continue;
    }
    memmove(dest+out,src+begin,len);
    out+=len;
  }
  if (!out) return 0;
  if (i<n) memmove(dest+out,src+i,n-i);
  return out+n-i;
}

// Leave plain targets in place. For a target containing %20 decode only
// spaces into per-worker scratch, never the TCP buffer or packet itself.
// Defer other escapes and ambiguous forms to the full parser.
static inline unsigned
gfw_uri_bytes(const gfw_tls_stream *s,const uint8_t **uri,uint8_t scratch[GT_MAX])
{
  if (!s->http || s->used>GT_MAX || s->line_end>s->used || s->line_end<16) return 0;
  const uint8_t *p=s->payload;
  unsigned method=gfw_http_method(p,s->line_end);
  unsigned at=method==4?4:method?5:0;
  unsigned end=s->line_end-11;
  if (!at || end<=at || (memcmp(p+end," HTTP/1.1\r\n",11) && memcmp(p+end," HTTP/1.0\r\n",11))) return 0;
  unsigned path=1,seg=at+1,copied=0,dots=0;
  for (unsigned i=at;i<=end;i++) {
    uint8_t c=p[i];
    if (c=='+' || c=='\\' || c=='#' || c<32 || c>126 || (c==' ' && i!=end)) return 0;
    if (path && i>at && (c==' ' || c=='/' || c=='?')) {
      if ((i==seg+1 && p[seg]=='.') ||
          (i==seg+2 && p[seg]=='.' && p[seg+1]=='.')) dots=1;
      if (c=='?') path=0;
      seg=i+1;
    }
    if (i==end) {
      const uint8_t *decoded=copied?scratch:p+at;
      unsigned size=copied?copied:end-at;
      *uri=dots?scratch:decoded;
      return dots?gfw_uri_path(decoded,size,scratch):size;
    }
    if (c=='%') {
      if (end-i<3 || p[i+1]!='2' || p[i+2]!='0') return 0;
      if (!copied) { copied=i-at;memcpy(scratch,p+at,copied); }
      scratch[copied++]=' ';
      i+=2;
    } else if (copied) scratch[copied++]=c;
  }
  return 0;
}

static inline int
gfw_uri_equal(const uint8_t *text,const uint8_t *term)
{
  if (!term[1]) return !memcmp(text,term+4,term[0]);
  for (unsigned i=0;i<term[0];i++)
    if (gfw_fold(text[i])!=gfw_fold(term[4+i])) return 0;
  return 1;
}

// Printable ASCII makes space the only possible whitespace. Scan each
// maximal run once. An earlier unpaired left token must not hide a later hit.
static inline int
gfw_uri_spaces(const uint8_t *left,const uint8_t *right,const uint8_t *uri,unsigned n)
{
  for (unsigned i=0;i<n;) {
    if (uri[i]!=' ') {i++;continue;}
    unsigned b=i;
    do i++; while (i<n && uri[i]==' ');
    if (b>=left[0] && n-i>=right[0] && gfw_uri_equal(uri+b-left[0],left) &&
        gfw_uri_equal(uri+i,right)) return 1;
  }
  return 0;
}

// Without a relative modifier, search the full buffer. With non-negative
// distance and no upper bound, the earliest prior end is sufficient.
static inline int
gfw_uri_verify(const uint8_t *r,const uint8_t *uri,unsigned n,unsigned within)
{
  unsigned prev=0,count=r[5]&15;
  const uint8_t *p=r+6;
  for (unsigned i=0;i<count;i++) {
    unsigned dist=gfw_shadow_u16(p+2);
    unsigned start=dist?prev+dist-1:0,len=p[0];
    if (i+2==count && gfw_shadow_u16(p+4+len+2)==UINT16_MAX)
      return gfw_uri_spaces(p,p+4+len,uri,n);
    if (len>n || start>n-len) return 0;
    unsigned last=n-len;
    // For two terms with endswith, the second match must end at n.
    // Suricata 8 measures within from the previous end PLUS distance.
    // Skip only those first matches whose shifted window ends before n.
    if (!i && within) {
      unsigned distance=gfw_shadow_u16(p+4+len+2)-1;
      unsigned reach=len+distance+within;
      if (n>reach) start=n-reach;
    }
    if (!i && (r[0]&16)) last=0;
    if (i+1==count && (r[0]&32)) start=n-len;
    for (;;start++) {
      if (start>last) return 0;
      if (gfw_uri_equal(uri+start,p)) break;
    }
    prev=start+len;
    p+=4+len;
  }
  return 1;
}

static inline void gfw_uri_candidate(void *arg,uint32_t id,uint64_t end)
{
  (void)end;
  gfw_dns_record((gfw_dns_hits *)arg,id);
}

// The URI already matched. Test the final sticky buffer of a flowbit
// setter only after the complete, validated request is available.
static inline int gfw_flow_headers(const uint8_t *setter,const gfw_tls_stream *s)
{
  if (!setter[1]) return 1;
  if (setter[1]==1) {
    uint8_t name[254];
    unsigned n;
    return gfw_host_request(8,s->payload,s->used,name,&n,0,NULL)==GT_NAME &&
           (n<=setter[2] || memcmp(name+n-setter[2],setter+3,setter[2]));
  }
  for (unsigned at=s->line_end;at<s->used && s->payload[at]!='\r';) {
    unsigned start=at;
    while (at<s->used && s->payload[at]!='\r') at++;
    if (at-start>=7 && gfw_header_is(s->payload+start,7,"cookie:")) {
      for (unsigned j=start+7;j+setter[2]<=at;j++) {
        unsigned n=0;
        while (n<setter[2] && gfw_fold(s->payload[j+n])==gfw_fold(setter[3+n])) n++;
        if (n==setter[2]) return 1;
      }
    }
    at+=2;
  }
  return 0;
}

// Re-evaluate only requests that matched a header-dependent URI before
// the headers were complete. Retain one bit per stream instead of per-flow
// SID lists. Plain URI matches belong exclusively to the first pass.
static inline unsigned
gfw_uri_match(const gfw_uri_index *d,gfw_tls_stream *s,const uint8_t *ip,
              const gfw_dns_hits *hosts,gfw_uri_work *w,gfw_uri_stats *stats)
{
  gfw_dns_hits *out=&w->combined,*c=&w->candidates;
  memset(out->used,0,sizeof out->used);out->count=0;
  for (unsigned i=0;i<sizeof hosts->used/sizeof *hosts->used;i++)
    for (uint64_t a=hosts->used[i];a;a&=a-1) {
      unsigned word=64*i+__builtin_ctzll(a);
      for (uint64_t b=hosts->words[word];b;b&=b-1)
        gfw_dns_record(out,d->host_ids[64*word+__builtin_ctzll(b)]);
    }
  if (!s) return out->count;
  const uint8_t *uri;
  unsigned n=gfw_uri_bytes(s,&uri,w->scratch);
  if (!n) { stats->skipped++;return out->count; }
  unsigned pending=s->uri_pending;
  s->uri_pending=0;
  if (!pending) stats->checked++;
  int from_home=(gfw_shadow_u32(ip+12)&d->mask)==d->home;
  int to_home=(gfw_shadow_u32(ip+16)&d->mask)==d->home;
  if (!from_home && !to_home && !(d->extensions&GFW_URI_EXTERNAL_ANY)) return out->count;
  // 1 external -> home, 2 home -> external, 3 any -> home, 4 external -> any, 5 home -> any.
  unsigned scopes=from_home ? (1u<<5) : (1u<<4);
  if (to_home) scopes|=(1u<<3) | (!from_home<<1);
  else if (from_home) scopes|=1u<<2;
  unsigned method=gfw_http_method(s->payload,s->line_end);
  memset(c->used,0,sizeof c->used);c->count=0;
  gfw_mp_stream st={0};
  // For the common unmodified path, the raw request line contains the
  // entire URI. Collect candidates once, then verify on the correct buffer.
  unsigned line=s->line_end-2;
  if (d->extensions&GFW_URI_RAW_LINE) {
    gfw_mp_scan(&d->mp,&st,s->payload,line,gfw_uri_candidate,c);
    if (uri==w->scratch) {
      st=(gfw_mp_stream){0};
      gfw_mp_scan(&d->mp,&st,uri,n,gfw_uri_candidate,c);
    }
  } else gfw_mp_scan(&d->mp,&st,uri,n,gfw_uri_candidate,c);
  for (unsigned i=0;i<sizeof c->used/sizeof *c->used;i++)
    for (uint64_t a=c->used[i];a;a&=a-1) {
      unsigned word=64*i+__builtin_ctzll(a);
      for (uint64_t b=c->words[word];b;b&=b-1) {
        unsigned id=64*word+__builtin_ctzll(b);
        const uint8_t *r=d->image+d->offset[id];
        unsigned verb=r[0]&12;
        unsigned absent=d->rules[id].flags;
        const gfw_uri_condition *condition=(r[5]&128)?d->conditions[id]:NULL;
        const uint8_t *setter=(r[5]&16)?d->conditions[id]->setter:NULL;
        unsigned headers=absent || (condition && (condition->hosts || condition->header)) || (setter && setter[1]);
        if (pending && !headers) continue;
        unsigned ext=d->rules[id].length,scope=(r[5]&64)?5:(ext&GFW_URI_EXTERNAL_ANY)?4:(r[0]&3);
        if (!(scopes&(1u<<scope)) || (verb && verb!=method) || n<=d->rules[id].size) continue;
        int raw=ext&GFW_URI_RAW_LINE;
        if (!gfw_uri_verify(r,raw?s->payload:uri,raw?line:n,condition?condition->within:0)) continue;
        if (condition) {
          gfw_rx_stream rx={0};
          if (!gfw_rx_scan(&condition->suffix,&rx,uri,n,1) || !rx.hits) continue;
        }
        if (headers) {
          if (!s->result) s->uri_pending=1;
          if (s->result!=GT_NAME || (s->headers&absent)) continue;
          if (condition && !gfw_uri_exclusions(condition,s)) continue;
          if (setter && !gfw_flow_headers(setter,s)) continue;
        }
        if (setter) { s->bits|=UINT64_C(1)<<setter[0]; stats->sets++; }
        gfw_dns_record(out,id);
      }
    }
  if (out->count>hosts->count) {
    stats->matched++;
    stats->alerts+=out->count-hosts->count;
    stats->overlap+=!!hosts->count;
  }
  return out->count;
}
#endif
