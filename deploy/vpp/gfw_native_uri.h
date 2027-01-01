#ifndef GFW_NATIVE_URI_H
#define GFW_NATIVE_URI_H
#include "gfw_native_tls.h"

// GFU8, GFU9 and GFUA augment GFH8. All offsets are into one immutable policy image.
// GFUA reuses the otherwise unused length and size fields of URI predicates
// for the extension bitmap and exclusive lower bound on normalized URI size.
enum { GFW_URI_RAW_LINE=1, GFW_URI_LONGER=2, GFW_URI_EXTERNAL_ANY=4 };
// One longest anchor per rule feeds the shared GFW multiple-pattern scanner.
typedef struct {
  gfw_mp mp;
  uint8_t *image;
  uint32_t *offset,*host_ids;
  gfw_dns_predicate *rules;
  uint32_t count,unsupported,home,mask,extensions;
} gfw_uri_index;
typedef struct { uint64_t checked,skipped,matched,alerts,overlap; } gfw_uri_stats;
typedef struct { gfw_dns_hits candidates,combined; uint8_t scratch[GT_MAX]; } gfw_uri_work;

static inline void gfw_uri_free(gfw_uri_index *d)
{
  gfw_mp_free(&d->mp);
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
      !image || n<20 || n>(16u<<20) || (memcmp(image,"GFU8",4) && memcmp(image,"GFU9",4) && memcmp(image,"GFUA",4)) ||
      !image[16] || image[16]>32 || image[17] || image[18] || image[19]) return 0;
  unsigned count=gfw_shadow_u32(image+4),unsupported=gfw_shadow_u32(image+8);
  unsigned hosts=host->mp.count;
  if (count<=hosts || count>GFW_MP_MAX_IDS ||
      (uint64_t)count+unsupported!=(uint64_t)hosts+host->unsupported ||
      gfw_shadow_u32(image+12)!=host->home || (UINT32_MAX<<(32-image[16]))!=host->mask) return 0;
  uint32_t *sids=calloc(count,sizeof *sids);
  d->rules=calloc(count,sizeof *d->rules);
  d->offset=calloc(count,sizeof *d->offset);
  d->host_ids=calloc(hosts,sizeof *d->host_ids);
  d->image=malloc(n);
  if (!sids || !d->rules || !d->offset || !d->host_ids || !d->image ||
      !gfw_mp_init(&d->mp,count-hosts)) goto fail;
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
    if (end-p<6 || !p[5] || p[5]>8) goto fail;
    d->offset[id]=p-d->image;
    const uint8_t *anchor=NULL,*prior=NULL;
    unsigned parts=p[5], criteria=p[0];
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
    if (!anchor || !gfw_mp_add(&d->mp,anchor+4,anchor[0],anchor[1],id)) goto fail;
  }
  if (k!=hosts || p!=end || !gfw_mp_finish(&d->mp)) goto fail;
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
gfw_uri_verify(const uint8_t *r,const uint8_t *uri,unsigned n)
{
  unsigned prev=0,count=r[5];
  const uint8_t *p=r+6;
  for (unsigned i=0;i<count;i++) {
    unsigned dist=gfw_shadow_u16(p+2);
    unsigned start=dist?prev+dist-1:0,len=p[0];
    if (i+2==count && gfw_shadow_u16(p+4+len+2)==UINT16_MAX)
      return gfw_uri_spaces(p,p+4+len,uri,n);
    if (len>n || start>n-len) return 0;
    unsigned last=n-len;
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
  // 1 external -> home, 2 home -> external, 3 any -> home, 4 external -> any.
  unsigned scopes=from_home ? 0u : (1u<<4);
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
        if (pending && !absent) continue;
        unsigned ext=d->rules[id].length,scope=(ext&GFW_URI_EXTERNAL_ANY)?4:(r[0]&3);
        if (!(scopes&(1u<<scope)) || (verb && verb!=method) || n<=d->rules[id].size) continue;
        int raw=ext&GFW_URI_RAW_LINE;
        if (!gfw_uri_verify(r,raw?s->payload:uri,raw?line:n)) continue;
        if (absent) {
          if (!s->result) s->uri_pending=1;
          if (s->result!=GT_NAME || (s->headers&absent)) continue;
        }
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
