#ifndef GFW_NATIVE_INDEX_H
#define GFW_NATIVE_INDEX_H
#include "gfw_mpm.h"
#include "gfw_shadow.h"

// Decoder for the observation-only DNS, TLS and HTTP indexes. Store SID and predicates
// alongside each output, including different SIDs for the same literal.
typedef struct {
  uint32_t sid;
  uint16_t size;
  uint8_t length,flags;
} gfw_dns_predicate;
typedef struct {
  gfw_mp mp;
  gfw_dns_predicate *rules;
  uint8_t **conditions; // allocated only for rules with exclusions or HTTP alternatives
  uint32_t home, mask, unsupported;
  unsigned http_version;
} gfw_dns_index;

static inline void gfw_dns_index_free(gfw_dns_index *d)
{
  if (d->conditions) {
    for (unsigned i=0;i<d->mp.limit;i++) free(d->conditions[i]);
    free(d->conditions);
  }
  free(d->rules); gfw_mp_free(&d->mp); memset(d,0,sizeof *d);
}

enum { GFW_NAME_DNS, GFW_NAME_TLS, GFW_NAME_HTTP };

static inline int
gfw_name_build(gfw_dns_index *d,const uint8_t *p,size_t n,unsigned kind)
{
  if (!d || d->rules || !p || n<20 || kind>GFW_NAME_HTTP ||
      !p[16] || p[16]>32 || p[17] || p[18] || p[19]) return 0;
  if (kind==GFW_NAME_HTTP) {
    if (memcmp(p,"GFH7",4) && memcmp(p,"GFH8",4)) return 0;
    d->http_version=p[3]-'0';
  } else if (memcmp(p,kind==GFW_NAME_TLS?"GFT1":"GFD1",4)) return 0;
  unsigned count=gfw_shadow_u32(p+4);
  d->home=gfw_shadow_u32(p+12);
  d->mask=UINT32_MAX<<(32-p[16]);
  d->unsupported=gfw_shadow_u32(p+8);
  if ((d->home & ~d->mask) || !gfw_mp_init(&d->mp,count)) return 0;
  d->rules=calloc(count,sizeof *d->rules);
  if (!d->rules) goto fail;
  p+=20;n-=20;
  for (uint32_t i=0;i<count;i++) {
    if (n<8 || !p[4] || p[4]>254 || n-8<p[4] || p[5]>(d->http_version==8?255:kind==GFW_NAME_DNS?63:31) ||
        (kind==GFW_NAME_HTTP && (p[5]&1))) goto fail;
    gfw_dns_predicate *r=d->rules+i;
    r->sid=gfw_shadow_u32(p); r->length=p[4]; r->flags=p[5];
    r->size=gfw_shadow_u16(p+6);
    if (!r->sid || r->size>254 || (r->size && r->size<r->length) ||
        !gfw_mp_add(&d->mp,p+8,p[4],p[5]&1,i)) goto fail;
    n-=8+p[4];p+=8+p[4];
    const uint8_t *start=p;
    if (r->flags&128) {
      if ((r->flags&96) || !n || !*p || *p>63) goto fail;
      n--;p++;
    }
    if (r->flags&32) {
      if (!n || !*p || *p>4) goto fail;
      unsigned terms=*p++;n--;
      for (unsigned j=0;j<terms;j++) {
        if (n<3 || !p[0] || p[0]>253 || n-3<p[0] || (p[1]&~9u) || (kind==GFW_NAME_HTTP && (p[1]&1)) ||
            (p[2] && (p[2]<p[0] || ((p[1]&8) && (kind!=GFW_NAME_HTTP || p[2]!=p[0]))))) goto fail;
        n-=3+p[0];p+=3+p[0];
      }
    }
    if (r->flags&64) {
      if (n<2 || p[0]>3 || p[1]<2 || p[1]>16 || r->size || (r->flags&14) ||
          ((r->flags&32) && (p[0]&1))) goto fail;
      unsigned terms=p[1];p+=2;n-=2;
      for (unsigned j=0;j<terms;j++) {
        if (!n || !*p || *p>253 || n-1<*p) goto fail;
        for (unsigned k=1;k<=*p;k++) {
          unsigned c=p[k];
          if (!((c>='a' && c<='z') || (c>='0' && c<='9') || c=='-' ||
                (c=='.' && (k==1 || p[k-1]!='.')))) goto fail;
        }
        n-=1+*p;p+=1+*p;
      }
    }
    if (p!=start) {
      if (!d->conditions) d->conditions=calloc(count,sizeof *d->conditions);
      if (!d->conditions || !(d->conditions[i]=malloc(p-start))) goto fail;
      memcpy(d->conditions[i],start,p-start);
    }
  }
  if (!n && gfw_mp_finish(&d->mp)) return 1;
fail:
  gfw_dns_index_free(d);
  return 0;
}

static inline int
gfw_dns_build(gfw_dns_index *d,const uint8_t *p,size_t n)
{
  return gfw_name_build(d,p,n,GFW_NAME_DNS);
}

// One scratch area per reader, indexed in policy order. Clear only the
// summary on a new question. A repeated literal must not fire a SID twice.
typedef struct {
  uint64_t used[GFW_MP_MAX_IDS/4096], words[GFW_MP_MAX_IDS/64];
  unsigned count;
} gfw_dns_hits;

static inline void gfw_dns_record(gfw_dns_hits *h,uint32_t id)
{
  unsigned word=id/64;
  uint64_t used=UINT64_C(1)<<(word%64), bit=UINT64_C(1)<<(id%64);
  if (!(h->used[word/64]&used)) {
    h->used[word/64]|=used;
    h->words[word]=0;
  }
  if (!(h->words[word]&bit)) {
    h->words[word]|=bit;
    h->count++;
  }
}

typedef struct {
  const gfw_dns_index *db;
  unsigned bytes;
  uint32_t first;
  gfw_dns_hits *hits;
  unsigned external;
  const uint8_t *name;
  unsigned headers;
} gfw_dns_result;

// On success return the cursor for any subsequent HTTP alternatives.
// A depth bound applies to the start of the buffer, not the positive hit.
static inline const uint8_t *
gfw_name_allowed(const uint8_t *p,const uint8_t *name,unsigned len)
{
  unsigned count=*p++;
  for (unsigned i=0;i<count;i++,p+=3+p[0]) {
    unsigned size=p[0],bytes=(p[2] && p[2]<len)?p[2]:len;
    // An end anchor refers to the original buffer, never a clipped prefix.
    if (bytes<size || ((p[1]&8) && bytes<len)) continue;
    unsigned last=bytes-size;
    for (unsigned pos=(p[1]&8)?last:0;pos<=last;pos++) {
      if (!(p[1]&1)) {
        if (!memcmp(name+pos,p+3,size)) return NULL;
      } else {
        unsigned j=0;
        while (j<size && gfw_fold(name[pos+j])==gfw_fold(p[3+j])) j++;
        if (j==size) return NULL;
      }
    }
  }
  return p;
}

// GFH8 only. Match on the normalized buffer, excluding its synthetic dot.
// A relative search starts just past this particular MPM match.
static inline int
gfw_host_choice(const uint8_t *p,const uint8_t *name,unsigned len,unsigned end)
{
  unsigned mode=p[0],count=p[1],begin=(mode&1)?end:0;
  p+=2;
  for (unsigned i=0;i<count;i++,p+=1+*p) {
    unsigned size=*p;
    if (size>len-begin) continue;
    unsigned last=len-size;
    for (unsigned pos=(mode&2)?last:begin;pos<=last;pos++)
      if (name[pos]==p[1] && !memcmp(name+pos,p+1,size)) return 1;
  }
  return 0;
}

static inline void gfw_dns_found(void *arg,uint32_t id,uint64_t end)
{
  gfw_dns_result *s=arg;
  const gfw_dns_predicate *r=s->db->rules+id;
  unsigned offset=(r->flags&2) ? 0 : 1;
  if (((r->flags&16) && !s->external) || end<r->length+offset || (r->size && r->size!=s->bytes-offset) ||
      ((r->flags&4) && end!=offset+r->length) ||
      ((r->flags&8) && end!=s->bytes)) return;
  if ((r->flags&128) && (*s->db->conditions[id]&s->headers)) return;
  if (r->flags&96) {
    const uint8_t *extra=s->db->conditions[id];
    if (r->flags&32) {
      extra=gfw_name_allowed(extra,s->name+offset,s->bytes-offset);
      if (!extra) return;
    }
    if ((r->flags&64) && !gfw_host_choice(extra,s->name+offset,s->bytes-offset,end-offset)) return;
  }
  if (s->first>id) s->first=id;
  if (s->hits) gfw_dns_record(s->hits,id);
}

// A leading dot is synthetic. Non-dotprefix rules may not consume it.
static inline uint32_t
gfw_name_match_headers(const gfw_dns_index *d,const uint8_t *src,const uint8_t *dst,
               const uint8_t *name,unsigned len,gfw_dns_hits *hits,unsigned headers)
{
  if (hits) {
    hits->count=0;
    memset(hits->used,0,sizeof hits->used);
  }
  if (!d->rules || !len || len>254 || (gfw_shadow_u32(src)&d->mask)!=d->home) return 0;
  gfw_dns_result r={d,len,UINT32_MAX,hits,dst && (gfw_shadow_u32(dst)&d->mask)!=d->home,name,headers};
  gfw_mp_stream st={0};
  gfw_mp_scan(&d->mp,&st,name,len,gfw_dns_found,&r);
  return r.first==UINT32_MAX ? 0:d->rules[r.first].sid;
}

static inline uint32_t
gfw_name_match(const gfw_dns_index *d,const uint8_t *src,const uint8_t *dst,
               const uint8_t *name,unsigned len,gfw_dns_hits *hits)
{
  // Without a complete header block no absence can be proven.
  return gfw_name_match_headers(d,src,dst,name,len,hits,63);
}

static inline uint32_t
gfw_dns_match(const gfw_dns_index *d,const uint8_t *src,const uint8_t *name,unsigned len,
              gfw_dns_hits *hits)
{
  return gfw_name_match(d,src,NULL,name,len,hits);
}

static inline uint32_t
gfw_dns_candidate(const gfw_dns_index *d,const uint8_t *src,const uint8_t *name,unsigned len)
{
  return gfw_dns_match(d,src,name,len,NULL);
}

// Caller already validated DNS framing with gfw_dns_parse. A period
// embedded in a wire label must never become an IOC label separator.
static inline unsigned
gfw_dns_name(const uint8_t *p,size_t n,uint8_t name[254])
{
  size_t i=12;
  while (i<n && i<12+255) {
    unsigned k=p[i++];
    if (!k) return i>13 ? (unsigned)(i-13):0;
    if (k>63 || k>n-i || i-12+k>254) return 0;
    name[i-13]='.';
    while (k--) {
      if (!p[i] || p[i]=='.') return 0;
      name[i-12]=p[i];i++;
    }
  }
  return 0;
}

// GFI1. Keys refer to one immutable image owned by the caller. Bound
// probing during construction too. Equality always compares the full key.
typedef struct {
  const uint8_t *bytes;
  uint32_t *slots,mask,entries;
  uint8_t mode,files,domains;
  uint8_t present[256];
  uint8_t lengths[2][128];
  uint8_t kinds[2][129];
  unsigned count[2];
} gfw_ioc_index;

static inline void gfw_ioc_free(gfw_ioc_index *db)
{
  free(db->slots);memset(db,0,sizeof *db);
}

static inline uint32_t gfw_ioc_mix(uint32_t h)
{
  h^=h>>16; h*=0x7feb352du;
  return h^(h>>15);
}

static inline uint32_t
gfw_ioc_hash(unsigned type,unsigned bits,const uint8_t *key,unsigned n)
{
  uint32_t h=2166136261u ^ (type<<8) ^ bits;
  for (unsigned i=0;i<n;i++) h=(h^key[i])*16777619u;
  return gfw_ioc_mix(h);
}

static inline const uint8_t *
gfw_ioc_probe(const gfw_ioc_index *db,unsigned type,unsigned bits,const uint8_t *key,unsigned n,uint32_t h)
{
  for (unsigned j=0;j<128;j++) {
    uint32_t at=db->slots[(h+j)&db->mask];
    if (!at) return NULL;
    const uint8_t *p=db->bytes+at;
    if (p[0]==type && p[1]==bits && p[2]==n && !memcmp(p+4,key,n)) return p;
  }
  return NULL;
}

static inline const uint8_t *
gfw_ioc_get(const gfw_ioc_index *db,unsigned type,unsigned bits,const uint8_t *key,unsigned n)
{
  if (!db->slots || type>255 || !db->present[type]) return NULL;
  return gfw_ioc_probe(db,type,bits,key,n,gfw_ioc_hash(type,bits,key,n));
}

static inline int
gfw_ioc_build(gfw_ioc_index *db,const uint8_t *p,size_t n)
{
  if (!db || db->slots || !p || n<12 || n>(40u<<20) || memcmp(p,"GFI1",4) ||
      (p[8]!=2 && p[8]!=3) || p[9] || p[10] || p[11]) return 0;
  uint32_t count=gfw_shadow_u32(p+4), cap=8;
  if (!count || count>1600000 || n-12<5u*count) return 0;
  while (cap<2*count) cap*=2;
  db->slots=calloc(cap,sizeof *db->slots);
  if (!db->slots) return 0;
  db->mask=cap-1;db->entries=count;db->bytes=p;db->mode=p[8];
  p+=12;n-=12;
  for (unsigned i=0;i<count;i++) {
    if (n<4 || !p[2] || n-4<p[2] || p[3]) goto fail;
    unsigned t=p[0], k=t&63, bits=p[1], len=p[2];
    if (k==1 || k==2) {
      if (t&64 || !bits || len!=(k==1?4u:16u) || bits>len*8) goto fail;
      db->kinds[k-1][bits]|=1u<<(t>>7);
      for (unsigned j=bits;j<len*8;j++) if (p[4+j/8]&(128>>(j%8))) goto fail;
    } else if (k==3) {
      if (bits || t==67 || len>253) goto fail;
      unsigned label=0,dots=0;
      for (unsigned j=0;j<len;j++) {
        unsigned c=p[4+j];
        if (c=='.') { if (!label) goto fail; label=0;dots++;continue; }
        if (++label>63 || !((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_')) goto fail;
      }
      if (!dots || !label) goto fail;
      db->domains=1;
    } else {
      if (t<4 || t>6 || bits || len!=(t==4?32u:t==5?20u:16u)) goto fail;
      db->files|=1u<<(t-4);
    }
    db->present[t]=1;
    uint32_t h;
    if (k==3) {
      h=2166136261u;
      for (unsigned j=len;j;j--) h=(h^p[3+j])*16777619u;
      h=gfw_ioc_mix(h^t);
    } else h=gfw_ioc_hash(t,bits,p+4,len);
    unsigned j=0;
    while (j<128 && db->slots[(h+j)&db->mask]) {
      const uint8_t *v=db->bytes+db->slots[(h+j)&db->mask];
      if (!memcmp(v,p,4) && !memcmp(v+4,p+4,len)) break;
      j++;
    }
    if (j==128) goto fail;
    db->slots[(h+j)&db->mask]=(uint32_t)(p-db->bytes);
    p+=4+len;n-=4+len;
  }
  if (n) goto fail;
  for (unsigned a=0;a<2;a++)
    for (unsigned j=128;j;j--) if (db->kinds[a][j]) db->lengths[a][db->count[a]++]=(uint8_t)j;
  return 1;
fail:
  gfw_ioc_free(db);return 0;
}

static inline const uint8_t *
gfw_ioc_addr(const gfw_ioc_index *db,const uint8_t *address,unsigned v6)
{
  if (v6>1 || !db->count[v6]) return NULL;
  uint8_t key[16];
  unsigned n=v6?16:4;
  memcpy(key,address,n);
  const uint8_t *best=NULL;
  for (unsigned i=0;i<db->count[v6];i++) {
    unsigned bits=db->lengths[v6][i], pos=bits/8;
    if (bits%8) key[pos++]&=(uint8_t)(255u<<(8-bits%8));
    memset(key+pos,0,n-pos);
    unsigned kinds=db->kinds[v6][bits];
    if ((kinds&2) && gfw_ioc_get(db,129+v6,bits,key,n)) return NULL;
    if (!best && (kinds&1)) {
      best=gfw_ioc_get(db,1+v6,bits,key,n);
      if (best && !db->present[129+v6]) return best;
    }
  }
  return best;
}

// Same exact and *.suffix exceptions as the GFW DNS service. Test
// ancestors first, retaining the most specific hit. Hash each byte once,
// even on a maximum-length name with many one-byte labels.
static inline const uint8_t *
gfw_ioc_domain(const gfw_ioc_index *db,const uint8_t *name,unsigned len)
{
  if (!db->domains || !len || len>253) return NULL;
  uint8_t key[253];
  uint32_t h=2166136261u;
  const uint8_t *best=NULL;
  unsigned dots=0;
  for (unsigned i=len;i;) {
    --i;
    key[i]=gfw_fold(name[i]);
    dots+=key[i]=='.';
    h=(h^key[i])*16777619u;
    if (!dots || (i && name[i-1]!='.')) continue;
    if ((db->present[131] && gfw_ioc_probe(db,131,0,key+i,len-i,gfw_ioc_mix(h^131))) ||
        (i && db->present[195] && gfw_ioc_probe(db,195,0,key+i,len-i,gfw_ioc_mix(h^195)))) return NULL;
    const uint8_t *v=gfw_ioc_probe(db,3,0,key+i,len-i,gfw_ioc_mix(h^3));
    if (v) best=v;
  }
  return best;
}

static inline const uint8_t *
gfw_ioc_digest(const gfw_ioc_index *db,const uint8_t *hash,unsigned n)
{
  unsigned k=n==32 ? 4 : n==20 ? 5 : n==16 ? 6 : 0;
  return k ? gfw_ioc_get(db,k,0,hash,n) : NULL;
}
#endif
