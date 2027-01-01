#ifndef GFW_ACL_INDEX_H
#define GFW_ACL_INDEX_H
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

// Immutable tuple-space search. A small chain needs no secondary table.
// A long chain is split by source and destination prefix lengths; only
// the bucket of the masked packet can contain matching entries.
#define GFW_ACL_MAX (262144u+3u)
#define GFW_ACL_LONG 16u
#define GFW_ACL_TAG (1u<<31)
#define GFW_ACL_NONE UINT32_MAX

typedef struct {
  u32 offset, mask, first;
  u8 src, dst, last;
} gfw_acl_tuple;
#define ACL_WIDTH 104
typedef struct {
  u32 *head, *next, *slots, count, width, nslots, ntuples, indexed;
  gfw_acl_tuple *tuples;
  u8 *rules;
  char digest[65];
} gfw_acl_t;


static inline int
in_prefix (const u8 *ip, const u8 *net, u8 bits)
{
  u8 n = bits / 8, rem = bits % 8;
  return !memcmp (ip, net, n) &&
         (!rem || !((ip[n] ^ net[n]) & (0xff << (8-rem))));
}

static u64
gfw_be64 (const u8 *p)
{
  u64 v = 0;
  for (int i=0; i<8; i++) v = (v << 8) | p[i];
  return v;
}

// UTC only. Overnight intervals belong to the day they started on.
static inline int
gfw_active (const u8 *r, u64 now)
{
  if (now < gfw_be64(r+108) || now >= gfw_be64(r+116)) return 0;
  u32 start = 256*r[104]+r[105], end = 256*r[106]+r[107];
  u32 day = (now/86400+4)%7, minute = (now/60)%1440;
  if (end > start) return (r[5] & (1<<day)) && minute>=start && minute<end;
  return ((r[5] & (1<<day)) && minute>=start) ||
         ((r[5] & (1<<((day+6)%7))) && minute<end);
}

// A packet competes with wildcard protocol, protocol-only and exact
// port rules of its own address family. Merge by original ordinal.
enum { GFW_BUCKETS = 256 + 2 * 65536 };
static inline u32
gfw_acl_bucket (u8 family, u8 proto, u16 port)
{
  u32 base = family == 6 ? GFW_BUCKETS : 0;
  if (proto == 6) return base + 256 + port;
  if (proto == 17) return base + 256 + 65536 + port;
  return base + proto;
}

static inline u32
gfw_acl_key(const u8 *r)
{
  return gfw_acl_bucket(r[0],r[1],(u16)(r[6]*256+r[7]));
}

// Bytes on both sides are in network order. All loads permit unaligned input.
// Hash collisions only add candidates: verify both prefixes before deciding.
static inline u64
gfw_acl_mix(u64 x)
{
  x=(x^(x>>30))*UINT64_C(0xbf58476d1ce4e5b9);
  x=(x^(x>>27))*UINT64_C(0x94d049bb133111eb);
  return x^(x>>31);
}

static inline u64
gfw_acl_part(const u8 *p,unsigned bits)
{
  if (!bits) return 0;
  u64 v;
  memcpy(&v,p,8);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  v=__builtin_bswap64(v);
#endif
  return bits>=64 ? v : v & (UINT64_MAX<<(64-bits));
}

static inline u32
gfw_acl_hash(const gfw_acl_tuple *t,const u8 *key)
{
  u64 src=gfw_acl_part(key,t->src), dst=gfw_acl_part(key+16,t->dst);
  if (t->src>64) src^=gfw_acl_mix(gfw_acl_part(key+8,t->src-64));
  if (t->dst>64) dst^=gfw_acl_mix(gfw_acl_part(key+24,t->dst-64));
  u64 pair=src ^ ((dst<<32)|(dst>>32));
  if (t->src>32 || t->dst>32) pair=gfw_acl_mix(src)^dst;
  return t->offset+((u32)gfw_acl_mix(pair)&t->mask);
}

static inline void gfw_acl_release(gfw_acl_t *a)
{
  free(a->head);free(a->next);free(a->slots);free(a->tuples);
  a->head=a->next=a->slots=NULL;a->tuples=NULL;
  a->nslots=a->ntuples=a->indexed=0;
}

typedef struct { u32 bucket, lens, id; } gfw_acl_item;
static inline int gfw_acl_compare(const void *x,const void *y)
{
  const gfw_acl_item *a=x,*b=y;
  if (a->bucket!=b->bucket) return a->bucket<b->bucket?-1:1;
  if (a->lens!=b->lens) return a->lens<b->lens?-1:1;
  return (a->id>b->id)-(a->id<b->id);
}

static inline unsigned
gfw_acl_group(const gfw_acl_item *items,unsigned n,unsigned i,unsigned *size)
{
  unsigned end=i+1;
  while (end<n && items[end].bucket==items[i].bucket && items[end].lens==items[i].lens) end++;
  *size=1;
  while (*size<end-i) *size<<=1;
  return end;
}

// Build off the packet path and validate every chain before publication.
// Storage, including slot arrays, is linear in the number of rules.
static inline int gfw_acl_build(gfw_acl_t *a)
{
  if (a->head || !a->rules || !a->count || a->count>GFW_ACL_MAX ||
      (a->width!=104 && a->width!=128)) return 0;
  u32 n=a->count, total=2*GFW_BUCKETS, hot=0;
  gfw_acl_item *tmp=NULL;
  u32 *sizes=calloc(total,sizeof *sizes);
  a->head=malloc(total*sizeof *a->head);
  a->next=malloc(n*sizeof *a->next);
  if (!sizes || !a->head || !a->next) goto fail;
  memset(a->head,255,total*sizeof *a->head);
  for (u32 i=0;i<n;i++) {
    const u8 *r=a->rules+a->width*i;
    u8 bits=r[0]==4?32:128;
    if ((r[0]!=4 && r[0]!=6) || r[2]>bits || r[3]>bits || r[4]>1 ||
        (r[5] && (a->width!=128 || r[5]>127 || r[104]*256+r[105]>=1440 ||
          r[106]*256+r[107]>1440 || !memcmp(r+104,r+106,2) ||
          gfw_be64(r+108)>gfw_be64(r+116))) || !r[40] || ((r[6]||r[7]) && r[1]!=6 && r[1]!=17))
      goto fail;
    sizes[gfw_acl_key(r)]++;
  }
  for (u32 b=0;b<total;b++) if (sizes[b]>=GFW_ACL_LONG) hot+=sizes[b];
  if (hot && !(tmp=malloc(hot*sizeof *tmp))) goto fail;
  u32 used=0;
  for (u32 i=n;i--;) {
    const u8 *r=a->rules+a->width*i;
    u32 b=gfw_acl_key(r);
    if (sizes[b]<GFW_ACL_LONG) {
      a->next[i]=a->head[b];a->head[b]=i;
    } else tmp[used++]=(gfw_acl_item){b,(u32)r[2]*256+r[3],i};
  }
  if (hot) {
    qsort(tmp,hot,sizeof *tmp,gfw_acl_compare);
    unsigned size;
    for (u32 i=0;i<hot;) {
      i=gfw_acl_group(tmp,hot,i,&size);
      a->ntuples++;a->nslots+=size;
    }
    a->slots=malloc(a->nslots*sizeof *a->slots);
    a->tuples=calloc(a->ntuples,sizeof *a->tuples);
    if (!a->slots || !a->tuples) goto fail;
    memset(a->slots,255,a->nslots*sizeof *a->slots);
    u32 pos=0,offset=0;
    for (u32 i=0;i<hot;pos++) {
      u32 b=tmp[i].bucket,end=gfw_acl_group(tmp,hot,i,&size);
      if (a->head[b]==GFW_ACL_NONE) a->head[b]=GFW_ACL_TAG|pos;
      gfw_acl_tuple *t=a->tuples+pos;
      *t=(gfw_acl_tuple){offset,size-1,tmp[i].id,tmp[i].lens>>8,tmp[i].lens&255,
                        end==hot || tmp[end].bucket!=b};
      for (u32 j=end;j-->i;) {
        u32 id=tmp[j].id,h=gfw_acl_hash(t,a->rules+a->width*id+8);
        a->next[id]=a->slots[h];a->slots[h]=id;
      }
      offset+=size;i=end;
    }
    a->indexed=hot;
  }
  u32 linked=0;
  for (u32 b=0;b<total;b++) {
    u32 first=a->head[b];
    if (first==GFW_ACL_NONE) continue;
    int indexed=!!(first&GFW_ACL_TAG);
    u32 k=first&~GFW_ACL_TAG;
    for (;;) {
      if (indexed && k>=a->ntuples) goto fail;
      const gfw_acl_tuple *t=indexed?a->tuples+k:NULL;
      for (u32 slot=0;slot<=(t?t->mask:0);slot++) {
        u32 id=t?a->slots[t->offset+slot]:first;
        for (;id!=GFW_ACL_NONE;id=a->next[id]) {
          if (id>=n || ++linked>n || (a->next[id]!=GFW_ACL_NONE && a->next[id]<=id)) goto fail;
          const u8 *r=a->rules+a->width*id;
          if (gfw_acl_key(r)!=b || (t && (r[2]!=t->src || r[3]!=t->dst ||
              id<t->first || gfw_acl_hash(t,r+8)!=t->offset+slot))) goto fail;
        }
      }
      if (!t || t->last) break;
      k++;
    }
  }
  if (linked!=n) goto fail;
  free(tmp);free(sizes);return 1;
fail:
  free(tmp);free(sizes);gfw_acl_release(a);return 0;
}

// A failed clock is relevant only when the earliest matching candidate
// is scheduled. A later rule in the same or another tuple cannot win.
static inline int
gfw_acl_chain(const gfw_acl_t *a,u32 i,const u8 *row,u32 *best,time_t *now)
{
  while (i<*best) {
    const u8 *r=a->rules+a->width*i;
    if (in_prefix(row+8,r+8,r[2]) && in_prefix(row+24,r+24,r[3])) {
      if (!r[5]) { *best=i;return 1; }
      if (!*now && (*now=time(NULL))<=0) *now=-1;
      if (*now<=0 || gfw_active(r,*now)) { *best=i;return 1; }
    }
    u32 next=a->next[i];
    if (next!=GFW_ACL_NONE && (next<=i || next>=a->count)) return 0;
    i=next;
  }
  return 1;
}

static inline int
gfw_acl_search(const gfw_acl_t *a,u32 first,const u8 *row,u32 *best,time_t *now)
{
  if (first==GFW_ACL_NONE) return 1;
  if (!(first&GFW_ACL_TAG))
    return first<a->count && gfw_acl_chain(a,first,row,best,now);
  for (u32 k=first&~GFW_ACL_TAG;k<a->ntuples;k++) {
    const gfw_acl_tuple *t=a->tuples+k;
    if (t->first<*best) {
      u32 h=gfw_acl_hash(t,row+8);
      if (h>=a->nslots) return 0;
      u32 id=a->slots[h];
      if (id!=GFW_ACL_NONE && (id>=a->count || !gfw_acl_chain(a,id,row,best,now))) return 0;
    }
    if (t->last) return 1;
  }
  return 0;
}

static inline int
gfw_acl_decide(const gfw_acl_t *a,u8 *row,time_t now)
{
  u16 port=row[42]*256+row[43];
  u8 family=row[2],proto=row[3];
  u32 best=a->count;
  u32 x=a->head[gfw_acl_bucket(family,0,0)];
  u32 y=proto?a->head[gfw_acl_bucket(family,proto,0)]:GFW_ACL_NONE;
  u32 z=(proto==6 || proto==17) && port?a->head[gfw_acl_bucket(family,proto,port)]:GFW_ACL_NONE;
  if (!gfw_acl_search(a,x,row,&best,&now) || !gfw_acl_search(a,y,row,&best,&now) ||
      !gfw_acl_search(a,z,row,&best,&now)) {
    memcpy(row+48,"@unsupported",12);return 2;
  }
  if (best==a->count) { memcpy(row+48,"@default",8);return 2; }
  const u8 *r=a->rules+a->width*best;
  if (r[5] && now<=0) { memcpy(row+48,"@clock",6);return 2; }
  memcpy(row+48,r+40,64);
  return r[4]?1:2;
}
#endif
