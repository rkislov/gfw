#ifndef GFW_L7_HOST_SHADOW_H
#define GFW_L7_HOST_SHADOW_H

#include "gfw_l7.h"
#include "gfw_l7_services.h"

// Shadow only. Suffixes are hashed right to left, so lookup reads each byte
// once and probes only at label boundaries. The earliest group wins even
// when a later match is more specific. No result can grant network access.
typedef struct {
  uint16_t next;
  uint8_t ordinal,len;
  uint8_t text[253];
} gfw_l7h_suffix;

typedef struct {
  uint64_t revision;
  uint8_t rule[64],count,unknown,mixed;
  gfw_l7_catalog services;
  struct { uint8_t action; char app[64],name[129]; } groups[32];
  uint16_t heads[4096],used;
  gfw_l7h_suffix suffixes[2048];
} gfw_l7h_index;

static inline unsigned
gfw_l7h_bucket(uint32_t hash)
{
  return (hash^(hash>>16))&4095;
}

static inline int
gfw_l7h_domain(const uint8_t *p,unsigned n)
{
  if (!n || n>253) return 0;
  unsigned label=0,dots=0,text=0;
  for (unsigned i=0;i<n;i++) {
    if (p[i]=='.') {
      if (!label || p[i-1]=='-') return 0;
      label=0;dots++;
    } else {
      if (!gfw_l7_alnum(p[i]) && !(label && p[i]=='-')) return 0;
      if (++label>63) return 0;
      if (p[i]<'0' || p[i]>'9') text++;
    }
  }
  return label && p[n-1]!='-' && dots && text;
}

// The caller owns a fresh zeroed index; publish only after a complete load.
static inline int
gfw_l7h_build(gfw_l7h_index *db,const uint8_t *p,size_t n)
{
  if (!db || db->revision || db->used || !p || n<20 || n>(1u<<20) || memcmp(p,"GFWL7H0",7) ||
      (p[7]!='1' && p[7]!='2')) return 0;
  db->mixed=p[7]=='2';
  if (db->mixed) gfw_l7_service_prepare(&db->services);
  const uint8_t *end=p+n;
  p+=8;
  for (unsigned j=0;j<8;j++) db->revision=(db->revision<<8)|*p++;
  int len=gfw_l7_read_string(&p,end,db->rule,63);
  if (!db->revision || db->revision>INT64_MAX || !len || end-p<2) return 0;
  for (int j=0;j<len;j++)
    if (!gfw_l7_alnum(db->rule[j]) && db->rule[j]!='_' && db->rule[j]!='-') return 0;
  db->unknown=*p++;
  db->count=*p++;
  if (db->unknown<2 || db->unknown>3 || !db->count || db->count>32) return 0;
  for (unsigned i=0;i<db->count;i++) {
    if (p==end || *p<1 || *p>3) return 0;
    db->groups[i].action=*p++;
    char *name=db->groups[i].name,*app=db->groups[i].app;
    len=gfw_l7_read_string(&p,end,name,128);
    if (!len || !gfw_l7_group_name((const uint8_t *)name,len)) return 0;
    for (unsigned j=0;j<i;j++) if (!strcmp(db->groups[j].name,name)) return 0;
    if (p==end) return 0;
    if (db->mixed && !*p) {
      p++;
      if (!gfw_l7_service_group(&db->services,&p,end,i+1)) return 0;
      continue;
    }
    if (!gfw_l7_service_token(&p,end,app) || p==end) return 0;
    unsigned count=*p++;
    if (!count || count>64) return 0;
    for (unsigned j=0;j<count;j++) {
      uint8_t suffix[254];
      len=gfw_l7_read_string(&p,end,suffix,253);
      if (!gfw_l7h_domain(suffix,len)) return 0;
      uint32_t hash=2166136261u;
      for (int k=len-1;k>=0;k--) {
        if (suffix[k]!=gfw_l7_lower(suffix[k])) return 0;
        hash=(hash^suffix[k])*16777619u;
      }
      uint16_t *head=db->heads+gfw_l7h_bucket(hash);
      for (unsigned k=*head;k;k=db->suffixes[k-1].next) {
        const gfw_l7h_suffix *s=db->suffixes+k-1;
        if (s->ordinal==i+1 && s->len==len && !memcmp(s->text,suffix,len)) return 0;
      }
      gfw_l7h_suffix *s=db->suffixes+db->used;
      memcpy(s->text,suffix,len);
      s->len=len;s->ordinal=i+1;s->next=*head;
      *head=++db->used;
    }
  }
  return p==end && db->used && (!db->mixed || db->services.tokens);
}

typedef struct {
  unsigned ordinal,reason,service;
} gfw_l7h_result;

enum { GFW_L7_NAMED=1, GFW_L7_DOMAIN=2, GFW_L7_GENERIC=4 };

static inline gfw_l7h_result
gfw_l7h_select(const gfw_l7h_index *db,const uint8_t *p,unsigned n,unsigned http,unsigned split,unsigned sources)
{
  gfw_l7h_result result={0};
  if ((!p && n) || n>254 || http>1) return result;
  if (n && p[n-1]=='.') n--;
  if (n && !gfw_l7h_domain(p,n)) return result;
  unsigned best=33,service=0;
  const gfw_l7_catalog *c=&db->services;
  uint32_t hash=2166136261u;
  for (unsigned i=n;i--;) {
    hash=(hash^gfw_l7_lower(p[i]))*16777619u;
    if (i && p[i-1]!='.') continue;
    for (unsigned k=(sources&GFW_L7_DOMAIN)?db->heads[gfw_l7h_bucket(hash)]:0;k;k=db->suffixes[k-1].next) {
      const gfw_l7h_suffix *s=db->suffixes+k-1;
      if (s->ordinal>=best || s->len!=n-i) continue;
      unsigned j=0;
      while (j<s->len && s->text[j]==gfw_l7_lower(p[i+j])) j++;
      if (j==s->len) best=s->ordinal;
    }
    if (db->mixed && (sources&GFW_L7_NAMED)) {
      for (unsigned k=c->heads[(hash^(hash>>16))&127];k;k=c->next[k-1]) {
        const char *name=gfw_l7_services[k-1].suffix;
        if (strlen(name)!=n-i) continue;
        unsigned j=0;
        while (j<n-i && (uint8_t)name[j]==gfw_l7_lower(p[i+j])) j++;
        if (j==n-i) { service=k;break; }
      }
    }
  }
  if (best<33) result=(gfw_l7h_result){best,GFW_SUFFIX,0};
  if (service || (sources&GFW_L7_GENERIC)) {
    gfw_l7_choice choice=service?c->choice[service-1][http]:c->generic[http];
    if (choice.ordinal && choice.ordinal<best) {
      // The reference HTTP classifier may not see a segmented request.
      // Keep that ambiguity explicit and never fall through to a later group.
      if (http && split) return (gfw_l7h_result){0,GFW_SPLIT,0};
      result=(gfw_l7h_result){choice.ordinal,choice.reason,service};
    }
  }
  return result;
}

static inline gfw_l7h_result
gfw_l7h_decide(const gfw_l7h_index *db,const uint8_t *p,unsigned n,unsigned http,unsigned split)
{
  return gfw_l7h_select(db,p,n,http,split,GFW_L7_NAMED|GFW_L7_DOMAIN);
}

static inline unsigned
gfw_l7h_lookup(const gfw_l7h_index *db,const uint8_t *p,unsigned n)
{
  return gfw_l7h_decide(db,p,n,0,0).ordinal;
}
#endif
