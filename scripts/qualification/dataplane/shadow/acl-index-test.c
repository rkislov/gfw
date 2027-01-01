// Compare the actual VPP decision code against a policy-order scan.
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#include "gfw_acl_index.h"

static u32 seed = 112357;
static u32 draw(void)
{
  seed = 1664525u * seed + 1013904223u;
  return seed;
}

static int match(const u8 *x, const u8 *y, unsigned n)
{
  for (unsigned j=0; j<n; j++)
    if ((x[j/8]^y[j/8]) & (128u >> (j%8))) return 0;
  return 1;
}

// Schedule used by the generator: Mondays from 23:00 to 01:00 Tuesday.
static const u8 *scan(const gfw_acl_t *a, const u8 *p, time_t now)
{
  for (u32 j=0; j<a->count; j++) {
    const u8 *r = a->rules + a->width*j;
    if (r[0]!=p[2] || (r[1] && r[1]!=p[3]) ||
        ((r[6] || r[7]) && memcmp(r+6,p+42,2))) continue;
    if (r[5] && !(now>=4*86400+23*3600 && now<5*86400+3600)) continue;
    if (match(p+8,r+8,r[2]) && match(p+24,r+24,r[3])) return r;
  }
  return NULL;
}

static void compare(const gfw_acl_t *a, u8 *p, time_t now)
{
  const u8 *r = scan(a,p,now);
  memset(p+48,0,64);
  assert(gfw_acl_decide(a,p,now)==(r && r[4]?1:2));
  assert(!strcmp((char *)p+48, r?(const char *)r+40:"@default"));
}

static void mixed(u32 width)
{
  gfw_acl_t a = {.count=1703, .width=width};
  a.rules = calloc(a.count,width);
  assert(a.rules);
  u8 ports[] = {0,53,80,0,0,0,0,53,0};
  u8 protos[] = {0,17,6,6,17,1,58,17,0};
  u8 mask[] = {0,1,7,9,13,16,24,31,32,41,63,64,65,73,112,127,128};
  for (u32 i=0;i<a.count;i++) {
    u8 *r = a.rules + width*i;
    u32 k = draw()%sizeof protos;
    r[0]=(draw()>>31)?4:6;
    r[1]=protos[k];r[7]=ports[k];
    r[2]=mask[draw()%(r[0]==4?9:sizeof mask)];
    r[3]=mask[draw()%(r[0]==4?9:sizeof mask)];
    if (!r[2] && !r[3]) r[2]=13;
    r[4]=draw()>>31;
    for (int j=8;j<40;j++) r[j]=draw()>>24;
    snprintf((char *)r+40,64,"id-%u",i);
    if (width==128 && i%3==0) {
      r[5]=2;r[104]=5;r[105]=100;r[107]=60;
      memset(r+116,255,8);
    }
  }
  assert(gfw_acl_build(&a) && a.indexed && a.ntuples>100);
  time_t sample[] = {428399,428400,432000,435599,435600};
  for (int i=0;i<8000;i++) {
    u8 p[128]={0};
    const u8 *r = a.rules + width*(draw()%a.count);
    p[2]=r[0];p[3]=r[1]?r[1]:17;p[43]=r[7]?r[7]:53;
    memcpy(p+8,r+8,32);
    if (i%2) p[8+draw()%32]^=0xff;
    if (i%7==0) p[43]=123;
    compare(&a,p,sample[i%5]);
  }
  gfw_acl_release(&a);
  a.rules[2]=129;
  assert(!gfw_acl_build(&a) && !a.head);
  free(a.rules);
}

static void priority(void)
{
  u8 rules[48][128]={{0}}, p[128]={0};
  gfw_acl_t a={.rules=rules[0],.width=128,.count=48};
  p[2]=6;p[3]=17;p[43]=53;
  for (int i=0;i<48;i++) {
    u8 *r=rules[i];
    r[0]=6;r[1]=(i%3==2)?0:17;r[7]=i%3==0?53:0;
    r[2]=i%3==0?128:0;r[3]=i%3==1?65:0;
    r[4]=(i==1);
    snprintf((char *)r+40,64,"test-%d",i);
  }
  rules[0][5]=2;rules[0][104]=5;rules[0][105]=100;
  rules[0][107]=60;memset(rules[0]+116,255,8);
  assert(gfw_acl_build(&a));
  compare(&a,p,428400);compare(&a,p,435600);
  memset(p+48,0,64);
  assert(gfw_acl_decide(&a,p,-1)==2 && !strcmp((char *)p+48,"@clock"));
  p[23]=1;compare(&a,p,432000);
  p[32]=128;compare(&a,p,432000);
  p[3]=6;compare(&a,p,432000);
  p[2]=4;compare(&a,p,432000);
  a.head[0]=a.count;
  memset(p+48,0,64);
  assert(gfw_acl_decide(&a,p,1)==2 && !strcmp((char *)p+48,"@unsupported"));
  gfw_acl_release(&a);
}

static u64 ticks(void)
{
  struct timespec t;
  assert(!clock_gettime(CLOCK_MONOTONIC,&t));
  return (u64)t.tv_sec*1000000000+t.tv_nsec;
}

static void scale(u32 n, int bench)
{
  gfw_acl_t a={.count=n,.width=104,.rules=calloc(n,104)};
  assert(a.rules);
  for (u32 i=0;i<n;i++) {
    u8 *r=a.rules+104*i;
    r[0]=4;r[1]=17;r[2]=32;r[3]=32;r[4]=i%2;r[7]=53;
    r[8]=10;r[9]=i>>16;r[10]=i>>8;r[11]=i;r[24]=192;
    snprintf((char *)r+40,64,"id-%u",i);
  }
  u64 start=ticks();
  assert(gfw_acl_build(&a) && a.indexed==n && a.ntuples==1);
  u64 build=ticks()-start;
  u8 p[128]={0};p[2]=4;p[3]=17;p[43]=53;
  for (int i=0;i<64;i++) {
    memcpy(p+8,a.rules+104*(draw()%n)+8,32);
    if (i%2) p[27]=1;
    compare(&a,p,1);
  }
  u32 count=bench?4000000:n;
  u32 j=0;
  start=ticks();
  for (u32 i=0;i<count;i++) {
    j=(j+7919)%n; // Coprime to all benchmark sizes.
    const u8 *r=a.rules+104*j;
    memcpy(p+8,r+8,32);
    assert(gfw_acl_decide(&a,p,1)==(j%2?1:2));
    assert(!memcmp(p+48,r+40,64));
  }
  u64 elapsed=ticks()-start;
  printf("rules=%u indexed=%u index_bytes=%zu build_ms=%.2f hits=%u ns_per_check=%.2f\n",
         n,a.indexed,(2*GFW_BUCKETS+n+a.nslots)*sizeof(u32)+a.ntuples*sizeof(gfw_acl_tuple),
         build/1e6,count,(double)elapsed/count);
  gfw_acl_release(&a);free(a.rules);
}

int main(int argc, char **argv)
{
  int bench=argc==2 && !strcmp(argv[1],"--bench");
  mixed(104);mixed(128);priority();
  scale(10000,bench);scale(100000,bench);scale(200000,bench);
  return 0;
}
