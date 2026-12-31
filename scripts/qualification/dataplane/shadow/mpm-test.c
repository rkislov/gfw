// Compare every (ID, exclusive offset) against an independent byte loop.
// The same compiled machine is reused across arbitrary chunk boundaries.
#include <assert.h>
#include <stdio.h>
#include "gfw_native_file.h"

static unsigned seed=123456;
static unsigned rnd(void)
{
  seed=seed*1664525u+1013904223u;
  return seed>>16;
}

enum { PAT=129, BYTES=4096 };
static uint8_t expected[PAT][BYTES+1];
static void match(void *ctx,uint32_t id,uint64_t end)
{
  (void)ctx;
  assert(id<PAT && end && end<=BYTES && expected[id][end]==1);
  expected[id][end]=0;
}
static void count(void *ctx,uint32_t id,uint64_t end)
{
  assert(end==4);
  ((unsigned *)ctx)[id]++;
}
int main(void)
{
  unsigned char alphabet[]={0,'A','a','B','b',255,'.','X','u',128,'K','K'};
  uint8_t bytes[BYTES];
  for (int pass=0;pass<6;pass++) {
    gfw_mp m={0};
    assert(gfw_mp_init(&m,PAT));
    assert(!gfw_mp_finish(&m) && !gfw_mp_add(&m,bytes,0,0,0));
    for (unsigned j=0;j<BYTES;j++) bytes[j]=alphabet[rnd()%sizeof alphabet];
    unsigned total=0;
    for (unsigned id=0;id<PAT;id++) {
      unsigned n=1+rnd()%11, f=pass%3==0?0:pass%3==1?1:id%2;
      unsigned off=rnd()%(BYTES-n+1);
      assert(gfw_mp_add(&m,bytes+off,n,f,id));
      for (unsigned pos=0;pos+n<=BYTES;pos++) {
        unsigned i=0;
        for (;i<n;i++) {
          unsigned a=bytes[off+i],b=bytes[pos+i];
          if (f && a>=65 && a<=90) a+=32;
          if (f && b>=65 && b<=90) b+=32;
          if (a!=b) break;
        }
        total+=expected[id][pos+n]=i==n;
      }
    }
    assert(total>=PAT && gfw_mp_finish(&m) && !gfw_mp_add(&m,bytes,1,0,0));
    gfw_mp_stream cursor={0};
    for (unsigned off=0;off<BYTES;) {
      unsigned len=1+rnd()%31;
      if (len>BYTES-off) len=BYTES-off;
      assert(gfw_mp_scan(&m,&cursor,bytes+off,len,match,NULL));
      off+=len;
    }
    assert(cursor.off==BYTES);
    for (unsigned j=0;j<sizeof expected;j++) assert(!((uint8_t*)expected)[j]);
    cursor.off=UINT64_MAX;
    assert(!gfw_mp_scan(&m,&cursor,bytes,1,match,NULL));
    gfw_mp_free(&m);
  }
  gfw_mp m={0};
  assert(gfw_mp_init(&m,65536));
  for (unsigned id=0;id<65536;id++) {
    uint8_t key[]={1,id>>8,id,2};
    assert(gfw_mp_add(&m,key,4,0,id));
  }
  assert(gfw_mp_finish(&m));
  static unsigned hits[65536];
  for (unsigned id=0;id<65536;id++) {
    uint8_t key[]={1,id>>8,id,2};
    gfw_mp_stream st={0};
    assert(gfw_mp_scan(&m,&st,key,4,count,hits));
    assert(hits[id]==1);
  }
  for (unsigned id=0;id<65536;id++) assert(hits[id]==1);
  gfw_mp_free(&m);
  puts("PASS binary patterns, overlaps, offsets, split input and 65536 IDs");
}
