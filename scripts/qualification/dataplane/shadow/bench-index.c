// Compare the first matching SID with a separate ordered scan, entirely
// in memory. Input is a GFD1 image. No external traffic or name resolution.
#include <assert.h>
#include <stdio.h>
#include <time.h>
#include "gfw_native_index.h"

static double cpu(void){return (double)clock()/CLOCKS_PER_SEC;}

// Independent scalar walk of a validated image. The benchmark has no
// destination address, so it must not select EXTERNAL_NET-only rules.
static const uint8_t *next_record(const uint8_t *p)
{
  const uint8_t *q=p+8+p[4];
  if (p[5]&32) for (unsigned j=*q++;j;j--) q+=3+q[0];
  return q;
}

static int excluded(const uint8_t *p,const uint8_t *name,unsigned len)
{
  for (unsigned terms=*p++;terms;terms--,p+=3+p[0]) {
    unsigned stop=(p[2] && p[2]<len)?p[2]:len;
    for (unsigned end=p[0];end<=stop;end++) {
      if ((p[1]&8) && end!=stop) continue;
      unsigned j=0;
      for (;j<p[0];j++) {
        unsigned a=name[end-p[0]+j],b=p[3+j];
        if (p[1]&1) {
          if (a>='A'&&a<='Z') a+=32;
          if (b>='A'&&b<='Z') b+=32;
        }
        if (a!=b) break;
      }
      if (j==p[0]) return 1;
    }
  }
  return 0;
}

static uint32_t reference(const uint8_t *p,const uint8_t *name,unsigned len)
{
  unsigned n=gfw_shadow_u32(p+4);
  p+=20;
  for (unsigned i=0;i<n;i++,p=next_record(p)) {
    unsigned k=p[4],flags=p[5],size=gfw_shadow_u16(p+6);
    unsigned start=!(flags&2);
    if ((flags&16) || k+start>len || (size && len-start!=size)) continue;
    if ((flags&32) && excluded(p+8+k,name+start,len-start)) continue;
    unsigned last=len-k;
    if ((flags&12)==12 && start!=last) continue;
    if (flags&4) last=start;
    if (flags&8) start=last;
    for (unsigned off=start;off<=last;off++) {
      unsigned j=0;
      for (;j<k;j++){
        unsigned a=name[off+j],b=p[8+j];
        if (flags&1) {
          if (a>='A'&&a<='Z') a+=32;
          if (b>='A'&&b<='Z') b+=32;
        }
        if (a!=b) break;
      }
      if (j==k) return gfw_shadow_u32(p);
    }
  }
  return 0;
}

enum { queries=4096, rounds=128 };
static uint8_t image[16u<<20],names[queries][256];
static unsigned lens[queries],want[queries];
int main(void)
{
  size_t size=fread(image,1,sizeof image,stdin);
  assert(!ferror(stdin) && getchar()==EOF);
  gfw_dns_index d={0};
  double start=cpu();
  assert(gfw_dns_build(&d,image,size));
  double build=cpu()-start;
  const uint8_t *p=image+20;
  for (unsigned i=0;i<queries;i+=2){
    if (p==image+size) p=image+20;
    unsigned dot=!(p[5]&2);
    lens[i]=dot+p[4];
    names[i][0]='.';
    memcpy(names[i]+dot,p+8,p[4]);
    lens[i+1]=snprintf((char *)names[i+1],256,".%08x.98765432.audit.example",i);
    for (unsigned j=0;j<7;j++){
      p=next_record(p);
      if (p==image+size) p=image+20;
    }
  }
  start=cpu();
  unsigned hits=0;
  for (unsigned i=0;i<queries;i++){
    want[i]=reference(image,names[i],lens[i]);
    hits+=!!want[i];
  }
  double base=cpu()-start;
  start=cpu();
  for (unsigned r=0;r<rounds;r++)
    for (unsigned i=0;i<queries;i++)
      assert(gfw_dns_candidate(&d,image+12,names[i],lens[i])==want[i]);
  double elapsed=cpu()-start;
  assert(hits && hits<queries && elapsed>0);
  printf("rules=%u states=%u dense=%u build_ms=%.2f samples=%d hits=%u rounds=%d mismatches=0 scalar_ns=%.2f index_ns=%.2f\n",
         d.mp.count,d.mp.used,d.mp.tables,build*1000,queries,hits,rounds,
         base*1e9/queries,elapsed*1e9/(queries*rounds));
  gfw_dns_index_free(&d);
}
