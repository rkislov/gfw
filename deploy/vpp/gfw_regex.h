#ifndef GFW_REGEX_H
#define GFW_REGEX_H
#include <stdlib.h>
#include "gfw_shadow.h"

// Multi-pattern byte DFA, generated offline. No backtracking, allocations
// or external calls during scanning. One immutable image per generation.
typedef struct {
  uint64_t accept,final;
} gfw_rx_mask;
typedef struct {
  uint32_t ids[64],count,states,classes;
  uint8_t alphabet[256];
  uint16_t *transitions;
  gfw_rx_mask *masks;
} gfw_rx;
typedef struct { uint64_t hits; uint16_t state; uint8_t closed; } gfw_rx_stream;

static inline void gfw_rx_free(gfw_rx *d)
{
  free(d->transitions); free(d->masks); memset(d,0,sizeof *d);
}

static inline uint64_t gfw_rx_u64(const uint8_t *p)
{
  return ((uint64_t)gfw_shadow_u32(p)<<32)|gfw_shadow_u32(p+4);
}

static inline int gfw_rx_build(gfw_rx *d,const uint8_t *p,size_t n)
{
  if (!d || d->transitions || !p || n<16 || memcmp(p,"GFR1",4)) return 0;
  unsigned count=gfw_shadow_u32(p+4), states=gfw_shadow_u32(p+8), cols=gfw_shadow_u32(p+12);
  if (!count || count>64 || states<2 || states>4096 || !cols || cols>256 ||
      n!=16u+count*4+256+states*(16+2*cols)) return 0;
  d->count=count;d->states=states;d->classes=cols;p+=16;
  for (unsigned i=0;i<count;i++,p+=4) {
    d->ids[i]=gfw_shadow_u32(p);
    if (!d->ids[i]) goto fail;
    for (unsigned j=0;j<i;j++) if (d->ids[j]==d->ids[i]) goto fail;
  }
  for (unsigned i=0;i<256;i++) {
    if (p[i]>=cols) goto fail;
    d->alphabet[i]=p[i];
  }
  p+=256;
  d->transitions=malloc(states*cols*sizeof *d->transitions);
  d->masks=malloc(states*sizeof *d->masks);
  if (!d->transitions || !d->masks) goto fail;
  for (unsigned i=0;i<states;i++) {
    uint64_t a=gfw_rx_u64(p), f=gfw_rx_u64(p+8);
    if ((!i && (a|f)) || (count<64 && ((a|f)>>count)) || (a&~f)) goto fail;
    d->masks[i]=(gfw_rx_mask){a,f};
    p+=16;
    for (unsigned j=0;j<cols;j++,p+=2) {
      unsigned target=gfw_shadow_u16(p);
      if (!target || target>=states) goto fail;
      d->transitions[i*cols+j]=(uint16_t)target;
    }
  }
  return 1;
fail:
  gfw_rx_free(d);return 0;
}

// Accumulate all IDs across chunks. Only close can satisfy a $ predicate.
static inline int
gfw_rx_scan(const gfw_rx *d,gfw_rx_stream *st,const uint8_t *p,size_t n,int close)
{
  if (!d || !d->transitions || !st || st->closed || st->state>=d->states || (n && !p)) return 0;
  unsigned s=st->state;
  uint64_t found=st->hits;
  for (size_t j=0;j<n;j++) {
    s=d->transitions[s*d->classes+d->alphabet[p[j]]];
    found|=d->masks[s].accept;
  }
  if (close) {found|=d->masks[s].final;st->closed=1;}
  st->state=(uint16_t)s; st->hits=found;
  return 1;
}
#endif
