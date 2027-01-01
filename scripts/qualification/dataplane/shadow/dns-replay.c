// Offline only. Accept the fixed Ethernet/IPv4/UDP format emitted by
// dns-reference.py, and report every matching SID in policy order.
#include <stdio.h>
#include "gfw_native_index.h"

static uint32_t le32(const uint8_t *p)
{
  return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}

static int replay(const gfw_dns_index *d)
{
  uint8_t frame[1514], name[254], head[24];
  gfw_dns_hits hits;
  if (fread(head,1,24,stdin)!=24 || le32(head)!=0xa1b2c3d4 ||
      le32(head+4)!=0x40002 || le32(head+20)!=1) return 1;
  unsigned index=0;
  size_t got;
  while ((got=fread(head,1,16,stdin))) {
    if (got!=16 || ++index>500000) return 1;
    unsigned n=le32(head+8);
    if (n!=le32(head+12) || n<59 || n>sizeof frame || fread(frame,1,n,stdin)!=n ||
        gfw_shadow_u16(frame+12)!=0x800 || frame[14]!=0x45 || frame[23]!=17 ||
        gfw_shadow_u16(frame+16)!=n-14 || (gfw_shadow_u16(frame+20)&0xbfff) ||
        gfw_shadow_u16(frame+38)!=n-34 ||
        gfw_dns_parse(frame+42,n-42,gfw_shadow_u16(frame+34),gfw_shadow_u16(frame+36),1)!=1)
      return 1;
    unsigned len=gfw_dns_name(frame+42,n-42,name);
    if (!len) return 1;
    uint32_t first=gfw_name_match(d,frame+26,frame+30,name,len,&hits);
    unsigned count=0;
    printf("%u",index);
    for (unsigned i=0;i<sizeof hits.used/sizeof *hits.used;i++)
      for (uint64_t w=hits.used[i];w;w&=w-1) {
        unsigned word=64*i+__builtin_ctzll(w);
        for (uint64_t b=hits.words[word];b;b&=b-1) {
          unsigned id=64*word+__builtin_ctzll(b);
          if (id>=d->mp.count || (!count && first!=d->rules[id].sid)) return 1;
          printf(" %u",d->rules[id].sid);
          count++;
        }
      }
    if (hits.count!=count || (!count && first)) return 1;
    putchar('\n');
  }
  return !index || !feof(stdin) || ferror(stdin) || fflush(stdout) || ferror(stdout);
}

int main(int argc,char **argv)
{
  gfw_dns_index db={0};
  if (argc!=2) return 1;
  FILE *fp=fopen(argv[1],"rb");
  if (!fp) return 1;
  size_t cap=(16u<<20)+1;
  uint8_t *buf=malloc(cap);
  size_t n=buf ? fread(buf,1,cap,fp) : 0;
  int ok=n && n<cap && feof(fp) && !ferror(fp) && gfw_dns_build(&db,buf,n);
  fclose(fp);
  free(buf);
  if (!ok) return 1;
  int status=replay(&db);
  gfw_dns_index_free(&db);
  return status;
}
