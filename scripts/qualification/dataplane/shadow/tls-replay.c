// Offline only. Accept the fixed Ethernet/IPv4/TCP format emitted by
// tls-reference.py, and report every matching SID in policy order.
#include <stdio.h>
#include "gfw_native_uri.h"

static gfw_tls_table table;

static uint32_t le32(const uint8_t *p)
{
  return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}

static int replay(const gfw_dns_index *d,int http,const gfw_uri_index *uri)
{
  gfw_uri_work work;
  gfw_uri_stats stats_uri={0};
  unsigned port=http ? 80:443;
  gfw_host_stats *stats=http ? &table.http:&table.tls;
  uint8_t frame[1514], head[24];
  gfw_dns_hits hits;
  if (fread(head,1,24,stdin)!=24 || le32(head)!=0xa1b2c3d4 ||
      le32(head+4)!=0x40002 || le32(head+20)!=1) return 1;
  unsigned index=0;
  size_t got;
  while ((got=fread(head,1,16,stdin))) {
    if (got!=16 || ++index>1500000) return 1;
    unsigned n=le32(head+8);
    if (n!=le32(head+12) || n<54 || n>sizeof frame || fread(frame,1,n,stdin)!=n ||
        gfw_shadow_u16(frame+12)!=0x800 || frame[14]!=0x45 || frame[23]!=6 ||
        gfw_shadow_u16(frame+16)>n-14 || (gfw_shadow_u16(frame+20)&0xbfff) ||
        (gfw_shadow_u16(frame+34)!=port && gfw_shadow_u16(frame+36)!=port)) return 1;
    unsigned side=gfw_shadow_u16(frame+34)==port;
    unsigned is_http;
    gfw_host_observation obs={0};
    uint32_t first=gfw_host_scan_observed(&table,http?NULL:d,http?d:NULL,frame+14,n-14,side,index,
                                         &hits,&is_http,uri?&obs:NULL);
    if (first && is_http!=(unsigned)http) return 1;
    if (uri && (obs.line_end || first)) {
      if (!obs.slot_plus_one) return 1;
      gfw_uri_match(uri,obs.line_end?table.stream+obs.slot_plus_one-1:NULL,frame+14,&hits,&work,&stats_uri);
      hits=work.combined;
    }
    unsigned count=0;
    printf("%u",index);
    for (unsigned i=0;i<sizeof hits.used/sizeof *hits.used;i++)
      for (uint64_t w=hits.used[i];w;w&=w-1) {
        unsigned word=64*i+__builtin_ctzll(w);
        for (uint64_t b=hits.words[word];b;b&=b-1) {
          unsigned id=64*word+__builtin_ctzll(b);
          if (id>=(uri?uri->count:d->mp.count) || (!uri && !count && first!=d->rules[id].sid)) return 1;
          printf(" %u",uri?uri->rules[id].sid:d->rules[id].sid);
          count++;
        }
      }
    if (hits.count!=count || (!count && first)) return 1;
    putchar('\n');
  }
  fprintf(stderr,"%s packets=%u names=%llu matched=%llu alerts=%llu multiple=%llu "
          "retransmits=%llu unsupported=%llu incomplete=%llu invalid=%llu\n",http?"HTTP":"TLS",index,
          (unsigned long long)stats->outcomes[GT_NAME],(unsigned long long)stats->matches,
          (unsigned long long)stats->alerts,(unsigned long long)stats->multiple,
          (unsigned long long)table.tcp.stats.replays,(unsigned long long)table.tcp.stats.unsupported,
          (unsigned long long)stats->incomplete,(unsigned long long)stats->outcomes[GT_BAD]);
  if (uri) fprintf(stderr,"URI checked=%llu deferred=%llu matched=%llu alerts=%llu\n",
                  (unsigned long long)stats_uri.checked,(unsigned long long)stats_uri.skipped,
                  (unsigned long long)stats_uri.matched,(unsigned long long)stats_uri.alerts);
  if (uri && (stats_uri.skipped || stats_uri.checked!=stats->outcomes[GT_NAME])) return 1;
  return stats->extra || table.tcp.stats.unsupported || stats->incomplete || table.tcp.stats.checked!=index ||
    stats->outcomes[GT_NAME]!=table.tcp.stats.rst || !index || !feof(stdin) || ferror(stdin) || fflush(stdout) || ferror(stdout);
}

int main(int argc,char **argv)
{
  gfw_dns_index db={0};
  if (argc!=2 && argc!=3) return 1;
  FILE *fp=fopen(argv[1],"rb");
  if (!fp) return 1;
  size_t cap=(16u<<20)+1;
  uint8_t *buf=malloc(cap);
  size_t n=buf ? fread(buf,1,cap,fp) : 0;
  int http=n>=4 && !memcmp(buf,"GFH",3);
  int ok=n && n<cap && feof(fp) && !ferror(fp) &&
    gfw_name_build(&db,buf,n,http ? GFW_NAME_HTTP:GFW_NAME_TLS);
  fclose(fp);
  gfw_uri_index uri={0};
  if (ok && argc==3) {
    fp=fopen(argv[2],"rb");
    n=fp?fread(buf,1,cap,fp):0;
    ok=n && n<cap && feof(fp) && !ferror(fp) && http && gfw_uri_build(&uri,buf,n,&db);
    if (fp) fclose(fp);
  }
  free(buf);
  int status=ok?replay(&db,http,uri.image?&uri:NULL):1;
  gfw_uri_free(&uri);
  gfw_dns_index_free(&db);
  return status;
}
