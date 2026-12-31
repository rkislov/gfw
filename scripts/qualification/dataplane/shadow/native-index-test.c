// Read the actual images from the Go compiler, including exception tags.
#include <assert.h>
#include <stdio.h>
#include <arpa/inet.h>
#include "gfw_native_file.h"
#include "gfw_regex.h"

static size_t read_image(const char *file,uint8_t *p)
{
  FILE *fp=fopen(file,"rb");
  assert(fp);
  size_t n=fread(p,1,4096,fp);
  assert(n && feof(fp) && !fclose(fp));
  return n;
}
static gfw_http_table table;
static unsigned size;
static const uint8_t *segment(unsigned seq,unsigned flags,const char *s)
{
  uint8_t p[512]={0x45};
  size_t n=strlen(s)+40;
  assert(n<=sizeof p);
  p[2]=n>>8; p[3]=n; p[9]=6;
  p[24]=seq>>24; p[25]=seq>>16; p[26]=seq>>8; p[27]=seq;
  p[32]=0x50; p[33]=flags;
  memcpy(p+40,s,n-40);
  return gfw_http_segment(&table,p,n,1000,&size);
}
static void http(void)
{
  const char *s="HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
  assert(!segment(0xffffffffu,18,""));
  assert(!segment(0,16,s));
  assert(!segment(0,16,s));
  const uint8_t *p=segment(strlen(s)-1,17,"bcd");
  assert(p && size==4 && !memcmp(p,"abcd",4));
  for (int i=0;i<3;i++) {
    assert(!segment(0,18,""));
    assert(!segment(1,16,s));
    assert(!segment(strlen(s)+(i==0?2:0),i==1?4:16,"xcd"));
    assert(!segment(strlen(s)+1,17,"cd")); // gap, reset or conflicting retransmit
  }
  const char *bad[]={
    "Content-Length: 4\r\nContent-Length: 4",
    "Content-Length: 32768", "Content-Length: -1", "Content-Length: 3",
    "Transfer-Encoding: chunked", "Content-Encoding: gzip\r\nContent-Length: 4",
  };
  for (unsigned i=0;i<sizeof bad/sizeof bad[0];i++) {
    char response[256];
    snprintf(response,sizeof response,"HTTP/1.1 200 OK\r\n%s\r\n\r\nabcd",bad[i]);
    assert(!segment(100,18,""));
    assert(!segment(101,17,response));
  }
  assert(table.complete==1 && table.unsupported>=9);
}

int main(void)
{
  uint8_t b[4097], *p=b+1;
  size_t n=read_image("dns",p);
  gfw_dns_index d={0};
  for (size_t j=0;j<n;j++) assert(!gfw_dns_build(&d,p,j));
  assert(gfw_dns_build(&d,p,n));
  uint8_t src[]={192,0,2,1};
#define CAND(x) gfw_dns_candidate(&d,src,(const uint8_t *)x,sizeof(x)-1)
  assert(CAND(".bad.example")==1 && CAND(".x.BAd.eXample")==1);
  assert(!CAND(".notbad.example") && !CAND(".bad.example.org"));
  assert(CAND(".Examplezz")==2 && !CAND(".examplezz") && !CAND(".Examplez"));
  assert(CAND(".exampLe")==3 && CAND(".password.test")==4);
  src[2]=3;
  assert(!CAND(".bad.example"));
  gfw_dns_index_free(&d);
  uint8_t query[19]={[12]=1,'a',3,'C','O','M',0}, name[254];
  assert(gfw_dns_name(query,19,name)==6 && !memcmp(name,".a.COM",6));
  query[16]='.';
  assert(!gfw_dns_name(query,19,name));
  n=read_image("ioc",p);
  gfw_ioc_index db={0};
  for (size_t j=0;j<n;j++) assert(!gfw_ioc_build(&db,p,j));
  assert(gfw_ioc_build(&db,p,n));
#define DOMAIN(x) gfw_ioc_domain(&db,(const uint8_t *)x,sizeof(x)-1)
  assert(DOMAIN("BAD.example") && DOMAIN("a.bad.example"));
  assert(!DOMAIN("notbad.example") && !DOMAIN("bad.example.org"));
  assert(!DOMAIN("safe.BAD.EXAMPLE") && !DOMAIN("a.more.bad.example"));
  const uint8_t *hit=DOMAIN("more.bad.example");
  assert(hit && hit[2]==16);
  uint8_t ip[16]={192,0,2,1};
  assert(gfw_ioc_addr(&db,ip,0)[1]==24);
  ip[3]=130; assert(gfw_ioc_addr(&db,ip,0)[1]==25);
  ip[3]=131; assert(!gfw_ioc_addr(&db,ip,0));
  assert(inet_pton(AF_INET6,"2001:db8:1::2",ip)==1 && gfw_ioc_addr(&db,ip,1)[1]==128);
  ip[15]=3; assert(gfw_ioc_addr(&db,ip,1)[1]==48);
  ip[7]=1; assert(!gfw_ioc_addr(&db,ip,1));
  uint8_t digest[32];
  memset(digest,0xab,32);
  assert(gfw_ioc_digest(&db,digest,32));
  digest[31]^=1; assert(!gfw_ioc_digest(&db,digest,32));
  gfw_ioc_free(&db);
  p[12+4+3]=1;
  assert(!gfw_ioc_build(&db,p,n)); // host bits in /24
  assert(!DOMAIN("bad.example"));
  n=read_image("rx",p);
  gfw_rx rx={0};
  for (size_t j=0;j<n;j++) assert(!gfw_rx_build(&rx,p,j));
  assert(gfw_rx_build(&rx,p,n));
  const uint8_t input[]="abc17";
  for (unsigned j=0;j<=5;j++) {
    gfw_rx_stream s={0};
    assert(gfw_rx_scan(&rx,&s,input,j,0));
    assert(!(s.hits&5)); // $ still pending
    assert(gfw_rx_scan(&rx,&s,input+j,5-j,1) && s.hits==15);
    assert(!gfw_rx_scan(&rx,&s,input,5,0));
  }
  gfw_rx_stream s={0};
  const uint8_t raw[]={0,255,'a','B','C','0','7'};
  assert(gfw_rx_scan(&rx,&s,raw,sizeof raw,1) && s.hits==18);
  gfw_rx_free(&rx);
  p[n-1]=p[n-2]=255;
  assert(!gfw_rx_build(&rx,p,n));
  http();
  return 0;
}
