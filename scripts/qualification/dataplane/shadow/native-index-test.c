// Read the actual images from the Go compiler, including exception tags.
#include <assert.h>
#include <stdio.h>
#include <arpa/inet.h>
#include "gfw_native_file.h"
#include "gfw_regex.h"
#include "gfw_native_tls.h"
#include "gfw_native_web.h"

static size_t read_image(const char *file,uint8_t *p)
{
  FILE *fp=fopen(file,"rb");
  assert(fp);
  size_t n=fread(p,1,4096,fp);
  assert(n && feof(fp) && !fclose(fp));
  return n;
}
static gfw_http_table table;
static unsigned size,port=1,now=1000;
static uint8_t result[GFW_HTTP_BODY];
static void consume(unsigned slot,unsigned offset,const uint8_t *data,unsigned len)
{
  assert(slot<GFW_HTTP_SLOTS && len && len<=sizeof result-offset);
  if (!offset) size=0;
  assert(offset==size);
  memcpy(result+offset,data,len);
  size+=len;
}
static const uint8_t *packet(unsigned seq,unsigned flags,const void *s,unsigned len)
{
  uint8_t p[1536]={0x45};
  size_t n=len+40;
  assert(n<=sizeof p);
  p[2]=n>>8; p[3]=n; p[9]=6;
  p[23]=port;
  p[24]=seq>>24; p[25]=seq>>16; p[26]=seq>>8; p[27]=seq;
  p[32]=0x50; p[33]=flags;
  memcpy(p+40,s,n-40);
  return gfw_http_segment(&table,p,n,now,consume)?result:NULL;
}
static const uint8_t *segment(unsigned seq,unsigned flags,const char *s)
{
  return packet(seq,flags,s,strlen(s));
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
    port++;
    assert(!segment(0,18,""));
    assert(!segment(1,16,s));
    assert(!segment(strlen(s)+(i==0?2:0),i==1?4:16,"xcd"));
    assert(!segment(strlen(s)+1,17,"cd")); // gap, reset or conflicting retransmit
  }
  const char *bad[]={
    "Content-Length: 4\r\nContent-Length: 4",
    "Content-Length: 32768", "Content-Length: -1", "Content-Length: 3",
    "Transfer-Encoding: chunked", "Content-Encoding: gzip\r\nContent-Length: 4",
    "Transfer-Encoding: chunked\r\nContent-Length: 4",
    "Content-Length: 4\r\nTransfer-Encoding: chunked", "Content-Length: 8388609",
    "Transfer-Encoding: gzip, chunked", "Content-Length : 4", "Content-Length: 0",
  };
  for (unsigned i=0;i<sizeof bad/sizeof bad[0];i++) {
    port++;
    char response[256];
    snprintf(response,sizeof response,"HTTP/1.1 200 OK\r\n%s\r\n\r\nabcd",bad[i]);
    assert(!segment(100,18,""));
    assert(!segment(101,17,response));
  }
  assert(table.complete==1 && table.unsupported==3+sizeof bad/sizeof bad[0]);
}

static void chunked(void)
{
  const char hdr[]="HTTP/1.1 200 OK\r\nTransfer-Encoding:\tChuNKeD \r\n\r\n";
  const char chunks[]="1\r\na\r\nA\r\nbcdefghijk\r\n2\r\nlm\r\n0\r\n\r\n";
  char wire[256];
  unsigned len=snprintf(wire,sizeof wire,"%s%s",hdr,chunks);
  // Every split, including the header terminator and final CRLF. Deliver
  // the tail with FIN first and duplicate it, then fill the hole.
  for (unsigned split=1;split<len;split++) {
    uint32_t first=0xffffffe0u+split;
    assert(!segment(first-1,18,""));
    assert(!packet(first+split,17,wire+split,len-split));
    assert(!packet(first+split,17,wire+split,len-split));
    assert(!segment(first-1,18,"")); // duplicate handshake must keep tail
    assert(packet(first,16,wire,split));
    assert(size==13 && !memcmp(result,"abcdefghijklm",size));
    assert(!segment(first,17,wire)); // no second result
  }
  assert(table.chunked==len-1 && table.reordered>=len-1 && table.repeated>=len-1);
  uint64_t conflicts=table.conflicts;
  assert(!segment(0xffffffe0u+len-1,16,"x"));
  assert(table.conflicts==conflicts+1 && table.chunked==len-1);
  const char *bad[]={
    "2\r\na", "2\r\nab\r\n", "1\r\na\r\n0\r\n", "0\r\n\r\n",
    "1;ext\r\na\r\n0\r\n\r\n", "1\r\na\r\n0\r\nTrailer: v\r\n\r\n",
    "1\r\na\r\n0\r\n\r\nx", "100000000\r\n", "800001\r\n",
    "1\r\na\r\n800000\r\n", "1\na\r\n0\r\n\r\n", "1\r\na\rX0\r\n\r\n"
  };
  uint64_t before=table.unsupported;
  for (unsigned i=0;i<sizeof bad/sizeof bad[0];i++) {
    assert(!segment(i+500,18,""));
    assert(!segment(i+501,16,hdr));
    assert(!segment(i+501+strlen(hdr),17,bad[i]));
  }
  assert(table.unsupported-before==sizeof bad/sizeof bad[0]);
  // Two contradictory retransmissions while a preceding hole is open.
  before=table.conflicts;
  assert(!segment(880,18,""));
  assert(!segment(887,16,".1"));
  assert(!segment(887,16,".2"));
  assert(!segment(881,17,wire));
  assert(table.conflicts==before+1);
  assert(!segment(881,18,""));
  now+=30001;
  assert(!segment(882,17,wire));
  assert(!segment(882,18,""));
  assert(!segment(883+GFW_HTTP_WINDOW,16,"x"));
  assert(!segment(883,17,wire));
}

static void large_file(void)
{
  static uint8_t wire[GFW_HTTP_BODY+256];
  unsigned head=snprintf((char *)wire,256,"HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n",GFW_HTTP_BODY);
  for (unsigned i=0;i<GFW_HTTP_BODY;i++) wire[head+i]=(i*97u)^(i>>8);
  const unsigned length=head+GFW_HTTP_BODY;
  uint32_t first=0xfffe0000;
  assert(!segment(first-1,18,""));
  for (unsigned i=0;i<length;) {
    unsigned step=length-i>1448?1448:length-i, n=step;
    if (i%3==0 && n>100) {
      assert(!packet(first+i+97,16,wire+i+97,n-97));
      n=97;
    }
    const uint8_t *out=packet(first+i,16,wire+i,n);
    if (out) {
      assert(i+step==length && size==GFW_HTTP_BODY && !memcmp(result,wire+head,size));
      return;
    }
    i+=step;
  }
  assert(0);
}

static void test_client_hello(void)
{
  uint8_t b[4097], *p=b+1;
  size_t n=read_image("tls",p);
  gfw_dns_index d={0};
  assert(!gfw_dns_build(&d,p,n));
  for (size_t j=0;j<n;j++) assert(!gfw_name_build(&d,p,j,1));
  assert(gfw_name_build(&d,p,n,1));
  uint8_t home[]={192,0,2,3}, away[]={198,51,100,2};
  uint8_t host[254], buf[256]={22,3,1,0,67, 1,0,0,63, 3,3,
     [43]=0,0,2,192,47,1,0,0,20, 0,0,0,16,0,14,0,0,11};
  unsigned len;
  memcpy(buf+61,"Bad.example",11);
  for (unsigned cut=0;cut<72;cut++) {
    gfw_tls_stream s={0};
    assert(gfw_tls_feed(&s,buf,cut,host,&len)==GT_MORE && !len);
    assert(gfw_tls_feed(&s,buf+cut,72-cut,host,&len)==GT_NAME);
    assert(len==12 && !memcmp(host,".Bad.example",12));
  }
  gfw_dns_hits all;
  assert(gfw_name_match(&d,home,away,host,len,&all)==15 && all.count==2);
  assert(gfw_name_match(&d,home,home,host,len,&all)==14 && all.count==1);
  assert(!gfw_name_match(&d,away,home,host,len,&all) && !all.count);
  host[1]='b';
  assert(!gfw_name_match(&d,home,home,host,len,&all));
  assert(gfw_name_match(&d,home,away,host,len,&all)==15 && all.count==1);
  gfw_dns_index_free(&d);
  for (unsigned cut=1;cut<67;cut++) {
    gfw_tls_stream s={0};
    uint8_t tail[5]={22,3,3,0,67-cut};
    buf[4]=cut;
    assert(gfw_tls_feed(&s,buf,cut+5,host,&len)==GT_MORE);
    assert(gfw_tls_feed(&s,tail,5,host,&len)==GT_MORE);
    assert(gfw_tls_feed(&s,buf+5+cut,67-cut,host,&len)==GT_NAME);
  }
  uint8_t *hello=buf+9;
  gfw_host_observation observed={0};
  gfw_tls_stream root={0};
  buf[4]=67;
  memcpy(buf+61,"sub.max.ru.",11);
  root.result=gfw_tls_feed(&root,buf,72,observed.name,&len);
  assert(root.result==GT_BAD);
  gfw_host_project(&observed,&root,len,8);
  assert(observed.outcome==GT_NAME && observed.len==11 && !memcmp(observed.name,".sub.max.ru",11));
  root.records=2;
  gfw_host_project(&observed,&root,len,8);
  assert(observed.outcome==GT_LIMIT && !observed.len);
  memcpy(buf+61,"Bad.example",11);
  for (unsigned i=0;i<63;i++) assert(gfw_tls_hello(hello,i,host,&len)!=GT_NAME);
  for (unsigned i=51;i<=60;i++) {
    buf[i]^=1;
    assert(gfw_tls_hello(hello,63,host,&len)!=GT_NAME);
    buf[i]^=1;
  }
  buf[61]='-';
  assert(gfw_tls_hello(hello,63,host,&len)==GT_BAD);
  buf[61]='B';
  buf[51]=24; buf[72]=254; buf[73]=13;
  assert(gfw_tls_hello(hello,67,host,&len)==GT_ECH && !len);
  buf[72]=buf[73]=0;
  assert(gfw_tls_hello(hello,67,host,&len)==GT_BAD);
  buf[51]=0;
  assert(gfw_tls_hello(hello,43,host,&len)==GT_NO_NAME && !len);
  gfw_tls_stream s={0};
  buf[3]=33;
  assert(gfw_tls_feed(&s,buf,5,host,&len)==GT_LIMIT);
}

static void test_http_host(void)
{
  uint8_t b[4097], *p=b+1;
  size_t n=read_image("host",p);
  gfw_dns_index d={0};
  assert(!gfw_dns_build(&d,p,n) && !gfw_name_build(&d,p,n,GFW_NAME_TLS));
  for (size_t j=0;j<n;j++) assert(!gfw_name_build(&d,p,j,GFW_NAME_HTTP));
  assert(gfw_name_build(&d,p,n,GFW_NAME_HTTP));
  uint8_t home[]={192,0,2,3}, away[]={198,51,100,2}, host[254];
  unsigned len;
  gfw_dns_hits hits;
  const uint8_t get[]="GET /a HTTP/1.1\r\nhOsT:\tBad.EXAMPLE  \r\nConnection: close\r\n\r\n";
  for (unsigned cut=0;cut<sizeof get-1;cut++) {
    gfw_tls_stream s={0};
    assert(gfw_host_feed(d.http_version,&s,get,cut,host,&len)==GT_MORE && !len);
    assert(gfw_host_feed(d.http_version,&s,get+cut,sizeof get-1-cut,host,&len)==GT_NAME);
    assert(len==12 && !memcmp(host,".bad.example",12));
    assert(gfw_name_match(&d,home,away,host,len,&hits)==17 && hits.count==2);
    assert(gfw_name_match(&d,home,home,host,len,&hits)==16 && hits.count==1);
    assert(!gfw_name_match(&d,away,home,host,len,&hits) && !hits.count);
  }
  assert(d.http_version==8);
  const char zero[]="POST / HTTP/1.1\r\nHost: bad.example\r\nContent-Length:\t0 \r\n\r\n";
  assert(gfw_host_request(8,(const uint8_t *)zero,sizeof zero-1,host,&len,0,NULL)==GT_NAME);
  assert(gfw_host_request(7,(const uint8_t *)zero,sizeof zero-1,host,&len,0,NULL)==GT_LIMIT);
  const char rooted[]="GET / HTTP/1.1\r\nHost: API.Max.Ru.:8080\r\n\r\n";
  gfw_tls_stream rooted_http={.http=1};
  gfw_host_observation observation={0};
  rooted_http.result=gfw_host_feed(8,&rooted_http,(const uint8_t *)rooted,sizeof rooted-1,observation.name,&len);
  assert(rooted_http.result==GT_BAD);
  gfw_host_project(&observation,&rooted_http,len,8);
  assert(observation.outcome==GT_NAME && observation.len==11 && !memcmp(observation.name,".api.max.ru",11));
  const char *requests[]={
    "HEAD / HTTP/1.0\r\nHost: sub.bad.example:80\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: notbad.example\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example.invalid\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: Bad.Example:8080\r\n\r\n"
  };
  for (unsigned i=0;i<4;i++) {
    gfw_tls_stream s={0};
    for (unsigned j=0;requests[i][j];j++)
      assert(gfw_host_feed(d.http_version,&s,(const uint8_t *)requests[i]+j,1,host,&len)==
             (requests[i][j+1] ? GT_MORE:GT_NAME));
    assert(gfw_name_match(&d,home,away,host,len,&hits)==(i==0 || i==3 ? 17u:0u));
    if (i==3) {
      gfw_tls_stream old={0};
      assert(gfw_host_feed(7,&old,(const uint8_t *)requests[i],strlen(requests[i]),host,&len)==GT_NAME);
      assert(!gfw_name_match(&d,home,away,host,len,&hits));
    }
  }
  const char *invalid[]={
    "GET / HTTP/1.1\r\nHost: bad.example\r\nHost: other\r\n\r\n",
    "GET / HTTP/1.1\r\nX-Host: bad.example\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example:65536\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example:\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example \r\n another\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad..example\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example\r\nContent-Length: 1\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: bad.example\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: bad.example\r\nContent-Length: 00\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: bad.example\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: bad.example\r\nContent-Length: 0\r\n\r\nx",
    "GET http://other/ HTTP/1.1\r\nHost: bad.example\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example\r\n\r\nGET / HTTP/1.1\r\n\r\n",
    "HTTP/1.1 200 OK\r\nHost: bad.example\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: bad.example\r\n"
  };
  for (unsigned i=0;i<sizeof invalid/sizeof *invalid;i++) {
    gfw_tls_stream s={0};
    assert(gfw_host_feed(d.http_version,&s,(const uint8_t *)invalid[i],strlen(invalid[i]),host,&len)!=GT_NAME && !len);
  }
  gfw_tls_stream full={0};
  full.used=GT_MAX-1;
  assert(gfw_host_feed(d.http_version,&full,get,2,host,&len)==GT_LIMIT && !len);
  gfw_dns_index_free(&d);
}

static void test_host_constraints(void)
{
  uint8_t bytes[128]={'G','F','H','8',0,0,0,1,0,0,0,0,192,0,2,0,24,0,0,0,
    0,0,0,9,4,64,0,0,'t','e','s','t',3,2,3,'.','o','n',4,'.','o','f','f'};
  const uint8_t home[]={192,0,2,4},away[]={198,51,100,2};
  gfw_dns_hits hits;
  gfw_dns_index h={0};
  size_t end=43;
  for (size_t j=0;j<end;j++) assert(!gfw_name_build(&h,bytes,j,GFW_NAME_HTTP));
  bytes[3]='7';
  assert(!gfw_name_build(&h,bytes,end,GFW_NAME_HTTP));
  bytes[3]='8';
  bytes[33]=17;
  assert(!gfw_name_build(&h,bytes,end,GFW_NAME_HTTP));
  bytes[33]=2;
  assert(gfw_name_build(&h,bytes,end,GFW_NAME_HTTP));
  static const char *names[]={".test.on",".test.mid.off",".on.test",".test.off.test",".test.off.x"};
  for (unsigned i=0;i<5;i++)
    assert(gfw_name_match(&h,home,away,(const uint8_t *)names[i],strlen(names[i]),&hits)==(i<2?9u:0u));
  gfw_dns_index_free(&h);
  bytes[25]=128;
  bytes[32]=0;
  assert(!gfw_name_build(&h,bytes,33,GFW_NAME_HTTP));
  bytes[32]=64;
  assert(!gfw_name_build(&h,bytes,33,GFW_NAME_HTTP));
  bytes[32]=4;
  assert(gfw_name_build(&h,bytes,33,GFW_NAME_HTTP));
  const uint8_t test[]=".test";
  assert(!gfw_name_match(&h,home,away,test,5,&hits));
  assert(gfw_name_match_headers(&h,home,away,test,5,&hits,0)==9);
  assert(!gfw_name_match_headers(&h,home,away,test,5,&hits,4));
  gfw_dns_index_free(&h);
}

static void test_uri(void)
{
  uint8_t bytes[4097],ip[20]={0},host[254];
  unsigned len;
  size_t n=read_image("host",bytes);
  gfw_dns_index h={0};
  assert(gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  n=read_image("uri",bytes);
  gfw_uri_index d={0};
  for (size_t j=0;j<n;j++) assert(!gfw_uri_build(&d,bytes,j,&h));
  assert(!gfw_uri_build(&d,bytes,n+1,&h));
  h.rules[1].sid++;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  h.rules[1].sid--;
  bytes[25]=9;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[25]=2;
  bytes[24]=17;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[24]=31;
  // A whitespace marker is only valid on the last member of an independent pair.
  bytes[n-7]=254;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[n-7]=255;
  bytes[n-8]=0;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[n-8]=1;
  bytes[n-14]=1;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[n-14]=0;
  assert(gfw_uri_build(&d,bytes,n,&h));
  memset(bytes,0,n);
  assert(d.count==6 && d.mp.count==4 && d.rules[0].sid==31 &&
         d.rules[1].sid==17 && d.rules[2].sid==11 && d.rules[3].sid==16 && d.rules[4].sid==51 && d.rules[5].sid==52);
  gfw_dns_hits names={0};
  gfw_uri_work work;
  gfw_uri_stats stats={0};
  gfw_dns_record(&names,0);gfw_dns_record(&names,1);
  const uint8_t addr[]={192,0,2,2,198,51,100,2};
  memcpy(ip+12,addr,8);
  static const struct { const char *path; unsigned mask; } cases[]={
    {"/LEFT~right",15}, {"/LEFTright",14}, {"/right~left",14},
    {"/left~RIGHT",10}, {"/left",10}, {"/left~right~left~right",15},
    {"/a?arg=LEFT~right",15}, {"/left~right%31",10}, {"/left//right",15}, {"/left/./right",15},
    {"/left/a/../right",15}, {"/other/../left%20right",47}, {"/x?left/../right",15},
    {"/left/../right",10}, {"/left+right",10},
    {"/left%20right",47}, {"/left%20%20RIGHT",42}, {"/left%20~%20right",15},
    {"/q?arg=left~left%20right",47}, {"/left%20right%20",47}, {"/%20",10},
    {"/left%20right%2",10}, {"/left%20right%",10}, {"/left%09right",10}
  };
  for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) {
    gfw_tls_stream s={0};
    s.http=1;
    int total=snprintf((char *)bytes,sizeof bytes,"GET %s HTTP/1.1\r\nHost: bad.example\r\n\r\n",cases[i].path);
    for (int j=0;j<total;j++) {
      s.result=gfw_host_feed(8,&s,bytes+j,1,host,&len);
      if (j+1==(int)strlen(cases[i].path)+15) assert(s.line_end==j+1 && !s.result);
    }
    assert(s.result==GT_NAME);
    unsigned count=gfw_uri_match(&d,&s,ip,&names,&work,&stats);
    assert(count==(unsigned)__builtin_popcount(cases[i].mask) && work.combined.words[0]==cases[i].mask);
    if (!i) {
      memcpy(ip+12,addr+4,4);
      assert(gfw_uri_match(&d,&s,ip,&names,&work,&stats)==2);
      memcpy(ip+16,addr,4);
      assert(gfw_uri_match(&d,&s,ip,&names,&work,&stats)==3 && work.combined.words[0]==26);
      memcpy(ip+12,addr,8);
      assert(gfw_uri_match(&d,NULL,ip,&names,&work,&stats)==2 && work.combined.words[0]==10);
    }
  }
  assert(stats.skipped==5);
  // The method is recognized in an earlier read only after the space.
  // Exercise every possible first split including a split CRLF.
  const char *methods[]={"GET","HEAD","POST"};
  for (unsigned m=0;m<3;m++) {
    unsigned line=snprintf((char *)bytes,sizeof bytes,"%s /left~right HTTP/1.1\r\n",methods[m]);
    bytes[line]='H';
    for (unsigned split=0;split<line;split++) {
      gfw_tls_stream s={0};
      s.http=1;
      if (split) assert(!gfw_host_feed(8,&s,bytes,split,host,&len));
      assert(!s.line_end && !s.uri_wait);
      assert(!gfw_host_feed(8,&s,bytes+split,line-split,host,&len));
      assert(s.line_end==line && s.uri_wait==(split>strlen(methods[m])));
      assert(!gfw_host_feed(8,&s,bytes+line,1,host,&len));
      assert(s.line_end==line && !s.uri_wait);
      assert(gfw_uri_match(&d,&s,ip,&names,&work,&stats)==4);
    }
  }
  gfw_uri_free(&d);
  n=read_image("uri",bytes);
  bytes[20]=2|12;
  assert(!gfw_uri_build(&d,bytes,n,&h)); // never interpret GFU9 flags in GFU8
  bytes[3]='9';
  bytes[20]=64|2;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  // A rule with a missing-header predicate cannot fire on the first
  // segment, even when the full URI is already known. Other URI rules
  // must not repeat after the header block arrives.
  memmove(bytes+44,bytes+43,n-43);
  bytes[43]=4;
  assert(gfw_uri_build(&d,bytes,n+1,&h));
  const char *fields[]={"Host: lab.example\r\nX-Note: Accept\r\n\r\n",
                       "Host: lab.example\r\nacCEPT-Language: en\r\n\r\n",
                       "Host: lab.example\r\nAccept: x\r\n\r\n"};
  uint8_t masks[]={0,12,20};
  for (unsigned k=0;k<3;k++) {
    gfw_tls_stream s={.http=1};
    const uint8_t head[]="GET /left~right HTTP/1.1\r\n";
    assert(gfw_host_feed(8,&s,head,sizeof head-1,host,&len)==GT_MORE);
    gfw_dns_hits none={0};
    assert(gfw_uri_match(&d,&s,ip,&none,&work,&stats)==1 && s.uri_pending);
    assert(work.combined.words[0]==4);
    s.result=gfw_host_feed(8,&s,(const uint8_t *)fields[k],strlen(fields[k]),host,&len);
    assert(s.result==GT_NAME && s.headers==masks[k]);
    assert(gfw_uri_match(&d,&s,ip,&none,&work,&stats)==(unsigned)(k==0));
    assert(!s.uri_pending);
  }
  gfw_uri_free(&d);
  memmove(bytes+43,bytes+44,n-43);
  bytes[20]=12;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[20]=2|12|16|32;
  assert(!gfw_uri_build(&d,bytes,n,&h)); // startswith must include the initial slash
  bytes[30]='/';
  assert(gfw_uri_build(&d,bytes,n,&h));
  gfw_dns_hits empty={0};
  gfw_tls_stream post={.http=1};
  const char *targets[]={"/eft~right","/x/eft~right","/eft~right1","/eftright"};
  for (unsigned m=0;m<3;m++) {
    for (unsigned t=0;t<4;t++) {
      post.used=post.line_end=snprintf((char *)post.payload,sizeof post.payload,
                                      "%s %s HTTP/1.1\r\n",methods[m],targets[t]);
      assert(gfw_uri_match(&d,&post,ip,&empty,&work,&stats)==(unsigned)(m==2 && !t));
    }
  }
  gfw_uri_free(&d);
  bytes[20]=3|12|16|32;
  assert(gfw_uri_build(&d,bytes,n,&h));
  post.used=post.line_end=snprintf((char *)post.payload,sizeof post.payload,
                                   "POST /eft~right HTTP/1.1\r\n");
  assert(!gfw_uri_match(&d,&post,ip,&empty,&work,&stats));
  memcpy(ip+16,addr,4);
  assert(gfw_uri_match(&d,&post,ip,&empty,&work,&stats)==1);
  memcpy(ip+12,addr+4,4);
  assert(gfw_uri_match(&d,&post,ip,&empty,&work,&stats)==1);
  gfw_uri_free(&d);gfw_dns_index_free(&h);
}

static void test_compound_uri(void)
{
  gfw_dns_index h={0};
  gfw_uri_index d={0};
  gfw_uri_work work={0};
  gfw_uri_stats stats={0};
  gfw_dns_hits empty={0};
  uint8_t bytes[4097],ip[20]={0};
  size_t n=read_image("hostB",bytes);
  assert(gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  n=read_image("uriB",bytes);
  for (size_t j=0;j<n;j++) assert(!gfw_uri_build(&d,bytes,j,&h));
  bytes[3]='A';
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[3]='B';
  size_t off=0;
  while (off+20<n && memcmp(bytes+off,"GFR1",4)) off++;
  assert(off+20<n);
  bytes[off+19]^=1; // the DFA belongs to a different SID
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[off+19]^=1;
  assert(gfw_uri_build(&d,bytes,n,&h));
  memcpy(ip+12,(uint8_t[]){192,0,2,43,198,51,100,2},8);
  const struct { const char *path,*host,*header;unsigned hits; } cases[]={
    {"/a.dat","unit.invalid","",1},
    {"/abcde.dat","unit.invalid","",1},
    {"/abcdef.dat","unit.invalid","",0},
    {"/longprefix/abcde.dat","unit.invalid","",1},
    {"/abcde.dat?","unit.invalid","",0},
    {"/abCde.dat","unit.invalid","",0},
    {"/a.dat","a.SKIP.invalid:8080","",0},
    {"/a.dat","skip.invalid","",1},
    {"/a.dat","unit.invalid","Cookie: Omit\r\n",1},
    {"/a.dat","unit.invalid","X-Note: Omit\r\n",0},
    {"/a.dat","unit.invalid","X-Note: omit\r\n",1},
  };
  for (unsigned j=0;j<sizeof cases/sizeof *cases;j++) {
    gfw_tls_stream s={.http=1};
    s.used=s.line_end=snprintf((char *)s.payload,sizeof s.payload,"GET %s HTTP/1.1\r\n",cases[j].path);
    assert(!gfw_uri_match(&d,&s,ip,&empty,&work,&stats));
    if (cases[j].hits) assert(s.uri_pending);
    s.used+=snprintf((char *)s.payload+s.used,sizeof s.payload-s.used,
                     "Host: %s\r\n%s\r\n",cases[j].host,cases[j].header);
    s.result=GT_NAME;
    assert(gfw_uri_match(&d,&s,ip,&empty,&work,&stats)==cases[j].hits);
    assert(!s.uri_pending);
  }
  gfw_uri_free(&d);
  gfw_dns_index_free(&h);
}

static void test_flowbits(void)
{
  uint8_t bytes[4097],ip[256]={0x45};
  gfw_dns_index h={0};
  gfw_uri_index d={0};
  size_t n=read_image("hostD",bytes);
  assert(gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  n=read_image("uriD",bytes);
  assert(!memcmp(bytes,"GFUD",4));
  for (size_t j=0;j<n;j++) assert(!gfw_uri_build(&d,bytes,j,&h));
  bytes[17]=0;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[17]=1;
  bytes[n-3]=64;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[n-3]=1;
  assert(!gfw_uri_build(&d,bytes,n,&h)); // missing writer for bit 0
  bytes[n-3]=0;
  assert(gfw_uri_build(&d,bytes,n,&h));
  assert(d.readers==1 && d.writers==1 && d.reads==1 && d.sets==1);
  assert(d.rules[d.reply_ids[0]].sid==20);
  gfw_dns_hits hits={0};
  gfw_uri_stats stats={0};
  memcpy(ip+12,(uint8_t[]){198,51,100,2,192,0,2,43},8);
  const char *tests[]={
    "Content-Length: 4\r\nContent-Length: 4","Content-Length: 04",
    "Transfer-Encoding: chunked","Content-Length: 2049",
    "Content-Length: 4\r\nContent-Encoding: gzip","Content-Length: 3",
    "Content-Length: 4\r\nTransfer-Encoding: chunked","Content-Length : 4",
    "Content-Length: 4"
  };
  for (unsigned j=0;j<sizeof tests/sizeof *tests;j++) {
    gfw_tls_stream s={.bits=1,.http=1,.result=GT_NAME};
    unsigned size=snprintf((char *)ip+40,sizeof ip-40,"HTTP/1.1 200 OK\r\n%s\r\n\r\nLamp",tests[j]);
    assert(size<sizeof ip-40);
    ip[3]=40+size;
    int good=j==8;
    assert(gfw_flow_response(&d,&s,ip,size,&hits,&stats)==(unsigned)good);
    assert(s.reply_done && stats.deferred==j+!good);
    assert(!gfw_flow_response(&d,&s,ip,size,&hits,&stats));
  }
  gfw_tls_stream s={.bits=1,.http=1,.result=GT_NAME,.used=GT_MAX-1};
  assert(!gfw_flow_response(&d,&s,ip,2,&hits,&stats));
  assert(stats.deferred==9 && stats.reply_alerts==1);
  gfw_uri_free(&d);
  gfw_dns_index_free(&h);
}

static void test_stream_window(void)
{
  uint8_t bytes[4097],ip[100]={0x45};
  gfw_dns_index h={0};
  gfw_uri_index d={0};
  size_t n=read_image("hostC",bytes);
  assert(gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  n=read_image("uriC",bytes);
  assert(!memcmp(bytes,"GFUC",4));
  for (size_t j=0;j<n;j++) assert(!gfw_uri_build(&d,bytes,j,&h));
  bytes[3]='B';
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[3]='C';
  bytes[19]=1;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[19]=2;
  bytes[n-5]=2;
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[n-5]=1;
  assert(gfw_uri_build(&d,bytes,n,&h) && d.raw_fast && d.raw.count==2);
  assert(d.mp.count==1 && d.count==4 && d.rules[2].sid==17 && d.rules[3].sid==18);
  memcpy(ip+12,(uint8_t[]){198,51,100,2,192,0,2,43},8);
  ip[23]=80; ip[32]=0x50;
  gfw_dns_hits hits={0};
  gfw_web_stats stats={0};
  gfw_tls_stream s={0};
  gfw_host_observation o={.fresh=4};
  for (unsigned pass=0;pass<2;pass++) {
    // The fast table and the sparse cursor must agree even at a suffix
    // output and on a verified replay that doesn't advance the cursor.
    if (pass) { free(d.raw_fast); d.raw_fast=NULL; }
    memset(&s.raw,0,sizeof s.raw);
    ip[3]=44;
    memcpy(ip+40,"bLuE",4);
    assert(!gfw_web_raw(&d,&s,&o,ip,&hits,&stats));
    memcpy(ip+40,"lamp",4);
    assert(gfw_web_raw(&d,&s,&o,ip,&hits,&stats)==2 && hits.words[0]==12);
    o.fresh=0; o.replay=1;
    assert(gfw_web_raw(&d,&s,&o,ip,&hits,&stats)==2 && s.raw.cursor.off==8);
    o.replay=2;
    assert(gfw_web_raw(&d,&s,&o,ip,&hits,&stats)==1 && hits.words[0]==8);
    assert(s.raw.cursor.off==8);
    o.fresh=4;o.replay=0;
    s.raw.cursor.off=GFW_WEB_DEPTH;
    assert(!gfw_web_raw(&d,&s,&o,ip,&hits,&stats) && s.raw.deferred);
    assert(!gfw_web_raw(&d,&s,&o,ip,&hits,&stats));
  }
  assert(stats.deferred==4 && stats.alerts==10 && stats.replays==4 && stats.bytes==16);
  gfw_web_stream full={.count=GFW_WEB_RECENT};
  gfw_web_scan ctx={&d,&full,&hits,2};
  gfw_web_emit(&ctx,2,9);
  assert(full.deferred && full.count==GFW_WEB_RECENT);
  gfw_uri_free(&d);
  gfw_dns_index_free(&h);
}

static void test_request_line(void)
{
  const uint8_t lan[]={192,0,2,43},wan[]={198,51,100,2};
  uint8_t bytes[4097],ip[20]={0};
  gfw_dns_index h={0};
  size_t n=read_image("hostA",bytes);
  bytes[n-11]=11;
  assert(!gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  bytes[n-11]=10;
  assert(gfw_name_build(&h,bytes,n,GFW_NAME_HTTP));
  const char *names[]={".ok.example",".x.ok.example",".ok.example.test.example"};
  gfw_dns_hits nameset={0};
  for (unsigned j=0;j<3;j++)
    assert(gfw_name_match(&h,lan,wan,(const uint8_t *)names[j],strlen(names[j]),&nameset)==(j?900u:0u));
  n=read_image("uriA",bytes);
  gfw_uri_index d={0};
  assert(!memcmp(bytes,"GFUA",4));
  for (size_t j=0;j<n;j++) assert(!gfw_uri_build(&d,bytes,j,&h));
  bytes[3]='9';
  assert(!gfw_uri_build(&d,bytes,n,&h));
  bytes[3]='A';
  assert(bytes[40]==5);
  for (unsigned j=0;j<=8;j++) {
    if (j==1 || j==5 || j==4) continue;
    bytes[40]=j;
    assert(!gfw_uri_build(&d,bytes,n,&h));
  }
  bytes[40]=5;
  assert(gfw_uri_build(&d,bytes,n,&h));
  const char *targets[]={"/Trace","/Trace~","/Trace/../item","/TRace","/./Trace","/Trace%20","/other"};
  const unsigned want[]={6,14,2,2,6,14,0};
  gfw_uri_work work;
  gfw_uri_stats stats={0};
  gfw_dns_hits empty={0};
  for (unsigned j=0;j<sizeof targets/sizeof *targets;j++) {
    gfw_tls_stream s={.http=1};
    s.used=s.line_end=snprintf((char *)s.payload,sizeof s.payload,"GET %s HTTP/1.1\r\n",targets[j]);
    memcpy(ip+12,wan,4);
    memcpy(ip+16,lan,4);
    unsigned count=gfw_uri_match(&d,&s,ip,&empty,&work,&stats);
    assert(count==(unsigned)__builtin_popcount(want[j]));
    if (count) assert(work.combined.words[0]==want[j]);
    memcpy(ip+16,wan,4);
    ip[19]++;
    assert(gfw_uri_match(&d,&s,ip,&empty,&work,&stats)==!!want[j]);
    if (want[j]) assert(work.combined.words[0]==2);
    memcpy(ip+12,lan,4);
    assert(!gfw_uri_match(&d,&s,ip,&empty,&work,&stats));
  }
  gfw_tls_stream s={.http=1};
  s.used=s.line_end=snprintf((char *)s.payload,sizeof s.payload,"POST /items?x=3 HTTP/1.1\r\n");
  assert(gfw_uri_match(&d,&s,ip,&empty,&work,&stats)==1 && work.combined.words[0]==16);
  gfw_uri_free(&d);
  gfw_dns_index_free(&h);
}

static gfw_tls_table history_table;
static void test_old_segment(void)
{
  gfw_tls_stream *s=&history_table.stream[2];
  const uint8_t data[]="GET /xyz HTTP/1.1\r\n";
  memcpy(s->payload,data,sizeof data-1);
  s->used=sizeof data-1;
  assert(!gfw_http_history(&history_table,2,s->used,data,3)); // never use TLS record contents
  s->http=1;
  assert(gfw_http_history(&history_table,2,s->used,data,3));
  assert(gfw_http_history(&history_table,2,s->used-5,data+5,3));
  assert(!gfw_http_history(&history_table,2,s->used,(const uint8_t *)"GUT",3));
  assert(!gfw_http_history(&history_table,2,s->used+1,data,3));
  assert(!gfw_http_history(&history_table,2,2,data,3));
  s->extra=1;
  assert(!gfw_http_history(&history_table,2,s->used,data,3));
}

int main(void)
{
  test_request_line();
  test_compound_uri();
  test_stream_window();
  test_flowbits();
  test_old_segment();
  test_host_constraints();
  test_uri();
  test_client_hello();
  test_http_host();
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
  gfw_dns_hits all;
#define ALL(x) gfw_dns_match(&d,src,(const uint8_t *)x,sizeof(x)-1,&all)
  assert(ALL(".bad.example")==1 && all.count==2 && all.words[0]==17);
  assert(ALL(".word.word.bad.example")==1 && all.count==2 && all.words[0]==9);
  assert(ALL(".clean")==0 && !all.count && !all.used[0]);
  for (unsigned k=0;k<GFW_MP_MAX_IDS;k++) {
    gfw_dns_record(&all,k);
    gfw_dns_record(&all,k);
  }
  assert(all.count==GFW_MP_MAX_IDS && all.words[1023]==UINT64_MAX);
  src[2]=3;
  assert(!ALL(".bad.example") && !all.count && !all.used[15]);
  assert(!CAND(".bad.example"));
  gfw_dns_index_free(&d);
  n=read_image("filtered",p);
  for (size_t j=0;j<n;j++) assert(!gfw_dns_build(&d,p,j));
  assert(p[36]==2 && p[37]==12 && p[38]==1 && p[39]==12);
  p[36]=0; assert(!gfw_dns_build(&d,p,n));
  p[36]=5; assert(!gfw_dns_build(&d,p,n));
  p[36]=2; p[38]=2; assert(!gfw_dns_build(&d,p,n));
  p[38]=8; assert(!gfw_dns_build(&d,p,n));
  p[38]=1; p[39]=11; assert(!gfw_dns_build(&d,p,n));
  p[39]=12; assert(gfw_dns_build(&d,p,n));
  memset(p,0,n);
  uint8_t lan[]={192,0,2,1},wan[]={198,51,100,1};
#define FILTERED(dst,x) gfw_name_match(&d,lan,dst,(const uint8_t *)x,sizeof(x)-1,&all)
  assert(FILTERED(wan,".SAFE.example")==502 && all.count==1);
  assert(FILTERED(wan,".x.safe.example")==501 && all.count==2);
  assert(FILTERED(wan,".a.zone.example")==502 && all.count==1);
  assert(FILTERED(wan,".a.ZONE.example")==501 && all.count==2);
  assert(!FILTERED(wan,".a.example.invalid") && !all.count);
  assert(FILTERED(lan,".a.example")==502 && all.count==1);
  assert(FILTERED(NULL,".a.example")==502 && all.count==1);
#undef FILTERED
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
  chunked();
  large_file();
  return 0;
}
