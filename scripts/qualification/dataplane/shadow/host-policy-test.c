#include <assert.h>
#include <stdio.h>
#include "gfw_native_tls.h"
#include "gfw_l7_flow.h"

static gfw_l7h_index index_data;
static uint8_t input[4096];

static int load(size_t n)
{
  memset(&index_data,0,sizeof index_data);
  return gfw_l7h_build(&index_data,input,n);
}

static gfw_shadow_tcp_table connections;
static gfw_l7_flow flows[GFW_TCP_BUCKETS*GFW_TCP_WAYS];
static unsigned serial,clock_ms;
static gfw_l7_flow_result step(unsigned side,unsigned flags,unsigned seq,unsigned ack,
                              const char *data,unsigned bound,unsigned expect)
{
  uint8_t ip[128]={0x45};
  unsigned n=strlen(data);
  assert(n<=sizeof ip-40);
  ip[3]=40+n;ip[9]=6;
  ip[15]=side?2:1;ip[19]=side?1:2;
  ip[21]=side?80:33;ip[23]=side?33:80;
  ip[27]=seq;ip[31]=ack;
  ip[32]=0x50;ip[33]=flags;
  memcpy(ip+40,data,n);
  uint64_t hits=0;
  gfw_tcp_observation o;
  assert(gfw_shadow_tcp_observe(&connections,NULL,ip,n+40,side,++clock_ms,0,NULL,NULL,&hits,&o)==1);
  gfw_l7_flow_result result={0};
  gfw_l7h_result match={0};
  if (o.size) match=gfw_l7h_decide(&index_data,o.data,o.size,1,0);
  assert(gfw_l7_flow_observe(flows+o.slot,&index_data,bound,side,o.created,o.closed,
         ++serial,o.size,match,0,&result)==(expect!=99));
  if (expect!=99) assert(result.phase==expect);
  return result;
}

static void handshake(unsigned start)
{
  step(0,2,start,0,"",1,GFW_L7_WAIT);
  step(1,18,30,start+1,"",0,GFW_L7_WAIT);
  step(0,16,start+1,31,"",1,GFW_L7_WAIT);
}

static void flow_cases(void)
{
  static gfw_l7h_index next;
  next=index_data;
  assert(!gfw_l7_flow_successor(&index_data,&next));
  next.revision++;
  assert(gfw_l7_flow_successor(&index_data,&next));
  next.rule[0]^=1;
  assert(!gfw_l7_flow_successor(&index_data,&next));

  handshake(1);
  gfw_l7_flow_result first=step(0,24,2,31,"youtube.com",1,GFW_L7_FIRST);
  assert(first.action==3 && first.ordinal==2 && first.birth==1 && first.origin==4);
  // Same data retransmitted, then new bytes in the original and reply directions.
  assert(step(0,24,2,31,"youtube.com",1,GFW_L7_HIT).origin==4);
  assert(step(1,24,31,13,"reply",0,GFW_L7_HIT).action==3);
  assert(step(0,24,13,36,"docs.google.com",1,GFW_L7_HIT).ordinal==2);
  assert(step(0,20,28,36,"",1,GFW_L7_HIT).action==3); // RST consumes the final cached decision
  handshake(41);
  first=step(0,24,42,31,"docs.google.com",1,GFW_L7_FIRST);
  assert(first.action==1 && first.birth==9 && first.origin==12);
  index_data.revision++;
  first=step(1,16,31,57,"",0,GFW_L7_STALE);
  assert(!first.action && !first.origin && !first.ordinal && first.revision==217);
  step(0,20,57,31,"",1,GFW_L7_STALE);
  handshake(61);
  first=step(0,24,62,31,"youtube.com",1,GFW_L7_FIRST);
  assert(first.revision==217 && first.action==3);
  clock_ms+=GFW_TCP_IDLE_MS;
  handshake(81);
  assert(step(0,24,82,31,"docs.google.com",1,GFW_L7_FIRST).action==1);
  assert(!step(0,16,97,31,"",0,GFW_L7_STALE).action);
  step(0,20,97,31,"",1,GFW_L7_STALE);
  handshake(101);
  for(unsigned j=0;j<8;j++) step(0,16,102,31,"",1,GFW_L7_WAIT);
  step(0,16,102,31,"",1,GFW_L7_BUDGET);
  assert(!step(0,24,102,31,"youtube.com",1,GFW_L7_BUDGET).action);
  clock_ms+=GFW_TCP_IDLE_MS;
  step(0,2,1,0,"",0,99);
  step(1,18,30,2,"",0,99);
  index_data.revision--;
}

static void default_cases(void)
{
  gfw_tls_stream s={0};
  gfw_host_observation o={.outcome=GT_NAME,.http=1,.len=12};
  memcpy(o.name,".youtube.com",12);
  gfw_l7h_result match=gfw_l7_projection(&index_data,&s,&o);
  assert(match.ordinal==2 && match.reason==GFW_APP);
  // The incomplete method hid the named app, but a later suffix still
  // wins when the HTTP parser recovers the full host.
  o.split=1;
  s.first_size=2;
  memcpy(s.payload,"GET / HTTP/1.1\r\nHost: youtube.com\r\n\r\n",37);
  match=gfw_l7_projection(&index_data,&s,&o);
  assert(match.ordinal==6 && match.reason==GFW_SUFFIX);
  // When the line arrived intact, the generic HTTP group wins by order.
  s.first_size=21;
  match=gfw_l7_projection(&index_data,&s,&o);
  assert(match.ordinal==5 && match.reason==GFW_APP && !match.service);
  s.first_size=6;
  match=gfw_l7_projection(&index_data,&s,&o);
  assert(!match.ordinal && !match.reason);
  o.outcome=GT_BAD;
  assert(!gfw_l7_projection(&index_data,&s,&o).reason);
  // The outer name also matches a domain selector. It can only supply
  // application evidence and must not reach the earlier domain rule.
  uint8_t hello[]={22,3,1,0,74,1,0,0,70,3,3,
      [43]=0,0,2,192,47,1,0,0,27,0,0,0,19,0,17,0,0,14,
      [75]=0xfe,0x0d,0,0};
  memcpy(hello+61,"api.github.com",14);
  s=(gfw_tls_stream){0};o=(gfw_host_observation){0};
  unsigned len;
  s.result=gfw_tls_feed(&s,hello,sizeof hello,o.name,&len);
  gfw_host_project(&o,&s,len,8);
  assert(s.result==GT_ECH && !o.len && !len);
  match=gfw_l7_projection(&index_data,&s,&o);
  assert(match.ordinal==4 && match.reason==GFW_CATEGORY && !o.len);
  o.outcome=GT_LIMIT;
  assert(!gfw_l7_projection(&index_data,&s,&o).reason);

  for (unsigned action=2;action<=3;action++) {
    gfw_l7_flow f={0};
    gfw_l7_flow_result x;
    gfw_l7h_result miss={0,GFW_UNKNOWN_BUDGET,0};
    index_data.unknown=action;
    for (unsigned i=1;i<=12;i++) {
      int reply=!(i&1);
      assert(gfw_l7_flow_observe(&f,&index_data,!reply,reply,i==1,0,i,i==5,miss,1,&x));
      if (i<12) assert(!x.phase && !x.action && !x.origin);
    }
    assert(x.phase==GFW_L7_FIRST && x.origin==12 && x.reason==GFW_UNKNOWN_BUDGET && x.action==action);
    match=(gfw_l7h_result){6,GFW_SUFFIX,0};
    assert(gfw_l7_flow_observe(&f,&index_data,1,0,0,0,13,1,match,1,&x));
    assert(x.phase==GFW_L7_HIT && x.origin==12 && !x.ordinal && x.action==action);
    index_data.revision++;
    assert(gfw_l7_flow_observe(&f,&index_data,0,1,0,1,14,0,miss,1,&x));
    assert(x.phase==GFW_L7_STALE && x.action==3 && !x.origin && x.reason==GFW_RETIRED);
    index_data.revision--;
    // No implicit default for unsupported or malformed input.
    assert(gfw_l7_flow_observe(&f,&index_data,1,0,1,0,15,1,(gfw_l7h_result){0},1,&x));
    assert(x.phase==GFW_L7_MISS && !x.action && !x.origin);
  }
}

static int mixed(size_t n)
{
  assert(index_data.mixed && index_data.count==6 && index_data.services.tokens==6);
  assert(index_data.services.unmapped==1);
  flow_cases();
  default_cases();
  static const struct { const char *name;unsigned http,split,ordinal,reason;const char *app; } cases[]={
    {"api.github.com",1,0,1,GFW_SUFFIX,NULL},
    {"API.GITHUB.COM.",0,0,1,GFW_SUFFIX,NULL},
    {"github.com",1,0,4,GFW_CATEGORY,"Github"},
    {"cdn.YouTube.com",0,1,2,GFW_APP,"YouTube"},
    {"upload.youtube.com",1,0,2,GFW_CATEGORY,"YouTubeUpload"},
    {"www.youtube.com",1,1,0,GFW_SPLIT,NULL},
    {"docs.google.com",0,0,3,GFW_APP,"GoogleDocs"},
    {"weather.example",1,0,0,0,NULL},
    {"google.com",1,0,5,GFW_MASTER,"Google"},
    {"google.com",0,0,0,0,NULL},
    {"notyoutube.com",0,0,0,0,NULL},
    {"google.com.other",1,0,0,0,NULL},
    {"api.telegram.org",1,0,0,0,NULL}
  };
  for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) {
    gfw_l7h_result v=gfw_l7h_decide(&index_data,(const uint8_t *)cases[i].name,
       strlen(cases[i].name),cases[i].http,cases[i].split);
    assert(v.ordinal==cases[i].ordinal && v.reason==cases[i].reason);
    if (cases[i].app) assert(v.service && !strcmp(gfw_l7_services[v.service-1].app,cases[i].app));
    else assert(!v.service);
  }
  input[7]='1';
  assert(!load(n));
  input[7]='2';
  // Reject a completely unknown group, an oversized selector list
  // and a token that cannot appear in Linux policies.
  uint8_t *tok=NULL;
  for (size_t j=0;j+4<=n;j++) if (!memcmp(input+j,"HTTP",4)) tok=input+j;
  assert(tok && tok>=input+3);
  tok[0]='X';assert(!load(n));tok[0]='H';
  tok[-3]=2;assert(!load(n));tok[-3]=0;
  tok[3]='|';assert(!load(n));
  return 0;
}

int main(void)
{
  size_t n=fread(input,1,sizeof input,stdin);
  assert(n>30 && n<sizeof input && !ferror(stdin));
  for (size_t i=0;i<n;i++) assert(!load(i));
  assert(!load(n+1));
  assert(load(n));
  assert(!gfw_l7h_build(&index_data,input,n));
  if (index_data.revision==216) return mixed(n);
  assert(index_data.revision==215 && index_data.count==3 && index_data.used==4);
  assert(!strcmp((char *)index_data.rule,"web"));
  assert(index_data.groups[0].action==3 && !strcmp(index_data.groups[0].app,"GFWMAX"));
  assert(index_data.groups[1].action==1 && index_data.groups[2].action==2);
  assert(!strcmp(index_data.groups[0].name,"Группа"));
  static const struct { const char *name;unsigned ordinal; } cases[]={
    {"max.ru",1},{"API.Max.RU.",1},{"x.api.max.ru",1},{"MaX.Ru.",1},
    {"notmax.ru",0},{"max.ru.example",0},{"max.ru..",0},{"a-.max.ru",0},
    {"-.max.ru",0},{"max.ru:80",0},{"",0},{".max.ru",0},{"a..max.ru",0},
    {"x.mail.ru",3},{"imgsmail.ru",3},{"127.0.0.1",0},{"mаx.ru",0},
    {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.max.ru",0}
  };
  for (unsigned j=0;j<sizeof(cases)/sizeof(cases[0]);j++)
    assert(gfw_l7h_lookup(&index_data,(const uint8_t *)cases[j].name,
                          strlen(cases[j].name))==cases[j].ordinal);
  // Invalid magic, ID, unknown policy, group count, first group action,
  // uppercase suffix or a label ending in a hyphen.
  size_t changes[]={0,17,20,21,22,n-1,n-4};
  uint8_t bad[]={0,'/',1,33,0,'X','-'};
  for (unsigned j=0;j<sizeof changes/sizeof changes[0];j++) {
    size_t i=changes[j];
    uint8_t saved=input[i];
    input[i]=bad[j];
    assert(!load(n));
    input[i]=saved;
  }
  return 0;
}
