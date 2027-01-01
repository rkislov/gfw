#include <assert.h>
#include <stdio.h>
#include "gfw_l7_host_shadow.h"

static gfw_l7h_index index_data;
static uint8_t input[4096];

static int load(size_t n)
{
  memset(&index_data,0,sizeof index_data);
  return gfw_l7h_build(&index_data,input,n);
}

static int mixed(size_t n)
{
  assert(index_data.mixed && index_data.count==6 && index_data.services.tokens==6);
  assert(index_data.services.unmapped==1);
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
