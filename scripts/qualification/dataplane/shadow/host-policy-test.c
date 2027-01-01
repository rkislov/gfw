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

int main(void)
{
  size_t n=fread(input,1,sizeof input,stdin);
  assert(n>30 && n<sizeof input && !ferror(stdin));
  for (size_t i=0;i<n;i++) assert(!load(i));
  assert(!load(n+1));
  assert(load(n));
  assert(!gfw_l7h_build(&index_data,input,n));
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
