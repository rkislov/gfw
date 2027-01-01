#ifndef GFW_L7_SERVICES_H
#define GFW_L7_SERVICES_H

// Native, shadow-only observations of named services. No IP, port, URL
// substring or encrypted-name fallback. This is a partial vocabulary, not
// an exhaustive definition of any of the applications. More-specific names
// identify the application; the policy independently chooses the FIRST group.
typedef struct {
  const char *suffix,*app,*category;
} gfw_l7_service;

static const gfw_l7_service gfw_l7_services[]={
  {"web.telegram.org","Telegram","Chat"},
  {"whatsapp.com","WhatsApp","Chat"},
  {"signal.org","Signal","Chat"},
  {"messenger.com","Messenger","Chat"},
  {"discord.com","Discord","Collaborative"},
  {"discordapp.com","Discord","Collaborative"},
  {"github.com","Github","Collaborative"},
  {"github.io","Github","Collaborative"},
  {"google.com","Google","Web"},
  {"google.ru","Google","Web"},
  {"googleapis.com","GoogleServices","Web"},
  {"maps.google.com","GoogleMaps","Web"},
  {"docs.google.com","GoogleDocs","Collaborative"},
  {"drive.google.com","GoogleDrive","Cloud"},
  {"mail.google.com","GMail","Email"},
  {"classroom.google.com","GoogleClassroom","Collaborative"},
  {"plus.google.com","GooglePlus","SocialNetwork"},
  {"youtube.com","YouTube","Media"},
  {"youtubei.googleapis.com","YouTube","Media"},
  {"googlevideo.com","YouTube","Media"},
  {"youtu.be","YouTube","Media"},
  {"upload.youtube.com","YouTubeUpload","Media"},
  {"upload.video.google.com","YouTubeUpload","Media"},
  {"netflix.com","NetFlix","Video"},
  {"twitch.tv","Twitch","Video"},
  {"spotify.com","Spotify","Music"}
};
enum { GFW_SERVICE_COUNT=sizeof gfw_l7_services/sizeof *gfw_l7_services };
enum { GFW_NO_MATCH, GFW_SUFFIX, GFW_APP, GFW_CATEGORY, GFW_MASTER, GFW_SPLIT,
       GFW_DEFAULT_HTTP, GFW_DEFAULT_TLS, GFW_UNKNOWN_HOST, GFW_UNKNOWN_BUDGET, GFW_RETIRED };
typedef struct {
  uint8_t ordinal,reason;
} gfw_l7_choice;
typedef struct {
  // 0 is TLS, 1 is HTTP. Avoid scanning groups on the packet path.
  gfw_l7_choice choice[GFW_SERVICE_COUNT][2];
  gfw_l7_choice generic[2];
  uint16_t heads[128],next[GFW_SERVICE_COUNT],tokens,unmapped;
} gfw_l7_catalog;

static inline int
gfw_l7_service_equal(const char *candidate,const char *label)
{
  unsigned i=0;
  while (candidate[i] && label[i] && gfw_l7_lower(candidate[i])==gfw_l7_lower(label[i])) i++;
  return !candidate[i] && !label[i];
}

static inline void
gfw_l7_service_prepare(gfw_l7_catalog *c)
{
  for (unsigned j=0;j<GFW_SERVICE_COUNT;j++) {
    const char *name=gfw_l7_services[j].suffix;
    uint32_t hash=2166136261u;
    for (size_t i=strlen(name);i--;) hash=(hash^name[i])*16777619u;
    unsigned b=(hash^(hash>>16))&127;
    c->next[j]=c->heads[b];
    c->heads[b]=j+1;
  }
}

static inline int
gfw_l7_service_token(const uint8_t **p,const uint8_t *end,char dest[64])
{
  int n=gfw_l7_read_string(p,end,dest,63);
  if (!n || !gfw_l7_alnum(dest[0]) || dest[n-1]==' ' || gfw_l7_service_equal(dest,"unknown")) return 0;
  for (int j=0;j<n;j++)
    if (!gfw_l7_alnum(dest[j]) && !strchr("_ .+()/&:-",dest[j])) return 0;
  return 1;
}

// Resolve both OR lists on load. Prefer app over master and category for
// the displayed reason inside a group, but never override an earlier group.
static inline int
gfw_l7_service_group(gfw_l7_catalog *c,const uint8_t **p,const uint8_t *end,unsigned ordinal)
{
  unsigned before=c->tokens,mapped=0;
  for (unsigned kind=0;kind<2;kind++) {
    if (end-*p<2) return 0;
    unsigned count=gfw_ndpi_be16(*p);
    *p+=2;
    if (count>256) return 0;
    for (unsigned k=0;k<count;k++) {
      char label[64];
      if (!gfw_l7_service_token(p,end,label)) return 0;
      c->tokens++;
      unsigned seen=0;
      // When no service was identified, HTTP/TLS is the application and
      // Web is its category. There is no separate master in that case.
      for (unsigned http=0;http<2;http++) {
        if (!gfw_l7_service_equal(label,kind?"Web":(http?"HTTP":"TLS"))) continue;
        gfw_l7_choice *x=&c->generic[http];
        if (!x->ordinal) *x=(gfw_l7_choice){ordinal,kind?GFW_CATEGORY:GFW_APP};
        seen=1;
      }
      for (unsigned j=0;j<GFW_SERVICE_COUNT;j++) {
        const gfw_l7_service *v=gfw_l7_services+j;
        int direct=gfw_l7_service_equal(label,kind?v->category:v->app);
        for (unsigned http=0;http<2;http++) {
          unsigned reason=direct ? (kind ? GFW_CATEGORY:GFW_APP):
            (!kind && gfw_l7_service_equal(label,http?"HTTP":"TLS") ? GFW_MASTER:0);
          if (!reason) continue;
          seen=1;
          gfw_l7_choice *x=&c->choice[j][http];
          if (!x->ordinal || (x->ordinal==ordinal && reason==GFW_APP))
            *x=(gfw_l7_choice){ordinal,reason};
        }
      }
      if (!seen) c->unmapped++;
      else mapped++;
    }
  }
  // An entirely unrepresented group must not disappear during load.
  return c->tokens>before && mapped;
}
#endif
