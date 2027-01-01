#ifndef GFW_NATIVE_MATCH_H
#define GFW_NATIVE_MATCH_H
#include "gfw_native_file.h"
#include "gfw_regex.h"
#include "gfw_native_tls.h"
#include "gfw_native_web.h"
#include <arpa/inet.h>

// Disconnected native VPP qualification. No external IPS, sockets or
// dynamic matcher libraries. Control plane runs under the worker barrier.
static gfw_mp native_literals;
static gfw_dns_index native_dns, native_tls, native_host;
static gfw_uri_index native_uri;
static gfw_ioc_index native_ioc;
static gfw_rx native_rx;
#ifdef GFW_L7_COMPARE
#include "gfw_l7_flow.h"
static gfw_l7h_index *native_l7h,*native_l7h_previous;
static unsigned native_cache_enabled,native_compare_defaults;
typedef struct {
  uint64_t serial;
  gfw_l7_flow_result result;
  uint8_t side,closed;
} native_cache_receipt;
typedef struct {
  uint64_t serial;
  unsigned port,http,outcome;
  uint64_t revision;
  gfw_l7h_result choice;
} native_host_receipt;
#endif
typedef struct {
  uint64_t dns, candidates, domains, ips, files, invalid;
  uint64_t signatures, multiple;
  uint64_t regex[64];
  uint32_t last;
  uint64_t last_seq;
} native_counts;

typedef struct {
  native_counts hits;
  gfw_uri_stats uri;
  gfw_web_stats raw;
  gfw_uri_work uri_work;
  gfw_tls_table *sni;
  gfw_http_table http;
  clib_sha2_ctx_t hash[GFW_HTTP_SLOTS];
#ifdef GFW_L7_COMPARE
  unsigned recorded,overflow;
  native_host_receipt records[256];
  gfw_l7_flow flows[GFW_TCP_BUCKETS*GFW_TCP_WAYS];
  unsigned cache_count;
  native_cache_receipt cache[2048];
#endif
} native_shard;

// The two sides of each connection use one logical shard, even if a
// pending batch is reclaimed by the NAT owner. Share immutable indexes.
static native_shard native_primary, *native_second;
#ifdef GFW_L7_COMPARE
// Copy only the proposed decision. It must not change the ACL, IPS, IOC
// outcome or WAL row. The barrier protects the CLI reader from both workers.
static void
native_host_record(native_shard *s,uint64_t serial,const uint8_t *ip,const gfw_host_observation *o,
                   unsigned bound,unsigned reply)
{
  if (!o->slot_plus_one) return;
  gfw_l7h_result choice={0};
  if (bound && native_compare_defaults && o->outcome)
    choice=gfw_l7_projection(native_l7h,s->sni->stream+o->slot_plus_one-1,o);
  else if (bound && o->outcome==GT_NAME && o->len>1)
    choice=gfw_l7h_decide(native_l7h,o->name+1,o->len-1,o->http,o->split);
  if (native_cache_enabled) {
    gfw_l7_flow_result entry;
    if (!gfw_l7_flow_observe(s->flows+o->slot_plus_one-1,native_l7h,bound,reply,
                             o->created,o->closed,serial,o->outcome,choice,native_compare_defaults,&entry)) return;
    if (!serial || s->cache_count>=ARRAY_LEN(s->cache)) { s->overflow++;return; }
    s->cache[s->cache_count++]=(native_cache_receipt){serial,entry,reply,o->closed};
    if (native_compare_defaults) {
      // The parser still reports its one completed header after the
      // verdict has frozen. A late name must not create another match.
      if (entry.phase!=GFW_L7_FIRST || !entry.ordinal) choice=(gfw_l7h_result){0};
    } else if (entry.phase!=GFW_L7_FIRST && entry.phase!=GFW_L7_MISS) return;
  }
  if (!bound || !o->outcome) return;
  if (!serial || s->recorded>=ARRAY_LEN(s->records)) { s->overflow++;return; }
  s->records[s->recorded++]=(native_host_receipt){
    serial,gfw_shadow_u16(ip+20),o->http,o->outcome,native_l7h->revision,choice
  };
}

static clib_error_t *
native_cache_report(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (!native_cache_enabled || !native_second || native_primary.overflow || native_second->overflow)
    return clib_error_return(0,"L7 cache unavailable or overflow");
  for (unsigned j=0;j<2;j++) {
    native_shard *s=j?native_second:&native_primary;
    for (unsigned i=0;i<s->cache_count;i++) {
      const native_cache_receipt *r=s->cache+i;
      const gfw_l7_flow_result *x=&r->result;
      vlib_cli_output(vm,"%llu|%llu|%llu|%llu|%u|%u|%u|%u|%u|%u",
        (unsigned long long)r->serial,(unsigned long long)x->revision,
        (unsigned long long)x->birth,(unsigned long long)x->origin,
        r->side,r->closed,x->phase,x->ordinal,x->action,x->reason);
    }
  }
  return 0;
}
VLIB_CLI_COMMAND(native_cache_evidence,static)={
 .path="show gfw l7-cache",.short_help="show gfw l7-cache",.function=native_cache_report,
};
static clib_error_t *
native_host_report(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (!native_l7h || !native_second || native_primary.overflow || native_second->overflow)
    return clib_error_return(0,"host shadow unavailable or overflow");
  for (unsigned j=0;j<2;j++) {
    native_shard *s=j?native_second:&native_primary;
    for (unsigned k=0;k<s->recorded;k++) {
      const native_host_receipt *r=s->records+k;
      const gfw_l7h_index *db=r->revision==native_l7h->revision?native_l7h:native_l7h_previous;
      if (!db || r->revision!=db->revision) return clib_error_return(0,"missing host generation");
      unsigned id=r->choice.ordinal;
      const gfw_l7_service *v=r->choice.service ? gfw_l7_services+r->choice.service-1:NULL;
      int generic=id && !v && r->choice.reason!=GFW_SUFFIX;
      const char *app=v?v->app:(generic?(r->http?"HTTP":"TLS"):(id?db->groups[id-1].app:"-"));
      if (db->mixed) {
        vlib_cli_output(vm,"%llu|%llu|%s|%u|%u|%u|%u|%u|%s|%s|%u|%s|%s",
          (unsigned long long)r->serial,(unsigned long long)db->revision,
          db->rule,r->port,r->http,r->outcome,id,
          id?db->groups[id-1].action:0,app,id?db->groups[id-1].name:"-",
          r->choice.reason,v?(r->http?"HTTP":"TLS"):"-",v?v->category:(generic?"Web":"-"));
        continue;
      }
      vlib_cli_output(vm,"%llu|%llu|%s|%u|%u|%u|%u|%u|%s|%s",
        (unsigned long long)r->serial,(unsigned long long)db->revision,
        db->rule,r->port,r->http,r->outcome,id,
        id?db->groups[id-1].action:0,id?db->groups[id-1].app:"-",
        id?db->groups[id-1].name:"-");
    }
  }
  return 0;
}
VLIB_CLI_COMMAND(native_host_evidence,static)={
 .path="show gfw l7-hosts",.short_help="show gfw l7-hosts",.function=native_host_report,
};
#endif
static _Thread_local clib_sha2_ctx_t *native_hash;
static void native_file_data(unsigned slot,unsigned offset,const uint8_t *p,unsigned n)
{
  if (!offset) clib_sha2_init(native_hash+slot,CLIB_SHA2_256);
  clib_sha2_update(native_hash+slot,p,n);
}

static inline void native_merge_names(gfw_host_stats *a,const gfw_host_stats *b)
{
  for (unsigned i=0;i<=GT_LIMIT;i++) a->outcomes[i]+=b->outcomes[i];
  a->matches+=b->matches; a->alerts+=b->alerts; a->multiple+=b->multiple;
  a->incomplete+=b->incomplete; a->extra+=b->extra; a->omitted+=b->omitted;
}

static void native_bit(void *arg,uint32_t id,uint64_t end)
{
  (void)end;
  *(uint64_t *)arg|=UINT64_C(1)<<id;
}

static int
native_candidates(void *db,unsigned worker,const uint8_t *p,size_t n,uint64_t *bits)
{
  (void)worker;
  gfw_mp_stream st={0};
  *bits=0;
  return gfw_mp_scan(db,&st,p,n,native_bit,bits);
}

static int
native_init(const gfw_shadow_policy *p)
{
  if (!gfw_mp_init(&native_literals,p->count)) return 0;
  for (unsigned i=0;i<p->count;i++) {
    const gfw_shadow_rule *r=p->rules+i;
    if (!gfw_mp_add(&native_literals,r->content,r->size,0,i)) goto fail;
  }
  if (gfw_mp_finish(&native_literals)) return 1;
fail:
  gfw_mp_free(&native_literals);
  return 0;
}

static uint8_t *
native_image(const char *file,size_t max,size_t *size)
{
  int fd=open(file,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if (fd<0) return NULL;
  struct stat st;
  uint8_t *buf=NULL;
  if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid ||
      (st.st_mode&07777)!=0600 || st.st_size<12 || (size_t)st.st_size>max) goto done;
  *size=(size_t)st.st_size;
  buf=malloc(*size);
  if (!buf) goto done;
  size_t used=0;
  while (used<*size) {
    ssize_t k=read(fd,buf+used,*size-used);
    if (k<0 && errno==EINTR) continue;
    if (k<=0) { free(buf);buf=NULL;goto done; }
    used+=(size_t)k;
  }
  uint8_t extra;
  if (read(fd,&extra,1)!=0) { free(buf);buf=NULL; }
done:
  close(fd);
  return buf;
}

#ifdef GFW_L7_COMPARE
// This isolated comparison retains both immutable images for verification.
// The default (non-mp-safe) VPP CLI barrier surrounds the whole swap.
static clib_error_t *
native_host_rotate(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (!native_cache_enabled || !native_second || native_l7h_previous ||
      unformat_check_input(input)!=UNFORMAT_END_OF_INPUT)
    return clib_error_return(0,"requires an active cache and a single replacement");
  size_t size=0;
  uint8_t *image=native_image("/run/gfw-fast/policy-profiles-next",1u<<20,&size);
  gfw_l7h_index *next=calloc(1,sizeof *next);
  if (!image || !next || !gfw_l7h_build(next,image,size) ||
      !gfw_l7_flow_successor(native_l7h,next)) {
    free(image);free(next);
    return clib_error_return(0,"invalid replacement, active image unchanged");
  }
  uint8_t digest[32];
  char hex[65];
  clib_sha256(image,size,digest);
  free(image);
  for (unsigned j=0;j<32;j++) snprintf(hex+2*j,3,"%02x",digest[j]);
  // The pair is joined before publishing on the single producer lane.
  // Read its last serial inside the barrier, independently of WAL flushes.
  u64 boundary=GFW_READ(gw.lane->head);
  native_l7h_previous=native_l7h;
  native_l7h=next;
  vlib_cli_output(vm,"GFW L7 rotated from=%llu to=%llu sha256=%s boundary=%llu",
    (unsigned long long)native_l7h_previous->revision,(unsigned long long)next->revision,hex,(unsigned long long)boundary);
  return 0;
}
VLIB_CLI_COMMAND(native_l7_rotate,static)={
 .path="gfw l7-rotate",.short_help="gfw l7-rotate",.function=native_host_rotate,
};
#endif

static clib_error_t *
native_report(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (!native_dns.rules || !native_ioc.entries)
    return clib_error_return(0,"no native index");
  // Snapshot at the VPP CLI barrier after any borrowed frame has joined.
  native_counts native_hits=native_primary.hits;
  gfw_tls_table *native_sni=native_primary.sni;
  gfw_host_stats tls={0},host={0};
  uint64_t tcp_errors=0;
  if (native_sni) {
    tls=native_sni->tls; host=native_sni->http;
    tcp_errors=native_sni->tcp.stats.unsupported;
  }
  if (native_second) {
    const native_counts *v=&native_second->hits;
    native_hits.dns+=v->dns; native_hits.candidates+=v->candidates;
    native_hits.domains+=v->domains;native_hits.ips+=v->ips;
    native_hits.files+=v->files;native_hits.invalid+=v->invalid;
    native_hits.signatures+=v->signatures;native_hits.multiple+=v->multiple;
    for (unsigned i=0;i<64;i++) native_hits.regex[i]+=v->regex[i];
    if (v->last_seq>native_hits.last_seq) native_hits.last=v->last;
    if (native_second->sni) {
      native_merge_names(&tls,&native_second->sni->tls);
      native_merge_names(&host,&native_second->sni->http);
      tcp_errors+=native_second->sni->tcp.stats.unsupported;
    }
  }
  if (native_sni) {
    gfw_host_stats *t=&tls;
    vlib_cli_output(vm,"GFW TLS indexed=%u unsupported=%u names=%llu matched=%llu alerts=%llu multiple=%llu omitted=%llu tcp_errors=%llu incomplete=%llu invalid=%llu limited=%llu ech=%llu no_name=%llu other=%llu",
      native_tls.mp.count,native_tls.unsupported,(unsigned long long)t->outcomes[GT_NAME],
      (unsigned long long)t->matches,(unsigned long long)t->alerts,(unsigned long long)t->multiple,
      (unsigned long long)t->omitted,(unsigned long long)tcp_errors,
      (unsigned long long)t->incomplete,(unsigned long long)t->outcomes[GT_BAD],
      (unsigned long long)t->outcomes[GT_LIMIT],(unsigned long long)t->outcomes[GT_ECH],
      (unsigned long long)t->outcomes[GT_NO_NAME],(unsigned long long)t->outcomes[GT_OTHER]);
  }
  if (native_host.rules && native_sni) {
    gfw_host_stats *h=&host;
    vlib_cli_output(vm,"GFW Host version=%u indexed=%u unsupported=%u names=%llu matched=%llu alerts=%llu multiple=%llu omitted=%llu incomplete=%llu invalid=%llu limited=%llu no_name=%llu other=%llu extra=%llu",
      native_host.http_version,native_host.mp.count,native_host.unsupported,(unsigned long long)h->outcomes[GT_NAME],
      (unsigned long long)h->matches,(unsigned long long)h->alerts,(unsigned long long)h->multiple,
      (unsigned long long)h->omitted,(unsigned long long)h->incomplete,(unsigned long long)h->outcomes[GT_BAD],
      (unsigned long long)h->outcomes[GT_LIMIT],(unsigned long long)h->outcomes[GT_NO_NAME],
      (unsigned long long)h->outcomes[GT_OTHER],(unsigned long long)h->extra);
  }
  if (native_uri.rules) {
    gfw_uri_stats u=native_primary.uri;
    if (native_second) {
      const gfw_uri_stats *v=&native_second->uri;
      u.checked+=v->checked;u.skipped+=v->skipped;u.matched+=v->matched;
      u.alerts+=v->alerts;u.overlap+=v->overlap;
      u.sets+=v->sets;u.reply_alerts+=v->reply_alerts;u.deferred+=v->deferred;
    }
    if (native_uri.sets) {
      uint64_t incomplete=native_primary.sni->http.reply_incomplete;
      if (native_second && native_second->sni) incomplete+=native_second->sni->http.reply_incomplete;
      vlib_cli_output(vm,"GFW Flowbits bits=%u setters=%u readers=%u sets=%llu alerts=%llu deferred=%llu incomplete=%llu",
        (unsigned)__builtin_popcountll(native_uri.writers),native_uri.sets,native_uri.reads,
        (unsigned long long)u.sets,(unsigned long long)u.reply_alerts,
        (unsigned long long)u.deferred,(unsigned long long)incomplete);
    }
    vlib_cli_output(vm,"GFW URI indexed=%u unsupported=%u checked=%llu skipped=%llu matched=%llu alerts=%llu overlap=%llu",
      native_uri.mp.count,native_uri.unsupported,(unsigned long long)u.checked,(unsigned long long)u.skipped,
      (unsigned long long)u.matched,(unsigned long long)u.alerts,(unsigned long long)u.overlap);
  }
  if (native_uri.raw.ready) {
    gfw_web_stats a=native_primary.raw;
    if (native_second) {
      const gfw_web_stats *b=&native_second->raw;
      a.scanned+=b->scanned;a.bytes+=b->bytes;a.replays+=b->replays;
      a.alerts+=b->alerts;a.overlap+=b->overlap;a.deferred+=b->deferred;
    }
    vlib_cli_output(vm,"GFW TCP web indexed=%u window=%u scanned=%llu bytes=%llu replays=%llu alerts=%llu overlap=%llu deferred=%llu",
      native_uri.raw.count,GFW_WEB_WINDOW,(unsigned long long)a.scanned,(unsigned long long)a.bytes,
      (unsigned long long)a.replays,(unsigned long long)a.alerts,(unsigned long long)a.overlap,
      (unsigned long long)a.deferred);
  }
  unsigned pending=0;
  struct { uint64_t complete,unsupported,chunked,reordered,repeated,conflicts,body_bytes; } native_http={0};
  for (unsigned j=0;j<(native_second?2:1);j++) {
    const gfw_http_table *h=j ? &native_second->http:&native_primary.http;
    native_http.complete+=h->complete;native_http.unsupported+=h->unsupported;
    native_http.chunked+=h->chunked;native_http.reordered+=h->reordered;
    native_http.repeated+=h->repeated;native_http.conflicts+=h->conflicts;
    native_http.body_bytes+=h->body_bytes;
    for (unsigned i=0;i<GFW_HTTP_SLOTS;i++)
      pending+=h->slots[i].seen_ms && h->slots[i].phase<GH_END;
  }
  vlib_cli_output(vm,"GFW HTTP completed=%llu chunked=%llu bytes=%llu reordered=%llu repeated=%llu conflicts=%llu pending=%u",
    (unsigned long long)native_http.complete,(unsigned long long)native_http.chunked,
    (unsigned long long)native_http.body_bytes,(unsigned long long)native_http.reordered,
    (unsigned long long)native_http.repeated,(unsigned long long)native_http.conflicts,pending);
  for (unsigned j=0;j<native_rx.count;j++)
    vlib_cli_output(vm,"GFW regex sid=%u hits=%llu states=%u classes=%u",
      native_rx.ids[j],(unsigned long long)native_hits.regex[j],native_rx.states,native_rx.classes);
  uint64_t fallbacks=0;
  for (unsigned j=0;j<ARRAY_LEN(shadow_stats);j++)
    fallbacks+=shadow_stats[j][0].fallbacks+shadow_stats[j][1].fallbacks;
  vlib_cli_output(vm,"GFW MPM literals=%u dns_shadow=%u unsupported=%u states=%u ioc=%u fallbacks=%llu",
    native_literals.count,native_dns.mp.count,native_dns.unsupported,native_dns.mp.used,
    native_ioc.entries,(unsigned long long)fallbacks);
  vlib_cli_output(vm,"GFW DNS shadow hits=%llu multiple=%llu",
    (unsigned long long)native_hits.signatures,(unsigned long long)native_hits.multiple);
  vlib_cli_output(vm,"GFW IOC dns=%llu candidates=%llu sid=%u domains=%llu ip=%llu files=%llu objects=%llu incomplete=%llu invalid=%llu",
    (unsigned long long)native_hits.dns,(unsigned long long)native_hits.candidates,native_hits.last,
    (unsigned long long)native_hits.domains,(unsigned long long)native_hits.ips,
    (unsigned long long)native_hits.files,(unsigned long long)native_http.complete,
    (unsigned long long)native_http.unsupported,(unsigned long long)native_hits.invalid);
  return 0;
}
VLIB_CLI_COMMAND(gfw_native_report,static)={
 .path="show gfw native-index", .short_help="show gfw native-index", .function=native_report,
};

#ifdef GFW_L7_COMPARE
// Compute each fingerprint over the bytes actually consumed by the loader.
// Publish them only if the entire policy was accepted, never on a partial build.
static inline void native_fingerprint(char *hex,const uint8_t *image,size_t size)
{
  uint8_t digest[32];
  clib_sha256((uint8_t *)image,size,digest);
  for (unsigned j=0;j<32;j++) snprintf(hex+2*j,3,"%02x",digest[j]);
}
#endif

static clib_error_t *
native_load(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  int tls=unformat(input,"tls");
  int host=tls && unformat(input,"host");
  int uri=host && unformat(input,"uri");
#ifdef GFW_L7_COMPARE
  int profiles=host && unformat(input,"profiles");
  int cache=profiles && unformat(input,"cache");
  int defaults=cache && unformat(input,"defaults");
#endif
  if (!native_literals.ready || native_dns.rules || async_enabled || vlib_num_workers()!=2 ||
      unformat_check_input(input)!=UNFORMAT_END_OF_INPUT)
    return clib_error_return(0,"load once after UDP and before WAL");
  size_t nd=0,ni=0,nr=0;
  uint8_t *rx=native_image("/run/gfw-fast/policy-rx",3u<<20,&nr);
  uint8_t *d=native_image("/run/gfw-fast/policy-dns",16u<<20,&nd);
  uint8_t *i=native_image("/run/gfw-fast/policy-ioc",40u<<20,&ni);
  // Only the WAL build enforces a single NAT owner. File detection is
  // log-only until full, bounded TCP reassembly and a hold queue exist.
  int ok=d && i && rx && gfw_dns_build(&native_dns,d,nd) &&
    gfw_ioc_build(&native_ioc,i,ni) && gfw_rx_build(&native_rx,rx,nr);
#ifdef GFW_L7_COMPARE
  char hashes[4][65]={0};
  if (ok && uri) native_fingerprint(hashes[0],d,nd);
#endif
  if (tls && ok) {
    size_t nt=0;
    uint8_t *t=native_image("/run/gfw-fast/policy-tls",16u<<20,&nt);
    ok=t && gfw_name_build(&native_tls,t,nt,GFW_NAME_TLS) && native_tls.home==native_dns.home &&
      native_tls.mask==native_dns.mask && (native_primary.sni=calloc(1,sizeof *native_primary.sni))!=NULL;
#ifdef GFW_L7_COMPARE
    if (ok && uri) native_fingerprint(hashes[1],t,nt);
#endif
    free(t);
  }
  if (host && ok) {
    size_t nh=0;
    uint8_t *h=native_image("/run/gfw-fast/policy-host",16u<<20,&nh);
    ok=h && gfw_name_build(&native_host,h,nh,GFW_NAME_HTTP) &&
      native_host.home==native_dns.home && native_host.mask==native_dns.mask;
#ifdef GFW_L7_COMPARE
    if (ok && uri) native_fingerprint(hashes[2],h,nh);
#endif
    free(h);
  }
  if (uri && ok) {
    size_t nu=0;
    uint8_t *u=native_image("/run/gfw-fast/policy-uri",16u<<20,&nu);
    ok=u && gfw_uri_build(&native_uri,u,nu,&native_host);
#ifdef GFW_L7_COMPARE
    if (ok && uri) native_fingerprint(hashes[3],u,nu);
#endif
    free(u);
  }
#ifdef GFW_L7_COMPARE
  if (profiles && ok) {
    size_t size=0;
    uint8_t *image=native_image("/run/gfw-fast/policy-profiles",1u<<20,&size);
    native_l7h=calloc(1,sizeof *native_l7h);
    ok=native_l7h && image && gfw_l7h_build(native_l7h,image,size) &&
       l7_transport_exists(0,native_l7h->rule,6) && (!cache || native_l7h->mixed);
    native_cache_enabled=ok && cache;
    native_compare_defaults=ok && defaults;
    if (ok) {
      uint8_t digest[32];
      char hex[65];
      clib_sha256(image,size,digest);
      for (unsigned j=0;j<32;j++) snprintf(hex+2*j,3,"%02x",digest[j]);
      vlib_cli_output(vm,"GFW L7 host shadow %s",hex);
      if (native_l7h->mixed)
        vlib_cli_output(vm,"GFW L7 service selectors=%u unmapped=%u",native_l7h->services.tokens,
                        native_l7h->services.unmapped);
    }
    free(image);
  }
#endif
  free(rx);
#ifndef GFW_VPP_WAL
  ok=0;
#endif
  free(d);
  if (!ok || (native_ioc.files && (native_ioc.files!=1 || native_ioc.mode!=2))) {
#ifdef GFW_L7_COMPARE
    free(native_l7h);native_l7h=NULL;native_cache_enabled=native_compare_defaults=0;
#endif
    free(native_primary.sni);native_primary.sni=NULL;gfw_dns_index_free(&native_tls);gfw_dns_index_free(&native_host);
    gfw_uri_free(&native_uri);
    gfw_dns_index_free(&native_dns);gfw_ioc_free(&native_ioc);gfw_rx_free(&native_rx);free(i);
    return clib_error_return(0,"invalid index or unsupported file policy (requires SHA256 log)");
  }
#ifdef GFW_L7_COMPARE
  if (uri) {
    const char *names[]={"dns","tls","host","uri"};
    for (unsigned j=0;j<4;j++) vlib_cli_output(vm,"GFW loaded image %s %s",names[j],hashes[j]);
  }
#endif
  return native_report(vm,input,cmd);
}
VLIB_CLI_COMMAND(gfw_native_load,static)={
 .path="gfw native-index",.short_help="gfw native-index [tls [host [uri]]]",.function=native_load,
};

// Preserve all 32 bytes of a SHA-256 in the 60-byte group slot.
static void native_sha_label(char *g,const uint8_t *p)
{
  static const char digits[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  memcpy(g,"SHA256 ",7);g+=7;
  unsigned acc=0,bits=0;
  for (unsigned i=0;i<32;i++) {
    acc=(acc<<8)|p[i];bits+=8;
    while (bits>=6) {bits-=6;*g++=digits[(acc>>bits)&63];}
  }
  *g=digits[(acc<<(6-bits))&63];
}

// A TLS or HTTP observation cannot overwrite another reason. Keep the matching
// SIDs in policy order and count any omitted IDs explicitly.
static inline void native_name_label(uint8_t *r,const gfw_dns_hits *hits,
                                     const gfw_dns_predicate *rules,unsigned http,gfw_host_stats *stats)
{
  r[128]=2;r[129]=1;
  if (http==2) memcpy(r+132,"GFW-TCP",7);
  else if (http==3) memcpy(r+132,"GFW-WEB",7);
  else if (http) memcpy(r+132,"GFW-HTTP",8);
  else memcpy(r+132,"GFW-TLS",7);
  char *group=(char *)r+196;
  unsigned used=0,stored=0;
  for (unsigned i=0;i<ARRAY_LEN(hits->used);i++)
    for (uint64_t w=hits->used[i];w;w&=w-1) {
      unsigned word=64*i+__builtin_ctzll(w);
      for (uint64_t b=hits->words[word];b;b&=b-1) {
        unsigned id=64*word+__builtin_ctzll(b);
        char part[16];
        int len=snprintf(part,sizeof part,"%s%u",stored?",":"SID ",rules[id].sid);
        if (len<=0 || len>=(int)sizeof part || used+len>=60) {
          stats->omitted+=hits->count-stored;
          return;
        }
        memcpy(group+used,part,len+1);
        used+=len;
        stored++;
      }
    }
}

// Interpret only complete, in-bounds protocol buffers. The DNS candidate
// report cannot change a verdict. The separately configured IOC action
// applies only to survivors of the ACL, L7 and enforced UDP signatures.
static inline int
native_check(const uint8_t *ip,unsigned n,uint64_t now,uint8_t *r,native_shard *shard,uint64_t seq)
{
  native_counts *counts=&shard->hits;
  gfw_tls_table *native_sni=shard->sni;
  if (!native_ioc.entries || n<20 || n<gfw_shadow_u16(ip+2) || ip[0]!=0x45 ||
      (ip[6]&0xbf) || ip[7]) return 0;
  n=gfw_shadow_u16(ip+2);
  const uint8_t *match=gfw_ioc_addr(&native_ioc,ip+12,0);
  if (!match) match=gfw_ioc_addr(&native_ioc,ip+16,0);
  if (ip[9]==17 && n>=40 && gfw_shadow_u16(ip+24)==n-20 &&
      (gfw_shadow_u16(ip+20)==53 || gfw_shadow_u16(ip+22)==53)) {
    const uint8_t *dns=ip+28;
    unsigned kind=gfw_dns_parse(dns,n-28,gfw_shadow_u16(ip+20),gfw_shadow_u16(ip+22),1);
    uint8_t name[254];
    unsigned len=kind?gfw_dns_name(dns,n-28,name):0;
    if (!len) counts->invalid++;
    else if (kind==1) {
      counts->dns++;
      gfw_rx_stream scan={0};
      if (!gfw_rx_scan(&native_rx,&scan,name+1,len-1,1)) counts->invalid++;
      for (uint64_t hits=scan.hits;hits;hits&=hits-1)
        counts->regex[__builtin_ctzll(hits)]++;
      static _Thread_local gfw_dns_hits hits;
      uint32_t sid=gfw_name_match(&native_dns,ip+12,ip+16,name,len,&hits);
      counts->signatures+=hits.count;
      counts->multiple+=hits.count>1;
      if (sid) { counts->candidates++;counts->last=sid;counts->last_seq=seq; }
      if (!match) match=gfw_ioc_domain(&native_ioc,name+1,len-1);
    } else if (!match && gfw_shadow_u16(dns+6)==1) {
      // The parser validated the RDLENGTH and both possible answer names.
      unsigned at=12+len+1+4;
      at+=dns[at]==0xc0 ? 2 : len+1;
      match=gfw_ioc_addr(&native_ioc,dns+at+10,gfw_shadow_u16(dns+at)==28);
    }
  } else if (ip[9]==6 && r[1] && n>=40 && native_ioc.files && gfw_shadow_u16(ip+20)==8080) {
    native_hash=shard->hash;
    unsigned object=gfw_http_segment(&shard->http,ip,n,now,native_file_data);
    if (object && !match) {
      uint8_t digest[32];
      clib_sha2_final(native_hash+object-1,digest);
      match=gfw_ioc_digest(&native_ioc,digest,32);
    }
  }
  if (native_sni && ip[9]==6) {
    static _Thread_local gfw_dns_hits hits;
    unsigned http;
    gfw_host_observation obs;
    gfw_host_observation *out=native_uri.rules?&obs:NULL;
#ifdef GFW_L7_COMPARE
    int bound=native_l7h && !r[1] && !memcmp(r+48,native_l7h->rule,64);
    if (native_cache_enabled || bound) out=&obs;
#endif
    gfw_host_scan_observed(native_sni,&native_tls,native_host.rules?&native_host:NULL,
                                        ip,n,r[1],now,&hits,&http,out);
#ifdef GFW_L7_COMPARE
    if (native_cache_enabled || bound) native_host_record(shard,seq,ip,out,bound,r[1]);
#endif
    const gfw_dns_hits *labels=&hits;
    const gfw_dns_predicate *rules=http?native_host.rules:native_tls.rules;
    int web=native_uri.rules ? gfw_web_match(&native_uri,native_sni,&obs,ip,&hits,http,
                                               &shard->uri_work,&shard->uri,&shard->raw):0;
    if (web) {
      labels=&shard->uri_work.combined;
      rules=native_uri.rules;
      http=web;
    }
    if (labels->count) {
      gfw_host_stats *stats=http ? &native_sni->http:&native_sni->tls;
      if (match || r[128]) stats->omitted+=labels->count;
      else native_name_label(r,labels,rules,http,stats);
    }
  }
  if (!match) return 0;
  memset(r+128,0,128);
  r[128]=native_ioc.mode;r[129]=1;
  memcpy(r+132,"GFW-IOC",7);
  char *g=(char *)r+196;
  if (match[0]==3) {
    counts->domains++;
    if (match[2]<=55) snprintf(g,60,"DNS %.*s",(int)match[2],(const char *)match+4);
    else snprintf(g,60,"DNS offset %u",(unsigned)(match-native_ioc.bytes));
  } else if (match[0]==4) {
    counts->files++;native_sha_label(g,match+4);
  } else {
    char addr[INET6_ADDRSTRLEN];
    counts->ips++;
    if (inet_ntop(match[0]==1?AF_INET:AF_INET6,match+4,addr,sizeof addr))
      snprintf(g,60,"IP %s/%u",addr,(unsigned)match[1]);
  }
  return native_ioc.mode==3;
}
#endif
