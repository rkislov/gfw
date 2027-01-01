#ifndef GFW_L7_FLOW_H
#define GFW_L7_FLOW_H

#include "gfw_l7_host_shadow.h"
#include "gfw_native_tls.h"

// Bound to the symmetric TCP observer, not to an independently hashed
// 5-tuple. Only a validated initiating SYN can acquire the current policy.
// Retain identifiers, never pointers into a replaceable policy image.
enum { GFW_L7_WAIT, GFW_L7_FIRST, GFW_L7_HIT, GFW_L7_MISS, GFW_L7_STALE, GFW_L7_BUDGET };
enum { GFW_L7_SAMPLES=12 }; // Linux l7.budget, including both directions
typedef struct {
  uint64_t revision,birth,origin;
  uint8_t samples,phase,ordinal,action,reason;
} gfw_l7_flow;

typedef struct {
  uint64_t revision,birth,origin;
  uint8_t phase,ordinal,action,reason;
} gfw_l7_flow_result;

// Compare the decisions of Linux nDPI 4.2 + probeHost. A complete Host
// from reassembly and a detected application are independent inputs.
// This is shadow evidence only. Unsupported inputs remain inconclusive.
static inline gfw_l7h_result
gfw_l7_projection(const gfw_l7h_index *db,const gfw_tls_stream *s,const gfw_host_observation *o)
{
  gfw_l7h_result none={0};
  unsigned sources=GFW_L7_GENERIC|GFW_L7_NAMED|GFW_L7_DOMAIN;
  const uint8_t *name=NULL;
  unsigned len=0;
  uint8_t outer[254];
  if (o->outcome==GT_ECH && !o->http) {
    // Outer application evidence only. Never expose this label to the
    // domain matcher, ET signature index or file/IOC engine.
    unsigned size;
    if (s->used<4 || s->result!=GT_ECH ||
        gfw_tls_hello_parse(s->payload+4,s->used-4,outer,&size,1,1)!=GT_NAME || size<2) return none;
    sources=GFW_L7_GENERIC|GFW_L7_NAMED;
    name=outer+1;len=size-1;
  } else if (o->outcome==GT_NAME && o->len>1) {
    name=o->name+1;len=o->len-1;
  } else if (o->outcome!=GT_NO_NAME) return none;
  if (o->http && o->split) {
    if (s->first_size<=(s->payload[0]=='G'?3u:4u)) {
      // A split inside the method can still yield a domain group.
      // A nameless unknown must wait until the sample budget expires.
      sources=GFW_L7_DOMAIN;
    } else {
      // The reference recognized the request line before the Host was
      // available. Do not infer the named application from later bytes.
      unsigned line=0;
      for (unsigned i=1;i<s->first_size;i++)
        if (s->payload[i-1]=='\r' && s->payload[i]=='\n') {line=i+1;break;}
      if (!line || line>s->first_size) return none;
      for (unsigned i=line+1;i<s->first_size;i++)
        if (s->payload[i-1]=='\r' && s->payload[i]=='\n') return none;
      sources=GFW_L7_GENERIC|GFW_L7_DOMAIN;
    }
  }
  gfw_l7h_result r=gfw_l7h_select(db,name,len,o->http,0,sources);
  if (!r.ordinal) {
    if (sources==GFW_L7_DOMAIN) r.reason=len?GFW_UNKNOWN_HOST:GFW_UNKNOWN_BUDGET;
    else r.reason=o->http?GFW_DEFAULT_HTTP:GFW_DEFAULT_TLS;
  }
  return r;
}

// The caller still executes ACL, IPS, IOC and WAL for every packet.
// Return 0 for a TCP slot unrelated to this L7 binding.
static inline int
gfw_l7_flow_observe(gfw_l7_flow *f,const gfw_l7h_index *db,unsigned bound,unsigned reply,
                    unsigned created,unsigned closed,uint64_t serial,unsigned complete,
                    gfw_l7h_result match,unsigned defaults,gfw_l7_flow_result *out)
{
  *out=(gfw_l7_flow_result){0};
  if (created) {
    *f=(gfw_l7_flow){0};
    if (reply || !bound || !serial) return 0;
    f->birth=serial;
    f->revision=db->revision;
  }
  if (!f->birth) return 0;
  if (f->revision!=db->revision || (!reply && !bound)) {
    f->phase=GFW_L7_STALE;
    f->origin=0;
    f->ordinal=f->action=f->reason=0;
    if (defaults && f->revision!=db->revision) {
      f->action=3;f->reason=GFW_RETIRED;
    }
  } else if (f->phase==GFW_L7_WAIT) {
    f->samples++;
    if (complete && !reply && !(defaults && match.reason==GFW_UNKNOWN_BUDGET)) {
      f->phase=GFW_L7_MISS;
      if (match.ordinal && match.ordinal<=db->count) {
        f->phase=GFW_L7_FIRST;
        f->origin=serial;
        f->ordinal=match.ordinal;
        f->action=db->groups[match.ordinal-1].action;
        f->reason=match.reason;
      } else if (defaults && !match.ordinal &&
                 (match.reason==GFW_DEFAULT_HTTP || match.reason==GFW_DEFAULT_TLS || match.reason==GFW_UNKNOWN_HOST)) {
        f->phase=GFW_L7_FIRST;
        f->origin=serial;
        f->action=match.reason==GFW_UNKNOWN_HOST ? db->unknown:2;
        f->reason=match.reason;
      }
    } else if (f->samples>=GFW_L7_SAMPLES) {
      f->phase=GFW_L7_BUDGET;
      if (defaults) {
        f->phase=GFW_L7_FIRST;
        f->origin=serial;f->action=db->unknown;f->reason=GFW_UNKNOWN_BUDGET;
      }
    }
  }
  *out=(gfw_l7_flow_result){db->revision,f->birth,f->origin,f->phase,f->ordinal,f->action,f->reason};
  if (f->phase==GFW_L7_FIRST) f->phase=GFW_L7_HIT;
  if (closed) *f=(gfw_l7_flow){0};
  return 1;
}

static inline int
gfw_l7_flow_successor(const gfw_l7h_index *active,const gfw_l7h_index *next)
{
  return active && next && active->mixed && next->mixed &&
         next->revision>active->revision && !memcmp(active->rule,next->rule,sizeof active->rule);
}
#endif
