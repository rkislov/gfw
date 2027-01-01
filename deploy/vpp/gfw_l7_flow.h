#ifndef GFW_L7_FLOW_H
#define GFW_L7_FLOW_H

#include "gfw_l7_host_shadow.h"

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

// An unrecognized observation, old revision or exhausted budget cannot
// propose an allow. The caller still executes ACL, IPS, IOC and WAL for
// every packet. Return 0 for a TCP slot unrelated to this L7 binding.
static inline int
gfw_l7_flow_observe(gfw_l7_flow *f,const gfw_l7h_index *db,unsigned bound,unsigned reply,
                    unsigned created,unsigned closed,uint64_t serial,unsigned complete,
                    gfw_l7h_result match,gfw_l7_flow_result *out)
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
  } else if (f->phase==GFW_L7_WAIT) {
    f->samples++;
    if (complete && !reply) {
      f->phase=GFW_L7_MISS;
      if (match.ordinal && match.ordinal<=db->count) {
        f->phase=GFW_L7_FIRST;
        f->origin=serial;
        f->ordinal=match.ordinal;
        f->action=db->groups[match.ordinal-1].action;
        f->reason=match.reason;
      }
    } else if (f->samples>=GFW_L7_SAMPLES) {
      f->phase=GFW_L7_BUDGET;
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
