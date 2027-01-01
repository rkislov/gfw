#ifndef GFW_NATIVE_FLOW_H
#define GFW_NATIVE_FLOW_H

#include "gfw_native_uri.h"

// GFUD. First response of a validated transaction. No second TCP table and
// no per-packet allocations. The request remains intact for history checks.
// Only short, identity-encoded bodies with explicit framing are eligible.
enum { GFW_REPLY_MAX=2048, GFW_REPLY_HEAD=4096 };

static inline int
gfw_flow_framing(gfw_tls_stream *s,const uint8_t *p)
{
  unsigned seen=0;
  for (unsigned i=s->reply_line;i<s->reply_header;) {
    unsigned at=i;
    while (i<s->reply_header && p[i]!='\r') {
      if ((p[i]<32 && p[i]!='\t') || p[i]>126) return 0;
      i++;
    }
    unsigned end=i;
    if (i+2>s->reply_header || p[i+1]!='\n') return 0;
    i+=2;
    if (end==at) return i==s->reply_header && seen;
    unsigned colon=at;
    while (colon<end && p[colon]!=':') {
      unsigned c=gfw_fold(p[colon++]);
      if (!(('a'<=c && c<='z') || ('0'<=c && c<='9') || c=='-')) return 0;
    }
    if (colon==at || colon==end) return 0;
    unsigned n=colon-at;
    if (gfw_header_is(p+at,n,"transfer-encoding") || gfw_header_is(p+at,n,"content-encoding") ||
        gfw_header_is(p+at,n,"content-range") || gfw_header_is(p+at,n,"upgrade")) return 0;
    if (!gfw_header_is(p+at,n,"content-length")) continue;
    if (seen++) return 0;
    unsigned j=colon+1;
    while (j<end && (p[j]==' ' || p[j]=='\t')) j++;
    while (j<end && (p[end-1]==' ' || p[end-1]=='\t')) end--;
    if (j==end || (p[j]=='0' && j+1<end)) return 0;
    unsigned length=0;
    for (;j<end;j++) {
      if (p[j]<'0' || p[j]>'9') return 0;
      length=10*length+(p[j]-'0');
      if (length>GFW_REPLY_MAX) return 0;
    }
    if (gfw_http_method(s->payload,s->line_end)==8 && length) return 0;
    s->reply_length=length;
  }
  return 0;
}

static inline unsigned
gfw_flow_response(const gfw_uri_index *d,gfw_tls_stream *s,const uint8_t *ip,
                  unsigned size,gfw_dns_hits *hits,gfw_uri_stats *stats)
{
  if (!(s->bits&d->readers) || s->reply_done) return 0;
  hits->count=0;
  memset(hits->used,0,sizeof hits->used);
  unsigned at=s->reply_used;
  if (s->result!=GT_NAME || !s->http || s->extra || s->used+at+size>GT_MAX) goto defer;
  uint8_t *p=s->payload+s->used;
  memcpy(p+at,ip+gfw_shadow_u16(ip+2)-size,size);
  s->reply_used+=size;
  unsigned n=s->reply_used;
  int initial=!s->reply_status;
  if (initial) {
    if (!s->reply_line) {
      const uint8_t *lf=memchr(p+at,'\n',size);
      if (!lf) {
        if (n>=GFW_REPLY_HEAD) goto defer;
        return 0;
      }
      unsigned line=lf-p+1;
      if (line<15 || line>GFW_REPLY_HEAD || p[line-2]!='\r' ||
          (memcmp(p,"HTTP/1.1 ",9) && memcmp(p,"HTTP/1.0 ",9)) || p[12]!=' ') goto defer;
      for (unsigned j=9;j<12;j++) if (p[j]<'0' || p[j]>'9') goto defer;
      for (unsigned j=13;j<line-2;j++) if (p[j]<32 || p[j]>126) goto defer;
      s->reply_line=line;
      // As in the request parser, a split line can require lookahead.
      if (at>=8 && n==line) return 0;
    }
    s->reply_status=(p[9]-'0')*100+(p[10]-'0')*10+p[11]-'0';
    if (s->reply_status<200 || s->reply_status>599) goto defer;
  }
  unsigned from=(gfw_shadow_u32(ip+12)&d->mask)==d->home;
  unsigned to=(gfw_shadow_u32(ip+16)&d->mask)==d->home;
  unsigned scopes=from ? (1u<<3)|(!to<<2) : to<<1;
  int body=0;
  for (unsigned j=0;j<d->reads;j++) {
    unsigned id=d->reply_ids[j];
    const uint8_t *r=d->image+d->offset[id];
    if (!(s->bits&(UINT64_C(1)<<r[6])) || !(scopes&(1u<<r[0])) ||
        s->reply_status!=gfw_shadow_u16(r+7)) continue;
    if (r[10]) body=1;
    else if (initial) gfw_dns_record(hits,id);
  }
  if (!body) { s->reply_done=1;goto done; }
  if (!s->reply_header) {
    for (unsigned j=at<3?3:at;j<n && j<GFW_REPLY_HEAD;j++)
      if (p[j]=='\n' && !memcmp(p+j-3,"\r\n\r\n",4)) { s->reply_header=j+1;break; }
    if (!s->reply_header) {
      if (n>=GFW_REPLY_HEAD) goto defer;
      goto done;
    }
    if (!gfw_flow_framing(s,p) || s->used+s->reply_header+s->reply_length>GT_MAX) goto defer;
  }
  if (n<s->reply_header+s->reply_length) goto done;
  if (n!=s->reply_header+s->reply_length) goto defer;
  for (unsigned j=0;j<d->reads;j++) {
    unsigned id=d->reply_ids[j];
    const uint8_t *r=d->image+d->offset[id];
    if (!r[10] || !(s->bits&(UINT64_C(1)<<r[6])) || !(scopes&(1u<<r[0])) ||
        s->reply_status!=gfw_shadow_u16(r+7)) continue;
    for (unsigned k=s->reply_header;k+r[10]<=n;k++) {
      unsigned z=0;
      while (z<r[10] && (r[9]?gfw_fold(p[k+z])==gfw_fold(r[11+z]):p[k+z]==r[11+z])) z++;
      if (z==r[10]) { gfw_dns_record(hits,id);break; }
    }
  }
  s->reply_done=1;
done:
  stats->reply_alerts+=hits->count;
  return hits->count;
defer:
  stats->deferred++;
  s->reply_done=1;
  goto done;
}
#endif
