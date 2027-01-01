#ifndef GFW_NATIVE_HOST_H
#define GFW_NATIVE_HOST_H

// A bounded projection of the first origin-form HTTP/1.x request. Reject
// ambiguous framing before examining the normalized Host. Never consume a
// response, encrypted data or an arbitrary occurrence of "Host:" as a name.
static inline unsigned gfw_host_lower(unsigned c)
{
  return c>='A' && c<='Z' ? c+32:c;
}

static inline int gfw_header_is(const uint8_t *p,unsigned n,const char *lower)
{
  if (strlen(lower)!=n) return 0;
  for (unsigned i=0;i<n;i++) if (gfw_host_lower(p[i])!=(unsigned)lower[i]) return 0;
  return 1;
}

// The generated leading period belongs only to dotprefix.
static inline int
gfw_visible_name(const uint8_t *p,unsigned n,int lower,uint8_t name[254],unsigned *len)
{
  if (!n || n>253) return GT_BAD;
  unsigned label=0;
  name[0]='.';
  for (unsigned i=0;i<n;i++) {
    unsigned c=p[i];
    if (c=='.') {
      if (!label || p[i-1]=='-') return GT_BAD;
      label=0;
    } else {
      if (!(('a'<=c && c<='z') || ('A'<=c && c<='Z') ||
            ('0'<=c && c<='9') || (label && c=='-')) || ++label>63) return GT_BAD;
    }
    name[i+1]=lower ? gfw_host_lower(c):c;
  }
  if (!label || p[n-1]=='-') return GT_BAD;
  *len=n+1;
  return GT_NAME;
}

// GFU9 verb bits. Recognize only the canonical token plus the separator
// and origin-form slash. A partial method cannot activate a URI predicate.
static inline unsigned
gfw_http_method(const uint8_t *p,unsigned n)
{
  if (n>=5 && !memcmp(p,"GET /",5)) return 4;
  if (n>=6 && !memcmp(p,"HEAD /",6)) return 8;
  if (n>=6 && !memcmp(p,"POST /",6)) return 12;
  return 0;
}

static inline int
gfw_host_request(unsigned version,const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len,
                 int strip_root,uint8_t *headers)
{
  *len=0;
  if (headers) *headers=0;
  if (version!=7 && version!=8) return GT_BAD;
  unsigned line=0,bytes=0,port_present=0,length_seen=0;
  const uint8_t *host=NULL;
  for (unsigned i=0;i<n;) {
    unsigned start=i;
    while (i<n && p[i]!='\r') {
      if ((p[i]<32 && p[i]!='\t') || p[i]>126) return GT_BAD;
      i++;
    }
    unsigned end=i;
    if (n-i<2 || p[i+1]!='\n') return GT_BAD;
    i+=2;
    if (++line>128) return GT_LIMIT;
    if (line==1) {
      unsigned method=gfw_http_method(p,end);
      if (!method) return GT_OTHER;
      unsigned path=method==4?4:5;
      if (end<path+10 || (memcmp(p+end-9," HTTP/1.1",9) && memcmp(p+end-9," HTTP/1.0",9)))
        return GT_BAD;
      for (unsigned j=path;j<end-9;j++)
        if (p[j]<=32 || p[j]=='#' || p[j]=='\\') return GT_BAD;
      continue;
    }
    if (start==end) {
      if (i!=n) return GT_LIMIT;
      if (!host) return GT_NO_NAME;
      // libhtp in the isolated 7.0.3 reference preserves case when an
      // explicit port is parsed. Keep this version-specific path observable.
      if (strip_root && bytes && host[bytes-1]=='.') bytes--;
      return gfw_visible_name(host,bytes,version==8 || !port_present,name,len);
    }
    unsigned colon=start;
    while (colon<end && p[colon]!=':') {
      unsigned c=gfw_host_lower(p[colon]);
      if (!(('a'<=c && c<='z') || ('0'<=c && c<='9') || c=='-')) return GT_BAD;
      colon++;
    }
    if (colon==start || colon==end) return GT_BAD;
    const uint8_t *key=p+start;
    unsigned k=colon-start;
    // Same bit layout as headerAbsence in the Go compiler. Match only
    // names, never values, and preserve the distinction between prefix and exact.
    if (headers && k>=6) {
      if (gfw_header_is(key,6,"accept")) {
        *headers|=4;
        if (k==6) *headers|=16;
        else if (key[6]=='-') *headers|=8;
      } else if (gfw_header_is(key,k,"referer")) *headers|=1;
      else if (gfw_header_is(key,k,"user-agent")) *headers|=2;
      else if (gfw_header_is(key,k,"content-type")) *headers|=32;
    }
    if (gfw_header_is(key,k,"transfer-encoding") || gfw_header_is(key,k,"upgrade")) return GT_LIMIT;
    // Accept one unambiguous declaration of an empty body only.
    if (gfw_header_is(key,k,"content-length")) {
      if (version!=8 || length_seen) return GT_LIMIT;
      length_seen=1;
      unsigned v=colon+1;
      while (v<end && (p[v]==' ' || p[v]=='\t')) v++;
      while (end>v && (p[end-1]==' ' || p[end-1]=='\t')) end--;
      if (end-v!=1 || p[v]!='0') return GT_LIMIT;
      continue;
    }
    if (!gfw_header_is(key,k,"host")) continue;
    if (host) return GT_BAD;
    start=colon+1;
    while (start<end && (p[start]==' ' || p[start]=='\t')) start++;
    while (end>start && (p[end-1]==' ' || p[end-1]=='\t')) end--;
    host=p+start;
    bytes=end-start;
    for (unsigned j=start;j<end;j++) if (p[j]==':') {
      bytes=j-start;
      if (end-j>6) return GT_BAD;
      unsigned port=0;
      while (++j<end) {
        if (p[j]<'0' || p[j]>'9') return GT_BAD;
        port=port*10+(p[j]-'0');
      }
      if (!port || port>65535) return GT_BAD;
      port_present=1;
      break;
    }
  }
  return GT_BAD;
}

static inline int
gfw_host_feed(unsigned version,gfw_tls_stream *s,const uint8_t *p,unsigned n,uint8_t name[254],unsigned *len)
{
  *len=0;
  if (n>(unsigned)GT_MAX-s->used) return GT_LIMIT;
  unsigned at=s->used;
  memcpy(s->payload+at,p,n);
  s->used+=n;
  // libhtp 8.0.9 emits the URI on the request-line segment, except when
  // the method plus a space was already seen and this read stops exactly
  // at CRLF. That split needs a byte of lookahead from the next read.
  // Only new contiguous payload can advance this state, never an ACK.
  if (n && s->uri_wait) s->uri_wait=0;
  else if (!s->line_end) {
    const uint8_t *lf=memchr(s->payload+at,'\n',n);
    if (lf) {
      s->line_end=(unsigned)(lf-s->payload)+1;
      s->uri_wait=s->line_end==s->used && at>(s->payload[0]=='G'?3u:4u);
    }
  }
  // Include delimiters split across multiple TCP segments without rescanning.
  for (unsigned i=at<3?3:at;i<s->used;i++) {
    if (s->payload[i]=='\n' && !memcmp(s->payload+i-3,"\r\n\r\n",4))
      return gfw_host_request(version,s->payload,s->used,name,len,0,&s->headers);
  }
  return s->used==GT_MAX ? GT_LIMIT:GT_MORE;
}
#endif
