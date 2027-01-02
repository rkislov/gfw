#ifndef GFW_WAL_COLUMNS_H
#define GFW_WAL_COLUMNS_H
#ifdef GFW_WAL_PACKET_V1
// Physical table for the isolated VPP producer only. Keep each packet
// individually addressable. See wal-packets.sh for the 28-column view.
#define GW_WAL_LAYOUT 3
static const struct { const char *name,*type; u8 width; } gw_fields[]={
  {"boot","FixedString(32)",32}, {"seq","UInt64",8}, {"at_ms","Int64",8},
  {"flow_id","String",0}, {"src","String",0}, {"dst","String",0},
  {"sport","UInt16",2}, {"dport","UInt16",2}, {"proto","UInt8",1},
  {"bytes","UInt16",2}, {"rule","String",0}, {"revision","Int64",8},
  {"action","UInt8",1}, {"direction","UInt8",1}, {"out_ifindex","UInt32",4}
};
#else
#define GW_WAL_LAYOUT 2

// ClickHouse Native over HTTP, revision 0. Keep the table's exact column
// order. LowCardinality columns are exchanged as ordinary strings.
// Width 0 = length-prefixed strings, 9 = null map followed by UInt64 data.
static const struct { const char *name,*type; u8 width; } gw_fields[]={
  {"event_id","String",0}, {"device","String",0}, {"boot","String",0},
  {"namespace","String",0}, {"at_ms","Int64",8}, {"kind","String",0},
  {"flow_id","String",0}, {"zone","UInt16",2}, {"src","String",0},
  {"dst","String",0}, {"sport","UInt16",2}, {"dport","UInt16",2},
  {"reply_src","String",0}, {"reply_dst","String",0},
  {"reply_sport","UInt16",2}, {"reply_dport","UInt16",2},
  {"proto","UInt8",1}, {"nat","Bool",1}, {"bytes","Nullable(UInt64)",9},
  {"packets","Nullable(UInt64)",9}, {"reply_bytes","Nullable(UInt64)",9},
  {"reply_packets","Nullable(UInt64)",9}, {"rule","String",0},
  {"revision","Int64",8}, {"action","String",0}, {"direction","String",0},
  {"in_ifindex","UInt32",4}, {"out_ifindex","UInt32",4}
};
#endif
enum { GW_COLUMNS=sizeof gw_fields/sizeof gw_fields[0] };
_Static_assert(GW_COLUMNS==(GW_WAL_LAYOUT==3 ? 15:28),"WAL column count");

static inline u8 *
gw_column_header(u8 *p,unsigned c)
{
  p=gw_str(p,gw_fields[c].name,strlen(gw_fields[c].name));
  return gw_str(p,gw_fields[c].type,strlen(gw_fields[c].type));
}

// Expand an already encoded value in place. The source and destination
// ranges never overlap. The caller has reserved the complete column.
static inline u8 *
gw_repeat(u8 *p,size_t width,unsigned count)
{
  size_t end=width*count;
  for (size_t done=width;done<end;done*=2) {
    size_t take=clib_min(done,end-done);
    clib_memcpy(p+done,p,take);
  }
  return p+end;
}

// At most 56 bytes per ID, 193 per flow label, 80 per pair of IPv6
// addresses, 65 per rule, and < 180 for all remaining fields. Caller
// reserves GW_SCHEMA_LIMIT + GW_ROW_LIMIT*n before touching mapped pages.
static u8 *
gw_native_write(u8 *p,const u8 *rows,const u64 *at,unsigned n,u64 first,const char *run)
{
  if (!n || n>GW_MAX_ROWS) return NULL;
  *p++=GW_COLUMNS;
  for (unsigned v=n;;v>>=7) {
    *p++=(v&127)|(v>=128 ? 128:0);
    if (v<128) break;
  }
#ifdef GFW_WAL_PACKET_V1
  // The byte count originates in the 16-bit IP length. All other
  // nonconstant fields, including the complete variable flow label,
  // remain lossless. Comparison uses the same Native split reader.
  u8 *dst[GW_COLUMNS]={0};
  size_t rules=0;
  for (unsigned c=0;c<GW_COLUMNS;c++) {
    p=gw_column_header(p,c);
    switch (c) {
    case 0: clib_memcpy(p,run,32); p=gw_repeat(p,32,n); break;
    case 1:
      for (unsigned i=0;i<n;i++) p=gw_le(p,first+i,8);
      break;
    case 2: clib_memcpy(p,at,n*8); p+=n*8; break;
    case 3:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        if (!gw_valid_row(r) || !(p=gw_flow_id(p,r))) return NULL;
        rules+=1+strnlen((const char *)r+48,64);
      }
      break;
    case 4: case 5:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        if (!(p=gw_ip(p,r+(c==4?8:24),r[2]==4))) return NULL;
      }
      break;
    default:
      dst[c]=p;
      p+=c==10 ? rules:n*gw_fields[c].width;
    }
  }
  u8 *rule=dst[10];
  for (unsigned i=0;i<n;i++) {
    const u8 *r=rows+256*i;
    gw_le(dst[6]+2*i,r[40]*256u+r[41],2);
    gw_le(dst[7]+2*i,r[42]*256u+r[43],2);
    dst[8][i]=r[3];
    gw_le(dst[9]+2*i,r[4]*256u+r[5],2);
    rule=gw_str(rule,r+48,strnlen((const char *)r+48,64));
    gw_le(dst[11]+8*i,gw_revision(r),8);
    dst[12][i]=gw_drop(r);
    dst[13][i]=r[1];
    gw_le(dst[14]+4*i,gw_out_ifindex(r),4);
  }
  if (rule!=dst[10]+rules) return NULL;
#else
  // Inputs are immutable until publication. Plan the variable-size rule
  // and action columns while fetching flow data. Fixed-width columns can
  // then be filled together without rereading a 256-byte row per field.
  size_t rules=0,actions=0;
  u8 *dst[GW_COLUMNS]={0};
  for (unsigned c=0;c<GW_COLUMNS;c++) {
    p=gw_column_header(p,c);
    // Write directly to the WAL mapping. No intermediate row or transpose.
    if (c==4) { clib_memcpy(p,at,n*8); p+=n*8; continue; }
    if (c==7 || (c>=12 && c<=15) || c==17 || c==26) {
      size_t len=n*(gw_fields[c].width ? gw_fields[c].width : 1);
      clib_memset(p,0,len); p+=len; continue;
    }
    if (gw_fields[c].width==9) {
      clib_memset(p,c>=20,n); p+=n;
      if (c>=20) { clib_memset(p,0,n*8); p+=n*8; continue; }
    }
    // Dispatch once per column. Constants are identical on every row,
    // including the length prefix for strings. Do not fetch a ring row
    // for them or use an address-only cache for verdicts or identity.
    switch (c) {
    case 0:
      for (unsigned i=0;i<n;i++) p=gw_event_id(p,first+i,run);
      break;
    case 1: gw_str(p,"gfw-vpp-lab",11); p=gw_repeat(p,12,n); break;
    case 2: gw_str(p,run,32); p=gw_repeat(p,33,n); break;
    case 3: gw_str(p,"isolated",8); p=gw_repeat(p,9,n); break;
    case 5: gw_str(p,"vpp",3); p=gw_repeat(p,4,n); break;
    case 6:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        // Validate before gw_flow_id indexes its action table.
        if (!gw_valid_row(r) || !(p=gw_flow_id(p,r))) return NULL;
        rules+=1+strnlen((const char *)r+48,64);
        actions+=gw_drop(r) ? 5:7;
      }
      break;
    case 8: case 9:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        if (!(p=gw_ip(p,r+(c==8?8:24),r[2]==4))) return NULL;
      }
      break;
    case 10: case 11: case 16: case 18: case 23: case 27:
      dst[c]=p;
      // The null map for bytes has already been emitted.
      p+=n*(c==18 ? 8:gw_fields[c].width);
      break;
    case 19: gw_le(p,1,8); p=gw_repeat(p,8,n); break;
    case 22: dst[c]=p; p+=rules; break;
    case 24: dst[c]=p; p+=actions; break;
    case 25: dst[c]=p; p+=4*n; break;
    default: return NULL;
    }
  }
  u8 *rule=dst[22],*action=dst[24];
  for (unsigned i=0;i<n;i++) {
    const u8 *r=rows+256*i;
    gw_le(dst[10]+2*i,r[40]*256u+r[41],2);
    gw_le(dst[11]+2*i,r[42]*256u+r[43],2);
    dst[16][i]=r[3];
    gw_le(dst[18]+8*i,r[4]*256u+r[5],8);
    rule=gw_str(rule,r+48,strnlen((const char *)r+48,64));
    gw_le(dst[23]+8*i,gw_revision(r),8);
    action=gw_drop(r) ? gw_str(action,"drop",4) : gw_str(action,"egress",6);
    gw_str(dst[25]+4*i,r[1]?"lan":"wan",3);
    gw_le(dst[27]+4*i,gw_out_ifindex(r),4);
  }
  if (rule!=dst[22]+rules || action!=dst[24]+actions) return NULL;
#endif
  return p;
}

// Return the end of n consecutive values in the *local* immutable block.
// Our strings have at most two prefix bytes. No allocation from wire sizes.
static const u8 *
gw_span(const u8 *p,const u8 *end,unsigned n,unsigned width)
{
  if (width) return (size_t)(end-p)>=n*width ? p+n*width : NULL;
  while (n--) {
    if (p==end) return NULL;
    unsigned len=*p++;
    if (len>=128) {
      if (p==end || !*p || *p>=128) return NULL;
      len=(len&127)+128u*(*p++);
    }
    if ((size_t)(end-p)<len) return NULL;
    p+=len;
  }
  return p;
}

enum { GW_COLS, GW_ROWS, GW_HEADER, GW_VALUES, GW_UINT64 };
typedef struct gw_compare {
  struct gw_compare *second;
  const u8 *header[GW_COLUMNS], *cursor[GW_COLUMNS], *end[GW_COLUMNS];
  const u8 *part;
  size_t left;
  unsigned phase,total,done,take,shift,column,member;
} gw_compare;

static const u8 *
gw_native_prefix(const gw_header *h,const u8 *data)
{
  const u8 *p=data,*end=data+h->bytes;
  if (!h->count || h->count>GW_MAX_ROWS) return NULL;
  if (p==end || *p++!=GW_COLUMNS) return 0;
  for (unsigned n=h->count;;n>>=7) {
    if (p==end || *p++!=((n&127)|(n>=128?128:0))) return 0;
    if (n<128) break;
  }
  return p;
}

static int
gw_native_open(gw_compare *v,const gw_header *h,const u8 *data)
{
  const u8 *p=gw_native_prefix(h,data),*end=data+h->bytes;
  if (!p) return 0;
  clib_memset(v,0,sizeof *v);
  v->total=h->count;
  for (unsigned c=0;c<GW_COLUMNS;c++) {
    u8 header[64];
    size_t size=gw_column_header(header,c)-header;
    if ((size_t)(end-p)<size || memcmp(p,header,size)) return 0;
    v->header[c]=p; p+=size;
    v->cursor[c]=p;
    p=gw_span(p,end,h->count,gw_fields[c].width);
    if (!p) return 0;
    v->end[c]=p;
  }
  return p==end;
}

static inline unsigned
gw_compare_rows(const gw_compare *v)
{
  return v->total+(v->second ? v->second->total:0);
}

// Map this SELECT column to one immutable WAL slice at a time. Nullable
// columns send BOTH null maps before either block's UInt64 payload.
static int
gw_native_range(gw_compare *v,unsigned member,unsigned phase)
{
  unsigned c=v->column, width=gw_fields[c].width;
  gw_compare *block=member ? v->second:v;
  if (!block) return 0;
  unsigned first=member ? v->total:0;
  unsigned skip=(v->done>first ? v->done-first:0);
  unsigned end=clib_min(first+block->total,v->done+v->take);
  if (end<=first+skip) return 0;
  unsigned n=end-first-skip;
  v->member=member;
  v->phase=phase;
  v->part=block->cursor[c];
  if (width==9) {
    if (phase==GW_UINT64) {
      v->part+=block->total+8*skip;
      v->left=8*n;
    } else {
      v->part+=skip;
      v->left=n;
    }
  } else {
    const u8 *next=skip+n==block->total ? block->end[c] :
                   gw_span(v->part,block->end[c],n,width);
    if (!next) return 0;
    v->left=next-v->part;
    block->cursor[c]=next;
  }
  return 1;
}

// ClickHouse can split SELECT results anywhere between rows. Compare
// names, types, null maps and every value even across recv boundaries.
// Only the local WAL is indexed; the reply is never buffered in full.
static int
gw_native_feed(gw_compare *v,const u8 *buf,size_t len)
{
  while (len) {
    unsigned c=v->column;
    if (v->phase==GW_COLS) {
      if (v->done==gw_compare_rows(v) || *buf++!=GW_COLUMNS) return 0;
      len--; v->phase=GW_ROWS; v->take=v->shift=0;
      continue;
    }
    if (v->phase==GW_ROWS) {
      unsigned b=*buf++; len--;
      v->take|=(b&127)<<v->shift;
      if (b&128) {
        if (v->shift>=14) return 0;
        v->shift+=7;
        continue;
      }
      if (!b || v->take>gw_compare_rows(v)-v->done) return 0;
      v->phase=GW_HEADER;
      v->part=v->header[c];
      v->left=2+strlen(gw_fields[c].name)+strlen(gw_fields[c].type);
      continue;
    }
    size_t step=clib_min(len,v->left);
    if (memcmp(buf,v->part,step)) return 0;
    buf+=step; len-=step; v->part+=step; v->left-=step;
    if (v->left) continue;
    if (v->phase==GW_HEADER) {
      if (!gw_native_range(v,v->done>=v->total,GW_VALUES)) return 0;
    } else if (!v->member && v->done+v->take>v->total) {
      if (!gw_native_range(v,1,v->phase)) return 0;
    } else if (v->phase==GW_VALUES && gw_fields[c].width==9) {
      if (!gw_native_range(v,v->done>=v->total,GW_UINT64)) return 0;
    } else if (++v->column==GW_COLUMNS) {
      v->done+=v->take;
      v->phase=GW_COLS; v->column=0;
    } else {
      c=v->column;
      v->phase=GW_HEADER;
      v->part=v->header[c];
      v->left=2+strlen(gw_fields[c].name)+strlen(gw_fields[c].type);
    }
  }
  return 1;
}

// A fresh Native segment and a single SELECT block have identical wire
// layout. Compare every byte, including schema, without walking millions
// of string lengths first. Recovery always validates the local structure
// before trusting a presence check, even when the response is empty.
typedef struct {
  gw_compare parsed,suffix;
  const gw_header *h,*next;
  const u8 *data,*other;
  size_t prefix,matched;
  int direct;
} gw_reply;

static int
gw_reply_open(gw_reply *r,const gw_header *h,const u8 *data,int live)
{
  r->h=h;
  r->next=NULL;
  r->data=data;
  r->matched=0;
  r->direct=live;
  if (!live) return gw_native_open(&r->parsed,h,data);
  const u8 *p=gw_native_prefix(h,data);
  if (!p || p==data+h->bytes) return 0;
  r->prefix=p-data;
  return 1;
}

static int
gw_reply_pair(gw_reply *r,const gw_header *h,const u8 *data,
              const gw_header *next,const u8 *other)
{
  if (!gw_reply_open(r,h,data,1)) return 0;
  const u8 *p=gw_native_prefix(next,other);
  if (!p || p==other+next->bytes) return 0;
  r->next=next;
  r->other=other;
  return 1;
}

static int
gw_reply_feed(gw_reply *r,const u8 *buf,size_t len)
{
  if (!r->direct) return gw_native_feed(&r->parsed,buf,len);
  if (r->matched<r->prefix) {
    size_t take=clib_min(len,r->prefix-r->matched);
    if (memcmp(r->data+r->matched,buf,take)) {
      // Only a different block length can change the layout. Feed the
      // already matched prefix (at most three bytes) to the split reader.
      r->direct=0;
      if (!gw_native_open(&r->parsed,r->h,r->data)) return 0;
      if (r->next) {
        if (!gw_native_open(&r->suffix,r->next,r->other)) return 0;
        r->parsed.second=&r->suffix;
      }
      return gw_native_feed(&r->parsed,r->data,r->matched) &&
             gw_native_feed(&r->parsed,buf,len);
    }
    r->matched+=take;
    buf+=take;
    len-=take;
  }
  size_t take=clib_min(len,r->h->bytes-r->matched);
  if (memcmp(r->data+r->matched,buf,take)) return 0;
  r->matched+=take;
  if (r->next && r->matched==r->h->bytes) {
    // At most one transition. Subsequent fragments can still split B.
    if (!gw_reply_open(r,r->next,r->other,1)) return 0;
    return len==take || gw_reply_feed(r,buf+take,len-take);
  }
  return len==take;
}

static int
gw_reply_complete(const gw_reply *r)
{
  return r->direct ? !r->next && r->matched==r->h->bytes :
    r->parsed.done==gw_compare_rows(&r->parsed) && r->parsed.phase==GW_COLS;
}
#endif
