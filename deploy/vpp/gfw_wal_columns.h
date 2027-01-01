#ifndef GFW_WAL_COLUMNS_H
#define GFW_WAL_COLUMNS_H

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
enum { GW_COLUMNS=sizeof gw_fields/sizeof gw_fields[0] };
_Static_assert(GW_COLUMNS==28,"WAL expected 28 columns");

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
      for (unsigned i=0;i<n;i++) {
        if (!gw_valid_row(rows+256*i)) return NULL;
        p=gw_event_id(p,first+i,run);
      }
      break;
    case 1: gw_str(p,"gfw-vpp-lab",11); p=gw_repeat(p,12,n); break;
    case 2: gw_str(p,run,32); p=gw_repeat(p,33,n); break;
    case 3: gw_str(p,"isolated",8); p=gw_repeat(p,9,n); break;
    case 5: gw_str(p,"vpp",3); p=gw_repeat(p,4,n); break;
    case 6:
      for (unsigned i=0;i<n;i++)
        if (!(p=gw_flow_id(p,rows+256*i))) return NULL;
      break;
    case 8: case 9:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        if (!(p=gw_ip(p,r+(c==8?8:24),r[2]==4))) return NULL;
      }
      break;
    case 10: case 11:
      for (unsigned i=0;i<n;i++) {
        const u8 *port=rows+256*i+(c==10?40:42);
        *p++=port[1]; *p++=port[0];
      }
      break;
    case 16:
      for (unsigned i=0;i<n;i++) *p++=rows[256*i+3];
      break;
    case 18:
      for (unsigned i=0;i<n;i++) {
        const u8 *r=rows+256*i;
        p=gw_le(p,r[4]*256u+r[5],8);
      }
      break;
    case 19: gw_le(p,1,8); p=gw_repeat(p,8,n); break;
    case 22:
      for (unsigned i=0;i<n;i++) {
        const u8 *id=rows+256*i+48;
        p=gw_str(p,id,strnlen((const char *)id,64));
      }
      break;
    case 23:
      for (unsigned i=0;i<n;i++) p=gw_le(p,gw_revision(rows+256*i),8);
      break;
    case 24:
      for (unsigned i=0;i<n;i++)
        p=gw_drop(rows+256*i) ? gw_str(p,"drop",4) : gw_str(p,"egress",6);
      break;
    case 25:
      for (unsigned i=0;i<n;i++)
        p=gw_str(p,rows[256*i+1]?"lan":"wan",3);
      break;
    case 27:
      for (unsigned i=0;i<n;i++)
        p=gw_le(p,gw_out_ifindex(rows+256*i),4);
      break;
    default: return NULL;
    }
  }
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
typedef struct {
  const u8 *header[GW_COLUMNS], *cursor[GW_COLUMNS], *end[GW_COLUMNS];
  const u8 *part;
  size_t left;
  unsigned phase,total,done,take,shift,column;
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

// ClickHouse can split SELECT results anywhere between rows. Compare
// names, types, null maps and every value even across recv boundaries.
// Only the local WAL is indexed; the reply is never buffered in full.
static int
gw_native_feed(gw_compare *v,const u8 *buf,size_t len)
{
  while (len) {
    unsigned c=v->column;
    if (v->phase==GW_COLS) {
      if (v->done==v->total || *buf++!=GW_COLUMNS) return 0;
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
      if (!b || v->take>v->total-v->done) return 0;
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
      v->phase=GW_VALUES;
      unsigned width=gw_fields[c].width;
      v->part=v->cursor[c];
      if (width==9) {
        v->part+=v->done;
        v->left=v->take;
      } else {
        // gw_native_open already checked every length against the local
        // WAL. For the last (typically only) block its end is exact.
        const u8 *next=v->take==v->total-v->done ? v->end[c] :
                       gw_span(v->part,v->end[c],v->take,width);
        if (!next) return 0;
        v->left=next-v->part;
        v->cursor[c]=next;
      }
    } else if (v->phase==GW_VALUES && gw_fields[c].width==9) {
      v->phase=GW_UINT64;
      v->part=v->cursor[c]+v->total+8*v->done;
      v->left=8*v->take;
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
  gw_compare parsed;
  const gw_header *h;
  const u8 *data;
  size_t prefix,matched;
  int direct;
} gw_reply;

static int
gw_reply_open(gw_reply *r,const gw_header *h,const u8 *data,int live)
{
  r->h=h;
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
gw_reply_feed(gw_reply *r,const u8 *buf,size_t len)
{
  if (!r->direct) return gw_native_feed(&r->parsed,buf,len);
  if (r->matched<r->prefix) {
    size_t take=clib_min(len,r->prefix-r->matched);
    if (memcmp(r->data+r->matched,buf,take)) {
      // Only a different block length can change the layout. Feed the
      // already matched prefix (at most three bytes) to the split reader.
      r->direct=0;
      return gw_native_open(&r->parsed,r->h,r->data) &&
             gw_native_feed(&r->parsed,r->data,r->matched) &&
             gw_native_feed(&r->parsed,buf,len);
    }
    r->matched+=take;
    buf+=take;
    len-=take;
  }
  if (len>r->h->bytes-r->matched || memcmp(r->data+r->matched,buf,len)) return 0;
  r->matched+=len;
  return 1;
}

static int
gw_reply_complete(const gw_reply *r)
{
  return r->direct ? r->matched==r->h->bytes :
    r->parsed.done==r->parsed.total && r->parsed.phase==GW_COLS;
}
#endif
