#ifndef GFW_WAL_NATIVE_H
#define GFW_WAL_NATIVE_H
// Isolated Linux VPP qualification only. No collector socket, packet payload,
// credentials, configurable destinations or external network access.
#if !defined(GFW_NATIVE_LAB) || (!defined(GFW_TEST_IDENTITY) && !defined(GFW_VPP_JOURNAL)) || !defined(__linux__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "requires the little-endian Linux native qualification build"
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/sendfile.h>

#define GW_MAX_ROWS 65536u
#define GW_ROW_LIMIT 768u
#define GW_FILES 16u
#define GW_MAX_UPLOADERS 4u
// Only on the reserved 8 GiB lab volume. Even 128 uncompressed
// worst-case blocks leave more than 1 GiB for metadata and rounding.
#define GW_VOLUME_FILES 128u
_Static_assert(GW_VOLUME_FILES*(4096ull+1024ull+GW_MAX_ROWS*GW_ROW_LIMIT) < (7ull<<30),
               "WAL window exceeds volume budget");
#define GW_DIR "/var/lib/gfw-vpp-wal"
#define GW_DATA 4096u
#ifdef GFW_WAL_PACKET_V1
// Distinct journal signature prevents either build from replaying
// a segment into a table with a different physical representation.
#define GW_MAGIC 0x57414c32u
#define GW_DEST "gfw_vpp_packets_v1"
#else
#define GW_MAGIC 0x57414c31u
#define GW_DEST "gfw_traffic_v1"
#endif
#define GW_TABLE_ORDER 1u
#define GW_NATIVE_BLOCK 2u
#define GW_LZ4_BLOCK 4u
#define GW_ZSTD_BLOCK 8u
#define GW_SCHEMA_LIMIT 1024u
#define GW_SCRATCH (GW_MAX_ROWS*GW_ROW_LIMIT+GW_SCHEMA_LIMIT)

// One worker owns NAT and both receive queues in this dedicated topology.
// Its packet graph publishes to the normal bounded RAM lane. Only the disk
// thread and its optional encoder read those records. Only the disk thread
// publishes segments, in order. Uploaders only read published segments.
typedef struct {
  u32 magic, count, bytes, flags;
  u64 first, low_ms, high_ms;
  char run[33];
  u8 digest[32];
} gw_header;
// Latency is measured from publication in the RAM ring. Use monotonic
// timestamps, independently of the real-time event timestamp. Only the
// optional laboratory measurement modes allocate the extra arrays.
enum { GW_LAT_MAX=4096, GW_SHORT_ROWS=16384, GW_SHORT_MS=96, GW_MID_ROWS=24576, GW_MID_MS=128 };
typedef struct {
  u64 bins[GW_LAT_MAX+1], maximum_us, invalid;
} gw_latency;
// One immutable record per segment in the qualification window.
// Disk publishes through gw.written, then one uploader publishes through
// acknowledged. No per-packet timers or locks are added to the graph.
enum { GW_TRACE_LIMIT=65536, GW_TRACE_PAGE=128 };
typedef struct {
  u64 count,oldest,newest,start,encode,sync,publish,durable,taken,insert,verify,remove,acknowledged;
  // Common wall-clock boundaries for one successful upload, including a pair.
  u64 unlinked,fenced,unmapped,wire_closed,wal_unmapped,wal_closed;
  unsigned wire_capacity,wire_reused;
  u64 ram_ns; // Integral of rows waiting for durability, including batch formation.
} gw_trace;
typedef struct {
  gw_trace trace[GW_TRACE_LIMIT];
  u64 last_input,last_sync,last_ack[GW_MAX_UPLOADERS];
  gw_latency durable, confirmed[GW_MAX_UPLOADERS];
  u64 segment[GW_FILES][GW_MAX_ROWS];
  u64 *overflow[GW_VOLUME_FILES-GW_FILES];
  u64 stamp[];
} gw_clock;
typedef struct {
  u64 rows, invalid, tail, maximum_us;
  unsigned p50,p95,p99;
} gw_percentiles;

// Each distribution has one writer. Aggregate consecutive equal bins
// before publishing, so monitoring does not need a lock or a paused VPP.
static u64
gw_latency_add(gw_latency *lat,const u64 *at,unsigned n,u64 now)
{
  u64 peak=0,area=0;
  unsigned invalid=0,count=0,last=0;
  for (unsigned i=0;i<n;i++) {
    if (!at[i] || at[i]>now) { invalid++;continue; }
    u64 ns=now-at[i];
    if (__builtin_add_overflow(area,ns,&area)) invalid++;
    if (ns>peak) peak=ns;
    unsigned bin=clib_min(ns/1000000ull,GW_LAT_MAX);
    if (count && bin!=last) {
      __atomic_fetch_add(lat->bins+last,count,__ATOMIC_RELAXED);
      count=0;
    }
    last=bin;
    count++;
  }
  if (count) __atomic_fetch_add(lat->bins+last,count,__ATOMIC_RELAXED);
  if (invalid) __atomic_fetch_add(&lat->invalid,invalid,__ATOMIC_RELAXED);
  if (peak/1000>GFW_READ(lat->maximum_us)) GFW_WRITE(lat->maximum_us,peak/1000);
  return invalid ? 0 : area;
}

// Called after the writers have drained for a qualification result.
// Millisecond bins are lower bounds. The last bin includes the long tail.
static gw_percentiles
gw_latency_read(const gw_latency *lat,unsigned writers)
{
  gw_percentiles out={0};
  for (unsigned j=0;j<writers;j++) {
    for (unsigned i=0;i<=GW_LAT_MAX;i++) out.rows+=GFW_READ(lat[j].bins[i]);
    out.invalid+=GFW_READ(lat[j].invalid);
    out.tail+=GFW_READ(lat[j].bins[GW_LAT_MAX]);
    u64 peak=GFW_READ(lat[j].maximum_us);
    if (peak>out.maximum_us) out.maximum_us=peak;
  }
  u64 seen=0;
  for (unsigned i=0;i<=GW_LAT_MAX && seen<out.rows;i++) {
    if (seen*100<out.rows*50) out.p50=i;
    if (seen*100<out.rows*95) out.p95=i;
    if (seen*100<out.rows*99) out.p99=i;
    for (unsigned j=0;j<writers;j++) seen+=GFW_READ(lat[j].bins[i]);
  }
  return out;
}

static inline unsigned
gw_pressure(u64 idx,u64 even,u64 odd,unsigned *cooldown)
{
  // The smaller cursor is the oldest unconfirmed segment. If either
  // stream still owes the penultimate segment, increase the batch
  // size now. Keep it for another seven segments to avoid oscillation.
  if (idx>even+1 || idx>odd+1) *cooldown=8;
  if (!*cooldown) return 0;
  --*cooldown;
  return 1;
}

static inline unsigned
gw_wait_ms(u64 first,u64 now,u64 avail,unsigned limit,int pressure,int adaptive,int large)
{
  // Charge time spent waiting for a previous segment to the oldest
  // pending row. Do not start a new timeout on each visit or retry.
  unsigned goal=pressure ? (large ? GW_MAX_ROWS:32768u):(adaptive ? GW_MID_ROWS:GW_SHORT_ROWS);
  if (!first || now<first || avail>=clib_min(limit,goal)) return 0;
  u64 age=(now-first)/1000000ull, budget=pressure ? 160u:(adaptive ? GW_MID_MS:GW_SHORT_MS);
  if (age>=budget) return 0;
  return clib_min(budget-age,2u);
}

typedef struct {
  gfw_async_lane *lane;
  gw_clock *clock;
  unsigned bounded,adaptive,large,draining;
  u64 backoffs;
  int dir;
  unsigned native_format,grouping,pack,zstd;
  u64 packed,stored_bytes,allocated_bytes,grows,sync_retries;
  unsigned fence_error;
  u8 *scratch; // private to the primary encoder, never shared with the helper
  unsigned packed_hint; // bytes per row, owned by that same encoder
  u64 extended_groups,group_wait_ns;
  char run[33];
  unsigned quad;
  pthread_t http[GW_MAX_UPLOADERS];
  u64 *at;
  u64 lan, denied, inserted, calls, retries, recovered, written, next[GW_MAX_UPLOADERS];
  u64 flight, send_bytes, disk_errors;
  u64 exact_blocks,exact_rows,split_blocks,split_rows;
  u64 freeze_ns, insert_ns, verify_ns, encode_ns, sync_ns, row_bytes;
  // Per-segment phase totals. Each encoder charges its own work, so
  // intervals on the disk and helper threads may overlap.
  u64 columns_ns,codec_ns,digest_ns;
  u64 prefault_ns, prefault_bytes, prefault_fallback;
  size_t huge_bytes;
  unsigned volume,paired,overlap,retry_solo,join,adjacent,read_pair,reuse_wire,coalesce;
  u64 coalesce_tries,coalesce_hits,coalesce_ns;
  u64 joined,joined_rows,paired_reads,paired_read_rows;
  u64 hash_blocks,hash_rows,hash_cpu_ns,hash_wait_ns;
  u64 pairs,pair_rows,pair_wait_ns,pair_cpu_ns,disk_cpu_ns;
  unsigned pipeline;
  u64 pipeline_cpu_ns[2];
  unsigned order[GW_VOLUME_FILES], slot_rows[GW_VOLUME_FILES], peak_slot;
  u64 reuse_after[GW_VOLUME_FILES];
  char names[GW_VOLUME_FILES][64];
} gw_journal;
static gw_journal gw;
#ifdef GFW_VPP_JOURNAL
#include "gfw_wal_cpu.h"
#endif

static inline unsigned
gw_slots(void)
{
  return gw.volume ? GW_VOLUME_FILES : GW_FILES;
}

static inline unsigned
gw_uploaders(void)
{
  return gw.quad ? GW_MAX_UPLOADERS:2;
}

static inline u64
gw_last_ack(const gw_clock *c)
{
  u64 last=0;
  for (unsigned i=0;i<gw_uploaders();i++) {
    u64 t=GFW_READ(c->last_ack[i]);
    if (t>last) last=t;
  }
  return last;
}

// Stripe complete blocks (or whole aligned pairs), never individual rows.
// If the first half leaves alone, the same sender still owns the second.
static inline unsigned
gw_owner(u64 idx)
{
  return (idx >> gw.adjacent) & (gw_uploaders()-1);
}

static inline u64
gw_advance(u64 idx,unsigned count)
{
  if (!gw.adjacent) return idx+gw_uploaders()*count;
  if (!(idx&1) && count==1) return idx+1;
  return idx-(idx&1)+2*gw_uploaders();
}

// Single writer. A slot never changes owner. Each residue has its own
// stamp pool so a concurrent encode cannot claim its partner's slot.
// The order ring has the same owner after wrap as before wrap.
_Static_assert(!(GW_FILES%(2*GW_MAX_UPLOADERS)) && !(GW_VOLUME_FILES%(2*GW_MAX_UPLOADERS)),
               "WAL order must preserve uploader ownership");
static inline unsigned
gw_available_slot(u64 idx)
{
  unsigned stride=gw_uploaders()<<gw.adjacent, slots=gw_slots();
  u64 next=GFW_READ(gw.next[gw_owner(idx)]);
  if (idx>=next+slots) return slots;
  for (unsigned i=idx%stride;i<slots;i+=stride)
    if (gw.reuse_after[i]<=next) return i;
  return slots;
}

static inline gw_trace *
gw_trace_at(u64 idx)
{
  return gw.clock && idx<GW_TRACE_LIMIT ? gw.clock->trace+idx : NULL;
}
_Static_assert(sizeof(gw_header)+32<=GW_DATA,"WAL expected decoded digest");

// Optional for writing. Reading an existing compressed segment requires
// the codec even if the new run will write uncompressed blocks.
static int (*gw_zip)(const char *,char *,int,int);
static int (*gw_unzip)(const char *,char *,int,int);
static int
gw_codec(void)
{
  if (gw_zip && gw_unzip) return 1;
  void *lib=dlopen("liblz4.so.1",RTLD_NOW|RTLD_LOCAL);
  if (!lib) return 0;
  gw_zip=dlsym(lib,"LZ4_compress_default");
  gw_unzip=dlsym(lib,"LZ4_decompress_safe");
  if (gw_zip && gw_unzip) return 1;
  gw_zip=gw_unzip=NULL;
  dlclose(lib);
  return 0;
}

// Keep each segment independently decodable, including a mixed queue
// after a restart with different writer settings. Resolve both libraries
// before any worker starts. The one-shot functions own separate contexts.
static size_t (*gw_zpack)(void *,size_t,const void *,size_t,int);
static size_t (*gw_zunpack)(void *,size_t,const void *,size_t);
static int
gw_zstd_codec(void)
{
  if (gw_zpack && gw_zunpack) return 1;
  void *lib=dlopen("libzstd.so.1",RTLD_NOW|RTLD_LOCAL);
  if (!lib) return 0;
  gw_zpack=dlsym(lib,"ZSTD_compress");
  gw_zunpack=dlsym(lib,"ZSTD_decompress");
  if (gw_zpack && gw_zunpack) return 1;
  gw_zpack=NULL;
  gw_zunpack=NULL;
  dlclose(lib);
  return 0;
}

static inline int
gw_compress(const u8 *data,size_t bytes,u8 *out,size_t cap)
{
  if (!gw.zstd) return gw_zip((const char *)data,(char *)out,bytes,cap);
  // Errors are returned as large size_t values. Never truncate before
  // checking the destination bound. The existing raw fallback still
  // needs the entire output range allocated before copying.
  size_t n=gw_zpack(out,cap,data,bytes,1);
  return n<=cap ? (int)n:0;
}

// Keep the SHA-256 WAL format. Select the CPU-dispatched implementation
// once before replay. Older images without libcrypto still use VPP.
typedef unsigned char *(*gw_sha_fn)(const unsigned char *,size_t,unsigned char *);
static gw_sha_fn gw_sha;

// Keep the baseline plugin portable. The optional target-specific object
// is never called on a machine without the requisite instructions.
typedef void (*gw_tag_fn)(const u8 *,u8 *);
static gw_tag_fn gw_tag;
#ifdef __x86_64__
#include <cpuid.h>
extern void gfw_wal_tag_sha256(const u8 *,u8 *) __attribute__((weak,visibility("hidden")));
static int
gw_has_tag_cpu(void)
{
  unsigned a,b,c,d,need=bit_SSSE3|bit_SSE4_1|bit_SSE4_2;
  return __get_cpuid(1,&a,&b,&c,&d) && (c&need)==need &&
         __get_cpuid_count(7,0,&a,&b,&c,&d) && (b&bit_SHA);
}
#endif

static void
gw_init_hash(void)
{
  static const u8 sample[]="GFW WAL SHA256";
  u8 reference[32], out[32];
#ifdef __x86_64__
  if (!gw_tag && gfw_wal_tag_sha256 && gw_has_tag_cpu()) {
    u8 probe[16]={4,17,0,1,0,2,0,3,10,1,2,3,10,4,5,6};
    clib_sha256(probe,sizeof probe,reference);
    gfw_wal_tag_sha256(probe,out);
    if (!memcmp(out,reference,32)) gw_tag=gfw_wal_tag_sha256;
  }
#endif
  if (gw_sha) return;
  void *lib=dlopen("libcrypto.so.3",RTLD_NOW|RTLD_LOCAL);
  if (!lib) return;
  gw_sha_fn sha=(gw_sha_fn)dlsym(lib,"SHA256");
  clib_sha256((u8 *)sample,sizeof sample,reference);
  if (!sha || sha(sample,sizeof sample,out)!=out || memcmp(out,reference,32)) {
    dlclose(lib);
    return;
  }
  gw_sha=sha; // Keep the handle for the lifetime of the plugin.
}

static void
gw_hash(u8 *data,size_t bytes,u8 out[32])
{
  if (gw_sha && gw_sha(data,bytes,out)==out) return;
  clib_sha256(data,bytes,out);
}

static inline u64
gw_time_ns(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC,&ts)) return 0;
  return (u64)ts.tv_sec*1000000000+ts.tv_nsec;
}

static inline void
gw_sleep (unsigned ms)
{
  struct timespec delay = { .tv_sec=ms/1000, .tv_nsec=(ms%1000)*1000000 };
  nanosleep (&delay, NULL);
}

// A successful link/unlink cannot be retried as another publication or
// INSERT. Finish the same directory fence. A failed writeback (e.g. EIO)
// is ambiguous: stop consuming this journal, leave forwarding independent,
// and require a replay on restart. Never treat a later fsync as proof of
// an earlier failed writeback.
static int
gw_directory_fence(void)
{
  for (;;) {
    if (!fsync(gw.dir)) return 1;
    int err=errno;
    if (err==EINTR || err==EAGAIN) {
      __atomic_fetch_add(&gw.sync_retries,1,__ATOMIC_RELAXED);
      if (err==EAGAIN) gw_sleep(5);
      if (!gw.lane || !GFW_READ(gw.lane->stopping)) continue;
    }
    GFW_WRITE(gw.fence_error,(unsigned)err);
    __atomic_fetch_add(&gw.disk_errors,1,__ATOMIC_RELAXED);
    return 0;
  }
}

static u8 *
gw_str (u8 *p, const void *value, size_t n)
{
  if (n>=128) { *p++=128|(n&127); *p++=n>>7; }
  else *p++=n;
  if (n) clib_memcpy(p,value,n);
  return p+n;
}

static u8 *
gw_hex (u8 *p, const u8 *bytes, unsigned n)
{
  const char *table="0123456789abcdef";
  for (unsigned i=0;i<n;i++) {
    *p++=table[bytes[i]>>4]; *p++=table[bytes[i]&15];
  }
  return p;
}

static u8 *
gw_le (u8 *p, u64 value, unsigned n)
{
  clib_memcpy(p,&value,n);
  return p+n;
}

static u8 *
gw_ip (u8 *p, const u8 *address, int v4)
{
  // The disk thread typically sees the same two addresses for many
  // consecutive records. The cache key is the entire IPv4 address.
  if (v4) {
    typedef struct { uint32_t key; uint8_t n; char text[INET_ADDRSTRLEN]; } cached_ip;
    static _Thread_local cached_ip cache[64];
    uint32_t ip;
    clib_memcpy(&ip,address,4);
    cached_ip *c=cache+((ip*2654435761u)>>26);
    if (!c->n || c->key!=ip) {
      if (!inet_ntop(AF_INET,address,c->text,sizeof c->text)) return NULL;
      c->key=ip;
      c->n=(uint8_t)strlen(c->text);
    }
    return gw_str(p,c->text,c->n);
  }
  char s[INET6_ADDRSTRLEN];
  if (!inet_ntop(AF_INET6,address,s,sizeof s)) return NULL;
  return gw_str(p,s,strlen(s));
}

// Isolated IPv4 comparison only. Bytes 28..39 are outside the IPv4
// destination. Copy after state lookup, never interpret IPv6 bytes as proof.
// The revision is the active shadow profile generation at observation time.
#define GW_STAGES_V1 0xa1
static inline void
gw_stamp_stages(u8 *r,u64 revision,u8 l7,u8 ordinal,u8 udp_ips,u8 reason)
{
  if (r[2]!=4) return;
  clib_memcpy(r+28,&revision,8);
  r[36]=l7; r[37]=ordinal; r[38]=udp_ips; r[39]=reason;
  r[130]=GW_STAGES_V1;
}

static inline u64
gw_revision(const u8 *r)
{
  u64 revision=0;
#ifdef GFW_VPP_JOURNAL
  revision=journal_revision;
#endif
  if (r[130]==GW_STAGES_V1 && r[2]==4) clib_memcpy(&revision,r+28,8);
  return revision;
}

static inline int
gw_valid_row(const u8 *r)
{
  if (r[130] && (!gw_revision(r) || gw_revision(r)>INT64_MAX || !r[6] ||
                 r[36]>5 || r[37]>32 || r[38]>5 || r[38]==4 || r[39]>6)) return 0;
  return r[0]==7 && r[1]<=1 && (r[2]==4 || r[2]==6) && r[6]<=2 && r[128]<=5 && r[129]<=32;
}

static inline u8 *
gw_event_id(u8 *p,u64 seq,const char *run)
{
  char decimal[20];
  // Emit the existing unpadded event ID without printf or an ID copy.
  unsigned digits=0;
  do { decimal[19-digits++]=(char)('0'+seq%10);seq/=10; } while (seq);
  *p++=35+digits;
  clib_memcpy(p,run,32);p+=32;
  clib_memcpy(p,"-v-",3);p+=3;
  clib_memcpy(p,decimal+20-digits,digits);p+=digits;
  return p;
}

static inline u8 *
gw_flow_id(u8 *p,const u8 *r)
{
  static const char *actions[]={"","allow","log","drop","except","error"};
  u8 digest[32];
  unsigned action=r[128], ordinal=r[129];
  int stages=r[130]==GW_STAGES_V1;
  int identity=r[2]==4 && !memcmp(r+20,"GID1",4);
  // Compute the varint length before touching the destination. Even a
  // long IOC label can be written straight into the mapped segment.
  if (action || stages || identity || r[112]) {
    size_t app=strnlen((const char *)r+132,64), group=strnlen((const char *)r+196,60);
    if (app==64 || group==60) return NULL;
    size_t action_len=strlen(actions[action]);
    size_t len=6+app+group+(r[112]?32:0);
    if (action || stages || identity)
      len+=6+action_len+(action ? 1+(ordinal>=10):0)+(identity?17:stages)+(stages?13:0);
    if (len>=128) { *p++=128|(len&127); *p++=len>>7; }
    else *p++=(u8)len;
    u8 *f=p;
    *f++='|'; *f++='|';
    clib_memcpy(f,r+132,app); f+=app;
    *f++='|'; *f++='|';
    clib_memcpy(f,r+196,group); f+=group;
    *f++='|'; *f++='|';
    if (r[112]) {
      if (gw_tag) gw_tag(r+112,digest);
      else clib_sha256((u8 *)r+112,16,digest);
      f=gw_hex(f,digest,16);
    }
    if (action || stages || identity) {
      clib_memcpy(f,"|0|||",5); f+=5;
      clib_memcpy(f,actions[action],action_len); f+=action_len;
      *f++='|';
      if (action) {
        if (ordinal>=10) *f++='0'+ordinal/10;
        *f++='0'+ordinal%10;
      }
      if (identity || stages) *f++='|';
      if (identity) f=gw_hex(f,r+12,8);
      // f[13] stays reserved for the packet identity, even when empty.
      if (stages) {
        const u8 steps[]={1,r[6],r[36],r[37],r[38],r[39]};
        *f++='|';
        f=gw_hex(f,steps,sizeof steps);
      }
    }
    if (f!=p+len) return NULL;
    p=f;
  } else *p++=0;
  return p;
}

static inline int
gw_drop(const u8 *r)
{
  return r[6]==2 || r[128]==3 || r[128]==5;
}

static inline u32
gw_out_ifindex(const u8 *r)
{
  return (u32)r[44]<<24 | (u32)r[45]<<16 | (u32)r[46]<<8 | r[47];
}

// Same RowBinary field order and flow_id positions as traffic.appendRow.
static u8 *
gw_encode (u8 *p, const u8 *r, u64 seq, u64 at, const char *run)
{
  if (!gw_valid_row(r)) return NULL;
  int v4=r[2]==4;
  p=gw_event_id(p,seq,run);
  p=gw_str(p,"gfw-vpp-lab",11);
  p=gw_str(p,run,32);
  p=gw_str(p,"isolated",8);
  p=gw_le(p,at,8);
  p=gw_str(p,"vpp",3);
  if (!(p=gw_flow_id(p,r))) return NULL;
  p=gw_le(p,0,2);
  if (!(p=gw_ip(p,r+8,v4)) || !(p=gw_ip(p,r+24,v4))) return NULL;
  p=gw_le(p,r[40]*256u+r[41],2);
  p=gw_le(p,r[42]*256u+r[43],2);
  p=gw_le(p,0,6); // two empty reply addresses, two zero ports
  *p++=r[3]; *p++=0;
  *p++=0; p=gw_le(p,r[4]*256u+r[5],8);
  *p++=0; p=gw_le(p,1,8);
  *p++=1; *p++=1;
  p=gw_str(p,r+48,strnlen((const char *)r+48,64));
  p=gw_le(p,gw_revision(r),8);
  p=gw_drop(r) ? gw_str(p,"drop",4) : gw_str(p,"egress",6);
  p=gw_str(p,r[1]?"lan":"wan",3);
  p=gw_le(p,0,4);
  return gw_le(p,gw_out_ifindex(r),4);
}

#include "gfw_wal_columns.h"

static int
gw_send (int s, const char *p, size_t n, int more)
{
  while (n) {
    ssize_t k=send(s,p,n,MSG_NOSIGNAL | (more ? MSG_MORE : 0));
    if (k<0 && errno==EINTR) continue;
    if (k<=0) return 0;
    p+=k; n-=k;
  }
  return 1;
}

// HTTP/1.0, response delimited by close, local private ClickHouse only.
// INSERT must have an empty success body. SELECT must return the entire
// original payload in serial order. No aggregate substitutes for
// the byte comparison. A short or invalid reply never advances the WAL.
enum { GW_FAILED, GW_MATCH, GW_EMPTY, GW_MISMATCH };
enum { GW_READBACK, GW_INSERT, GW_COUNT, GW_REPLAY };
// A joint read requires one contiguous serial interval. Across equal
// timestamps the decimal event IDs must have the same width, or their
// lexical order can put serial 10 before 9. Fall back to numeric order.
static int
gw_in_table_order(const gw_header *a,const gw_header *b)
{
  if (!(a->flags&GW_TABLE_ORDER)) return 0;
  if (!b) return 1;
  if (!(b->flags&GW_TABLE_ORDER) || a->high_ms>b->low_ms) return 0;
  if (a->high_ms<b->low_ms || GW_WAL_LAYOUT==3) return 1;
  u64 k=b->first;
  while (k>=10 && !(k%10)) k/=10;
  return k!=1;
}

static int
gw_request(int file,const gw_header *h,const u8 *data,int operation,
           int next_file,const gw_header *next,const u8 *next_data)
{
  u64 start=gw_time_ns();
  char query[1536], head[512], buf[32768];
  int qlen, insert=operation==GW_INSERT, count_only=operation==GW_COUNT;
  int native=(h->flags&GW_NATIVE_BLOCK)!=0;
  if (GW_WAL_LAYOUT==3 && !native) return GW_FAILED;
  int joint=operation==GW_READBACK && next;
  if (next && ((!insert && !joint && operation!=GW_REPLAY) || !native || !(next->flags&GW_NATIVE_BLOCK) ||
               strcmp(h->run,next->run) || h->first+h->count>next->first)) return GW_FAILED;
  if (joint && (!next_data || h->first+h->count!=next->first)) return GW_FAILED;
  gw_reply check;
  int columns=native && !insert && !count_only;
  if (joint) {
    if (!gw_reply_pair(&check,h,data,next,next_data)) return GW_FAILED;
  } else if (columns && !gw_reply_open(&check,h,data,operation==GW_READBACK)) return GW_FAILED;
  const gw_header *last=joint ? next:h;
  // Recovery must also catch a serial already present with a different
  // timestamp. Bound live readback to this flight, never the replay scan.
  char time_range[112]="";
  if (operation==GW_READBACK)
    snprintf(time_range,sizeof time_range,"at_ms BETWEEN %llu AND %llu AND ",
      (unsigned long long)clib_min(h->low_ms,last->low_ms),
      (unsigned long long)(h->high_ms>last->high_ms ? h->high_ms:last->high_ms));
  if (count_only) {
    // A close-delimited response truncated immediately after HTTP 200 must
    // never turn a lost acknowledgement into a blind resubmission.
    qlen=snprintf(query,sizeof query,
#ifdef GFW_WAL_PACKET_V1
      "SELECT count() FROM " GW_DEST " PREWHERE boot='%.32s' AND seq "
#else
      "SELECT count() FROM " GW_DEST " PREWHERE "
      "startsWith(event_id,'%.32s-v-') AND toUInt64OrZero(substring(event_id,36)) "
#endif
      "BETWEEN %llu AND %llu FORMAT TabSeparated",
      h->run,
      (unsigned long long)h->first,(unsigned long long)(h->first+h->count-1));
    data=(const u8 *)"0\n";
  } else if (next && insert) {
    // One HTTP request, two immutable Native blocks. Keep both identities
    // in the token; the individual replay tokens remain disjoint.
    qlen=snprintf(query,sizeof query,
      "INSERT INTO " GW_DEST " SETTINGS async_insert=0,input_format_parallel_parsing=0,"
      "input_format_native_allow_types_conversion=1,min_insert_block_size_rows=131072,"
      "min_insert_block_size_bytes=134217728,insert_deduplication_token='%.32s-%llu-%llu' FORMAT Native\n",
      h->run,(unsigned long long)h->first,(unsigned long long)next->first);
  } else if (insert)
    qlen=snprintf(query,sizeof query,
      "INSERT INTO " GW_DEST " SETTINGS async_insert=0,input_format_parallel_parsing=0,"
      "%sinsert_deduplication_token='%.32s-%llu' FORMAT %s\n",
      native?"input_format_native_allow_types_conversion=1,":"",
      h->run,(unsigned long long)h->first,native?"Native":"RowBinary");
  else
#ifdef GFW_WAL_PACKET_V1
    qlen=snprintf(query,sizeof query,
      "SELECT * FROM " GW_DEST " PREWHERE %sboot='%.32s' AND seq BETWEEN %llu AND %llu "
      "ORDER BY %s FORMAT Native",
      time_range,h->run,(unsigned long long)h->first,
      (unsigned long long)(last->first+last->count-1),
      gw_in_table_order(h,joint ? next:NULL) ? "at_ms,boot,seq":"seq");
#else
    qlen=snprintf(query,sizeof query,
      "SELECT %s FROM gfw_traffic_v1 PREWHERE %sstartsWith(event_id,'%.32s-v-') "
      "AND toUInt64OrZero(substring(event_id,36)) BETWEEN %llu AND %llu "
      "ORDER BY %s FORMAT %s",
      native ? "* REPLACE (CAST(kind AS String) AS kind, CAST(action AS String) AS action, "
               "CAST(direction AS String) AS direction)" :
        "event_id,device,boot,namespace,at_ms,toString(kind),flow_id,zone,src,dst,sport,dport,"
        "reply_src,reply_dst,reply_sport,reply_dport,proto,toUInt8(nat),bytes,packets,reply_bytes,"
        "reply_packets,rule,revision,toString(action),toString(direction),in_ifindex,out_ifindex",
      time_range,h->run,(unsigned long long)h->first,
      (unsigned long long)(last->first+last->count-1),
      gw_in_table_order(h,joint ? next:NULL) ? "at_ms,event_id":"toUInt64OrZero(substring(event_id,36))",
      native?"Native":"RowBinary");
#endif
  if (qlen<=0 || qlen>=(int)sizeof query) return GW_FAILED;
  // A replay of the first member must not see a partially committed
  // group and send its sibling while the original request is running.
  // Never replace another query on a collision. Retry after it completes.
  char guard[160]="";
  if (next && !joint)
    snprintf(guard,sizeof guard,"&replace_running_query=0&query_id=gfw-%.32s-%llu-%llu",
             h->run,(unsigned long long)h->first,(unsigned long long)next->first);
  int n=snprintf(head,sizeof head,"POST /?wait_end_of_query=1&buffer_size=%u&max_threads=1%s%s HTTP/1.0\r\n"
    "Host: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
    "Content-Length: %u\r\n\r\n",GW_MAX_ROWS*GW_ROW_LIMIT,
    columns && operation==GW_READBACK ? "&max_block_size=65536&preferred_block_size_bytes=0":"",
    guard,qlen+(insert?h->bytes:0)+(next && insert?next->bytes:0));
  if (n<=0 || n>=(int)sizeof head) return GW_FAILED;
  int s=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  if (s<0) return GW_FAILED;
  int result=GW_FAILED;
  struct timeval tv={.tv_sec=8};
  struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(8123),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
  if (setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv) ||
      setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv) ||
      connect(s,(struct sockaddr *)&addr,sizeof addr) ||
      !gw_send(s,head,n,1) || !gw_send(s,query,qlen,insert)) goto done;
  for (int i=0;insert && i<1+(next!=NULL);i++) {
    off_t pos=GW_DATA;
    size_t remaining=i ? next->bytes:h->bytes;
    while (remaining) {
      ssize_t k=sendfile(s,i?next_file:file,&pos,remaining);
      if (k<0 && errno==EINTR) continue;
      if (k<=0) goto done;
      remaining-=k;
      __atomic_fetch_add(&gw.calls,1,__ATOMIC_RELAXED);
      __atomic_fetch_add(&gw.send_bytes,k,__ATOMIC_RELAXED);
    }
    __atomic_fetch_add(&gw.inserted,i?next->count:h->count,__ATOMIC_RELAXED);
  }
  size_t used=0, compared=0, expect=count_only ? 2 : h->bytes;
  int header=1;
  for (;;) {
    ssize_t got=recv(s,buf+used,sizeof buf-used-1,0);
    if (got<0 && errno==EINTR) continue;
    if (got<0) goto done;
    if (!got) {
      if (header) goto done;
      if (count_only) result=compared==2 ? GW_EMPTY : GW_FAILED;
      else if (columns) result=!compared ? GW_EMPTY :
        gw_reply_complete(&check) ? GW_MATCH : GW_MISMATCH;
      else result=insert ? GW_MATCH : compared==expect ? GW_MATCH : compared ? GW_MISMATCH : GW_EMPTY;
      break;
    }
    const char *body=buf;
    used+=got;
    if (header) {
      buf[used]=0;
      char *end=strstr(buf,"\r\n\r\n");
      if (!end) { if (used>=sizeof buf-1) goto done; continue; }
      *end=0;
      if ((strncmp(buf,"HTTP/1.0 200 ",13) && strncmp(buf,"HTTP/1.1 200 ",13)) ||
          strstr(buf,"Transfer-Encoding:") || strstr(buf,"Content-Encoding:") ||
          strstr(buf,"X-ClickHouse-Exception-Code:")) goto done;
      body=end+4;
      used-=body-buf;
      header=0;
    }
    if (used && (insert || (columns ? !gw_reply_feed(&check,(const u8 *)body,used)
                                    : used>expect-compared || memcmp(body,data+compared,used)))) {
      result=GW_MISMATCH;
      break;
    }
    compared+=used; used=0;
  }
done:
  close(s);
  if (columns && operation==GW_READBACK && result==GW_MATCH) {
    unsigned rows=h->count+(joint ? next->count:0);
    __atomic_fetch_add(check.direct?&gw.exact_blocks:&gw.split_blocks,1+joint,__ATOMIC_RELAXED);
    __atomic_fetch_add(check.direct?&gw.exact_rows:&gw.split_rows,rows,__ATOMIC_RELAXED);
    if (joint) {
      __atomic_fetch_add(&gw.paired_reads,1,__ATOMIC_RELAXED);
      __atomic_fetch_add(&gw.paired_read_rows,rows,__ATOMIC_RELAXED);
    }
  }
  __atomic_fetch_add(insert?&gw.insert_ns:&gw.verify_ns,gw_time_ns()-start,__ATOMIC_RELAXED);
  return result;
}

static int
gw_http(int file,const gw_header *h,const u8 *data,int operation)
{
  return gw_request(file,h,data,operation,-1,NULL,NULL);
}

static int
gw_run_valid (const char *id)
{
  return id[32]==0 && strspn(id,"0123456789abcdef")==32;
}

// Learn from a published block only. Leave space for variation between
// batches but never reserve an entire raw block on a compressed workload.
static inline unsigned
gw_packed_hint(size_t stored, unsigned count)
{
  size_t avg=(stored+count-1)/count;
  return clib_min(192u,clib_max(24u,avg+(avg+3)/4));
}

// A WAL file contains one immutable flight. The hash includes the metadata
// (with digest zeroed) and all the encoded bytes. Only linkat publishes it.
typedef struct {
  int fd;
  size_t encoded,stored,allocated;
  unsigned grew,compressed,hint;
} gw_file;

// A single-block batch can lend its immutable Native buffer to the idle
// encoder. Join before any resize, fallback, unmap or scratch reuse.
typedef struct {
  u8 *data;
  size_t bytes;
  u8 value[32];
} gw_digest_job;
static void gw_digest_start(gw_digest_job *d);
static void gw_digest_wait(void);

static int
gw_prepare(gw_file *file,const u8 *rows,const u64 *times,unsigned count,u64 first,
           unsigned hint,u8 *scratch,gw_trace *trace,int overlap)
{
  file->fd=-1;
  if (GFW_READ(gw.fence_error)) return 0;
  if (GW_WAL_LAYOUT==3 && !gw.native_format) return 0;
  if (!count || count>GW_MAX_ROWS || !first || first>UINT64_MAX-count) return 0;
  // Reserve virtual address space for the worst case, disk space for
  // the typical row. Grow the allocation before referencing any page
  // beyond it. This keeps ENOSPC on the I/O thread instead of a SIGBUS.
  size_t overhead=gw.native_format ? GW_SCHEMA_LIMIT : 0;
  size_t len=GW_DATA+count*GW_ROW_LIMIT+overhead;
  size_t prefault=GW_DATA+overhead+clib_min(count*GW_ROW_LIMIT,count*288u+GW_ROW_LIMIT);
  int pack=gw.pack && gw.native_format && count>=128;
  size_t minimum=GW_DATA+overhead+count*24u;
  if (pack) prefault=hint ? GW_DATA+overhead+count*hint : minimum;
  size_t allocated=gw.native_format && !pack ? len : prefault;
  // An incomplete file never appears in the replay directory.
  int f=openat(gw.dir,".",O_RDWR|O_TMPFILE|O_CLOEXEC,0600);
  if (f<0) return 0;
  int ok=0;
  size_t encoded=0,stored=0;
  int compressed=0, grew=0;
  int alloc_error=posix_fallocate(f,0,allocated);
  if (alloc_error) {
    // A previous large batch must not prevent a smaller one from fitting.
    if (!pack || allocated<=minimum || (alloc_error!=ENOSPC && alloc_error!=EDQUOT) ||
        posix_fallocate(f,0,minimum)) goto done;
    prefault=allocated=minimum;
  }
  u8 *base=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_SHARED,f,0);
  if (base==MAP_FAILED) goto done;
  // Only pre-fault space already reserved on disk. Never touch the
  // unallocated tail of the worst-case mapping. Include this time in
  // freeze_ns, separately from the cost of serialising each row.
#ifdef MADV_POPULATE_WRITE
  if (prefault >= (256u << 10)) {
    u64 t=gw_time_ns();
    if (!madvise(base,prefault,MADV_POPULATE_WRITE))
      __atomic_fetch_add(&gw.prefault_bytes,prefault,__ATOMIC_RELAXED);
    else if (errno==EINVAL || errno==ENOSYS || errno==EOPNOTSUPP)
      __atomic_fetch_add(&gw.prefault_fallback,1,__ATOMIC_RELAXED);
    else goto unmap;
    __atomic_fetch_add(&gw.prefault_ns,gw_time_ns()-t,__ATOMIC_RELAXED);
  }
#endif
  gw_header *h=(gw_header *)base;
  h->magic=GW_MAGIC; h->count=count; h->first=first;
  // The table is sorted by (at_ms,event_id). Unpadded decimal serials
  // preserve lexical order for equal widths. Use the numeric sort for
  // old segments, digit boundaries or a wall-clock step backwards.
  h->flags=GW_TABLE_ORDER;
  for (u64 k=10;GW_WAL_LAYOUT!=3 && k<=first+count-1;) {
    if (k>first) { h->flags=0; break; }
    if (k>UINT64_MAX/10) break;
    k*=10;
  }
  h->low_ms=h->high_ms=times[0];
  clib_memcpy(h->run,gw.run,33);
  u8 *p=base+GW_DATA;
  u64 encoding=gw_time_ns(),columns_end=0,codec_end=0,wait_ns=0;
  if (trace) trace->encode=encoding;
  for (unsigned i=0;i<count;i++) {
    if (!gw.native_format && (size_t)(p-base)+GW_ROW_LIMIT>allocated) {
      size_t extra=clib_min(len-allocated,1ul<<20);
      if (!extra || posix_fallocate(f,allocated,extra)) goto unmap;
      allocated+=extra;
    }
    if (!times[i]) goto unmap;
    if (i && times[i]<times[i-1]) h->flags=0;
    if (times[i]<h->low_ms) h->low_ms=times[i];
    if (times[i]>h->high_ms) h->high_ms=times[i];
    if (gw.native_format) continue;
    u8 *next=gw_encode(p,rows+i*256,first+i,times[i],gw.run);
    if (!next || next-p>GW_ROW_LIMIT) goto unmap;
    p=next;
  }
  if (gw.native_format) {
    h->flags|=GW_NATIVE_BLOCK;
    if (pack) {
      // Encode once into anonymous RAM. Only the compact representation
      // dirties pages of the persistent file. Never compress in place.
      size_t bound=len-GW_DATA;
      u8 *plain=scratch;
      if (!plain) plain=mmap(NULL,bound,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
      if (plain==MAP_FAILED) goto unmap;
      u8 *end=gw_native_write(plain,rows,times,count,first,gw.run);
      if (!end || end<=plain || (size_t)(end-plain)>bound) {
        if (!scratch) munmap(plain,bound);
        goto unmap;
      }
      encoded=end-plain;
      columns_end=gw_time_ns();
      // Give the codec only the reserved output range. On heterogeneous traffic
      // grow the backing file before retrying or copying the raw block.
      size_t cap=clib_min(encoded-1,allocated-GW_DATA);
      gw_digest_job d={.data=plain,.bytes=encoded};
      if (overlap) gw_digest_start(&d);
      int size=gw_compress(plain,encoded,p,cap);
      if (overlap) {
        u64 wait=gw_time_ns();
        gw_digest_wait();
        wait_ns=gw_time_ns()-wait;
        __atomic_fetch_add(&gw.hash_wait_ns,wait_ns,__ATOMIC_RELAXED);
        __atomic_fetch_add(&gw.hash_blocks,1,__ATOMIC_RELAXED);
        __atomic_fetch_add(&gw.hash_rows,count,__ATOMIC_RELAXED);
      }
      if ((size<=0 || (size_t)size>cap) && allocated<GW_DATA+encoded) {
        size_t extra=GW_DATA+encoded-allocated;
        if (posix_fallocate(f,allocated,extra)) {
          if (!scratch) munmap(plain,bound);
          goto unmap;
        }
        allocated+=extra;
        grew=1;
        cap=encoded-1;
        size=gw_compress(plain,encoded,p,cap);
      }
      codec_end=gw_time_ns();
      if (size>0 && (size_t)size<=cap) {
        compressed=1;
        h->flags|=gw.zstd ? GW_ZSTD_BLOCK : GW_LZ4_BLOCK;
        // The WAL digest also covers this independent end-to-end digest.
        if (overlap) clib_memcpy(base+sizeof *h,d.value,32);
        else gw_hash(plain,encoded,base+sizeof *h);
        p+=size;
      } else {
        clib_memcpy(p,plain,encoded);
        p+=encoded;
      }
      if (!scratch) munmap(plain,bound);
    } else {
      p=gw_native_write(p,rows,times,count,first,gw.run);
      if (!p || (size_t)(p-base)>allocated) goto unmap;
    }
  }
  if (!pack) columns_end=codec_end=gw_time_ns();
  stored=p-base-GW_DATA;
  if (!encoded) encoded=stored;
  h->bytes=encoded;
  u8 hash[32];
  gw_hash(base,p-base,hash);
  clib_memcpy(h->digest,hash,32);
  u64 syncing=gw_time_ns();
  if (trace) trace->sync=syncing;
  __atomic_fetch_add(&gw.encode_ns,syncing-encoding,__ATOMIC_RELAXED);
  __atomic_fetch_add(&gw.columns_ns,columns_end-encoding,__ATOMIC_RELAXED);
  __atomic_fetch_add(&gw.codec_ns,codec_end-columns_end-wait_ns,__ATOMIC_RELAXED);
  __atomic_fetch_add(&gw.digest_ns,syncing-codec_end+wait_ns,__ATOMIC_RELAXED);
  // Finalize the size before flushing so data and truncation can share
  // one commit. No mapped bytes are accessed past this point. Keep both
  // barriers: on a stacked filesystem the shared VMA and file descriptor
  // may take different paths. Publication still needs a directory fsync.
  ok=!ftruncate(f,p-base) && !msync(base,p-base,MS_SYNC) && !fdatasync(f);
  u64 synced=gw_time_ns();
  if (trace) trace->publish=synced;
  __atomic_fetch_add(&gw.sync_ns,synced-syncing,__ATOMIC_RELAXED);
unmap:
  munmap(base,len);
done:
  if (!ok) { close(f);return 0; }
  *file=(gw_file){.fd=f,.encoded=encoded,.stored=stored,.allocated=allocated,
                  .grew=grew,.compressed=compressed,.hint=pack?gw_packed_hint(stored,count):0};
  return 1;
}

// A prepared file has no directory entry. Never link the second file if
// publishing its predecessor failed, even when both data syncs succeeded.
static int
gw_publish(gw_file *file,char *name)
{
  char path[64];
  snprintf(path,sizeof path,"/proc/self/fd/%d",file->fd);
  int ok=!GFW_READ(gw.fence_error) &&
         !linkat(AT_FDCWD,path,gw.dir,name,AT_SYMLINK_FOLLOW) && gw_directory_fence();
  close(file->fd);
  file->fd=-1;
  if (ok) {
    __atomic_fetch_add(&gw.row_bytes,file->encoded,__ATOMIC_RELAXED);
    __atomic_fetch_add(&gw.stored_bytes,file->stored,__ATOMIC_RELAXED);
    __atomic_fetch_add(&gw.allocated_bytes,file->allocated,__ATOMIC_RELAXED);
    if (file->hint) gw.packed_hint=file->hint;
    if (file->grew) __atomic_fetch_add(&gw.grows,1,__ATOMIC_RELAXED);
    if (file->compressed) __atomic_fetch_add(&gw.packed,1,__ATOMIC_RELAXED);
  }
  return ok;
}

static inline int
gw_freeze(const u8 *rows,const u64 *times,unsigned count,u64 first,char *name)
{
  gw_file file;
  snprintf(name,64,"%.32s-%020llu.wal",gw.run,(unsigned long long)first);
  return gw_prepare(&file,rows,times,count,first,gw.packed_hint,gw.scratch,gw_trace_at(GFW_READ(gw.written)),0) &&
         gw_publish(&file,name);
}

// Do not release space or advance the durable frontier on a short read,
// mismatch or ambiguous INSERT. Before replay, verify with the same SELECT.
// Private to one uploader. A slot is empty while its mapping is checked
// out. Never put it back until the synchronous INSERT and full readback
// succeeded. In particular a failed sendfile may still own those pages.
typedef struct {
  u8 *data;
  size_t capacity;
  int fd;
} gw_wire;

static void
gw_wire_drop(gw_wire *w)
{
  if (w->data) {
    munmap(w->data,w->capacity);
    close(w->fd);
    *w=(gw_wire){0};
  }
}

typedef struct {
  int fd,wire;
  size_t size;
  gw_header *h;
  const u8 *data;
  u8 *decoded;
  size_t capacity;
  unsigned reused;
} gw_block;

static void
gw_blocks_close(gw_block *b,unsigned n,gw_wire *cache,gw_trace *t)
{
  for (unsigned i=0;i<n;i++) {
    if (!b[i].decoded) continue;
    if (cache)
      cache[i]=(gw_wire){b[i].decoded,b[i].capacity,b[i].wire};
    else
      munmap(b[i].decoded,b[i].capacity);
  }
  if (t) t->unmapped=gw_time_ns();
  if (!cache)
    for (unsigned i=0;i<n;i++)
      if (b[i].wire!=b[i].fd) close(b[i].wire);
  if (t) t->wire_closed=gw_time_ns();
  for (unsigned i=0;i<n;i++) munmap(b[i].h,b[i].size);
  if (t) t->wal_unmapped=gw_time_ns();
  for (unsigned i=0;i<n;i++) close(b[i].fd);
  if (t) t->wal_closed=gw_time_ns();
}

static inline void
gw_block_close(gw_block *b)
{
  gw_blocks_close(b,1,NULL,NULL);
}

static int
gw_block_checkout(gw_block *b,const char *path,const char *name,gw_wire *cache)
{
  if (GFW_READ(gw.fence_error)) return 0;
  int f=openat(gw.dir,path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  if (f<0) return 0;
  struct stat st;
  if (fstat(f,&st) || !S_ISREG(st.st_mode) || st.st_size<=GW_DATA ||
      st.st_size>GW_DATA+GW_MAX_ROWS*GW_ROW_LIMIT+GW_SCHEMA_LIMIT) goto done;
  u8 *map=mmap(NULL,st.st_size,PROT_READ|PROT_WRITE,MAP_PRIVATE,f,0);
  if (map==MAP_FAILED) goto done;
  int wire=f;
  size_t capacity=0;
  unsigned reused=0;
  u8 *decoded=NULL;
  const u8 *data=map+GW_DATA;
  gw_header *h=(gw_header *)map;
  unsigned packed=h->flags&(GW_LZ4_BLOCK|GW_ZSTD_BLOCK);
  if (h->magic!=GW_MAGIC || (h->flags&~(GW_TABLE_ORDER|GW_NATIVE_BLOCK|GW_LZ4_BLOCK|GW_ZSTD_BLOCK)) ||
      packed==(GW_LZ4_BLOCK|GW_ZSTD_BLOCK) || !gw_run_valid(h->run) || h->count==0 || h->count>GW_MAX_ROWS ||
      h->bytes>h->count*GW_ROW_LIMIT+GW_SCHEMA_LIMIT ||
      (packed ? (!(h->flags&GW_NATIVE_BLOCK) || h->bytes<=st.st_size-GW_DATA) :
                h->bytes!=st.st_size-GW_DATA) || !h->first || h->first>UINT64_MAX-h->count ||
      !h->low_ms || h->high_ms<h->low_ms) goto unmap;
  char want[64];
  snprintf(want,sizeof want,"%.32s-%020llu.wal",h->run,(unsigned long long)h->first);
  if (strcmp(want,name)) goto unmap;
  u8 hash[32], expected[32];
  clib_memcpy(expected,h->digest,32);
  clib_memset(h->digest,0,32); // private header page only
  gw_hash(map,st.st_size,hash);
  if (memcmp(hash,expected,32)) goto unmap;
  if (packed) {
    // Decompress directly into the descriptor used by sendfile, without
    // rewriting the segment or trusting a partial or altered expansion.
    if (packed==GW_ZSTD_BLOCK ? !gw_zunpack : !gw_unzip) goto unmap;
    if (cache && cache->data && cache->capacity>=h->bytes) {
      capacity=cache->capacity;
      wire=cache->fd;
      decoded=cache->data;
      *cache=(gw_wire){0};
      reused=1;
    } else {
      capacity=h->bytes;
      if (cache) {
        gw_wire_drop(cache);
        // Grow in MiB steps, capped at one maximum Native block.
        capacity=clib_min((capacity+1048575u)&~(size_t)1048575u,(size_t)GW_SCRATCH);
      }
      wire=memfd_create("gfw-native",MFD_CLOEXEC);
      if (wire<0 || posix_fallocate(wire,0,GW_DATA+capacity)) goto unmap;
      decoded=mmap(NULL,capacity,PROT_READ|PROT_WRITE,MAP_SHARED,wire,GW_DATA);
      if (decoded==MAP_FAILED) goto unmap;
    }
    // Only the verified prefix is visible to sendfile and the comparator.
    if (packed==GW_ZSTD_BLOCK) {
      if (gw_zunpack(decoded,h->bytes,data,st.st_size-GW_DATA)!=h->bytes) goto unmap;
    } else if (gw_unzip((const char *)data,(char *)decoded,st.st_size-GW_DATA,h->bytes)!=(int)h->bytes)
      goto unmap;
    gw_hash(decoded,h->bytes,hash);
    if (memcmp(hash,map+sizeof *h,32)) goto unmap;
    data=decoded;
  }
  *b=(gw_block){.fd=f,.wire=wire,.size=st.st_size,.h=h,.data=data,.decoded=decoded,.capacity=capacity,.reused=reused};
  return 1;
unmap:
  if (decoded && decoded!=MAP_FAILED) munmap(decoded,capacity);
  if (wire>=0 && wire!=f) close(wire);
  munmap(map,st.st_size);
done:
  close(f);
  return 0;
}

static inline int
gw_block_open(gw_block *b,const char *path,const char *name)
{
  return gw_block_checkout(b,path,name,NULL);
}

// A lost HTTP response does not imply an absent block. Check every
// column without a timestamp filter, and separately confirm emptiness.
static int
gw_presence(gw_block *b,const gw_header *next)
{
  int answer=gw_request(b->wire,b->h,b->data,GW_REPLAY,-1,next,NULL);
  if (answer==GW_EMPTY) answer=gw_http(b->wire,b->h,NULL,GW_COUNT);
  return answer;
}

enum { GW_NAME_LEN=57, GW_JOIN_LEN=2*GW_NAME_LEN+1 };
typedef struct {
  const char *name[2];
  gw_trace *trace[2];
  gw_wire *cache;
  unsigned rows[2];
  int bound;
} gw_transfer;

// Before an INSERT may reach ClickHouse, atomically rename the first
// member to A.wal+B.wal. This is the durable retry identity. The two
// payloads are never rewritten. A failed fence stops the journal.
static int
gw_bind(const char *first,const char *path)
{
  if (GFW_READ(gw.fence_error) ||
      renameat2(gw.dir,first,gw.dir,path,RENAME_NOREPLACE)) return 0;
  return gw_directory_fence();
}

static int
gw_transfer_blocks(gw_transfer *x,int replay)
{
  unsigned k=x->name[1]?2:1,opened=0,missing=0;
  char joined[GW_JOIN_LEN+1];
  if ((k==1 && x->bound) ||
      (k==2 && snprintf(joined,sizeof joined,"%s+%s",x->name[0],x->name[1])!=GW_JOIN_LEN))
    return 0;
  gw_block b[2];
  gw_wire *cache=replay ? NULL:x->cache;
  gw_trace *timing=x->trace[0];
  int ok=0;
  unsigned total=0;
  for (unsigned i=0;i<k;i++) {
    if (!gw_block_checkout(&b[i],!i && x->bound ? joined:x->name[i],x->name[i],
                           cache ? cache+i:NULL)) goto out;
    opened++;
    x->rows[i]=b[i].h->count;
    total+=x->rows[i];
  }
  if (k==2) {
    if (!(b[0].h->flags & b[1].h->flags & GW_NATIVE_BLOCK) ||
        strcmp(b[0].h->run,b[1].h->run) || b[0].h->first+b[0].h->count>b[1].h->first)
      goto out;
    if (!x->bound) {
      if (!gw_bind(x->name[0],joined)) goto out;
      x->bound=1;
    }
  }
  __atomic_fetch_add(&gw.flight,total,__ATOMIC_RELAXED);
  for (unsigned i=0;i<k;i++) {
    int answer=replay ? gw_presence(&b[i],!i && k==2 ? b[1].h:NULL):GW_EMPTY;
    if (answer==GW_EMPTY) missing|=1u<<i;
    else if (answer!=GW_MATCH) goto finish;
  }
  if (missing) {
    u64 t=gw_time_ns();
    for (unsigned i=0;i<k;i++) if (x->trace[i]) x->trace[i]->insert=t;
    unsigned first=missing==2;
    if (gw_request(b[first].wire,b[first].h,b[first].data,GW_INSERT,
                   missing==3?b[1].wire:-1,missing==3?b[1].h:NULL,NULL)!=GW_MATCH)
      goto finish;
    t=gw_time_ns();
    for (unsigned i=0;i<k;i++) if (x->trace[i]) x->trace[i]->verify=t;
    // Never merge replay checks. Old WAL bindings can span a gap,
    // and after a lost response either member may already be present.
    if (gw.read_pair && !replay && missing==3) {
      if (gw_request(b[0].wire,b[0].h,b[0].data,GW_READBACK,-1,b[1].h,b[1].data)!=GW_MATCH)
        goto finish;
    } else {
      for (unsigned i=0;i<k;i++)
        if ((missing&(1u<<i)) && gw_http(b[i].wire,b[i].h,b[i].data,GW_READBACK)!=GW_MATCH)
          goto finish;
    }
  }
  ok=1;
finish:
  __atomic_fetch_sub(&gw.flight,total,__ATOMIC_RELAXED);
  if (!ok || GFW_READ(gw.fence_error)) { ok=0; goto out; }
  u64 now=gw_time_ns();
  for (unsigned i=0;i<k;i++) {
    gw_trace *trace=x->trace[i];
    if (!trace) continue;
    if (!trace->insert) trace->insert=now;
    if (trace->verify<trace->insert) trace->verify=now;
    trace->remove=now;
    trace->wire_capacity=b[i].capacity;
    trace->wire_reused=b[i].reused;
  }
  // Remove the binding first. A crash between unlinks leaves B as
  // an ordinary WAL that must be reconciled, never blindly resubmitted.
  if (unlinkat(gw.dir,x->bound?joined:x->name[0],0)) { ok=0; goto out; }
  if (k==2 && unlinkat(gw.dir,x->name[1],0)) {
    GFW_WRITE(gw.fence_error,(unsigned)errno);
    __atomic_fetch_add(&gw.disk_errors,1,__ATOMIC_RELAXED);
    ok=0;
    goto out;
  }
  if (timing) timing->unlinked=gw_time_ns();
  ok=gw_directory_fence();
  if (timing) timing->fenced=gw_time_ns();
out:
  gw_blocks_close(b,opened,ok ? cache:NULL,ok ? timing:NULL);
  if (ok && k==2 && timing && x->trace[1]) {
    gw_trace *s=x->trace[1];
    s->unlinked=timing->unlinked;
    s->fenced=timing->fenced;
    s->unmapped=timing->unmapped;
    s->wire_closed=timing->wire_closed;
    s->wal_unmapped=timing->wal_unmapped;
    s->wal_closed=timing->wal_closed;
  }
  return ok;
}

static int
gw_deliver(const char *name,int replay)
{
  gw_transfer x={.name={name,NULL}};
  return gw_transfer_blocks(&x,replay)?x.rows[0]:0;
}

static void
gw_pin (unsigned cpu)
{
  // CPU 0 is reserved for management. Only used on the 8-vCPU isolated VM.
  unsigned long mask=1ul<<cpu;
  (void)syscall(SYS_sched_setaffinity,0,sizeof mask,&mask);
}

// Only combine already durable blocks. With the small-block policy cap
// the whole INSERT at the normal short-queue target. Each slot is stable
// until its own sender advances next[].
static unsigned
gw_upload_width(u64 idx,u64 ready)
{
  if (gw.adjacent) return !(idx&1) && idx+1<ready ? 2:1;
  if (!gw.join || idx+2>=ready) return 1;
  if (gw.join==1) return 2;
  unsigned a=gw.order[idx%gw_slots()],b=gw.order[(idx+2)%gw_slots()];
  return gw.slot_rows[a]+gw.slot_rows[b]<=GW_SHORT_ROWS ? 2:1;
}

// A high-rate producer can have the next block in RAM while the first
// segment is already durable. Only the uploader waits, never the producer
// or the disk writer. Age is measured from the first durable timestamp,
// including scheduler delays. Never start a new window on retry.
enum { GW_COALESCE_MS=120 };
static unsigned
gw_companion_budget(u64 idx,u64 ready,u64 depth,const gw_trace *first,u64 now)
{
  if ((idx&1) || ready!=idx+1 || depth<GW_SHORT_ROWS || !first ||
      first->count<GW_MAX_ROWS/2 || !first->durable || now<first->durable)
    return 0;
  u64 age=now-first->durable;
  if (age>=GW_COALESCE_MS*1000000ull) return 0;
  return (GW_COALESCE_MS*1000000ull-age)/1000000ull;
}

static u64
gw_wait_companion(gfw_async_lane *q,u64 idx,u64 ready)
{
  u64 start=gw_time_ns(),tail=GFW_READ(q->tail),head=GFW_READ(q->head);
  const gw_trace *first=gw_trace_at(idx);
  if (head<tail || !gw_companion_budget(idx,ready,head-tail,first,start)) return ready;
  for (unsigned j=0;j<GW_COALESCE_MS && !GFW_READ(q->stopping) && !GFW_READ(gw.fence_error);j++) {
    ready=GFW_READ(gw.written);
    unsigned ms=gw_companion_budget(idx,ready,head-tail,first,gw_time_ns());
    if (!ms) break;
    gw_sleep(clib_min(ms,2u));
  }
  ready=GFW_READ(gw.written);
  __atomic_fetch_add(&gw.coalesce_tries,1,__ATOMIC_RELAXED);
  if (ready>idx+1) __atomic_fetch_add(&gw.coalesce_hits,1,__ATOMIC_RELAXED);
  __atomic_fetch_add(&gw.coalesce_ns,gw_time_ns()-start,__ATOMIC_RELAXED);
  return ready;
}

static void *
gw_upload (void *arg)
{
  gfw_async_lane *q=gw.lane;
  unsigned stream=(uintptr_t)arg;
  sigset_t signals;
  sigemptyset(&signals); sigaddset(&signals,SIGPIPE);
  pthread_sigmask(SIG_BLOCK,&signals,NULL);
#ifdef GFW_VPP_JOURNAL
  if (!gw_cpu.n)
#endif
    gw_pin(7);
  char thread_name[]="gfw-insert-0";
  thread_name[sizeof(thread_name)-2]+=(char)stream;
  prctl(PR_SET_NAME,thread_name,0L,0L,0L);
  unsigned retry=0,count=0,slot[2]={0};
  gw_wire cache[2]={0};
  gw_transfer x={0};
  while (!GFW_READ(q->stopping) && !GFW_READ(gw.fence_error)) {
#ifdef GFW_VPP_JOURNAL
    if (gw_cpu.n) gw_repin(GW_CPU_INSERT+stream);
#endif
    u64 idx=GFW_READ(gw.next[stream]);
    if (!retry) {
      u64 ready=GFW_READ(gw.written);
      if (idx>=ready) { gw_sleep(5); continue; }
      // Only a new request can select its members. A retry retains
      // the original durable binding even if more blocks are ready.
      if (gw.coalesce) ready=gw_wait_companion(q,idx,ready);
      count=gw_upload_width(idx,ready);
      x=(gw_transfer){.cache=gw.reuse_wire ? cache:NULL};
      u64 taken=gw_time_ns();
      for (unsigned i=0;i<count;i++) {
        u64 member=idx+(gw.adjacent ? i:2*i);
        slot[i]=gw.order[member%gw_slots()];
        x.name[i]=gw.names[slot[i]];
        x.trace[i]=gw_trace_at(member);
        if (x.trace[i]) x.trace[i]->taken=taken;
      }
    }
    if (!gw_transfer_blocks(&x,retry!=0)) {
      __atomic_fetch_add(&gw.retries,1,__ATOMIC_RELAXED);
      if (retry<5) retry++;
      gw_sleep(50u<<retry);
      continue;
    }
    retry=0;
    u64 now=gw_time_ns(),n=x.rows[0]+x.rows[1];
    if (count==2) {
      __atomic_fetch_add(&gw.joined,1,__ATOMIC_RELAXED);
      __atomic_fetch_add(&gw.joined_rows,n,__ATOMIC_RELAXED);
    }
    if (gw.clock) {
      for (unsigned i=0;i<count;i++) {
        if (x.trace[i]) GFW_WRITE(x.trace[i]->acknowledged,now);
        u64 *stamps=slot[i]<GW_FILES ? gw.clock->segment[slot[i]] : gw.clock->overflow[slot[i]-GW_FILES];
        gw_latency_add(gw.clock->confirmed+stream,stamps,x.rows[i],now);
        if (slot[i]>=GW_FILES) {
          free(stamps);
          gw.clock->overflow[slot[i]-GW_FILES]=NULL;
        }
      }
      GFW_WRITE(gw.clock->last_ack[stream],now);
    }
    // Both files are gone, both timestamp sets consumed before recycling.
    GFW_WRITE(gw.next[stream],gw_advance(idx,count));
    __atomic_fetch_add(&q->acked,n,__ATOMIC_RELEASE);
  }
  for (unsigned i=0;i<2;i++) gw_wire_drop(cache+i);
  return NULL;
}

// Optional lab profile. Hold a growing batch beyond the normal window
// only under sustained input. Never delay a full batch or a ring boundary.
// The clock limits intentional sleep, not wake-up latency under contention.
static inline unsigned
gw_group_pause(u64 elapsed,u64 avail,unsigned target,int growing)
{
  if (avail>=target) return 0;
  if (elapsed>=160000000ull && (!growing || avail<8192)) return 0;
  if (elapsed>=320000000ull) return 0;
  return clib_min((320000000ull-elapsed)/1000000ull, avail<8192 ? 5u:10u);
}

// The optional helper owns one anonymous file and scratch buffer. Only
// the coordinator owns the ring frontier, directory, slots and timestamps.
typedef struct {
  u64 idx,tail;
  unsigned off,n,slot,hint;
  u64 *spill;
  gw_file file;
} gw_job;

static struct {
  pthread_mutex_t lock;
  pthread_cond_t cv;
  pthread_t thread;
  gw_job *job;
  gw_digest_job *digest;
  int stop,ready;
} gw_helper={.lock=PTHREAD_MUTEX_INITIALIZER,.cv=PTHREAD_COND_INITIALIZER};

// Only gw_disk dispatches work. A pair always takes precedence over a
// digest. The same lock publishes the input and the completed digest.
static void
gw_digest_start(gw_digest_job *d)
{
  pthread_mutex_lock(&gw_helper.lock);
  gw_helper.digest=d;
  pthread_cond_signal(&gw_helper.cv);
  pthread_mutex_unlock(&gw_helper.lock);
}

static void
gw_digest_wait(void)
{
  pthread_mutex_lock(&gw_helper.lock);
  while (gw_helper.digest) pthread_cond_wait(&gw_helper.cv,&gw_helper.lock);
  pthread_mutex_unlock(&gw_helper.lock);
}

static u64
gw_thread_ns(void)
{
  struct timespec ts;
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)) return 0;
  return (u64)ts.tv_sec*1000000000+ts.tv_nsec;
}

static void
gw_encode_job(gfw_async_lane *q,gw_job *j,u8 *scratch,int overlap)
{
  gw_prepare(&j->file,q->data+256*j->off,gw.at+j->off,j->n,j->tail+1,
             j->hint,scratch,gw_trace_at(j->idx),overlap);
}

static void *
gw_second(void *arg)
{
  (void)arg;
  prctl(PR_SET_NAME,"gfw-wal-pair",0L,0L,0L);
  unsigned long mask=1ul<<3;
  int pinned=!syscall(SYS_sched_setaffinity,0,sizeof mask,&mask);
  void *scratch=mmap(NULL,GW_SCRATCH,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  pthread_mutex_lock(&gw_helper.lock);
  gw_helper.ready=pinned && scratch!=MAP_FAILED ? 1 : -1;
  pthread_cond_signal(&gw_helper.cv);
  while (gw_helper.ready==1 && !gw_helper.stop) {
    while (!gw_helper.job && !gw_helper.digest && !gw_helper.stop)
      pthread_cond_wait(&gw_helper.cv,&gw_helper.lock);
    if (gw_helper.stop) break;
    gw_job *j=gw_helper.job;
    gw_digest_job *d=gw_helper.digest;
    pthread_mutex_unlock(&gw_helper.lock);
    u64 t=gw_thread_ns();
    if (d) {
      gw_hash(d->data,d->bytes,d->value);
      __atomic_fetch_add(&gw.hash_cpu_ns,gw_thread_ns()-t,__ATOMIC_RELAXED);
    } else {
      gw_encode_job(gw.lane,j,scratch,0);
      __atomic_fetch_add(&gw.pair_cpu_ns,gw_thread_ns()-t,__ATOMIC_RELAXED);
    }
    pthread_mutex_lock(&gw_helper.lock);
    gw_helper.job=NULL;
    gw_helper.digest=NULL;
    pthread_cond_signal(&gw_helper.cv);
  }
  pthread_mutex_unlock(&gw_helper.lock);
  if (scratch!=MAP_FAILED) munmap(scratch,GW_SCRATCH);
  return NULL;
}

static int
gw_pair_start(void)
{
  gw_helper.stop=gw_helper.ready=0;
  gw_helper.digest=NULL;
  gw_helper.job=NULL;
  if (pthread_create(&gw_helper.thread,NULL,gw_second,NULL)) return 0;
  pthread_mutex_lock(&gw_helper.lock);
  while (!gw_helper.ready) pthread_cond_wait(&gw_helper.cv,&gw_helper.lock);
  int ok=gw_helper.ready==1;
  pthread_mutex_unlock(&gw_helper.lock);
  if (!ok) pthread_join(gw_helper.thread,NULL);
  return ok;
}

static void
gw_pair_stop(void)
{
  pthread_mutex_lock(&gw_helper.lock);
  gw_helper.stop=1;
  pthread_cond_signal(&gw_helper.cv);
  pthread_mutex_unlock(&gw_helper.lock);
  pthread_join(gw_helper.thread,NULL);
}

static int
gw_commit_job(gfw_async_lane *q,gw_job *j,u64 start)
{
  unsigned n=j->n,slot=j->slot,off=j->off;
  u64 idx=j->idx;
  if (j->file.fd<0) return 0;
  snprintf(gw.names[slot],64,"%.32s-%020llu.wal",gw.run,(unsigned long long)(j->tail+1));
  if (!gw_publish(&j->file,gw.names[slot])) return 0;
  u64 durable=gw_time_ns();
  gw.reuse_after[slot]=idx+1;
  gw.slot_rows[slot]=n;
  gw.order[idx%gw_slots()]=slot;
  if (slot+1>GFW_READ(gw.peak_slot)) GFW_WRITE(gw.peak_slot,slot+1);
  // Sum work intervals, including both intervals of a pair. This is
  // intentionally not wall time, which is measured by the timeline.
  __atomic_fetch_add(&gw.freeze_ns,durable-start,__ATOMIC_RELAXED);
  if (gw.clock) {
    // Copy before releasing the ring. A slow or retrying HTTP lane must
    // not read stamps from the next generation of packets.
    if (j->spill) gw.clock->overflow[slot-GW_FILES]=j->spill;
    u64 *saved=j->spill ? j->spill : gw.clock->segment[slot];
    j->spill=NULL;
    clib_memcpy(saved,gw.clock->stamp+off,n*sizeof(*saved));
    gw_trace *trace=gw_trace_at(idx);
    if (trace) {
      trace->count=n; trace->oldest=saved[0]; trace->newest=saved[n-1];
      trace->start=start; trace->durable=durable;
    }
    GFW_WRITE(gw.clock->last_input,saved[n-1]);
    GFW_WRITE(gw.clock->last_sync,durable);
    // The latency scan reads the private copy only. Recycle the RAM
    // range before scanning, but keep the uploader behind gw.written.
    if (gw.pipeline) GFW_WRITE(q->tail,j->tail+n);
    u64 area=gw_latency_add(&gw.clock->durable,saved,n,durable);
    if (trace) trace->ram_ns=area;
  }
  if (!gw.pipeline) GFW_WRITE(q->tail,j->tail+n);
  GFW_WRITE(q->batches,idx+1);
  GFW_WRITE(gw.written,idx+1);
  return 1;
}

// Do not wait for a second block. Both ranges must already be published
// by VPP and have distinct available slots.
static int
gw_batch(gfw_async_lane *q,u64 idx,u64 tail,u64 avail,unsigned slot,unsigned n)
{
  unsigned mask=q->capacity-1;
  gw_job a={.idx=idx,.tail=tail,.off=tail&mask,.n=n,.slot=slot,.hint=gw.packed_hint};
  gw_job b={.idx=idx+1,.tail=tail+n,.off=(tail+n)&mask,.hint=a.hint};
  if (gw.paired && !gw.retry_solo && avail>=n+GW_SHORT_ROWS && (b.slot=gw_available_slot(idx+1))<gw_slots())
    b.n=clib_min(avail-n,clib_min(GW_MAX_ROWS,q->capacity-b.off));
  if (gw.clock && slot>=GW_FILES && !(a.spill=malloc(n*sizeof(u64)))) return 0;
  if (b.n && b.slot>=GW_FILES && !(b.spill=malloc(b.n*sizeof(u64)))) {
    free(a.spill);
    gw.retry_solo=1;
    return 0;
  }
  u64 start=gw_time_ns(),cpu=gw_thread_ns();
  if (b.n) {
    pthread_mutex_lock(&gw_helper.lock);
    gw_helper.job=&b;
    pthread_cond_signal(&gw_helper.cv);
    pthread_mutex_unlock(&gw_helper.lock);
  }
  gw_encode_job(q,&a,gw.scratch,gw.overlap && !b.n);
  int ok=gw_commit_job(q,&a,start);
  free(a.spill);
  if (b.n) {
    u64 wait=gw_time_ns();
    pthread_mutex_lock(&gw_helper.lock);
    while (gw_helper.job) pthread_cond_wait(&gw_helper.cv,&gw_helper.lock);
    pthread_mutex_unlock(&gw_helper.lock);
    __atomic_fetch_add(&gw.pair_wait_ns,gw_time_ns()-wait,__ATOMIC_RELAXED);
    if (ok) ok=gw_commit_job(q,&b,start);
    else if (b.file.fd>=0) close(b.file.fd);
    free(b.spill);
    if (ok) {
      __atomic_fetch_add(&gw.pairs,1,__ATOMIC_RELAXED);
      __atomic_fetch_add(&gw.pair_rows,b.n,__ATOMIC_RELAXED);
    }
  }
  // Two temporary files can exhaust space even if one still fits. Give
  // the oldest unpublished block exclusive use of that space on retry.
  gw.retry_solo=!ok;
  __atomic_fetch_add(&gw.disk_cpu_ns,gw_thread_ns()-cpu,__ATOMIC_RELAXED);
  return ok;
}

// Up to four anonymous segments can be encoded and synced on two CPUs.
// Only the coordinator links files and advances the ring. Discard every
// still anonymous segment on error, retaining the entire input range.
enum { GW_IDLE, GW_ENCODE, GW_DONE };
typedef struct {
  pthread_t thread;
  int ready,state;
  gw_job job;
  u64 start;
} gw_encoder;

static struct {
  pthread_mutex_t lock;
  pthread_cond_t cv;
  unsigned stop,active;
  gw_encoder lane[4];
} gw_pipe={.lock=PTHREAD_MUTEX_INITIALIZER,.cv=PTHREAD_COND_INITIALIZER};

static void *
gw_pipe_encode(void *arg)
{
  gw_encoder *w=arg;
  unsigned id=(w-gw_pipe.lane)&1;
  unsigned long mask=1ul<<(id?3:6);
  int pinned;
#ifdef GFW_VPP_JOURNAL
  if (gw_cpu.n) pinned=gw_repin(GW_EVEN+id);
  else
#endif
    pinned=!syscall(SYS_sched_setaffinity,0,sizeof mask,&mask);
  prctl(PR_SET_NAME,id?"gfw-wal-odd":"gfw-wal-even",0L,0L,0L);
  void *scratch=mmap(NULL,GW_SCRATCH,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  pthread_mutex_lock(&gw_pipe.lock);
  w->ready=pinned && scratch!=MAP_FAILED ? 1:-1;
  pthread_cond_broadcast(&gw_pipe.cv);
  while (w->ready==1 && !gw_pipe.stop) {
    while (w->state!=GW_ENCODE && !gw_pipe.stop)
      pthread_cond_wait(&gw_pipe.cv,&gw_pipe.lock);
    if (gw_pipe.stop) break;
    pthread_mutex_unlock(&gw_pipe.lock);
    u64 cpu=gw_thread_ns();
#ifdef GFW_VPP_JOURNAL
    if (gw_cpu.n) gw_repin(GW_EVEN+id);
#endif
    gw_encode_job(gw.lane,&w->job,scratch,0);
    __atomic_fetch_add(gw.pipeline_cpu_ns+id,gw_thread_ns()-cpu,__ATOMIC_RELAXED);
    pthread_mutex_lock(&gw_pipe.lock);
    w->state=GW_DONE;
    pthread_cond_broadcast(&gw_pipe.cv);
  }
  pthread_mutex_unlock(&gw_pipe.lock);
  if (scratch!=MAP_FAILED) munmap(scratch,GW_SCRATCH);
  return NULL;
}

static void
gw_pipe_stop(void)
{
  pthread_mutex_lock(&gw_pipe.lock);
  gw_pipe.stop=1;
  pthread_cond_broadcast(&gw_pipe.cv);
  pthread_mutex_unlock(&gw_pipe.lock);
  while (gw_pipe.active) pthread_join(gw_pipe.lane[--gw_pipe.active].thread,NULL);
}

static int
gw_pipe_start(void)
{
  gw_pipe.stop=0;
  for (unsigned i=0;i<gw.pipeline;i++) {
    gw_encoder *w=gw_pipe.lane+i;
    w->state=GW_IDLE;
    w->ready=0;
    if (pthread_create(&w->thread,NULL,gw_pipe_encode,w)) { gw_pipe_stop();return 0; }
    gw_pipe.active++;
    pthread_mutex_lock(&gw_pipe.lock);
    while (!w->ready) pthread_cond_wait(&gw_pipe.cv,&gw_pipe.lock);
    int ok=w->ready==1;
    pthread_mutex_unlock(&gw_pipe.lock);
    if (!ok) { gw_pipe_stop();return 0; }
  }
  return 1;
}

// Called with the lock held. On failure reclaim all speculative resources
// before retrying the oldest unpublished range with exclusive disk space.
static void
gw_pipe_discard(void)
{
  for (unsigned i=0;i<gw.pipeline;i++) {
    gw_encoder *w=gw_pipe.lane+i;
    while (w->state==GW_ENCODE) pthread_cond_wait(&gw_pipe.cv,&gw_pipe.lock);
    if (w->state==GW_DONE) {
      if (w->job.file.fd>=0) close(w->job.file.fd);
      free(w->job.spill);
      w->state=GW_IDLE;
    }
  }
}

static void
gw_pipe_run(gfw_async_lane *q)
{
  u64 next=GFW_READ(gw.written),tail=GFW_READ(q->tail);
  unsigned pending=0;
  pthread_mutex_lock(&gw_pipe.lock);
  while (!GFW_READ(q->stopping) && !GFW_READ(gw.fence_error)) {
#ifdef GFW_VPP_JOURNAL
    if (gw_cpu.n) {
      gw_sample(gw_time_ns(),GFW_READ(q->head),GFW_READ(q->acked));
      gw_repin(GW_DISK);
    }
#endif
    gw_encoder *front=gw_pipe.lane+(next-pending)%gw.pipeline;
    int failed=0;
    if (pending && front->state==GW_DONE) {
      // The other encoder can finish while this directory sync waits.
      pthread_mutex_unlock(&gw_pipe.lock);
      u64 cpu=gw_thread_ns();
      int ok=gw_commit_job(q,&front->job,front->start);
      __atomic_fetch_add(&gw.disk_cpu_ns,gw_thread_ns()-cpu,__ATOMIC_RELAXED);
      pthread_mutex_lock(&gw_pipe.lock);
      if (ok) {
        front->state=GW_IDLE;
        pending--;
        gw.retry_solo=0;
        continue;
      }
      failed=1;
    }
    int gathering=0;
    if (!failed && pending<gw.pipeline && !(pending && gw.retry_solo)) {
      u64 avail=GFW_READ(q->head)-tail;
      unsigned off=tail&(q->capacity-1);
      unsigned limit=clib_min(GW_MAX_ROWS,q->capacity-off);
      unsigned slot=gw_available_slot(next);
      // The first block starts promptly. Then prefer full blocks, retaining
      // the original maximum age for a partial batch and the wrap boundary.
      if (avail && slot<gw_slots() &&
          (GFW_READ(gw.draining) || !gw_wait_ms(gw.clock->stamp[off],gw_time_ns(),avail,limit,next!=0,0,1))) {
        gw_encoder *w=gw_pipe.lane+next%gw.pipeline;
        unsigned n=clib_min(avail,limit);
        u64 *spill=slot>=GW_FILES ? malloc(n*sizeof(u64)):NULL;
        if (slot<GW_FILES || spill) {
          w->job=(gw_job){.idx=next,.tail=tail,.off=off,.n=n,.slot=slot,
                          .hint=gw.packed_hint,.spill=spill,.file={.fd=-1}};
          if (next) __atomic_fetch_add(&gw.backoffs,1,__ATOMIC_RELAXED);
          w->start=gw_time_ns();
          w->state=GW_ENCODE;
          next++;
          pending++;
          tail+=n;
          pthread_cond_broadcast(&gw_pipe.cv);
          continue;
        }
        failed=1;
      } else gathering=avail && slot<gw_slots();
    }
    if (failed) {
      gw_pipe_discard();
      pending=0;
      next=GFW_READ(gw.written);
      tail=GFW_READ(q->tail);
      gw.retry_solo=1;
      __atomic_fetch_add(&gw.disk_errors,1,__ATOMIC_RELAXED);
      pthread_mutex_unlock(&gw_pipe.lock);
      gw_sleep(100);
      pthread_mutex_lock(&gw_pipe.lock);
      continue;
    }
    // A worker wakes the coordinator immediately. Producers never take
    // this lock or issue a syscall. Poll only to discover new arrivals.
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC,&until);
    u64 t=gathering ? gw_time_ns():0;
    until.tv_nsec+=pending==gw.pipeline ? 20000000:1000000;
    if (until.tv_nsec>=1000000000) { until.tv_nsec-=1000000000;until.tv_sec++; }
    pthread_cond_clockwait(&gw_pipe.cv,&gw_pipe.lock,CLOCK_MONOTONIC,&until);
    if (gathering) __atomic_fetch_add(&gw.group_wait_ns,gw_time_ns()-t,__ATOMIC_RELAXED);
  }
  gw_pipe_discard();
  pthread_mutex_unlock(&gw_pipe.lock);
  gw_pipe_stop();
}

static void *
gw_disk (void *arg)
{
  gfw_async_lane *q=arg;
#ifdef GFW_VPP_JOURNAL
  if (!gw_cpu.n)
#endif
    gw_pin(6);
  unsigned cooldown=0;
  prctl(PR_SET_NAME,"gfw-wal",0L,0L,0L);
  if (gw.pipeline) { gw_pipe_run(q);return NULL; }
  if (gw.pack) {
    // Reuse already faulted anonymous pages across batches. Do not retain
    // a file mapping or any pointer to the ring after publishing its tail.
    void *p=mmap(NULL,GW_SCRATCH,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (p!=MAP_FAILED) gw.scratch=p;
  }
  while (!GFW_READ(q->stopping) && !GFW_READ(gw.fence_error)) {
    u64 tail=GFW_READ(q->tail), avail=GFW_READ(q->head)-tail;
    u64 idx=GFW_READ(gw.written);
    if (!avail) { gw_sleep(5); continue; }
    unsigned slot=gw_available_slot(idx);
    if (slot==gw_slots()) { gw_sleep(5); continue; }
    // A block cannot straddle the ring. Bound the partial-block delay even
    // when the final packet is the only one in the queue.
    unsigned off=tail&(q->capacity-1);
    unsigned limit=clib_min(GW_MAX_ROWS,q->capacity-off);
    unsigned target=clib_min(limit,32768u);
    if (gw.bounded) {
      u64 begin=gw_time_ns(), first=gw.clock->stamp[off];
      // Never wait once a boundary is reached or the oldest row is due.
      u64 even=GFW_READ(gw.next[0]), odd=GFW_READ(gw.next[1]);
      // Keep the pressure test tied to the oldest outstanding segment,
      // including a slow third or fourth uploader.
      if (gw.quad) {
        u64 a=GFW_READ(gw.next[2]),b=GFW_READ(gw.next[3]);
        even=clib_min(even,a); odd=clib_min(odd,b);
      }
      int pressure=(gw.adaptive || gw.large) ? gw_pressure(idx,even,odd,&cooldown) :
                   (idx>even+2 && idx>odd+2);
      if (pressure) __atomic_fetch_add(&gw.backoffs,1,__ATOMIC_RELAXED);
      for (unsigned j=0;j<80 && !GFW_READ(q->stopping);j++) {
        unsigned delay=gw_wait_ms(first,gw_time_ns(),avail,limit,pressure,gw.adaptive,gw.large);
        if (!delay) break;
        gw_sleep(delay);
        avail=GFW_READ(q->head)-tail;
      }
      __atomic_fetch_add(&gw.group_wait_ns,gw_time_ns()-begin,__ATOMIC_RELAXED);
    } else if (gw.grouping && avail<target) {
      u64 begin=gw_time_ns(),last=avail;
      int growing=0,extended=0;
      for (unsigned j=0;j<64;j++) {
        u64 elapsed=gw_time_ns()-begin;
        unsigned delay=gw_group_pause(elapsed,avail,target,growing);
        if (!delay || GFW_READ(q->stopping)) break;
        extended|=elapsed>=160000000ull;
        gw_sleep(delay);
        avail=GFW_READ(q->head)-tail;
        growing=avail>last;
        last=avail;
      }
      __atomic_fetch_add(&gw.extended_groups,extended,__ATOMIC_RELAXED);
      __atomic_fetch_add(&gw.group_wait_ns,gw_time_ns()-begin,__ATOMIC_RELAXED);
    } else {
      for (unsigned j=0;avail<target && j<32;j++) {
        gw_sleep(5);
        avail=GFW_READ(q->head)-tail;
      }
    }
    unsigned n=clib_min(avail,limit);
    if (!gw_batch(q,idx,tail,avail,slot,n)) {
      __atomic_fetch_add(&gw.disk_errors,1,__ATOMIC_RELAXED);
      gw_sleep(100);
    }
  }
  if (gw.paired) gw_pair_stop();
  if (gw.scratch) { munmap(gw.scratch,GW_SCRATCH);gw.scratch=NULL; }
  return NULL;
}

static int
gw_recover_files (void)
{
  // Startup runs before the ports are enabled. Check a previous crash in
  // the INSERT/ACK window before generating any new event IDs.
  int d=openat(gw.dir,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
  if (d<0) return 0;
  DIR *files=fdopendir(d);
  if (!files) {close(d); return 0;}
  int ok=1;
  // Resolve bindings before scanning singletons. readdir may return the
  // second member first. Never send that member under a new token.
  for (int groups=1;groups>=0 && ok;groups--) {
    rewinddir(files);
    for (;;) {
      errno=0;
      struct dirent *entry=readdir(files);
      if (!entry) { if (errno) ok=0; break; }
      const char *name=entry->d_name;
      if (!strcmp(name,".") || !strcmp(name,"..")) continue;
      const char *plus=strchr(name,'+');
      if (groups) {
        if (!plus) continue;
        if (plus-name!=GW_NAME_LEN || strlen(name)!=GW_JOIN_LEN) {ok=0;break;}
        char a[GW_NAME_LEN+1];
        clib_memcpy(a,name,GW_NAME_LEN);
        a[GW_NAME_LEN]=0;
        gw_transfer x={.name={a,plus+1},.bound=1};
        if (!gw_transfer_blocks(&x,1)) {ok=0;break;}
        gw.recovered+=x.rows[0]+x.rows[1];
        rewinddir(files);
      } else {
        int n=plus ? 0:gw_deliver(name,1);
        if (!n) {ok=0;break;}
        gw.recovered+=n;
      }
    }
  }
  closedir(files);
  gw.flight=0;
  return ok;
}

// sendfile can generate SIGPIPE on a disconnect. Replay must never
// change signal handling on the VPP main thread.
static void *
gw_replay_thread (void *arg)
{
  sigset_t set;
  sigemptyset(&set); sigaddset(&set,SIGPIPE);
  if (!pthread_sigmask(SIG_BLOCK,&set,NULL))
    *(int *)arg=gw_recover_files();
  return NULL;
}

static int
gw_recover (void)
{
  int ok=0;
  pthread_t replay;
  if (pthread_create(&replay,NULL,gw_replay_thread,&ok)) return 0;
  return !pthread_join(replay,NULL) && ok;
}

// 4,194,304 fixed 256-byte slots. Timestamps and metadata are additional.
#define GW_GIB_ROWS (1u<<22)
_Static_assert(sizeof(size_t)>=8,"64-bit WAL host required");
static int
gw_start (unsigned workers,unsigned capacity,int huge)
{
  if (async_enabled || workers!=2 || !l7_enabled ||
      (capacity!=32768 && capacity!=524288 && !(capacity==GW_GIB_ROWS && huge))) return 0;
  gw_init_hash();
  clib_memset(&gw,0,sizeof gw);
#ifdef GFW_VPP_JOURNAL
  // Self-contained profile. No launcher-created flag files or test token.
  if (capacity<GW_GIB_ROWS || !huge || !gw_zstd_codec()) return 0;
  gw_codec(); // Also allow recovery of older LZ4 segments when available.
  gw.native_format=gw.pack=gw.zstd=gw.bounded=gw.large=gw.paired=1;
  gw.adjacent=gw.join=gw.quad=gw.read_pair=gw.reuse_wire=1;
  if (!gw_plan(getenv("GFW_JOURNAL_PLAN"))) return 0;
  if (gw_cpu.n && (gw_cpu.n<5 || gw_cpu.memory<=8192)) gw.quad=0;
  gw.pipeline=2;
  int measure=1;
#else
  gw.native_format=!access("/run/gfw-fast/native-format",F_OK);
  if (GW_WAL_LAYOUT==3 && !gw.native_format) return 0;
  gw.pack=gw.native_format && !access("/run/gfw-fast/pack-wal",F_OK);
  gw.zstd=!access("/run/gfw-fast/zstd-wal",F_OK);
  if (gw.zstd && !gw.pack) return 0;
  if (!gw_codec() && gw.pack && !gw.zstd) return 0;
  if (!gw_zstd_codec() && gw.zstd) return 0;
  gw.grouping=gw.native_format && capacity==524288 && !access("/run/gfw-fast/group-wal",F_OK);
  gw.bounded=!access("/run/gfw-fast/bounded-wal",F_OK);
  gw.adaptive=!access("/run/gfw-fast/adaptive-wal",F_OK);
  gw.large=!access("/run/gfw-fast/large-pressure-wal",F_OK);
  if ((gw.adaptive || gw.large) && !gw.bounded) return 0;
  if (gw.large && (!gw.native_format || !gw.pack || gw.adaptive || gw.grouping)) return 0;
  gw.volume=!access("/run/gfw-fast/volume-wal",F_OK);
  if (gw.volume && (!gw.native_format || capacity<524288)) return 0;
  gw.paired=!access("/run/gfw-fast/pair-wal",F_OK);
  gw.overlap=!access("/run/gfw-fast/overlap-wal",F_OK);
  if (gw.overlap && !gw.paired) return 0;
  if (!access("/run/gfw-fast/pipeline-wal",F_OK)) gw.pipeline=2;
  if (!access("/run/gfw-fast/pipeline4-wal",F_OK)) {
    if (gw.pipeline) return 0;
    gw.pipeline=4;
  }
  if (gw.pipeline && (GW_WAL_LAYOUT!=3 || !gw.paired || gw.overlap || !gw.large)) return 0;
  gw.join=!access("/run/gfw-fast/join-wal",F_OK);
  if (!access("/run/gfw-fast/join-small-wal",F_OK)) {
    if (gw.join) return 0;
    gw.join=2;
  }
  gw.adjacent=!access("/run/gfw-fast/join-adjacent-wal",F_OK);
  gw.read_pair=!access("/run/gfw-fast/read-pair-wal",F_OK);
  if (gw.read_pair && !gw.adjacent) return 0;
  gw.coalesce=!access("/run/gfw-fast/coalesce-wal",F_OK);
  if (gw.coalesce && (!gw.adjacent || !gw.large)) return 0;
  gw.quad=!access("/run/gfw-fast/quad-wal",F_OK);
  // In single-block mode the stride is four. Legacy interleaved
  // grouping uses a stride of two, so it remains a two-sender profile.
  if (gw.quad && ((!gw.adjacent && gw.join) || !gw.large)) return 0;
  // Outstanding jobs must have distinct slot residues even before
  // gw.reuse_after is advanced by the publishing thread.
  if (gw.pipeline>(gw_uploaders()<<gw.adjacent)) return 0;
  gw.reuse_wire=!access("/run/gfw-fast/reuse-wire-wal",F_OK);
  if (gw.reuse_wire && (!gw.bounded || !gw.pack)) return 0;
  if (gw.adjacent) {
    if (gw.join) return 0;
    gw.join=1;
  }
  if ((gw.paired || gw.join) && (!gw.bounded || !gw.pack)) return 0;
  int measure=!access("/run/gfw-fast/measure-wal",F_OK);
  if ((gw.bounded && !measure) || (measure && (!gw.native_format || gw.grouping || capacity<524288)))
    return 0;
#endif
#ifdef GFW_VPP_JOURNAL
  // A new stream MUST have a fresh token even if the previous WAL was
  // fully delivered. Outstanding segments carry their original token.
  u8 id[16];
  if (getrandom(id,sizeof id,0)!=sizeof id) return 0;
  gw_hex((u8 *)gw.run,id,sizeof id);
#else
  int run=open("/run/gfw-fast/wal-run",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  if (run<0) return 0;
  ssize_t n=read(run,gw.run,33);
  close(run);
  if (n!=32 || !gw_run_valid(gw.run)) return 0;
#endif
  gw.dir=open(GW_DIR,O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  struct stat st;
  if (gw.dir<0) return 0;
  if (fstat(gw.dir,&st) || st.st_uid!=geteuid() || (st.st_mode&077) ||
      flock(gw.dir,LOCK_EX|LOCK_NB) || !gw_recover()) goto fail;
  for (unsigned i=0;i<=workers;i++) {
    size_t bytes=sizeof(gfw_async_lane)+(i==2 ? capacity*256ul : 0);
    gfw_async_lane *q;
    if (i==2 && huge) {
      // The owner writes directly into this lane. Keep the parallel
      // timestamp array in the same fixed reservation, outside the rows.
      size_t page=2ul<<20;
      bytes=(bytes+63)&~63ul;
      size_t len=(bytes+capacity*sizeof *gw.at+page-1)&~(page-1);
      q=mmap(NULL,len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|
             MAP_HUGETLB|MAP_POPULATE|(21<<MAP_HUGE_SHIFT),-1,0);
      if (q==MAP_FAILED) goto fail;
      gw.huge_bytes=len;
      gw.at=(u64 *)((u8 *)q+bytes);
    } else q=calloc(1,bytes);
    if (!q) goto fail;
    q->worker=i; q->capacity=capacity;
    async_lanes[i]=q;
  }
  gw.lane=async_lanes[2];
  if (!huge) gw.at=calloc(capacity,sizeof *gw.at);
  if (!gw.at) goto fail;
  if (measure) {
    gw.clock=calloc(1,sizeof(gw_clock)+capacity*sizeof(u64));
    if (!gw.clock) { if (!huge) free(gw.at); goto fail; }
  }
  unsigned senders=gw_uploaders(),active=0;
  for (unsigned i=0;i<senders;i++) gw.next[i]=i<<gw.adjacent;
  while (active<senders && !pthread_create(&gw.http[active],NULL,gw_upload,(void *)(uintptr_t)active))
    active++;
  int helper=active==senders && gw.paired && (gw.pipeline?gw_pipe_start():gw_pair_start());
  if (active!=senders || (gw.paired && !helper) || pthread_create(&gw.lane->sender,NULL,gw_disk,gw.lane)) {
    if (helper) {
      if (gw.pipeline) gw_pipe_stop();
      else gw_pair_stop();
    }
    GFW_WRITE(gw.lane->stopping,1);
    while (active) pthread_join(gw.http[--active],NULL);
    free(gw.clock);gw.clock=NULL;
    if (!huge) free(gw.at);
    goto fail;
  }
  async_enabled=1;
  return 1;
fail:
  for (unsigned i=0;i<=workers;i++) {
    if (i==2 && gw.huge_bytes) munmap(async_lanes[i],gw.huge_bytes);
    else free(async_lanes[i]);
    async_lanes[i]=NULL;
  }
  close(gw.dir);
  return 0;
}
#endif
