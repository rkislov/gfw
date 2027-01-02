// Disposable Linux namespace, private ClickHouse only. Uses the same WAL
// implementation as the plugin; no injection points in the packet graph.
#define _GNU_SOURCE
#define GFW_NATIVE_LAB 1
#define GFW_TEST_IDENTITY 1
#include <assert.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vppinfra/crypto/sha2.h>

#define GFW_READ(x) __atomic_load_n(&(x),__ATOMIC_ACQUIRE)
#define GFW_WRITE(x,v) __atomic_store_n(&(x),(v),__ATOMIC_RELEASE)
typedef struct {
  u64 head, tail, acked, batches;
  unsigned worker, capacity, stopping;
  pthread_t sender;
  u8 data[];
} gfw_async_lane;
static gfw_async_lane *async_lanes[3];
static int async_enabled, l7_enabled=1;

// Hold just one durability fence in this test process. Always perform the
// underlying syscall, without changing the filesystem or the packet graph.
static unsigned delay_enabled,delay_entered,delay_release,fail_data_sync,fail_map_sync;
static int lab_msync(void *addr,size_t length,int flags) {
  assert(flags==MS_SYNC);
  if (fail_map_sync) { fail_map_sync=0;errno=EIO;return -1; }
  return msync(addr,length,flags);
}
static u64 fault_serial;
static unsigned fault_wait,fault_continue;
static int lab_fdatasync(int fd) {
  if (fault_serial) {
    u64 serial;
    assert(pread(fd,&serial,sizeof serial,16)==sizeof serial);
    if (serial==fault_serial) {
      unsigned attempt=__atomic_add_fetch(&fault_wait,1,__ATOMIC_RELEASE);
      while (GFW_READ(fault_continue)<attempt) usleep(1000);
      if (attempt==1) { errno=EIO;return -1; }
    }
  }
  if (GFW_READ(delay_enabled)) {
    GFW_WRITE(delay_enabled,0);
    GFW_WRITE(delay_entered,1);
    while (!GFW_READ(delay_release)) usleep(1000);
  }
  if (fail_data_sync) { fail_data_sync=0;errno=EIO;return -1; }
  return fdatasync(fd);
}
// Restrict directory faults and insufficient allocation to this process.
// Returning an error after the namespace change catches an unsafe retry.
static unsigned interrupt_fence,io_error,fail_growth,fail_hint;
static int lab_fsync(int fd) {
  if (interrupt_fence) {
    errno=interrupt_fence--==2 ? EINTR:EAGAIN;
    return -1;
  }
  if (io_error) { errno=EIO; return -1; }
  return fsync(fd);
}
static int lab_allocate(int fd,off_t pos,off_t len) {
  if (!pos && fail_hint) { int err=fail_hint; fail_hint=0; return err; }
  if (pos && fail_growth) { fail_growth=0; return ENOSPC; }
  return posix_fallocate(fd,pos,len);
}
// Hold both HTTP lanes inside this process only. Neither lane can issue
// its INSERT until the writer has filled all reusable segment slots.
// Terminate only the disposable writer, including the case where
// ClickHouse has sent its reply but the application never saw it.
enum { STOP_BEFORE=1, STOP_REPLY, STOP_REMOVE, STOP_READ };
static int crash,requests,lose_reply;
static ssize_t lab_recv(int fd,void *buf,size_t len,int flags) {
  ssize_t n=recv(fd,buf,len,flags);
  if (n>0 && lose_reply) { lose_reply=0; errno=ECONNRESET; return -1; }
  if (n>0 && (crash==STOP_REPLY || (crash==STOP_READ && requests==2))) kill(getpid(),SIGKILL);
  return n;
}
static int lab_unlinkat(int dir,const char *name,int flags) {
  int rc=unlinkat(dir,name,flags);
  if (!rc && crash==STOP_REMOVE && strchr(name,'+')) kill(getpid(),SIGKILL);
  return rc;
}
static unsigned hold_db,waiting_db;
static int lab_connect(int fd,const struct sockaddr *addr,socklen_t len) {
  if (crash==STOP_BEFORE) kill(getpid(),SIGKILL);
  if (crash==STOP_READ) requests++;
  if (GFW_READ(hold_db)) {
    __atomic_fetch_add(&waiting_db,1,__ATOMIC_RELEASE);
    while (GFW_READ(hold_db)) usleep(1000);
  }
  return connect(fd,addr,len);
}
#define recv lab_recv
#define unlinkat lab_unlinkat
#define connect lab_connect
#define posix_fallocate lab_allocate
#define fsync lab_fsync
#define msync lab_msync
#define fdatasync lab_fdatasync
#include "gfw_wal_native.h"
#undef fdatasync
#undef msync
#undef fsync
#undef posix_fallocate
#undef connect
#undef recv
#undef unlinkat

static void open_dir(void) {
  gw.dir=open(GW_DIR,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
  assert(gw.dir>=0 && !flock(gw.dir,LOCK_EX|LOCK_NB));
}

// The first two event IDs have already reached ClickHouse. Verify the
// publication and removal fences independently without another INSERT.
static void directory_faults(const u8 *rows,const u64 *at) {
  char name[64];
  u64 inserted=gw.inserted, retries=gw.sync_retries;
  fail_map_sync=1;
  assert(!gw_freeze(rows,at,2,1,name) && !fail_map_sync);
  assert(faccessat(gw.dir,name,F_OK,0)<0 && errno==ENOENT);
  fail_data_sync=1;
  assert(!gw_freeze(rows,at,2,1,name) && !fail_data_sync);
  assert(faccessat(gw.dir,name,F_OK,0)<0 && errno==ENOENT);
  assert(!gw.fence_error && gw.inserted==inserted);
  puts("WAL data errors msync=held fdatasync=held published=0");
  interrupt_fence=2;
  assert(gw_freeze(rows,at,2,1,name) && gw.sync_retries==retries+2);
  interrupt_fence=2;
  assert(gw_deliver(name,1)==2 && gw.sync_retries==retries+4);
  assert(!gw.fence_error && gw.inserted==inserted);
  for (int remove=0;remove<2;remove++) {
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
      io_error=!remove;
      assert(gw_freeze(rows,at,2,1,name)==remove);
      if (remove) {
        io_error=1;
        assert(!gw_deliver(name,1));
      }
      assert(gw.fence_error==EIO && gw.disk_errors==1 && gw.inserted==inserted);
      assert(!gw_freeze(rows,at,2,3,name));
      _exit(0);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
    u64 before=gw.recovered;
    assert(gw_recover() && gw.inserted==inserted);
    assert(gw.recovered==before+(remove?0:2));
  }
  puts("WAL directory interrupted=4 hard_errors_held=2 duplicate_insert=0");
}

// Restrict failure injection to this disposable process. The disk thread
// must not discard queued rows or acknowledge them on a failed open.
static void disk_stall(const u8 rows[512],u64 *times) {
  gfw_async_lane *q=calloc(1,sizeof *q+4*256);
  assert(q);
  q->capacity=4;
  q->head=2;
  unsigned previous=gw.native_format;
  gw.grouping=gw.native_format=1;
  memcpy(q->data,rows,512);
  assert(!gw_group_pause(0,77,77,1));
  assert(gw_group_pause(159000000,100,32768,0)==5);
  assert(!gw_group_pause(160000000,8191,32768,1));
  assert(!gw_group_pause(160000000,8192,32768,0));
  assert(gw_group_pause(160000000,8192,32768,1)==10);
  assert(gw_group_pause(318000000,8192,32768,1)==2);
  assert(!gw_group_pause(320000000,8192,32768,1));
  gw.at=times;
  int saved=gw.dir;
  gw.dir=-1;
  assert(!pthread_create(&q->sender,NULL,gw_disk,q));
  for (int i=0;i<1000 && GFW_READ(gw.disk_errors)<2;i++) gw_sleep(5);
  GFW_WRITE(q->stopping,1);
  assert(!pthread_join(q->sender,NULL));
  assert(gw.disk_errors>=2 && q->head==2 && !q->tail && !q->acked && !gw.written);
  gw.dir=saved;
  q->stopping=0;
  assert(!pthread_create(&q->sender,NULL,gw_disk,q));
  for (int i=0;i<1000 && GFW_READ(q->tail)!=2;i++) gw_sleep(5);
  GFW_WRITE(q->stopping,1);
  assert(!pthread_join(q->sender,NULL));
  assert(q->head==q->tail && gw.written==1 && q->acked==0);
  assert(gw_deliver(gw.names[0],1)==2 && gw.inserted==2);
  assert(gw.group_wait_ns>=160000000 && !gw.extended_groups);
  gw.native_format=previous;
  gw.grouping=0;
  free(q);gw.at=NULL;
  puts("WAL blocked disk retained=2 durable_after_resume=2 duplicate_insert=0");
}
static void verify_response(const gw_header *h,const u8 *wal,u8 *body,size_t n,int split)
{
  gw_reply r;
  for (int live=0;live<=1;live++) {
    assert(gw_reply_open(&r,h,wal,live));
    for (size_t i=0;i<n;i++) {
      assert(!gw_reply_complete(&r));
      assert(gw_reply_feed(&r,body+i,1));
    }
    assert(gw_reply_complete(&r) && r.direct==(live && !split));
    assert(!gw_reply_feed(&r,body,1));
    for (size_t i=0;i<n;i++) {
      body[i]^=1;
      assert(gw_reply_open(&r,h,wal,live));
      assert(!gw_reply_feed(&r,body,n) || !gw_reply_complete(&r));
      body[i]^=1;
    }
  }
}

// A different block size can share a prefix longer than one byte.
// Compare 257 rows to 129+128 with matching low varint bits and
// one-byte reads all the way through the changed length.
static void split_prefix(void)
{
  enum { N=257, A=129 };
  static u8 rows[256*N], wal[GW_SCHEMA_LIMIT+N*GW_ROW_LIMIT], wire[sizeof wal+GW_SCHEMA_LIMIT];
  u64 at[N];
  for (unsigned i=0;i<N;i++) {
    u8 *row=rows+256*i;
    row[0]=7;row[1]=i%2;row[2]=4;row[3]=17;row[6]=1;
    at[i]=1700000000000ull+i;
  }
  u8 *end=gw_native_write(wal,rows,at,N,1,gw.run);
  assert(end);
  gw_header h={.bytes=end-wal,.count=N};
  u8 *part=gw_native_write(wire,rows,at,A,1,gw.run);
  assert(part);
  end=gw_native_write(part,rows+256*A,at+A,N-A,A+1,gw.run);
  assert(end && !memcmp(wal,wire,2) && wal[2]!=wire[2]);
  for (size_t offset=0;offset<=3;offset++) {
    gw_reply r;
    assert(gw_reply_open(&r,&h,wal,1));
    assert(gw_reply_feed(&r,wire,offset));
    assert(gw_reply_feed(&r,wire+offset,end-wire-offset));
    assert(!r.direct && gw_reply_complete(&r));
    // The converse starts with the same two bytes but crosses the
    // file boundary in the middle of every column.
    gw_header first={.bytes=part-wire,.count=A},second={.bytes=end-part,.count=N-A};
    assert(gw_reply_pair(&r,&first,wire,&second,part));
    assert(gw_reply_feed(&r,wal,offset) && gw_reply_feed(&r,wal+offset,h.bytes-offset));
    assert(!r.direct && gw_reply_complete(&r));
    second.bytes--;
    assert(gw_reply_pair(&r,&first,wire,&second,part) && !gw_reply_feed(&r,wal,h.bytes));
  }
  gw_reply r;
  assert(gw_reply_open(&r,&h,wal,1) && gw_reply_feed(&r,wire,2));
  assert(gw_reply_feed(&r,wire+2,1) && !r.direct);
  assert(gw_reply_feed(&r,wire+3,part-wire-3) && !gw_reply_complete(&r));
  assert(!gw_reply_feed(&r,wire,part-wire)); // repeated first fragment
  h.bytes--;
  assert(!gw_reply_open(&r,&h,wal,0)); // recovery validates local values even on EOF
  assert(gw_reply_open(&r,&h,wal,1) && !gw_reply_feed(&r,wire,end-wire));
  h.bytes=2;
  assert(!gw_reply_open(&r,&h,wal,1));
}

// A SELECT may coalesce both WAL files, straddle their boundary, or
// leave the first intact but return only a prefix of the second.
static void pair_response(const u8 *input,const u64 *at)
{
  enum { N=5, A=2, SIZE=GW_SCHEMA_LIMIT+N*GW_ROW_LIMIT };
  u8 rows[256*N], wal[2][SIZE], wire[3*SIZE];
  u64 times[N];
  for (unsigned i=0;i<N;i++) {
    memcpy(rows+256*i,input+256*(i%2),256);
    times[i]=at[0]+i;
  }
  gw_header a={.count=A,.first=8,.flags=GW_TABLE_ORDER|GW_NATIVE_BLOCK},
            b={.count=N-A,.first=10,.flags=GW_TABLE_ORDER|GW_NATIVE_BLOCK};
  a.high_ms=b.low_ms=times[1];
  assert(!gw_in_table_order(&a,&b));
  b.low_ms++;
  assert(gw_in_table_order(&a,&b));
  b.low_ms-=2;
  assert(!gw_in_table_order(&a,&b));
  b.low_ms++;
  b.first=20;
  assert(gw_in_table_order(&a,&b));
  assert(gw_request(-1,&a,NULL,GW_READBACK,-1,&b,wal[1])==GW_FAILED); // serial gap
  b.first=10;
  u8 *end=gw_native_write(wal[0],rows,times,A,8,gw.run);
  assert(end); a.bytes=end-wal[0];
  end=gw_native_write(wal[1],rows+A*256,times+A,N-A,10,gw.run);
  assert(end); b.bytes=end-wal[1];
  const unsigned sizes[][3]={{2,3,0},{5,0,0},{1,3,1},{2,2,1},{3,1,1},{1,1,3}};
  for (unsigned layout=0;layout<sizeof sizes/sizeof *sizes;layout++) {
    unsigned used=0;
    end=wire;
    for (unsigned j=0;j<3 && sizes[layout][j];j++) {
      end=gw_native_write(end,rows+256*used,times+used,sizes[layout][j],8+used,gw.run);
      assert(end);
      used+=sizes[layout][j];
    }
    assert(used==N);
    gw_reply r;
    assert(gw_reply_pair(&r,&a,wal[0],&b,wal[1]));
    for (u8 *p=wire;p<end;p++) {
      assert(!gw_reply_complete(&r));
      assert(gw_reply_feed(&r,p,1));
    }
    assert(gw_reply_complete(&r) && r.direct==(layout==0));
    assert(!gw_reply_feed(&r,wire,end-wire));
    assert(gw_reply_pair(&r,&a,wal[0],&b,wal[1]));
    assert(gw_reply_feed(&r,wire,end-wire) && gw_reply_complete(&r));
    for (u8 *p=wire;p<end;p++) {
      *p^=1;
      assert(gw_reply_pair(&r,&a,wal[0],&b,wal[1]));
      assert(!gw_reply_feed(&r,wire,end-wire) || !gw_reply_complete(&r));
      *p^=1;
    }
  }
  puts("WAL Native pairs layouts=6 crossing=ok every_byte=held truncated=held duplicate=held gap=held");
}

// Both on-disk files at the production row limit of this test build.
static void pair_capacity(const u8 *input)
{
  enum { N=GW_MAX_ROWS, SIZE=GW_SCHEMA_LIMIT+N*GW_ROW_LIMIT };
  u8 *rows=malloc(2*N*256), *first=malloc(SIZE), *second=malloc(SIZE), *wire=malloc(SIZE);
  u64 *at=malloc(2*N*sizeof *at);
  assert(rows && first && second && wire && at);
  for (unsigned i=0;i<2*N;i++) {
    memcpy(rows+i*256,input+(i%2)*256,256);
    at[i]=1700000000000ull+i/256;
  }
  u8 *a=gw_native_write(first,rows,at,N,1,gw.run);
  u8 *b=gw_native_write(second,rows+N*256,at+N,N,1+N,gw.run);
  assert(a && b);
  gw_header left={.bytes=a-first,.count=N},right={.bytes=b-second,.count=N};
  gw_reply check;
  assert(gw_reply_pair(&check,&left,first,&right,second));
  unsigned cursor=0;
  const unsigned sizes[]={N-1,N,1};
  for (unsigned i=0;i<3;i++) {
    u8 *end=gw_native_write(wire,rows+cursor*256,at+cursor,sizes[i],cursor+1,gw.run);
    assert(end);
    for (u8 *p=wire;p<end;) {
      size_t take=clib_min((size_t)(end-p),32767u);
      assert(!gw_reply_complete(&check) && gw_reply_feed(&check,p,take));
      p+=take;
    }
    cursor+=sizes[i];
  }
  assert(cursor==2*N && !check.direct && gw_reply_complete(&check));
  assert(gw_reply_pair(&check,&left,first,&right,second));
  assert(gw_reply_feed(&check,first,left.bytes) && !gw_reply_complete(&check));
  assert(gw_reply_feed(&check,second,right.bytes) && check.direct && gw_reply_complete(&check));
  free(at);free(wire);free(second);free(first);free(rows);
  puts("WAL Native capacity=131072 direct=ok split=65535+65536+1");
}

static void tag_equivalence(void)
{
  u8 src[17],digest[32],reference[32];
  for (unsigned i=0;i<4096;i++) {
    for (unsigned j=1;j<=16;j++) src[j]=(i>>(j%5))+19*j;
    clib_sha256(src+1,16,reference);
    if (gw_tag) gw_tag(src+1,digest);
    else clib_sha256(src+1,16,digest);
    assert(!memcmp(reference,digest,32));
  }
  printf("WAL Native tag accelerated=%u digests=4096 equal=1\n",gw_tag!=NULL);
}

// Build two independent SELECT blocks, split the wire into single bytes
// and exercise both null-map and numeric portions of each Nullable field.
static void fragmented(const u8 *rows,const u64 *at) {
  u8 wal[GW_SCHEMA_LIMIT+2*GW_ROW_LIMIT], wire[2*(GW_SCHEMA_LIMIT+GW_ROW_LIMIT)];
  u8 *p=gw_native_write(wal,rows,at,2,9,gw.run);
  assert(p);
  gw_header h={.bytes=p-wal,.count=2};
  p=gw_native_write(wire,rows,at,1,9,gw.run);
  assert(p);
  size_t first=p-wire;
  p=gw_native_write(p,rows+256,at+1,1,10,gw.run);
  assert(p);
  u8 same[sizeof wal];
  memcpy(same,wal,h.bytes);
  verify_response(&h,wal,same,h.bytes,0);
  verify_response(&h,wal,wire,p-wire,1);
  split_prefix();
  pair_response(rows,at);
  pair_capacity(rows);
  puts("WAL Native direct and split mutations=held truncated=held duplicate=held shared_prefix=ok");
  gw_compare v;
  assert(gw_native_open(&v,&h,wal));
  for (size_t i=0;i<(size_t)(p-wire);i++) {
    assert(v.done<2 && gw_native_feed(&v,wire+i,1));
  }
  assert(v.done==2 && !v.phase && !gw_native_feed(&v,wire,1));
  assert(gw_native_open(&v,&h,wal) && !gw_native_feed(&v,wire+first,p-wire-first));
  for (u8 *b=wire;b<p;b++) {
    *b^=1;
    assert(gw_native_open(&v,&h,wal));
    assert(!gw_native_feed(&v,wire,p-wire) || v.done!=2);
    *b^=1;
  }
  h.bytes--;
  assert(!gw_native_open(&v,&h,wal));
  h.bytes++;
  u8 overlong[]={GW_COLUMNS,128,128,128,1};
  assert(gw_native_open(&v,&h,wal) && !gw_native_feed(&v,overlong,sizeof overlong));
  puts("Native wire one-byte fragments=ok split=ok every byte mutation=held");
}

// Independently encode each row as RowBinary and compare all 28
// columns, including nullable map positions. Exercise uneven lengths
// near powers of two and UInt64 decimal boundaries, with both families.
static void native_equivalence(void) {
  enum { N=1025 };
  static u8 rows[256*N], block[GW_SCHEMA_LIMIT+N*GW_ROW_LIMIT];
  u64 at[N];
  for (unsigned i=0;i<N;i++) {
    u8 *r=rows+256*i;
    r[0]=7; r[1]=i%2; r[2]=i%3?4:6; r[3]=i%5?17:6;
    r[4]=i%8; r[5]=i; r[6]=(i%7==0)?2:1;
    for (unsigned j=8;j<48;j++) r[j]=17*i+11*j;
    if (i%2) memcpy(r+20,"GID1",4);
    memset(r+48,'a'+i%26,i%65);
    r[112]=i%4;r[128]=i%6;r[129]=i%33;
    memset(r+132,'p',i%64);memset(r+196,'g',i%60);
    if (r[2]==4 && i%4<2)
      gw_stamp_stages(r,i%2 ? 217:INT64_MAX,0,0,r[6]==1 && r[3]==17,r[6]==2 ? 2:0);
    at[i]=1700000000000ull+i/16;
  }
  for (unsigned n=1;n<=N;n=n==1?3:(n-1)*2+1) {
    u64 first=UINT64_MAX-n;
    u8 *end=gw_native_write(block,rows,at,n,first,gw.run);
    assert(end && end<=block+sizeof block);
    gw_header h={.count=n,.bytes=end-block};
    gw_compare v;
    assert(gw_native_open(&v,&h,block));
    for (unsigned i=0;i<n;i++) {
      u8 single[GW_ROW_LIMIT];
      const u8 *p=single,*last=gw_encode(single,rows+256*i,first+i,at[i],gw.run);
      assert(last && last<=single+sizeof single);
      for (unsigned c=0;c<GW_COLUMNS;c++) {
        const u8 *value=v.cursor[c];
        unsigned width=gw_fields[c].width;
        if (width==9) {
          assert(p<last && *p==value[i]);
          const u8 *field=value+n+8*i;
          if (*p++) assert(!memcmp(field,"\0\0\0\0\0\0\0\0",8));
          else { assert(last-p>=8 && !memcmp(p,field,8));p+=8; }
        } else {
          const u8 *next=gw_span(value,v.end[c],1,width);
          assert(next && last-p>=next-value && !memcmp(p,value,next-value));
          p+=next-value;
          v.cursor[c]=next;
        }
      }
      assert(p==last);
    }
    for (unsigned c=0;c<GW_COLUMNS;c++)
      if (gw_fields[c].width!=9) assert(v.cursor[c]==v.end[c]);
  }
  rows[256*(N-1)+129]=33;
  assert(!gw_native_write(block,rows,at,N,1,gw.run));
  puts("WAL Native cross-check columns=28 ipv4=ok ipv6=ok uneven_batches=ok");
}

static void mixed(const u8 *input,u64 *times) {
  u8 rows[512];
  memcpy(rows,input,sizeof rows);
  char name[64];
  strcpy(gw.run,"abcdef0123456789abcdef0123456789");
  u64 sent=gw.inserted,recovered=gw.recovered;
  u64 reverse[2]={times[1],times[0]};
  rows[256+2]=6;
  rows[256+130]=0; // IPv6 destination occupies the full 16 bytes.
  memset(rows+256+28,0,12);
  rows[256+42]=1; rows[256+46]=4;
  rows[256+128]=3; rows[256+129]=10;
  fragmented(rows,reverse);
  pid_t child=fork();
  assert(child>=0);
  if (!child) {
    gw.native_format=1;
    assert(gw_freeze(rows,reverse,2,9,name));
    int f=openat(gw.dir,name,O_RDONLY);
    gw_header h;
    assert(f>=0 && read(f,&h,sizeof h)==sizeof h && h.flags==GW_NATIVE_BLOCK);
    assert(gw_http(f,&h,NULL,GW_INSERT)==GW_MATCH);
    close(f);
    assert(gw_freeze(rows,times,2,11,name));
    gw.native_format=0;
    assert(gw_freeze(rows,times,2,13,name));
    kill(getpid(),SIGKILL);
    _exit(1);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  assert(gw_recover() && gw.recovered==recovered+6 && gw.inserted==sent+4);
  // Re-read both directions across formats with the same IDs and values.
  assert(gw_freeze(rows,reverse,2,9,name) && gw_deliver(name,1)==2);
  gw.native_format=1;
  assert(gw_freeze(rows,times,2,13,name) && gw_deliver(name,1)==2);
  rows[6]=2;
  assert(gw_freeze(rows,times,2,11,name) && !gw_deliver(name,1));
  assert(!unlinkat(gw.dir,name,0) && gw.inserted==sent+4);
  rows[6]=1;
  rows[128]=6;
  assert(!gw_freeze(rows,times,2,15,name));
  rows[128]=0;
  puts("WAL mixed SIGKILL recovered=6 already_present=2 replay_insert=4 cross-format=ok mismatch=held");
}
static int no_savings(const char *src,char *out,int n,int cap) {
  memset(out,'!',cap);
  return 0;
}

static int bad_expansion(const char *src,char *out,int n,int cap) {
  memset(out,0,cap);
  return cap;
}

// Exercise compressed sender storage in its own run. Start with a pair,
// shrink within the same mappings, then force both allocations to grow.
// Lose a real synchronous reply while those reused pages are checked out.
static void wire_failure(const u8 *rows,const u64 *at) {
  pid_t pid=fork();
  assert(pid>=0);
  if (!pid) {
    strcpy(gw.run,"33333333333333333333333333333333");
    gw.pack=gw.read_pair=gw.adjacent=gw.join=1;
    gw_wire cache[2]={0};
    unsigned sizes[]={1024,513,8192,1024}, first=1;
    u64 sent=gw.inserted;
    for (unsigned j=0;j<4;j++) {
      unsigned n=sizes[j];
      char a[64],b[64];
      assert(gw_freeze(rows,at,n,first,a) && gw_freeze(rows,at,n,first+n,b));
      gw_trace trace[2]={0};
      gw_transfer x={.name={a,b},.trace={trace,trace+1},.cache=cache};
      if (j==3) {
        int fds[]={cache[0].fd,cache[1].fd};
        lose_reply=1;
        assert(!gw_transfer_blocks(&x,0) && !lose_reply && x.bound);
        for (unsigned i=0;i<2;i++) {
          assert(!cache[i].data && !cache[i].capacity && !trace[i].acknowledged);
          assert(fcntl(fds[i],F_GETFD)==-1 && errno==EBADF);
        }
        assert(!faccessat(gw.dir,b,F_OK,0));
        u64 prior=gw.inserted;
        assert(gw_recover() && gw.inserted==prior && gw_recover() && gw.inserted==prior);
      } else {
        assert(gw_transfer_blocks(&x,0));
        for (unsigned i=0;i<2;i++) {
          assert(cache[i].data && cache[i].capacity==trace[i].wire_capacity);
          assert(trace[i].wire_reused==(j==1));
          assert((cache[i].capacity>1048576)==(j==2));
        }
        assert(cache[0].fd!=cache[1].fd && cache[0].data!=cache[1].data);
      }
      first+=2*n;
    }
    assert(gw.inserted==sent+first-1 && first==21507);
    _exit(0);
  }
  int status;
  assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
  puts("WAL wire pair shrink=ok grow=ok lost_reply=held retired=2 recovered=2048 replay_insert=0");
}

static void packed_replay(const u8 *rows,const u64 *at,unsigned n) {
  assert(gw_codec() && gw.native_format && !gw.pack);
  u64 recovered=gw.recovered,inserted=gw.inserted;
  char name[64];
  pid_t child=fork();
  assert(child>=0);
  if (!child) {
    gw.pack=1;
    assert(gw_freeze(rows,at,n,1000,name) && gw.packed==1);
    kill(getpid(),SIGKILL);
    _exit(1);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  // Fail closed on a missing decoder or a wrong same-length result.
  int (*decode)(const char *,char *,int,int)=gw_unzip;
  gw_unzip=NULL;
  assert(!gw_recover() && gw.recovered==recovered && gw.inserted==inserted);
  gw_unzip=bad_expansion;
  assert(!gw_recover() && gw.recovered==recovered && gw.inserted==inserted);
  gw_unzip=decode;
  assert(gw_recover() && gw.recovered==recovered+n && gw.inserted==inserted+n);
  // Recover the same block again after INSERT but before acknowledgement.
  gw.pack=1;
  assert(gw_packed_hint(1,128)==24 && gw_packed_hint(47*128,128)==59 &&
         gw_packed_hint(768*128,128)==192);
  gw.packed_hint=59;
  u64 previous=gw.stored_bytes;
  fail_hint=EIO;
  assert(!gw_freeze(rows,at,n,1000,name) && !fail_hint && gw.packed_hint==59);
  fail_hint=ENOSPC;
  assert(gw_freeze(rows,at,n,1000,name) && gw.packed==1);
  assert(!fail_hint && gw.packed_hint==gw_packed_hint(gw.stored_bytes-previous,n));
  puts("WAL packed hint EIO=held ENOSPC=retry");
  assert(gw_recover() && gw.recovered==recovered+2*n && gw.inserted==inserted+n);
  assert(gw_freeze(rows,at,n,1000,name));
  int f=openat(gw.dir,name,O_RDWR|O_NOFOLLOW);
  gw_header header;
  struct stat st;
  assert(f>=0 && !fstat(f,&st) && read(f,&header,sizeof header)==sizeof header);
  assert((header.flags&GW_LZ4_BLOCK) && st.st_size-GW_DATA<header.bytes);
  u8 byte;
  assert(pread(f,&byte,1,GW_DATA)==1);
  byte^=1;
  assert(pwrite(f,&byte,1,GW_DATA)==1 && !close(f));
  assert(!gw_recover() && gw.inserted==inserted+n && !unlinkat(gw.dir,name,0));
  int (*encode)(const char *,char *,int,int)=gw_zip;
  gw_zip=no_savings;
  u64 growth=gw.grows;
  fail_growth=1;
  assert(!gw_freeze(rows,at,n,1000,name) && !fail_growth && gw.grows==growth);
  assert(faccessat(gw.dir,name,F_OK,0)<0 && errno==ENOENT);
  assert(gw_freeze(rows,at,n,1000,name) && gw.packed==2 && gw_deliver(name,1)==n);
  assert(gw.grows==growth+1 && gw.inserted==inserted+n);
  puts("WAL growth ENOSPC held=1 partial_segment=0 fallback_verified=1");
  gw_zip=encode;
  if (getenv("GFW_LAB_WAL_REUSE")) wire_failure(rows,at);
  gw.pack=0;
  printf("WAL LZ4 SIGKILL recovered=%u replay_insert=0 missing_codec=held wrong_bytes=held corrupt=held fallback=ok\n",n);
}

static size_t wrong_zstd(void *dst,size_t cap,const void *src,size_t bytes) {
  memset(dst,0,cap);
  return cap;
}

// The original 65536 rows have already been verified in ClickHouse.
// Crash with a ZSTD flight, recover under another writer configuration,
// and verify both decoders on a mixed queue without reinserting anything.
static void zstd_replay(const u8 *rows,const u64 *at,unsigned n) {
  assert(gw_codec() && gw_zstd_codec() && n==65536 && !gw.pack && !gw.zstd);
  char name[64],other[64];
  u64 recovered=gw.recovered, sent=gw.inserted;
  pid_t child=fork();
  assert(child>=0);
  if (!child) {
    gw.pack=gw.zstd=1;
    assert(gw_freeze(rows,at,n,1000,name));
    kill(getpid(),SIGKILL);
    _exit(1);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  size_t (*decoder)(void *,size_t,const void *,size_t)=gw_zunpack;
  gw_zunpack=NULL;
  assert(!gw_recover() && gw.recovered==recovered && gw.inserted==sent);
  gw_zunpack=wrong_zstd;
  assert(!gw_recover() && gw.recovered==recovered && gw.inserted==sent);
  gw_zunpack=decoder;
  assert(gw_recover() && gw.recovered==recovered+n && gw.inserted==sent);
  gw.pack=1;
  assert(gw_freeze(rows,at,n/2,1000,name));
  gw.zstd=1;
  assert(gw_freeze(rows+256*(n/2),at+n/2,n/2,1000+n/2,other));
  gw_block a,b;
  assert(gw_block_open(&a,name,name) && gw_block_open(&b,other,other));
  assert((a.h->flags&GW_LZ4_BLOCK) && (b.h->flags&GW_ZSTD_BLOCK));
  gw_block_close(&a);
  gw_block_close(&b);
  assert(gw_recover() && gw.recovered==recovered+2*n && gw.inserted==sent);
  assert(gw_recover() && gw.recovered==recovered+2*n && gw.inserted==sent);
  gw.pack=gw.zstd=0;
  puts("WAL ZSTD SIGKILL recovered=65536 missing_codec=held wrong_bytes=held mixed=65536 replay_insert=0");
}

static void mode_file(const char *path,const char *value) {
  int fd=open(path,O_WRONLY|O_EXCL|O_CREAT,0600);
  size_t n=strlen(value);
  assert(fd>=0 && write(fd,value,n)==(ssize_t)n && !close(fd));
}

static void latency_fixture(void) {
  gw_latency both[2]={0};
  u64 t=8000000000ull, a[100];
  for (int i=0;i<100;i++) a[i]=t-i*1000000ull;
  assert(gw_latency_add(both,a,40,t)==780000000ull);
  assert(gw_latency_add(both+1,a+40,60,t)==4170000000ull);
  gw_percentiles p=gw_latency_read(both,2);
  assert(p.rows==100 && !p.invalid && !p.tail && p.p50==49 && p.p95==94 &&
         p.p99==98 && p.maximum_us==99000);
  u64 late[]={0,t+1,t-4096000000ull,t-5000000000ull};
  gw_latency_add(both,late,4,t);
  p=gw_latency_read(both,2);
  assert(p.rows==102 && p.invalid==2 && p.tail==2 && p.p99==4096 && p.maximum_us==5000000);
  assert(!gw_wait_ms(0,t,1,100,0,0,0) && !gw_wait_ms(t+1,t,1,100,0,0,0));
  assert(!gw_wait_ms(t,t,1,1,0,0,0) && !gw_wait_ms(t,t,16384,65536,0,0,0));
  assert(gw_wait_ms(t,t,16384,65536,1,0,0)==2 && !gw_wait_ms(t,t,32768,65536,1,0,0));
  assert(gw_wait_ms(t,t+95000000,10,65536,0,0,0)==1 && !gw_wait_ms(t,t+96000000,10,65536,0,0,0));
  assert(gw_wait_ms(t,t+159000000,10,65536,1,0,0)==1 && !gw_wait_ms(t,t+160000000,10,65536,1,0,0));
  assert(gw_wait_ms(t,t+127000000,18000,65536,0,1,0)==1);
  assert(!gw_wait_ms(t,t+128000000,18000,65536,0,1,0));
  assert(!gw_wait_ms(t,t,24576,65536,0,1,0) && gw_wait_ms(t,t,24576,65536,1,1,0));
  unsigned remaining=0;
  // Backlog grows the batch, never the deadline or the ring extent.
  assert(!gw_wait_ms(t,t,16384,65536,0,0,1));
  assert(gw_wait_ms(t,t,32768,65536,1,0,1)==2);
  assert(!gw_wait_ms(t,t,65536,65536,1,0,1));
  assert(!gw_wait_ms(t,t,24576,24576,1,0,1));
  assert(gw_wait_ms(t,t+159000000,32768,65536,1,0,1)==1);
  assert(!gw_wait_ms(t,t+160000000,32768,65536,1,0,1));
  assert(!gw_pressure(0,0,1,&remaining) && !gw_pressure(1,0,1,&remaining));
  assert(gw_pressure(2,0,1,&remaining) && remaining==7);
  for (int i=0;i<7;i++) assert(gw_pressure(3,2,3,&remaining));
  assert(!gw_pressure(3,2,3,&remaining));
  assert(gw_pressure(3,4,1,&remaining) && remaining==7);
  puts("WAL latency bins, invalid stamps, two writers, deadlines and ring boundary verified");
}

// Occupy a real ClickHouse query ID in this private container. The
// reconciliation read must fail closed until the holder is finished.
static int lab_query(const char *id,const char *sql) {
  int s=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
  struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(8123),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
  char req[512];
  int n=snprintf(req,sizeof req,"POST /?wait_end_of_query=1%s HTTP/1.0\r\nHost: 127.0.0.1\r\n"
                 "Connection: close\r\nContent-Length: %zu\r\n\r\n%s",id,strlen(sql),sql);
  assert(s>=0 && n>0 && n<sizeof req && !connect(s,(struct sockaddr *)&addr,sizeof addr));
  assert(gw_send(s,req,n,0));
  return s;
}

static int lab_scalar(int s) {
  char buf[4096];
  size_t used=0;
  for (;;) {
    assert(used<sizeof buf-1);
    ssize_t n=recv(s,buf+used,sizeof buf-1-used,0);
    assert(n>=0);
    if (!n) break;
    used+=n;
  }
  close(s);
  buf[used]=0;
  char *body=strstr(buf,"\r\n\r\n");
  assert(body && strstr(buf," 200 ") && (!strcmp(body+4,"0\n") || !strcmp(body+4,"1\n")));
  return body[4]-'0';
}

static void join_guard(const u8 *rows,const u64 *at) {
  char a[64],b[64],id[128],query[240];
  assert(gw_freeze(rows,at,2,60,a) && gw_freeze(rows,at,2,64,b));
  gw_block p,q;
  assert(gw_block_open(&p,a,a) && gw_block_open(&q,b,b));
  snprintf(id,sizeof id,"&query_id=gfw-%.32s-60-64",gw.run);
  snprintf(query,sizeof query,"SELECT count() FROM system.processes WHERE query_id='gfw-%.32s-60-64'",gw.run);
  int s=lab_query(id,"SELECT sleep(2)");
  unsigned active=0;
  for (int i=0;i<60 && !active;i++) {
    active=lab_scalar(lab_query("",query));
    if (!active) gw_sleep(10);
  }
  assert(active && gw_presence(&p,q.h)==GW_FAILED);
  assert(!lab_scalar(s));
  assert(gw_presence(&p,q.h)==GW_EMPTY);
  gw_block_close(&q);
  gw_block_close(&p);
  assert(!unlinkat(gw.dir,a,0) && !unlinkat(gw.dir,b,0));
  puts("WAL joined active_request=held after_finish=empty");
}

// Kill the disposable sender on the first receive from the SELECT,
// after its joint INSERT completed. A and B have overlapping timestamps.
static void lost_pair_read(const u8 *rows,const u64 *at) {
  char a[64],b[64],path[GW_JOIN_LEN+1];
  assert(gw_freeze(rows,at,2,58,a) && gw_freeze(rows,at,2,60,b));
  pid_t pid=fork();
  assert(pid>=0);
  if (!pid) {
    gw.read_pair=gw.adjacent=gw.join=1;
    crash=STOP_READ;
    gw_transfer x={.name={a,b}};
    gw_transfer_blocks(&x,0);
    _exit(1);
  }
  int status;
  assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  gw_block p,q;
  assert(snprintf(path,sizeof path,"%s+%s",a,b)==GW_JOIN_LEN);
  assert(gw_block_open(&p,path,a) && gw_block_open(&q,b,b));
  assert(!gw_in_table_order(p.h,q.h));
  assert(gw_request(p.wire,p.h,p.data,GW_READBACK,-1,q.h,q.data)==GW_MATCH);
  u8 mutated[GW_SCHEMA_LIMIT+2*GW_ROW_LIMIT];
  assert(q.h->bytes && q.h->bytes<=sizeof mutated);
  memcpy(mutated,q.data,q.h->bytes);
  mutated[q.h->bytes-1]^=1;
  assert(gw_request(p.wire,p.h,p.data,GW_READBACK,-1,q.h,mutated)==GW_MISMATCH);
  gw_block_close(&q);
  gw_block_close(&p);
  u64 recovered=gw.recovered, sent=gw.inserted;
  assert(gw_recover() && gw_recover() && gw.inserted==sent && gw.recovered==recovered+4);
  puts("WAL paired interrupted_read=held clock_reversal=ok mismatch=held recovered=4 replay_insert=0");
}

// Test the crash windows with the serial spacing of the selected sender.
// Preinsert either member before recovery. Never replay a matching half,
// even with grouping off on restart.
static void join_recovery(const u8 *rows,const u64 *at) {
  strcpy(gw.run,"22222222222222222222222222222222");
  gw.native_format=1;
  join_guard(rows,at);
  const char *mode=getenv("GFW_LAB_WAL_JOIN");
  unsigned step=(!strcmp(mode,"adjacent") || !strcmp(mode,"adjacent-read")) ? 2:4;
  printf("WAL joined serial_step=%u rows_per_block=2\n",step);
  char a[64],b[64],path[GW_JOIN_LEN+1];
  for (int test=1;test<=5;test++) {
    // Keep 10..11 present and 12 absent for the partial range below.
    unsigned base=10*test-(step==2 ? 2:0);
    assert(gw_freeze(rows,at,2,base,a) && gw_freeze(rows,at,2,base+step,b));
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
      if (test>3) {
        const char *name=test==4?a:b;
        gw_block pre;
        assert(gw_block_open(&pre,name,name));
        assert(gw_http(pre.wire,pre.h,NULL,GW_INSERT)==GW_MATCH);
        gw_block_close(&pre);
      }
      gw.read_pair=!strcmp(mode,"adjacent-read");
      crash=test>3?STOP_BEFORE:test;
      gw_transfer x={.name={a,b}};
      gw_transfer_blocks(&x,0);
      _exit(1);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    u64 sent=gw.inserted,recovered=gw.recovered;
    assert(gw_recover());
    assert(gw.recovered==recovered+(test==STOP_REMOVE?2:4));
    assert(gw.inserted==sent+(test==STOP_BEFORE?4:test>3?2:0));
    assert(gw_recover() && gw.inserted==sent+(test==STOP_BEFORE?4:test>3?2:0));
  }
  if (!strcmp(mode,"adjacent-read")) lost_pair_read(rows,at);
  // An absent first block must not be sent when the second conflicts.
  u64 sent=gw.inserted;
  u8 mismatch[512];
  memcpy(mismatch,rows,512);
  mismatch[6]=2;
  assert(gw_freeze(rows,at,2,6,a) && gw_freeze(mismatch,at,2,10,b));
  assert(snprintf(path,sizeof path,"%s+%s",a,b)==GW_JOIN_LEN && gw_bind(a,path));
  assert(!gw_recover() && gw.inserted==sent && !faccessat(gw.dir,b,F_OK,0));
  assert(!unlinkat(gw.dir,path,0) && !unlinkat(gw.dir,b,0));
  // A correct prefix (10..11) but no serial 12 is not "absent". Both
  // files must survive, even when the first member has no rows at all.
  u8 partial[768];
  u64 stamps[3]={at[0],at[1],at[1]};
  memcpy(partial,rows,512);
  memcpy(partial+512,rows,256);
  assert(gw_freeze(rows,at,2,6,a) && gw_freeze(partial,stamps,3,10,b));
  assert(snprintf(path,sizeof path,"%s+%s",a,b)==GW_JOIN_LEN && gw_bind(a,path));
  assert(!gw_recover() && gw.inserted==sent && !faccessat(gw.dir,b,F_OK,0));
  assert(!unlinkat(gw.dir,b,0));
  assert(!gw_recover() && gw.inserted==sent && !faccessat(gw.dir,path,F_OK,0));
  assert(!unlinkat(gw.dir,path,0));
  puts("WAL joined SIGKILL before=4 lost_reply=0 between_unlinks=0 missing_first=2 missing_second=2 mismatch=held partial=held missing_file=held");
}

// Simulate failure in either half of a pair spanning the ring boundary.
// Neither failed nor speculative segments may be visible after a crash.
static void pair_failure(const u8 *rows,u64 at) {
  enum { N=GW_SHORT_ROWS };
  for (int bad=0;bad<2;bad++) {
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
      int dir=gw.dir;
      memset(&gw,0,sizeof gw);
      gw.dir=dir;
      memset(gw.run,'9',32);
      gw.next[1]=1;
      gw.native_format=gw.pack=gw.paired=1;
      gw.at=calloc(2*N,sizeof(u64));
      gw.lane=calloc(1,sizeof(gfw_async_lane)+2*N*256);
      assert(gw.at && gw.lane && gw_pair_start());
      gfw_async_lane *q=gw.lane;
      q->capacity=2*N;q->tail=N;q->head=3*N;
      for (unsigned i=0;i<2*N;i++) {
        memcpy(q->data+i*256,rows+(i%2)*256,256);
        gw.at[i]=at+i;
      }
      q->data[(bad?0:N)*256]=0;
      assert(!gw_batch(q,0,N,2*N,0,N));
      assert(gw.retry_solo && q->tail==N+bad*N && !q->acked && gw.written==bad);
      char name[64];
      for (int i=0;i<2;i++) {
        snprintf(name,64,"%.32s-%020u.wal",gw.run,(i+1)*N+1);
        if (bad && !i) assert(!unlinkat(dir,name,0));
        else assert(faccessat(dir,name,F_OK,0)<0 && errno==ENOENT);
      }
      q->data[(bad?0:N)*256]=rows[0];
      assert(gw_batch(q,bad,q->tail,q->head-q->tail,bad,N));
      assert(!gw.retry_solo && !gw.pairs && gw.written==bad+1 && q->tail==(2+bad)*N);
      assert(!unlinkat(dir,gw.names[bad],0));
      gw_pair_stop();
      _exit(0);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
  }
  puts("WAL pair wrap first_failed=held second_failed=prefix_only early_ack=0 solo_retry=ok");
}

// Exercise the real disk thread and all uploaders. While block one is
// stalled, continue to publish two directions into the bounded RAM ring.
static void wait_prepared(unsigned lane) {
  for (unsigned i=0;i<5000;i++) {
    pthread_mutex_lock(&gw_pipe.lock);
    int done=gw_pipe.lane[lane].state==GW_DONE && gw_pipe.lane[lane].job.file.fd>=0;
    pthread_mutex_unlock(&gw_pipe.lock);
    if (done) return;
    gw_sleep(1);
  }
  assert(!"second anonymous file did not finish");
}

static void slow_sync(const u8 *rows,u64 at) {
  enum { FIRST=32768, CHUNK=4096, TOTAL=131072 };
  assert(!close(gw.dir) && !mkdir("/run/gfw-fast",0700));
  mode_file("/run/gfw-fast/native-format","");
  mode_file("/run/gfw-fast/pack-wal","");
  if (getenv("GFW_LAB_WAL_ZSTD")) mode_file("/run/gfw-fast/zstd-wal","");
  int volume=getenv("GFW_TEST_VOLUME")!=NULL;
  if (volume) mode_file("/run/gfw-fast/volume-wal","");
  int bounded=getenv("GFW_TEST_BOUNDED")!=NULL;
  int pair=getenv("GFW_LAB_WAL_PAIR")!=NULL;
  int large=getenv("GFW_LAB_WAL_LARGE")!=NULL;
  if (large) mode_file("/run/gfw-fast/large-pressure-wal","");
  const char *mode=getenv("GFW_LAB_WAL_JOIN");
  unsigned join=mode ? (!strcmp(mode,"small") ? 2:1):0;
  unsigned read_pair=mode && !strcmp(mode,"adjacent-read");
  unsigned adjacent=mode && (!strcmp(mode,"adjacent") || read_pair);
  if (read_pair) {
    mode_file("/run/gfw-fast/read-pair-wal","");
    assert(!gw_start(2,524288,0));
  }
  int coalesce=getenv("GFW_LAB_WAL_COALESCE")!=NULL;
  if (coalesce) mode_file("/run/gfw-fast/coalesce-wal","");
  int quad=getenv("GFW_LAB_WAL_QUAD")!=NULL;
  if (quad) mode_file("/run/gfw-fast/quad-wal","");
  if (adjacent) mode_file("/run/gfw-fast/join-adjacent-wal","");
  else if (join) mode_file(join==2?"/run/gfw-fast/join-small-wal":"/run/gfw-fast/join-wal","");
  unsigned pipeline=getenv("GFW_LAB_WAL_PIPELINE") ? atoi(getenv("GFW_LAB_WAL_PIPELINE")):0;
  if (pipeline) mode_file(pipeline==4?"/run/gfw-fast/pipeline4-wal":"/run/gfw-fast/pipeline-wal","");
  int overlap=getenv("GFW_LAB_WAL_OVERLAP")!=NULL;
  if (overlap) mode_file("/run/gfw-fast/overlap-wal","");
  if (pair) mode_file("/run/gfw-fast/pair-wal","");
  int reuse=getenv("GFW_LAB_WAL_REUSE")!=NULL;
  if (reuse) mode_file("/run/gfw-fast/reuse-wire-wal","");
  if (bounded) {
    if (!strcmp(getenv("GFW_TEST_BOUNDED"),"adaptive"))
      mode_file("/run/gfw-fast/adaptive-wal","");
    mode_file("/run/gfw-fast/bounded-wal","");
    assert(!gw_start(2,524288,0));
    mode_file("/run/gfw-fast/measure-wal","");
  } else mode_file("/run/gfw-fast/group-wal","");
  mode_file("/run/gfw-fast/wal-run","11111111111111111111111111111111");
  assert(gw_start(2,524288,0) && gw.native_format && gw.pack && (gw.grouping==!bounded));
  assert(gw.zstd==(getenv("GFW_LAB_WAL_ZSTD")!=NULL));
  assert(gw.coalesce==coalesce && gw.quad==quad && gw_uploaders()==(quad?4:2));
  assert(gw.pipeline==pipeline);
  assert(gw.overlap==overlap && gw.paired==pair && gw.join==join && gw.adjacent==adjacent && gw.large==large);
  assert(gw.read_pair==read_pair && gw.reuse_wire==reuse);
  assert((gw.clock!=NULL)==bounded && gw.bounded==bounded);
  assert(gw.adaptive==(bounded && !strcmp(getenv("GFW_TEST_BOUNDED"),"adaptive")));
  gfw_async_lane *q=gw.lane;
  assert(TOTAL<=q->capacity);
  GFW_WRITE(delay_enabled,1);
  u64 start=0;
  // A running encoder can pick up a partial block on its age deadline.
  // Publish the full remaining burst in one step while sync one is held,
  // so the expected three blocks do not depend on scheduler jitter.
  for (unsigned end=FIRST;end<=TOTAL;end+=pipeline ? TOTAL-FIRST:CHUNK) {
    u64 tick=gw_time_ns();
    for (unsigned i=GFW_READ(q->head);i<end;i++) {
      if (gw.clock) gw.clock->stamp[i]=tick;
      memcpy(q->data+256*i,rows+256*(i%2),256);
      gw.at[i]=at+i/175;
    }
    GFW_WRITE(q->head,end);
    if (end==FIRST) {
      for (unsigned i=0;i<1000 && !GFW_READ(delay_entered);i++) gw_sleep(5);
      assert(GFW_READ(delay_entered));
      start=gw_time_ns();
    } else gw_sleep(pipeline ? 480:20);
    assert(!GFW_READ(q->tail) && !GFW_READ(q->acked) &&
           !GFW_READ(gw.written) && !GFW_READ(gw.inserted));
  }
  if (pipeline) {
    wait_prepared(1);
    assert(!GFW_READ(q->tail) && !GFW_READ(q->acked) && !GFW_READ(gw.written));
  }
  u64 resume=gw_time_ns();
  GFW_WRITE(delay_release,1);
  for (unsigned i=0;i<6000 && GFW_READ(q->acked)!=TOTAL;i++) gw_sleep(5);
  u64 done=gw_time_ns();
  assert(GFW_READ(q->acked)==TOTAL);
  // Real sub-threshold batches cross the old trace limit. Leave the
  // earlier delay/recovery test and its measured drain time unchanged.
  int backlog=getenv("GFW_TEST_BACKLOG")!=NULL;
  unsigned slots=gw_slots();
  assert(slots==(volume ? 128 : 16));
  unsigned extra=backlog ? slots+1 : (getenv("GFW_TEST_PAGES") ? 514 : 0);
  unsigned size=backlog ? 8192 : 256;
  unsigned total=TOTAL+extra*size, blocks=3+extra;
  assert((!extra || bounded) && q->capacity%size==0);
  u64 *expected=bounded ? calloc(total,sizeof(u64)) : NULL;
  if (bounded) {
    assert(expected);
    memcpy(expected,gw.clock->stamp,TOTAL*sizeof(u64));
  }
  u64 release_ns=0,pairs_before=GFW_READ(gw.joined);
  if (backlog) GFW_WRITE(hold_db,1);
  for (unsigned j=0;j<extra;j++) {
    unsigned base=TOTAL+size*j;
    u64 tick=gw_time_ns();
    for (unsigned i=base;i<base+size;i++) {
      unsigned pos=i%q->capacity;
      expected[i]=gw.clock->stamp[pos]=tick;
      memcpy(q->data+256*pos,rows+256*(i%2),256);
      gw.at[pos]=at+i/175;
    }
    GFW_WRITE(q->head,base+size);
    if (backlog && j==slots) {
      // Wait past the longest normal flush timeout. The next batch must
      // remain intact in RAM until a durable slot is confirmed and freed.
      gw_sleep(400);
      fprintf(stderr,"held: waiting=%u ack=%llu written=%llu tail=%llu base=%u slots=%u\n",
              GFW_READ(waiting_db),(unsigned long long)GFW_READ(q->acked),
              (unsigned long long)GFW_READ(gw.written),(unsigned long long)GFW_READ(q->tail),base,slots);
      assert(GFW_READ(waiting_db)==gw_uploaders() && GFW_READ(q->acked)==TOTAL &&
             GFW_READ(gw.written)==3+slots && GFW_READ(q->tail)==base);
      u64 bytes=0;
      for (unsigned k=GW_FILES;k<GW_VOLUME_FILES;k++)
        assert((gw.clock->overflow[k-GW_FILES]!=NULL)==volume);
      for (unsigned k=0;k<slots;k++) {
        struct stat st;
        assert(!fstatat(gw.dir,gw.names[k],&st,AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode));
        bytes+=st.st_size;
      }
      printf("WAL blocked lanes=%u segments=%u file_bytes=%llu durable_pending=%u ram_pending=%u early_ack=0\n",
             gw_uploaders(),slots,(unsigned long long)bytes,base-TOTAL,size);
      release_ns=gw_time_ns();
      GFW_WRITE(hold_db,0);
    }
    for (unsigned k=0;k<2000 && GFW_READ(q->tail)!=base+size;k++) gw_sleep(2);
    assert(GFW_READ(q->tail)==base+size);
  }
  for (unsigned i=0;i<6000 && GFW_READ(q->acked)!=total;i++) gw_sleep(5);
  GFW_WRITE(q->stopping,1);
  assert(!pthread_join(q->sender,NULL));
  for (unsigned i=0;i<gw_uploaders();i++) assert(!pthread_join(gw.http[i],NULL));
  if (bounded) {
    for (unsigned k=GW_FILES;k<GW_VOLUME_FILES;k++) assert(!gw.clock->overflow[k-GW_FILES]);
    gw_percentiles wal=gw_latency_read(&gw.clock->durable,1), ch=gw_latency_read(gw.clock->confirmed,gw_uploaders());
    assert(wal.rows==total && ch.rows==total && !wal.invalid && !ch.invalid);
    assert(!gw_trace_at(GW_TRACE_LIMIT));
    u64 sum=0,hits=0;
    for (u64 i=0;i<gw.written;i++) {
      const gw_trace *t=gw_trace_at(i);
      assert(t && t->count && t->oldest && t->oldest<=t->newest && t->newest<=t->start &&
             t->start<=t->encode && t->encode<=t->sync && t->sync<=t->publish &&
             t->publish<=t->durable && t->durable<=t->taken && t->taken<=t->insert &&
             t->insert<=t->verify && t->verify<=t->remove && t->remove<=t->unlinked &&
             t->unlinked<=t->fenced && t->fenced<=t->unmapped && t->unmapped<=t->wire_closed &&
             t->wire_closed<=t->wal_unmapped && t->wal_unmapped<=t->wal_closed &&
             t->wal_closed<=t->acknowledged && t->wire_capacity && t->wire_capacity<=GW_SCRATCH);
      hits+=t->wire_reused;
      u64 area=0;
      for (u64 j=0;j<t->count;j++) area+=t->durable-expected[sum+j];
      assert(area==t->ram_ns);
      sum+=t->count;
    }
    assert(reuse ? (!backlog || hits>0) : hits==0);
    printf("WAL wire reuse=%u hits=%llu blocks=%llu release=ordered\n",reuse,(unsigned long long)hits,
           (unsigned long long)gw.written);
    assert(sum==total && gw.clock->trace[0].publish>=resume &&
           gw.clock->last_input==gw.clock->trace[gw.written-1].newest &&
           gw.clock->last_sync==gw.clock->trace[gw.written-1].durable);
    assert(wal.maximum_us>=(resume-start)/1000 && ch.maximum_us>=wal.maximum_us &&
           ch.p50>=wal.p50 && ch.p95>=wal.p95 && ch.p99>=wal.p99);
    printf("WAL latency durable_p99_ms=%u confirmed_p99_ms=%u rows=%u\n",wal.p99,ch.p99,total);
  }
  free(expected);
  assert(!backlog || gw.peak_slot==slots);
  if (backlog) {
    u64 ack=gw_last_ack(gw.clock);
    assert(release_ns && ack>release_ns && q->acked==total);
    printf("WAL resume rows=%u blocks=%u pairs=%llu ack_us=%llu early_ack=0\n",
           total-TOTAL,extra,(unsigned long long)(gw.joined-pairs_before),
           (unsigned long long)((ack-release_ns)/1000));
  }
  if (read_pair) {
    assert(gw.paired_reads==gw.joined && gw.paired_read_rows==gw.joined_rows);
    printf("WAL paired reads=%llu rows=%llu\n",(unsigned long long)gw.paired_reads,(unsigned long long)gw.paired_read_rows);
  } else assert(!gw.paired_reads && !gw.paired_read_rows);
  if (join && backlog) {
    assert(gw.joined>0 && gw.joined_rows && gw.joined*2<=gw.written);
    if (join==2) assert(gw.joined_rows==gw.joined*GW_SHORT_ROWS);
    printf("WAL joined pairs=%llu rows=%llu blocks=%llu\n",
           (unsigned long long)gw.joined,(unsigned long long)gw.joined_rows,(unsigned long long)gw.written);
  }
  if (pipeline) {
    assert(!gw.pairs && !gw.pair_rows && gw.pipeline_cpu_ns[0] && gw.pipeline_cpu_ns[1]);
    assert(gw.clock->trace[1].start<resume && gw.clock->trace[1].publish<resume);
    for (unsigned i=1;i<blocks;i++) {
      const gw_trace *t=gw.clock->trace+i;
      assert(t[-1].start<t->start && t[-1].durable<=t->durable);
      if (i>=pipeline) assert(gw.clock->trace[i-pipeline].durable<=t->start);
    }
    printf("WAL pipeline depth=%u second_synced_before_release=1 early_ack=0 ordered=%u\n",pipeline,blocks);
  } else if (pair) {
    assert(gw.pairs==1 && gw.pair_rows==32768 && gw.pair_cpu_ns>0);
    assert(gw.clock->trace[1].start==gw.clock->trace[2].start &&
           gw.clock->trace[1].durable<=gw.clock->trace[2].durable);
    puts("WAL paired ordered=1 helper_rows=32768");
  }
  if (overlap) {
    assert(gw.hash_blocks && gw.hash_blocks+2*gw.pairs==gw.written);
    assert(gw.hash_rows>=FIRST && gw.hash_rows+gw.pair_rows<=total && gw.hash_cpu_ns);
    printf("WAL overlap blocks=%llu rows=%llu cpu_ns=%llu wait_ns=%llu\n",
           (unsigned long long)gw.hash_blocks,(unsigned long long)gw.hash_rows,
           (unsigned long long)gw.hash_cpu_ns,(unsigned long long)gw.hash_wait_ns);
  } else assert(!gw.hash_rows && !gw.hash_blocks && !gw.hash_cpu_ns && !gw.hash_wait_ns);
  assert(!gw.scratch && (extra || gw.allocated_bytes<GW_ROW_LIMIT*TOTAL/4));
  assert(q->head==total && q->tail==total && q->acked==total && gw.inserted==total);
  assert(gw.written==blocks && q->batches==blocks && gw.packed==blocks &&
         !gw.disk_errors && !gw.retries && !gw.flight);
  for (unsigned lane=0;lane<gw_uploaders();lane++) {
    unsigned next=blocks;
    while ((adjacent ? next/2:next)%gw_uploaders()!=lane) next++;
    assert(gw.next[lane]==next);
  }
  if (coalesce) {
    assert(gw.coalesce_hits<=gw.coalesce_tries && gw.coalesce_hits<=gw.joined);
    printf("WAL coalesce tries=%llu hits=%llu wait_ns=%llu\n",
           (unsigned long long)gw.coalesce_tries,(unsigned long long)gw.coalesce_hits,
           (unsigned long long)gw.coalesce_ns);
  } else assert(!gw.coalesce_tries && !gw.coalesce_hits && !gw.coalesce_ns);
  if (large && backlog) {
    assert(gw.backoffs>0 && gw.exact_rows+gw.split_rows==total);
    printf("WAL pressure goal=65536 charged=%llu confirmed=%u early_ack=0\n",
           (unsigned long long)gw.backoffs,total);
  }
  if (extra) printf("WAL timeline blocks=%u verified_rows=%u exact_ram_area=1\n",blocks,total);
  printf("WAL slow sync hold_ms=%.2f incoming=%u pending=%u early_ack=0 drain_ms=%.2f "
         "acked=%u streams=%u packed=3 errors=0 retries=0\n",
         (resume-start)/1e6,TOTAL-FIRST,TOTAL,(done-resume)/1e6,TOTAL,gw_uploaders());
  assert(!close(gw.dir));
}

static void join_width(void) {
  // The second block belongs to this lane even when its index wraps.
  gw.order[14]=2; gw.order[0]=4;
  gw.slot_rows[2]=8191; gw.slot_rows[4]=8193;
  gw.join=2;
  gw_trace first={.durable=1000000000ull,.count=32768};
  assert(gw_companion_budget(4,5,16384,&first,first.durable)==120);
  assert(gw_companion_budget(4,5,16384,&first,first.durable+119000000)==1);
  assert(!gw_companion_budget(4,5,16384,&first,first.durable+120000000));
  assert(!gw_companion_budget(4,5,16384,&first,first.durable-1));
  assert(!gw_companion_budget(4,5,16383,&first,first.durable));
  assert(!gw_companion_budget(4,6,16384,&first,first.durable));
  assert(!gw_companion_budget(5,6,16384,&first,first.durable));
  assert(!gw_companion_budget(4,5,16384,NULL,first.durable));
  first.count--;
  assert(!gw_companion_budget(4,5,16384,&first,first.durable));
  assert(gw_upload_width(14,16)==1 && gw_upload_width(14,17)==2);
  gw.slot_rows[2]++;
  assert(gw_upload_width(14,17)==1);
  gw.join=1;
  assert(gw_upload_width(14,17)==2);
  gw.join=0;
  assert(gw_upload_width(14,17)==1);
  gw.adjacent=gw.join=1;
  for (unsigned vol=0;vol<=1;vol++) {
    gw.volume=vol;
    unsigned slots=gw_slots();
    assert(gw_upload_width(0,1)==1 && gw_upload_width(0,2)==2);
    assert(gw_upload_width(1,slots)==1 && gw_upload_width(slots,slots+2)==2);
    for (u64 i=0;i<slots*3;i+=2) {
      assert(gw_owner(i)==(i/2)%2 && gw_owner(i+1)==gw_owner(i));
      assert(gw_advance(i,2)==i+4 && gw_advance(i,1)==i+1 && gw_advance(i+1,1)==i+4);
    }
    // Sender 1 has finished, sender 0 is waiting on its first ACK.
    gw.next[0]=0; gw.next[1]=slots+2;
    for (unsigned i=0;i<slots;i++) gw.reuse_after[i]=i+1;
    assert(gw_available_slot(slots)==slots && gw_available_slot(slots+1)==slots);
    assert(gw_available_slot(slots+2)==2 && gw_available_slot(slots+3)==3);
    gw.next[0]=1;
    assert(gw_available_slot(slots)==0 && gw_available_slot(slots+1)==slots);
    gw.next[0]=4;
    assert(gw_available_slot(slots+1)==1 && gw_available_slot(slots+4)==slots);
    gw.quad=1;
    for (u64 i=0;i<slots*3;i+=2) {
      assert(gw_owner(i)==(i/2)%4 && gw_owner(i+1)==gw_owner(i));
      assert(gw_advance(i,2)==i+8 && gw_advance(i,1)==i+1 && gw_advance(i+1,1)==i+8);
    }
    // A stalled fourth sender owns the last pair on every ring turn.
    for (unsigned j=0;j<4;j++) gw.next[j]=slots+j*2;
    gw.next[3]=6;
    for (unsigned j=0;j<slots;j++)
      assert(gw_available_slot(slots+j)==(j%8>=6 ? slots:j%8));
    gw.next[3]=7;
    assert(gw_available_slot(slots+6)==6 && gw_available_slot(slots+7)==slots);
    gw.adjacent=gw.join=0;
    for (u64 i=0;i<slots*3;i++) {
      assert(gw_owner(i)==i%4 && gw_advance(i,1)==i+4);
      assert(gw_upload_width(i,i+slots)==1);
    }
    for (unsigned j=0;j<4;j++) gw.next[j]=slots+j;
    gw.next[3]=3;
    for (unsigned j=0;j<slots;j++)
      assert(gw_available_slot(slots+j)==(j%4==3 ? slots:j%4));
    gw.next[3]=7;
    assert(gw_available_slot(slots+3)==3 && gw_available_slot(slots+7)==slots);
    gw.adjacent=gw.join=1;
    gw.quad=0;
  }
  memset(&gw,0,sizeof gw);
}

static void stage_receipts(void) {
  u8 r[256]={7,0,4,17,0,60,1,2}, wire[GW_ROW_LIMIT];
  assert(gw_flow_id(wire,r)==wire+1 && !wire[0] && !gw_revision(r));
  r[128]=2; r[129]=1;
  memcpy(r+132,"GFW-IOC",7);
  memcpy(r+196,"hit",3);
  gw_stamp_stages(r,217,1,1,1,0);
  const char *proof="||GFW-IOC||hit|||0|||log|1||010101010100";
  assert(gw_valid_row(r) && gw_revision(r)==217);
  assert(gw_flow_id(wire,r)==wire+1+strlen(proof) && wire[0]==strlen(proof));
  assert(!memcmp(wire+1,proof,strlen(proof)));
  r[37]=33; assert(!gw_valid_row(r));
  gw_stamp_stages(r,0,1,1,1,0); assert(!gw_valid_row(r));
  gw_stamp_stages(r,UINT64_MAX,1,1,1,0); assert(!gw_valid_row(r));
  r[2]=6; assert(!gw_valid_row(r));
  r[130]=0; assert(gw_valid_row(r) && !gw_revision(r));
  puts("WAL stage proof IOC over L7=ok legacy=ok invalid=held");
}

#ifdef GFW_WAL_PACKET_V1
// Hold the oldest anonymous file until its successor has completed both
// data barriers. Force EIO, pause the retry, then verify the untouched
// ring and directory before allowing an ordered retry across wrap.
static void pipe_failure(const u8 *rows,u64 at) {
  unsigned depth=atoi(getenv("GFW_LAB_WAL_PIPELINE"));
  pid_t child=fork();
  assert(child>=0);
  if (!child) {
    enum { N=GW_MAX_ROWS };
    int dir=gw.dir;
    memset(&gw,0,sizeof gw);
    gw.dir=dir;
    memset(gw.run,'9',32);
    gw.native_format=gw.pack=gw.paired=gw.large=gw.quad=1;
    gw.pipeline=depth;
    for (unsigned i=0;i<4;i++) gw.next[i]=i;
    unsigned cap=N*depth, start=cap-N;
    gw.at=calloc(cap,sizeof(u64));
    gw.clock=calloc(1,sizeof(gw_clock)+cap*sizeof(u64));
    gfw_async_lane *q=gw.lane=calloc(1,sizeof(*q)+cap*256);
    assert(gw.at && gw.clock && q);
    q->capacity=cap;q->head=start+cap;q->tail=start;
    u64 tick=gw_time_ns();
    for (unsigned i=0;i<cap;i++) {
      memcpy(q->data+i*256,rows+(i%2)*256,256);
      gw.clock->stamp[i]=tick;
      gw.at[i]=at;
    }
    fault_serial=start+1;
    assert(gw_pipe_start() && !pthread_create(&q->sender,NULL,gw_disk,q));
    for (unsigned i=0;i<5000 && !GFW_READ(fault_wait);i++) gw_sleep(1);
    assert(GFW_READ(fault_wait)==1);
    wait_prepared(1);
    for (unsigned attempt=1;attempt<=2;attempt++) {
      for (unsigned i=0;i<5000 && GFW_READ(fault_wait)!=attempt;i++) gw_sleep(1);
      assert(GFW_READ(fault_wait)==attempt && GFW_READ(q->tail)==start);
      assert(!GFW_READ(gw.written) && !GFW_READ(q->acked) && GFW_READ(gw.disk_errors)==attempt-1);
      for (unsigned i=0;i<depth;i++) {
        char name[64];
        snprintf(name,sizeof name,"%.32s-%020u.wal",gw.run,start+i*N+1);
        assert(faccessat(dir,name,F_OK,0)<0 && errno==ENOENT);
      }
      GFW_WRITE(fault_continue,attempt);
    }
    for (unsigned i=0;i<5000 && GFW_READ(gw.written)!=depth;i++) gw_sleep(1);
    assert(GFW_READ(gw.written)==depth && GFW_READ(q->tail)==q->head && !q->acked);
    GFW_WRITE(q->stopping,1);
    assert(!pthread_join(q->sender,NULL) && !gw_pipe.active && gw.disk_errors==1);
    for (unsigned i=0;i<depth;i++) {
      int f=openat(dir,gw.names[i],O_RDONLY);
      gw_header h;
      assert(f>=0 && read(f,&h,sizeof h)==sizeof h && !close(f));
      assert(h.first==start+i*N+1 && h.count==N && !unlinkat(dir,gw.names[i],0));
    }
    _exit(0);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
  printf("WAL pipeline first_sync=failed successor=held wrap=ok retry=%u early_ack=0\n",depth);
}

// Exercise the real SQL projection against the old independent RowBinary
// encoder. Compare the entire ordered wire response, not a row checksum.
static void packet_view_bytes(const u8 *expected,size_t len) {
  int s=lab_query("","SELECT * FROM gfw_traffic_v1 WHERE boot='0123456789abcdef0123456789abcdef' "
                    "AND toUInt64(substring(event_id,36))>=1000 "
                    "ORDER BY toUInt64(substring(event_id,36)) FORMAT RowBinary");
  char buf[32768];
  size_t used=0,offset=0;
  int header=1;
  for (;;) {
    ssize_t got=recv(s,buf+used,sizeof buf-used-1,0);
    if (got<0 && errno==EINTR) continue;
    assert(got>=0);
    if (!got) break;
    used+=got;
    const char *p=buf;
    if (header) {
      buf[used]=0;
      char *end=strstr(buf,"\r\n\r\n");
      if (!end) { assert(used<sizeof buf-1);continue; }
      *end=0;
      assert((!strncmp(buf,"HTTP/1.0 200 ",13) || !strncmp(buf,"HTTP/1.1 200 ",13)) &&
             !strstr(buf,"Transfer-Encoding:") && !strstr(buf,"X-ClickHouse-Exception-Code:"));
      header=0;
      p=end+4;
      used-=p-buf;
    }
    assert(used<=len-offset && !memcmp(expected+offset,p,used));
    offset+=used;used=0;
  }
  assert(!close(s) && !header && offset==len);
}

static void packet_tests(u8 *rows,u64 *times) {
  char name[64];
  assert(GW_COLUMNS==15 && GW_MAGIC!=0x57414c31u && !gw.native_format);
  open_dir();
  assert(!gw_freeze(rows,times,2,1,name));
  gw.native_format=1;
  gw_init_hash();
  split_prefix();
  assert(gw_freeze(rows,times,2,1,name));
  int f=openat(gw.dir,name,O_RDWR|O_NOFOLLOW);
  u32 wrong=0x57414c31u,right=GW_MAGIC;
  assert(f>=0 && pwrite(f,&wrong,4,0)==4);
  assert(!gw_recover() && !gw.inserted && !gw.recovered);
  assert(pwrite(f,&right,4,0)==4 && !close(f));
  assert(gw_recover() && gw.inserted==2 && gw.recovered==2);
  directory_faults(rows,times);
  u64 shifted[]={times[0]+3000,times[1]+3000};
  assert(gw_freeze(rows,shifted,2,1,name) && !gw_deliver(name,1));
  assert(gw.inserted==2 && !unlinkat(gw.dir,name,0));
  puts("WAL packet old_magic=held changed_time=held native_only=ok");
  enum { N=65536 };
  u8 *bulk=calloc(N,256), *oracle=malloc(N*GW_ROW_LIMIT);
  u64 *at=calloc(N,sizeof *at);
  assert(bulk && oracle && at);
  u8 *cursor=oracle;
  for (unsigned i=0;i<N;i++) {
    u8 *r=bulk+i*256;
    memcpy(r,rows+256*(i%2),256);
    r[3]=i%3?6:17;
    r[4]=i>>8;r[5]=i;
    r[40]=i;r[41]=i>>8;r[42]=i>>8;r[43]=i;
    memset(r+44,i%256,4);
    memset(r+48,'r',64);
    if (i%4>=2) {
      r[2]=6;r[130]=0;
      assert(inet_pton(AF_INET6,"2001:db8:45::7",r+8)==1);
      assert(inet_pton(AF_INET6,"2001:db8:45::ffff",r+24)==1);
    }
    r[112]=4;r[113]=i;r[128]=i%6;r[129]=32;
    memset(r+132,'a',63);memset(r+196,'b',59);
    if (r[2]==4) memcpy(r+20,"GID1",4);
    at[i]=times[0]+i/4096;
    cursor=gw_encode(cursor,r,1000+i,at[i],gw.run);
    assert(cursor && cursor<=oracle+(i+1)*GW_ROW_LIMIT);
  }
  assert(gw_freeze(bulk,at,N,1000,name) && gw_deliver(name,0)==N);
  zstd_replay(bulk,at,N);
  packet_view_bytes(oracle,cursor-oracle);
  printf("WAL packet view columns=28 rows=%u bytes=%zu ipv4=ok ipv6=ok labels=ok\n",N,(size_t)(cursor-oracle));
  free(oracle);free(bulk);free(at);
  join_recovery(rows,times);
  pair_failure(rows,times[0]);
  if (getenv("GFW_LAB_WAL_PIPELINE")) pipe_failure(rows,times[0]);
  slow_sync(rows,times[0]);
}
#endif

int main(void) {
  assert(getenv("GFW_AUDIT_LAB") && !strcmp(getenv("GFW_AUDIT_LAB"),"isolated"));
  if (getenv("GFW_TEST_VOLUME")) {
    // run-wal mounts a new private subdirectory, never an existing WAL.
    DIR *dir=opendir(GW_DIR);
    assert(dir);
    struct dirent *entry;
    errno=0;
    while ((entry=readdir(dir))) assert(!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."));
    assert(!errno && !closedir(dir));
  } else assert(!mkdir(GW_DIR,0700));
  join_width();
  strcpy(gw.run,"0123456789abcdef0123456789abcdef");
  u8 rows[512]={7,0,4,17,0,60,1,2};
  rows[8]=192; rows[11]=2; rows[24]=198; rows[27]=1;
  memcpy(rows+48,"test",4);
  memcpy(rows+256,rows,256); rows[257]=1; rows[262]=2;
  latency_fixture();
  stage_receipts();
  gw_stamp_stages(rows,217,0,0,1,0);
  gw_stamp_stages(rows+256,218,0,0,0,2);
  u64 times[2]={(u64)time(NULL)*1000,0};
  times[1]=times[0]+1;
#ifdef GFW_WAL_PACKET_V1
  packet_tests(rows,times);
  return 0;
#endif
  char name[64];
  pid_t child=fork();
  assert(child>=0);
  if (!child) {
    open_dir();
    // Batch one is in ClickHouse but has no durable local acknowledgement.
    assert(gw_freeze(rows,times,2,1,name));
    int f=openat(gw.dir,name,O_RDONLY);
    gw_header h;
    assert(f>=0 && read(f,&h,sizeof h)==sizeof h);
    assert(gw_http(f,&h,NULL,GW_INSERT)==GW_MATCH);
    close(f);
    // Batch two has reached disk only.
    assert(gw_freeze(rows,times,2,3,name));
    kill(getpid(),SIGKILL);
    _exit(1);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  // Recover the writer's VPP digests with the runtime-selected implementation.
  gw_init_hash();
  tag_equivalence();
  printf("WAL SHA256 reader=%s writer=clib\n",gw_sha?"libcrypto":"clib");
  open_dir();
  assert(gw_recover() && gw.recovered==4 && gw.inserted==2 && gw.calls==1);
  // Exercise two-byte flow lengths, the largest ordinal, decimal ID
  // boundaries and growth beyond the initial disk reservation.
  enum { BULK=65536 };
  u8 *bulk=calloc(BULK,256);
  u64 *at=calloc(BULK,sizeof *at);
  assert(bulk && at);
  for (unsigned i=0;i<BULK;i++) {
    u8 *r=bulk+256*i;
    memcpy(r,rows,256);
    r[130]=0; // exercise the legacy long-flow encoding
    memset(r+48,'r',63);
    r[112]=4;r[128]=2;r[129]=32;
    memset(r+132,'a',63);memset(r+196,'b',59);
    memcpy(r+20,"GID1",4);
    at[i]=times[0];
  }
  assert(gw_freeze(bulk,at,BULK,9,name));
#ifdef MADV_POPULATE_WRITE
  assert(gw.prefault_bytes == GW_DATA+BULK*288u+GW_ROW_LIMIT || gw.prefault_fallback==1);
  printf("WAL prefault bytes=%llu fallback=%llu\n",
         (unsigned long long)gw.prefault_bytes,(unsigned long long)gw.prefault_fallback);
#endif
  int large=openat(gw.dir,name,O_RDONLY);
  gw_header header;
  assert(large>=0 && read(large,&header,sizeof header)==sizeof header);
  assert(header.count==BULK && header.bytes>288*BULK && header.first==9 && !header.flags);
  u8 encoded[GW_ROW_LIMIT];
  assert(pread(large,encoded,sizeof encoded,GW_DATA)==sizeof encoded);
  assert(encoded[0]==36 && !memcmp(encoded+33,"-v-9",4));
  // Prefix through kind, then the varint length and first field.
  unsigned pos=37+12+33+9+8+4;
  assert(encoded[pos]==(128|(188&127)) && encoded[pos+1]==1);
  assert(!memcmp(encoded+pos+2,"||aaa",5));
  assert(!close(large) && !unlinkat(gw.dir,name,0));
  directory_faults(rows,times);

  puts("WAL mapped rows=65536 growth=ok long_flow=ok");
  // A different verdict for an existing ID must never be accepted or resent.
  rows[6]=2;
  assert(gw_freeze(rows,times,2,1,name));
  assert(!gw_deliver(name,1) && gw.inserted==2);
  assert(!unlinkat(gw.dir,name,0));
  rows[6]=1;
  u64 shifted[2]={times[0]+3000,times[0]+3001};
  assert(gw_freeze(rows,shifted,2,1,name));
  assert(!gw_deliver(name,1) && gw.inserted==2);
  assert(!unlinkat(gw.dir,name,0));
  puts("WAL replay same serial different timestamps=held");
  disk_stall(rows,times);
  // Equal timestamps preserve order for serials of equal width.
  u64 equal[2]={times[0],times[0]}, reverse[2]={times[1],times[0]};
  for (int i=0;i<3;i++) {
    u64 first=i==0?9:i==1?11:13;
    assert(gw_freeze(rows,i==2?reverse:equal,2,first,name));
    int file=openat(gw.dir,name,O_RDONLY);
    assert(file>=0 && read(file,&header,sizeof header)==sizeof header && !close(file));
    assert(header.flags==(i==1?GW_TABLE_ORDER:0));
    assert(gw_deliver(name,0)==2);
  }
  puts("WAL ordered readback equal=ok digit_boundary=ok clock_step=ok");
  assert(gw_freeze(rows,times,2,5,name));
  int f=openat(gw.dir,name,O_WRONLY);
  assert(f>=0 && pwrite(f,"!",1,GW_DATA)==1 && !close(f));
  assert(!gw_deliver(name,1) && gw.inserted==8);
  assert(!faccessat(gw.dir,name,F_OK,0));
  puts("WAL SIGKILL recovered=4 already_present=2 replay_insert=2 mismatch=held corrupt=held");
  assert(!unlinkat(gw.dir,name,0));
  native_equivalence();
  mixed(rows,times);
  packed_replay(bulk,at,BULK);
  if (getenv("GFW_LAB_WAL_ZSTD")) zstd_replay(bulk,at,BULK);
  assert(gw_freeze(bulk,at,BULK,1000,name) && gw_deliver(name,1)==BULK);
  gw.native_format=0;
  assert(gw_freeze(bulk,at,BULK,1000,name) && gw_deliver(name,1)==BULK);
  free(at);free(bulk);
  puts("Native bulk rows=65536 long labels cross-checked against RowBinary");
  if (getenv("GFW_LAB_WAL_JOIN")) join_recovery(rows,times);
  if (getenv("GFW_LAB_WAL_PAIR")) pair_failure(rows,times[0]);
  slow_sync(rows,times[0]);
  return 0;
}
