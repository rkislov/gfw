// Disposable Linux namespace, private ClickHouse only. Uses the same WAL
// implementation as the plugin; no injection points in the packet graph.
#define _GNU_SOURCE
#define GFW_NATIVE_LAB 1
#define GFW_TEST_IDENTITY 1
#include <assert.h>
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
#include "gfw_wal_native.h"

static void open_dir(void) {
  gw.dir=open(GW_DIR,O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
  assert(gw.dir>=0 && !flock(gw.dir,LOCK_EX|LOCK_NB));
}

int main(void) {
  assert(getenv("GFW_AUDIT_LAB") && !strcmp(getenv("GFW_AUDIT_LAB"),"isolated"));
  assert(!mkdir(GW_DIR,0700));
  strcpy(gw.run,"0123456789abcdef0123456789abcdef");
  u8 rows[512]={7,0,4,17,0,60,1,2};
  rows[8]=192; rows[11]=2; rows[24]=198; rows[27]=1;
  memcpy(rows+48,"test",4);
  memcpy(rows+256,rows,256); rows[257]=1; rows[262]=2;
  u64 times[2]={(u64)time(NULL)*1000,0};
  times[1]=times[0]+1;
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
    assert(gw_http(f,&h,NULL,1)==GW_MATCH);
    close(f);
    // Batch two has reached disk only.
    assert(gw_freeze(rows,times,2,3,name));
    kill(getpid(),SIGKILL);
    _exit(1);
  }
  int status;
  assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  open_dir();
  assert(gw_recover() && gw.recovered==4 && gw.inserted==2 && gw.calls==1);
  // A different verdict for an existing ID must never be accepted or resent.
  rows[6]=2;
  assert(gw_freeze(rows,times,2,1,name));
  assert(!gw_deliver(name,1) && gw.inserted==2);
  assert(!unlinkat(gw.dir,name,0));
  assert(gw_freeze(rows,times,2,5,name));
  int f=openat(gw.dir,name,O_WRONLY);
  assert(f>=0 && pwrite(f,"!",1,GW_DATA)==1 && !close(f));
  assert(!gw_deliver(name,1) && gw.inserted==2);
  assert(!faccessat(gw.dir,name,F_OK,0));
  puts("WAL SIGKILL recovered=4 already_present=2 replay_insert=2 mismatch=held corrupt=held");
  return 0;
}
