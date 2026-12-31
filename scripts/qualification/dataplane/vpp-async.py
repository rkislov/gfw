#!/usr/bin/env python3
"""Exercise the actual VPP async sender locally, without VPP or network access."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


include = Path(__file__).resolve().parents[3] / "deploy/vpp"

# Darwin has neither eventfd nor Unix sequenced-packet pairs. A nonblocking
# datagram pair carries the wakeup counter there. On Linux use eventfd and
# SOCK_SEQPACKET, as in the actual plugin. Neither variant contacts an agent.
harness = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define clib_memcpy memcpy
#define clib_host_to_net_u32 htonl
#define clib_min(a,b) ((a)<(b)?(a):(b))
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifdef __APPLE__
#define LAB_SOCKET SOCK_DGRAM
#define EFD_NONBLOCK O_NONBLOCK
#define EFD_CLOEXEC O_CLOEXEC
static int wakepairs[2][2], pair_count;
static int eventfd(unsigned initial, int flags) {
  assert(!initial && (flags & EFD_NONBLOCK) && pair_count < 2);
  int *s = wakepairs[pair_count++];
  assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, s));
  for (int i=0; i<2; ++i) {
    assert(!fcntl(s[i], F_SETFL, O_NONBLOCK));
    assert(!fcntl(s[i], F_SETFD, FD_CLOEXEC));
  }
  return s[0];
}
static ssize_t notify_write(int dest, const void *buf, size_t len) {
  for (int i=0; i<pair_count; ++i)
    if (dest==wakepairs[i][0]) return write(wakepairs[i][1], buf, len);
  abort();
}
#define write notify_write
#else
#define LAB_SOCKET SOCK_SEQPACKET
#endif

static __thread int fd=-1;
static __thread u8 *ring;
static __thread u32 serial;
static unsigned width;
#define GFW_WIDTH width
#define GFW_SLOT (256u * GFW_WIDTH)
#define GFW_RING (4u * GFW_SLOT)

static void close_ring(void) {
  if (ring) assert(!munmap(ring, GFW_RING));
  if (fd>=0) assert(!close(fd));
  fd=-1;
  ring=NULL;
  serial=0;
}

static struct link {
  int sender, peer;
  u8 *tx;
  const u8 *rx;
} links[3];

static void setup(struct link *link) {
  int s[2];
  assert(!socketpair(AF_UNIX, LAB_SOCKET, 0, s));
  link->sender=s[0];
  link->peer=s[1];
  FILE *tmp=tmpfile();
  assert(tmp && !ftruncate(fileno(tmp), GFW_RING));
  link->tx=mmap(NULL, GFW_RING, PROT_READ|PROT_WRITE, MAP_SHARED, fileno(tmp), 0);
  link->rx=mmap(NULL, GFW_RING, PROT_READ, MAP_SHARED, fileno(tmp), 0);
  assert(link->tx!=MAP_FAILED && link->rx!=MAP_FAILED);
  fclose(tmp);
}

// Fail the first connection. Hold the second until the test has filled the
// producer's FIFO. Each reconnect gets independent mappings and fresh serials.
static unsigned calls, permit;
static int connect_ring(u8 worker) {
  assert(worker==1 && fd==-1 && !ring && !serial);
  if (!calls++) return 0;
  while (!__atomic_load_n(&permit,__ATOMIC_ACQUIRE)) usleep(1000);
  assert(calls<=4);
  struct link *link=&links[calls-2];
  fd=link->sender;
  ring=link->tx;
  return 1;
}

#include "gfw_async.h"

#define WAIT_FOR(condition) do { \
  int remaining=3000; \
  while (!(condition) && --remaining) usleep(1000); \
  assert(condition); \
} while(0)

static unsigned produced, received;
static void pattern(u8 *p, u32 id) {
  memset(p, (int)(id%251), GFW_WIDTH);
  memcpy(p, &id, sizeof id);
  memcpy(p+GFW_WIDTH-4, &id, sizeof id);
}

static void publish(gfw_async_lane *q, unsigned n) {
  assert(n && n<=256);
  u8 *rows=async_reserve(q,n);
  if(!produced) assert(rows==q->data);
  if((produced % q->capacity)+n>q->capacity) assert(rows==q->scratch);
  for(unsigned i=0; i<n; ++i) pattern(rows+i*GFW_WIDTH, ++produced);
  async_publish(q,rows,n);
  memset(q->scratch,0xa5,n*GFW_WIDTH);
}

static void check_slot(struct link *link, unsigned seq, unsigned n, unsigned start) {
  const u8 *slot=link->rx+((seq-1)%4)*GFW_SLOT;
  for(unsigned i=0; i<n; ++i) {
    u8 expected[256];
    pattern(expected,start+i);
    assert(!memcmp(expected,slot+i*GFW_WIDTH,GFW_WIDTH));
  }
}

static void receive(struct link *link, unsigned seq, unsigned n) {
  struct pollfd s={link->peer,POLLIN,0};
  assert(poll(&s,1,3000)==1 && (s.revents & POLLIN));
  u32 desc[3];
  assert(recv(link->peer,desc,sizeof desc,0)==8);
  assert(ntohl(desc[0])==seq && ntohl(desc[1])==n*GFW_WIDTH);
  check_slot(link,seq,n,received+1);
  received+=n;
}

static void ack(struct link *link, unsigned seq, unsigned n) {
  u32 d[]={htonl(seq), htonl(n*GFW_WIDTH)};
  assert(send(link->peer,d,sizeof d,MSG_NOSIGNAL)==8);
}
static void quiet(struct link *link, int ms) {
  struct pollfd s={link->peer,POLLIN,0};
  assert(!poll(&s,1,ms));
}

static void qualify(unsigned w, unsigned backlog) {
  width=w;
  produced=received=calls=permit=0;
  for (int i=0; i<3; ++i) setup(&links[i]);
  assert(!async_start(0,backlog) && !async_start(33,backlog));
  assert(!async_start(1,0) && !async_start(1,32769) && !async_start(1,1048576));
  assert(!async_start(32,524288));
  assert(async_start(1,backlog) && !async_start(1,backlog));
  gfw_async_lane *q=async_lanes[1];
  struct link *a=&links[0], *b=&links[1], *c=&links[2];

  // Leave one row free. An overflow must reject the entire submission,
  // even when an initial prefix would fit.
  while (produced<backlog-1)
    publish(q,clib_min(256u,backlog-1-produced));
  WAIT_FOR(GFW_READ(q->errors)==1);
  memset(q->scratch,0xee,2*GFW_WIDTH);
  assert(async_reserve(q,2)==q->scratch);
  async_publish(q,q->scratch,2);
  assert(GFW_READ(q->lost)==2 && GFW_READ(q->head)==backlog-1);
  assert(!GFW_READ(q->tail) && !GFW_READ(q->uncertain));
  assert(GFW_READ(q->high_water)==backlog-1 && q->capacity==backlog);
  GFW_WRITE(permit,1);
  for(unsigned i=1;i<=4;++i) receive(a,i,256);
  WAIT_FOR(GFW_READ(q->tail)==1024 && GFW_READ(q->peak)==4);

  // The next publish crosses the FIFO's end. Keep the four shared-memory
  // slots busy for longer than an idle poll. A fifth send must wait for ACK.
  for(unsigned i=0;i<4;++i) publish(q,256);
  quiet(a,125);
  assert(!GFW_READ(q->acked) && GFW_READ(q->tail)==1024);
  for(unsigned seq=1;seq<=4;++seq) check_slot(a,seq,256,(seq-1)*256+1);
  unsigned frames=(produced+255)/256;
  for(unsigned i=1;i<=frames;++i) {
    ack(a,i,clib_min(256u,produced-(i-1)*256));
    if(i+4<=frames) receive(a,i+4,clib_min(256u,produced-(i+3)*256));
  }
  WAIT_FOR(GFW_READ(q->acked)==produced);
  assert(produced==received && GFW_READ(q->head)==GFW_READ(q->tail));

  // Short, independently published frames exercise wakeup with outstanding
  // data. The old ACK is stale even though its session is still connected.
  unsigned committed=produced;
  for(unsigned i=1;i<=4;++i) {
    publish(q,i);
    receive(a,frames+i,i);
  }
  publish(q,5);
  quiet(a,15);
  ack(a,frames+1,1);
  receive(a,frames+5,5);
  publish(q,6);
  quiet(a,15);
  ack(a,frames+1,1);
  receive(b,1,6);
  assert(GFW_READ(q->errors)==2 && GFW_READ(q->uncertain)==14);
  assert(GFW_READ(q->acked)==committed+1);
  quiet(b,15);
  ack(b,1,6);
  WAIT_FOR(GFW_READ(q->acked)==committed+7);

  // Correct serial with the wrong length must not confirm any rows.
  publish(q,7);
  receive(b,2,7);
  ack(b,2,6);
  WAIT_FOR(GFW_READ(q->errors)==3);
  assert(GFW_READ(q->uncertain)==21 && GFW_READ(q->acked)==committed+7);
  publish(q,8);
  receive(c,1,8);
  ack(c,1,8);
  WAIT_FOR(GFW_READ(q->acked)==committed+15);
  quiet(c,15);
  assert(produced==received && GFW_READ(q->head)==produced);
  assert(GFW_READ(q->head)==GFW_READ(q->tail));
  assert(GFW_READ(q->acked)+GFW_READ(q->uncertain)==produced);
  assert(GFW_READ(q->lost)==2 && GFW_READ(q->peak)==4 && GFW_READ(q->errors)==3);

  for(unsigned i=0;i<=1;++i) {
    gfw_async_lane *lane=async_lanes[i];
    GFW_WRITE(lane->stopping,1);
    async_notify(lane);
    assert(!pthread_join(lane->sender,NULL));
    close(lane->notify);
  }
  printf("PASS width=%u FIFO=%u acked=%" PRIu64 " uncertain=%" PRIu64
         " lost=%" PRIu64 " errors=%" PRIu64 " peak=%" PRIu64 " duplicates=0\n",
         width,received,q->acked,q->uncertain,q->lost,q->errors,q->peak);
  assert(calls==4);
  for(int i=0;i<3;++i) {
    assert(!munmap((void *)links[i].rx,GFW_RING));
    assert(!close(links[i].peer));
  }
  for(int i=0;i<2;++i) {
    free(async_lanes[i]);
    async_lanes[i]=NULL;
  }
  async_enabled=0;
#ifdef __APPLE__
  for(int i=0;i<pair_count;++i) close(wakepairs[i][1]);
  pair_count=0;
#endif
}

int main(void) {
  qualify(128,GFW_BACKLOG);
  qualify(256,GFW_BACKLOG);
  qualify(256,524288u);
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="gfw-vpp-async-") as work:
    if sys.platform == "darwin":
        fake = Path(work) / "sys/eventfd.h"
        fake.parent.mkdir()
        fake.write_text("/* macOS wakeup shim is in the test harness */\n")
    exe = str(Path(work) / "async")
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-O2",
                    "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-I", work, "-I", str(include), "-x", "c", "-", "-o", exe],
                   input=harness, text=True, check=True)
    subprocess.run([exe], check=True, timeout=30)
