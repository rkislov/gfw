#!/usr/bin/env python3
"""Run with python3 vpp-serial.py. No VPP installation or external sockets."""
import os
from pathlib import Path
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[3] / "deploy/vpp/gfw_audit.c").read_text()
l7 = (Path(__file__).resolve().parents[3] / "deploy/vpp/gfw_l7.h").read_text()


def section(start, end):
    a = source.index(start)
    return source[a:source.index(end, a)]


# Compile the production handshake, commit and entire node. Substitute only
# the VPP environment and the local peer. Use real SCM_RIGHTS and mmap.
harness = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include "gfw_shadow.h"
#define ARRAY_LEN(x) (sizeof(x)/sizeof((x)[0]))
#define PREDICT_FALSE(x) (x)
static gfw_shadow_policy shadow_policy;
static gfw_shadow_stats shadow_stats[3][2];
static gfw_shadow_log shadow_logs[3];
static gfw_shadow_prefilter shadow_filter;
static int shadow_hs, shadow_capture;
#define shadow_tcp_packet(...) assert(0)
#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0
#endif
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uintptr_t uword;
static struct { int *wait_at_barrier; } worker_info;
#define vlib_worker_threads (&worker_info)
#define clib_memcpy memcpy
#define clib_memset memset
#define clib_host_to_net_u32 htonl
#define clib_min(a,b) ((a)<(b)?(a):(b))
static int test_socket(void);
static ssize_t test_ack(int,void *,size_t,int);
#define socket(...) test_socket()
#define connect(...) 0
#define recv test_ack
""" + section("static __thread int fd", "// Optional additional restriction") + r"""
#undef recv
static int peer=-1, old=-1, fresh, refused, stale, channels, decisions, updates;
static u32 sent;
static int test_socket(void) {
  assert(!ring && fd==-1);
  if(old>=0) assert(fcntl(old,F_GETFD)==-1 && errno==EBADF);
  if(peer>=0) {close(peer);peer=-1;}
  if(refused) return -1;
  int pair[2];
#ifdef __APPLE__
  assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
#else
  assert(!socketpair(AF_UNIX,SOCK_SEQPACKET,0,pair));
#endif
  old=pair[0]; peer=pair[1]; fresh=1; channels++; sent=0;
  FILE *file=tmpfile();
  assert(file);
  int tmp=fileno(file);
  assert(!ftruncate(tmp,GFW_RING));
  u8 yes=1;
  struct iovec vec={&yes,1};
  union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buf={0};
  struct msghdr m={.msg_iov=&vec,.msg_iovlen=1,.msg_control=&buf,.msg_controllen=sizeof buf};
  struct cmsghdr *h=CMSG_FIRSTHDR(&m);
  h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(sizeof tmp);
  memcpy(CMSG_DATA(h),&tmp,sizeof tmp);
  assert(sendmsg(peer,&m,0)==1);
  fclose(file);
  return old;
}

static ssize_t test_ack(int s,void *reply,size_t size,int flags) {
  u32 desc[2];
  if(fresh) {
    char hello[9];
    assert(recv(peer,hello,sizeof hello,MSG_DONTWAIT)==8);
    assert(!memcmp(hello,l7_enabled ? "GFWdpi1\x02" : "GFWring\x02",8));
    fresh=0;
  }
  assert(recv(peer,desc,sizeof desc,MSG_DONTWAIT)==8);
  assert(sent!=UINT32_MAX && ntohl(desc[0])==++sent && ntohl(desc[1])==2*GFW_WIDTH);
  u8 *slot=ring+((sent-1)%4)*GFW_SLOT;
  assert(slot[7]==2 && slot[8]==10 && slot[GFW_WIDTH+8]==11);
  if(l7_enabled) {
    assert(slot[0]==5 && slot[6]==1 && slot[128]==2);
    assert(slot[256]==5 && slot[262]==1 && slot[256+128]==3);
  }
  if(stale) desc[0]=htonl(UINT32_MAX);
  assert(send(peer,desc,sizeof desc,0)==8);
  return recv(s,reply,size,flags);
}

typedef struct { u32 thread_index; } vlib_main_t;
typedef struct { u32 errors[5]; } vlib_node_runtime_t;
typedef struct { int n_vectors; u32 ids[2]; } vlib_frame_t;
typedef struct { u32 sw_if_index[1]; u8 data[64]; int current_length,error; } vlib_buffer_t;
static vlib_buffer_t bufs[2];
static u16 out[2];
static u32 wan=1,lan=2;
static int ips_page;
static u32 ips_wrong_worker;
static struct { u64 issued; } ips_gate[2];
""" + l7[l7.index("static inline int gfw_flow_lock"):l7.index("static inline uint8_t gfw_l7_lower")] + section("static int return_side", "static clib_error_t *\nset_return_side") + r"""
typedef struct { u8 scratch[65536]; } gfw_async_lane;
static int async_enabled;
static gfw_async_lane *async_lanes[33];
static int published;
static u8 *async_reserve(gfw_async_lane *q,unsigned n){assert(n<=256);return q->scratch;}
static void async_publish(gfw_async_lane *q,const u8 *rows,int n){assert(rows==q->scratch && n==(ips_page && !l7_enabled ? 1 : 2));published+=n;}
static struct {int head;} egress[2];
static int decide(u8 *r){ decisions++;return 1; }
static void gfw_l7_apply(u8 *ip, size_t length, u64 now, u8 *row) {
  assert(length==48 && ip[0]==0x45);
  row[128]=row[8]==10?2:3;
}
static int tracked_match(u8 *r,int commit){
  if (ips_page) {
    assert(!commit); // never create, refresh or reset state on IPS TX
    return state_match(r, 0);
  }
  assert(commit && r[7]==2 && r[8]==10+(l7_enabled?0:updates%2));
  updates++;
  return 1;
}
#define VLIB_FRAME_SIZE 256
#define VLIB_NODE_FN(name) int name
#define VLIB_TX 0
#define VLIB_RX 0
#define vlib_frame_vector_args(f) ((f)->ids)
#define vlib_get_buffer(vm,i) (&bufs[i])
#define vlib_prefetch_buffer_header(b,f) ((void)0)
#define vlib_buffer_get_current(b) ((b)->data)
#define vnet_buffer(b) (b)
#define vnet_feature_next_u16(n,b) (*(n)=1)
#define vlib_buffer_length_in_chain(vm,b) ((b)->current_length)
#define vlib_buffer_enqueue_to_next(vm,node,ids,next,n) memcpy(out,next,(n)*sizeof(u16))
#define state_match tracked_match
""" + section("static inline uword\ngfw_audit_frame", "VLIB_REGISTER_NODE (gfw_audit_node)") + r"""
#undef state_match
""" + section("static struct __attribute__((aligned(64))) { u64 seen, invalid;", "static char *ips_return_errors") + r"""
static void frame(int success) {
  vlib_main_t vm={2};
  vlib_node_runtime_t node={{1,2,3}};
  vlib_frame_t f={2,{0,1}};
  int before=updates,checked=decisions;
  assert(gfw_audit_node(&vm,&node,&f)==2);
  assert(decisions==checked+2 && updates==before+(ips_page ? 0 : (l7_enabled?1:2)*success));
  assert(out[0]==success && out[1]==(success && !l7_enabled));
}

int main(void) {
  return_side=1;
  int barrier=0;
  worker_info.wait_at_barrier=&barrier;
  for(int i=0;i<2;i++){
    vlib_buffer_t *b=bufs+i;
    b->sw_if_index[0]=wan;
    b->current_length=62;
    b->data[12]=8;b->data[14]=0x45;b->data[17]=48;b->data[23]=17;b->data[26]=10+i;
  }
  frame(1);
  assert(serial==1 && channels==1);
  sent=serial=UINT32_MAX-2;
  frame(1); frame(1);
  assert(serial==UINT32_MAX && channels==1 && ring);
  frame(1);
  assert(serial==1 && channels==2);
  frame(1);
  assert(serial==2 && channels==2);
  sent=serial=UINT32_MAX-1;
  frame(1);
  stale=1; frame(0);
  assert(!ring && fd==-1 && channels==3);
  stale=0; frame(1);
  sent=serial=UINT32_MAX-1;
  frame(1);
  refused=1; frame(0);
  assert(!ring && fd==-1);
  refused=0; frame(1);
  assert(serial==1 && channels==5);
  l7_enabled=1;
  frame(1);
  assert(serial==1 && channels==6 && mapped_length==4*256*256);
  stale=1; frame(0);
  assert(!ring && fd==-1);
  stale=0; frame(1);
  assert(serial==1 && channels==7);
  close_ring(); close(peer);
  gfw_async_lane async;
  async_lanes[1]=&async;
  async_lanes[2]=&async;
  async_enabled=refused=1;
  frame(1);
  assert(published==2 && !ring && fd==-1 && channels==7);
  assert(!shadow_stats[2][0].checked && !shadow_stats[2][0].skipped);
  // The first UDP packet matches a shadow drop. L7 blocks the second.
  // The real IPS must still receive the first and only the first.
  shadow_policy.count=1;
  shadow_capture=1;
  shadow_policy.drops=1;
  shadow_policy.rules[0]=(gfw_shadow_rule){.sid=7,.action=2,.size=1,.content={'x'}};
  ips_page=1;
  for(int i=0;i<2;i++) {
    bufs[i].sw_if_index[0]=lan;
    bufs[i].data[39]=28;
    bufs[i].data[61]='x';
  }
  // The ACL admits an initiator. No memif RX means the IPS discarded it:
  // there must be no reverse state until an actual return is observed.
  vlib_main_t vm={1};
  vlib_node_runtime_t node={{1,2,3}};
  vlib_frame_t one={1,{0}};
  u8 *eth=bufs[0].data;
  eth[26]=11; eth[30]=10; eth[35]=53; eth[37]=42;
  bufs[0].sw_if_index[0]=wan;
  l7_enabled=0;
  assert(gfw_audit_node(&vm,&node,&one)==1 && out[0]==1);
  u8 reverse[120]={0};
  reverse[1]=1; reverse[2]=4; reverse[3]=17; reverse[8]=10; reverse[24]=11;
  reverse[41]=42; reverse[43]=53;
  assert(!state_match(reverse,0));
  vm.thread_index=2;
  bufs[0].sw_if_index[0]=lan;
  // A fragment, truncation and a mismatched UDP length must not open state.
  eth[20]=32;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && !out[0]);
  eth[20]=0; bufs[0].current_length--;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && !out[0]);
  bufs[0].current_length++; eth[39]--;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && !out[0]);
  assert(!state_match(reverse,0) && ips_checked[0].invalid==3);
  eth[39]++;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && out[0]);
  assert(ips_checked[0].seen==1 && state_match(reverse,0));
  // TCP requires SYN. A later RST may remove state only on IPS return.
  eth[23]=reverse[3]=6; eth[46]=0x50; eth[47]=16; reverse[119]=16;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && out[0] && !state_match(reverse,0));
  eth[47]=2;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && out[0] && state_match(reverse,0));
  eth[47]=4; vm.thread_index=1;bufs[0].sw_if_index[0]=wan;
  assert(gfw_audit_node(&vm,&node,&one)==1 && out[0] && state_match(reverse,0));
  vm.thread_index=2;bufs[0].sw_if_index[0]=lan;
  assert(gfw_ips_return_node(&vm,&node,&one)==1 && out[0] && !state_match(reverse,0));
  // Restore reverse UDP and verify pre-IPS observations for permitted traffic.
  eth[23]=17;eth[26]=10;eth[30]=11;eth[35]=42;eth[37]=53;
  l7_enabled=1;
  assert(shadow_stats[1][0].checked==1 && shadow_stats[1][0].skipped==1);
  frame(1);
  assert(ips_gate[1].issued==1 && ips_gate[0].issued==2 && !ips_wrong_worker);
  assert(shadow_stats[2][1].checked==1 && shadow_stats[2][1].would_drop==1);
  assert(shadow_stats[2][1].hits[0]==1 && !shadow_stats[2][0].checked);
  assert(shadow_logs[2].used==1 && shadow_logs[2].events[0].mask==1 &&
         shadow_logs[2].events[0].side==1);
  puts("PASS VPP serial rollover, final state update, fresh handshake, stale ACK, reconnect failure");
}
"""

with tempfile.TemporaryDirectory(prefix="gfw-vpp-serial-") as work:
    exe = str(Path(work) / "rollover")
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-O2",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-I", str(Path(__file__).resolve().parents[3] / "deploy/vpp"),
                    "-x", "c", "-", "-o", exe], input=harness, text=True, check=True)
    subprocess.run([exe], check=True, timeout=15)
