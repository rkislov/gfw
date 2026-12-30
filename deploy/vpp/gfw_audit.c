// GFW inline fabric. The Linux FORWARD record includes denied packets.
// This second, independent record proves arrival at the VPP output arc.
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "GFW durable egress audit",
};

// Each VPP thread owns a separate ordered ACK channel. Each message contains 1..256
// fixed size records. No packet payload is passed to the collector.
static u32 wan = ~0, lan = ~0;
#include "gfw_policy.h"
static __thread int fd = -1;
#define GFW_SLOT (256*128)
#define GFW_RING (4*GFW_SLOT)
static __thread u8 *ring;
static __thread u32 serial;
// State contention must not stall an entire VPP worker indefinitely.
static u64 state_contention;

static int
retry_receive (u8 worker, unsigned attempt, unsigned limit)
{
  if (errno!=EAGAIN && errno!=EINTR) return 0;
  if (attempt>=limit-1) return 0;
  // Let the dispatch loop honour a management barrier. A failed
  // exchange always discards its channel and rejects its entire frame.
  return !worker || !*vlib_worker_threads->wait_at_barrier;
}

static int
open_ring (u8 worker)
{
  u8 hello[8] = {'G','F','W','r','i','n','g',worker}, result = 0;
  struct iovec vec = { .iov_base = &result, .iov_len = 1 };
  union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
  struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
                        .msg_control = control.bytes, .msg_controllen = sizeof control };
  if (send(fd, hello, 8, MSG_NOSIGNAL)!=8) return 0;
  for (unsigned tries=0;;tries++) {
    msg.msg_controllen=sizeof control;
    ssize_t rc=recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (rc==1) break;
    if (rc>=0 || !retry_receive(worker,tries,40)) return 0;
  }
  struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
  if (!h || h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS)
    return 0;
  int mapped;
  clib_memcpy(&mapped,CMSG_DATA(h),sizeof mapped);
  struct stat st;
  int valid = result==1 && !(msg.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) &&
              h->cmsg_len==CMSG_LEN(sizeof(int)) &&
              !fstat(mapped,&st) && st.st_size==GFW_RING;
  void *addr = valid ? mmap(0,GFW_RING,PROT_READ|PROT_WRITE,MAP_SHARED,mapped,0) : MAP_FAILED;
  close(mapped);
  if (addr==MAP_FAILED) return 0;
  ring=addr;
  serial=0;
  return 1;
}
static int
commit_frame (u8 *rows, int bytes)
{
  if (fd < 0)
    {
      struct sockaddr_un sa = { .sun_family = AF_UNIX,
                                .sun_path = "/run/gfw-agent/vpp-audit/vpp.sock" };
      // Wait through transient fsync stalls, without retrying an ambiguous
      // transaction. Discard its socket on timeout to fence any late ACK.
      // VPP's release-build barrier deadline is one second. A worker
      // blocked in the kernel cannot participate. Never enter a barrier
      // in the middle of a frame, or release a frame without an ACK.
      struct timeval tv = { .tv_usec = 100000 };
      fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
      if (fd < 0)
        return 0;
      if (setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) ||
          setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) ||
          connect (fd, (void *) &sa, sizeof sa) || !open_ring(rows[7]))
        goto fail;
    }
  if (++serial==0 || bytes<=0 || bytes>GFW_SLOT) goto fail;
  u32 desc[2] = { clib_host_to_net_u32(serial), clib_host_to_net_u32(bytes) }, ack[2];
  clib_memcpy(ring + ((serial-1)%4)*GFW_SLOT,rows,bytes);
  // Retry only the read, never an ambiguous transaction.
  ssize_t rc;
  rc=send(fd,desc,sizeof desc,MSG_NOSIGNAL);
  if (rc!=sizeof desc) goto fail;
  for (unsigned tries=0;;tries++) {
    rc=recv(fd,ack,sizeof ack,MSG_TRUNC);
    if (rc>=0) break;
    if (!retry_receive(rows[7],tries,80)) goto fail;
  }
  if (rc==sizeof ack && ack[0]==desc[0] && ack[1]==desc[1])
    return 1;
fail:
  if (ring) { munmap(ring,GFW_RING); ring=0; }
  close (fd);
  fd = -1;
  return 0;
}

// Optional additional restriction for routed, untranslated TCP/UDP.
// Only a durably audited, ACL-permitted initiator can open a return path.
// The reverse ACL still runs for every packet. Linux owns full conntrack.
#ifdef GFW_TEST_TICKETS
// Only enabled by the isolated, fixed-MAC qualification fabric.
// This is transport metadata, never a permission or an ACK.
static int private_veth;
static clib_error_t *
enable_test_tags (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (wan==~0u || private_veth || !unformat(input,"fixed-veth"))
    return clib_error_return(0,"expected fixed-veth after gfw audit");
  private_veth=1;
  vlib_cli_output(vm,"GFW private tickets");
  return 0;
}
VLIB_CLI_COMMAND(gfw_ticket_command,static) = {
 .path="gfw test-tickets", .short_help="gfw test-tickets fixed-veth", .function=enable_test_tags,
};
#endif
static int return_side = -1;
typedef struct { u8 tuple[38]; u64 until; } gfw_state;
typedef struct { u8 lock; gfw_state ways[4]; } gfw_bucket;
static gfw_bucket states[16384];

static int
state_match (const u8 *r, int commit)
{
  u8 key[38] = {r[2],r[3]};
  int reverse = return_side == r[1];
  for (int i=0;i<2;i++) {
    clib_memcpy(key+2+i*16,r+8+(i^reverse)*16,16);
    clib_memcpy(key+34+i*2,r+40+(i^reverse)*2,2);
  }
  u32 hash=2166136261u;
  for (int i=0;i<sizeof key;i++) hash=(hash^key[i])*16777619u;
  gfw_bucket *b=&states[hash%ARRAY_LEN(states)];
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC,&ts)) return 0;
  u64 now=ts.tv_sec;
  u8 flags=r[119];
  int tcp=r[3]==6;
  // Only an initial SYN creates TCP state. A reverse bare SYN is never a reply.
  if (tcp && reverse && !(flags & (16|4))) return 0;
  for (unsigned spins=0; __atomic_test_and_set(&b->lock,__ATOMIC_ACQUIRE); spins++) {
    if (spins == 4095) {
      __atomic_fetch_add(&state_contention,1,__ATOMIC_RELAXED);
      // A lookup fails closed, an update cannot create unaudited state.
      return 0;
    }
    CLIB_PAUSE();
  }
  gfw_state *slot=b->ways;
  int hit=0;
  for (int i=0;i<4;i++) {
    gfw_state *s=b->ways+i;
    if (s->until>now && !memcmp(s->tuple,key,sizeof key)) {
      slot=s; hit=1; break;
    }
    if (s->until<slot->until) slot=s;
  }
  // Do not open or extend state until the whole audit frame is durable.
  // An accepted reverse packet may refresh a live entry, never create it.
  if (commit && (hit || (!reverse && (!tcp || (flags & (2|16|4|1))==2)))) {
    clib_memcpy(slot->tuple,key,sizeof key);
    slot->until=tcp && (flags&4) ? 0 : now+(tcp ? 300 : 60);
  }
  __atomic_clear(&b->lock,__ATOMIC_RELEASE);
  return hit;
}

static clib_error_t *
set_return_side (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  int side;
  if (unformat(input,"wan")) side=0;
  else if (unformat(input,"lan")) side=1;
  else return clib_error_return(0,"expected wan or lan");
  if (return_side!=-1 || wan==~0u)
    return clib_error_return(0,"configure once after gfw audit");
  return_side=side;
  vlib_cli_output(vm,"GFW return %s",side?"lan":"wan");
  return 0;
}
VLIB_CLI_COMMAND(gfw_guard_command,static) = {
  .path="gfw return-only", .short_help="gfw return-only <wan|lan>", .function=set_return_side,
};

static char *errors[] = { "GFW audit unavailable", "GFW unsupported frame", "GFW policy deny" };
VLIB_NODE_FN (gfw_audit_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                               vlib_frame_t *frame)
{
  u32 *ids = vlib_frame_vector_args (frame);
  u16 next[VLIB_FRAME_SIZE], slots[VLIB_FRAME_SIZE];
  u8 rows[VLIB_FRAME_SIZE*128];
  const int width = 128;
  int n = 0;
  for (int i = 0; i < frame->n_vectors; i++)
    {
      // Prefetch only within this frame. Every packet still traverses the
      // ordered ACL and the frame cannot leave before durable confirmation.
      if (i + 4 < frame->n_vectors) {
        vlib_buffer_t *ahead = vlib_get_buffer(vm,ids[i+4]);
        vlib_prefetch_buffer_header(ahead,LOAD);
        __builtin_prefetch(vlib_buffer_get_current(ahead),0,1);
      }
      vlib_buffer_t *b = vlib_get_buffer (vm, ids[i]);
      u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
      u8 *eth = vlib_buffer_get_current (b);
      vnet_feature_next_u16 (&next[i], b);
      if (b->current_length < 14 || (tx != wan && tx != lan))
        goto invalid;
      if (eth[12] == 8 && eth[13] == 6) // ARP
        continue;
      u8 *ip = eth + 14;
      int v4 = eth[12] == 8 && eth[13] == 0;
      if ((!v4 && !(eth[12] == 0x86 && eth[13] == 0xdd)) ||
          b->current_length < 14 + (v4 ? 20 : 40) ||
          ip[0] >> 4 != (v4 ? 4 : 6))
        goto invalid;
      int off = v4 ? (ip[0] & 15) * 4 : 40;
      int len = v4 ? ip[2]*256 + ip[3] : 40 + ip[4]*256 + ip[5];
      if (off < 20 || len < off || len > 65535 ||
          len + 14 > vlib_buffer_length_in_chain (vm, b))
        goto invalid;
      u8 *r = rows+n*width;
      clib_memset (r, 0, width);
      r[0] = 3; // wire version
      r[1] = tx == lan;
      r[2] = v4 ? 4 : 6;
      r[3] = v4 ? ip[9] : ip[6];
      r[4] = len >> 8;
      r[5] = len;
      clib_memcpy (r+8, ip+(v4 ? 12 : 8), v4 ? 4 : 16);
      clib_memcpy (r+24, ip+(v4 ? 16 : 24), v4 ? 4 : 16);
      if ((r[3] == 6 || r[3] == 17) && (!v4 || (!(ip[6]&31) && !ip[7])))
        {
          if (off+4 > len || 14+off+4 > b->current_length)
            goto invalid;
          clib_memcpy (r+40, ip+off, 4);
        }
      u32 index = clib_host_to_net_u32 (tx);
      clib_memcpy (r+44, &index, 4);
        {
          r[7] = vm->thread_index;
          // Match traffic.HeaderTrace. No packet marks or payload copies.
          u8 *tag = r+112, *l4 = ip+off;
          int avail = clib_min (len, b->current_length-14) - off;
          if (!(v4 && ((ip[6]&63) || ip[7])) &&
              ((r[3] == 6 && avail >= 14) ||
               ((r[3] == 1 || r[3] == 58 || r[3] == 17 || r[3] == 89 || r[3] == 112) && avail >= 8)))
            {
              tag[0]=r[2]; tag[1]=r[3];
              if (v4) clib_memcpy(tag+2,ip+2,4);
              else {
                clib_memcpy(tag+2,ip+4,2);
                tag[4]=ip[1]&15;
                clib_memcpy(tag+5,ip+2,2);
              }
              if (r[3] == 6) {
                tag[7]=l4[13];
                clib_memcpy(tag+8,l4+4,8);
              } else if (r[3] == 17) {
                if (avail>=20 && ((!l4[0] && l4[1]==53) || (!l4[2] && l4[3]==53))) {
                  clib_memcpy(tag+8,l4+8,2);
                  tag[10]=l4[10]&128;
                }
              } else if (r[3] == 89) {
                clib_memcpy(tag+8,l4,2);
                clib_memcpy(tag+10,l4+4,4);
              } else if (r[3] == 112) {
                clib_memcpy(tag+8,l4,4);
              } else {
                clib_memcpy(tag+8,l4,2);
                clib_memcpy(tag+10,l4+6,2);
              }
            }
          // Never interpret an unknown fragment or extension as a wildcard permit.
          if ((egress[r[1]].head || return_side!=-1) &&
              ((v4 && ((ip[6]&63) || ip[7])) ||
               (!v4 && (r[3]==0 || r[3]==43 || r[3]==44 || r[3]==51 || r[3]==60))))
            {
              r[6] = 2;
              clib_memcpy (r+48,"@unsupported",12);
            }
          else
            r[6] = decide (r);
          if (r[6]!=2 && return_side==r[1] && (r[3]==6 || r[3]==17) &&
              (!tag[0] || !state_match(r,0)))
            {
              r[6]=2;
              clib_memset(r+48,0,64);
              clib_memcpy(r+48,"@state",6);
            }
          if (r[6] == 2)
            {
              b->error = node->errors[2];
              next[i] = 0;
            }
        }
#ifdef GFW_TEST_TICKETS
      if (private_veth) {
        r[0]=4;
        if (eth[6]==2 && eth[7]==0xfe && (eth[8]>>4)==10) {
          // The original trace prefix is family, protocol and IP length
          // (IPv6 payload length). All are already in the row header.
          if (r[112]) clib_memcpy(r+112,eth+8,4);
          clib_memset(eth+8,0,3);
          eth[11]=1+r[1];
        }
      }
#endif
      slots[n++] = i;
      continue;
invalid:
      b->error = node->errors[1];
      next[i] = 0;
    }
  if (n && !commit_frame (rows, n*width))
    for (int j = 0; j < n; j++)
      {
        int i = slots[j];
        vlib_get_buffer (vm, ids[i])->error = node->errors[0];
        next[i] = 0;
      }
  else if (return_side!=-1)
    for (int j=0;j<n;j++)
      {
        u8 *r=rows+j*width;
        if (r[6]!=2 && r[112] && (r[3]==6 || r[3]==17))
          state_match(r,1);
      }
  vlib_buffer_enqueue_to_next (vm, node, ids, next, frame->n_vectors);
  return frame->n_vectors;
}
VLIB_REGISTER_NODE (gfw_audit_node) = {
  .name = "gfw-audit",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
  .n_next_nodes = 1,
  .next_nodes = { [0] = "error-drop" },
};
VNET_FEATURE_INIT (gfw_audit_feature, static) = {
  .arc_name = "interface-output", .node_name = "gfw-audit",
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};

static clib_error_t *
enable (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 a, b;
  if (vlib_num_workers () > 32 || wan != ~0 ||
      !unformat (input, "%U %U", unformat_vnet_sw_interface, vnet_get_main (), &a,
                  unformat_vnet_sw_interface, vnet_get_main (), &b) || a == b)
    return clib_error_return (0, "expected two distinct ports and at most 32 workers");
  if (vnet_feature_enable_disable ("interface-output","gfw-audit",a,1,0,0))
    return clib_error_return (0, "cannot attach WAN");
  if (vnet_feature_enable_disable ("interface-output","gfw-audit",b,1,0,0))
    {
      vnet_feature_enable_disable ("interface-output","gfw-audit",a,0,0,0);
      return clib_error_return (0, "cannot attach LAN");
    }
  wan = a;
  lan = b;
  vlib_cli_output (vm, "GFW audit enabled");
  return 0;
}
VLIB_CLI_COMMAND (gfw_audit_command, static) = {
  .path = "gfw audit", .short_help = "gfw audit <wan> <lan>", .function = enable,
};

// Query live feature arcs, not just the startup configuration. A disabled
// output feature would allow traffic to pass without the durable ACK.
static clib_error_t *
show_audit (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (wan == ~0u || lan == ~0u ||
      vnet_feature_is_enabled ("interface-output", "gfw-audit", wan) != 1 ||
      vnet_feature_is_enabled ("interface-output", "gfw-audit", lan) != 1)
    return clib_error_return (0, "missing GFW output feature");
  if (unformat(input,"contention"))
    vlib_cli_output(vm,"GFW state contention %llu",
        (unsigned long long)__atomic_load_n(&state_contention,__ATOMIC_RELAXED));
  else if (unformat(input,"return-only"))
    vlib_cli_output(vm,"GFW return %s",return_side==-1?"off":return_side?"lan":"wan");
  else if (unformat(input, "images"))
    vlib_cli_output (vm, "GFW images wan %s lan %s",
                     egress[0].count ? egress[0].digest : "-",
                     egress[1].count ? egress[1].digest : "-");
  else
    vlib_cli_output (vm, "GFW audit wan %u lan %u", egress[0].count, egress[1].count);
  return 0;
}
VLIB_CLI_COMMAND (gfw_show_audit_command, static) = {
  .path = "show gfw audit", .short_help = "show gfw audit", .function = show_audit,
};
