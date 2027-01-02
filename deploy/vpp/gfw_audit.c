#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
// GFW_VPP_JOURNAL is the standalone, isolated two-port module. It has
// no test identity reader, replay command, payload samples or IPC writer.
#ifdef GFW_VPP_JOURNAL
#if defined(GFW_TEST_IDENTITY) || defined(GFW_TEST_TICKETS) || defined(GFW_L7_COMPARE)
#error "Embedded journal cannot include trial packet instrumentation"
#endif
#define GFW_NATIVE_LAB 1
#define GFW_VPP_WAL 1
#define GFW_WAL_PACKET_V1 1
#include <sys/random.h>
#endif
// GFW policy and audit at a VPP output arc. In the direct IPS path this
// records a decision before memif transmission, not an IPS verdict or TX receipt.
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
static int l7_rule_exists (unsigned, const uint8_t *);
#define GFW_L7_CHECK_RULE l7_rule_exists
#include "gfw_l7.h"
#include <vppinfra/callback.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/hash/hash.h>
#include "gfw_memif.h"
#include "gfw_shadow.h"
#include "gfw_shadow_tcp.h"
#include "gfw_shadow_hs.h"
#ifdef GFW_NATIVE_LAB
#if !defined(GFW_TEST_IDENTITY) && !defined(GFW_VPP_JOURNAL)
#error "Select an embedded journal or the isolated identity fixture"
#endif
#include <stdio.h>
#endif

static void
gfw_memif_tx (void **frames, u32 *hashes, u32 count)
{
  for (u32 i = 0; i < count; i++)
    hashes[i] = gfw_memif_hash (frames[i]);
}

// This hash is selected explicitly for the two private memif ports only.
VNET_REGISTER_HASH_FUNCTION (gfw_memif_tx, static) = {
  .name = "gfw-ips-sym",
  .description = "GFW direct IPv4 bidirectional IPS queues",
  .priority = 0,
  .function[VNET_HASH_FN_TYPE_ETHERNET] = gfw_memif_tx,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "GFW durable egress audit",
};

// Each VPP thread owns a separate ordered ACK channel. Each message contains 1..256
// fixed size records. No packet payload is passed to the collector.
static u32 wan = ~0, lan = ~0;
#include "gfw_policy.h"
// Validate the installed image as well as the compiler input. Never
// silently skip an unknown or non-transport L7 binding. A single rule
// can expand to several prefixes, ports and IP families under the same ID.
static int
l7_transport_exists (unsigned side, const u8 *id, unsigned proto)
{
  if (side > 1) return 0;
  const gfw_acl_t *a = &egress[side];
  int found = 0;
  for (u32 i = 0; i < a->count; i++) {
    const u8 *r = a->rules + a->width*i;
    if (memcmp(r+40,id,64)) continue;
    if (proto && (r[0]!=4 || r[1]!=proto)) return 0;
    if (!r[4] || (r[1]!=6 && r[1]!=17)) return 0;
    found = 1;
  }
  return found;
}

static int
l7_rule_exists (unsigned side,const u8 *id)
{
#ifdef GFW_NATIVE_LAB
  return l7_transport_exists(side,id,17);
#else
  return l7_transport_exists(side,id,0);
#endif
}

static char l7_digest[65];
static clib_error_t *
show_l7 (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (unformat(input,"waits")) {
    vlib_cli_output(vm, "GFW L7 waits %llu timeouts %llu",
        (unsigned long long)__atomic_load_n(&gfw_l7_waits,__ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&gfw_l7_timeouts,__ATOMIC_RELAXED));
    return 0;
  }
  vlib_cli_output (vm, "GFW L7 %s", l7_digest[0] ? l7_digest : "-");
  return 0;
}
VLIB_CLI_COMMAND(gfw_show_l7,static) = {
  .path="show gfw l7", .short_help="show gfw l7", .function=show_l7,
};

static int l7_enabled;
#define GFW_WIDTH (l7_enabled ? 256 : 128)
static uint64_t state_contention, state_waits;

#ifndef GFW_VPP_WAL
static __thread int fd = -1;
static __thread size_t mapped_length;
#define GFW_SLOT (256*GFW_WIDTH)
#define GFW_RING (4*GFW_SLOT)
static __thread u8 *ring;
static __thread u32 serial;

static void
close_ring (void)
{
  if (ring) munmap(ring,mapped_length);
  if (fd >= 0) close(fd);
  ring=0;
  fd=-1;
  serial=0;
}

static int
retry_receive (u8 worker, unsigned attempt, unsigned limit)
{
  if (errno!=EAGAIN && errno!=EINTR) return 0;
  if (attempt>=limit-1) return 0;
  // Let the dispatch loop honour a management barrier. A failed
  // exchange always discards its channel and rejects its entire frame.
  // A barrier may arrive during a durable WAL sync. Allow at most
  // two more 100 ms receive windows, still below the 1 s barrier
  // deadline. Never send the descriptor twice or infer success.
  return !worker || !*vlib_worker_threads->wait_at_barrier || attempt < 2;
}

static int
open_ring (u8 worker)
{
  u8 hello[8] = {'G','F','W','r','i','n','g',worker}, result = 0;
  if (l7_enabled) clib_memcpy(hello,"GFWdpi1",7);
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
  mapped_length=GFW_RING;
  serial=0;
  return 1;
}
static int
connect_ring (u8 worker)
{
  struct sockaddr_un sa = { .sun_family = AF_UNIX,
                            .sun_path = "/run/gfw-agent/vpp-audit/vpp.sock" };
  // Wait through transient fsync stalls, without retrying an ambiguous
  // transaction. Discard its socket on timeout to fence any late ACK.
  struct timeval tv = { .tv_usec = 100000 };
  fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return 0;
  if (!setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) &&
      !setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) &&
      !connect (fd, (void *) &sa, sizeof sa) && open_ring(worker))
    return 1;
  close_ring();
  return 0;
}

static int
commit_frame (u8 *rows, int bytes)
{
  if (!ring || serial==UINT32_MAX || bytes<=0 || bytes>GFW_SLOT ||
      rows != ring + (serial%4)*GFW_SLOT) goto fail;
  ++serial;
  u32 desc[2] = { clib_host_to_net_u32(serial), clib_host_to_net_u32(bytes) }, ack[2];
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
  close_ring();
  return 0;
}

#endif // !GFW_VPP_WAL
#ifdef GFW_VPP_JOURNAL
static int journal_ready(void);
static u64 journal_revision;
#endif
// Optional additional restriction for routed, untranslated TCP/UDP.
#include "gfw_async.h"
#ifdef GFW_VPP_WAL
#include "gfw_wal_native.h"
#endif

static clib_error_t *
wal_async (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 backlog=GFW_BACKLOG;
#ifdef GFW_VPP_JOURNAL
  u64 revision=0;
  if (async_enabled || !journal_ready() || !unformat(input,"revision %llu",&revision) ||
      !revision || revision>INT64_MAX)
    return clib_error_return(0,"load both ACLs, return-only LAN, L7 and native IPS, then supply revision");
  journal_revision=revision;
  backlog=GW_GIB_ROWS;
  int huge=1;
  if (unformat_check_input(input)!=UNFORMAT_END_OF_INPUT)
    return clib_error_return(0,"expected revision only, 1 GiB HugeTLB event ring required");
#else
#ifdef GFW_VPP_WAL
  int huge=unformat(input,"huge");
#endif
  if (unformat_check_input(input)!=UNFORMAT_END_OF_INPUT &&
      (!unformat(input,"backlog %u",&backlog) ||
       unformat_check_input(input)!=UNFORMAT_END_OF_INPUT))
    return clib_error_return(0,"expected optional backlog size");
#endif
#ifdef GFW_VPP_WAL
  if (!egress[0].head || !egress[1].head || !gw_start(vlib_num_workers(),backlog,huge))
    return clib_error_return(0,"native VPP WAL unavailable, inspect pending segments");
#else
  if (!egress[0].head || !egress[1].head || !async_start(vlib_num_workers(),backlog))
    return clib_error_return(0,"enable async once after both policies and L7");
#endif
  vlib_cli_output(vm,"GFW WAL async");
  return 0;
}
VLIB_CLI_COMMAND(gfw_wal_command,static) = {
  .path="gfw wal-async", .function=wal_async,
#ifdef GFW_VPP_JOURNAL
  .short_help="gfw wal-async revision <positive number> (requires 529 x 2 MiB HugeTLB)",
#elif defined(GFW_VPP_WAL)
  .short_help="gfw wal-async [huge] [backlog <32768|524288|4194304 (huge only)>]",
#else
  .short_help="gfw wal-async [backlog <32768..524288, power of two>]",
#endif
};
#ifdef GFW_VPP_JOURNAL
// Only the explicit shutdown CLI can lower these dedicated data ports.
// A CLI worker barrier separates the final ingress frame from the sample.
// Never wait for disk, HTTP or a pthread join under the graph barrier.
static clib_error_t *
journal_shutdown(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  u32 pid;
  if (!unformat(input,"pid %u",&pid) || pid!=(u32)getpid() ||
      unformat_check_input(input)!=UNFORMAT_END_OF_INPUT)
    return clib_error_return(0,"expected pid of this VPP process");
  vnet_main_t *vnm=vnet_get_main();
  if (!async_enabled || !gw.lane || wan==~0u || lan==~0u ||
      !vnet_sw_interface_is_valid(vnm,wan) || !vnet_sw_interface_is_valid(vnm,lan))
    return clib_error_return(0,"GFW journal or data ports unavailable");
  u32 ports[]={wan,lan};
  for (unsigned i=0;i<2;i++) {
    vnet_sw_interface_t *si=vnet_get_sw_interface(vnm,ports[i]);
    if (si->flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) {
      clib_error_t *e=vnet_sw_interface_set_flags(vnm,ports[i],
                                  si->flags & ~VNET_SW_INTERFACE_FLAG_ADMIN_UP);
      if (e) return e;
    }
  }
  if (vnet_sw_interface_is_admin_up(vnm,wan) || vnet_sw_interface_is_admin_up(vnm,lan))
    return clib_error_return(0,"could not quiesce GFW ports");
  GFW_WRITE(gw.draining,1);
  gfw_async_lane *q=gw.lane;
  u64 head=GFW_READ(q->head),acked=GFW_READ(q->acked),tail=GFW_READ(q->tail);
  u64 flight=GFW_READ(gw.flight);
  unsigned fence=GFW_READ(gw.fence_error);
  // acked is incremented only after readback and the unlink fence.
  int done=acked==head && head==tail && !flight && !fence;
  vlib_cli_output(vm,"GFW shutdown pid=%u ports=down state=%s received=%llu durable=%llu confirmed=%llu flight=%llu lost=%llu fence=%u",
    pid,done?"ready":"waiting",(unsigned long long)head,(unsigned long long)tail,
    (unsigned long long)acked,(unsigned long long)flight,(unsigned long long)GFW_READ(q->lost),fence);
  return 0;
}
VLIB_CLI_COMMAND(gfw_stop_command,static) = {
  .path="gfw journal shutdown", .short_help="gfw journal shutdown pid <vpp-pid>",
  .function=journal_shutdown,
};
#endif
static clib_error_t *
show_wal (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
#ifdef GFW_VPP_WAL
#ifdef GFW_VPP_JOURNAL
  if (async_enabled && unformat(input,"cpu")) {
    if (!gw_cpu.n) { vlib_cli_output(vm,"GFW cpu manual");return 0; }
    unsigned busy=GFW_READ(gw_cpu.busy);
    vlib_cli_output(vm,"GFW cpu auto memory=%u pool=%u owner=%u busy=%u encoders=%u,%u upload=%u pps=%llu mbps=%llu changes=%u errors=%u",
      gw_cpu.memory,gw_cpu.n,gw_cpu.cpu[1],busy,gw_target(GW_EVEN,busy),gw_target(GW_ODD,busy),gw_target(GW_CPU_INSERT,busy),
      (unsigned long long)GFW_READ(gw_cpu.pps),(unsigned long long)GFW_READ(gw_cpu.mbps),GFW_READ(gw_cpu.changes),GFW_READ(gw_cpu.errors));
    return 0;
  }
  if (async_enabled && unformat(input,"journal")) {
    vlib_cli_output(vm,"GFW journal backend=vpp collector=none table=%s revision=%llu run=%s pipeline=%u uploaders=%u",
                    GW_DEST,journal_revision,gw.run,gw.pipeline,gw_uploaders());
    return 0;
  }
#endif
  if (async_enabled && unformat(input,"format")) {
    vlib_cli_output(vm,"GFW WAL backend=VPP encoding=%s upload=sendfile",gw.native_format?"Native":"RowBinary");
    return 0;
  }
  if (async_enabled && unformat(input,"queue")) {
    gfw_async_lane *q=gw.lane;
    u64 ack=GFW_READ(q->acked), tail=GFW_READ(q->tail), head=GFW_READ(q->head);
    vlib_cli_output(vm,"GFW queue capacity=%u row_bytes=256 huge_kib=%llu in_ram=%llu on_disk=%llu acked=%llu",
                    q->capacity,(unsigned long long)(gw.huge_bytes/1024),
                    (unsigned long long)(head-tail),(unsigned long long)(tail-ack),(unsigned long long)ack);
    return 0;
  }
  if (async_enabled && unformat(input,"memory")) {
    vlib_cli_output(vm,"GFW WAL HugeTLB=%llu KiB",(unsigned long long)(gw.huge_bytes/1024));
    return 0;
  }
  if (async_enabled && gw.clock && unformat(input,"timeline")) {
    gw_clock *c=gw.clock;
    u32 offset=0;
    if (unformat_check_input(input)!=UNFORMAT_END_OF_INPUT &&
        (!unformat(input,"%u",&offset) || offset%GW_TRACE_PAGE || offset>=GW_TRACE_LIMIT ||
         unformat_check_input(input)!=UNFORMAT_END_OF_INPUT))
      return clib_error_return(0,"expected timeline offset in steps of %u below %u",GW_TRACE_PAGE,GW_TRACE_LIMIT);
    u64 written=GFW_READ(gw.written);
    if (!offset) {
      vlib_cli_output(vm,"GFW drain last=%llu durable=%llu confirmed=%llu segments=%llu limit=%u",
         (unsigned long long)GFW_READ(c->last_input), (unsigned long long)GFW_READ(c->last_sync),
         (unsigned long long)gw_last_ack(c),(unsigned long long)written,GW_TRACE_LIMIT);
    }
    u32 end=clib_min(written,offset+GW_TRACE_PAGE);
    if (offset>end) return clib_error_return(0,"timeline offset exceeds written blocks");
    vlib_cli_output(vm,"GFW page begin=%u end=%u",offset,end);
    for (unsigned i=offset;i<end;i++) {
      const gw_trace *t=c->trace+i;
      u64 ack=GFW_READ(t->acknowledged);
      if (!ack) continue;
      // Absolute monotonic nanoseconds, in pipeline order. Read only once
      // published. Never dump a payload, identifier or user address.
      vlib_cli_output(vm,"GFW segment %u %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu ram_ns=%llu",
        i,(unsigned long long)t->count,(unsigned long long)t->oldest,(unsigned long long)t->newest,
        (unsigned long long)t->start,(unsigned long long)t->encode,(unsigned long long)t->sync,
        (unsigned long long)t->publish,(unsigned long long)t->durable,(unsigned long long)t->taken,
        (unsigned long long)t->insert,(unsigned long long)t->verify,(unsigned long long)t->remove,
        (unsigned long long)ack,(unsigned long long)t->ram_ns);
      vlib_cli_output(vm,"GFW release %u %llu %llu %llu %llu %llu %llu %u %u",
        i,(unsigned long long)t->unlinked,(unsigned long long)t->fenced,
        (unsigned long long)t->unmapped,(unsigned long long)t->wire_closed,
        (unsigned long long)t->wal_unmapped,(unsigned long long)t->wal_closed,
        t->wire_capacity,t->wire_reused);
    }
    return 0;
  }
  if (async_enabled && unformat(input,"timing")) {
    vlib_cli_output(vm,"GFW WAL encoders=%u pairs=%llu helper_rows=%llu wait_us=%llu disk_cpu_us=%llu helper_cpu_us=%llu",
       gw.pipeline?gw.pipeline:(gw.paired?2:1),(unsigned long long)GFW_READ(gw.pairs),(unsigned long long)GFW_READ(gw.pair_rows),
       (unsigned long long)(GFW_READ(gw.pair_wait_ns)/1000),(unsigned long long)(GFW_READ(gw.disk_cpu_ns)/1000),
       (unsigned long long)(GFW_READ(gw.pair_cpu_ns)/1000));
    vlib_cli_output(vm,"GFW WAL release_v1 reuse=%u",gw.reuse_wire);
    if (gw.adjacent) vlib_cli_output(vm,"GFW WAL adjacent=1");
    if (gw.quad) {
      vlib_cli_output(vm,"GFW WAL uploaders=%u",gw_uploaders());
      if (!gw.adjacent) vlib_cli_output(vm,"GFW WAL stripe=single");
    }
    if (gw.read_pair)
      vlib_cli_output(vm,"GFW WAL paired_reads=%llu paired_read_rows=%llu",
        (unsigned long long)GFW_READ(gw.paired_reads),(unsigned long long)GFW_READ(gw.paired_read_rows));
    if (gw.join)
      vlib_cli_output(vm,"GFW WAL joined=%llu joined_rows=%llu limit_rows=%u",
        (unsigned long long)GFW_READ(gw.joined),(unsigned long long)GFW_READ(gw.joined_rows),
        gw.join==2 ? GW_SHORT_ROWS:2*GW_MAX_ROWS);
    if (gw.large)
      vlib_cli_output(vm,"GFW WAL pressure target=%u budget_ms=160",GW_MAX_ROWS);
    vlib_cli_output(vm,"GFW WAL native accelerated=%u exact_blocks=%llu exact_rows=%llu split_blocks=%llu split_rows=%llu",
       (unsigned)(gw_tag!=NULL),(unsigned long long)GFW_READ(gw.exact_blocks),
       (unsigned long long)GFW_READ(gw.exact_rows),(unsigned long long)GFW_READ(gw.split_blocks),
       (unsigned long long)GFW_READ(gw.split_rows));
    vlib_cli_output(vm,"GFW WAL slots=%u touched=%u",gw_slots(),GFW_READ(gw.peak_slot));
    vlib_cli_output(vm,"GFW WAL SHA256=%s",gw_sha?"libcrypto":"clib");
    vlib_cli_output(vm,"GFW WAL prefault bytes=%llu time_us=%llu fallback=%llu",
       (unsigned long long)GFW_READ(gw.prefault_bytes),
       (unsigned long long)(GFW_READ(gw.prefault_ns)/1000),
       (unsigned long long)GFW_READ(gw.prefault_fallback));
    vlib_cli_output(vm,"GFW WAL mapped row_bytes=%llu encode_us=%llu sync_us=%llu",
       (unsigned long long)GFW_READ(gw.row_bytes),
       (unsigned long long)(GFW_READ(gw.encode_ns)/1000),
       (unsigned long long)(GFW_READ(gw.sync_ns)/1000));
    if (gw.pack)
      vlib_cli_output(vm,"GFW WAL %s blocks=%llu stored_bytes=%llu",gw.zstd ? "ZSTD":"LZ4",
         (unsigned long long)GFW_READ(gw.packed),(unsigned long long)GFW_READ(gw.stored_bytes));
    vlib_cli_output(vm,"GFW WAL allocation bytes=%llu grows=%llu fence_retries=%llu fence_errno=%u",
       (unsigned long long)GFW_READ(gw.allocated_bytes),(unsigned long long)GFW_READ(gw.grows),
       (unsigned long long)GFW_READ(gw.sync_retries),GFW_READ(gw.fence_error));
    if (gw.grouping)
      vlib_cli_output(vm,"GFW WAL grouping target=32768 extend_min=8192 extended=%llu wait_us=%llu",
        (unsigned long long)GFW_READ(gw.extended_groups),(unsigned long long)(GFW_READ(gw.group_wait_ns)/1000));
    if (gw.clock) {
      vlib_cli_output(vm,"GFW delivery mode=%s target=%u budget_ms=%u backoffs=%llu wait_us=%llu",
         gw.adaptive?"adaptive":(gw.bounded?"bounded":"measure"),
         gw.adaptive?GW_MID_ROWS:(gw.bounded?GW_SHORT_ROWS:32768u),
         gw.adaptive?GW_MID_MS:(gw.bounded?GW_SHORT_MS:160u),
         (unsigned long long)GFW_READ(gw.backoffs),(unsigned long long)(GFW_READ(gw.group_wait_ns)/1000));
      for (unsigned j=0;j<2;j++) {
        gw_percentiles p=j ? gw_latency_read(gw.clock->confirmed,gw_uploaders()) : gw_latency_read(&gw.clock->durable,1);
        vlib_cli_output(vm,"GFW latency stage=%s rows=%llu invalid=%llu p50_ms=%u p95_ms=%u p99_ms=%u max_us=%llu ge4096=%llu",
          j?"confirmed":"durable",(unsigned long long)p.rows,(unsigned long long)p.invalid,
          p.p50,p.p95,p.p99,(unsigned long long)p.maximum_us,(unsigned long long)p.tail);
      }
    }
    vlib_cli_output(vm,"GFW WAL time freeze_us=%llu insert_us=%llu verify_us=%llu",
       (unsigned long long)(GFW_READ(gw.freeze_ns)/1000),
       (unsigned long long)(GFW_READ(gw.insert_ns)/1000),
       (unsigned long long)(GFW_READ(gw.verify_ns)/1000));
    return 0;
  }
  if (async_enabled && unformat(input,"direct")) {
    gfw_async_lane *q=gw.lane;
#define GW_COUNT(x) ((unsigned long long)GFW_READ(x))
    u64 acked=GFW_READ(q->acked), durable=GFW_READ(q->tail);
    vlib_cli_output(vm,"GFW direct rows=%llu lan=%llu denied=%llu durable=%llu confirmed=%llu "
                      "blocks=%llu flight=%llu calls=%llu send_bytes=%llu inserted=%llu "
                      "retries=%llu recovered=%llu disk_errors=%llu lost=%llu high_water=%llu",
                    GW_COUNT(q->head),GW_COUNT(gw.lan),GW_COUNT(gw.denied),(unsigned long long)durable,
                    (unsigned long long)acked,GW_COUNT(gw.written),GW_COUNT(gw.flight),GW_COUNT(gw.calls),
                    GW_COUNT(gw.send_bytes),GW_COUNT(gw.inserted),GW_COUNT(gw.retries),
                    GW_COUNT(gw.recovered),GW_COUNT(gw.disk_errors),GW_COUNT(q->lost),GW_COUNT(q->high_water));
#undef GW_COUNT
    return 0;
  }
#endif
  if (async_enabled && unformat(input,"buffers")) {
    for (unsigned i=0;i<=vlib_num_workers();i++) {
      gfw_async_lane *q=async_lanes[i];
      unsigned long long acked=GFW_READ(q->acked), tail=GFW_READ(q->tail), head=GFW_READ(q->head);
      vlib_cli_output(vm,"GFW buffer worker %u queued %llu sent %llu acked %llu batches %llu high-water %llu",
                      i,head-tail,tail,acked,(unsigned long long)GFW_READ(q->batches),
                      (unsigned long long)GFW_READ(q->high_water));
    }
    return 0;
  }
  if (!async_enabled || !unformat(input,"stats")) {
    vlib_cli_output(vm,"GFW WAL %s", async_enabled?"async":"strict");
    return 0;
  }
  unsigned long long acked=0, pending=0, lost=0, uncertain=0, errors=0, peak=0, high=0;
  for (unsigned i=0;i<=vlib_num_workers();i++) {
    gfw_async_lane *q=async_lanes[i];
    u64 a=GFW_READ(q->acked), u=GFW_READ(q->uncertain);
    pending+=GFW_READ(q->head)-a-u;
    acked+=a; uncertain+=u;
    lost+=GFW_READ(q->lost); errors+=GFW_READ(q->errors);
    peak=clib_max(peak,GFW_READ(q->peak));
    high=clib_max(high,GFW_READ(q->high_water));
  }
  vlib_cli_output(vm,"GFW WAL async acked %llu pending %llu lost %llu uncertain %llu errors %llu peak %llu capacity %u high-water %llu",
                  acked,pending,lost,uncertain,errors,peak,async_lanes[1]->capacity,high);
  return 0;
}
VLIB_CLI_COMMAND(gfw_wal_show,static) = {
  .path="show gfw wal", .short_help="show gfw wal [stats|buffers|format|direct|memory|timing|timeline [offset]]", .function=show_wal,
};

// The reverse ACL still runs for every packet. The direct topology commits
// state only on the private IPS return leg, before SNAT. Linux owns full
// conntrack on other paths. Async audit does not wait for disk durability.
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
  // Only reuse the bucket address for an identical tuple on this worker.
  // Never reuse a verdict, a state entry or its lifetime: even consecutive
  // packets must see expiry, RST and replacement under the bucket lock.
  typedef struct { u8 tuple[38]; gfw_bucket *bucket; } bucket_hint;
  static __thread bucket_hint hints[128];
  bucket_hint *hint=&hints[key[35] & 127];
  if (!hint->bucket || memcmp(hint->tuple,key,sizeof key)) {
    u32 hash=2166136261u;
    for (int i=0;i<sizeof key;i++) hash=(hash^key[i])*16777619u;
    hint->bucket=&states[hash%ARRAY_LEN(states)];
    clib_memcpy(hint->tuple,key,sizeof key);
  }
  gfw_bucket *b=hint->bucket;
  u8 flags=r[119];
  int tcp=r[3]==6;
  // Only an initial SYN creates TCP state. A reverse bare SYN is never a reply.
  if (tcp && reverse && !(flags & (16|4))) return 0;
  // A preempted VCPU can hold this bucket longer than a fixed spin budget.
  // Never treat a timeout as a hit. Check expiry after acquiring the lock.
  if (!gfw_flow_lock(&b->lock,&state_waits)) {
    __atomic_fetch_add(&state_contention,1,__ATOMIC_RELAXED);
    return 0;
  }
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC,&ts)) {
    __atomic_clear(&b->lock,__ATOMIC_RELEASE);
    return 0;
  }
  u64 now=ts.tv_sec;
  gfw_state *slot=b->ways;
  int hit=0;
  for (int i=0;i<4;i++) {
    gfw_state *s=b->ways+i;
    if (s->until>now && !memcmp(s->tuple,key,sizeof key)) {
      slot=s; hit=1; break;
    }
    if (s->until<slot->until) slot=s;
  }
  // Update after the ACL/L7 verdict and, in strict mode, the durable ACK.
  // An accepted reverse packet may refresh a live entry, never create it.
  if (commit && (hit || (!reverse && (!tcp || (flags & (2|16|4|1))==2)))) {
    if (!hit) clib_memcpy(slot->tuple,key,sizeof key);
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

static clib_error_t *
load_l7 (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (async_enabled || l7_enabled || !egress[0].head || !egress[1].head)
    return clib_error_return(0,"load L7 once after both ACLs");
  int f=open("/run/gfw-fast/policy-l7",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  struct stat st;
  const char *why="invalid L7 policy file";
  u8 *buf=0;
  if (f<0 || fstat(f,&st) || !S_ISREG(st.st_mode) || st.st_uid!=0 ||
      (st.st_mode&077) || st.st_size<10 || st.st_size>(4<<20)) goto done;
  vec_validate(buf,st.st_size-1);
  for (int off=0;off<st.st_size;) {
    ssize_t got=read(f,buf+off,st.st_size-off);
    if (got<0 && errno==EINTR) continue;
    if (got<=0) goto done;
    off+=got;
  }
  u8 digest[32];
  clib_sha256(buf,st.st_size,digest);
  unsigned workers=vlib_num_workers();
  why=gfw_l7_load(buf,st.st_size,workers ? clib_min(workers,4u) : 1);
  if (why) goto done;
  const char *hex="0123456789abcdef";
  for (unsigned i=0;i<32;i++) {
    l7_digest[i*2]=hex[digest[i]>>4];
    l7_digest[i*2+1]=hex[digest[i]&15];
  }
  // CLI runs with the workers at a barrier. No live policy replacement.
  l7_enabled=1;
done:
  if (f>=0) close(f);
  vec_free(buf);
  if (why) return clib_error_return(0,"%s",why);
  return show_l7(vm,input,cmd);
}
VLIB_CLI_COMMAND(gfw_load_l7,static) = {
  .path="gfw l7-load", .short_help="gfw l7-load", .function=load_l7,
};

// Only the direct topology has one AF_PACKET input per worker. Worker 0
// feeds net_memif0 and worker 1 feeds net_memif1. The memif inputs on
// those same workers must keep draining even if both IPS ports are full.
static const u64 *ips_page;
static u32 ips_queues, ips_input;
static gfw_ips_gate ips_gate[2];
static struct __attribute__((aligned(64))) { u64 packets; } ips_returned[2];
static u32 ips_wrong_worker;
static struct __attribute__((aligned(64))) { u64 seen, invalid; } ips_checked[2];

// Each private memif RX carries the opposite TX leg after inspection.
// Keep the inside tuple: after SNAT the public IP/port may both differ.
// Never use a credit delta as permission to create or refresh a flow.
static inline int
ips_state_row (u8 *r, const u8 *eth, u32 n, unsigned side)
{
  if (n < 34 || eth[12] != 8 || eth[13] != 0) return 0;
  const u8 *ip = eth+14;
  unsigned off = (ip[0]&15)*4, len = ip[2]*256u + ip[3];
  if (ip[0] >> 4 != 4 || off < 20 || len < off + 8 || len > n-14 ||
      (ip[6]&0xbf) || ip[7]) return 0;
  const u8 *l4 = ip+off;
  if (ip[9] == 6) {
    if (len < off+20 || (l4[12]>>4) < 5 || (l4[12]>>4)*4u > len-off) return 0;
  } else if (ip[9] != 17 || l4[4]*256u+l4[5] != len-off) return 0;
  clib_memset (r, 0, 44);
  r[1] = side;
  r[2] = 4;
  r[3] = ip[9];
  clib_memcpy (r+8, ip+12, 4);
  clib_memcpy (r+24, ip+16, 4);
  clib_memcpy (r+40, l4, 4);
  r[119] = ip[9] == 6 ? l4[13] : 0;
  return 1;
}

VLIB_NODE_FN (gfw_ips_return_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                                    vlib_frame_t *frame)
{
  u32 *ids = vlib_frame_vector_args (frame);
  u16 next[VLIB_FRAME_SIZE];
  for (int i = 0; i < frame->n_vectors; i++) {
    vlib_buffer_t *b = vlib_get_buffer (vm, ids[i]);
    u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
    unsigned side = rx == wan;
    const u8 *eth = vlib_buffer_get_current (b);
    vnet_feature_next_u16 (&next[i], b);
    if (!ips_page || (rx != wan && rx != lan) || vm->thread_index != 2-side) {
      __atomic_store_n (&ips_wrong_worker, 1, __ATOMIC_RELAXED);
      goto invalid;
    }
    if (b->current_length >= 14 && eth[12] == 8 && eth[13] == 6) continue;
    u8 r[120];
    if (!ips_state_row (r, eth, b->current_length, side)) {
      ips_checked[side].invalid++;
      goto invalid;
    }
    ips_checked[side].seen++;
    state_match (r, 1);
    continue;
invalid:
    b->error = node->errors[0];
    next[i] = 0;
  }
  vlib_buffer_enqueue_to_next (vm, node, ids, next, frame->n_vectors);
  return frame->n_vectors;
}

static char *ips_return_errors[] = { "GFW invalid IPS return" };
VLIB_REGISTER_NODE (gfw_ips_return_node) = {
  .name = "gfw-ips-return", .vector_size = sizeof (u32), .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (ips_return_errors), .error_strings = ips_return_errors,
  .n_next_nodes = 1, .next_nodes = { [0] = "error-drop" },
};
VNET_FEATURE_INIT (gfw_ips_return_feature, static) = {
  .arc_name = "device-input", .node_name = "gfw-ips-return",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

static clib_error_t *
ips_state_status (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!ips_page || return_side == -1) return clib_error_return (0, "IPS return inactive");
  for (unsigned s = 0; s < 2; s++)
    vlib_cli_output (vm, "GFW IPS return %s seen %llu invalid %llu",
                     s ? "lan" : "wan", ips_checked[s].seen, ips_checked[s].invalid);
  return 0;
}

VLIB_CLI_COMMAND (gfw_ips_state_show, static) = {
  .path = "show gfw ips-state", .short_help = "show gfw ips-state", .function = ips_state_status,
};

static void
ips_input_loop (vlib_main_t *vm, u64 now)
{
  unsigned side = vm->thread_index - 1;
  gfw_ips_gate *gate = &ips_gate[side];
  // The opposite leg returns via this worker's memif. Publish only our
  // own RX counter, avoiding cross-thread reads of VPP's counter vector.
  vnet_interface_main_t *im = &vnet_get_main ()->interface_main;
  vlib_combined_counter_main_t *rx = im->combined_sw_if_counters + VNET_INTERFACE_COUNTER_RX;
  u64 packets = rx->counters[vm->thread_index][side ? lan : wan].packets;
  u64 *peer = &ips_returned[1-side].packets;
  if (packets != __atomic_load_n (peer, __ATOMIC_RELAXED))
    __atomic_store_n (peer, packets, __ATOMIC_RELEASE);
  // Even an idle queue can lose its IPS worker. Check READY before the
  // next input dispatch, not just when waiting for outstanding packets.
  const u64 *base = ips_page + side * GFW_IPS_STRIDE;
  u64 received = __atomic_load_n (&ips_returned[side].packets, __ATOMIC_ACQUIRE);
  if (gfw_ips_poll (gate, base, ips_queues, received)) {
    // Skip exactly one dispatch. Re-evaluate on the next loop. No sleep,
    // no retained VPP buffers and no permanent change to node state.
    vlib_node_runtime_t *input = vlib_node_get_runtime (vm, ips_input);
    if (!input->input_main_loops_per_call) input->input_main_loops_per_call = 1;
  }
}

static clib_error_t *
ips_start (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 count;
  vlib_node_t *node = vlib_get_node_by_name (vm, (u8 *)"af-packet-input");
  if (!node || ips_page || wan == ~0u || lan == ~0u ||
      vlib_num_workers () != 2 || !unformat (input, "queues %u", &count) ||
      !count || count > 8 || (count & (count - 1)))
    return clib_error_return (0, "expected fresh direct topology and 1/2/4/8 queues");
  struct stat st;
  int page = open ("/run/gfw-fast/ips.credits", O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if (page < 0) return clib_error_return (0, "missing IPS credit page");
  const u64 *ptr = MAP_FAILED;
  if (!fstat (page, &st) && S_ISREG (st.st_mode) && st.st_size == GFW_IPS_BYTES &&
      st.st_uid == geteuid () && (st.st_mode & 07777) == 0600 && st.st_nlink == 1)
    ptr = mmap (NULL, GFW_IPS_BYTES, PROT_READ, MAP_SHARED, page, 0);
  close (page);
  if (ptr == MAP_FAILED) return clib_error_return (0, "invalid IPS credit page");
  if (__atomic_load_n (&ptr[GFW_IPS_VERSION], __ATOMIC_ACQUIRE) != 2) {
    munmap ((void *)ptr, GFW_IPS_BYTES);
    return clib_error_return (0, "expected DPDK credit page v2");
  }
  for (unsigned i = 0; i < 2 * GFW_IPS_STRIDE; i++) {
    if (__atomic_load_n (&ptr[GFW_IPS_READY + i], __ATOMIC_ACQUIRE) !=
          (i % GFW_IPS_STRIDE < count) ||
        __atomic_load_n (&ptr[i], __ATOMIC_ACQUIRE) ||
        __atomic_load_n (&ptr[GFW_IPS_RETRY + i], __ATOMIC_ACQUIRE) ||
        __atomic_load_n (&ptr[GFW_IPS_FAILED + i], __ATOMIC_ACQUIRE) ||
        __atomic_load_n (&ptr[GFW_IPS_BLOCKED + i], __ATOMIC_ACQUIRE)) {
      munmap ((void *)ptr, GFW_IPS_BYTES);
      return clib_error_return (0, "missing or stale IPS worker %u", i);
    }
  }
  if (return_side != -1) {
    int rc = vnet_feature_enable_disable ("device-input","gfw-ips-return",wan,1,0,0);
    if (!rc) {
      rc = vnet_feature_enable_disable ("device-input","gfw-ips-return",lan,1,0,0);
      if (rc) vnet_feature_enable_disable ("device-input","gfw-ips-return",wan,0,0,0);
    }
    if (rc) {
      munmap ((void *)ptr, GFW_IPS_BYTES);
      return clib_error_return (0, "cannot attach IPS return state on both memifs");
    }
    // At activation both peers are fresh and the external ports are down.
    clib_memset (states, 0, sizeof (states));
  }
  ips_input = node->index;
  ips_queues = count;
  ips_page = ptr;
  for (u32 i = 1; i <= 2; i++) {
    vlib_main_t *w = vlib_get_main_by_index (i);
    clib_callback_enable_disable (w->worker_thread_main_loop_callbacks,
        w->worker_thread_main_loop_callback_tmp, w->worker_thread_main_loop_callback_lock,
        ips_input_loop, 1);
  }
  vlib_cli_output (vm, "GFW IPS credits queues %u high %u low %u", count,
                   GFW_IPS_HIGH, GFW_IPS_LOW);
  return 0;
}

VLIB_CLI_COMMAND (gfw_ips_start, static) = {
  .path = "gfw ips-credit", .short_help = "gfw ips-credit queues <n>", .function = ips_start,
};

static clib_error_t *
ips_status (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!ips_page) return clib_error_return (0, "IPS credits inactive");
  for (unsigned s = 0; s < 2; s++) {
    gfw_ips_gate *g = &ips_gate[s];
    vlib_cli_output (vm, "GFW IPS port %u issued %llu consumed %llu completed %llu peak %llu pauses %llu paused %u fault %u",
      s, (unsigned long long)g->issued, (unsigned long long)g->consumed,
      (unsigned long long)g->completed,
      (unsigned long long)g->peak, (unsigned long long)g->pauses, g->paused,
      (unsigned)(g->fault || __atomic_load_n (&ips_wrong_worker, __ATOMIC_RELAXED)));
  }
  return 0;
}

VLIB_CLI_COMMAND (gfw_ips_show, static) = {
  .path = "show gfw ips-credit", .short_help = "show gfw ips-credit", .function = ips_status,
};

// Explicit opt-in before traffic. These CLI commands run at the worker
// barrier. Only the owning worker writes its counters between snapshots.
static gfw_shadow_policy shadow_policy;
static gfw_shadow_stats shadow_stats[ARRAY_LEN (async_lanes)][2];
static char shadow_digest[65];
static gfw_shadow_hs shadow_hs;
static gfw_shadow_prefilter shadow_filter;
static int shadow_capture;
static gfw_shadow_log shadow_logs[ARRAY_LEN (async_lanes)];
#ifdef GFW_NATIVE_LAB
#include "gfw_native_match.h"
#endif
#ifdef GFW_VPP_JOURNAL
static int journal_ready(void)
{
  return egress[0].head && egress[1].head && return_side==1 && l7_enabled &&
         shadow_policy.count && native_ioc.entries && !ips_page;
}
#endif

#ifdef GFW_TEST_IDENTITY
// Compiled only for isolated rate.c trials. No payload in production rows.
// Reuse IPv4 padding after the decision. State is committed on IPS return,
// from a fresh header. IPv6 and the original packet are never rewritten.
static int trial_dns;
static clib_error_t *
trial_identity (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (async_enabled || !l7_enabled || !shadow_policy.count || return_side != 1 ||
      !unformat (input, "dns") || unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "test DNS identity requires lab L7 and shadow before WAL");
  trial_dns = 1;
  vlib_cli_output (vm, "GFW test DNS identity enabled");
  return 0;
}
VLIB_CLI_COMMAND (gfw_trial_command, static) = {
  .path = "gfw test-identity", .short_help = "gfw test-identity dns", .function = trial_identity,
};

static inline void
trial_stamp (u8 *r, const u8 *ip, int contiguous)
{
  r[0] = 7;
  if (r[2] != 4 || r[3] != 17 || ip[0] != 0x45 || contiguous < 1428 ||
      gfw_shadow_u16 (ip+2) != 1428 || gfw_shadow_u16 (ip+24) != 1408 ||
      (gfw_shadow_u16 (ip+20) != 53 && gfw_shadow_u16 (ip+22) != 53)) return;
  const u8 *dns = ip + 28;
  if (dns[12] != 8 || dns[21] != 8 || memcmp (dns+30, "\005audit\007example", 15)) return;
  u8 id[8] = {0};
  for (int i = 0; i < 16; i++) {
    unsigned c = dns[(i < 8 ? 22 : 13) + i%8];
    if (c >= '0' && c <= '9') c -= '0';
    else if (c >= 'a' && c <= 'f') c -= 'a'-10;
    else return;
    id[i/2] = (id[i/2]<<4) | c;
  }
  clib_memcpy (r+12, id, sizeof id);
  clib_memcpy (r+20, "GID1", 4);
}
#endif

enum { SHADOW_SHARDS = 4 };
static gfw_shadow_tcp_table *tcp_tables;
static struct __attribute__((aligned(64))) { u8 lock, failed; } tcp_locks[SHADOW_SHARDS];
static uint64_t tcp_waits;

static inline void
shadow_tcp_packet (const u8 *ip, unsigned n, unsigned w, unsigned side, u64 now_ms)
{
  unsigned k = gfw_shadow_tcp_shard (ip, n, SHADOW_SHARDS);
  gfw_shadow_stats *stats = &shadow_stats[w][side];
  uint64_t hits = 0;
  // A missed segment invalidates the shard until the observer is restarted.
  // Never claim a comparison based on incomplete state.
  if (__atomic_load_n (&tcp_locks[k].failed, __ATOMIC_RELAXED) || !now_ms ||
      !gfw_flow_lock (&tcp_locks[k].lock, &tcp_waits)) {
    __atomic_store_n (&tcp_locks[k].failed, 1, __ATOMIC_RELAXED);
    stats->skipped++;
    return;
  }
  int result = !__atomic_load_n (&tcp_locks[k].failed, __ATOMIC_RELAXED) ?
    gfw_shadow_tcp_scan (&tcp_tables[k], &shadow_policy, ip, n, side, now_ms, w,
                         shadow_filter, &shadow_hs, &hits) : 0;
  __atomic_clear (&tcp_locks[k].lock, __ATOMIC_RELEASE);
  if (!result) { stats->skipped++; return; }
  stats->checked++;
  if (result < 0) stats->fallbacks++;
  for (uint64_t m = hits; m; m &= m - 1) stats->hits[__builtin_ctzll (m)]++;
  if (hits & shadow_policy.drops) stats->would_drop++;
  if (shadow_capture) gfw_shadow_record (&shadow_logs[w], ip, hits, side, 0);
}

static clib_error_t *
shadow_tcp_show (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!tcp_tables) return clib_error_return (0, "TCP observer inactive");
  for (unsigned k = 0; k < SHADOW_SHARDS; k++) {
    const gfw_shadow_tcp_stats *s = &tcp_tables[k].stats;
    vlib_cli_output (vm, "shard %u failed %u checked %llu unsupported %llu created %llu "
                     "replays %llu expired %llu full %llu gaps %llu overlaps %llu "
                     "missing %llu bad_ack %llu wrong_side %llu invalid %llu ambiguous %llu",
                     k, (unsigned) tcp_locks[k].failed, s->checked, s->unsupported, s->created,
                     s->replays, s->expired, s->full, s->gaps, s->overlaps,
                     s->missing, s->bad_ack, s->wrong_side, s->invalid, s->ambiguous);
  }
  vlib_cli_output (vm, "lock waits %llu", tcp_waits);
  return 0;
}
VLIB_CLI_COMMAND (gfw_shadow_tcp_command, static) = {
  .path = "show gfw shadow-tcp", .short_help = "show gfw shadow-tcp", .function = shadow_tcp_show,
};

static int
shadow_candidates (void *db, unsigned worker, const uint8_t *data, size_t len, uint64_t *bits)
{
  return gfw_shadow_hs_candidates (db, worker, data, len, bits);
}

static clib_error_t *
shadow_report (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!shadow_policy.count) return clib_error_return (0, "shadow inactive");
  unsigned long long overflow = 0, fallbacks = 0;
  for (unsigned w = 0; w < ARRAY_LEN (shadow_logs); w++) {
    overflow += shadow_logs[w].overflow;
    fallbacks += shadow_stats[w][0].fallbacks + shadow_stats[w][1].fallbacks;
  }
  vlib_cli_output (vm, "GFW shadow %s capture %u overflow %llu fallbacks %llu sha256 %s",
                   shadow_filter ? "hs" : "scalar", (unsigned) shadow_capture,
                   overflow, fallbacks, shadow_digest);
  if (!shadow_capture) return 0;
  for (unsigned w = 0; w < ARRAY_LEN (shadow_logs); w++) {
    const gfw_shadow_log *log = shadow_logs + w;
    for (unsigned i = 0; i < log->used; i++) {
      u64 mask = log->events[i].mask;
      vlib_cli_output (vm, "worker %u side %s id %u mask %llu would-drop %u dns %u",
                       w, log->events[i].side ? "lan" : "wan",
                       (unsigned) log->events[i].id, (unsigned long long) mask,
                       (unsigned) !!(mask & shadow_policy.drops), (unsigned) log->events[i].dns);
    }
  }
  return 0;
}
VLIB_CLI_COMMAND (gfw_shadow_report_command, static) = {
  .path = "show gfw shadow-log", .short_help = "show gfw shadow-log", .function = shadow_report,
};

static clib_error_t *
shadow_show (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!shadow_policy.count) {
    vlib_cli_output (vm, "GFW shadow inactive");
    return 0;
  }
#ifdef GFW_NATIVE_LAB
  vlib_cli_output (vm, "GFW native DNS UDP enforcement rules %u sha256 %s",
#else
  vlib_cli_output (vm, "GFW shadow observation only rules %u sha256 %s",
#endif
                   shadow_policy.count, shadow_digest);
  for (unsigned side = 0; side < 2; side++) {
    gfw_shadow_stats total = {0};
    for (unsigned w = 0; w < ARRAY_LEN (shadow_stats); w++) {
      const gfw_shadow_stats *s = &shadow_stats[w][side];
      total.checked += s->checked;
      total.skipped += s->skipped;
      total.would_drop += s->would_drop;
      for (unsigned j = 0; j < shadow_policy.count; j++)
        total.hits[j] += s->hits[j];
    }
    const char *name = side ? "lan" : "wan";
    vlib_cli_output (vm, "GFW shadow %s checked %llu skipped %llu would-drop %llu",
                     name, (unsigned long long) total.checked, (unsigned long long) total.skipped,
                     (unsigned long long) total.would_drop);
    for (unsigned j = 0; j < shadow_policy.count; j++) {
      const gfw_shadow_rule *r = &shadow_policy.rules[j];
      vlib_cli_output (vm, "GFW shadow %s sid %u action %s hits %llu", name, r->sid,
                       r->action == GFW_SHADOW_DROP ? "drop" : "alert",
                       (unsigned long long) total.hits[j]);
    }
  }
  return 0;
}

static clib_error_t *
shadow_load (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (shadow_policy.count || async_enabled || ips_page || !egress[0].head ||
      !egress[1].head || vlib_num_workers () >= ARRAY_LEN (shadow_stats))
    return clib_error_return (0, "load shadow once after both ACLs, before async WAL and IPS");
  int hs = unformat (input, "hs") != 0;
  int capture = unformat (input, "capture") != 0;
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "expected [hs] [capture]");
  int fd = open ("/run/gfw-fast/policy-shadow", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  struct stat st;
  u8 image[GFW_SHADOW_BYTES+1], digest[32];
  size_t size = 0;
  if (fd < 0 || fstat (fd, &st) || !S_ISREG (st.st_mode) || st.st_uid ||
      (st.st_mode & 07777) != 0600 || st.st_size < 88 || st.st_size > GFW_SHADOW_BYTES)
    goto fail;
  while (size < sizeof image) {
    ssize_t n = read (fd, image + size, sizeof image - size);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) goto fail;
    if (!n) break;
    size += n;
  }
  gfw_shadow_policy candidate;
  if (size != (size_t) st.st_size || !gfw_shadow_decode (&candidate, image, size))
    goto fail;
  close (fd);
#ifdef GFW_NATIVE_LAB
  if (candidate.tcp || capture || hs)
    return clib_error_return (0, "native lab supports UDP literals only");
  if (!native_init(&candidate))
    return clib_error_return(0,"cannot compile GFW literal automaton");
#endif
  if (candidate.tcp) {
    tcp_tables = calloc (SHADOW_SHARDS, sizeof (*tcp_tables));
    if (!tcp_tables) return clib_error_return (0, "cannot allocate shadow TCP flow tables");
  }
  if (hs && !gfw_shadow_hs_init (&shadow_hs, &candidate, vlib_num_workers () + 1)) {
    free (tcp_tables);
    tcp_tables = NULL;
    return clib_error_return (0, "Hyperscan unavailable or compilation failed, shadow inactive");
  }
  shadow_policy = candidate;
  shadow_filter = hs ? shadow_candidates : NULL;
  shadow_capture = capture;
  clib_sha256 (image, size, digest);
  const char *hex = "0123456789abcdef";
  for (unsigned i = 0; i < 32; i++) {
    shadow_digest[2*i] = hex[digest[i] >> 4];
    shadow_digest[2*i+1] = hex[digest[i] & 15];
  }
  return shadow_show (vm, input, cmd);
fail:
  if (fd >= 0) close (fd);
  return clib_error_return (0, "invalid GFS1/GFS2 shadow policy (regular root-owned 0600 file required)");
}
VLIB_CLI_COMMAND (gfw_shadow_load_command, static) = {
  .path = "gfw shadow-load", .short_help = "gfw shadow-load [hs] [capture]", .function = shadow_load,
};
VLIB_CLI_COMMAND (gfw_shadow_show_command, static) = {
  .path = "show gfw shadow", .short_help = "show gfw shadow", .function = shadow_show,
};

// A zero error index means that the graph may continue. Both worker
// paths evaluate the same ACL, reverse state, L7 and IPS predicates.
static inline unsigned
gfw_decide_l7(u8 *r,const u8 *ip,unsigned avail,u64 now_ms,int timed)
{
  unsigned len=(unsigned)r[4]*256+r[5];
  int v4=r[2]==4;
  if ((egress[r[1]].head || return_side!=-1) &&
      ((v4 && ((ip[6]&63) || ip[7])) ||
       (!v4 && (r[3]==0 || r[3]==43 || r[3]==44 || r[3]==51 || r[3]==60)))) {
    r[6]=2;
    clib_memcpy(r+48,"@unsupported",12);
  } else r[6]=decide(r);
  if (r[6]!=2 && return_side==r[1] && (r[3]==6 || r[3]==17) &&
      (!r[112] || !state_match(r,0))) {
    r[6]=2;
    clib_memset(r+48,0,64);
    clib_memcpy(r+48,"@state",6);
  }
  if (r[6]==2) return 2;
  if (l7_enabled && r[6]==1) {
    // Only expose bytes in the first contiguous segment on a valid clock sample.
    gfw_l7_apply(ip,timed && len<=avail ? len:0,now_ms,r);
    if (r[128]==3 || r[128]==5) return r[128]==3 ? 3:4;
  }
  return 0;
}

#ifdef GFW_L7_COMPARE
#if !defined(GFW_NATIVE_LAB) || !defined(GFW_VPP_WAL) || !defined(GFW_TEST_IDENTITY)
#error "L7 comparison restricted to the isolated native WAL qualification build"
#endif
// Five direct.py controls and the first DNS exchange on each rate.c flow.
// Never use completion order across inspection workers as a packet ID.
typedef struct {
  u64 seq,ms;
  u8 data[1+64+128+1428]; // side, rule ID, pre-IPS decision, IPv4 packet
  unsigned len;
} gfw_l7_sample;
static gfw_l7_sample l7_samples[5+2*64];

static inline void
l7_sample_save(const u8 *r,const u8 *ip,unsigned avail,u64 ms,u64 seq)
{
  if (!seq || !r[128] || r[2]!=4 || r[3]!=17 || r[1]>1) return;
  unsigned len=((unsigned)r[4]<<8) | r[5];
  if (len<28 || len>avail || len>1428 || gfw_ndpi_be16(ip+22-2*r[1])!=53) return;
  unsigned slot;
  if (seq<=5) slot=seq-1;
  else {
    // seq / 64 is the 16-bit DNS transaction ID. Exclude its later wraps.
    if (len!=1428 || ip[28] || ip[29] || memcmp(ip+41,"000000",6)) return;
    unsigned flow=gfw_ndpi_be16(ip+20+2*r[1])-20000u;
    if (flow>=64) return;
    slot=5+flow*2+r[1];
  }
  gfw_l7_sample *s=&l7_samples[slot];
  unsigned empty=0;
  if (!__atomic_compare_exchange_n(&s->len,&empty,len,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED)) return;
  s->ms=ms;
  s->seq=seq;
  s->data[0]=r[1];
  clib_memcpy(s->data+1,r+48,64);
  clib_memcpy(s->data+65,r+128,128);
  clib_memcpy(s->data+193,ip,len);
}

// VPP holds the worker barrier. Consume once and clear the synthetic bytes.
static clib_error_t *
l7_samples_read(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  for (unsigned i=0;i<ARRAY_LEN(l7_samples);i++) {
    gfw_l7_sample *s=&l7_samples[i];
    if (!s->len) continue;
    char hex[2*sizeof(s->data)+1];
    static const char digits[]="0123456789abcdef";
    unsigned n=0;
    for (const u8 *p=s->data;p<s->data+193+s->len;p++) {
      hex[n++]=digits[*p>>4];
      hex[n++]=digits[*p&15];
    }
    hex[n]=0;
    vlib_cli_output(vm,"%llu %llu %s",(unsigned long long)s->seq,(unsigned long long)s->ms,hex);
    clib_memset(s,0,sizeof(*s));
  }
  return 0;
}
VLIB_CLI_COMMAND (gfw_samples_read,static) = {
  .path="show gfw l7-controls", .short_help="show gfw l7-controls", .function=l7_samples_read,
};
#endif

#ifdef GFW_NATIVE_LAB
static inline unsigned
gfw_native_decide(u8 *r,const u8 *ip,unsigned avail,u64 now_ms,int timed,unsigned worker,
                  int forward,native_shard *shard,u64 seq)
{
  unsigned error=gfw_decide_l7(r,ip,avail,now_ms,timed);
#ifdef GFW_VPP_JOURNAL
  u8 l7=r[128], ordinal=r[129], udp_ips=0;
#endif
#ifdef GFW_L7_COMPARE
  // IOC and signature hits may replace the final application fields.
  u8 l7=r[128], ordinal=r[129], udp_ips=0;
  l7_sample_save(r,ip,avail,now_ms,seq);
#endif
  if (forward && !error && r[3]==17) {
    gfw_shadow_stats *st=&shadow_stats[worker][r[1]];
    u64 skipped=st->skipped;
    u64 hits=gfw_shadow_scan(&shadow_policy,st,ip,avail,worker,r[1],
                             native_candidates,&native_literals,NULL);
#if defined(GFW_L7_COMPARE) || defined(GFW_VPP_JOURNAL)
    udp_ips=st->skipped!=skipped ? 5 : !hits ? 1 : (hits & shadow_policy.drops) ? 3 : 2;
#endif
    if (st->skipped!=skipped) {
      clib_memset(r+128,0,128);
      r[128]=5;
      clib_memcpy(r+132,"Unknown",7);
      error=4;
    } else if (hits) {
      u64 drops=hits & shadow_policy.drops;
      const gfw_shadow_rule *hit=shadow_policy.rules+__builtin_ctzll(drops?drops:hits);
      clib_memset(r+128,0,128);
      r[128]=drops ? 3:2;
      r[129]=1;
      clib_memcpy(r+132,"GFW-IPS",7);
      snprintf((char *)r+196,60,"SID %u",hit->sid);
      if (drops) error=5;
    }
  }
  if (forward && !error && native_check(ip,avail,now_ms,r,shard,seq)) error=6;
  if (forward && !error && r[112] && (r[3]==6 || r[3]==17)) state_match(r,1);
#ifdef GFW_VPP_JOURNAL
  r[0]=7;
  gw_stamp_stages(r,journal_revision,l7,ordinal,udp_ips,error ? error : !forward);
#else
  trial_stamp(r,ip,avail);
#endif
#ifdef GFW_L7_COMPARE
  if (native_cache_enabled)
    gw_stamp_stages(r,native_l7h->revision,l7,ordinal,udp_ips,error ? error : !forward);
#endif
  return error;
}
#endif

#ifdef GFW_VPP_WAL
#include "gfw_pair.h"
typedef struct {
  const u8 *ip;
  u8 *row;
  u64 seq;
  u16 available;
  u8 forward,error;
} gfw_pair_item;
typedef struct {
  u64 now_ms;
  int timed;
  unsigned count;
  gfw_pair_item *items[VLIB_FRAME_SIZE];
} gfw_pair_batch;

static gfw_pair_slot pair_slot __attribute__((aligned(64)));
static gfw_tx_ring tx_ring;
enum { GFW_RING_TX_SPINS=128, GFW_RING_RX_SPINS=256 };
static __thread int pair_active;
static struct __attribute__((aligned(64))) {
  u64 calls, claimed, reclaimed, helper_rows, owner_rows, local_rows, join_ns;
  u64 side[2][2], tcp[2], udp[2], deny[2];
} pair_stats;

static inline void
gfw_pair_run(gfw_pair_batch *batch,unsigned shard)
{
  native_shard *ctx=shard ? native_second:&native_primary;
  for (unsigned j=0;j<batch->count;j++) {
    gfw_pair_item *p=batch->items[j];
    p->error=gfw_native_decide(p->row,p->ip,p->available,batch->now_ms,
                               batch->timed,2-shard,p->forward,ctx,p->seq);
  }
}

static void
gfw_pair_poll(vlib_main_t *vm,u64 now)
{
  gfw_pair_batch *work=gfw_pair_claim(&pair_slot);
  if (work) {
    gfw_pair_run(work,1);
    pair_active=1;
    gfw_pair_finish(&pair_slot);
  }
}

static inline void
gfw_pair_execute(gfw_pair_batch batches[2])
{
  gfw_pair_batch *helper=batches+1;
  pair_stats.owner_rows+=batches->count;
  if (!helper->count) { gfw_pair_run(batches,0);return; }
  // With a tiny or one-sided batch do not wait for a sleeping CPU.
  if (!batches->count || batches->count+helper->count<4) {
    gfw_pair_run(batches,0);
    gfw_pair_run(helper,1);
    pair_stats.local_rows+=helper->count;
    return;
  }
  pair_stats.calls++;
  gfw_pair_offer(&pair_slot,helper);
  gfw_pair_run(batches,0);
  u64 start=gw_time_ns();
  int local=gfw_pair_join(&pair_slot);
  pair_stats.join_ns+=gw_time_ns()-start;
  if (local) {
    pair_stats.reclaimed++;
    gfw_pair_run(helper,1);
    pair_stats.local_rows+=helper->count;
  } else {
    pair_stats.claimed++;
    pair_stats.helper_rows+=helper->count;
  }
}
#endif

static char *errors[] = { "GFW audit unavailable", "GFW unsupported frame", "GFW policy deny",
                          "GFW L7 deny", "GFW L7 failure", "GFW native IPS deny", "GFW IOC deny" };
static inline uword
gfw_audit_frame (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, int ingress)
{
  u32 *ids = vlib_frame_vector_args (frame);
  u16 next[VLIB_FRAME_SIZE], slots[VLIB_FRAME_SIZE];
  // Strict mode owns a synchronous ring. Forwarding-first mode uses
  // a separate sender and never keeps a VPP buffer while waiting on I/O.
  gfw_async_lane *lane=async_enabled ? async_lanes[vm->thread_index] : NULL;
#ifdef GFW_VPP_WAL
  // The qualification topology binds both ports to the NAT owner.
  if (!lane || lane!=gw.lane) {
    if (lane) __atomic_fetch_add(&lane->errors,1,__ATOMIC_RELAXED);
    for (int i=0;i<frame->n_vectors;i++) next[i]=0;
    vlib_buffer_enqueue_to_next(vm,node,ids,next,frame->n_vectors);
    return frame->n_vectors;
  }
  gfw_pair_item items[VLIB_FRAME_SIZE];
  gfw_pair_batch batches[2];
  batches[0].count=batches[1].count=0;
  unsigned lan_count=0, deny_count=0;
#ifdef GFW_VPP_JOURNAL
  unsigned frame_bytes=0;
#endif
  u64 start=GFW_READ(lane->head);
  u64 room=lane->capacity-(start-GFW_READ(lane->tail));
  u8 *rows=lane->data;
#else
  u8 initial[256];
  // The preceding frame has consumed its ACK and finished using its
  // rows for return state. Renew before selecting a slot, so the first
  // record on the next channel uses the normal handshake and serial 1.
  if (serial==UINT32_MAX || (ring && mapped_length!=GFW_RING)) close_ring();
  u8 *rows = ring ? ring + (serial%4)*GFW_SLOT : 0;
  if (lane) rows=async_reserve(lane,frame->n_vectors);
#endif
  const int width = GFW_WIDTH;
  struct timespec ts;
  int timed = (l7_enabled || shadow_policy.tcp) && !clock_gettime(CLOCK_MONOTONIC,&ts);
  u64 now_ms = timed ? (u64)ts.tv_sec*1000 + ts.tv_nsec/1000000 : 0;
  int n = 0;
  for (int i = 0; i < frame->n_vectors; i++)
    {
      // Prefetch only within this frame. All valid IP packets still
      // traverse the ordered ACL, including in forwarding-first mode.
      if (i + 4 < frame->n_vectors) {
        vlib_buffer_t *ahead = vlib_get_buffer(vm,ids[i+4]);
        vlib_prefetch_buffer_header(ahead,LOAD);
        __builtin_prefetch(vlib_buffer_get_current(ahead),0,1);
      }
      vlib_buffer_t *b = vlib_get_buffer (vm, ids[i]);
      u32 tx = ingress ? wan : vnet_buffer (b)->sw_if_index[VLIB_TX];
      u8 *eth = vlib_buffer_get_current (b);
      vnet_feature_next_u16 (&next[i], b);
#ifdef GFW_VPP_JOURNAL
      if (!journal_ready() || ingress) goto invalid;
#elif defined(GFW_NATIVE_LAB)
      if (!lane || !l7_enabled || !shadow_policy.count || !trial_dns || ips_page ||
          return_side != 1 || (ingress ? vnet_buffer (b)->sw_if_index[VLIB_RX] : tx) != lan)
        goto invalid;
#endif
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
#ifdef GFW_VPP_WAL
#ifdef GFW_VPP_JOURNAL
      frame_bytes+=len+38;
#endif
      // Even at wrap-around, encode directly in the final RAM slot.
      // Keep filtering if the disk is unavailable and the ring fills.
      u8 *r = (u64)n<room ? rows+((start+n)&(lane->capacity-1))*width : lane->scratch+n*width;
#else
      u8 *r = rows ? rows+n*width : initial;
#endif
      clib_memset (r, 0, width);
      r[0] = l7_enabled ? 5 : 3;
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
        }
#ifdef GFW_VPP_WAL
      if (native_second) {
        unsigned shard=gfw_pair_shard(r);
        items[n]=(gfw_pair_item){.ip=ip,.row=r,.seq=start+n+1,
                                .available=b->current_length-14,.forward=!!next[i]};
        gfw_pair_batch *batch=batches+shard;
        batch->items[batch->count++]=items+n;
        slots[n++]=i;
        continue;
      }
#endif
#ifdef GFW_NATIVE_LAB
      unsigned error=gfw_native_decide(r,ip,b->current_length-14,now_ms,
                                       timed,vm->thread_index,!!next[i],&native_primary,0);
#else
      unsigned error=gfw_decide_l7(r,ip,b->current_length-14,now_ms,timed);
#endif
      if (error) {
        b->error=node->errors[error];
        next[i]=0;
      }
#ifdef GFW_TEST_TICKETS
      if (private_veth) {
        r[0]=l7_enabled ? 6 : 4;
        if (eth[6]==2 && eth[7]==0xfe && (eth[8]>>4)==10) {
          // The original trace prefix is family, protocol and IP length
          // (IPv6 payload length). All are already in the row header.
          if (r[112]) clib_memcpy(r+112,eth+8,4);
          clib_memset(eth+8,0,3);
          eth[11]=1+r[1];
        }
      }
#endif
#if defined(GFW_TEST_IDENTITY) && !defined(GFW_NATIVE_LAB)
      if (trial_dns && ips_page) trial_stamp (r, ip, b->current_length-14);
#endif
#ifndef GFW_VPP_WAL
      // Stage only the first validated record before the handshake. The
      // rest go straight into the private slot, published by send() below.
      // On handshake failure keep running every ACL using the scratch row,
      // then reject the whole frame without trying another socket.
      if (!rows && !n && connect_ring(r[7])) {
        rows=ring;
        clib_memcpy(rows,r,width);
      }
#else
      lan_count+=r[1];
      deny_count+=!next[i];
#endif
      slots[n++] = i;
      continue;
invalid:
      b->error = node->errors[1];
      next[i] = 0;
    }
#ifdef GFW_VPP_WAL
  if (native_second && n) {
    // All packet storage stays on the owning VPP graph. The second
    // worker borrows only validated bytes and disjoint, unpublished rows.
    batches[0].now_ms=batches[1].now_ms=now_ms;
    batches[0].timed=batches[1].timed=timed;
    gfw_pair_execute(batches);
    for (unsigned shard=0;shard<2;shard++) {
      const gfw_pair_batch *batch=batches+shard;
      for (unsigned j=0;j<batch->count;j++) {
        const gfw_pair_item *p=batch->items[j];
        unsigned i=slots[p-items];
        if (p->error) {
          vlib_get_buffer(vm,ids[i])->error=node->errors[p->error];
          next[i]=0;
        }
        pair_stats.side[shard][p->row[1]]++;
        pair_stats.udp[shard]+=p->row[3]==17;
        pair_stats.tcp[shard]+=p->row[3]==6;
        pair_stats.deny[shard]+=!next[i];
        lan_count+=p->row[1];
        deny_count+=!next[i];
      }
    }
  }
  // Retain every available position even when a frame straddles the
  // capacity limit. Decisions for the overflow are already complete.
  if ((u64)n>room) {
    __atomic_fetch_add(&lane->lost,n-room,__ATOMIC_RELAXED);
    n=(int)room;
  }
  // Stamp at observation, not after a possible disk backlog. Never touch
  // a slot that is still in use, including a failed full-ring reservation.
  if (n) {
    struct timespec stamp;
    if (clock_gettime(CLOCK_REALTIME,&stamp)) {
      __atomic_fetch_add(&lane->lost,n,__ATOMIC_RELAXED);
      n=0;
    } else {
      u64 ms=(u64)stamp.tv_sec*1000+stamp.tv_nsec/1000000;
      u64 tick=gw.clock ? gw_time_ns():0;
      for (int j=0;j<n;j++) {
        u32 slot=(start+j)&(lane->capacity-1);
        gw.at[slot]=ms;
        if (gw.clock) gw.clock->stamp[slot]=tick;
      }
    }
  }
#ifdef GFW_VPP_JOURNAL
  if (gw_cpu.n) __atomic_fetch_add(&gw_cpu.bytes,frame_bytes,__ATOMIC_RELAXED);
#endif
  __atomic_fetch_add(&gw.lan,lan_count,__ATOMIC_RELAXED);
  __atomic_fetch_add(&gw.denied,deny_count,__ATOMIC_RELAXED);
#endif
  if (lane && n) async_publish(lane,rows,n);
#ifndef GFW_VPP_WAL
  if (!lane && n && (!rows || !commit_frame (rows, n*width)))
    for (int j = 0; j < n; j++)
      {
        int i = slots[j];
        vlib_get_buffer (vm, ids[i])->error = node->errors[0];
        next[i] = 0;
      }
#endif
#ifndef GFW_NATIVE_LAB
  else if (return_side!=-1 && !ips_page)
    for (int j=0;j<n;j++)
      {
        u8 *r=rows+j*width;
        if (r[6]!=2 && (!l7_enabled || (r[128]!=3 && r[128]!=5)) &&
            r[112] && (r[3]==6 || r[3]==17))
          state_match(r,1);
      }
  if (ips_page) {
    unsigned side = vm->thread_index - 1, passed = 0;
    for (int i = 0; i < frame->n_vectors; i++) {
      if (!next[i]) continue;
      u32 tx = vnet_buffer (vlib_get_buffer (vm, ids[i]))->sw_if_index[VLIB_TX];
      if (side > 1 || side != (tx == lan)) {
        __atomic_store_n (&ips_wrong_worker, 1, __ATOMIC_RELAXED);
        vlib_get_buffer (vm, ids[i])->error = node->errors[1];
        next[i] = 0;
      } else passed++;
    }
    if (passed) ips_gate[side].issued += passed;
  }
  // Observe only frames actually selected for forwarding by this node.
  // The matcher has no access to next[], the WAL, or mutable packet data.
  if (PREDICT_FALSE (shadow_policy.count) && vm->thread_index < ARRAY_LEN (shadow_stats)) {
    for (int i = 0; i < frame->n_vectors; i++) {
      if (!next[i]) continue;
      vlib_buffer_t *b = vlib_get_buffer (vm, ids[i]);
      unsigned side = vnet_buffer (b)->sw_if_index[VLIB_TX] == lan;
      const u8 *eth = vlib_buffer_get_current (b);
      // ARP also traverses this node. Its hardware type is not an IP header.
      if (b->current_length < 14 || eth[12] != 8 || eth[13] != 0) {
        shadow_stats[vm->thread_index][side].skipped++;
        continue;
      }
      unsigned w = vm->thread_index;
      if (shadow_policy.tcp && b->current_length >= 34 && eth[23] == 6) {
        shadow_tcp_packet (eth+14, b->current_length-14, w, side, now_ms);
        continue;
      }
      gfw_shadow_scan (&shadow_policy, &shadow_stats[w][side], eth+14, b->current_length-14,
                       w, side, shadow_filter, &shadow_hs, shadow_capture ? &shadow_logs[w] : NULL);
    }
  }
#endif
  vlib_buffer_enqueue_to_next (vm, node, ids, next, frame->n_vectors);
  return frame->n_vectors;
}
VLIB_NODE_FN (gfw_audit_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                               vlib_frame_t *frame)
{
  return gfw_audit_frame (vm, node, frame, 0);
}
#if defined(GFW_NATIVE_LAB) && !defined(GFW_VPP_JOURNAL)
VLIB_NODE_FN (gfw_native_input_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                                     vlib_frame_t *frame)
{
  return gfw_audit_frame (vm, node, frame, 1);
}
VLIB_REGISTER_NODE (gfw_native_input_node) = {
  .name = "gfw-native-input", .vector_size = sizeof (u32), .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (errors), .error_strings = errors,
  .n_next_nodes = 1, .next_nodes = { [0] = "error-drop" },
};
VNET_FEATURE_INIT (gfw_native_input_feature, static) = {
  .arc_name = "device-input", .node_name = "gfw-native-input",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};
#define GFW_WAN_FEATURE "device-input", "gfw-native-input"
#define GFW_WAN_PORT(a,b) (b)
#else
#define GFW_WAN_FEATURE "interface-output", "gfw-audit"
#define GFW_WAN_PORT(a,b) (a)
#endif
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
#ifdef GFW_VPP_WAL
// Isolated two-worker topology only. The NAT owner makes all decisions.
// The optional one-way TX queue transfers VPP buffer indices after the
// output checks. No packet data or audit slots are copied between workers.
static u32 native_tx_queue = ~0;
static u64 native_tx_submit, native_tx_error;
static u64 native_tx_resume __attribute__((aligned(64)));
// Written only by the owner. Peak includes the frame being offered and
// frames still being resumed. Downstream device completion is independent.
static struct __attribute__((aligned(64))) {
  u64 frames, peak, enqueue_ns, longest_ns;
} dispatch;
static int native_tx_both;

static inline void
native_tx_continue (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *ids=vlib_frame_vector_args(frame);
  u16 next[VLIB_FRAME_SIZE];
  for (u32 j=0;j<frame->n_vectors;j++)
    vnet_feature_next_u16(&next[j],vlib_get_buffer(vm,ids[j]));
  vlib_buffer_enqueue_to_next(vm,node,ids,next,frame->n_vectors);
}

VLIB_NODE_FN (gfw_tx_handoff_node) (vlib_main_t *vm,vlib_node_runtime_t *node,vlib_frame_t *frame)
{
  u32 n=frame->n_vectors;
  // Locally generated control traffic does not belong to the NAT owner.
  if (vm->thread_index!=2) {
    native_tx_continue(vm,node,frame);
    return n;
  }
  u64 started=0;
  if (native_second) {
    // The pair is joined before publishing each vector. The helper never
    // waits for the owner and cannot enqueue back to it, even at a barrier.
    u64 depth=GFW_READ(native_tx_submit)+n-GFW_READ(native_tx_resume);
    if (depth>dispatch.peak) dispatch.peak=depth;
    dispatch.frames++;
    started=gw_time_ns();
  }
  // Only worker 2 can send and worker 1 has no input queues. Never form
  // a cycle or request drop-on-congestion from the frame queue.
  u32 sent;
  if (tx_ring.ids) {
    sent=gfw_tx_push(&tx_ring,vlib_frame_vector_args(frame),n)?n:0;
    // Not possible with unique unicast indices and the fixed lab pool.
    // Never overwrite unread indices. Invalidate the trial and retain
    // ownership of the current frame if the pool invariant is broken.
    if (!sent) native_tx_continue(vm,node,frame);
  } else {
    u16 worker[VLIB_FRAME_SIZE];
    for (u32 i=0;i<n;i++) worker[i]=1;
    sent=vlib_buffer_enqueue_to_thread(vm,node,native_tx_queue,
                                      vlib_frame_vector_args(frame),worker,n,0);
  }
  __atomic_fetch_add(&native_tx_submit,n,__ATOMIC_RELAXED);
  if (native_second) {
    u64 took=gw_time_ns()-started;
    dispatch.enqueue_ns+=took;
    if (took>dispatch.longest_ns) dispatch.longest_ns=took;
  }
  if (sent!=n) __atomic_fetch_add(&native_tx_error,1,__ATOMIC_RELAXED);
  return n;
}
VLIB_REGISTER_NODE (gfw_tx_handoff_node) = {
  .name="gfw-tx-handoff", .vector_size=sizeof(u32), .type=VLIB_NODE_TYPE_INTERNAL,
};
VLIB_NODE_FN (gfw_tx_resume_node) (vlib_main_t *vm,vlib_node_runtime_t *node,vlib_frame_t *frame)
{
  u32 n=frame->n_vectors;
  if (vm->thread_index!=1) __atomic_fetch_add(&native_tx_error,1,__ATOMIC_RELAXED);
  native_tx_continue(vm,node,frame);
  __atomic_fetch_add(&native_tx_resume,n,__ATOMIC_RELAXED);
  if (native_second) pair_active=1;
  return n;
}
VLIB_REGISTER_NODE (gfw_tx_resume_node) = {
  .name="gfw-tx-resume", .vector_size=sizeof(u32), .type=VLIB_NODE_TYPE_INTERNAL,
  .sibling_of="gfw-tx-handoff",
};

// A worker with no active input node may park between callback polls.
// Register the ring as a real input, on the sender only. The resume node
// continues the same feature arc and never re-runs policy or NAT.
VLIB_NODE_FN (gfw_tx_ring_node) (vlib_main_t *vm,vlib_node_runtime_t *node,vlib_frame_t *unused)
{
  if (GFW_READ(tx_ring.head)==GFW_READ(tx_ring.tail)) return 0;
  // One frame per poll bounds the time before the next inspection job.
  u32 index=gfw_tx_resume_node.index;
  vlib_frame_t *frame=vlib_get_frame_to_node(vm,index);
  u32 n=gfw_tx_pop(&tx_ring,vlib_frame_vector_args(frame),VLIB_FRAME_SIZE);
  frame->n_vectors=n;
  vlib_put_frame_to_node(vm,index,frame);
  pair_active=1;
  return n;
}
VLIB_REGISTER_NODE (gfw_tx_ring_node) = {
  .name="gfw-tx-ring", .vector_size=sizeof(u32), .type=VLIB_NODE_TYPE_INPUT,
  .state=VLIB_NODE_STATE_DISABLED,
};
VNET_FEATURE_INIT (gfw_tx_handoff_feature, static) = {
  .arc_name="interface-output", .node_name="gfw-tx-handoff",
  .runs_after=VNET_FEATURES("gfw-audit"),
  .runs_before=VNET_FEATURES("interface-output-arc-end"),
};
static clib_error_t *
native_tx (vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  int both=unformat(input,"both");
  if ((!both && !unformat(input,"wan")) || unformat_check_input(input)!=UNFORMAT_END_OF_INPUT ||
      native_tx_queue!=~0u || native_second || !async_enabled || !gw.lane || gw.lane->worker!=2 ||
      vlib_num_workers()!=2 || wan==~0u || lan==~0u || GFW_READ(gw.lane->head))
    return clib_error_return(0,"requires an idle two-worker native lab before activation");
  native_tx_queue=vlib_frame_queue_main_init(gfw_tx_resume_node.index,64);
  if (native_tx_queue==~0u || vnet_feature_enable_disable("interface-output","gfw-tx-handoff",wan,1,0,0))
    return clib_error_return(0,"cannot enable WAN transfer");
  if (both && vnet_feature_enable_disable("interface-output","gfw-tx-handoff",lan,1,0,0)) {
    vnet_feature_enable_disable("interface-output","gfw-tx-handoff",wan,0,0,0);
    return clib_error_return(0,"cannot enable LAN transfer");
  }
  native_tx_both=both;
  vlib_cli_output(vm,"GFW TX owner=2 sender=1 ports=%s",both?"both":"wan");
  return 0;
}
VLIB_CLI_COMMAND (gfw_native_tx_command,static) = {
  .path="gfw tx-worker", .short_help="gfw tx-worker <wan|both>", .function=native_tx,
};
static clib_error_t *
show_native_tx (vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (native_tx_queue==~0u ||
      vnet_feature_is_enabled("interface-output","gfw-tx-handoff",wan)!=1 ||
      vnet_feature_is_enabled("interface-output","gfw-tx-handoff",lan)!=native_tx_both)
    return clib_error_return(0,"invalid TX queue configuration");
  vlib_cli_output(vm,"GFW TX ports=%s submitted=%llu resumed=%llu errors=%llu",
    native_tx_both?"both":"wan",(unsigned long long)GFW_READ(native_tx_submit),
    (unsigned long long)GFW_READ(native_tx_resume),(unsigned long long)GFW_READ(native_tx_error));
  if (native_second)
    vlib_cli_output(vm,"GFW dispatch ports=%s frames=%llu peak=%llu enqueue_ns=%llu longest_ns=%llu",
      native_tx_both?"both":"wan",(unsigned long long)dispatch.frames,
      (unsigned long long)dispatch.peak,(unsigned long long)dispatch.enqueue_ns,
      (unsigned long long)dispatch.longest_ns);
  if (tx_ring.ids)
    vlib_cli_output(vm,"GFW buffer-ring capacity=%u published=%llu consumed=%llu",
      tx_ring.size,(unsigned long long)GFW_READ(tx_ring.head),(unsigned long long)GFW_READ(tx_ring.tail));
  return 0;
}
VLIB_CLI_COMMAND (gfw_native_tx_show,static) = {
  .path="show gfw tx-worker", .short_help="show gfw tx-worker", .function=show_native_tx,
};

static clib_error_t *
pair_enable(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  int ring=unformat(input,"with-ring");
  int tx=ring || unformat(input,"with-tx");
  if (unformat_check_input(input)!=UNFORMAT_END_OF_INPUT || native_second ||
      (native_tx_queue!=~0u)!=!!tx || !async_enabled || !gw.lane || gw.lane->worker!=2 ||
      (tx && (native_tx_submit || native_tx_resume || native_tx_error ||
              vnet_feature_is_enabled("interface-output","gfw-tx-handoff",wan)!=1 ||
              vnet_feature_is_enabled("interface-output","gfw-tx-handoff",lan)!=native_tx_both)) ||
      !native_dns.rules || !native_primary.sni || !native_host.rules ||
      vlib_num_workers()!=2 || GFW_READ(gw.lane->head) || GFW_READ(gw.lane->lost))
    return clib_error_return(0,"requires an idle two-worker native WAL with DNS, TLS and Host indexes");
  native_shard *ctx=calloc(1,sizeof *ctx);
  if (!ctx) return clib_error_return(0,"cannot allocate worker state");
  ctx->sni=calloc(1,sizeof *ctx->sni);
  if (!ctx->sni) {
    free(ctx);
    return clib_error_return(0,"cannot allocate worker streams");
  }
  if (ring) {
    u64 total=0;
    vlib_buffer_pool_t *pool;
    vec_foreach(pool,vm->buffer_main->buffer_pools) total+=pool->n_buffers;
    if (total && total<=(1u<<20)) {
      u32 size=VLIB_FRAME_SIZE;
      while (size<total) size*=2;
      tx_ring.size=size;
      tx_ring.ids=calloc(size,sizeof(*tx_ring.ids));
    }
    if (!tx_ring.ids) {
      free(ctx->sni);free(ctx);
      return clib_error_return(0,"cannot cover the VPP buffer pool with the TX ring");
    }
  }
  native_second=ctx;
  vlib_main_t *w=vlib_get_main_by_index(1);
  if (ring) {
    vlib_node_set_state(w,gfw_tx_ring_node.index,VLIB_NODE_STATE_POLLING);
    vlib_cli_output(vm,"GFW ring-input worker=1 polling");
    vlib_cli_output(vm,"GFW ring-idle rx=%u tx=%u",GFW_RING_RX_SPINS,GFW_RING_TX_SPINS);
  }
  clib_callback_enable_disable(w->worker_thread_main_loop_callbacks,
    w->worker_thread_main_loop_callback_tmp,w->worker_thread_main_loop_callback_lock,
    gfw_pair_poll,1);
  vlib_cli_output(vm,"GFW pair owner=2 helper=1 shards=2");
  return 0;
}
VLIB_CLI_COMMAND (gfw_pair_enable,static) = {
  .path="gfw pair", .short_help="gfw pair [with-tx|with-ring]", .function=pair_enable,
};

static clib_error_t *
pair_show(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  if (!native_second || GFW_READ(pair_slot.state)!=GFW_FREE)
    return clib_error_return(0,"paired inspection is unavailable or not drained");
#define PAIR_COUNT(x) ((unsigned long long)pair_stats.x)
  vlib_cli_output(vm,"GFW pair calls=%llu claimed=%llu reclaimed=%llu owner=%llu helper=%llu local=%llu join_ns=%llu",
    PAIR_COUNT(calls),PAIR_COUNT(claimed),PAIR_COUNT(reclaimed),PAIR_COUNT(owner_rows),
    PAIR_COUNT(helper_rows),PAIR_COUNT(local_rows),PAIR_COUNT(join_ns));
  for (unsigned i=0;i<2;i++)
    vlib_cli_output(vm,"GFW shard id=%u wan=%llu lan=%llu udp=%llu tcp=%llu deny=%llu",
      i,PAIR_COUNT(side[i][0]),PAIR_COUNT(side[i][1]),PAIR_COUNT(udp[i]),PAIR_COUNT(tcp[i]),PAIR_COUNT(deny[i]));
#undef PAIR_COUNT
  return 0;
}
VLIB_CLI_COMMAND (gfw_pair_show,static) = {
  .path="show gfw pair", .short_help="show gfw pair", .function=pair_show,
};
#endif

// A TX_RING kick is nonblocking. If the socket runs out of send memory
// at the end of a burst there may be no further packet to kick it again.
// Tune only the four bound sockets in this VPP instance before link-up.
static clib_error_t *
packet_buffers (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  const char *names[] = {"lanp", "wanp", "lanf", "wanf"};
  unsigned indices[4], seen = 0;
  for (int i = 0; i < 4; i++)
    if (!(indices[i] = if_nametoindex (names[i])))
      return clib_error_return (0, "missing AF_PACKET link %s", names[i]);
  DIR *d = opendir ("/proc/self/fd");
  if (!d) return clib_error_return (0, "cannot inspect AF_PACKET sockets");
  struct dirent *entry;
  while ((entry = readdir (d))) {
    char *end;
    long s = strtol (entry->d_name, &end, 10);
    if (*end || s < 0 || s > INT_MAX) continue;
    struct sockaddr_ll addr = {0};
    socklen_t len = sizeof addr;
    if (getsockname (s, (struct sockaddr *)&addr, &len) ||
        addr.sll_family != AF_PACKET) continue;
    for (int i = 0; i < 4; i++) {
      if (addr.sll_ifindex != indices[i]) continue;
      int request = 4 << 20, actual = 0;
      len = sizeof actual;
      // Linux doubles SO_SNDBUF and can silently clamp the request.
      if (setsockopt (s, SOL_SOCKET, SO_SNDBUF, &request, sizeof request) ||
          getsockopt (s, SOL_SOCKET, SO_SNDBUF, &actual, &len) ||
          actual < 2 * request) {
        closedir (d);
        return clib_error_return (0, "%s requires net.core.wmem_max >= 4194304", names[i]);
      }
      seen |= 1u << i;
    }
  }
  closedir (d);
  if (seen != 15) return clib_error_return (0, "missing bound AF_PACKET sockets");
  vlib_cli_output (vm, "GFW AF_PACKET buffers ready");
  return 0;
}
VLIB_CLI_COMMAND (gfw_packet_buffers_command, static) = {
  .path = "gfw packet-buffers", .short_help = "gfw packet-buffers", .function = packet_buffers,
};

// The AF_PACKET idle profile polls all RX rings once per loop. Yield only
// between complete graphs after sustained inactivity on this worker.
// Never sleep in the ACL or ACK paths.
static void
packet_idle_loop (vlib_main_t *vm, u64 now)
{
  static __thread u64 previous;
  static __thread u32 previous_input, empty;
#ifdef GFW_VPP_WAL
  if (pair_active || (vm->thread_index==1 && tx_ring.ids &&
                      GFW_READ(tx_ring.head)!=GFW_READ(tx_ring.tail))) {
    pair_active=0;
    empty=0;
    return;
  }
#endif
  // Both counts can stay nonzero after a burst. Only a change signals
  // new work, including a reset or wrap of the shorter counter.
  if (vm->internal_node_vectors != previous ||
      vm->main_loop_vectors_processed != previous_input)
    {
      previous = vm->internal_node_vectors;
      previous_input = vm->main_loop_vectors_processed;
      empty = 0;
      return;
    }
  u32 spins=4096;
#ifdef GFW_VPP_WAL
  // The ring is independently polled. Yield sooner in gaps between
  // vectors, but never when indices are pending on the sending side.
  if (tx_ring.ids) spins=vm->thread_index==1?GFW_RING_TX_SPINS:GFW_RING_RX_SPINS;
  else if (native_second && native_tx_queue==~0u && vm->thread_index==1) spins=256;
#endif
  if (empty < spins)
    {
      empty++;
      return;
    }
  if (!*vlib_worker_threads->wait_at_barrier)
    {
      const struct timespec pause = { .tv_nsec = 50000 };
      nanosleep (&pause, 0);
    }
}

static clib_error_t *
packet_idle (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  static int active;
  int on;
  if (unformat (input, "on")) on = 1;
  else if (unformat (input, "off")) on = 0;
  else return clib_error_return (0, "expected on or off");
  if (wan == ~0 || lan == ~0 || !vlib_num_workers ())
    return clib_error_return (0, "GFW audit and workers required");
  // The CLI is barrier-synchronised. Only install on worker VMs, never
  // on the main thread which owns CLI and control-plane timers.
  if (on != active)
    for (u32 i = 1; i <= vlib_num_workers (); ++i)
      {
        vlib_main_t *w = vlib_get_main_by_index (i);
        clib_callback_enable_disable (w->worker_thread_main_loop_callbacks,
          w->worker_thread_main_loop_callback_tmp,
          w->worker_thread_main_loop_callback_lock, packet_idle_loop, on);
      }
  active = on;
  vlib_cli_output (vm, "GFW AF_PACKET idle %s", on ? "on" : "off");
  return 0;
}

VLIB_CLI_COMMAND (gfw_packet_idle_command, static) = {
  .path = "gfw packet-idle", .short_help = "gfw packet-idle on|off", .function = packet_idle,
};

static clib_error_t *
enable (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 a, b;
  if (vlib_num_workers () > 32 || wan != ~0 ||
      !unformat (input, "%U %U", unformat_vnet_sw_interface, vnet_get_main (), &a,
                  unformat_vnet_sw_interface, vnet_get_main (), &b) || a == b)
    return clib_error_return (0, "expected two distinct ports and at most 32 workers");
  if (vnet_feature_enable_disable (GFW_WAN_FEATURE,GFW_WAN_PORT(a,b),1,0,0))
    return clib_error_return (0, "cannot attach WAN");
  if (vnet_feature_enable_disable ("interface-output","gfw-audit",b,1,0,0))
    {
      vnet_feature_enable_disable (GFW_WAN_FEATURE,GFW_WAN_PORT(a,b),0,0,0);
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
      vnet_feature_is_enabled (GFW_WAN_FEATURE, GFW_WAN_PORT(wan,lan)) != 1 ||
      vnet_feature_is_enabled ("interface-output", "gfw-audit", lan) != 1)
    return clib_error_return (0, "missing GFW output feature");
  if (unformat(input,"contention"))
    vlib_cli_output(vm,"GFW state contention %llu waits %llu",
        (unsigned long long)__atomic_load_n(&state_contention,__ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&state_waits,__ATOMIC_RELAXED));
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
