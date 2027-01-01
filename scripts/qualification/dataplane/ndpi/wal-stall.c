// Separate translation unit for the isolated VPP qualification container.
// Never link it into the distributed plugin. No runtime injection interface.
#if !defined(GFW_NATIVE_LAB) || !defined(GFW_TEST_IDENTITY) || !defined(GFW_VPP_WAL)
#error "Only for the native identity lab with a private WAL"
#endif
#define _GNU_SOURCE
#include <unistd.h>
static int stalled_sync(int);
#define fdatasync stalled_sync
#include "gfw_audit.c"
#undef fdatasync

static struct {
  u64 begin, end, ack0, ack1, tail, written, hold_us, wan, lan, bad;
  u32 tag;
  unsigned ran, ready, advanced, rc;
} stall;

// gw_disk is the only consumer of this ring. It cannot recycle any of
// these rows or publish the current file until this function returns.
static int
stalled_sync(int fd)
{
  gfw_async_lane *q = gw.lane;
  if (!q || GFW_READ(q->tail) < 131072 || stall.ran)
    return fdatasync(fd);

  stall.ran = 1;
  stall.tail = GFW_READ(q->tail);
  stall.written = GFW_READ(gw.written);
  stall.ack0 = GFW_READ(q->acked);
  u64 at = gw_time_ns();
  stall.begin = GFW_READ(q->head);
  struct timespec delay = { .tv_nsec=500000000 };
  while (nanosleep(&delay,&delay) && errno==EINTR) {}
  stall.end = GFW_READ(q->head);
  stall.hold_us = (gw_time_ns()-at)/1000;
  stall.ack1 = GFW_READ(q->acked);
  stall.advanced = stall.tail != GFW_READ(q->tail) ||
                   stall.written != GFW_READ(gw.written);
  if (stall.end < stall.begin || stall.begin < stall.tail ||
      stall.end-stall.tail > q->capacity) {
    stall.bad++;
  } else {
    for (u64 i=stall.begin; i<stall.end; i++) {
      const u8 *r = q->data + 256*(i & (q->capacity-1));
      u32 tag = ((u32)r[12]<<24) | ((u32)r[13]<<16) | ((u32)r[14]<<8) | r[15];
      if (i==stall.begin) stall.tag = tag;
      if (r[0]!=7 || r[1]>1 || r[2]!=4 || r[3]!=17 || gw_drop(r) ||
          memcmp(r+20,"GID1",4) || tag!=stall.tag)
        stall.bad++;
      else if (r[1]) stall.lan++;
      else stall.wan++;
    }
  }
  // Real data sync, publication and directory fence remain mandatory.
  int rc = fdatasync(fd);
  stall.rc = rc != 0;
  GFW_WRITE(stall.ready,1);
  return rc;
}

static clib_error_t *
show_stall(vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (!GFW_READ(stall.ready))
    return clib_error_return(0,"WAL hold did not finish");
  vlib_cli_output(vm,"GFW WAL test-stall tag=%08x hold_us=%llu tail=%llu written=%llu "
    "head_before=%llu head_after=%llu ack_before=%llu ack_after=%llu "
    "wan=%llu lan=%llu bad=%llu advanced=%u sync_error=%u",
    stall.tag, (unsigned long long)stall.hold_us, (unsigned long long)stall.tail,
    (unsigned long long)stall.written, (unsigned long long)stall.begin,
    (unsigned long long)stall.end, (unsigned long long)stall.ack0,
    (unsigned long long)stall.ack1, (unsigned long long)stall.wan,
    (unsigned long long)stall.lan, (unsigned long long)stall.bad,
    stall.advanced, stall.rc);
  return 0;
}

VLIB_CLI_COMMAND(gfw_wal_stall_command,static) = {
  .path="show gfw test-stall", .short_help="show gfw test-stall", .function=show_stall,
};
