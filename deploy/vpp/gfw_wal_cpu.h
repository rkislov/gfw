// Standalone VPP journal. Only background threads migrate. Never change the
// order of upload streams or the owner of the flow table while traffic runs.
#ifndef GFW_WAL_CPU_H
#define GFW_WAL_CPU_H
#include <sched.h>
#include <stdlib.h>

enum { GW_DISK, GW_EVEN, GW_ODD, GW_CPU_INSERT };
static struct {
  unsigned n, cpu[CPU_SETSIZE], memory, busy, hot, cold, changes, errors;
  u64 bytes, last_bytes,last_rows,last_ns,mbps,pps;
} gw_cpu;

static int gw_plan(const char *plan)
{
  memset(&gw_cpu,0,sizeof gw_cpu);
  if (!plan) return 1; // administrator-provided CPU stanza
  char *end;
  unsigned long memory=strtoul(plan,&end,10);
  if (!memory || memory>UINT_MAX || *end!=':') return 0;
  gw_cpu.memory=memory;
  do {
    const char *s=end+1;
    unsigned long cpu=strtoul(s,&end,10);
    if (!cpu || cpu>=CPU_SETSIZE || (*end && *end!=',') ||
        (gw_cpu.n && cpu<=gw_cpu.cpu[gw_cpu.n-1])) return 0;
    gw_cpu.cpu[gw_cpu.n++]=cpu;
  } while (*end);
  return gw_cpu.n>=3;
}

static unsigned gw_target(unsigned role,unsigned busy)
{
  unsigned n=gw_cpu.n;
  // CPU 0 is excluded by the launcher. Index 1 is the packet owner.
  if (!busy) return gw_cpu.cpu[2];
  if (n==3) return gw_cpu.cpu[role>=GW_CPU_INSERT ? 0:2];
  if (role>=GW_CPU_INSERT) return gw_cpu.cpu[n-1];
  if (role==GW_ODD) return gw_cpu.cpu[2];
  return gw_cpu.cpu[n>=5?n-2:2];
}

static int gw_repin(unsigned role)
{
  static _Thread_local unsigned current;
  unsigned cpu=gw_target(role,GFW_READ(gw_cpu.busy));
  if (current==cpu) return 1;
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu,&set);
  if (syscall(SYS_sched_setaffinity,0,sizeof set,&set)) {
    __atomic_fetch_add(&gw_cpu.errors,1,__ATOMIC_RELAXED);
    return 0;
  }
  current=cpu;
  return 1;
}

// Only the disk thread samples the counters. Hysteresis avoids frequent
// migrations near thresholds and keeps capacity until the backlog drains.
static void gw_sample(u64 now,u64 rows,u64 ack)
{
  u64 dt=now-gw_cpu.last_ns;
  if (dt<1000000000ull) return;
  u64 bytes=GFW_READ(gw_cpu.bytes);
  if (gw_cpu.last_ns) {
    u64 pps=(rows-gw_cpu.last_rows)*1000000000ull/dt;
    u64 mbps=(bytes-gw_cpu.last_bytes)*8000ull/dt;
    u64 backlog=rows>=ack ? rows-ack:0;
    GFW_WRITE(gw_cpu.pps,pps);
    GFW_WRITE(gw_cpu.mbps,mbps);
    int high=pps>=100000 || mbps>=500 || backlog>=262144;
    int low=pps<50000 && mbps<250 && backlog<65536;
    gw_cpu.hot=high ? gw_cpu.hot+1:0;
    gw_cpu.cold=low ? gw_cpu.cold+1:0;
    unsigned busy=GFW_READ(gw_cpu.busy);
    if ((!busy && (gw_cpu.hot>=2 || backlog>=524288)) || (busy && gw_cpu.cold>=10)) {
      GFW_WRITE(gw_cpu.busy,!busy);
      __atomic_fetch_add(&gw_cpu.changes,1,__ATOMIC_RELAXED);
    }
  }
  gw_cpu.last_ns=now;
  gw_cpu.last_rows=rows;
  gw_cpu.last_bytes=bytes;
}
#endif
