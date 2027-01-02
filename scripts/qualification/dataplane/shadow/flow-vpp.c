// Standalone lab build only. Feed generated frames to the same decision and
// WAL functions as the output arc. No port ownership, sockets or injection.
#if !defined(GFW_NATIVE_LAB) || !defined(GFW_TEST_IDENTITY) || !defined(GFW_VPP_WAL) || !defined(GFW_L7_COMPARE)
#error "requires the isolated GFW native test build"
#endif
#include "gfw_audit.c"
#include <sys/resource.h>

static u64
usage_us(const struct rusage *r)
{
  return ((u64)r->ru_utime.tv_sec+r->ru_stime.tv_sec)*1000000+
         r->ru_utime.tv_usec+r->ru_stime.tv_usec;
}

static clib_error_t *
flow_replay(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  unsigned mbps=0,passes=1;
  if (!unformat(input,"%u",&mbps) || mbps>1000) return clib_error_return(0,"expected 0..1000 Mbit/s");
  if (unformat_check_input(input)!=UNFORMAT_END_OF_INPUT &&
      (!unformat(input,"%u",&passes) || !passes || passes>32))
    return clib_error_return(0,"expected 1..32 capture passes");
  if (!async_enabled || !gw.lane || !native_uri.reads || !native_primary.sni ||
      native_second || !shadow_policy.count || gw.lane->head ||
      unformat_check_input(input)!=UNFORMAT_END_OF_INPUT)
    return clib_error_return(0,"expected an unused isolated WAL and GFUD");
  FILE *fp=fopen("/tmp/gfwinput/test.pcap","rb");
  u8 packet[1514];
  u32 hdr[6];
  if (!fp) return clib_error_return(0,"missing test input");
  u64 count=0,peak=0,denied=0,lan_rows=0,bits=0;
  if (fread(hdr,1,24,fp)!=24 || hdr[0]!=0xa1b2c3d4 || hdr[5]!=1) goto failed;
  gfw_async_lane *q=gw.lane;
  struct rusage before,after;
  if (getrusage(RUSAGE_SELF,&before)) goto failed;
  u64 start=gw_time_ns();
  struct timespec rt;
  if (clock_gettime(CLOCK_REALTIME,&rt)) goto failed;
  u64 ms=(u64)rt.tv_sec*1000+rt.tv_nsec/1000000;
  // A continuous run: never reset TCP state, the journal, serial numbers
  // or pacing at the capture boundary. Only rewind the immutable input.
  u64 pass_rows=0,base=0,full_durable=0,full_ack=0;
  unsigned pass=1,saturated=0;
  for (;;) {
    size_t bytes=fread(hdr,1,16,fp);
    if (!bytes && feof(fp) && !ferror(fp)) {
      if (!pass_rows) pass_rows=count;
      if (!pass_rows || count-base!=pass_rows) goto failed;
      if (pass==passes) break;
      if (fseek(fp,24,SEEK_SET)) goto failed;
      pass++;
      base=count;
      continue;
    }
    unsigned n=hdr[2];
    if (bytes!=16 || n!=hdr[3] || n<54 || n>sizeof packet || count-base>=1500000 ||
        fread(packet,1,n,fp)!=n || packet[12]!=8 || packet[13] || packet[14]!=0x45 ||
        packet[23]!=6 || (packet[4]!=1 && packet[4]!=2) || packet[5]!=2) goto failed;
    const u8 *ip=packet+14;
    unsigned len=gfw_shadow_u16(ip+2);
    if (len<40 || len>n-14 || ip[32]!=0x50 || (ip[6]&63) || ip[7]) goto failed;
    // Pace the file source independently of downstream queue depth.
    // Count FCS, preamble/SFD and IFG in the target wire rate.
    bits+=(n+24)*8;
    if (mbps && !(count&127)) {
      u64 due=start+bits*1000/mbps;
      u64 now=gw_time_ns();
      if (due>now+1000000) vlib_process_suspend(vm,(double)(due-now)/1e9);
    }
    u64 depth=count-GFW_READ(q->tail);
    if (depth>=q->capacity) {
      // Never slow the source to match the writer. Reject this run, but
      // first give every previously accepted row the usual drain window.
      full_durable=count-depth;
      full_ack=GFW_READ(q->acked);
      bits-=(n+24)*8; // The frame that found a full ring was never admitted.
      saturated=1;
      break;
    }
    peak=clib_max(peak,depth+1);
    unsigned slot=count&(q->capacity-1);
    u8 *r=q->data+256*slot;
    clib_memset(r,0,256);
    r[0]=5;r[1]=packet[4]==1;r[2]=4;r[3]=6;r[4]=ip[2];r[5]=ip[3];r[7]=2;
    clib_memcpy(r+8,ip+12,4);clib_memcpy(r+24,ip+16,4);
    clib_memcpy(r+40,ip+20,4);
    r[47]=r[1]+1;
    r[112]=4;r[113]=6;
    clib_memcpy(r+114,ip+2,4);
    r[119]=ip[33];clib_memcpy(r+120,ip+24,8);
    unsigned err=gfw_native_decide(r,ip,len,count+1,1,2,1,&native_primary,count+1);
    if (err && err!=2) goto failed;
    gw_stamp_stages(r,238,0,0,0,err);
    lan_rows+=r[1];denied+=err==2;
    u64 tick=gw_time_ns();
    gw.at[slot]=ms+(tick-start)/1000000;
    if (gw.clock) gw.clock->stamp[slot]=tick;
    count++;
    if (!(count&127)) GFW_WRITE(q->head,count);
  }
  GFW_WRITE(q->head,count);
  u64 loaded=gw_time_ns();
  while (GFW_READ(q->acked)!=count && gw_time_ns()-loaded<60000000000ULL)
    vlib_process_suspend(vm,.01);
  u64 end=gw_time_ns();
  if (!count || GFW_READ(q->acked)!=count || GFW_READ(q->tail)!=count ||
      gw.inserted!=count || gw.disk_errors || gw.retries || q->lost) goto failed;
  // Print even on saturation, after the accepted prefix has drained.
  // Never count the drain as time available to the file source.
  vlib_cli_output(vm,"GFW replay prepare layout=%u rows=%llu blocks=%llu columns_ns=%llu codec_ns=%llu digest_ns=%llu encode_ns=%llu sync_ns=%llu helper_rows=%llu",
    GW_WAL_LAYOUT,count,gw.written,gw.columns_ns,gw.codec_ns,gw.digest_ns,gw.encode_ns,gw.sync_ns,gw.pair_rows);
  if (gw.coalesce)
    vlib_cli_output(vm,"GFW replay coalesce budget_ms=%u tries=%llu hits=%llu wait_ns=%llu",
                    GW_COALESCE_MS,gw.coalesce_tries,gw.coalesce_hits,gw.coalesce_ns);
  if (gw.pipeline)
    vlib_cli_output(vm,"GFW replay pipeline depth=%u even_cpu_ns=%llu odd_cpu_ns=%llu",gw.pipeline,
                    GFW_READ(gw.pipeline_cpu_ns[0]),GFW_READ(gw.pipeline_cpu_ns[1]));
  if (gw.overlap)
    vlib_cli_output(vm,"GFW replay overlap blocks=%llu rows=%llu cpu_ns=%llu wait_ns=%llu",
                    gw.hash_blocks,gw.hash_rows,gw.hash_cpu_ns,gw.hash_wait_ns);
  if (saturated) {
    vlib_cli_output(vm,"GFW replay pressure target_mbps=%u wire_bits=%llu processing_us=%llu durable=%llu confirmed=%llu drain_us=%llu",
                    mbps,bits,(loaded-start)/1000,full_durable,full_ack,(end-loaded)/1000);
    vlib_cli_output(vm,"GFW replay saturated capacity=%u accepted=%llu acked=%llu",
                    q->capacity,count,q->acked);
    // Retain a diagnostic fence for an independent read of every
    // admitted packet. Never emit a success marker for this run.
    vlib_cli_output(vm,"GFW rejected prefix=%llu lan=%llu drops=%llu bits=%llu passes=%u",
                    count,lan_rows,denied,bits,passes);
    goto failed;
  }
  if (getrusage(RUSAGE_SELF,&after)) goto failed;
  fclose(fp);
  vlib_cli_output(vm,"GFW file passes=%u per_pass=%llu",pass,(unsigned long long)pass_rows);
  vlib_cli_output(vm,"GFW file cpu_us=%llu maxrss_kib=%llu",
    (unsigned long long)(usage_us(&after)-usage_us(&before)),(unsigned long long)after.ru_maxrss);
  vlib_cli_output(vm,"GFW replay rows=%llu lan=%llu deny=%llu peak=%llu inserted=%llu acked=%llu blocks=%llu target_mbps=%u wire_bits=%llu processing_us=%llu drain_us=%llu",
    count,lan_rows,denied,peak,gw.inserted,q->acked,gw.written,mbps,bits,(loaded-start)/1000,(end-loaded)/1000);
  return 0;
failed:
  fclose(fp);
  return clib_error_return(0,"replay failed rows=%llu peak=%llu inserted=%llu acked=%llu errors=%llu retries=%llu",
    count,peak,gw.inserted,gw.lane->acked,gw.disk_errors,gw.retries);
}
VLIB_CLI_COMMAND(test_flow_replay,static)={
  .path="gfw test-flow-replay", .short_help="gfw test-flow-replay <Mbit/s> [passes]", .function=flow_replay,
};
