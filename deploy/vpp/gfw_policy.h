// Immutable post-NAT ACL loaded before the PCI ports are enabled. The native
// input ACL and the mandatory Linux path remain independent enforcement points.
#include <fcntl.h>
#include <vppinfra/crypto/sha2.h>
#include <sys/stat.h>
#include <time.h>
#include "gfw_acl_index.h"
static gfw_acl_t egress[2];

static inline int decide(u8 *row)
{
  const gfw_acl_t *a=&egress[row[1]];
  return a->head?gfw_acl_decide(a,row,0):0;
}

static clib_error_t *
load_policy (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  int side;
  if (unformat(input,"wan")) side=0;
  else if (unformat(input,"lan")) side=1;
  else return clib_error_return(0,"expected wan or lan");
  if (egress[side].head || wan == ~0u)
    return clib_error_return(0,"enable audit once before loading policy");
  const char *path = side ? "/run/gfw-fast/policy-lan" : "/run/gfw-fast/policy-wan";
  int f = open(path, O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  struct stat st;
  u8 *buf=0;
  if (f<0 || fstat(f,&st) || !S_ISREG(st.st_mode) || st.st_uid!=0 ||
      (st.st_mode&077) || st.st_size<8+ACL_WIDTH || st.st_size>8+GFW_ACL_MAX*128)
    goto invalid;
  vec_validate(buf, st.st_size-1);
  for (int off=0;off<st.st_size;){
    ssize_t got=read(f,buf+off,st.st_size-off);
    if (got<=0) goto invalid;
    off+=got;
  }
  u32 n = (u32)buf[4]<<24 | buf[5]<<16 | buf[6]<<8 | buf[7];
  u32 width=!memcmp(buf,"GFW2",4) ? 128 : ACL_WIDTH;
  if ((width==ACL_WIDTH && memcmp(buf,"GFW1",4)) || !n || n>GFW_ACL_MAX || st.st_size!=8+n*width)
    goto invalid;
  close(f); f=-1;
  gfw_acl_t a={0};
  // This image is immutable for the life of the VPP process.
  u8 digest[32];
  const char *hex = "0123456789abcdef";
  clib_sha256(buf, st.st_size, digest);
  for (int i=0; i<32; i++){
    a.digest[2*i] = hex[digest[i] >> 4];
    a.digest[2*i+1] = hex[digest[i] & 15];
  }
  a.rules=buf+8;
  a.count=n;
  a.width=width;
  if (!gfw_acl_build(&a)) goto invalid;
  egress[side]=a;
  vlib_cli_output(vm,"GFW policy %s %u",side?"lan":"wan",n);
  return 0;
invalid:
  if (f>=0) close(f);
  vec_free(buf);
  return clib_error_return(0,"invalid policy file");
}
VLIB_CLI_COMMAND (gfw_policy_command, static) = {
 .path="gfw policy", .short_help="gfw policy <wan|lan>", .function=load_policy,
};
#if defined(GFW_TEST_IDENTITY) && defined(GFW_NATIVE_LAB)
// Pre-traffic probes only. Never count them as received or audited packets.
// Exercise the same classifier with a distinct key, action and ID per rule.
static clib_error_t *
gfw_acl_check(vlib_main_t *vm,unformat_input_t *input,vlib_cli_command_t *cmd)
{
  (void)cmd;
  u32 n;
  if (!unformat(input,"%u",&n) || (n!=10000 && n!=100000 && n!=200000))
    return clib_error_return(0,"expected an ACL profile size");
  const u8 pair[]={192,0,2,2,198,51,100,2};
  for (u32 side=0;side<2;side++) {
    if (!egress[side].head || egress[side].indexed<n)
      return clib_error_return(0,"incomplete ACL index");
    for (u32 i=0;i<n;i++) {
      u8 row[128]={0};
      row[1]=side;row[2]=4;row[3]=17;row[43]=side?99:53;
      memcpy(row+8,pair+4*side,4);
      memcpy(row+24,pair+4*(1-side),4);
      u8 *key=row+((i&2)?8:24);
      key[0]=10;key[1]=i>>16;key[2]=i>>8;key[3]=i;
      char name[64]={0};
      snprintf(name,sizeof name,"scale-%s-%06u",side?"lan":"wan",i);
      if (decide(row)!=((i&1)?1:2) || memcmp(name,row+48,64))
        return clib_error_return(0,"ACL mismatch side %u ordinal %u",side,i);
    }
  }
  vlib_cli_output(vm,"GFW ACL verified wan=%u lan=%u mismatches=0",n,n);
  return 0;
}
VLIB_CLI_COMMAND (gfw_acl_check_command,static) = {
 .path="gfw acl-check", .short_help="gfw acl-check <entries>", .function=gfw_acl_check,
};
#endif
