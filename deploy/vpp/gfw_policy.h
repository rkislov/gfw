// Immutable post-NAT ACL loaded before the PCI ports are enabled. The native
// input ACL and the mandatory Linux path remain independent enforcement points.
#include <fcntl.h>
#include <vppinfra/crypto/sha2.h>
#include <sys/stat.h>
#include <time.h>
#define ACL_WIDTH 104
typedef struct {
  u32 *head, *next, count, width;
  u8 *rules;
  char digest[65];
} gfw_acl_t;
static gfw_acl_t egress[2];

static int
in_prefix (const u8 *ip, const u8 *net, u8 bits)
{
  u8 n = bits / 8, rem = bits % 8;
  return !memcmp (ip, net, n) &&
         (!rem || !((ip[n] ^ net[n]) & (0xff << (8-rem))));
}

static u64
gfw_be64 (const u8 *p)
{
  u64 v = 0;
  for (int i=0; i<8; i++) v = (v << 8) | p[i];
  return v;
}

// UTC only. Overnight intervals belong to the day they started on.
static int
gfw_active (const u8 *r, u64 now)
{
  if (now < gfw_be64(r+108) || now >= gfw_be64(r+116)) return 0;
  u32 start = 256*r[104]+r[105], end = 256*r[106]+r[107];
  u32 day = (now/86400+4)%7, minute = (now/60)%1440;
  if (end > start) return (r[5] & (1<<day)) && minute>=start && minute<end;
  return ((r[5] & (1<<day)) && minute>=start) ||
         ((r[5] & (1<<((day+6)%7))) && minute<end);
}

// A packet competes with wildcard protocol, protocol-only and exact
// port rules of its own address family. Merge by original ordinal.
enum { GFW_BUCKETS = 256 + 2 * 65536 };
static inline u32
gfw_acl_bucket (u8 family, u8 proto, u16 port)
{
  u32 base = family == 6 ? GFW_BUCKETS : 0;
  if (proto == 6) return base + 256 + port;
  if (proto == 17) return base + 256 + 65536 + port;
  return base + proto;
}

static int
decide (u8 *row)
{
  gfw_acl_t *a = &egress[row[1]];
  if (!a->head)
    return 0;
  time_t now = 0;
  u32 port = row[42]*256 + row[43];
  u8 family = row[2], proto = row[3];
  u32 x = a->head[gfw_acl_bucket(family,0,0)];
  u32 y = proto ? a->head[gfw_acl_bucket(family,proto,0)] : ~0u;
  u32 z = (proto == 6 || proto == 17) && port ?
          a->head[gfw_acl_bucket(family,proto,port)] : ~0u;
  // Each lookup reads only chains belonging to this packet. Never
  // revisit a rule even if two bucket heads reference the same ordinal.
  u32 previous = ~0u;
  while (x != ~0u || y != ~0u || z != ~0u)
    {
      u32 i = x < y ? x : y;
      if (z < i) i = z;
      u32 next_rule;
      // Each chain is built in descending order and traversed in
      // ascending order. Never spin in a worker on a damaged link.
      if (i >= a->count || (previous != ~0u && i <= previous)) goto bad_index;
      previous = i;
      const u8 *r = a->rules + a->width*i;
      if (r[0] == row[2] && (!r[1] || r[1] == row[3]) &&
          in_prefix (row+8, r+8, r[2]) && in_prefix (row+24, r+24, r[3]))
        {
          if (r[5]) {
            if (!now && (now=time(0))<=0) {
              clib_memcpy(row+48,"@clock",6);
              return 2;
            }
            if (!gfw_active(r,now)) goto advance;
          }
          clib_memcpy (row+48,r+40,64);
          return r[4] ? 1 : 2;
        }
advance:
      next_rule = a->next[i];
      if (next_rule != ~0u) {
        if (next_rule <= i || next_rule >= a->count) goto bad_index;
        __builtin_prefetch(a->rules + a->width*next_rule,0,1);
      }
      if (i == x) x = next_rule;
      else if (i == y) y = next_rule;
      else z = next_rule;
    }
  clib_memcpy (row+48,"@default",8);
  return 2;
bad_index:
  clib_memcpy (row+48,"@unsupported",12);
  return 2;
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
      (st.st_mode&077) || st.st_size<8+ACL_WIDTH || st.st_size>8+100003*128)
    goto invalid;
  vec_validate(buf, st.st_size-1);
  for (int off=0;off<st.st_size;){
    ssize_t got=read(f,buf+off,st.st_size-off);
    if (got<=0) goto invalid;
    off+=got;
  }
  u32 n = (u32)buf[4]<<24 | buf[5]<<16 | buf[6]<<8 | buf[7];
  u32 width=!memcmp(buf,"GFW2",4) ? 128 : ACL_WIDTH;
  if ((width==ACL_WIDTH && memcmp(buf,"GFW1",4)) || !n || n>100003 || st.st_size!=8+n*width)
    goto invalid;
  for (u32 i=0;i<n;i++){
    u8 *r=buf+8+i*width;
    u8 bits=r[0]==4 ? 32 : 128;
    if ((r[0]!=4 && r[0]!=6) || r[2]>bits || r[3]>bits || r[4]>1 ||
        (r[5] && (width!=128 || r[5]>127 || r[104]*256+r[105]>=1440 ||
          r[106]*256+r[107]>1440 || !memcmp(r+104,r+106,2) ||
          gfw_be64(r+108)>gfw_be64(r+116))) || !r[40] || ((r[6]||r[7]) && r[1]!=6 && r[1]!=17))
      goto invalid;
  }
  close(f);
  gfw_acl_t a={0};
  // This image is immutable for the life of the VPP process.
  u8 digest[32];
  const char *hex = "0123456789abcdef";
  clib_sha256(buf, st.st_size, digest);
  for (int i=0; i<32; i++){
    a.digest[2*i] = hex[digest[i] >> 4];
    a.digest[2*i+1] = hex[digest[i] & 15];
  }
  vec_validate_init_empty(a.head,2*GFW_BUCKETS-1,~0u);
  vec_validate(a.next,n-1);
  a.rules=buf+8;
  a.count=n;
  a.width=width;
  for (int i=n-1;i>=0;i--){
    u8 *r=a.rules+i*width;
    int port=r[6]*256+r[7];
    port = gfw_acl_bucket(r[0],r[1],port);
    a.next[i]=a.head[port];
    a.head[port]=i;
  }
  // Publish only the fully validated, ordered image under the CLI
  // worker barrier. A damaged bucket must never hide an earlier deny.
  u32 linked=0;
  for (u32 bucket=0;bucket<2*GFW_BUCKETS;bucket++) {
    for (u32 i=a.head[bucket];i!=~0u;i=a.next[i]) {
      if (i>=n || ++linked>n || (a.next[i]!=~0u && a.next[i]<=i))
        goto corrupt;
      u8 *r=a.rules+i*width;
      if (gfw_acl_bucket(r[0],r[1],r[6]*256+r[7])!=bucket) goto corrupt;
    }
  }
  if (linked!=n) goto corrupt;
  egress[side]=a;
  vlib_cli_output(vm,"GFW policy %s %u",side?"lan":"wan",n);
  return 0;
corrupt:
  vec_free(a.head);
  vec_free(a.next);
  f=-1;
invalid:
  if (f>=0) close(f);
  vec_free(buf);
  return clib_error_return(0,"invalid policy file");
}
VLIB_CLI_COMMAND (gfw_policy_command, static) = {
 .path="gfw policy", .short_help="gfw policy <wan|lan>", .function=load_policy,
};
