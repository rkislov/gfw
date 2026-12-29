// GFW inline fabric. The Linux FORWARD record includes denied packets.
// This second, independent record proves arrival at the VPP output arc.
#include <sys/socket.h>
#include <sys/un.h>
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
static int
commit_frame (u8 *rows, int bytes)
{
  if (fd < 0)
    {
      struct sockaddr_un sa = { .sun_family = AF_UNIX,
                                .sun_path = "/run/gfw-agent/vpp-audit/vpp.sock" };
      // Wait through transient fsync stalls, without retrying an ambiguous
      // transaction. Discard its socket on timeout to fence any late ACK.
      struct timeval tv = { .tv_sec = 4 };
      fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
      if (fd < 0)
        return 0;
      if (setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) ||
          setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) ||
          connect (fd, (void *) &sa, sizeof sa))
        goto fail;
    }
  u8 ack;
  if (send (fd, rows, bytes, MSG_NOSIGNAL) == bytes &&
      recv (fd, &ack, 1, MSG_TRUNC) == 1 && ack == 1)
    return 1;
fail:
  close (fd);
  fd = -1;
  return 0;
}

static char *errors[] = { "GFW audit unavailable", "GFW unsupported frame", "GFW policy deny" };
VLIB_NODE_FN (gfw_audit_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                               vlib_frame_t *frame)
{
  u32 *ids = vlib_frame_vector_args (frame);
  u16 next[VLIB_FRAME_SIZE], slots[VLIB_FRAME_SIZE];
  u8 rows[VLIB_FRAME_SIZE*128];
  int wide = egress[0].head || egress[1].head;
  int width = wide ? 128 : 48;
  int n = 0;
  for (int i = 0; i < frame->n_vectors; i++)
    {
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
      r[0] = wide ? 3 : 1; // wire version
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
      if (wide)
        {
          r[7] = vm->thread_index;
          // Match traffic.HeaderTrace. No packet marks or payload copies.
          u8 *tag = r+112, *l4 = ip+off;
          int avail = clib_min (len, b->current_length-14) - off;
          if (!(v4 && ((ip[6]&63) || ip[7])) &&
              ((r[3] == 6 && avail >= 14) ||
               ((r[3] == 1 || r[3] == 58 || r[3] == 17) && avail >= 8)))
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
              } else {
                clib_memcpy(tag+8,l4,2);
                clib_memcpy(tag+10,l4+6,2);
              }
            }
          // Never interpret an unknown fragment or extension as a wildcard permit.
          if (egress[r[1]].head &&
              ((v4 && ((ip[6]&63) || ip[7])) ||
               (!v4 && (r[3]==0 || r[3]==43 || r[3]==44 || r[3]==51 || r[3]==60))))
            {
              r[6] = 2;
              clib_memcpy (r+48,"@unsupported",12);
            }
          else
            r[6] = decide (r);
          if (r[6] == 2)
            {
              b->error = node->errors[2];
              next[i] = 0;
            }
        }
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
  if (unformat(input, "images"))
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
