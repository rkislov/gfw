// Qualification only. No verdicts, no policy changes, no retained payload.
// Both directions must visit the same worker in the same address domain.
#include <time.h>
#include "gfw_ndpi.h"
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "GFW nDPI isolated qualification",
};

static gfw_ndpi_ctx engine;
static u32 ports[2] = { ~0u, ~0u };
static u64 packets, dns, errors, to_port[2];
static struct {
  u16 sport, dport, serial;
  gfw_ndpi_result result;
} samples[1024];

static inline u16
be16 (const u8 *p)
{
  return (u16) p[0] << 8 | p[1];
}

VLIB_NODE_FN (gfw_ndpi_node) (vlib_main_t *vm, vlib_node_runtime_t *node,
                              vlib_frame_t *frame)
{
  u32 *ids = vlib_frame_vector_args (frame);
  u16 next[VLIB_FRAME_SIZE];
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  u64 now = (u64) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  for (int i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, ids[i]);
      const u8 *eth = vlib_buffer_get_current (b);
      u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];
      vnet_feature_next_u16 (&next[i], b);
      if (b->current_length >= 14 && be16 (eth + 12) == 0x0806)
        continue;
      if (vm->thread_index != 1 || (tx != ports[0] && tx != ports[1]) ||
          b->current_length < 34 || (b->flags & VLIB_BUFFER_NEXT_PRESENT))
        goto invalid;
      const u8 *ip = eth + 14;
      int v4 = be16 (eth + 12) == 0x0800;
      if ((!v4 && (be16 (eth + 12) != 0x86dd || b->current_length < 54)) ||
          (ip[0] >> 4) != (v4 ? 4 : 6))
        goto invalid;
      unsigned len = v4 ? be16 (ip + 2) : 40u + be16 (ip + 4);
      gfw_ndpi_result result = {0};
      if (len + 14 > b->current_length ||
          gfw_ndpi_classify (&engine, ip, len, now, &result) != 1)
        goto invalid;
      unsigned off = v4 ? 4 * (ip[0] & 15) : 40;
      if (packets < ARRAY_LEN (samples) && off + 10 <= len)
        {
          samples[packets].sport = be16 (ip + off);
          samples[packets].dport = be16 (ip + off + 2);
          samples[packets].serial = be16 (ip + off + 8);
          samples[packets].result = result;
        }
      packets++;
      to_port[tx == ports[1]]++;
      if ((result.app && !strcmp (gfw_ndpi_name (&engine, result.app), "DNS")) ||
          (result.master && !strcmp (gfw_ndpi_name (&engine, result.master), "DNS")))
        dns++;
      continue;
    invalid:
      __atomic_fetch_add (&errors, 1, __ATOMIC_RELAXED);
    }
  vlib_buffer_enqueue_to_next (vm, node, ids, next, frame->n_vectors);
  return frame->n_vectors;
}
VLIB_REGISTER_NODE (gfw_ndpi_node) = {
  .name = "gfw-ndpi-lab",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
  .next_nodes = { [0] = "error-drop" },
};
VNET_FEATURE_INIT (gfw_ndpi_feature, static) = {
  .arc_name = "interface-output", .node_name = "gfw-ndpi-lab",
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};

static clib_error_t *
start_dpi (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 a, b;
  if (!getenv ("GFW_AUDIT_LAB") || strcmp (getenv ("GFW_AUDIT_LAB"), "isolated") ||
      vlib_num_workers () != 1 || ports[0] != ~0u ||
      !unformat (input, "%U %U", unformat_vnet_sw_interface, vnet_get_main (), &a,
                  unformat_vnet_sw_interface, vnet_get_main (), &b) || a == b)
    return clib_error_return (0, "requires isolated lab with one worker and two ports");
  const char *why = gfw_ndpi_init (&engine, 8192);
  if (why)
    return clib_error_return (0, "nDPI: %s", why);
  int rc = vnet_feature_enable_disable ("interface-output", "gfw-ndpi-lab", a, 1, 0, 0);
  if (rc || vnet_feature_enable_disable ("interface-output", "gfw-ndpi-lab", b, 1, 0, 0))
    {
      if (!rc)
        vnet_feature_enable_disable ("interface-output", "gfw-ndpi-lab", a, 0, 0, 0);
      gfw_ndpi_close (&engine);
      return clib_error_return (0, "could not attach both ports");
    }
  ports[0] = a;
  ports[1] = b;
  vlib_cli_output (vm, "GFW nDPI enabled");
  return 0;
}

static clib_error_t *
show_dpi (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  if (ports[0] == ~0u)
    return clib_error_return (0, "nDPI disabled");
  if (unformat (input, "samples"))
    {
      for (unsigned j = 0; j < packets && j < ARRAY_LEN (samples); j++)
        {
          gfw_ndpi_result r = samples[j].result;
          vlib_cli_output (vm, "sample %u %u %u %u|%s|%s|%s", j, samples[j].sport,
            samples[j].dport, samples[j].serial,
            r.master ? gfw_ndpi_name (&engine, r.master) : "",
            r.app ? gfw_ndpi_name (&engine, r.app) : "Unknown",
            r.category ? gfw_ndpi_category (&engine, r.category) : "");
        }
      return 0;
    }
  vlib_cli_output (vm, "GFW nDPI packets %llu dns %llu other %llu errors %llu active %u evicted %llu left %llu right %llu",
    packets, dns, packets - dns, errors, (u32) engine.active, (u64) engine.evictions, to_port[0], to_port[1]);
  return 0;
}

VLIB_CLI_COMMAND (gfw_ndpi_start, static) = {
  .path = "gfw ndpi", .short_help = "gfw ndpi <left> <right>", .function = start_dpi,
};
VLIB_CLI_COMMAND (gfw_ndpi_show, static) = {
  .path = "show gfw ndpi", .short_help = "show gfw ndpi [samples]", .function = show_dpi,
};
