#ifndef GFW_SHADOW_HS_H
#define GFW_SHADOW_HS_H

// Optional GFS1 literal matching. Only the stable C ABI of libhs.so.5 is
// used. All library objects stay opaque, including compile errors. Reject
// failed initialization. A run-time scan error triggers full scalar search.
#include <dlfcn.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

enum {
  GFW_SHADOW_HS_THREADS = 33,
  GFW_SHADOW_HS_BLOCK = 1,       // HS_MODE_BLOCK
  GFW_SHADOW_HS_SINGLE = 8,      // HS_FLAG_SINGLEMATCH per expression ID
};

struct hs_database;
struct hs_scratch;
struct hs_platform_info;
struct hs_compile_error;

typedef int (*gfw_shadow_hs_callback) (unsigned, unsigned long long,
                                       unsigned long long, unsigned, void *);
typedef struct {
  void *lib;
  struct hs_database *db;
  struct hs_scratch *scratch[GFW_SHADOW_HS_THREADS];
  unsigned threads, groups;
  uint64_t rules[GFW_SHADOW_MAX];  // one ID may represent several GFS1 rules
  int (*scan) (const struct hs_database *, const char *, unsigned, unsigned,
               struct hs_scratch *, gfw_shadow_hs_callback, void *);
  int (*free_scratch) (struct hs_scratch *);
  int (*free_database) (struct hs_database *);
} gfw_shadow_hs;

// Stop all users of the context before freeing it.
static inline void
gfw_shadow_hs_free (gfw_shadow_hs *hs)
{
  if (!hs) return;
  for (unsigned i = 0; i < GFW_SHADOW_HS_THREADS; i++)
    if (hs->scratch[i]) hs->free_scratch (hs->scratch[i]);
  if (hs->db) hs->free_database (hs->db);
  if (hs->lib) dlclose (hs->lib);
  memset (hs, 0, sizeof (*hs));
}

// Initialize a zeroed context once for an immutable, decoded policy. Each
// concurrent scanner owns its own thread index. No allocation during scans.
static inline int
gfw_shadow_hs_init (gfw_shadow_hs *hs, const gfw_shadow_policy *p, unsigned threads)
{
  if (!hs || hs->lib || !p || !p->count || p->count > GFW_SHADOW_MAX ||
      !threads || threads > GFW_SHADOW_HS_THREADS) return 0;

  const char *expr[GFW_SHADOW_MAX];
  unsigned flags[GFW_SHADOW_MAX], ids[GFW_SHADOW_MAX], groups = 0;
  size_t lengths[GFW_SHADOW_MAX];
  uint64_t rules[GFW_SHADOW_MAX] = {0};
  for (unsigned i = 0; i < p->count; i++) {
    const gfw_shadow_rule *r = &p->rules[i];
    if (!r->size || r->size > sizeof (r->content)) return 0;
    unsigned j = 0;
    while (j < groups && (lengths[j] != r->size ||
                          memcmp (expr[j], r->content, r->size))) j++;
    if (j == groups) {
      expr[j] = (const char *) r->content;
      lengths[j] = r->size; // literal API takes exact lengths, including 64
      flags[j] = GFW_SHADOW_HS_SINGLE;
      ids[j] = j;
      groups++;
    }
    rules[j] |= UINT64_C(1) << i;
  }

#if defined(__APPLE__)
  hs->lib = dlopen ("libhs.5.dylib", RTLD_NOW | RTLD_LOCAL);
#else
  hs->lib = dlopen ("libhs.so.5", RTLD_NOW | RTLD_LOCAL);
#endif
  if (!hs->lib) return 0;
  int (*valid_platform) (void);
  int (*compile_lit_multi) (const char *const *, const unsigned *, const unsigned *,
                            const size_t *, unsigned, unsigned,
                            const struct hs_platform_info *, struct hs_database **,
                            struct hs_compile_error **);
  int (*free_compile_error) (struct hs_compile_error *);
  int (*alloc_scratch) (const struct hs_database *, struct hs_scratch **);
#define GFW_HS_BIND(target, name) do {                                        \
    void *sym = dlsym (hs->lib, "hs_" #name);                                \
    _Static_assert (sizeof (target) == sizeof (sym), "dlsym ABI");           \
    if (!sym) goto fail;                                                     \
    memcpy (&(target), &sym, sizeof (sym));                                  \
  } while (0)
  GFW_HS_BIND (valid_platform, valid_platform);
  GFW_HS_BIND (compile_lit_multi, compile_lit_multi);
  GFW_HS_BIND (free_compile_error, free_compile_error);
  GFW_HS_BIND (alloc_scratch, alloc_scratch);
  GFW_HS_BIND (hs->free_scratch, free_scratch);
  GFW_HS_BIND (hs->free_database, free_database);
  GFW_HS_BIND (hs->scan, scan);
#undef GFW_HS_BIND
  if (valid_platform ()) goto fail;
  struct hs_compile_error *error = NULL;
  int rc = compile_lit_multi (expr, flags, ids, lengths, groups, GFW_SHADOW_HS_BLOCK,
                              NULL, &hs->db, &error);
  if (error) {
    free_compile_error (error);
    goto fail;
  }
  if (rc || !hs->db) goto fail;
  for (unsigned i = 0; i < threads; i++)
    if (alloc_scratch (hs->db, &hs->scratch[i]) || !hs->scratch[i]) goto fail;
  memcpy (hs->rules, rules, sizeof (rules));
  hs->threads = threads;
  hs->groups = groups;
  return 1;
fail:
  gfw_shadow_hs_free (hs);
  return 0;
}

typedef struct {
  const gfw_shadow_hs *hs;
  uint64_t hits;
} gfw_shadow_hs_result;

static inline int
gfw_shadow_hs_match (unsigned id, unsigned long long from, unsigned long long to,
                     unsigned flags, void *ctx)
{
  (void) from;
  (void) to;
  (void) flags;
  gfw_shadow_hs_result *r = ctx;
  if (id >= r->hs->groups) return 1; // abort whole scan, require scalar retry
  r->hits |= r->hs->rules[id];
  return 0;
}

// On failure leave *bits untouched. The caller must retry the full policy
// with scalar matching. On success port predicates still apply per rule.
static inline int
gfw_shadow_hs_candidates (gfw_shadow_hs *hs, unsigned thread, const uint8_t *payload,
                          size_t len, uint64_t *bits)
{
  if (!hs || !bits || thread >= hs->threads || !hs->scratch[thread] ||
      !hs->db || !hs->scan || (!payload && len) || len > UINT_MAX) return 0;
  gfw_shadow_hs_result result = { .hs = hs };
  if (len && hs->scan (hs->db, (const char *) payload, (unsigned) len, 0,
                       hs->scratch[thread], gfw_shadow_hs_match, &result)) return 0;
  *bits = result.hits;
  return 1;
}

#endif
