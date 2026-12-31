#ifndef GFW_NDPI_H
#define GFW_NDPI_H

/*
 * nDPI classifier only. No verdicts, forwarding or packet retention.
 * Initialise zeroed contexts sequentially before starting VPP workers.
 * One context belongs to one shard and one network zone. Both directions
 * of a flow must reach that shard under exclusive access. Stop workers
 * before closing contexts.
 *
 * The ABI below mirrors internal/l7/classify.py. Never mix structures from
 * distribution headers with a different library selected by the loader.
 */
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define GFW_NDPI_CAPACITY 8192u
_Static_assert(GFW_NDPI_CAPACITY <= UINT16_MAX, "nDPI slot index");

typedef struct {
    uint16_t master, app;
    uint32_t category;
} gfw_ndpi_result;

_Static_assert(sizeof(gfw_ndpi_result) == 8 &&
               offsetof(gfw_ndpi_result, category) == 4, "nDPI protocol ABI");

typedef struct {
    void *state;
    uint64_t seen_ms;
    uint8_t key[38]; /* family, transport, two sorted address + port pairs */
    uint8_t syn[5]; /* side (1 or 2), followed by TCP initial sequence */
    uint16_t bucket, chain_prev, chain_next;
    uint16_t older, newer;
} gfw_ndpi_slot;

typedef struct {
    void *lib, *module;
    gfw_ndpi_slot *slots;
    /* Slot links are one-based. Zero terminates a chain or the LRU list. */
    uint16_t *buckets, oldest, newest;
    uint32_t size, capacity, active;
    uint64_t evictions, expired;
    uint16_t (*api_version)(void);
    uint32_t (*flow_size)(void);
    void *(*create)(uint64_t);
    void (*destroy)(void *);
    void (*set_mask)(void *, const void *);
    void (*finalize)(void *);
    void *(*alloc_flow)(size_t);
    void (*free_flow)(void *);
    gfw_ndpi_result (*process)(void *, void *, const uint8_t *, uint16_t, uint64_t);
    const char *(*name)(void *, uint16_t);
    const char *(*category_name)(void *, uint32_t);
} gfw_ndpi_ctx;

static inline void gfw_ndpi_close(gfw_ndpi_ctx *ctx)
{
    if (!ctx) return;
    if (ctx->slots) {
        for (uint32_t i = 0; i < ctx->capacity; ++i)
            if (ctx->slots[i].state) ctx->free_flow(ctx->slots[i].state);
        free(ctx->slots);
    }
    free(ctx->buckets);
    if (ctx->module) ctx->destroy(ctx->module);
    if (ctx->lib) dlclose(ctx->lib);
    memset(ctx, 0, sizeof(*ctx));
}

/* Errors are static strings. Every failure leaves a fresh context closed. */
static inline const char *gfw_ndpi_init(gfw_ndpi_ctx *ctx, uint32_t capacity)
{
    if (!ctx || ctx->lib || !capacity || capacity > GFW_NDPI_CAPACITY)
        return "invalid nDPI context or capacity";
    ctx->lib = dlopen("libndpi.so.4.2", RTLD_NOW | RTLD_LOCAL);
    if (!ctx->lib) return "cannot load libndpi.so.4.2";

    const char *error;
#define GFW_NDPI_BIND(field, symbol) do {                                      \
    void *address = dlsym(ctx->lib, "ndpi_" #symbol);                          \
    _Static_assert(sizeof(ctx->field) == sizeof(address), "dlsym ABI");        \
    if (!address) { error = "missing ndpi_" #symbol; goto fail; }              \
    memcpy(&ctx->field, &address, sizeof(address));                            \
} while (0)
    GFW_NDPI_BIND(api_version, get_api_version);
    if (ctx->api_version() != 9811) {
        error = "incompatible nDPI API (expected 9811)";
        goto fail;
    }
    GFW_NDPI_BIND(flow_size, detection_get_sizeof_ndpi_flow_struct);
    GFW_NDPI_BIND(create, init_detection_module);
    GFW_NDPI_BIND(destroy, exit_detection_module);
    GFW_NDPI_BIND(set_mask, set_protocol_detection_bitmask2);
    GFW_NDPI_BIND(finalize, finalize_initialization);
    GFW_NDPI_BIND(alloc_flow, flow_malloc);
    GFW_NDPI_BIND(free_flow, free_flow);
    GFW_NDPI_BIND(process, detection_process_packet);
    GFW_NDPI_BIND(name, get_proto_name);
    GFW_NDPI_BIND(category_name, category_get_name);
#undef GFW_NDPI_BIND

    ctx->size = ctx->flow_size();
    /* Allow one transient replacement so allocation failure cannot evict
     * a valid entry. Additional protocol allocations belong to libndpi. */
    if (!ctx->size || ctx->size >= 65536 ||
        (uint64_t)(capacity + 1) * ctx->size > (64u << 20)) {
        error = "invalid or oversized nDPI flow table";
        goto fail;
    }
    ctx->capacity = capacity;
    ctx->slots = calloc(capacity, sizeof(*ctx->slots));
    ctx->buckets = calloc(capacity, sizeof(*ctx->buckets));
    if (!ctx->slots || !ctx->buckets || !(ctx->module = ctx->create(0))) {
        error = "nDPI initialisation failed";
        goto fail;
    }
    uint64_t mask[8];
    memset(mask, 0xff, sizeof(mask));
    ctx->set_mask(ctx->module, mask);
    ctx->finalize(ctx->module);
    return NULL;
fail:
    gfw_ndpi_close(ctx);
    return error;
}

static inline const char *gfw_ndpi_name(const gfw_ndpi_ctx *ctx, uint16_t id)
{
    const char *name = ctx && ctx->module && id ? ctx->name(ctx->module, id) : NULL;
    return name ? name : "Unknown";
}

static inline const char *gfw_ndpi_category(const gfw_ndpi_ctx *ctx, uint32_t id)
{
    const char *name = ctx && ctx->module && id ? ctx->category_name(ctx->module, id) : NULL;
    return name ? name : "";
}

static inline uint16_t gfw_ndpi_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* Exact recency even when many packets share the same millisecond. */
static inline void gfw_ndpi_touch(gfw_ndpi_ctx *ctx, uint16_t id)
{
    if (ctx->newest == id) return;
    gfw_ndpi_slot *s = &ctx->slots[id - 1];
    if (s->older) ctx->slots[s->older - 1].newer = s->newer;
    else if (ctx->oldest == id) ctx->oldest = s->newer;
    if (s->newer) ctx->slots[s->newer - 1].older = s->older;
    s->older = ctx->newest;
    s->newer = 0;
    if (ctx->newest) ctx->slots[ctx->newest - 1].newer = id;
    else ctx->oldest = id;
    ctx->newest = id;
}

static inline void gfw_ndpi_reindex(gfw_ndpi_ctx *ctx, uint16_t id, uint16_t bucket)
{
    gfw_ndpi_slot *s = &ctx->slots[id - 1];
    if (s->state) {
        if (s->chain_prev) ctx->slots[s->chain_prev - 1].chain_next = s->chain_next;
        else ctx->buckets[s->bucket] = s->chain_next;
        if (s->chain_next) ctx->slots[s->chain_next - 1].chain_prev = s->chain_prev;
    }
    s->bucket = bucket;
    s->chain_prev = 0;
    s->chain_next = ctx->buckets[bucket];
    if (s->chain_next) ctx->slots[s->chain_next - 1].chain_prev = id;
    ctx->buckets[bucket] = id;
}

/* Parse once, before taking the shard lock. Always compare the complete
 * canonical tuple. Its hash is only a shard and bucket selector. */
typedef struct {
    uint8_t key[38], syn[5];
    uint16_t len, key_len;
    uint32_t hash;
} gfw_ndpi_packet;

static inline int gfw_ndpi_parse(const uint8_t *ip, size_t available, gfw_ndpi_packet *p)
{
    if (!ip || available < 20) return 0;
    uint8_t *key = p->key, *syn = p->syn;
    memset(syn, 0, sizeof(p->syn));
    size_t off, len, width;
    const uint8_t *src;
    key[0] = ip[0] >> 4;
    if (key[0] == 4) {
        off = (ip[0] & 15u) * 4u;
        len = gfw_ndpi_be16(ip + 2);
        if (off < 20 || (gfw_ndpi_be16(ip + 6) & 0x3fffu)) return 0;
        key[1] = ip[9];
        src = ip + 12;
        width = 4;
    } else if (key[0] == 6 && available >= 40) {
        off = 40;
        len = 40u + gfw_ndpi_be16(ip + 4);
        key[1] = ip[6]; /* Extension headers are outside this prototype. */
        src = ip + 8;
        width = 16;
    } else return 0;
    if (len > available || len > UINT16_MAX || len < off + 8) return 0;
    const uint8_t *ports = ip + off, *dst = src + width;
    if (key[1] == 17) {
        if (gfw_ndpi_be16(ports + 4) != len - off) return 0;
    } else if (key[1] == 6 && len >= off + 20) {
        size_t header = (ports[12] >> 4) * 4u;
        if (header < 20 || header > len - off) return 0;
    } else return 0;

    int order = memcmp(src, dst, width);
    int reverse = order > 0 || (!order && gfw_ndpi_be16(ports) > gfw_ndpi_be16(ports + 2));
    memcpy(key + 2, reverse ? dst : src, width);
    memcpy(key + 2 + width, ports + (reverse ? 2 : 0), 2);
    memcpy(key + 4 + width, reverse ? src : dst, width);
    memcpy(key + 4 + 2*width, ports + (reverse ? 0 : 2), 2);
    size_t key_len = 6 + 2*width;
    if (key[1] == 6 && (ports[13] & 0x12u) == 2) {
        syn[0] = (uint8_t)(1 + reverse);
        memcpy(syn + 1, ports + 4, 4);
    }

    /* Every bucket shares the full pool. Compare the entire key and only
     * recycle an unrelated flow once all slots are occupied. */
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < key_len; ++i) hash = (hash ^ key[i]) * 16777619u;
    hash ^= hash >> 16;
    p->hash = hash;
    p->key_len = (uint16_t)key_len;
    p->len = (uint16_t)len;
    return 1;
}

static inline int gfw_ndpi_process(gfw_ndpi_ctx *ctx, const uint8_t *ip,
                                   const gfw_ndpi_packet *p, uint64_t now_ms,
                                   gfw_ndpi_result *out)
{
    const uint8_t *key = p->key, *syn = p->syn;
    size_t key_len = p->key_len;
    uint16_t bucket = (uint16_t)(p->hash % ctx->capacity);
    uint16_t id = ctx->buckets[bucket];
    while (id) {
        gfw_ndpi_slot *s = &ctx->slots[id - 1];
        if (!memcmp(s->key, key, key_len)) break;
        id = s->chain_next;
    }
    int match = id != 0;
    if (!match) id = ctx->active < ctx->capacity ? (uint16_t)(ctx->active + 1) : ctx->oldest;
    gfw_ndpi_slot *slot = &ctx->slots[id - 1];

    uint64_t idle_ms = slot->key[1] == 17 ? 30000u : 120000u;
    int expired = slot->state && (now_ms < slot->seen_ms || now_ms - slot->seen_ms >= idle_ms);
    if (!match || expired || (syn[0] && memcmp(syn, slot->syn, sizeof(p->syn)))) {
        void *fresh = ctx->alloc_flow(ctx->size);
        if (!fresh) return -1;
        memset(fresh, 0, ctx->size);
        if (!match) gfw_ndpi_reindex(ctx, id, bucket);
        if (slot->state) {
            if (expired) ++ctx->expired;
            else if (!match) ++ctx->evictions;
            ctx->free_flow(slot->state);
        } else ++ctx->active;
        slot->state = fresh;
        memcpy(slot->key, key, key_len);
        memcpy(slot->syn, syn, sizeof(p->syn));
    }
    gfw_ndpi_touch(ctx, id);
    slot->seen_ms = now_ms;
    *out = ctx->process(ctx->module, slot->state, ip, p->len, now_ms);
    return 1;
}

/* Contiguous IP packet only. 1 includes Unknown, 0 is unsupported or
 * incomplete input, -1 indicates a local error. */
static inline int gfw_ndpi_classify(gfw_ndpi_ctx *ctx, const uint8_t *ip,
                                    size_t available, uint64_t now_ms,
                                    gfw_ndpi_result *out)
{
    if (!out) return -1;
    *out = (gfw_ndpi_result){0};
    if (!ctx || !ctx->module || !ip) return -1;
    gfw_ndpi_packet p;
    if (!gfw_ndpi_parse(ip, available, &p)) return 0;
    return gfw_ndpi_process(ctx, ip, &p, now_ms, out);
}

#endif
