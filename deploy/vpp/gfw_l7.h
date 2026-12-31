#ifndef GFW_L7_H
#define GFW_L7_H

/* Immutable, additional L7 restriction on permitted egress using the
 * observed IP tuple. The two sides share one flow table per
 * shard. Never retain a packet or use the classifier to grant L3/L4 access. */
#include "gfw_ndpi.h"
#include <time.h>
#ifdef GFW_NATIVE_LAB
#include "gfw_shadow_dns.h"
#endif

typedef struct {
    uint8_t action;
    char name[60];
} gfw_l7_group;

typedef struct {
    uint16_t next;
    uint8_t ordinal;
    char text[64];
} gfw_l7_token;

typedef struct {
    uint8_t id[64], next, unknown;
    gfw_l7_group groups[32];
    uint16_t heads[2][256], count;
    gfw_l7_token *tokens;
} gfw_l7_binding;

typedef struct {
    gfw_ndpi_ctx dpi;
    uint64_t now_ms;
    uint8_t lock;
} gfw_l7_shard;

typedef struct {
    unsigned shards;
    gfw_l7_shard shard[4];
    uint8_t heads[2][256];
    gfw_l7_binding rules[128];
} gfw_l7_config;

static gfw_l7_config *gfw_l7_live;

static uint64_t gfw_l7_waits, gfw_l7_timeouts;

/* A VCPU can be descheduled while holding a state bucket or L7 shard. Only spin for a short
 * interval, then yield until the monotonic deadline. Never grant a packet
 * on a timeout or run nDPI without exclusive access to this flow. */
static inline int gfw_flow_lock(uint8_t *lock, uint64_t *waits)
{
    if (!__atomic_test_and_set(lock, __ATOMIC_ACQUIRE)) return 1;
    for (unsigned i = 0; i < 128; ++i) {
#if defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#elif defined(__aarch64__)
        __asm__ volatile ("yield");
#endif
        if (!__atomic_load_n(lock, __ATOMIC_RELAXED) &&
            !__atomic_test_and_set(lock, __ATOMIC_ACQUIRE)) return 1;
    }
    __atomic_fetch_add(waits, 1, __ATOMIC_RELAXED);
    struct timespec start, now, delay = { .tv_nsec = 10000 };
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return 0;
    for (;;) {
        nanosleep(&delay, NULL);
        if (!__atomic_test_and_set(lock, __ATOMIC_ACQUIRE)) return 1;
        if (clock_gettime(CLOCK_MONOTONIC, &now) ||
            (now.tv_sec-start.tv_sec)*1000000000LL + now.tv_nsec-start.tv_nsec >= 50000000)
            return 0;
    }
}

static inline uint8_t gfw_l7_lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c+32) : c;
}

static inline uint8_t gfw_l7_hash(const uint8_t *s, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) h = (h ^ gfw_l7_lower(s[i])) * 16777619u;
    return (uint8_t)(h ^ (h >> 16));
}

static inline int gfw_l7_alnum(uint8_t c)
{
    return (c >= '0' && c <= '9') || (gfw_l7_lower(c) >= 'a' && gfw_l7_lower(c) <= 'z');
}

/* Reject overlong UTF-8, surrogate code points, controls and journal
 * separators. Group names are copied as complete, untruncated strings. */
static inline int gfw_l7_group_name(const uint8_t *p, size_t len)
{
    int nonblank = 0;
    for (size_t i = 0; i < len;) {
        uint32_t c = p[i++];
        if (c < 32 || c == '|' || c == 127) return 0;
        if (c > 127) {
            if (c < 0xc2 || c > 0xf4) return 0;
            unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
            if (n > len-i) return 0;
            c &= 0x7fu >> (n+1);
            for (unsigned j = 0; j < n; ++j) {
                if ((p[i] & 0xc0) != 0x80) return 0;
                c = (c << 6) | (p[i++] & 63);
            }
            if (c < 160 || (n == 2 && c < 0x800) || (n == 3 && c < 0x10000) ||
                (c >= 0xd800 && c <= 0xdfff) || c > 0x10ffff) return 0;
        }
        if (c != ' ' && c != 0xa0 && c != 0x1680 && (c < 0x2000 || c > 0x200a) &&
            c != 0x2028 && c != 0x2029 && c != 0x202f && c != 0x205f && c != 0x3000)
            nonblank = 1;
    }
    return nonblank;
}

/* Cursor bounds precede every read, including the length octet. */
static inline int gfw_l7_read_string(const uint8_t **pos, const uint8_t *end,
                                     void *out, unsigned maxlen)
{
    if (*pos >= end) return 0;
    unsigned n = *(*pos)++;
    if (!n || n > maxlen || n > (size_t)(end-*pos) || memchr(*pos, 0, n)) return 0;
    memcpy(out, *pos, n);
    ((uint8_t *)out)[n] = 0;
    *pos += n;
    return (int)n;
}

static inline int gfw_l7_parse_image(gfw_l7_config *cfg, const uint8_t *p, size_t len)
{
    /* Match CompileVPPL7 and the loader before allocating token arrays. */
    if (!p || len < 10 || len > (4u<<20) || memcmp(p, "GFWL7001", 8)) return 0;
    const uint8_t *end = p + len;
    unsigned count = gfw_ndpi_be16(p+8);
    if (!count || count > 128) return 0;
    p += 10;
    for (unsigned i = 0; i < count; ++i) {
        if (end-p < 3) return 0;
        gfw_l7_binding *b = &cfg->rules[i];
        unsigned side = *p++;
        b->unknown = *p++;
        unsigned groups = *p++;
        int idlen = gfw_l7_read_string(&p, end, b->id, 63);
        if (!idlen || side > 1 || groups > 32 || (b->unknown != 2 && b->unknown != 3)) return 0;
        for (int j = 0; j < idlen; ++j)
            if (!gfw_l7_alnum(b->id[j]) && b->id[j] != '_' && b->id[j] != '-') return 0;
#ifdef GFW_L7_CHECK_RULE
        if (!GFW_L7_CHECK_RULE(side, b->id)) return 0;
#endif
        uint8_t *head = &cfg->heads[side][gfw_l7_hash(b->id, idlen)];
        for (unsigned j = *head; j; j = cfg->rules[j-1].next)
            if (!memcmp(b->id, cfg->rules[j-1].id, 64)) return 0;
        b->next = *head;
        *head = (uint8_t)(i+1);
        unsigned allocated = 0;
        for (unsigned j = 0; j < groups; ++j) {
            if (p == end) return 0;
            gfw_l7_group *g = &b->groups[j];
            g->action = *p++;
            int n = gfw_l7_read_string(&p, end, g->name, 59);
            if (!n || !gfw_l7_group_name((const uint8_t *)g->name, n) ||
                g->action < 1 || g->action > 3) return 0;
            for (unsigned k = 0; k < j; ++k)
                if (!strcmp(g->name, b->groups[k].name)) return 0;
            unsigned before = b->count;
            for (unsigned kind = 0; kind < 2; ++kind) {
                if (end-p < 2) return 0;
                unsigned names = gfw_ndpi_be16(p);
                p += 2;
                if (names > 256 || names*2 > (size_t)(end-p)) return 0;
                if (allocated < b->count + names) {
                    allocated = 2*allocated;
                    if (allocated < b->count + names) allocated = b->count + names;
                    if (allocated > 16384) allocated = 16384;
                    gfw_l7_token *t = realloc(b->tokens, allocated * sizeof(*t));
                    if (!t) return 0;
                    b->tokens = t;
                }
                for (unsigned k = 0; k < names; ++k) {
                    gfw_l7_token *t = &b->tokens[b->count];
                    int size = gfw_l7_read_string(&p, end, t->text, 63);
                    if (!size || !gfw_l7_alnum(t->text[0]) || t->text[size-1] == ' ') return 0;
                    for (int q = 0; q < size; ++q) {
                        uint8_t c = (uint8_t)t->text[q];
                        if (!gfw_l7_alnum(c) && !strchr("_ .+()/&:-", c)) return 0;
                        t->text[q] = (char)gfw_l7_lower(c);
                    }
                    if (!strcmp(t->text, "unknown")) return 0;
                    uint8_t h = gfw_l7_hash((uint8_t *)t->text, size);
                    t->ordinal = (uint8_t)(j+1);
                    t->next = b->heads[kind][h];
                    b->heads[kind][h] = ++b->count;
                }
            }
            if (before == b->count) return 0;
        }
    }
    return p == end;
}

static inline void gfw_l7_free(gfw_l7_config *cfg)
{
    for (unsigned i = 0; i < 128; ++i) free(cfg->rules[i].tokens);
    for (unsigned i = 0; i < cfg->shards; ++i) gfw_ndpi_close(&cfg->shard[i].dpi);
    free(cfg);
}

/* One CLI activation under the VPP worker barrier. Copy all strings and
 * initialise modules sequentially. Never expose partially loaded state. */
static inline const char *gfw_l7_load(const uint8_t *image, size_t len, unsigned shards)
{
    if (!shards || shards > 4 || __atomic_load_n(&gfw_l7_live, __ATOMIC_ACQUIRE))
        return "invalid or already active L7 shard configuration";
    gfw_l7_config *cfg = calloc(1, sizeof(*cfg));
    if (!cfg) return "L7 allocation failed";
    const char *why = "invalid GFWL7001 policy";
    if (!gfw_l7_parse_image(cfg, image, len)) goto fail;
#ifdef GFW_NATIVE_LAB
    // This profile has exactly one application and no category matcher.
    // Refuse the entire policy instead of silently ignoring any selector.
    why = "native lab requires DNS-only groups and unknown=drop";
    for (unsigned i = 0; i < 128; i++) {
        const gfw_l7_binding *b = &cfg->rules[i];
        if (!b->id[0]) continue;
        if (!b->count || b->unknown != 3) goto fail;
        for (unsigned h = 0; h < 256; ++h)
            if (b->heads[1][h]) goto fail;
        for (unsigned j = 0; j < b->count; ++j)
            if (strcmp(b->tokens[j].text, "dns")) goto fail;
    }
#else
    cfg->shards = shards;
    for (unsigned i = 0; i < shards; ++i) {
        why = gfw_ndpi_init(&cfg->shard[i].dpi, GFW_NDPI_CAPACITY);
        if (why) goto fail;
    }
#endif
    __atomic_store_n(&gfw_l7_live, cfg, __ATOMIC_RELEASE);
    return NULL;
fail:
    gfw_l7_free(cfg);
    return why;
}

/* Min ordinal across app, master and category preserves declaration order
 * even when a selector is repeated in several groups. */
static inline unsigned gfw_l7_lookup(const gfw_l7_binding *b, unsigned kind,
                                      const char *s, unsigned best)
{
    if (!s || !*s || best == 1) return best;
    uint8_t h = gfw_l7_hash((const uint8_t *)s, strlen(s));
    for (unsigned i = b->heads[kind][h]; i; i = b->tokens[i-1].next) {
        const gfw_l7_token *t = &b->tokens[i-1];
        if (t->ordinal >= best) continue;
        size_t j = 0;
        while (t->text[j] && gfw_l7_lower((uint8_t)s[j]) == t->text[j]) ++j;
        if (!t->text[j] && !s[j]) best = t->ordinal;
    }
    return best;
}

static inline void gfw_l7_apply(const uint8_t *ip, size_t length, uint64_t now_ms,
                                uint8_t *row)
{
    memset(row+128, 0, 128);
    gfw_l7_config *cfg = __atomic_load_n(&gfw_l7_live, __ATOMIC_ACQUIRE);
    if (!cfg) return;
    if (row[1] > 1) goto failed;
    size_t n = 0;
    while (n < 64 && row[48+n]) ++n;
    if (!n) goto failed;
    for (size_t j = n+1; j < 64; ++j)
        if (row[48+j]) goto failed;
    unsigned id = cfg->heads[row[1]][gfw_l7_hash(row+48, n)];
    while (id && memcmp(cfg->rules[id-1].id, row+48, 64)) id = cfg->rules[id-1].next;
    if (!id) return;
    const gfw_l7_binding *b = &cfg->rules[id-1];

#ifdef GFW_NATIVE_LAB
    (void)now_ms;
    if (!ip || length < 28 || ip[0] != 0x45 || ip[9] != 17 ||
        (ip[6] & 0xbf) || ip[7] || gfw_shadow_dns_u16(ip+2) != length ||
        gfw_shadow_dns_u16(ip+24) != length-20) goto failed;
    int dns = gfw_dns_parse(ip+28, length-28, gfw_shadow_dns_u16(ip+20),
                            gfw_shadow_dns_u16(ip+22), 1);
    if (!dns) {
        row[128] = b->unknown;
        memcpy(row+132, "Unknown", 7);
        return;
    }
    unsigned best = gfw_l7_lookup(b, 0, "DNS", 33);
    if (best > 32) goto failed;
    memcpy(row+132, "DNS", 3);
#else
    gfw_ndpi_packet packet;
    if (!gfw_ndpi_parse(ip, length, &packet)) goto failed;
    /* Use the high hash bits for sharding, leaving low bits for the
     * per-shard buckets. Neither worker number nor direction is a key. */
    unsigned index = (unsigned)(((uint64_t)packet.hash * cfg->shards) >> 32);
    gfw_l7_shard *s = &cfg->shard[index];
    if (!gfw_flow_lock(&s->lock, &gfw_l7_waits)) {
        __atomic_fetch_add(&gfw_l7_timeouts, 1, __ATOMIC_RELAXED);
        goto failed;
    }
    /* A different worker may have observed a later packet before us. */
    if (now_ms < s->now_ms) now_ms = s->now_ms;
    s->now_ms = now_ms;
    gfw_ndpi_result r;
    if (gfw_ndpi_process(&s->dpi, ip, &packet, now_ms, &r) != 1) goto unlock_error;
    /* Unknown is a classification. A missing label for a nonzero ID is
     * a classifier failure, and must not silently skip a drop selector. */
    const char *app = r.app ? s->dpi.name(s->dpi.module, r.app) : "Unknown";
    if (!app) goto unlock_error;
    size_t size = 0;
    while (size < 64 && app[size]) {
        if ((uint8_t)app[size] < 32 || (uint8_t)app[size] > 126 || app[size] == '|') goto unlock_error;
        ++size;
    }
    if (!size || size > 63) goto unlock_error;
    unsigned best = 33;
    if (!strcmp(app, "Unknown")) row[128] = b->unknown;
    else {
        best = gfw_l7_lookup(b, 0, app, best);
        if (r.master && best != 1) {
            const char *master = s->dpi.name(s->dpi.module, r.master);
            if (!master || !*master) goto unlock_error;
            best = gfw_l7_lookup(b, 0, master, best);
        }
        if (r.category && best != 1) {
            const char *category = s->dpi.category_name(s->dpi.module, r.category);
            if (!category || !*category) goto unlock_error;
            best = gfw_l7_lookup(b, 1, category, best);
        }
        row[128] = 2;
    }
    memcpy(row+132, app, size);
    __atomic_clear(&s->lock, __ATOMIC_RELEASE);
#endif
    if (best <= 32) {
        const gfw_l7_group *g = &b->groups[best-1];
        row[128] = g->action;
        row[129] = (uint8_t)best;
        memcpy(row+196, g->name, 60);
    }
    return;

#ifndef GFW_NATIVE_LAB
unlock_error:
    __atomic_clear(&s->lock, __ATOMIC_RELEASE);
#endif
failed:
    row[128] = 5;
    memcpy(row+132, "Unknown", 7);
}

#endif
