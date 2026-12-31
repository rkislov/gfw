/* Run with go test -count=1 -run '^TestVPPL7Native$' ./internal/dataplane.
 * The Go test supplies GFWL7001 on stdin. No VPP, nDPI or privileges needed. */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); \
} } while (0)

static int missing_lan, acl_checks;
static int check_rule(unsigned side, const uint8_t *id)
{
    ++acl_checks;
    return !strcmp((const char *)id, "web_1") && !(missing_lan && side == 1);
}

static int opens, handles, modules, flows, fail_open, missing_symbol, bad_api;
static void *fake_open(const char *file, int flags)
{
    CHECK(!strcmp(file, "libndpi.so.4.2") && (flags & RTLD_NOW));
    if (++opens == fail_open) return NULL;
    ++handles;
    return &handles;
}
static void *fake_sym(void *, const char *);
#define dlopen fake_open
#define dlclose(handle) do { CHECK((handle) == &handles); --handles; } while (0)
#define dlsym fake_sym
#define GFW_L7_CHECK_RULE check_rule
#include "gfw_l7.h"

static uint16_t get_api_version(void) { return bad_api ? 9812 : 9811; }
static uint32_t detection_get_sizeof_ndpi_flow_struct(void) { return sizeof(uint64_t); }
static void *init_detection_module(uint64_t flags)
{
    CHECK(!flags);
    ++modules;
    return malloc(1);
}
static void exit_detection_module(void *m) { --modules; free(m); }
static void set_protocol_detection_bitmask2(void *m, const void *mask) { CHECK(m && mask); }
static void finalize_initialization(void *m) { CHECK(m); }
static void *flow_malloc(size_t size) { ++flows; return malloc(size); }
static void free_flow(void *p) { --flows; free(p); }
static const char *get_proto_name(void *m, uint16_t id)
{
    CHECK(m);
    return id == 1 ? "TLS" : id == 2 ? "YouTube" : id == 3 ? "DNS" : NULL;
}
static const char *category_get_name(void *m, uint32_t id)
{
    CHECK(m);
    return id == 1 ? "Media" : NULL;
}

/* A byte in the UDP payload selects a deterministic classifier response.
 * The timestamp is stored in the real per-flow slot across directions. */
static gfw_ndpi_result detection_process_packet(void *m, void *flow, const uint8_t *ip,
                                                uint16_t size, uint64_t now)
{
    uint64_t *last = flow;
    CHECK(m && size == 29 && now >= *last);
    if (ip[15] == 2) CHECK(*last == 100); /* reversed tuple */
    *last = now;
    switch (ip[28]) {
    case 1: return (gfw_ndpi_result){1, 2, 1};
    case 2: return (gfw_ndpi_result){0, 2, 1};
    case 3: return (gfw_ndpi_result){0, 2, 0};
    case 4: return (gfw_ndpi_result){0, 3, 0};
    case 5: return (gfw_ndpi_result){0, 4, 0}; /* invalid label */
    default: return (gfw_ndpi_result){0};
    }
}

static void *fake_sym(void *handle, const char *name)
{
    CHECK(handle == &handles);
    if (missing_symbol && !strcmp(name, "ndpi_detection_process_packet")) return NULL;
#define BIND(fn) if (!strcmp(name, "ndpi_" #fn)) return (void *)&fn
    BIND(get_api_version);
    BIND(detection_get_sizeof_ndpi_flow_struct);
    BIND(init_detection_module);
    BIND(exit_detection_module);
    BIND(set_protocol_detection_bitmask2);
    BIND(finalize_initialization);
    BIND(flow_malloc);
    BIND(free_flow);
    BIND(detection_process_packet);
    BIND(get_proto_name);
    BIND(category_get_name);
#undef BIND
    return NULL;
}

static void reject(const uint8_t *image, size_t n, unsigned shards)
{
    CHECK(gfw_l7_load(image, n, shards));
    CHECK(!gfw_l7_live && !handles && !modules && !flows);
}

static void packet(int side, int sample, int action, int ordinal, const char *app, const char *group)
{
    uint8_t ip[] = {0x45,0,0,29, 0,0,0,0, 64,17,0,0, 192,0,2,1, 192,0,2,2,
                    0,80,0,53, 0,9,0,0, 0};
    if (side) {
        ip[15] = 2; ip[19] = 1;
        ip[21] = 53; ip[23] = 80;
    }
    ip[28] = sample;
    uint8_t row[256] = {0}, want[256] = {0};
    row[1] = side;
    row[6] = 1; /* L3/L4 permit must stay unchanged, even on L7 deny. */
    strcpy((char *)row + 48, action ? "web_1" : "unbound");
    memcpy(want, row, 128);
    want[128] = action;
    want[129] = ordinal;
    strcpy((char *)want + 132, app);
    strcpy((char *)want + 196, group);
    memset(row + 128, 0xa5, 128);
    gfw_l7_apply(ip, sample == 6 ? sizeof(ip)-1 : sizeof(ip), side ? 90 : 100, row);
    if (memcmp(row, want, sizeof(row))) {
        fprintf(stderr, "side %d sample %d got action %u group %u, expected %d/%d\n",
                side, sample, row[128], row[129], action, ordinal);
        exit(1);
    }
}

int main(int argc, char **argv)
{
    uint8_t image[4096];
    size_t n = fread(image, 1, sizeof(image), stdin);
    CHECK(argc == 2 && n > 10 && n < sizeof(image) && feof(stdin));
    if (strcmp(argv[1], "normal")) {
        missing_lan = !strcmp(argv[1], "missing-lan");
        reject(image, n, 4);
        CHECK(acl_checks == 2 && !opens);
        return 0;
    }
    for (size_t i = 0; i < n; ++i) reject(image, i, 4);
    image[n] = 0;
    reject(image, n+1, 4);
    reject(image, n, 0);
    reject(image, n, 5);
    CHECK(!opens);
    fail_open = 3; /* must roll back two fully initialised shards */
    reject(image, n, 4);
    CHECK(opens == 3);
    missing_symbol = 1;
    reject(image, n, 4);
    missing_symbol = 0;
    bad_api = 1;
    reject(image, n, 4);
    bad_api = 0;
    CHECK(!gfw_l7_load(image, n, 4) && modules == 4 && handles == 4);
    CHECK(gfw_l7_load(image, n, 4)); /* cannot replace a live image */
    memset(image, 0, sizeof(image));

    packet(0, 1, 0, 0, "", "");
    CHECK(!flows);
    packet(0, 1, 3, 1, "YouTube", "Блок"); /* master before category and app */
    packet(0, 2, 2, 2, "YouTube", "video"); /* category before app */
    packet(0, 3, 1, 3, "YouTube", "allow"); /* first of two app matches */
    packet(0, 4, 2, 0, "DNS", "");
    packet(0, 0, 3, 0, "Unknown", "");
    packet(1, 1, 1, 1, "YouTube", "reply");
    packet(1, 0, 2, 0, "Unknown", "");
    packet(1, 5, 5, 0, "Unknown", ""); /* missing label */
    packet(1, 6, 5, 0, "Unknown", ""); /* truncated IP */
    for (unsigned i = 0; i < 4; ++i) gfw_l7_live->shard[i].lock = 1;
    packet(0, 3, 5, 0, "Unknown", ""); /* stuck owner cannot grant a packet */
    CHECK(gfw_l7_waits == 1 && gfw_l7_timeouts == 1);
    for (unsigned i = 0; i < 4; ++i) gfw_l7_live->shard[i].lock = 0;
    packet(0, 3, 1, 3, "YouTube", "allow");
    CHECK(flows == 1);
    gfw_l7_free(gfw_l7_live);
    CHECK(!handles && !modules && !flows);
    return 0;
}
