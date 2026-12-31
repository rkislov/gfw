package dataplane

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Use the same hash function as VPP, without requiring the VPP ABI or any
// packet-processing privileges. VPP selects the TX ring by its low bits.
func TestVPPMemifHashNative(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	const headers = "../../deploy/vpp"
	if _, err := os.Stat(headers + "/gfw_memif.h"); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "memif")
	build := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I"+headers, "-x", "c", "-", "-o", bin)
	build.Stdin = strings.NewReader(memifHashTest)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile memif harness: %v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), bin).CombinedOutput(); err != nil {
		t.Fatalf("memif hash: %v\n%s", err, out)
	}
}

const memifHashTest = `
#include <assert.h>
#include <string.h>
#include "gfw_memif.h"

enum { ETH = 14, SIZE = ETH + 60 + 20 };

static void make_frame(uint8_t *f, int reverse, unsigned port, unsigned proto, unsigned ihl)
{
    static const uint8_t lan[] = {192, 0, 2, 2}, wan[] = {198, 51, 100, 2};
    unsigned server = proto == 17 ? 53 : 443;
    unsigned src = reverse ? server : port, dst = reverse ? port : server;
    memset(f, 0, SIZE);
    f[12] = 8;
    uint8_t *ip = f + ETH;
    ip[0] = 0x40 | (ihl / 4);
    ip[3] = ihl + (proto == 17 ? 8 : 20);
    ip[6] = 0x40; /* DF alone is not fragmentation */
    ip[8] = 64;
    ip[9] = proto;
    memcpy(ip+12, reverse ? wan : lan, 4);
    memcpy(ip+16, reverse ? lan : wan, 4);
    memset(ip+20, 1, ihl-20); /* IPv4 NOP options */
    uint8_t *l4 = ip + ihl;
    l4[0] = src >> 8; l4[1] = src;
    l4[2] = dst >> 8; l4[3] = dst;
    if (proto == 17) l4[5] = 8;
    else l4[12] = 0x50;
}

static void check_ports(unsigned proto)
{
    uint8_t forward[SIZE], reverse[SIZE];
    unsigned rings[4][8] = {{0}};
    for (unsigned port = 20000; port < 20064; ++port) {
        make_frame(forward, 0, port, proto, 20);
        uint32_t h = gfw_memif_hash(forward);
        for (unsigned i = 0; i < 4; ++i)
            rings[i][h & ((1u << i) - 1)]++;
        for (unsigned ihl = 20; ihl <= 60; ihl += 4) {
            make_frame(forward, 0, port, proto, ihl);
            make_frame(reverse, 1, port, proto, ihl);
            reverse[ETH+6] = 0;
            assert(gfw_memif_hash(forward) == h);
            assert(gfw_memif_hash(reverse) == h);
        }
    }
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned q = 0; q < (1u << i); ++q)
            assert(rings[i][q] == (64u >> i));
}

int main(void)
{
    uint64_t page[512] = {0};
    gfw_ips_gate a = {0}, b = {0};
    for (unsigned q=0; q<2; ++q) {
        page[GFW_IPS_READY+q]=1;
        page[GFW_IPS_READY+GFW_IPS_STRIDE+q]=1;
    }
    a.issued = GFW_IPS_HIGH;
    assert(gfw_ips_poll(&a,page,2,0) && a.pauses==1 && !a.fault);
    assert(!gfw_ips_poll(&b,page+GFW_IPS_STRIDE,2,0));
    gfw_ips_gate idle = {0};
    page[GFW_IPS_READY+1] = 0;
    assert(gfw_ips_poll(&idle,page,2,0) && idle.fault);
    page[GFW_IPS_READY+1] = 1;
    assert(gfw_ips_poll(&idle,page,2,0) && idle.fault);
    page[0] = 100;
    assert(gfw_ips_poll(&a,page,2,100) && a.pauses==1);
    page[1] = GFW_IPS_HIGH-GFW_IPS_LOW-100;
    assert(gfw_ips_poll(&a,page,2,100)); // Still waiting on the IPS TX side.
    page[GFW_IPS_BLOCKED+1]=1;
    assert(!gfw_ips_poll(&a,page,2,GFW_IPS_HIGH-GFW_IPS_LOW-1) && a.peak==GFW_IPS_HIGH);
    page[0] += GFW_IPS_LOW;
    assert(!gfw_ips_poll(&a,page,2,a.issued-1) && a.completed==a.issued);
    a.issued++;
    page[0] = 0;
    assert(gfw_ips_poll(&a,page,2,a.issued-1) && a.fault);
    page[0] = a.issued-page[1];
    assert(gfw_ips_poll(&a,page,2,a.issued-1) && a.fault);
    page[GFW_IPS_STRIDE] = 1;
    assert(gfw_ips_poll(&b,page+GFW_IPS_STRIDE,2,0) && b.fault);
    gfw_ips_gate failed = {.issued=1};
    page[GFW_IPS_FAILED+GFW_IPS_STRIDE] = 1;
    assert(gfw_ips_poll(&failed,page+GFW_IPS_STRIDE,2,0) && failed.fault);
    check_ports(6);
    check_ports(17);
    uint8_t f[SIZE];
    const unsigned bad[][2] = {
        {12, 0x86}, {13, 6},                 /* non IPv4 Ethernet */
        {ETH, 0x65}, {ETH, 0x44},           /* version, short IHL */
        {ETH+9, 1}, {ETH+9, 0},             /* no TCP/UDP ports */
        {ETH+6, 0x20}, {ETH+6, 0x01},       /* MF, high offset bits */
        {ETH+7, 1}, {ETH+7, 255},           /* low offset bits */
        {ETH+3, 0}, {ETH+3, 23}, {ETH, 0x4f} /* not enough bytes for ports */
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        make_frame(f, 0, 8044, 17, 20);
        assert(gfw_memif_hash(f) != 0);
        f[bad[i][0]] = bad[i][1];
        assert(gfw_memif_hash(f) == 0);
    }
    return 0;
}
`
