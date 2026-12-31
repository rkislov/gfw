package dataplane

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/shadowips"
)

func TestVPPShadowEngines(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	for _, name := range []string{"dns-test", "hs-test", "tcp-test", "mpm-test"} {
		t.Run(name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), name)
			src := filepath.Join("../../scripts/qualification/dataplane/shadow", name+".c")
			build := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
				"-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-O1",
				"-I../../deploy/vpp", src, "-o", bin, "-ldl")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("compile %s: %v\n%s", name, err, out)
			}
			out, err := exec.CommandContext(t.Context(), bin).CombinedOutput()
			var status *exec.ExitError
			if name == "hs-test" && errors.As(err, &status) && status.ExitCode() == 77 &&
				bytes.Contains(out, []byte("fallback=ok")) {
				t.Skipf("scalar fallback passed, Hyperscan unavailable: %s", out)
			}
			if err != nil {
				t.Fatalf("%s: %v\n%s", name, err, out)
			}
		})
	}
}

// Exercise the actual Go-to-C wire contract and the VPP packet matcher
// without linking VPP or opening any sockets.
func TestVPPShadowNative(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("requires a C11 compiler")
	}
	var rules strings.Builder
	fmt.Fprintln(&rules, `alert udp any any -> any 9002 (msg:"out"; content:"Ж€😀"; sid:16909060; rev:1;)`)
	fmt.Fprintln(&rules, `drop udp any 9003 -> any any (msg:"in"; content:"return-deny"; sid:2; rev:1;)`)
	fmt.Fprintln(&rules, `alert udp any any -> any any (msg:"any"; content:"audit"; sid:3; rev:1;)`)
	for i := 4; i < 64; i++ {
		fmt.Fprintf(&rules, "alert udp any any -> any any (msg:\"filler\"; content:\"unused-%d\"; sid:%d; rev:1;)\n", i, i)
	}
	fmt.Fprintf(&rules, "drop udp any any -> any any (msg:\"max\"; content:\"%s\"; sid:4294967295; rev:1;)\n", strings.Repeat("x", 64))
	image, err := shadowips.Compile(strings.NewReader(rules.String()))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "shadow")
	build := exec.CommandContext(t.Context(), cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-g",
		"-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
		"-I../../deploy/vpp", "-x", "c", "-", "-o", bin)
	build.Stdin = strings.NewReader(vppShadowTestC)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile shadow sanitizer harness: %v\n%s", err, out)
	}
	check := exec.CommandContext(t.Context(), bin)
	check.Stdin = bytes.NewReader(image)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("shadow ASan/UBSan: %v\n%s", err, out)
	}
}

const vppShadowTestC = `
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "gfw_shadow.h"

enum { IMAGE=8+64*80, LAST=8+63*80, MAX_IP=256 };
#define HIGH (UINT64_C(1)<<63)
static const uint8_t literal[]={0xd0,0x96,0xe2,0x82,0xac,0xf0,0x9f,0x98,0x80};
static gfw_shadow_policy policy;

static void put16(uint8_t *p, unsigned value)
{
    p[0]=(uint8_t)(value>>8);
    p[1]=(uint8_t)value;
}

static void reject(const uint8_t *data, size_t n)
{
    /* A late decode failure must not partially replace an active policy. */
    gfw_shadow_policy before;
    memcpy(&before,&policy,sizeof before);
    assert(!gfw_shadow_decode(&policy,data,n));
    assert(!memcmp(&before,&policy,sizeof before));
}

static void invalid_images(const uint8_t *image)
{
    uint8_t buf[IMAGE+80]={0};
    assert(!gfw_shadow_decode(NULL,image,IMAGE));
    reject(NULL,IMAGE);
    for (size_t n=0;n<IMAGE;n++) reject(image,n);
    memcpy(buf,image,IMAGE);
    reject(buf,IMAGE+1);
    memset(buf+4,0,4);
    reject(buf,8);
    buf[7]=65;
    reject(buf,sizeof buf);
    memset(buf+4,255,4);
    reject(buf,sizeof buf);
    const unsigned change[][2]={
        {0,'X'}, {3,'2'}, {4,1}, {7,63},
        {LAST+8,0}, {LAST+8,3}, {LAST+9,0}, {LAST+9,65},
        {LAST+9,63}, /* nonzero tail after a 63-byte pattern */
        {8+4,1}, /* source and destination both set */
        {8+16+sizeof literal,1}, {8+79,1}
    };
    for (unsigned i=0;i<sizeof change/sizeof change[0];++i) {
        memcpy(buf,image,IMAGE);
        buf[change[i][0]]=(uint8_t)change[i][1];
        reject(buf,IMAGE);
    }
    for (unsigned j=10;j<16;++j) {
        memcpy(buf,image,IMAGE); buf[LAST+j]=1;
        reject(buf,IMAGE);
    }
    memcpy(buf,image,IMAGE);
    memset(buf+LAST,0,4);
    reject(buf,IMAGE); /* zero SID */
    memcpy(buf+LAST,buf+8,4);
    reject(buf,IMAGE); /* duplicate first SID as the last rule */
    const uint8_t bad[][4]={
        {0}, {31}, {127}, {'"'}, {'\\'}, {';'}, {'|'}, {0x80},
        {0xc0,0x80}, {0xc1,0xbf}, {0xc2,'x'}, {0xe0,0x9f,0x80},
        {0xed,0xa0,0x80}, {0xf0,0x8f,0xbf,0xbf}, {0xf4,0x90,0x80,0x80},
        {0xf5,0x80,0x80,0x80}, {0xff}
    };
    const unsigned sizes[]={1,1,1,1,1,1,1,1,2,2,2,3,3,4,4,4,1};
    _Static_assert(sizeof sizes/sizeof sizes[0] == sizeof bad/sizeof bad[0],"bad lengths");
    for (unsigned i=0;i<sizeof sizes/sizeof sizes[0];++i) {
        memcpy(buf,image,IMAGE);
        memcpy(buf+IMAGE-sizes[i],bad[i],sizes[i]);
        reject(buf,IMAGE);
    }
    /* Truncate valid UTF-8 exactly at the unpadded image boundary. */
    for (unsigned bytes=1;bytes<=3;bytes++) {
        memcpy(buf,image,IMAGE);
        memcpy(buf+IMAGE-bytes,literal+5,bytes);
        reject(buf,IMAGE);
    }
}

static size_t packet(uint8_t *ip, unsigned ihl, unsigned src, unsigned dst,
                     const void *payload, size_t size)
{
    size_t n=ihl+8+size;
    assert(n<=MAX_IP);
    memset(ip,0,MAX_IP);
    ip[0]=0x40 | (ihl/4);
    ip[6]=0x40; /* DF alone is valid */
    ip[8]=64; ip[9]=17;
    put16(ip+2,n);
    memset(ip+20,1,ihl-20);
    put16(ip+ihl,src); put16(ip+ihl+2,dst); put16(ip+ihl+4,8+size);
    memcpy(ip+ihl+8,payload,size);
    return n;
}

static void expect(gfw_shadow_stats *stats, const uint8_t *ip, size_t n, uint64_t mask, int skip)
{
    /* Exact-size, unaligned extents allow ASan to detect tail overreads. */
    uint8_t *allocated=ip?malloc(n+1):NULL;
    assert(!ip || allocated);
    uint8_t *p=allocated?allocated+1:NULL;
    if (p) memcpy(p,ip,n);
    gfw_shadow_stats old=*stats;
    assert(gfw_shadow_observe(&policy,stats,p,n)==mask);
    assert(!p || !memcmp(p,ip,n));
    assert(stats->checked==old.checked+(skip?0:1));
    assert(stats->skipped==old.skipped+(skip?1:0));
    assert(stats->would_drop==old.would_drop+!!(mask & policy.drops));
    for (unsigned i=0;i<64;i++) assert(stats->hits[i]==old.hits[i]+((mask>>i)&1));
    free(allocated);
}

static void packets(void)
{
    gfw_shadow_stats stats={0};
    uint8_t ip[MAX_IP], data[100]={0};
    memcpy(data,literal,sizeof literal);
    memcpy(data+9,"audit-audit",11); /* count a signature once per packet */
    memcpy(data+20,"return-deny",11);
    memset(data+31,'x',64);
    for (unsigned ihl=20;ihl<=60;ihl+=4) {
        size_t n=packet(ip,ihl,9003,9002,data,95);
        expect(&stats,ip,n,HIGH|7,0);
        put16(ip+ihl,9002); put16(ip+ihl+2,9003);
        expect(&stats,ip,n,HIGH|4,0); /* ports must not be interchanged */
        n=packet(ip,ihl,123,9002,data,20);
        expect(&stats,ip,n,5,0); /* alert only */
        n=packet(ip,ihl,9003,123,data+20,11);
        expect(&stats,ip,n,2,0);
        n=packet(ip,ihl,123,123,data+31,63);
        expect(&stats,ip,n,0,0);
        n=packet(ip,ihl,123,123,data+31,64);
        expect(&stats,ip,n,HIGH,0);
    }
    assert(stats.would_drop==44 && stats.skipped==0);
    size_t n=packet(ip,20,9003,9002,data,0);
    memcpy(ip+n,data,95);
    expect(&stats,ip,n+95,0,0); /* bytes after the IPv4 datagram are padding */
    n=packet(ip,20,9003,9002,data,95);
    expect(&stats,NULL,n,0,1);
    for (size_t len=0;len<n;len++) expect(&stats,ip,len,0,1);
    const unsigned bad[][2]={
        {0,0x65}, {0,0x44}, {9,6}, {9,1}, {9,0},
        {6,0x20}, {6,0x01}, {6,0x80}, {7,1}, {7,255},
        {3,27}, {3,124}, {24,1}, {25,7}, {25,102}, {25,104}
    };
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        n=packet(ip,20,9003,9002,data,95);
        ip[bad[i][0]]=(uint8_t)bad[i][1];
        expect(&stats,ip,n,0,1);
    }
}

int main(void)
{
    uint8_t storage[IMAGE+1], *image=storage+1;
    assert(fread(image,1,IMAGE,stdin)==IMAGE && getchar()==EOF);
    assert(gfw_shadow_decode(&policy,image,IMAGE));
    assert(policy.count==64 && !policy.tcp && policy.drops==(HIGH|2));
    assert(policy.rules[0].sid==0x01020304 && policy.rules[63].sid==UINT32_MAX);
    assert(policy.rules[0].dst==9002 && policy.rules[1].src==9003);
    assert(policy.rules[0].size==sizeof literal && !memcmp(policy.rules[0].content,literal,sizeof literal));
    invalid_images(image);
    packets();
    /* All 64 hits, only the highest SID marked as drop. */
    for (unsigned i=0;i<64;i++) {
        uint8_t *r=image+8+i*80;
        memset(r+4,0,76); r[8]=1; r[9]=1; r[16]='X';
    }
    uint8_t ip[MAX_IP];
    size_t n=packet(ip,20,65535,65535,"X",1);
    gfw_shadow_stats stats={0};
    assert(gfw_shadow_decode(&policy,image,IMAGE) && policy.drops==0);
    expect(&stats,ip,n,UINT64_MAX,0);
    image[LAST+8]=2;
    assert(gfw_shadow_decode(&policy,image,IMAGE) && policy.drops==HIGH);
    expect(&stats,ip,n,UINT64_MAX,0);
    assert(stats.would_drop==1);
    gfw_shadow_log log={0};
    for (unsigned i=0; i<GFW_SHADOW_SAMPLES+5; i++) {
        ip[5]=(uint8_t)i;
        assert(gfw_shadow_scan(&policy,&stats,ip,n,0,1,NULL,NULL,&log)==UINT64_MAX);
    }
    assert(log.used==GFW_SHADOW_SAMPLES && log.overflow==5);
    for (unsigned i=0; i<log.used; i++) {
        assert(log.events[i].id==i && log.events[i].side==1);
        assert(log.events[i].mask==UINT64_MAX && log.events[i].dns==0);
    }
    // The highest SID is TCP-only in GFS2. It cannot match a UDP datagram.
    image[LAST+10]=6;
    reject(image,IMAGE);
    image[3]='2';
    assert(gfw_shadow_decode(&policy,image,IMAGE) && policy.tcp==HIGH);
    assert(gfw_shadow_observe(&policy,&stats,ip,n)==(HIGH-1));
    image[LAST+11]=1;
    reject(image,IMAGE);
    image[LAST+11]=0;
    image[LAST+10]=17;
    reject(image,IMAGE);
    image[LAST+10]=0;
    reject(image,IMAGE);
    return 0;
}
`
