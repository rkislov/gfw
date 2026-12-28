package dataplane

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/policy"
)

func TestTransitLab(t *testing.T) {
	if os.Getenv("GFW_FAST_LAB") != "1" {
		t.Skip("requires isolated gfw-fast lab")
	}
	for _, engine := range []string{"af-packet", "af-xdp", "masquerade", "snat", "feed", "dpdk-null"} {
		t.Run(engine, func(t *testing.T) {
			for _, ns := range []string{"gfw-left", "gfw-right"} {
				if err := exec.Command("ip", "-n", ns, "neigh", "flush", "all").Run(); err != nil {
					t.Fatal(err)
				}
			}
			c := transit()
			c.Engine = engine
			if engine == "feed" {
				c.Engine = "af-packet"
				c.Policy.SecurityFeed = &feed.Filter{SHA256: strings.Repeat("a", 64), Values: []string{"198.51.100.2/32"}}
			}
			if engine == "masquerade" || engine == "snat" {
				c.Engine = "af-packet"
				n := policy.NAT{ID: "nat1", Name: "NAT", SourceZone: "lan", DestinationZone: "wan", Type: engine, Enabled: true, Protocol: "any"}
				if engine == "snat" {
					n.TranslatedAddress = "198.51.100.3"
				}
				c.Policy.NAT = []policy.NAT{n}
			}
			c.Policy.Rules[0].Protocol = "icmp"
			c.Policy.Rules[0].DestinationPort = 0
			p, e := Compile(c)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			e = run(ctx, c, p, func(ctx context.Context) error {
				out, e := ctl(ctx, "show interface")
				t.Log(out)
				if e != nil || !strings.Contains(out, p.Ports[1]) {
					t.Fatal(out, e)
				}
				if engine == "dpdk-null" {
					return nil
				}
				ping := func(ns, addr string) error {
					b, e := exec.CommandContext(ctx, "ip", "netns", "exec", ns, "ping", "-c", "3", "-i", "0.2", "-W", "1", addr).CombinedOutput()
					t.Log(string(b))
					return e
				}
				if ping("gfw-right", "192.0.2.2") == nil {
					t.Error("unsolicited reverse traffic passed")
				}
				if passed := ping("gfw-left", "198.51.100.2") == nil; passed != (engine != "feed") {
					t.Error("unexpected forward decision", passed)
				}
				for _, cmd := range []string{"show interface", "show errors", "show nat44 sessions", "show acl-plugin acl"} {
					s, _ := ctl(ctx, cmd)
					t.Log(s)
					if cmd == "show nat44 sessions" && len(c.Policy.NAT) > 0 {
						want := "198.51.100.1"
						if engine == "snat" {
							want = "198.51.100.3"
						}
						if !strings.Contains(s, "o2i "+want+" proto ICMP") {
							t.Error("wrong translation", want)
						}
					}
				}
				return nil
			})
			if e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestLeaseAndRollbackLab(t *testing.T) {
	if os.Getenv("GFW_FAST_LAB") != "1" {
		t.Skip("requires isolated gfw-fast lab")
	}
	for _, mode := range []string{"expired", "confirmed", "lost-lease"} {
		t.Run(mode, func(t *testing.T) {
			c := transit()
			c.HA = mode == "lost-lease"
			var leased atomic.Bool
			leased.Store(true)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() { result <- Serve(ctx, c, leased.Load, 5*time.Second) }()
			var token []byte
			for i := 0; i < 80; i++ {
				if token, _ = os.ReadFile(Dir + "/trial"); len(token) == 32 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if len(token) != 32 {
				t.Fatal("trial did not start")
			}
			if Signal("confirm", strings.Repeat("0", 32)) == nil {
				t.Fatal("stale confirmation accepted")
			}
			if mode != "expired" {
				if e := Signal("confirm", string(token)); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "lost-lease" {
				leased.Store(false)
			}
			if mode == "confirmed" {
				time.Sleep(6 * time.Second)
				if s := Counters(); s == nil || !s.Confirmed || s.Engine != c.Engine {
					t.Fatalf("missing counters: %+v", s)
				}
				if e := Signal("stop", string(token)); e != nil {
					t.Fatal(e)
				}
			}
			e := <-result
			if mode == "confirmed" && e != nil || mode == "lost-lease" && !errors.Is(e, context.Canceled) || mode == "expired" && (e == nil || !strings.Contains(e.Error(), "нет подтверждения")) {
				t.Fatal(mode, e)
			}
			for _, path := range []string{Socket, Dir + "/trial", sampleFile, Dir + "/active"} {
				if _, e := os.Stat(path); !os.IsNotExist(e) {
					t.Fatal(path)
				}
			}
			for _, name := range []string{"fast0", "fast1"} {
				out, e := exec.Command("ip", "-n", Namespace, "link", "show", name).Output()
				if e != nil || strings.Contains(string(out), "prog/xdp") {
					t.Fatal("XDP not detached", name, string(out))
				}
			}
		})
	}
}
