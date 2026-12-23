package services

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	dnsengine "github.com/rkislov/gfw/internal/engines/gdns/core"
	"github.com/rkislov/gfw/internal/feed"
)

func TestDNSFeedLiveReloadAndJournal(t *testing.T) {
	c := Default()
	c.DNS.Enabled = true
	c.DNS.FeedAuto = true
	c.DNS.Address = "192.0.2.1"
	c.DNS.Interface = "lan0"
	f, err := feed.NewFilter("domain", strings.Repeat("a", 64), []byte("example.org\n"), []string{"*.Sub.Example.ORG.", "safe.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	c.DNS.SecurityFeed = f
	e, err := dnsengine.New(DNSConfig(c.DNS))
	if err != nil {
		t.Fatal(err)
	}
	r := &Runtime{engine: e, active: true, config: c}
	query := func(name string, want int) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
		q.RecursionDesired = false // an allowed name must not need the public network
		a := e.Answer(t.Context(), q, netip.MustParseAddr("10.2.0.2"))
		if a.Rcode != want {
			t.Fatalf("%s: got %d want %d", name, a.Rcode, want)
		}
	}
	for _, name := range []string{"example.org", "SUB.example.org", "x.example.org", "evilsafe.example.org"} {
		query(name, dns.RcodeNameError)
	}
	for _, name := range []string{"x.sub.example.org", "a.b.sub.example.org", "safe.example.org", "x.safe.example.org", "otherexample.org"} {
		query(name, dns.RcodeRefused)
	}
	next := c
	next.DNS.SecurityFeed = &feed.Filter{SHA256: strings.Repeat("b", 64), Values: []string{"new.example"}, Exceptions: f.Exceptions}
	if err = r.UpdateDNSFeed(next, func() error { return errors.New("disk full") }); err == nil || r.Verify(c) != nil {
		t.Fatal("failed persistence changed runtime")
	}
	query("example.org", dns.RcodeNameError)
	if err = r.UpdateDNSFeed(next, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	query("example.org", dns.RcodeRefused)
	query("new.example", dns.RcodeNameError)
	for i := 0; i < 1100; i++ {
		query("notlisted.test", dns.RcodeRefused)
	}
	report := r.DNSBlocks()
	if report.Blocked != 6 || report.Queries != 1112 || len(report.Items) != 6 || report.Items[0].Name != "new.example." || report.Items[0].Client != "10.2.0.2" {
		t.Fatalf("bad report %+v", report)
	}
	for i := 0; i < 260; i++ {
		query("new.example", dns.RcodeNameError)
	}
	if b := r.DNSBlocks(); len(b.Items) != 250 || b.Blocked != 266 {
		t.Fatal("journal overflow")
	}
}
