package agent

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/services"
)

// Run inside a private netns with 192.0.2.1/24 assigned to lan0.
func TestDNSFeedIsolated(t *testing.T) {
	if os.Getenv("GFW_ISOLATED_DNS") != "1" {
		t.Skip("requires isolated lan0")
	}
	m, _, _ := testManager(t)
	b := &services.Runtime{Root: t.TempDir() + "/services"}
	defer b.Close()
	m.SetServicesBackend(b)
	req := serviceRequest("test-dns-large")
	req.Config.DNS.Port = 15353
	req.Config.DNS.FeedAuto = true
	var domains strings.Builder
	for i := 0; i < 182053; i++ {
		fmt.Fprintf(&domains, "blocked-%06d.example\n", i)
	}
	f, err := feed.NewFilter("domain", strings.Repeat("a", 64), []byte(domains.String()), []string{"*.blocked-000001.example"})
	if err != nil {
		t.Fatal(err)
	}
	req.Config.DNS.SecurityFeed = f
	r, err := m.ServicesApply(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(r.ID); err != nil {
		t.Fatal(err)
	}
	query := func(proto, name string, want int) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
		q.RecursionDesired = false
		client := dns.Client{Net: proto, Timeout: 2 * time.Second}
		a, _, err := client.Exchange(q, "192.0.2.1:15353")
		if err != nil || a.Rcode != want {
			t.Fatalf("%s %s: %v %v", proto, name, a, err)
		}
	}
	query("udp", "blocked-000001.example", dns.RcodeNameError)
	query("tcp", "blocked-182052.example", dns.RcodeNameError)
	query("udp", "x.blocked-000001.example", dns.RcodeRefused)
	in := DNSFeedUpdate{Revision: req.Revision, Previous: f.SHA256, SHA256: strings.Repeat("b", 64), Domains: "*\n"}
	if _, err = m.UpdateDNSFeed(in); err == nil {
		t.Fatal("invalid update accepted")
	}
	query("udp", "blocked-182052.example", dns.RcodeNameError)
	in.Domains = "new.example\n" + domains.String()
	if _, err = m.UpdateDNSFeed(in); err != nil {
		t.Fatal(err)
	}
	query("tcp", "new.example", dns.RcodeNameError)
	query("udp", "x.blocked-000001.example", dns.RcodeRefused)
	if report := m.ServiceDNSBlocks(); report.Queries != 6 || report.Blocked != 4 || len(report.Items) != 4 {
		t.Fatalf("bad counters %+v", report)
	}
}
