package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"strings"
	"testing"
)

func TestPortalBatch(t *testing.T) {
	r := policy.Rule{Enabled: true, AccessGroup: "office", Family: "ipv4"}
	c := policy.Config{Rules: []policy.Rule{r, r}}
	people := []PortalClient{{"192.0.2.1", "alice", []string{"office"}}, {"192.0.2.2", "bob", []string{"guest"}}, {"2001:db8::1", "alice", []string{"office"}}}
	batch, users, err := portalBatch(c, people)
	if err != nil || len(users) != 1 || users["192.0.2.1"] != "alice" || strings.Count(batch, "flush set") != 1 || strings.Count(batch, "add element") != 1 || !strings.Contains(batch, "192.0.2.1 timeout 45s") {
		t.Fatal(batch, users, err)
	}
	raw := "set " + policy.AccessSet(r) + " { type ipv4_addr; flags timeout; size 1024 # count 1\nelements = { 192.0.2.1 timeout 45s expires 12s } }"
	if got := restorableRules(raw); strings.Contains(got, "192.0.2.1") || strings.Contains(got, "count") {
		t.Fatal(got)
	}
	if _, _, err = portalBatch(c, append(people, people[0])); err == nil {
		t.Fatal("duplicate IP")
	}
	if _, _, err = portalBatch(c, []PortalClient{{"192.0.2.1;", "alice", nil}}); err == nil {
		t.Fatal("invalid IP")
	}
}
