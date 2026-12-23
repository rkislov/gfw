package server

import (
	"github.com/rkislov/gfw/internal/policy"
	"testing"
)

func TestHAMerge(t *testing.T) {
	c := policy.Default()
	input := policy.Rule{ID: "local", Name: "management", Chain: "input", Family: "ipv4", Protocol: "tcp", Action: "accept", DestinationPort: 8443, Enabled: true}
	c.Rules = []policy.Rule{input}
	other := policy.Default()
	r := input
	r.ID = "remote"
	r.Chain = "forward"
	other.Rules = []policy.Rule{input, r}
	p := exportTransit(other, 3)
	out, e := mergeTransit(c, p)
	if e != nil || len(out.Rules) != 2 || out.Rules[0].ID != "local" || out.Rules[1].ID != "remote" {
		t.Fatal(e)
	}
	p.Rules[0].Chain = "input"
	if _, e = mergeTransit(c, p); e == nil {
		t.Fatal("overrode local input")
	}
}
