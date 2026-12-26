package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/policy"
)

func TestHAExportOnlyConfirmedOverTLS(t *testing.T) {
	secret := strings.Repeat("x", 40)
	t.Setenv("GFW_HA_EXPORT_TOKEN", secret)
	s, h := setup(t)
	dir, err := os.MkdirTemp("/tmp", "gfw-ha-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s.AgentSocket = filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	remote := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/firewall" {
			t.Errorf("unexpected agent request %s", r.URL.Path)
		}
		respond(w, 200, agent.State{Enabled: true, ConfirmedRevision: 1})
	})}
	go remote.Serve(listener)
	defer remote.Close()
	check := func(scheme, token string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", scheme+"://node/ha/v1/transit", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
		if want == 200 {
			var p transitPolicy
			dec := json.NewDecoder(rec.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil || p.Revision != 1 || p.Rules == nil {
				t.Fatalf("invalid transit snapshot: %v, %v", p, err)
			}
		}
	}
	check("http", secret, 404)
	check("https", "invalid", 404)
	check("https", secret, 200)
	if _, err := s.Store.Save(t.Context(), 1, policy.Default()); err != nil {
		t.Fatal(err)
	}
	check("https", secret, 409)
}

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

func TestHAStaticGroupsAndPair(t *testing.T) {
	c := policy.Default()
	c.AddressGroups = []policy.AddressGroup{{ID: "staff", Name: "Staff", Family: "ipv4", Networks: []string{"10.0.0.0/8"}}, {ID: "private", Name: "Unused", Family: "ipv4", Networks: []string{"192.168.0.0/16"}}}
	c.Rules = []policy.Rule{{ID: "r", Name: "test", Chain: "forward", Family: "ipv4", Protocol: "tcp", SourceGroup: "staff", Action: "accept", Enabled: true}}
	p := exportTransit(c, 10)
	if len(p.Addresses) != 1 || p.Addresses[0].ID != "staff" {
		t.Fatal(p)
	}
	out, err := mergeTransit(policy.Default(), p)
	if err != nil {
		t.Fatal(err)
	}
	if transitDigest(exportTransit(out, 2)) != transitDigest(p) {
		t.Fatal("different digest after import")
	}
	out.AddressGroups[0].Name = "local"
	if _, err = mergeTransit(out, p); err == nil {
		t.Fatal("overwritten local group")
	}
	master, standby := true, false
	a := haHealth{VIP: "10.2.0.5", VRID: 3, Master: &master, Digest: "a"}
	b := a
	if !strings.Contains(pairState(a, b), "Конфликт") {
		t.Fatal(pairState(a, b))
	}
	b.Master = &standby
	if !strings.Contains(pairState(a, b), "совпадают") {
		t.Fatal(pairState(a, b))
	}
	b.Digest = "b"
	if !strings.Contains(pairState(a, b), "различаются") {
		t.Fatal(pairState(a, b))
	}
}
