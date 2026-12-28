package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func TestHAImportAndRoleChange(t *testing.T) {
	for _, mode := range []string{"draft", "apply", "promoted", "disconnect", "split", "changed", "expired", "replaced", "missing", "different-digest"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := setup(t)
			dir, err := os.MkdirTemp("/tmp", "gfw-ha-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			s.AgentSocket = filepath.Join(dir, "sock")
			ln, err := net.Listen("unix", s.AgentSocket)
			if err != nil {
				t.Fatal(err)
			}
			var applied, confirmed, rolled atomic.Bool
			var change atomic.Pointer[agent.Record]
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/monitor":
					master := mode == "promoted" && applied.Load()
					respond(w, 200, agent.MonitorState{VIP: "192.0.2.1", VRID: 3, Master: &master, Pending: applied.Load()})
				case "/v1/firewall":
					respond(w, 200, agent.State{Enabled: true, ConfirmedRevision: 1, Pending: change.Load()})
				case "/v1/firewall/apply":
					var a agent.ApplyRequest
					if json.NewDecoder(r.Body).Decode(&a) != nil || a.TimeoutSeconds != 120 || a.Revision != 2 || len(a.Config.Rules) != 1 {
						t.Error("wrong apply request")
					}
					record := agent.Record{ID: a.ID, Kind: "firewall", Status: "pending", Revision: a.Revision, Deadline: time.Now().Add(time.Minute)}
					switch mode {
					case "expired":
						record.Deadline = time.Now().Add(-time.Minute)
					case "replaced":
						record.ID = "other"
					case "different-digest":
						record.Digest = "other"
					}
					if mode != "missing" {
						change.Store(&record)
					}
					applied.Store(true)
					respond(w, 200, agent.Record{ID: a.ID, Revision: a.Revision, Kind: "firewall"})
				default:
					if strings.HasSuffix(r.URL.Path, "/rollback") {
						rolled.Store(true)
						respond(w, 200, agent.Record{})
						return
					}
					if !strings.HasSuffix(r.URL.Path, "/confirm") {
						t.Errorf("unexpected path %s", r.URL.Path)
					}
					confirmed.Store(true)
					respond(w, 200, agent.Record{})
				}
			})}
			go srv.Serve(ln)
			defer srv.Close()
			primary := policy.Default()
			primary.Rules = []policy.Rule{{ID: "web", Enabled: true, Name: "Web", Chain: "forward", Action: "accept", Protocol: "tcp", DestinationPort: 443, Family: "ipv4"}}
			tr := exportTransit(primary, 8)
			master := true
			healthCalls := 0
			fetch := func(_ *http.Request, path string, out any) error {
				switch path {
				case "/ha/v1/health":
					healthCalls++
					if mode == "disconnect" && applied.Load() {
						return context.DeadlineExceeded
					}
					if mode == "split" && applied.Load() {
						master = false
					}
					if mode == "changed" && healthCalls == 2 {
						master = false
					}
					*out.(*haHealth) = haHealth{VIP: "192.0.2.1", VRID: 3, Master: &master, Digest: transitDigest(tr), Revision: 8}
				case "/ha/v1/transit":
					*out.(*transitPolicy) = tr
				default:
					t.Fatal(path)
				}
				return nil
			}
			err = s.syncFromPeer(t.Context(), mode != "draft", fetch)
			if mode == "changed" {
				now, e := s.Store.Read(t.Context())
				if err == nil || e != nil || now.Revision != 1 || applied.Load() {
					t.Fatal("stale policy saved")
				}
				return
			}
			failure := mode != "draft" && mode != "apply"
			if rolled.Load() != failure {
				t.Fatal("rollback", rolled.Load(), err)
			}
			if (err != nil) != failure || applied.Load() != (mode != "draft") || confirmed.Load() != (mode == "apply") {
				t.Fatal(mode, err, applied.Load(), confirmed.Load())
			}
			now, err := s.Store.Read(t.Context())
			if err != nil || now.Revision != 2 || len(now.Config.Rules) != 1 {
				t.Fatal(err, now)
			}
			if err = s.syncFromPeer(t.Context(), true, fetch); err != nil {
				t.Fatal(err)
			}
			again, err := s.Store.Read(t.Context())
			if err != nil || again.Revision != 2 {
				t.Fatal("overwrote a draft", err)
			}
		})
	}
}
