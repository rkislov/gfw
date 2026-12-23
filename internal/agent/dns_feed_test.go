package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/services"
)

type updatingDNS struct{ fakeServices }

func (d *updatingDNS) UpdateDNSFeed(c services.Config, persist func() error) error {
	if err := persist(); err != nil {
		return err
	}
	d.config = c
	return nil
}

func TestDNSFeedConfirmedOnly(t *testing.T) {
	m, _, _ := testManager(t)
	b := &updatingDNS{}
	m.SetServicesBackend(b)
	req := serviceRequest("dns-auto-test")
	req.Config.DNS.FeedAuto = true
	req.Config.DNS.SecurityFeed = &feed.Filter{SHA256: strings.Repeat("a", 64), Values: []string{"old.test"}, Exceptions: []string{"*.safe.test"}}
	r, err := m.ServicesApply(req)
	if err != nil {
		t.Fatal(err)
	}
	in := DNSFeedUpdate{Revision: req.Revision, Previous: req.Config.DNS.SecurityFeed.SHA256, SHA256: strings.Repeat("b", 64), Domains: "new.test\n"}
	if _, err = m.UpdateDNSFeed(in); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err = m.Confirm(r.ID); err != nil {
		t.Fatal(err)
	}
	save := m.save
	m.save = func(journal) error { return errors.New("write failed") }
	if _, err = m.UpdateDNSFeed(in); err == nil || m.ServicesState().SecurityFeed.SHA256 != in.Previous || b.Verify(req.Config) != nil {
		t.Fatal("lost last good filter")
	}
	m.save = save
	if _, err = m.UpdateDNSFeed(in); err != nil {
		t.Fatal(err)
	}
	stored, err := m.disk.load()
	if err != nil {
		t.Fatal(err)
	}
	f := stored.ServicesConfirmed.DNS.SecurityFeed
	if f.SHA256 != in.SHA256 || f.Exceptions[0] != "*.safe.test" || b.activations != 1 || stored.ServicesRevision != req.Revision {
		t.Fatal("bad hot reload", f)
	}
	if _, err = m.UpdateDNSFeed(in); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted stale snapshot")
	}
}
