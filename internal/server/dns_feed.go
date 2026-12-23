package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	dnsengine "github.com/rkislov/gfw/internal/engines/gdns/core"
	"github.com/rkislov/gfw/internal/feed"
	"github.com/rkislov/gfw/internal/services"
	"github.com/rkislov/gfw/internal/store"
)

// The browser edits only the selection. Domain data stays on the server.
type dnsSelection struct {
	Enabled    bool     `json:"enabled"`
	Auto       bool     `json:"auto"`
	Exceptions []string `json:"exceptions"`
	SHA256     string   `json:"sha256,omitempty"`
}
type serviceInput struct {
	services.Config
	Selection *dnsSelection `json:"dns_feed,omitempty"`
}

func serviceView(snap store.ServicesSnapshot) any {
	d := &snap.Config.DNS
	sel := dnsSelection{Auto: d.FeedAuto, Exceptions: d.FeedExceptions}
	count := 0
	if f := d.SecurityFeed; f != nil {
		sel.Enabled, sel.SHA256, sel.Exceptions = true, f.SHA256, f.Exceptions
		count = len(f.Values)
	}
	d.SecurityFeed, d.FeedExceptions, d.FeedAuto = nil, nil, false
	return struct {
		store.ServicesSnapshot
		Selection dnsSelection `json:"dns_feed"`
		Count     int          `json:"domain_count"`
	}{snap, sel, count}
}

// A missing selection (e.g. the setup wizard) preserves the saved subscription.
// With no explicit hash, edits reuse the current pin even after an automatic refresh.
func (s *Server) selectDomains(ctx context.Context, d *services.DNS, old services.DNS, sel *dnsSelection) error {
	d.SecurityFeed, d.FeedAuto, d.FeedExceptions = old.SecurityFeed, old.FeedAuto, old.FeedExceptions
	if sel == nil {
		return nil
	}
	ex, err := feed.NormalizeExceptions("domain", sel.Exceptions)
	if err != nil {
		return err
	}
	if !sel.Enabled {
		d.SecurityFeed, d.FeedAuto, d.FeedExceptions = nil, false, ex
		return nil
	}
	d.FeedAuto, d.FeedExceptions = sel.Auto, nil
	if f := old.SecurityFeed; f != nil && (sel.SHA256 == "" || f.SHA256 == sel.SHA256) {
		next := *f
		next.Exceptions = ex
		d.SecurityFeed = &next
		return nil
	}
	raw, err := s.Store.ReadFeedProjection(ctx, "domains.txt", sel.SHA256)
	if err != nil {
		return errors.New("Обновите данные Security Feed и выберите доступный снимок domains.txt")
	}
	d.SecurityFeed, err = feed.NewFilter("domain", sel.SHA256, raw, ex)
	return err
}

func (s *Server) serviceDNSBlocks(w http.ResponseWriter, r *http.Request) {
	var v dnsengine.BlockReport
	if s.AgentSocket != "" {
		if err := agentclient.Call(r.Context(), s.AgentSocket, "GET", "/v1/services/dns-blocks", nil, &v); err != nil {
			s.agentError(w, err)
			return
		}
	}
	respond(w, 200, v)
}

// A refresh is independent of the draft/confirm workflow. Only a confirmed
// opt-in can change the running filter. A pending transaction is retried later.
func (s *Server) syncDNSFeed(ctx context.Context) {
	if s.AgentSocket == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	err := s.installDomains(ctx)
	s.feed.mu.Lock()
	defer s.feed.mu.Unlock()
	s.feed.dnsError = ""
	if err != nil {
		s.feed.dnsError = err.Error()
	}
}

func (s *Server) installDomains(ctx context.Context) error {
	status, err := s.Store.FeedStatus(ctx)
	if err != nil || status.Error != "" {
		return err
	}
	var hash string
	for _, entry := range status.Entries {
		if entry.Name == "domains.txt" && entry.Count > 0 {
			hash = entry.SHA256
		}
	}
	if hash == "" {
		return nil
	}
	var state agent.ServicesState
	if err = agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/services", nil, &state); err != nil {
		return err
	}
	if !state.Enabled || !state.Confirmed.DNS.Enabled || !state.Confirmed.DNS.FeedAuto || state.SecurityFeed == nil || state.Pending != nil {
		return nil
	}
	if state.SecurityFeed.SHA256 == hash && s.feed.dnsSynced == hash {
		return nil
	}
	raw, err := s.Store.ReadFeedProjection(ctx, "domains.txt", hash)
	if err != nil {
		return err
	}
	if state.SecurityFeed.SHA256 != hash {
		in := agent.DNSFeedUpdate{Revision: state.ConfirmedRevision, Previous: state.SecurityFeed.SHA256, SHA256: hash, Domains: string(raw)}
		var installed feed.FilterSummary
		if err = agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/services/dns-feed", in, &installed); err != nil {
			return err
		}
		if installed.SHA256 != hash {
			return errors.New("агент не подтвердил обновление доменов")
		}
		_ = s.Store.LogAuditActor(ctx, "system", "dns.feed.refresh:"+hash, state.ConfirmedRevision)
	}
	if err := s.Store.SyncDNSFeed(ctx, hash, raw); err != nil {
		return err
	}
	// Protected by changeMu. On controller restart, reconcile the local fallback once.
	s.feed.dnsSynced = hash
	return nil
}

func (m *feedManager) dnsIssue() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsError
}
