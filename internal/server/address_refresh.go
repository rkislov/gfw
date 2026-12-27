package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/policy"
	"github.com/rkislov/gfw/internal/store"
)

func (s *Server) sourceStatus(w http.ResponseWriter, r *http.Request) {
	states, err := s.Store.SourceStatuses(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	respond(w, 200, states)
}

func (s *Server) RunAddressSources(ctx context.Context) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := s.refreshDocuments(ctx, time.Now().UTC(), s.fetchDocument); err != nil && ctx.Err() == nil {
				slog.Warn("address refresh deferred", "error", err)
			}
			timer.Reset(30 * time.Second)
		}
	}
}

func (s *Server) fetchSource(ctx context.Context, kind, name string) ([]byte, error) {
	return s.fetchDocument(ctx, kind, name, nil)
}
func (s *Server) fetchDocument(ctx context.Context, kind, name string, registry *string) ([]byte, error) {
	switch kind {
	case "geoip":
		m := s.traffic
		if m == nil {
			return nil, errors.New("нужна база GeoIP в ClickHouse")
		}
		m.geoMu.Lock()
		if m.geoRunning || m.client == nil || m.geo.Prefixes == 0 {
			m.geoMu.Unlock()
			return nil, errors.New("дождитесь установки базы GeoIP")
		}
		client, snap := m.client, m.geo.GeoSnapshot
		m.geoMu.Unlock()
		raw, err := client.CountryNetworks(ctx, snap, name)
		m.geoMu.Lock()
		defer m.geoMu.Unlock()
		if client != m.client || m.geo.Generation != snap.Generation {
			return nil, store.ErrConflict
		}
		return raw, err
	case "https":
		return downloadAddressURL(ctx, name, registry)
	case "feed":
		m := s.feed
		if m == nil {
			return nil, errFeedNoKey
		}
		if !m.refresh.TryLock() {
			return nil, errFeedBusy
		}
		defer m.refresh.Unlock()
		settings := m.current()
		if settings.Key == "" {
			return nil, errFeedNoKey
		}
		raw, err := m.client.DownloadIPs(ctx, settings.Key)
		if m.current().Revision != settings.Revision {
			return nil, store.ErrConflict
		}
		return raw, err
	default:
		return nil, errors.New("У источника нет расписания")
	}
}

func (s *Server) sourcesReady(ctx context.Context, revision int64) (bool, error) {
	if s.AgentSocket == "" {
		return true, nil
	}
	var state agent.State
	err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/firewall", nil, &state)
	return state.Enabled && state.Pending == nil && state.ConfirmedRevision == revision, err
}

type refreshItem struct {
	status   store.SourceStatus
	src      *policy.AddressSource
	changed  bool
	registry string
}

func (s *Server) refreshSources(ctx context.Context, now time.Time, fetch func(context.Context, string, string) ([]byte, error)) error {
	return s.refreshDocuments(ctx, now, func(ctx context.Context, kind, name string, _ *string) ([]byte, error) { return fetch(ctx, kind, name) })
}
func (s *Server) refreshDocuments(ctx context.Context, now time.Time, fetch func(context.Context, string, string, *string) ([]byte, error)) error {
	snap, err := s.Store.Read(ctx)
	if err != nil {
		return err
	}
	history, err := s.Store.SourceStatuses(ctx)
	if err != nil {
		return err
	}
	old := map[[4]string]store.SourceStatus{}
	for _, h := range history {
		old[[4]string{h.Group, h.Family, h.Kind, h.Name}] = h
	}
	var all, due []*refreshItem
	for _, g := range snap.Config.AddressGroups {
		for i := range g.Sources {
			src := &g.Sources[i]
			if src.IntervalMinutes == 0 {
				continue
			}
			h, ok := old[[4]string{g.ID, g.Family, src.Kind, src.Name}]
			if !ok {
				h = store.SourceStatus{Group: g.ID, Family: g.Family, Kind: src.Kind, Name: src.Name}
			}
			item := &refreshItem{status: h, src: src}
			all = append(all, item)
			if h.Attempt.IsZero() || now.Before(h.Attempt) || now.Sub(h.Attempt) >= time.Duration(src.IntervalMinutes)*time.Minute {
				due = append(due, item)
			}
		}
	}
	if len(due) == 0 {
		if len(all) == 0 && len(history) > 0 {
			return s.Store.RecordSourceStatuses(ctx, []store.SourceStatus{})
		}
		return nil
	}
	if ready, err := s.sourcesReady(ctx, snap.Revision); err != nil || !ready {
		return err
	}

	// No controller lock during I/O. Share a download among groups and families,
	// but retain separate schedules and last-good snapshots.
	sort.SliceStable(due, func(i, j int) bool { return due[i].status.Attempt.Before(due[j].status.Attempt) })
	type endpoint struct{ kind, name string }
	jobs := map[endpoint][]*refreshItem{}
	var order []endpoint
	for _, it := range due {
		k := endpoint{it.src.Kind, it.src.Name}
		if len(jobs[k]) == 0 {
			order = append(order, k)
		}
		jobs[k] = append(jobs[k], it)
	}
	start := time.Now()
	changed := false
	var checked []*refreshItem
	for _, k := range order {
		if time.Since(start) > 25*time.Second {
			break
		}
		var registry string
		raw, fetchErr := fetch(ctx, k.kind, k.name, &registry)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(fetchErr, errFeedBusy) || errors.Is(fetchErr, store.ErrConflict) {
			continue
		}
		type parsed struct {
			src policy.AddressSource
			err error
		}
		cache := map[string]parsed{}
		for _, it := range jobs[k] {
			checked = append(checked, it)
			st, src := &it.status, it.src
			st.Attempt, st.Error = now, ""
			if fetchErr != nil {
				st.Error = fetchErr.Error()
				continue
			}
			if k.kind == "https" && k.name == policy.RegistryURL {
				if e := registryCheck(now, registry, src.Registry, st.Registry); e != nil {
					st.Error = e.Error()
					continue
				}
				it.registry = registry
			}
			result, ok := cache[st.Family]
			if !ok {
				preview, e := parseAddressSource(raw, k.kind, k.name, st.Family)
				result = parsed{preview.Source, e}
				cache[st.Family] = result
			}
			if result.err != nil {
				st.Error = result.err.Error()
				continue
			}
			if src.Count >= 100 && result.src.Count*10 < src.Count {
				st.Error = "Список сократился более чем на 90 %. Проверьте его вручную."
				continue
			}
			if bytes.Equal(src.Data, result.src.Data) {
				continue
			}
			before := *src
			src.Data, src.Count, src.Registry = result.src.Data, result.src.Count, registry
			if !fitsFeedDraft(snap.Config) {
				*src = before
				st.Error = "Политика с новым списком превышает 2 МиБ"
				continue
			}
			it.changed, changed = true, true
		}
	}
	if len(checked) == 0 {
		return nil
	}

	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	current, err := s.Store.Read(ctx)
	if err != nil || current.Revision != snap.Revision {
		return err
	}
	if ready, err := s.sourcesReady(ctx, snap.Revision); err != nil || !ready {
		return err
	}
	// Commit the candidate before dispatch. A crash or failed activation leaves
	// an ordinary draft, never an implicit retry of a manual change.
	revision := snap.Revision
	if changed {
		saved, e := s.Store.SaveAddressRefresh(ctx, revision, snap.Config)
		if e != nil {
			return e
		}
		revision = saved.Revision
		if s.AgentSocket != "" {
			req := agent.ApplyRequest{ID: random(), Revision: revision, TimeoutSeconds: 120, Config: saved.Config}
			var r agent.Record
			err = agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/firewall/refresh-sources", req, &r)
			if err == nil && (r.Status != "confirmed" || r.Revision != revision || r.ID != req.ID) {
				err = errors.New("source refresh not confirmed")
			}
		}
	}
	failed := false
	for _, it := range checked {
		if it.changed && err != nil {
			it.status.Error = "Применение не подтверждено. Проверьте ревизию политики."
		}
		if it.status.Error == "" {
			it.status.Success = now
			it.status.Registry = it.registry
		} else {
			failed = true
		}
	}
	states := make([]store.SourceStatus, 0, len(all))
	for _, it := range all {
		states = append(states, it.status)
	}
	if failed {
		if e := s.Store.LogAuditActor(ctx, "scheduler", "policy.sources.failed", revision); e != nil {
			return e
		}
	}
	return errors.Join(err, s.Store.RecordSourceStatuses(ctx, states))
}
