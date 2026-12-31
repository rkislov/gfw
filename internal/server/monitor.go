package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/monitor"
	"github.com/rkislov/gfw/internal/netdiag"
	"github.com/rkislov/gfw/internal/store"
	"github.com/rkislov/gfw/internal/traffic"
)

func (s *Server) EnableMonitor(dir string) error {
	m, err := monitor.Open(dir)
	if err == nil {
		s.monitor = m
		s.dataDir = filepath.Dir(dir)
	}
	return err
}
func (s *Server) monitorRoutes(api *http.ServeMux) {
	m := s.monitor
	if m == nil {
		api.HandleFunc("/api/v1/monitor", func(w http.ResponseWriter, r *http.Request) {
			fail(w, 503, "Мониторинг недоступен")
		})
		return
	}
	view := func(w http.ResponseWriter, r *http.Request) {
		cfg, err := s.Store.ReadSIEM(r.Context())
		respond(w, 200, struct {
			monitor.View
			Ready bool `json:"siem_ready"`
		}{m.View(), err == nil && cfg.Enabled && destination(cfg).Validate() == nil})
	}
	api.HandleFunc("GET /api/v1/monitor", view)
	api.HandleFunc("PUT /api/v1/monitor", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Settings      monitor.Config `json:"settings"`
			ClearToken    bool           `json:"clear_token"`
			ClearPassword bool           `json:"clear_password"`
		}
		if decode(w, r, &in) != nil {
			fail(w, 400, "Проверьте параметры мониторинга")
			return
		}
		if in.Settings.SIEM {
			cfg, err := s.Store.ReadSIEM(r.Context())
			if err != nil || !cfg.Enabled || destination(cfg).Validate() != nil {
				fail(w, 422, "Сначала включите приёмник SIEM")
				return
			}
		}
		s.monitorMu.Lock()
		defer s.monitorMu.Unlock()
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "monitor.settings.request", in.Settings.Revision); err != nil {
			s.internal(w, err)
			return
		}
		if err := m.Save(in.Settings, in.ClearToken, in.ClearPassword); err != nil {
			status := 422
			if errors.Is(err, monitor.ErrConflict) {
				status = 409
			}
			fail(w, status, err.Error())
			return
		}
		view(w, r)
	})
	api.HandleFunc("POST /api/v1/monitor/test", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Channel  string `json:"channel"`
			Revision int64  `json:"revision"`
		}
		if decode(w, r, &in) != nil {
			fail(w, 400, "Укажите канал")
			return
		}
		c := m.DeliveryConfig()
		if c.Revision != in.Revision || !c.Enabled(in.Channel) {
			fail(w, 409, "Сохраните настройки и включите канал")
			return
		}
		cfg, err := s.Store.ReadSIEM(r.Context())
		if in.Channel == "siem" && (err != nil || !cfg.Enabled) {
			fail(w, 409, "Приёмник SIEM отключён")
			return
		}
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "monitor.test."+in.Channel, c.Revision); err != nil {
			s.internal(w, err)
			return
		}
		e := monitor.Event{Kind: "test", Name: "Проверка уведомлений", Detail: "Тестовое сообщение GFW", At: time.Now().UTC()}
		if err := monitor.Send(r.Context(), c, in.Channel, e, destination(cfg), version); err != nil {
			fail(w, 502, monitor.ErrDelivery.Error())
			return
		}
		respond(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/v1/monitor/restart", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID       string `json:"id"`
			Revision int64  `json:"revision"`
		}
		if decode(w, r, &in) != nil || in.Revision < 1 {
			fail(w, 400, "Проверьте службу и ревизию")
			return
		}
		if !s.monitorMu.TryLock() {
			fail(w, 409, "Мониторинг занят, повторите позже")
			return
		}
		defer s.monitorMu.Unlock()
		for _, c := range m.View().Checks {
			if c.ID != in.ID || !c.Restart || c.Revision != in.Revision {
				continue
			}
			cfg, _ := s.Store.ReadSIEM(r.Context())
			if !s.restartService(r.Context(), c, true, requestIdentity(r).Name, cfg.Revision) {
				fail(w, 409, "Перезапуск не выполнен. Проверьте состояние и ревизию службы")
				return
			}
			view(w, r)
			return
		}
		fail(w, 409, "Перезапуск недоступен для этой службы или ревизии")
	})
}

func (s *Server) RunMonitor(ctx context.Context) {
	if s.monitor == nil {
		return
	}
	var wg sync.WaitGroup
	for _, ch := range monitor.Channels() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ticker.C:
					s.deliverMonitor(ctx, ch, now)
				}
			}
		}()
	}
	defer wg.Wait()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.sampleMonitor(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) deliverMonitor(ctx context.Context, ch string, now time.Time) {
	j, c, ok := s.monitor.Next(ch, now)
	if !ok {
		return
	}
	var cfg store.SIEM
	var err error
	if ch == "siem" {
		cfg, err = s.Store.ReadSIEM(ctx)
	}
	obsolete := ch == "siem" && err == nil && (!cfg.Enabled || j.SIEMRevision != cfg.Revision)
	success := !obsolete && err == nil && monitor.Send(ctx, c, ch, j.Event, destination(cfg), version) == nil
	if ctx.Err() == nil && s.monitor.Finish(j, time.Now(), success, obsolete) != nil {
		slog.Error("monitor delivery state write failed")
	}
}

func (s *Server) sampleMonitor(ctx context.Context) {
	if !s.monitorMu.TryLock() {
		return
	}
	defer s.monitorMu.Unlock()
	sample, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cfg, err := s.Store.ReadSIEM(sample)
	if err != nil {
		slog.Error("monitor cannot read SIEM configuration")
		return
	}
	checks := s.serviceChecks(sample, s.monitor.View().Settings, cfg)
	if ctx.Err() != nil {
		return
	}
	actions, err := s.monitor.Observe(time.Now(), checks, cfg.Revision)
	if err != nil {
		slog.Error("monitor snapshot write failed")
		return
	}
	for _, c := range actions {
		if ctx.Err() == nil {
			s.restartService(ctx, c, false, "system", cfg.Revision)
		}
	}
}
func (s *Server) restartService(ctx context.Context, c monitor.Check, manual bool, actor string, rev int64) bool {
	if !s.changeMu.TryLock() {
		return false
	}
	defer s.changeMu.Unlock()
	if err := s.Store.LogAuditActor(ctx, actor, "monitor.restart."+c.ID, c.Revision); err != nil {
		return false
	}
	var ok bool
	switch c.ID {
	case "services", "ids":
		var out struct {
			OK bool `json:"ok"`
		}
		in := agent.RestartRequest{ID: c.ID, Revision: c.Revision, Manual: manual}
		ok = s.AgentSocket != "" && agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/monitor/restart", in, &out) == nil && out.OK
	case "fess":
		ok = s.fess != nil && s.fess.restoreMonitor(c.Revision, manual)
	}
	if s.monitor.Result(c, manual, ok, rev) != nil {
		slog.Error("monitor restart result write failed")
	}
	return ok
}
func (m *fessManager) healthy() bool {
	return m.startError == "" && m.live != nil && m.runtime.Listening(m.confirmed.Config.Listen)
}
func (m *fessManager) checkMonitor() monitor.Check {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := monitor.Probe("fess", "FESS", m.confirmed.Config.Enabled, m.healthy(), "Порт обратного прокси")
	if m.pending != nil {
		c.State = "unknown"
		c.Detail = "Ожидается подтверждение"
		return c
	}
	if c.State == "error" {
		c.Detail = "Обратный прокси не слушает порт"
	}
	c.Restart = m.confirmed.Config.Enabled
	c.Revision = m.confirmed.Revision
	return c
}
func (m *fessManager) restoreMonitor(rev int64, manual bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil || rev != m.confirmed.Revision || !m.confirmed.Config.Enabled {
		return false
	}
	if !manual && m.healthy() {
		return true
	}
	pub, err := m.runtime.Prepare(m.confirmed.Config)
	if err != nil {
		return false
	}
	if manual {
		_ = m.runtime.Set(nil)
		m.runtime.Release()
	}
	if err = m.runtime.Set(pub); err != nil {
		m.startError = err.Error()
		return false
	}
	m.live = pub
	m.startError = ""
	m.runtime.Release()
	return m.healthy()
}

func (s *Server) serviceChecks(ctx context.Context, c monitor.Config, siem store.SIEM) []monitor.Check {
	var checks []monitor.Check
	var snapshot monitorMetrics
	add := func(v ...monitor.Check) { checks = append(checks, v...) }
	if s.dataDir != "" {
		add(spaceCheck(s.dataDir))
	}
	add(s.mirror.health(time.Now()))
	var st agent.MonitorState
	if s.AgentSocket != "" {
		probe, cancel := context.WithTimeout(ctx, 8*time.Second)
		err := agentclient.Call(probe, s.AgentSocket, "GET", "/v1/monitor", nil, &st)
		cancel()
		switch {
		case err != nil:
			add(monitor.Probe("agent", "Linux-агент", true, false, "Нет ответа агента"))
			st = agent.MonitorState{}
		case st.Pending:
			add(monitor.Check{ID: "agent", Name: "Linux-агент", State: "unknown", Detail: "Выполняется изменение или остановка. Перезапуск заблокирован"})
		default:
			add(monitor.Probe("agent", "Linux-агент", true, true, "На связи"))
			add(st.Checks...)
			if len(st.WANEvents) > 0 && s.monitor != nil {
				if err := s.monitor.WANTransitions(st.WANEvents, siem.Revision); err != nil {
					slog.Error("monitor cannot persist gateway transitions")
				}
			}
		}
	} else {
		add(monitor.Probe("agent", "Linux-агент", false, false, ""))
	}
	if st.Collector {
		var t traffic.Status
		if agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status", nil, &t) != nil {
			add(monitor.Probe("collector", "Коллектор трафика", true, false, "Не удалось получить состояние"))
		} else {
			snapshot.collector = &t
			queueOK := t.Capacity > 0 && t.Queued*100 < t.Capacity*c.QueuePercent
			detail := fmt.Sprintf("%d из %d · порог %d%%", t.Queued, t.Capacity, c.QueuePercent)
			if t.DiskMiB > 0 {
				queueOK = queueOK && t.DiskUsedBytes*100 < (int64(t.DiskMiB)<<20)*int64(c.QueuePercent)
				detail += fmt.Sprintf(" · диск %s из %s · ClickHouse %.1f соб./с", volumeLabel(uint64(t.DiskUsedBytes)), volumeLabel(uint64(t.DiskMiB)<<20), t.AckRate)
			}
			add(monitor.Probe("collector", "Коллектор трафика", true, t.Error == "", "Сбор событий"),
				monitor.Probe("conntrack", "Conntrack", true, t.Conntrack, "Журнал соединений"),
				monitor.Probe("nflog", "NFLOG", true, t.NFLOG, "Журнал правил"),
				monitor.Probe("queue", "Очередь записи в ClickHouse", true, queueOK, detail),
				monitor.Loss("evicted", "Вытеснение из очереди", t.Evicted), monitor.Loss("lost", "Потери коллектора", t.Lost),
				monitor.Loss("nflog-loss", "Сигналы потерь NFLOG", t.NFLOGLoss),
				monitor.Loss("conntrack-loss", "Сигналы потерь conntrack", t.ConntrackLoss),
				monitor.Loss("invalid", "Ошибки NFLOG", t.NFLOGInvalid), monitor.Loss("incomplete", "Неполные снимки conntrack", t.IncompleteSnapshots))
			if t.RateLimited != nil {
				add(monitor.Loss("ratelimit", "Ограничение NFLOG", *t.RateLimited))
			}
		}
	}
	if m := s.traffic; m != nil {
		m.mu.Lock()
		snapshot.lastWrite = m.lastWrite
		snapshot.ackFailures = m.ackFailures
		snapshot.clickhouse = m.config.URL != ""
		issue := m.deliveryIssueLocked()
		ok := issue == "" && m.initialized
		msg := "Экспорт работает"
		if strings.HasPrefix(m.lastError, ackError) {
			msg = m.lastError
		} else if !ok {
			msg = "Нет подтверждения записи или ошибка экспорта"
		}
		add(monitor.Probe("clickhouse", "ClickHouse", m.config.URL != "", ok, msg))
		m.mu.Unlock()
	}
	if s.fess != nil {
		f := s.fess.checkMonitor()
		if st.Pending {
			f.Restart = false
		}
		add(f, monitor.Loss("fess-dropped", "Журнал FESS", s.fess.dropped.Load()))
	}
	if s.feed != nil {
		fc := s.feed.current()
		status, err := s.Store.FeedStatus(ctx)
		snapshot.feed = status
		snapshot.feedReady = err == nil
		snapshot.feedHours = fc.Hours
		snapshot.subscribed = fc.Key != ""
		last, _ := time.Parse(time.RFC3339Nano, status.SuccessAt)
		fresh := err == nil && status.Error == "" && !last.IsZero() && time.Since(last) < time.Duration(max(24, fc.Hours*2))*time.Hour
		msg := "Снимок актуален"
		if !fresh {
			msg = "Снимок устарел или отсутствует"
			if err != nil {
				msg = "Не удалось проверить снимок"
			} else if status.Error != "" {
				msg = status.Error
			}
		}
		add(monitor.Probe("feed", "Security Feed", fc.Key != "", fresh, msg))
		if !st.Pending && st.IDSRevision > 0 {
			var u idsUpdate
			interval := time.Duration(max(1, st.Hours))*time.Hour + 15*time.Minute
			valid := s.feed.vault.Get("ids-update", &u) == nil && u.Revision == st.IDSRevision && time.Since(u.At) < interval
			if u.Revision == st.IDSRevision {
				snapshot.update = u
			}
			etOK, etMsg := u.sourceHealth(u.ET, valid)
			iocOK, iocMsg := u.sourceHealth(u.IOC, valid)
			available := false
			for _, e := range status.Entries {
				if e.Name == "iocs.json" && e.Count > 0 {
					available = true
				}
			}
			if iocOK && (err != nil || !available || time.Since(last) >= interval) {
				iocOK = false
				iocMsg = "Нет актуального снимка файловых IOC"
				if status.Error != "" {
					iocMsg = status.Error
				}
			}
			add(monitor.Probe("et", "Сигнатуры ET", st.AutoET, etOK, etMsg),
				monitor.Probe("ioc", "Файловые IOC", st.AutoIOC, iocOK, iocMsg))
		}
	} else {
		add(monitor.Probe("feed", "Security Feed", true, false, "Модуль недоступен"))
	}
	if s.PKI != nil {
		certs, err := s.PKI.List()
		expiry := time.Now().Add(time.Duration(c.CertDays) * 24 * time.Hour)
		profiles, profileErr := s.PKI.Profiles()
		if err == nil {
			err = profileErr
		}
		uses := s.certificateAssignments(profiles)
		latest := map[string]string{}
		for _, p := range profiles {
			latest[p.ID] = p.LatestID
		}
		count := 0
		var names []string
		for _, cert := range certs {
			if cert.Kind == "acme" && latest[cert.ProfileID] != "" && latest[cert.ProfileID] != cert.ID && len(uses[cert.ID]) == 0 {
				continue
			}
			if cert.RevokedAt == nil && (snapshot.nearest.IsZero() || cert.NotAfter.Before(snapshot.nearest)) {
				snapshot.nearest = cert.NotAfter
			}
			if cert.RevokedAt == nil && !cert.NotAfter.After(expiry) {
				count++
				if len(names) < 3 {
					names = append(names, cert.Name+" ("+cert.NotAfter.UTC().Format("2006-01-02")+")")
				}
			}
		}
		msg := fmt.Sprintf("Истекли или истекают в течение %d дн. · %d", c.CertDays, count)
		if len(names) > 0 {
			msg += " · " + strings.Join(names, ", ")
		}
		if err != nil {
			msg = "Не удалось проверить сроки"
		}
		snapshot.certsOK = err == nil
		snapshot.expiring = count
		add(monitor.Probe("cert", "Сертификаты", true, err == nil && count == 0, msg))
	}
	s.siemMu.Lock()
	ok := siem.Enabled && (siem.Revision != s.siemRevision || s.siemError == "") && (siem.Traffic == nil || !siem.Traffic.Enabled() || s.siemTrafficQueueError == "" && (siem.Revision != s.siemTrafficRevision || s.siemTrafficError == ""))
	s.siemMu.Unlock()
	add(monitor.Probe("siem", "SIEM", siem.Enabled || c.SIEM, ok, "Экспорт событий CEF"))
	snapshot.sampled = time.Now()
	snapshot.agent = st
	snapshot.checks = append([]monitor.Check(nil), checks...)
	if exporterInstalled() && s.Store != nil {
		snapshot.sources, _ = s.Store.SourceStatuses(ctx)
		if s.AgentSocket != "" && !st.Pending {
			probe, cancel := context.WithTimeout(ctx, 4*time.Second)
			var result netdiag.Result
			if agentclient.Call(probe, s.AgentSocket, "POST", "/v1/diagnostics/run", netdiag.Request{Tool: "vpn"}, &result) == nil {
				snapshot.vpn = result.VPN
				snapshot.vpnOK = true
			}
			cancel()
		}
	}
	s.promMonitor.Store(&snapshot)
	return checks
}

// A failed batch must not turn a successfully checked, unchanged source red.
func (u idsUpdate) sourceHealth(src idsSourceResult, fresh bool) (bool, string) {
	if !fresh {
		return false, "Нет недавней проверки этой ревизии"
	}
	if !src.Checked {
		return !u.Failed, u.Message
	} // Older persisted results.
	if src.Error != "" {
		return false, src.Error
	}
	if !src.Changed {
		return true, "Проверено, изменений нет"
	}
	if u.Failed {
		if u.ET.Error != "" || u.IOC.Error != "" {
			return false, "Загрузка прошла успешно. Применение отложено до обновления второго источника"
		}
		return false, u.Message
	}
	return true, "Изменения применены"
}
