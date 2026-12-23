package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/vpncred"
)

const ackError = "ClickHouse принял события. Агент не подтвердил удаление партии из очереди."

type trafficManager struct {
	geoMu      sync.Mutex // Serializes GeoIP activation and destination changes. Acquire before mu.
	geo        geoState
	geoRunning bool
	geoStart   chan struct{}
	// Serialize destination changes with ACKs. Never hold mu over disk or
	// agent I/O: both the dashboard and the service monitor read it.
	ackMu       sync.Mutex
	pendingID   string
	ackFailures uint64
	mu          sync.Mutex
	vault       *vpncred.Vault
	config      traffic.Destination
	client      *traffic.ClickHouse
	initialized bool
	lastError   string
	lastWrite   time.Time
}

func (s *Server) EnableTraffic(dir string) error {
	vault, err := vpncred.OpenVault(dir)
	if err != nil {
		return err
	}
	m := &trafficManager{vault: vault, geoStart: make(chan struct{}, 1)}
	if err = vault.Get("clickhouse", &m.config); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err = m.config.Validate(); err != nil {
		return err
	}
	if m.config.URL != "" {
		m.client = traffic.Connect(m.config)
		m.geo, err = m.readGeo(m.config)
		if err != nil {
			m.geo = geoState{Error: "Ошибка чтения настроек GeoIP. Проверьте резервную копию."}
		}
	}
	s.traffic = m
	return nil
}

func (s *Server) trafficRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/traffic/status", s.trafficStatus)
	for _, method := range []string{"GET", "PUT", "POST"} {
		api.HandleFunc(method+" /api/v1/traffic/geoip", s.geoIP)
	}
	api.HandleFunc("GET /api/v1/traffic/storage", s.trafficStorage)
	api.HandleFunc("GET /api/v1/traffic/activity", s.trafficActivity)
	api.HandleFunc("PUT /api/v1/traffic/retention", s.trafficRetention)
	api.HandleFunc("PUT /api/v1/traffic/queue", s.trafficQueue)
	api.HandleFunc("PUT /api/v1/traffic/config", s.trafficConfig)
	api.HandleFunc("GET /api/v1/traffic/events", s.trafficEvents)
	api.HandleFunc("GET /api/v1/traffic/report", s.trafficReport)
	api.HandleFunc("GET /api/v1/traffic/vpn-volume", s.vpnVolume)
}

func (s *Server) trafficStatus(w http.ResponseWriter, r *http.Request) {
	m := s.traffic
	if m == nil {
		fail(w, 503, "Хранилище настроек журналирования недоступно")
		return
	}
	m.mu.Lock()
	pending, failures := m.pendingID != "", m.ackFailures
	conf, reason, last, ready := m.config, m.lastError, m.lastWrite, m.initialized
	m.mu.Unlock()
	conf.Password = ""
	var agent traffic.Status
	var agentError string
	if s.AgentSocket != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status", nil, &agent); err != nil {
			agentError = "Коллектор агента недоступен"
		}
	} else {
		agentError = "Linux-агент не подключён"
	}
	respond(w, 200, map[string]any{"config": conf, "error": reason, "last_write": last, "ready": ready, "ack_pending": pending, "ack_failures": failures, "agent": agent, "agent_error": agentError})
}

func (s *Server) trafficConfig(w http.ResponseWriter, r *http.Request) {
	m := s.traffic
	if m == nil {
		fail(w, 503, "Хранилище настроек журналирования недоступно")
		return
	}
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	var conf traffic.Destination
	if decode(w, r, &conf) != nil {
		fail(w, 400, "Некорректные настройки ClickHouse")
		return
	}
	if err := conf.Validate(); err != nil {
		fail(w, 422, err.Error())
		return
	}
	m.ackMu.Lock()
	defer m.ackMu.Unlock()
	m.geoMu.Lock()
	defer m.geoMu.Unlock()
	if m.geoRunning {
		fail(w, 409, "Дождитесь обновления GeoIP")
		return
	}
	m.mu.Lock()
	if conf.URL == "" {
		conf = traffic.Destination{}
	}
	if conf.Password == "" && conf.URL == m.config.URL && conf.User == m.config.User {
		conf.Password = m.config.Password
	}
	m.mu.Unlock()
	geo, err := m.readGeo(conf)
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := m.vault.Put("clickhouse", conf); err != nil {
		s.internal(w, err)
		return
	}
	m.geo = geo
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pendingID = ""
	m.ackFailures = 0
	m.config = conf
	m.client = nil
	m.initialized = false
	m.lastError = ""
	m.lastWrite = time.Time{}
	if conf.URL != "" {
		m.client = traffic.Connect(conf)
	}
	respond(w, 200, map[string]bool{"ok": true})
}

func (s *Server) trafficClient(w http.ResponseWriter) *traffic.ClickHouse {
	m := s.traffic
	if m == nil {
		fail(w, 503, "ClickHouse не настроен")
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client == nil || !m.initialized {
		fail(w, 503, "ClickHouse недоступен")
		return nil
	}
	return m.client
}

func (s *Server) trafficStorage(w http.ResponseWriter, r *http.Request) {
	c := s.trafficClient(w)
	if c == nil {
		return
	}
	stats, err := c.Storage(r.Context())
	if err != nil {
		fail(w, 503, err.Error())
		return
	}
	respond(w, 200, stats)
}

func (s *Server) trafficActivity(w http.ResponseWriter, r *http.Request) {
	c := s.trafficClient(w)
	if c == nil {
		return
	}
	stats, err := c.Activity(r.Context())
	if err != nil {
		fail(w, 503, err.Error())
		return
	}
	respond(w, 200, stats)
}

func (s *Server) trafficRetention(w http.ResponseWriter, r *http.Request) {
	var in traffic.Retention
	if decode(w, r, &in) != nil {
		fail(w, 400, "Укажите сроки хранения")
		return
	}
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	c := s.trafficClient(w)
	if c == nil {
		return
	}
	if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, fmt.Sprintf("traffic.retention.request:%d:%d", in.FlowDays, in.RuleDays), 0); err != nil {
		s.internal(w, err)
		return
	}
	if err := c.SetRetention(r.Context(), in); err != nil {
		fail(w, 422, err.Error())
		return
	}
	respond(w, 200, map[string]bool{"ok": true})
}

func (s *Server) trafficQueue(w http.ResponseWriter, r *http.Request) {
	var in traffic.QueueConfig
	if s.AgentSocket == "" {
		fail(w, 503, "Linux-агент не подключён")
		return
	}
	if decode(w, r, &in) != nil {
		fail(w, 400, "Укажите лимит очереди")
		return
	}
	if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, fmt.Sprintf("traffic.queue.request:%d:disk_mib=%d", in.Limit, in.DiskMiB), 0); err != nil {
		s.internal(w, err)
		return
	}
	var out map[string]bool
	if err := agentclient.Call(r.Context(), s.AgentSocket, "PUT", "/v1/traffic/queue", in, &out); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, out)
}

func (s *Server) trafficEvents(w http.ResponseWriter, r *http.Request) {
	client := s.trafficClient(w)
	if client == nil {
		return
	}
	events, err := client.Search(r.Context(), r.URL.Query())
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	// One bounded lookup for the visible page. Never delay the log for an installation.
	if len(events) > 0 && s.traffic.geoMu.TryLock() {
		slot := s.traffic.geo.Slot
		s.traffic.geoMu.Unlock()
		if slot == "a" || slot == "b" {
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			defer cancel()
			client.SourceCountries(ctx, events, slot)
		}
	}
	if s.Store != nil {
		if err := s.Store.NATNames(r.Context(), events); err != nil {
			slog.Warn("NAT names unavailable", "error", err)
		}
	}
	respond(w, 200, events)
}

func (s *Server) RunTraffic(ctx context.Context) {
	if s.traffic == nil {
		return
	}
	// An idle collector polls every two seconds. A full, acknowledged batch
	// means there may be more on disk, so continue without a fixed throughput cap.
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			for ctx.Err() == nil && s.deliverTraffic(ctx) {
			}
			timer.Reset(2 * time.Second)
		}
	}
}

func (s *Server) deliverTraffic(ctx context.Context) bool {
	m := s.traffic
	m.mu.Lock()
	client, ready, pending := m.client, m.initialized, m.pendingID
	m.mu.Unlock()
	if client == nil {
		return false
	}
	if !ready {
		err := client.Init(ctx)
		m.mu.Lock()
		if m.client == client {
			m.initialized = err == nil
			if err != nil {
				m.lastError = err.Error()
			} else {
				m.lastError = ""
			}
		}
		changed := m.client != client
		m.mu.Unlock()
		if changed || err != nil {
			return false
		}
	}
	if s.AgentSocket == "" {
		return false
	}
	op, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var batch traffic.Batch
	err := agentclient.Call(op, s.AgentSocket, "GET", "/v1/traffic/batch", nil, &batch)
	// Only the single RunTraffic worker consumes this FIFO. An ACK may
	// time out after the agent committed it. Read the queue again instead
	// of blindly reusing a cursor or re-sending a confirmed prefix.
	count := len(batch.Events)
	if err == nil && pending != "" {
		for i, event := range batch.Events {
			if event.EventID == pending {
				batch.Events = batch.Events[i+1:]
				break
			}
		}
	}
	if err == nil && len(batch.Events) > 0 {
		err = client.Insert(op, batch)
		if err == nil {
			pending = batch.Events[len(batch.Events)-1].EventID
			// Forwarding has its own durable queue and never gates the ClickHouse ACK.
			queueCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			queueErr := s.Store.EnqueueSIEMTraffic(queueCtx, batch.Events)
			cancel()
			s.siemMu.Lock()
			if queueErr != nil {
				if s.siemTrafficQueueError == "" {
					slog.Warn("SIEM traffic queue write failed", "error", queueErr)
				}
				s.siemTrafficQueueError = "Не удалось сохранить пакет событий в очереди SIEM"
			} else {
				s.siemTrafficQueueError = ""
			}
			s.siemMu.Unlock()
		}
	}
	m.ackMu.Lock()
	defer m.ackMu.Unlock()
	m.mu.Lock()
	if m.client != client {
		m.mu.Unlock()
		return false
	}
	if err != nil {
		m.lastError = err.Error()
		m.mu.Unlock()
		return false
	}
	if count == 0 {
		// The agent already removed the batch whose response was lost.
		if pending != "" {
			m.lastWrite = time.Now().UTC()
		}
		m.pendingID, m.lastError = "", ""
		m.mu.Unlock()
		return false
	}
	m.pendingID = pending
	m.mu.Unlock()

	// SQLite may be completing a durable write or checkpoint. Give the
	// ACK its own bounded budget while status readers continue to run.
	ackCtx, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	var result struct {
		OK bool `json:"ok"`
	}
	err = agentclient.Call(ackCtx, s.AgentSocket, "POST", "/v1/traffic/ack", map[string]int64{"cursor": batch.Cursor}, &result)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil || !result.OK {
		m.ackFailures++
		m.lastError = ackError
		if errors.Is(err, context.DeadlineExceeded) {
			m.lastError += " Истекло время ожидания ответа агента."
		}
		return false
	}
	m.pendingID, m.lastError = "", ""
	m.lastWrite = time.Now().UTC()
	return count == traffic.BatchSize
}

func (s *Server) trafficReport(w http.ResponseWriter, r *http.Request) {
	c := s.trafficClient(w)
	if c == nil {
		return
	}
	s.traffic.geoMu.Lock()
	slot := s.traffic.geo.Slot
	s.traffic.mu.Lock()
	same := s.traffic.client == c
	s.traffic.mu.Unlock()
	s.traffic.geoMu.Unlock()
	if !same {
		fail(w, 409, "Подключение ClickHouse изменилось")
		return
	}
	v, err := c.ReportGeo(r.Context(), r.URL.Query(), slot)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, v)
}
