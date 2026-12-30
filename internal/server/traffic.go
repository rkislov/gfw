package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/traffic"
	"github.com/rkislov/gfw/internal/vpncred"
)

const ackError = "ClickHouse принял события. Агент не подтвердил удаление партии из очереди."

type trafficManager struct {
	sample     *auditSample
	integrity  []auditPoint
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
	nextPoll    time.Duration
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
	api.HandleFunc("GET /api/v1/traffic/audit-check", s.trafficAuditCheck)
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
	var receipt *traffic.Receipt
	if m.client != nil {
		receipt = m.client.LastReceipt()
	}
	sample := m.sample
	integrity := append([]auditPoint(nil), m.integrity...)
	pending, failures := m.pendingID != "", m.ackFailures
	conf, reason, last, ready := m.config, m.lastError, m.lastWrite, m.initialized
	m.mu.Unlock()
	conf.Password = ""
	var agent traffic.Status
	var agentError string
	if s.AgentSocket != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status?history=1", nil, &agent); err != nil {
			agentError = "Коллектор агента недоступен"
		}
	} else {
		agentError = "Linux-агент не подключён"
	}
	respond(w, 200, map[string]any{"sample": sample, "integrity": integrity, "receipt": receipt, "config": conf, "error": reason, "last_write": last, "ready": ready, "ack_pending": pending, "ack_failures": failures, "agent": agent, "agent_error": agentError})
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
		if conf.NativePort != "" && conf.NativePort != m.config.NativePort && m.config.Password != "" {
			m.mu.Unlock()
			fail(w, 400, "При смене порта Native введите пароль ClickHouse повторно")
			return
		}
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
	m.sample = nil
	m.integrity = nil
	old := m.client
	m.client = nil
	m.initialized = false
	m.lastError = ""
	m.lastWrite = time.Time{}
	if conf.URL != "" {
		m.client = traffic.Connect(conf)
	}
	if old != nil {
		go old.Close()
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
	defer func() {
		m := s.traffic
		m.mu.Lock()
		c := m.client
		m.mu.Unlock()
		c.Close()
	}()
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.watchTraffic(watchCtx) }()
	defer func() { stop(); <-done }()
	// Drain large backlogs immediately. Coalesce smaller inserts between polls.
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			for ctx.Err() == nil && s.deliverTraffic(ctx) {
			}
			m := s.traffic
			m.mu.Lock()
			delay := m.nextPoll
			idle := m.lastError != "" || m.client == nil || time.Since(m.lastWrite) > time.Second
			m.mu.Unlock()
			if idle {
				timer.Reset(time.Second)
			} else {
				timer.Reset(max(10*time.Millisecond, delay))
			}
		}
	}
}

func (s *Server) readTraffic(ctx context.Context, batch *traffic.Batch) (*traffic.Bulk, error) {
	res, err := agentclient.Open(ctx, s.AgentSocket, "GET", "/v1/traffic/batch?format=rowbinary-v1", nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("Коллектор трафика вернул HTTP %d", res.StatusCode)
	}
	if res.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(batch)
	}
	count, err1 := strconv.Atoi(res.Header.Get("X-GFW-Count"))
	cursor, err2 := strconv.ParseInt(res.Header.Get("X-GFW-Cursor"), 10, 64)
	last := res.Header.Get("X-GFW-Last")
	n := res.ContentLength
	if err1 != nil || err2 != nil || count < 0 || count > traffic.BulkSize || n < 0 || n > traffic.BulkBytes || (count == 0) != (n == 0) || count > 0 && (last == "" || cursor < 1) {
		return nil, errors.New("Некорректная партия трафика")
	}
	data := make([]byte, n)
	if _, err = io.ReadFull(res.Body, data); err != nil {
		return nil, err
	}
	batch.Cursor = cursor
	return &traffic.Bulk{Replay: res.Header.Get("X-GFW-Replay") == "true", Protected: res.Header.Get("X-GFW-Protected") == "true", Count: count, Cursor: cursor, LastID: last, Body: data}, nil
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
	bulk, err := s.readTraffic(op, &batch)
	// Only the single RunTraffic worker consumes this FIFO. An ACK may
	// time out after the agent committed it. Read the queue again instead
	// of blindly reusing a cursor or re-sending a confirmed prefix.
	count := len(batch.Events)
	more := count == traffic.BatchSize
	var inserted bool
	if err == nil && bulk != nil {
		count = bulk.Count
		more = count >= 8192
		if pending != "" {
			err = bulk.SkipThrough(pending)
		}
		if err == nil && bulk.Count > 0 {
			err = client.InsertParallel(op, *bulk)
			if err == nil {
				pending = bulk.LastID
				inserted = true
			}
		}
	} else if err == nil {
		if pending != "" {
			for i, event := range batch.Events {
				if event.EventID == pending {
					batch.Events = batch.Events[i+1:]
					break
				}
			}
		}
		if len(batch.Events) > 0 {
			err = client.Insert(op, batch)
			if err == nil {
				pending = batch.Events[len(batch.Events)-1].EventID
				inserted = true
			}
		}
	}
	if inserted {
		// Forwarding has its own durable queue and never gates the ClickHouse ACK.
		queueCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		queueErr := s.Store.EnqueueSIEMBatch(queueCtx, batch.Events, bulk)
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
	// Adjust only between ACKs. Never change the bytes of a frozen retry.
	m.nextPoll = deliveryDelay(count)
	return more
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

func (s *Server) trafficAuditCheck(w http.ResponseWriter, r *http.Request) {
	c := s.trafficClient(w)
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	var seg *traffic.AuditSegment
	q := r.URL.Query()
	if q.Has("before") || q.Has("segment") {
		key := "before"
		if q.Has("segment") {
			key = "segment"
		}
		id, err := strconv.ParseInt(q.Get(key), 10, 62)
		if err != nil || id < 0 || key == "segment" && id == 0 {
			fail(w, 400, "Некорректный диапазон")
			return
		}
		before := id
		if key == "segment" {
			before++
		}
		var list []traffic.AuditSegment
		if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/segments?before="+strconv.FormatInt(before, 10), nil, &list) != nil {
			fail(w, 503, "Не удалось получить историю пакетов")
			return
		}
		if key == "before" {
			respond(w, 200, map[string]any{"segments": list})
			return
		}
		if len(list) == 0 || list[0].ID != id {
			fail(w, 404, "Диапазон уже недоступен")
			return
		}
		seg = &list[0]
	}
	var st traffic.Status
	if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status", nil, &st) != nil {
		fail(w, 503, "Коллектор агента недоступен")
		return
	}
	if seg != nil {
		st.Run, st.AuditWindow = seg.Run, seg.Window
	}
	if st.AuditWindow.First == 0 {
		fail(w, 409, "После запуска агента ещё нет записанных транзитных пакетов")
		return
	}
	check, err := c.CheckAudit(ctx, st.Run, st.AuditWindow)
	if err != nil {
		fail(w, 503, "Не удалось сверить диапазон с ClickHouse")
		return
	}
	if s.Store != nil {
		entry := fmt.Sprintf("traffic.audit.check run=%s serial=%d-%d original=%d/%d reply=%d/%d missing=%d duplicates=%d matched=%t", st.Run, check.Window.First, check.Window.Last, check.Original, check.Window.Original, check.Reply, check.Window.Reply, check.Missing, check.Duplicates, check.Matched)
		if err := s.Store.LogAuditActor(ctx, requestIdentity(r).Name, entry, 0); err != nil {
			fail(w, 503, "Не удалось сохранить результат сверки")
			return
		}
	}
	response := map[string]any{"result": check, "audit": st.Audit, "queued": st.Queued, "buffered": st.Buffered, "run": st.Run}
	if q.Get("path") == "1" {
		p, err := c.CheckPath(ctx, st.Run, st.AuditWindow)
		if err != nil || p.Packets != check.Rows {
			response["path_error"] = "Не удалось сопоставить этапы обработки. Повторите после выгрузки очереди."
		} else {
			response["path"] = p
		}
	}
	respond(w, 200, response)
}

// Target around 4096 rows per small insert. If a batch is already large,
// the worker drains immediately. Bound latency at low event rates.
func deliveryDelay(rows int) time.Duration {
	return time.Duration(max(10, min(150, 4096*10/max(1, rows)))) * time.Millisecond
}
