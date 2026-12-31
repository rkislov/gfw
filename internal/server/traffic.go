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
	ackMu          sync.RWMutex
	layout         journalLayout
	journalErrors  [traffic.MaxPacketLanes + 3]string
	journalPending [traffic.MaxPacketLanes + 3]bool
	journalDigest  [traffic.MaxPacketLanes + 3][32]byte
	journalReceipt *traffic.Receipt
	journalHTTP    *http.Client
	pendingID      string
	ackFailures    uint64
	mu             sync.Mutex
	vault          *vpncred.Vault
	config         traffic.Destination
	client         *traffic.ClickHouse
	initialized    bool
	lastError      string
	lastWrite      time.Time
	nextPoll       time.Duration
	waitWrites     bool
	lastBatch      int
	lastDelivery   time.Duration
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
	if a := m.journalReceipt; a != nil && (receipt == nil || a.At > receipt.At) {
		receipt = a
	}
	sample := m.sample
	integrity := append([]auditPoint(nil), m.integrity...)
	rows, ms, poll := m.lastBatch, m.lastDelivery.Milliseconds(), m.nextPoll.Milliseconds()
	pending, failures := m.pendingID != "", m.ackFailures
	conf, reason, last, ready := m.config, m.deliveryIssueLocked(), m.lastWrite, m.initialized
	for _, waiting := range m.journalPending {
		pending = pending || waiting
	}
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
	respond(w, 200, map[string]any{"last_batch_rows": rows, "last_delivery_ms": ms, "next_poll_ms": poll, "sample": sample, "integrity": integrity, "receipt": receipt, "config": conf, "error": reason, "last_write": last, "ready": ready, "ack_pending": pending, "ack_failures": failures, "agent": agent, "agent_error": agentError})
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
	m.layout = journalLayout{}
	clear(m.journalErrors[:])
	clear(m.journalPending[:])
	m.journalReceipt = nil
	m.lastBatch, m.lastDelivery, m.nextPoll, m.waitWrites = 0, 0, 0, false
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
	if in.Mode != "" && !traffic.ValidQueueMode(in.Mode) {
		fail(w, 422, "Неизвестный режим записи журнала")
		return
	}
	if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, fmt.Sprintf("traffic.queue.request:%d:disk_mib=%d:mode=%q", in.Limit, in.DiskMiB, in.Mode), 0); err != nil {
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
	input := r.URL.Query()
	page, err := client.SearchPage(r.Context(), input)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	events := page.Events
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
	if input.Get("pagination") == "cursor" {
		respond(w, 200, page)
		return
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
		c, client := m.client, m.journalHTTP
		m.mu.Unlock()
		if client != nil {
			client.CloseIdleConnections()
		}
		c.Close()
	}()
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.watchTraffic(watchCtx) }()
	defer func() { stop(); <-done }()
	// Drain large backlogs immediately. Coalesce smaller inserts between polls.
	var journals *journalGroup
	defer func() { journals.stop() }()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			for ctx.Err() == nil {
				more := s.deliverTraffic(ctx)
				journals = s.syncJournals(ctx, journals)
				if !more {
					break
				}
			}
			m := s.traffic
			m.mu.Lock()
			delay := m.nextPoll
			idle := m.lastError != "" || m.client == nil || (!m.waitWrites && time.Since(m.lastWrite) > time.Second)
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
	wait := false
	if s.traffic != nil {
		s.traffic.mu.Lock()
		wait = s.traffic.waitWrites
		s.traffic.mu.Unlock()
	}
	return s.readWriter(ctx, batch, 0, "", wait)
}

func (s *Server) readWriter(ctx context.Context, batch *traffic.Batch, writer int, run string, wait bool) (*traffic.Bulk, error) {
	path := "/v1/traffic/batch?format=rowbinary-v1"
	if writer > 0 {
		path += "&writer=" + strconv.Itoa(writer) + "&run=" + run
	}
	if wait {
		path += "&wait=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://agent"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.journalClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("Коллектор трафика вернул HTTP %d", res.StatusCode)
	}
	layout, err := parseJournalLayout(res.Header, writer)
	if err != nil {
		return nil, err
	}
	if writer != 0 && layout.run != run {
		return nil, errors.New("сменился сборщик журнала")
	}
	if writer == 0 && s.traffic != nil {
		s.traffic.mu.Lock()
		s.traffic.layout = layout
		s.traffic.mu.Unlock()
	}
	if res.Header.Get("Content-Type") != "application/octet-stream" {
		if writer != 0 {
			return nil, errors.New("неизвестный формат WAL")
		}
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
	mode := res.Header.Get("X-GFW-Mode")
	var remaining int64
	if v := res.Header.Get("X-GFW-Remaining"); v != "" {
		remaining, err = strconv.ParseInt(v, 10, 64)
		if err != nil || remaining < 0 || remaining > 10000000 {
			return nil, errors.New("Некорректный остаток очереди трафика")
		}
	}
	if mode != "" && !traffic.ValidQueueMode(mode) {
		return nil, errors.New("Неизвестный режим очереди трафика")
	}
	batch.Cursor = cursor
	return &traffic.Bulk{Remaining: remaining, Mode: mode, Replay: res.Header.Get("X-GFW-Replay") == "true", Protected: res.Header.Get("X-GFW-Protected") == "true", Count: count, Cursor: cursor, LastID: last, Body: data}, nil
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
	started := time.Now()
	// Only the single RunTraffic worker consumes this FIFO. An ACK may
	// time out after the agent committed it. Read the queue again instead
	// of blindly reusing a cursor or re-sending a confirmed prefix.
	count := len(batch.Events)
	more := count == traffic.BatchSize
	var inserted bool
	if err == nil && bulk != nil {
		count = bulk.Count
		more = count >= 8192 || bulk.Remaining > 0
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
		s.enqueueSIEMTraffic(ctx, batch.Events, bulk)
	}
	m.ackMu.RLock()
	defer m.ackMu.RUnlock()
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
	m.waitWrites = count == 0 && bulk != nil && bulk.Mode != ""
	if count == 0 {
		if m.waitWrites {
			m.nextPoll = 0
		}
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
	err = s.journalACK(ackCtx, "/v1/traffic/ack", map[string]int64{"cursor": batch.Cursor})
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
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
	m.lastDelivery, m.lastBatch = time.Since(started), count
	plan := traffic.Bulk{Count: count}
	if bulk != nil {
		plan.Mode, plan.Remaining = bulk.Mode, bulk.Remaining
	}
	m.nextPoll = plan.DeliveryDelay()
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
	var st traffic.Status
	if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/status", nil, &st) != nil {
		fail(w, 503, "Коллектор агента недоступен")
		return
	}
	writer := 0
	suffix := ""
	if q.Has("writer") {
		id, err := strconv.Atoi(q.Get("writer"))
		if err != nil || id < 0 || id > st.Audit.Queues {
			fail(w, 400, "Некорректный номер очереди аудита")
			return
		}
		writer = id
	} else if st.Audit.Queues > 0 {
		writer = 1
		for _, j := range st.Journals {
			if j.Writer > 0 && j.Writer <= st.Audit.Queues && j.AuditWindow.First > 0 {
				writer = j.Writer
				break
			}
		}
	}
	if writer > 0 {
		found := false
		for _, j := range st.Journals {
			if j.Writer == writer {
				st.Run, st.AuditWindow = j.Run, j.AuditWindow
				found = true
				break
			}
		}
		if !found {
			fail(w, 409, "Очередь аудита недоступна")
			return
		}
		suffix = "&writer=" + strconv.Itoa(writer)
	}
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
		if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/traffic/segments?before="+strconv.FormatInt(before, 10)+suffix, nil, &list) != nil {
			fail(w, 503, "Не удалось получить историю пакетов")
			return
		}
		if key == "before" {
			respond(w, 200, map[string]any{"segments": list, "writer": writer})
			return
		}
		if len(list) == 0 || list[0].ID != id {
			fail(w, 404, "Диапазон уже недоступен")
			return
		}
		seg = &list[0]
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
	response := map[string]any{"writer": writer, "result": check, "audit": st.Audit, "queued": st.Queued, "buffered": st.Buffered, "run": st.Run}
	if q.Get("path") == "1" {
		path := c.CheckPath
		if writer > 0 {
			path = c.CheckLanePath
		}
		p, err := path(ctx, st.Run, st.AuditWindow)
		if err != nil || p.Packets != check.Rows {
			response["path_error"] = "Не удалось сопоставить этапы обработки. Повторите после выгрузки очереди."
		} else {
			response["path"] = p
		}
	}
	respond(w, 200, response)
}

func (s *Server) enqueueSIEMTraffic(ctx context.Context, events []traffic.Event, bulk *traffic.Bulk) {
	// Forwarding has its own durable queue and never gates the ClickHouse ACK.
	queueCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	queueErr := s.Store.EnqueueSIEMBatch(queueCtx, events, bulk)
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
