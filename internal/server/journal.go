package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

type journalLayout struct {
	run     string
	writers int
	economy bool
}

// deliveryIssueLocked reports failures on secondary queues even if the
// primary spool is empty or was just acknowledged.
func (m *trafficManager) deliveryIssueLocked() string {
	if m.lastError != "" {
		return m.lastError
	}
	for _, issue := range m.journalErrors {
		if issue != "" {
			return issue
		}
	}
	return ""
}

func parseJournalLayout(h http.Header, writer int) (journalLayout, error) {
	var l journalLayout
	if writer == 0 && h.Get("X-GFW-Writers") == "" && h.Get("X-GFW-Run") == "" && h.Get("X-GFW-Writer") == "" {
		return l, nil
	}
	l.run = h.Get("X-GFW-Run")
	n, e := strconv.Atoi(h.Get("X-GFW-Writers"))
	_, decodeErr := hex.DecodeString(l.run)
	if e != nil || decodeErr != nil || len(l.run) != 32 || n < 4 || n > traffic.MaxPacketLanes+3 || writer >= n || h.Get("X-GFW-Writer") != strconv.Itoa(writer) {
		return journalLayout{}, errors.New("некорректный ответ многопоточного журнала")
	}
	l.writers = n
	l.economy = h.Get("X-GFW-Mode") == traffic.Economy
	return l, nil
}

type journalGroup struct {
	layout journalLayout
	owner  *traffic.ClickHouse
	cancel context.CancelFunc
	wg     sync.WaitGroup
	slots  chan struct{}
}

func (g *journalGroup) stop() {
	if g != nil {
		g.cancel()
		g.wg.Wait()
	}
}

// RunTraffic owns the group. Stop all previous readers before changing
// generation or destination. Do not retain response bodies during backoff.
func (s *Server) syncJournals(ctx context.Context, g *journalGroup) *journalGroup {
	m := s.traffic
	m.mu.Lock()
	layout, owner := m.layout, m.client
	if !m.initialized {
		owner = nil
	}
	m.mu.Unlock()
	if g != nil && g.layout == layout && g.owner == owner {
		return g
	}
	if g != nil {
		g.stop()
		m.mu.Lock()
		clear(m.journalErrors[:])
		clear(m.journalPending[:])
		m.mu.Unlock()
	}
	if owner == nil || layout.writers == 0 || ctx.Err() != nil {
		return nil
	}
	run, cancel := context.WithCancel(ctx)
	width := 4
	if layout.economy {
		width = 2
	}
	g = &journalGroup{layout: layout, owner: owner, cancel: cancel, slots: make(chan struct{}, width)}
	for id := 1; id < layout.writers; id++ {
		g.wg.Go(func() { s.runJournal(run, g, id) })
	}
	return g
}

func (s *Server) runJournal(ctx context.Context, g *journalGroup, id int) {
	db := g.owner.JournalWriter()
	retry := 250 * time.Millisecond
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		select {
		case <-ctx.Done():
			return
		case g.slots <- struct{}{}:
		}
		delay, err := s.deliverJournal(ctx, g, db, id)
		<-g.slots
		m := s.traffic
		m.mu.Lock()
		if m.client != g.owner || ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		if err != nil {
			m.journalErrors[id] = fmt.Sprintf("WAL %d · %v", id, err)
			delay, retry = retry, min(retry*2, 4*time.Second)
		} else {
			m.journalErrors[id] = ""
			m.journalPending[id] = false
			retry = 250 * time.Millisecond
		}
		m.mu.Unlock()
		timer.Reset(delay)
	}
}

func (s *Server) deliverJournal(ctx context.Context, g *journalGroup, db *traffic.ClickHouse, id int) (time.Duration, error) {
	op, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	b, err := s.readWriter(op, &traffic.Batch{}, id, g.layout.run, false)
	if err != nil {
		return 0, err
	}
	if b == nil || b.Count > 0 && !b.Protected {
		return 0, errors.New("нет защищённой партии")
	}
	if b.Count == 0 {
		return b.DeliveryDelay(), nil
	}
	started := time.Now()
	digest, err := db.InsertJournal(op, *b)
	if err != nil {
		return 0, err
	}
	m := s.traffic
	m.ackMu.RLock()
	defer m.ackMu.RUnlock()
	m.mu.Lock()
	if m.client != g.owner || m.layout.run != g.layout.run {
		m.mu.Unlock()
		return 0, errors.New("сменился сборщик или получатель")
	}
	forward := !m.journalPending[id] || m.journalDigest[id] != digest
	m.journalPending[id] = true
	m.journalDigest[id] = digest
	m.mu.Unlock()
	if forward {
		s.enqueueSIEMTraffic(ctx, nil, b)
	}
	ack, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	proof := traffic.JournalACK{Run: g.layout.run, Writer: id, Cursor: b.Cursor, Digest: digest[:]}
	err = s.journalACK(ack, "/v1/traffic/journal-ack", proof)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.ackFailures++
		return 0, errors.New(ackError)
	}
	m.lastWrite = time.Now().UTC()
	m.lastDelivery, m.lastBatch = time.Since(started), b.Count
	m.journalReceipt = db.LastReceipt()
	m.journalPending[id] = false
	return b.DeliveryDelay(), nil
}
