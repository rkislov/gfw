package traffic

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIndependentPacketWAL(t *testing.T) {
	t.Setenv("GFW_PACKET_WAL", "segments")
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("a", 30) + "02"}
	ctx := t.Context()
	set, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	if c.AuditReady() {
		t.Fatal("ready before bind")
	}
	for i, q := range set.Queues {
		q.SetAuditReady(true)
		if c.AuditReady() != (i == 3) {
			t.Fatal("partial bind", i)
		}
	}
	set.Queues[1].SetAuditReady(false)
	if c.PacketAuditStats().Ready {
		t.Fatal("ready with failed queue")
	}
	set.Queues[1].SetAuditReady(true)
	seen := map[string]bool{c.run: true}
	var saved Bulk
	for i, q := range set.Queues {
		if seen[q.run] || q.run[:30] != c.run[:30] {
			t.Fatal("packet run collision")
		}
		seen[q.run] = true
		if err := q.CommitPackets(ctx, []Event{{At: 1000, Direction: "original"}, {At: 2000, Direction: "reply"}}); err != nil {
			t.Fatal(err)
		}
		b, err := q.ExportBulk(ctx)
		if err != nil || b.Count != 2 || b.Replay || !b.Protected {
			t.Fatal(i, b.Count, err)
		}
		if i == 3 {
			saved = b
			continue
		}
		if err := q.Ack(ctx, b.Cursor); err != nil {
			t.Fatal(err)
		}
	}
	if stats := c.PacketAuditStats(); stats.Committed != 8 || stats.Reply != 4 || stats.Original != 4 || !stats.Ready {
		t.Fatal(stats)
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	c.run = strings.Repeat("b", 32)
	if s, err := c.OpenPacketLanes(2); err == nil {
		s.Close()
		t.Fatal("ignored pending packet WAL")
	}
	set, err = c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	for i, q := range set.Queues {
		b, err := q.ExportBulk(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i != 3 {
			if b.Count != 0 {
				t.Fatal("ACK lost", i)
			}
		} else if !b.Protected || !b.Replay || b.Cursor != saved.Cursor || !bytes.Equal(b.Body, saved.Body) {
			t.Fatal("incorrect replay")
		}
	}
}

func TestVPPLaneCommitAndReplay(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("a", 32)}
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	frame := func() error {
		result := make(chan error, 1)
		ch := make(chan vppFrame, 1)
		ch <- vppFrame{events: []Event{{At: 1000, Kind: "vpp", Action: "egress", Direction: "lan"}}, result: result}
		close(ch)
		c.writeVPP(ctx, ch)
		return <-result
	}
	if frame() == nil {
		t.Fatal("accepted before queues ready")
	}
	for _, q := range set.Queues {
		q.SetAuditReady(true)
	}
	if err := frame(); err != nil {
		t.Fatal(err)
	}
	if len(set.Writers()) != 3 {
		t.Fatal("missing dedicated VPP exporter")
	}
	for _, q := range set.Queues {
		b, err := q.ExportBulk(ctx)
		if err != nil || b.Count != 0 {
			t.Fatal("VPP wrote to NFQUEUE WAL", err)
		}
	}
	b, err := set.egress.ExportBulk(ctx)
	if err != nil || !b.Protected || b.Replay || b.Count != 1 {
		t.Fatal(b, err)
	}
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	c.run = strings.Repeat("b", 32)
	set, err = c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	r, err := set.egress.ExportBulk(ctx)
	if err != nil || !r.Replay || !r.Protected || r.Cursor != b.Cursor || !bytes.Equal(b.Body, r.Body) {
		t.Fatal("VPP WAL not replayed", err)
	}
}

// A stalled receipt for one WAL cannot serialize the others. Even after
// INSERT succeeds a failed SELECT must leave both flights replayable.
func TestParallelLaneReceipts(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("a", 32)}
	set, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	pending := make(chan struct{}, 2)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			return
		}
		select {
		case pending <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for _, q := range set.Queues {
		if err := q.CommitPackets(ctx, []Event{{At: 1000, Direction: "original"}, {At: 2000, Direction: "reply"}}); err != nil {
			t.Fatal(err)
		}
		wg.Go(func() { q.DrainPackets(ctx, Destination{URL: server.URL}) })
	}
	for range set.Queues {
		select {
		case <-pending:
		case <-ctx.Done():
			t.Fatal("writers serialized")
		}
	}
	cancel()
	wg.Wait()
	for _, q := range set.Queues {
		b, err := q.ExportBulk(t.Context())
		if err != nil || !b.Protected || !b.Replay || b.Count != 2 {
			t.Fatal("ACK without receipt", err)
		}
	}
}

func TestLanePathScope(t *testing.T) {
	c := Connect(Destination{URL: "http://127.0.0.1:8123", Database: "default"})
	defer c.Close()
	run := strings.Repeat("a", 30) + "08"
	w := AuditWindow{First: 1, Last: 1, MinMS: 10000, MaxMS: 10000}
	for _, striped := range []bool{false, true} {
		wantGroup := run + "-"
		wantLimit := "536870912"
		check := c.CheckPath
		if striped {
			wantGroup = run[:30]
			wantLimit = "4294967296"
			check = c.CheckLanePath
		}
		checked := false
		c.client.Transport = pathTransport(func(r *http.Request) (*http.Response, error) {
			q := r.URL.Query()
			if q.Get("param_run") != run+"-" || q.Get("param_group") != wantGroup || q.Get("max_bytes_to_read") != wantLimit || q.Get("max_memory_usage") != "268435456" {
				t.Fatal("wrong audit scope", q)
			}
			if striped && strings.Contains(q.Get("query"), "count() AS observations") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"observations":200000}`))}, nil
			}
			if striped && q.Get("param_parts") != "3" {
				t.Fatal("did not account for neighbouring lanes")
			}
			checked = true
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"packets":0}`))}, nil
		})
		if _, err := check(t.Context(), run, w); err != nil || !checked {
			t.Fatal(err)
		}
	}
}

func TestStripedOutputIndependentCommitAndDownsize(t *testing.T) {
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("a", 32)}
	s, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Writers()) != 6 || s.egress.db == s.alternate.db {
		t.Fatal("shared output")
	}
	for _, q := range s.Queues {
		q.SetAuditReady(true)
	}
	submit := func(id uint8) <-chan error {
		res := make(chan error, 1)
		ch := make(chan vppFrame, 1)
		ch <- vppFrame{events: []Event{{At: 1000, Kind: "vpp", Action: "egress", Direction: "wan", worker: id}}, result: res}
		close(ch)
		go c.writeVPP(t.Context(), ch)
		return res
	}
	// Occupy the even WAL until the odd frame has been durably exported.
	tx, err := s.egress.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	even := submit(4)
	select {
	case err := <-submit(1):
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unrelated worker blocked")
	}
	select {
	case <-even:
		t.Fatal("ACK before commit")
	default:
	}
	odd, err := s.alternate.ExportBulk(t.Context())
	if err != nil || odd.Count != 1 || !odd.Protected {
		t.Fatal(err, odd.Count)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-even; err != nil {
		t.Fatal(err)
	}
	b, err := s.egress.ExportBulk(t.Context())
	if err != nil || b.Count != 1 || bytes.Equal(odd.Body, b.Body) {
		t.Fatal("VPP event ID reused", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	c.run = strings.Repeat("c", 32)
	s, err = c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.alternate == nil {
		t.Fatal("lost odd WAL on downsize")
	}
	for q, prev := range map[*Collector]Bulk{s.egress: b, s.alternate: odd} {
		r, err := q.ExportBulk(t.Context())
		if err != nil || !r.Protected || !r.Replay || !bytes.Equal(prev.Body, r.Body) {
			t.Fatal("output replay mismatch", err)
		}
	}
}

func TestInlineLaneDurableRestart(t *testing.T) {
	t.Setenv("GFW_PACKET_WAL", "segments")
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("f", 32)}
	s, err := c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]Event, 1024)
	for i := range packet {
		packet[i] = Event{At: 1000 + int64(i), Direction: []string{"original", "reply"}[i%2]}
	}
	q := s.Queues[0]
	if err := q.CommitPackets(t.Context(), packet); err != nil {
		t.Fatal(err)
	}
	var files, mode int
	if err := q.db.QueryRow("SELECT count(*) FROM packet_files").Scan(&files); err != nil || files != 0 {
		t.Fatal(err, files)
	}
	if err := q.db.QueryRow("PRAGMA synchronous").Scan(&mode); err != nil || mode != 2 {
		t.Fatal(err, mode)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = c.OpenPacketLanes(2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.Queues[0].ExportBulk(t.Context())
	if err != nil || !r.Protected || r.Count != len(packet) {
		t.Fatal(err, r.Count)
	}
}
