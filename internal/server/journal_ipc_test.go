package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/traffic"
)

func testJournalSocket(t testing.TB, h http.Handler) *Server {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gj-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	s := &Server{AgentSocket: filepath.Join(dir, "agent"), traffic: &trafficManager{}}
	l, err := net.Listen("unix", s.AgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { s.journalClient().CloseIdleConnections(); srv.Close() })
	return s
}

func TestJournalSocketReuse(t *testing.T) {
	run := "00112233445566778899aabbccddeeff"
	proof := traffic.JournalACK{Run: run, Writer: 2, Cursor: 102, Digest: bytes.Repeat([]byte{25}, 32)}
	body := bytes.Repeat([]byte{1, 2, 0, 254}, 4096)
	results := make(chan string, 1)
	s := testJournalSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" {
			t.Error("unexpected compression")
		}
		switch r.URL.Path {
		case "/v1/traffic/batch":
			h := w.Header()
			h.Set("X-GFW-Writer", "2")
			h.Set("X-GFW-Run", run)
			h.Set("X-GFW-Writers", "4")
			h.Set("X-GFW-Protected", "true")
			h.Set("X-GFW-Cursor", "102")
			h.Set("X-GFW-Count", "1")
			h.Set("X-GFW-Last", "vpp-id")
			h.Set("Content-Type", "application/octet-stream")
			h.Set("Content-Length", strconv.Itoa(len(body)))
			w.Write(body)
		case "/v1/traffic/journal-ack":
			var v traffic.JournalACK
			if err := json.NewDecoder(r.Body).Decode(&v); err != nil || v.Run != run || v.Writer != proof.Writer || v.Cursor != proof.Cursor || !bytes.Equal(v.Digest, proof.Digest) {
				t.Error("changed ACK proof", err)
			}
			io.WriteString(w, <-results)
		default:
			t.Error("unexpected request", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	var dials atomic.Int32
	tr := s.journalClient().Transport.(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, netType, addr string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, netType, addr)
	}
	for i, reply := range []string{`{"ok":true}`, `{"ok":false}`, `{"ok":true}bad`, `{"ok":`} {
		b, err := s.readWriter(t.Context(), &traffic.Batch{}, 2, run, false)
		if err != nil || b.Cursor != 102 || !b.Protected || !bytes.Equal(b.Body, body) {
			t.Fatal("batch", err)
		}
		results <- reply
		if err := s.journalACK(t.Context(), "/v1/traffic/journal-ack", proof); (err == nil) != (i == 0) {
			t.Fatal(reply, err)
		}
	}
	if dials.Load() != 1 {
		t.Fatal("expected one reused socket", dials.Load())
	}
}

func BenchmarkJournalSocket(b *testing.B) {
	body := bytes.Repeat([]byte{1, 2, 0, 254}, 1<<19)
	s := testJournalSocket(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Write(body)
			return
		}
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, `{"ok":true}`)
	}))
	for _, pooled := range []bool{false, true} {
		b.Run("reuse="+strconv.FormatBool(pooled), func(b *testing.B) {
			const path = "/v1/traffic/batch?format=rowbinary-v1"
			const ack = "/v1/traffic/ack"
			proof := map[string]int64{"cursor": 123}
			client := s.journalClient()
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				var res *http.Response
				var err error
				if pooled {
					req, _ := http.NewRequestWithContext(b.Context(), http.MethodGet, "http://agent"+path, nil)
					res, err = client.Do(req)
				} else {
					res, err = agentclient.Open(b.Context(), s.AgentSocket, "GET", path, nil)
				}
				if err != nil {
					b.Fatal(err)
				}
				n, err := io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if err != nil || n != int64(len(body)) {
					b.Fatal(n, err)
				}
				if pooled {
					err = s.journalACK(b.Context(), ack, proof)
				} else {
					var reply struct{ OK bool }
					err = agentclient.Call(b.Context(), s.AgentSocket, "POST", ack, proof, &reply)
					if !reply.OK {
						b.Fatal("no ACK")
					}
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
