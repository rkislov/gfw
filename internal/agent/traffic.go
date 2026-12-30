package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"

	"github.com/rkislov/gfw/internal/traffic"
)

func (m *Manager) SetTraffic(c *traffic.Collector) { m.traffic = c }

func registerTraffic(mux *http.ServeMux, m *Manager) {
	if m != nil && m.auditSocket != "" {
		registerAuditProxy(mux, m.auditSocket)
		return
	}
	if m == nil || m.traffic == nil {
		return
	}
	mux.HandleFunc("PUT /v1/traffic/queue", func(w http.ResponseWriter, r *http.Request) {
		var in traffic.QueueConfig
		if jsonRequest(w, r, &in) != nil {
			jsonResponse(w, 400, map[string]string{"error": "Некорректный лимит очереди"})
			return
		}
		if err := m.traffic.SetQueueConfig(r.Context(), in); err != nil {
			if err == traffic.ErrQueueLimit {
				jsonResponse(w, 422, map[string]string{"error": err.Error()})
				return
			}
			jsonResponse(w, 503, map[string]string{"error": "Очередь агента недоступна"})
			return
		}
		jsonResponse(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /v1/traffic/segments", func(w http.ResponseWriter, r *http.Request) {
		before, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		if err != nil || before < 0 {
			jsonResponse(w, 400, map[string]string{"error": "invalid segment"})
			return
		}
		list, err := m.traffic.AuditSegments(r.Context(), before)
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": "audit history unavailable"})
			return
		}
		jsonResponse(w, 200, list)
	})
	mux.HandleFunc("GET /v1/traffic/status", func(w http.ResponseWriter, r *http.Request) {
		s, err := m.traffic.Status(r.Context())
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": "traffic spool unavailable"})
			return
		}
		if s.Audit.Reloadable {
			m.mu.Lock()
			s.Audit.Reloadable = !m.auditReloading && m.dpi == nil && os.Getenv("GFW_VPP_AUDIT") != "1" && m.traffic.CanReload()
			m.mu.Unlock()
		}
		if nft, ok := m.backend.(NFT); ok {
			if counts, err := nft.namedCounters("gfw"); err == nil {
				s.RateLimited = trafficRateLimited(counts)
				before, b := counts["gfw_audit_forward"]
				after, a := counts["gfw_audit_reinjected"]
				if a && b {
					s.Audit.Hooks = &traffic.HookCounts{Before: before.Packets, After: after.Packets}
				}
			}
		}
		if r.URL.Query().Get("history") == "1" {
			s.History = m.traffic.History()
		}
		jsonResponse(w, 200, s)
	})
	mux.HandleFunc("GET /v1/traffic/batch", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("format") == "rowbinary-v1" {
			b, err := m.traffic.ExportBulk(r.Context())
			if err != nil {
				jsonResponse(w, 503, map[string]string{"error": "traffic spool unavailable"})
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(b.Body)))
			w.Header().Set("X-GFW-Replay", strconv.FormatBool(b.Replay))
			w.Header().Set("X-GFW-Protected", strconv.FormatBool(b.Protected))
			w.Header().Set("X-GFW-Count", strconv.Itoa(b.Count))
			w.Header().Set("X-GFW-Cursor", strconv.FormatInt(b.Cursor, 10))
			w.Header().Set("X-GFW-Last", b.LastID)
			w.Write(b.Body)
			return
		}
		b, err := m.traffic.Peek(r.Context())
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": "traffic spool unavailable"})
			return
		}
		jsonResponse(w, 200, b)
	})
	mux.HandleFunc("POST /v1/traffic/ack", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Cursor int64 `json:"cursor"`
		}
		if jsonRequest(w, r, &in) != nil || in.Cursor < 1 {
			jsonResponse(w, 400, map[string]string{"error": "invalid traffic cursor"})
			return
		}
		if err := m.traffic.Ack(r.Context(), in.Cursor); err != nil {
			jsonResponse(w, 503, map[string]string{"error": "traffic spool unavailable"})
			return
		}
		jsonResponse(w, 200, map[string]bool{"ok": true})
	})
}

type namedCounter struct {
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

func (n NFT) namedCounters(table string) (map[string]namedCounter, error) {
	raw, err := n.run("", "-j", "list", "counters", "inet", table)
	if err != nil {
		return nil, err
	}
	var data struct {
		NFTables []struct {
			Counter *namedCounter `json:"counter"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	counts := make(map[string]namedCounter, len(data.NFTables))
	for _, entry := range data.NFTables {
		if entry.Counter != nil {
			counts[entry.Counter.Name] = *entry.Counter
		}
	}
	return counts, nil
}

func trafficRateLimited(counts map[string]namedCounter) *uint64 {
	seen, seenOK := counts[traffic.SeenCounter]
	logged, loggedOK := counts[traffic.LoggedCounter]
	if !seenOK || !loggedOK {
		return nil
	}
	limited := max(seen.Packets, logged.Packets) - logged.Packets
	return &limited
}
