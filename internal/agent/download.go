package agent

import (
	"context"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/inspection"
)

func registerDownload(mux *http.ServeMux, m *Manager) {
	mux.HandleFunc("POST /v1/firewall/https", func(w http.ResponseWriter, r *http.Request) {
		var t inspection.Tuple
		if m == nil || jsonRequest(w, r, &t) != nil {
			jsonResponse(w, 400, map[string]string{"error": "неверный запрос HTTPS"})
			return
		}
		target, err := m.httpsTarget(t)
		if err != nil {
			jsonResponse(w, 403, map[string]string{"error": "нет активного перенаправления HTTPS"})
			return
		}
		jsonResponse(w, 200, target)
	})
	// One active PCAP and up to 15 queued requests. Limit memory before
	// decoding the (up to 8 MiB) bodies. Pick the current rules at dispatch.
	slot := make(chan struct{}, 16)
	active := make(chan struct{}, 1)
	mux.HandleFunc("POST /v1/ids/download", func(w http.ResponseWriter, r *http.Request) {
		if m == nil {
			jsonResponse(w, 503, map[string]string{"error": "нет агента"})
			return
		}
		scanner, ok := m.ids.(ids.DownloadScanner)
		if !ok {
			jsonResponse(w, 503, map[string]string{"error": "Suricata недоступна"})
			return
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			jsonResponse(w, 503, map[string]string{"error": "сканер занят"})
			return
		}
		var d ids.Download
		if jsonRequestLimit(w, r, &d, (ids.MaxDownload*4/3)+(64<<10)) != nil {
			jsonResponse(w, 400, map[string]string{"error": "неверный запрос"})
			return
		}
		queued := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		case <-ctx.Done():
			jsonResponse(w, 503, map[string]string{"error": "истекло время ожидания сканера"})
			return
		}
		wait := time.Since(queued)
		m.mu.Lock()
		c := m.idsConfig()
		m.mu.Unlock()
		v, e := scanner.ScanDownload(ctx, c, d)
		if e != nil {
			jsonResponse(w, 422, map[string]string{"error": "проверка загрузки не завершена"})
			return
		}
		v.WaitMS = wait.Milliseconds()
		jsonResponse(w, 200, v)
	})
}
