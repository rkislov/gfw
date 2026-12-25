package agent

import (
	"context"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/ids"
)

func registerDownload(mux *http.ServeMux, m *Manager) {
	slot := make(chan struct{}, 1)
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
		if jsonRequest(w, r, &d) != nil {
			jsonResponse(w, 400, map[string]string{"error": "неверный запрос"})
			return
		}
		m.mu.Lock()
		c := m.idsConfig()
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		v, e := scanner.ScanDownload(ctx, c, d)
		if e != nil {
			jsonResponse(w, 422, map[string]string{"error": "проверка загрузки не завершена"})
			return
		}
		jsonResponse(w, 200, v)
	})
}
