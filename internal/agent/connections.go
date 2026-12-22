package agent

import (
	"encoding/hex"
	"github.com/rkislov/gfw/internal/connections"
	"net/http"
)

func registerConnections(mux *http.ServeMux, m *Manager) {
	mux.HandleFunc("POST /v1/connections/list", func(w http.ResponseWriter, r *http.Request) {
		var filter connections.Filter
		if jsonRequest(w, r, &filter) != nil || filter.Validate() != nil {
			jsonResponse(w, 400, map[string]string{"error": "invalid connection filter"})
			return
		}
		state := m.State()
		if !state.Enabled {
			jsonResponse(w, 503, map[string]string{"error": "firewall management disabled"})
			return
		}
		result, err := connections.List(filter, state.Safety)
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, 200, result)
	})
	mux.HandleFunc("POST /v1/connections/delete", func(w http.ResponseWriter, r *http.Request) {
		var selection connections.Selection
		if jsonRequest(w, r, &selection) != nil || len(selection.IDs) == 0 || len(selection.IDs) > 1000 {
			jsonResponse(w, 400, map[string]string{"error": "select 1..1000 connections"})
			return
		}
		for _, id := range selection.IDs {
			raw, err := hex.DecodeString(id)
			if err != nil || len(raw) != 32 {
				jsonResponse(w, 400, map[string]string{"error": "invalid connection ID"})
				return
			}
		}
		// Serialize with apply/rollback so protection settings cannot change mid-action.
		m.mu.Lock()
		defer m.mu.Unlock()
		result, err := connections.Delete(selection, m.safety)
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, 200, result)
	})
}
