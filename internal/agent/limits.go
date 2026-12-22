package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"net/http"
)

type LimitCount struct {
	RuleID  string `json:"rule_id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

func registerLimits(mux *http.ServeMux, m *Manager) {
	mux.HandleFunc("GET /v1/firewall/limits", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		c := m.j.FirewallConfig
		revision := m.j.ConfirmedRevision
		if m.j.Pending != nil && m.j.Pending.FirewallConfig != nil {
			c = m.j.Pending.FirewallConfig
			revision = m.j.Pending.Record.Revision
		}
		rows := []LimitCount{}
		if c == nil {
			jsonResponse(w, 200, map[string]any{"revision": revision, "counters": rows})
			return
		}
		backend, ok := m.backend.(NFT)
		if !ok {
			jsonResponse(w, 503, map[string]string{"error": "nftables counters unavailable"})
			return
		}
		counters, err := backend.namedCounters("gfw")
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": err.Error()})
			return
		}
		for _, rule := range c.Rules {
			if !rule.Enabled || rule.Limits == nil {
				continue
			}
			for _, kind := range []string{"n", "c", "s"} {
				if kind == "n" && rule.Limits.NewPerSecond == 0 || kind == "c" && rule.Limits.Connections == 0 || kind == "s" && rule.Limits.SYNPerSecond == 0 {
					continue
				}
				row := LimitCount{RuleID: rule.ID, Name: rule.Name, Kind: kind}
				for _, family := range []string{"4", "6"} {
					count := counters[policy.LimitCounterName(rule.ID, kind, family)]
					row.Packets += count.Packets
					row.Bytes += count.Bytes
				}
				rows = append(rows, row)
			}
		}
		jsonResponse(w, 200, map[string]any{"revision": revision, "counters": rows})
	})
}
