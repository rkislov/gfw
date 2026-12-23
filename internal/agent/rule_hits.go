package agent

import (
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/policy"
)

// Encode uint64 as decimal strings to preserve large counters in the browser.
type RuleHit struct {
	Packets uint64 `json:"packets,string"`
	Bytes   uint64 `json:"bytes,string"`
}

type RuleHits struct {
	Revision  int64              `json:"revision"`
	SampledAt time.Time          `json:"sampled_at"`
	Counters  map[string]RuleHit `json:"counters"`
}

func collectRuleHits(c *policy.Config, counts map[string]namedCounter) map[string]RuleHit {
	hits := make(map[string]RuleHit)
	if c != nil {
		for _, rule := range c.Rules {
			// A missing object (e.g. pre-dev.24 ruleset) is unknown, never zero.
			if count, ok := counts[policy.RuleCounterName(rule.ID)]; ok && rule.Enabled {
				hits[rule.ID] = RuleHit{Packets: count.Packets, Bytes: count.Bytes}
			}
		}
	}
	return hits
}

func (m *Manager) ruleHits(w http.ResponseWriter, r *http.Request) {
	if m == nil {
		jsonResponse(w, 503, map[string]string{"error": "Управление правилами отключено."})
		return
	}
	// Don't hold the transaction lock while waiting for nft: rollback takes priority.
	m.mu.Lock()
	c, rev := m.j.FirewallConfig, m.j.ConfirmedRevision
	pending := m.j.Pending != nil
	backend, ok := m.backend.(NFT)
	m.mu.Unlock()
	if pending {
		jsonResponse(w, 409, map[string]string{"error": "Дождитесь подтверждения или отката изменений."})
		return
	}
	var counts map[string]namedCounter
	if c != nil {
		if !ok {
			jsonResponse(w, 503, map[string]string{"error": "Счётчики nftables недоступны."})
			return
		}
		var err error
		counts, err = backend.namedCounters("gfw")
		if err != nil {
			jsonResponse(w, 503, map[string]string{"error": "Не удалось прочитать счётчики nftables."})
			return
		}
	}
	m.mu.Lock()
	changed := m.j.Pending != nil || c != m.j.FirewallConfig || rev != m.j.ConfirmedRevision
	m.mu.Unlock()
	if changed {
		jsonResponse(w, 409, map[string]string{"error": "Политика изменилась. Обновите статистику."})
		return
	}
	jsonResponse(w, 200, RuleHits{Revision: rev, SampledAt: m.now().UTC(), Counters: collectRuleHits(c, counts)})
}
