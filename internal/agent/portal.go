package agent

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/rkislov/gfw/internal/identity"
	"github.com/rkislov/gfw/internal/policy"
)

type PortalClient struct {
	IP     string   `json:"ip"`
	User   string   `json:"user"`
	Groups []string `json:"groups"`
}

func portalBatch(c policy.Config, clients []PortalClient) (string, map[string]string, error) {
	var b strings.Builder
	seen := map[string]bool{}
	users := map[string]string{}
	for _, cl := range clients {
		a, e := netip.ParseAddr(cl.IP)
		if e != nil || !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || a.String() != cl.IP || !identity.Username.MatchString(cl.User) || users[cl.IP] != "" {
			return "", nil, fmt.Errorf("invalid portal client")
		}
		users[cl.IP] = cl.User
	}
	clear(users)
	for _, r := range c.Rules {
		if !r.Enabled || r.AccessGroup == "" {
			continue
		}
		set := policy.AccessSet(r)
		if seen[set] {
			continue
		}
		seen[set] = true
		fmt.Fprintf(&b, "flush set inet gfw %s\n", set)
		for _, cl := range clients {
			if netip.MustParseAddr(cl.IP).Is4() != (r.Family == "ipv4") || !slices.Contains(cl.Groups, r.AccessGroup) {
				continue
			}
			fmt.Fprintf(&b, "add element inet gfw %s { %s timeout 45s }\n", set, cl.IP)
			users[cl.IP] = cl.User
		}
	}
	return b.String(), users, nil
}
func registerPortal(mux *http.ServeMux, m *Manager) {
	if m == nil {
		return
	}
	mux.HandleFunc("POST /v1/portal", func(w http.ResponseWriter, r *http.Request) {
		var clients []PortalClient
		if jsonRequestLimit(w, r, &clients, 1<<20) != nil || len(clients) > 256 {
			http.Error(w, "invalid clients", 400)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		n, ok := m.backend.(NFT)
		if !ok || m.stopping || m.j.Pending != nil || m.j.FirewallConfig == nil {
			http.Error(w, "inactive", 409)
			return
		}
		batch, users, err := portalBatch(*m.j.FirewallConfig, clients)
		if err != nil {
			http.Error(w, "invalid clients", 400)
			return
		}
		if batch != "" {
			if _, err = n.run(batch, "-f", "-"); err != nil {
				http.Error(w, "nft", 503)
				return
			}
		}
		if m.auditSocket != "" {
			if m.auditCall("POST", "users", users, nil) != nil {
				http.Error(w, "collector unavailable", 503)
				return
			}
		} else if m.traffic != nil {
			m.traffic.SetPortalUsers(users)
		}
		jsonResponse(w, 200, users)
	})
}
