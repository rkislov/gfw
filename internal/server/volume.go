package server

import (
	"context"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
)

type volumeRow struct {
	Kind string `json:"kind"`
	User string `json:"user"`
	RX   uint64 `json:"rx,string"`
	TX   uint64 `json:"tx,string"`
}

func (s *Server) vpnVolume(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	var wg agent.WireGuardState
	var ov agent.OpenVPNState
	rows := []volumeRow{}
	missing := []string{}
	if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/openvpn", nil, &ov) != nil || ov.RuntimeError != "" {
		missing = append(missing, "OpenVPN")
	} else {
		for _, t := range ov.Runtime {
			if t.SessionsError {
				missing = append(missing, "OpenVPN "+t.ID)
				continue
			}
			for _, p := range t.Sessions {
				rows = append(rows, volumeRow{"OpenVPN", p.User(), p.RXBytes, p.TXBytes})
			}
		}
	}
	if s.AgentSocket == "" || agentclient.Call(ctx, s.AgentSocket, "GET", "/v1/wireguard", nil, &wg) != nil || wg.RuntimeError != "" {
		missing = append(missing, "WireGuard")
	} else {
		owners := map[string][]string{}
		if s.identity != nil {
			users, err := s.identity.List(ctx)
			if err == nil {
				for _, u := range users {
					for _, g := range u.Grants {
						owners[g] = append(owners[g], u.Name)
					}
				}
			}
		}
		for _, t := range wg.Runtime {
			if !t.Up {
				continue
			}
			for _, p := range t.Peers {
				if p.RXBytes < 0 || p.TXBytes < 0 {
					continue
				}
				name := "Пир " + t.Name + " / " + p.Name
				for _, tun := range wg.Confirmed.Tunnels {
					if tun.Name == t.Name && wg.Pending == nil && p.ID != "" {
						if names := owners["wireguard:"+tun.ID+":"+p.ID]; len(names) == 1 {
							name = names[0]
						}
					}
				}
				rows = append(rows, volumeRow{"WireGuard", name, uint64(p.RXBytes), uint64(p.TXBytes)})
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"rows": rows, "missing": missing})
}
