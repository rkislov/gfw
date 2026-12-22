package agent

import (
	"context"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/netdiag"
)

func registerDiagnostics(mux *http.ServeMux, m *Manager) {
	if m == nil {
		return
	}
	slots := make(chan struct{}, 2)
	mux.HandleFunc("POST /v1/diagnostics/run", func(w http.ResponseWriter, r *http.Request) {
		var in netdiag.Request
		if jsonRequestLimit(w, r, &in, 2048) != nil || in.Validate() != nil {
			jsonResponse(w, 422, map[string]string{"error": "Проверьте параметры диагностики"})
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			jsonResponse(w, 429, map[string]string{"error": "Две проверки уже выполняются. Повторите позже"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 38*time.Second)
		defer cancel()
		out, err := netdiag.Run(ctx, in)
		if err != nil {
			jsonResponse(w, 422, map[string]string{"error": err.Error()})
			return
		}
		if in.Tool == "report" || in.Tool == "vpn" {
			summarizeVPN(&out, m.WireGuardState(), m.OpenVPNState(), m.IPsecState())
		}
		jsonResponse(w, 200, out)
	})
}

// Only emit selected counters. Runtime objects contain key material, logs,
// remote endpoints and user identities and must never be serialized here.
func summarizeVPN(out *netdiag.Result, wg WireGuardState, ov OpenVPNState, ip IPsecState) {
	add := func(v netdiag.VPN) {
		if out.Request.Tool == "report" {
			v.Name = ""
		}
		out.VPN = append(out.VPN, v)
	}
	for _, s := range []struct {
		name    string
		enabled bool
		problem string
	}{
		{"WireGuard", wg.Enabled, wg.RuntimeError}, {"OpenVPN", ov.Enabled, ov.RuntimeError}, {"IPsec", ip.Enabled, ip.RuntimeError},
	} {
		if !s.enabled {
			out.Warnings = append(out.Warnings, s.name+" недоступен в агенте")
		} else if s.problem != "" {
			out.Warnings = append(out.Warnings, s.name+" сообщает об ошибке. Проверьте раздел VPN")
		}
	}
	for _, t := range wg.Runtime {
		v := netdiag.VPN{Protocol: "WireGuard", Interface: t.Name, Name: t.Name, State: "down", Peers: len(t.Peers)}
		if t.Up {
			v.State = "up"
		}
		for _, p := range t.Peers {
			v.RX += uint64(max(p.RXBytes, 0))
			v.TX += uint64(max(p.TXBytes, 0))
			ts, err := time.Parse(time.RFC3339, p.LastHandshake)
			if err != nil {
				continue
			}
			if age := out.Time.Sub(ts); age >= 0 && age <= 3*time.Minute {
				v.Sessions++
			}
			if p.LastHandshake > v.Handshake {
				v.Handshake = p.LastHandshake
			}
		}
		add(v)
	}
	for _, i := range ov.Active.Instances {
		if !i.Enabled {
			continue
		}
		v := netdiag.VPN{Protocol: "OpenVPN", Name: i.Name, Interface: i.Interface, State: "unknown"}
		for _, t := range ov.Runtime {
			if i.ID != t.ID {
				continue
			}
			switch {
			case t.Blocked != "":
				v.State = "blocked"
			case !t.Running:
				v.State = "down"
			case !t.Ready:
				v.State = "waiting"
			case t.SessionsError:
				v.State = "unknown"
			default:
				v.State = "ready"
			}
			v.Sessions = len(t.Sessions)
			for _, p := range t.Sessions {
				v.RX += p.RXBytes
				v.TX += p.TXBytes
			}
			break
		}
		add(v)
	}
	for _, i := range ip.Active.Tunnels {
		if !i.Enabled {
			continue
		}
		v := netdiag.VPN{Protocol: "IPsec", Name: i.Name, Interface: i.Interface, State: "unknown"}
		for _, t := range ip.Runtime {
			if i.ID != t.ID {
				continue
			}
			switch {
			case t.Blocked != "":
				v.State = "blocked"
			case !t.Loaded:
				v.State = "down"
			case t.Established:
				v.State = "established"
			case ip.RuntimeError == "":
				v.State = "waiting"
			}
			v.Sessions = len(t.Sessions)
			break
		}
		add(v)
	}
}
