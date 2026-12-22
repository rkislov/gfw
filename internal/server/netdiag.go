package server

import (
	"context"
	"net/http"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/netdiag"
)

func (s *Server) networkDiagnostic(w http.ResponseWriter, r *http.Request) {
	var in netdiag.Request
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if decode(w, r, &in) != nil {
		fail(w, 400, "Некорректный запрос диагностики")
		return
	}
	if err := in.Validate(); err != nil {
		fail(w, 422, err.Error())
		return
	}
	if s.AgentSocket == "" {
		fail(w, 503, "Linux-агент не подключён")
		return
	}
	if in.Tool == "ping" || in.Tool == "traceroute" || in.Tool == "dns" || in.Tool == "report" {
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "diagnostics."+in.Tool, 0); err != nil {
			s.internal(w, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var out netdiag.Result
	if err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/diagnostics/run", in, &out); err != nil {
		s.agentError(w, err)
		return
	}
	out.Version = version
	if in.Tool == "report" {
		w.Header().Set("Content-Disposition", `attachment; filename="gfw-diagnostics.json"`)
	}
	respond(w, 200, out)
}
