package server

import (
	"github.com/rkislov/gfw/internal/dataplane"
	"net/http"
	"net/url"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/tuning"
)

func (s *Server) sysctlRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/sysctl/dataplane", func(w http.ResponseWriter, r *http.Request) {
		if s.AgentSocket == "" {
			fail(w, 503, "нужен Linux-агент")
			return
		}
		var v dataplane.Inventory
		if err := agentclient.Call(r.Context(), s.AgentSocket, "GET", "/v1/sysctl/dataplane", nil, &v); err != nil {
			s.agentError(w, err)
			return
		}
		v.CPU.CheckPanel()
		respond(w, 200, v)
	})
	api.HandleFunc("POST /api/v1/sysctl/dataplane/{action}", func(w http.ResponseWriter, r *http.Request) {
		u := requestIdentity(r)
		if u.Role != "admin" {
			fail(w, 403, "нужна роль администратора")
			return
		}
		action := r.PathValue("action")
		if action == "preview" {
			var c dataplane.Config
			if decode(w, r, &c) != nil {
				fail(w, 400, "проверьте формат профиля")
				return
			}
			p, e := dataplane.Compile(c)
			if e != nil {
				fail(w, 422, e.Error())
				return
			}
			respond(w, 200, p)
			return
		}
		var req dataplane.Request
		if (action != "start" && action != "stop" && action != "confirm") || decode(w, r, &req) != nil {
			fail(w, 400, "неверный запрос")
			return
		}
		if s.AgentSocket == "" {
			fail(w, 503, "нужен Linux-агент")
			return
		}
		if e := s.Store.LogAuditActor(r.Context(), u.Name, "dataplane."+action+".request", 0); e != nil {
			s.internal(w, e)
			return
		}
		if e := agentclient.Call(r.Context(), s.AgentSocket, "POST", "/v1/sysctl/dataplane/"+action, req, &struct{}{}); e != nil {
			s.agentError(w, e)
			return
		}
		respond(w, 200, struct{}{})
	})
	api.HandleFunc("GET /api/v1/sysctl/cpu", func(w http.ResponseWriter, r *http.Request) {
		if s.AgentSocket == "" {
			fail(w, 503, "нужен Linux-агент")
			return
		}
		var a tuning.CPUAllocation
		if err := agentclient.Call(r.Context(), s.AgentSocket, "GET", "/v1/sysctl/cpu", nil, &a); err != nil {
			s.agentError(w, err)
			return
		}
		a.CheckPanel()
		respond(w, 200, a)
	})
	api.HandleFunc("GET /api/v1/sysctl/hardware", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, tuning.Hardware()) })
	api.HandleFunc("POST /api/v1/sysctl/benchmark", func(w http.ResponseWriter, r *http.Request) {
		if e := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "sysctl.benchmark", 0); e != nil {
			s.internal(w, e)
			return
		}
		a, e := tuning.Benchmark(r.Context())
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		respond(w, 200, a)
	})
	api.HandleFunc("POST /api/v1/sysctl/adapters/{action}", s.adapterAction)
	api.HandleFunc("GET /api/v1/sysctl", s.sysctl)
	api.HandleFunc("POST /api/v1/sysctl/{action}", s.sysctl)
}

func (s *Server) sysctl(w http.ResponseWriter, r *http.Request) {
	if s.AgentSocket == "" {
		fail(w, 503, "нужен Linux-агент")
		return
	}
	path := "/v1/sysctl"
	var body any
	if r.Method == "POST" {
		action := r.PathValue("action")
		var in struct {
			Profile string `json:"profile"`
			Token   string `json:"token"`
		}
		if action != "apply" && action != "restore" || decode(w, r, &in) != nil {
			fail(w, 400, "некорректная операция sysctl")
			return
		}
		if err := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "sysctl."+action+".request", 0); err != nil {
			s.internal(w, err)
			return
		}
		path += "/" + action
		body = in
	} else if v := r.URL.Query().Get("profile"); v != "" {
		path += "?profile=" + url.QueryEscape(v)
	}
	var plan tuning.Plan
	if err := agentclient.Call(r.Context(), s.AgentSocket, r.Method, path, body, &plan); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, plan)
}

func (s *Server) adapterAction(w http.ResponseWriter, r *http.Request) {
	var in tuning.Request
	a := r.PathValue("action")
	if (a != "plan" && a != "apply" && a != "confirm" && a != "restore") || decode(w, r, &in) != nil {
		fail(w, 400, "некорректная операция")
		return
	}
	if s.AgentSocket == "" {
		fail(w, 503, "нужен Linux-агент")
		return
	}
	if a != "plan" {
		if e := s.Store.LogAuditActor(r.Context(), requestIdentity(r).Name, "sysctl.adapter."+a+".request", 0); e != nil {
			s.internal(w, e)
			return
		}
	}
	var v []tuning.Adapter
	if err := agentclient.Call(r.Context(), s.AgentSocket, "POST", "/v1/sysctl/adapters/"+a, in, &v); err != nil {
		s.agentError(w, err)
		return
	}
	respond(w, 200, v)
}
