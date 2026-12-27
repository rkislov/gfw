package server

import (
	"context"
	"github.com/rkislov/gfw/internal/agent"
	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/policy"
	"net/http"
	"time"
)

func (s *Server) diagnosePolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Config   policy.Config   `json:"config"`
		Review   bool            `json:"review"`
		Scenario policy.Scenario `json:"scenario"`
		Packet   policy.Probe    `json:"packet"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, 400, "некорректный запрос диагностики")
		return
	}
	if in.Review {
		c := policy.Canonical(in.Config)
		if err := policy.Validate(c); err != nil {
			fail(w, 422, err.Error())
			return
		}
		respond(w, 200, policy.Analyze(c))
		return
	}
	state, err := s.agentState(r)
	if err != nil {
		s.agentError(w, err)
		return
	}
	var safety *policy.Safety
	if state.Enabled {
		safety = &state.Safety
	}
	result, err := policy.DiagnoseWith(in.Config, safety, in.Packet, in.Scenario)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	var live agent.PathContext
	if s.AgentSocket != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := agentclient.Call(ctx, s.AgentSocket, "POST", "/v1/packet-path", agent.PathProbe{Packet: in.Packet, Tag: result.Tag}, &live); err != nil {
			live = agent.PathContext{}
		}
	}
	if in.Packet.Direction != "output" {
		x := policy.Stage{Name: "XDP", State: "model", Detail: live.XDP}
		if x.Detail == "" {
			x.Detail = "Активный профиль недоступен"
			x.State = "unknown"
		}
		if live.Drop {
			x.State = "drop"
			result.Path = nil
			result.Steps = nil
			result.FilterStep = 0
			result.Tag = 0
			result.Action = "drop"
			result.RuleID = "@xdp"
			result.Reason = x.Detail
		}
		result.Path = append([]policy.Stage{x}, result.Path...)
	}
	if in.Packet.Direction != "input" && result.Action == "accept" {
		if live.Queue == "" {
			live.Queue = "Данные узла недоступны"
		}
		result.Path = append(result.Path, policy.Stage{Name: "QoS", Detail: live.Queue, State: "model"})
	}
	result.Notes = append(result.Notes, "Модель нового соединения по черновику. XDP и классы QoS взяты из подтверждённых настроек узла, выходной интерфейс задан вручную. Реальные вердикты инспекции и обратный путь проверяйте в журнале.")
	if safety == nil {
		result.Notes = append(result.Notes, "Linux-агент отключён: параметры защиты LAN неизвестны.")
	}
	respond(w, 200, result)
}
