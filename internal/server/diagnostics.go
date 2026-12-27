package server

import (
	"github.com/rkislov/gfw/internal/policy"
	"net/http"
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
	result.Notes = append(result.Notes, "Проверен текущий черновик для нового соединения. Входной адрес назначения указан до DNAT; выходной интерфейс выбран после маршрутизации. XDP, IPS и ответный трафик проверяются отдельно на узле.")
	if safety == nil {
		result.Notes = append(result.Notes, "Linux-агент отключён: параметры защиты LAN неизвестны.")
	}
	respond(w, 200, result)
}
