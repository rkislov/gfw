package server

import (
	"github.com/rkislov/gfw/internal/policy"
	"net/http"
)

func (s *Server) diagnosePolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Config policy.Config `json:"config"`
		Packet policy.Probe  `json:"packet"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, 400, "некорректный запрос диагностики")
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
	result, err := policy.Diagnose(in.Config, safety, in.Packet)
	if err != nil {
		fail(w, 422, err.Error())
		return
	}
	result.Steps = append(result.Steps, "Проверен текущий черновик для нового соединения. Входной адрес назначения указан до DNAT; выходной интерфейс выбран после маршрутизации. XDP, IPS и ответный трафик проверяются отдельно на узле.")
	if safety == nil {
		result.Steps = append(result.Steps, "Linux-агент отключён: параметры защиты LAN неизвестны.")
	}
	respond(w, 200, result)
}
