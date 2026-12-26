package proxy

type Request struct {
	Revision string `json:"revision"`
	Config   Config `json:"config"`
}
type State struct {
	Health   []Health `json:"health,omitempty"`
	Stats    *Stats   `json:"stats,omitempty"`
	Revision string   `json:"revision"`
	Config   Config   `json:"config"`
	Running  bool     `json:"running"`
	Deadline int64    `json:"deadline"`
	Message  string   `json:"message"`
}

func ValidAction(s string) bool {
	switch s {
	case "state", "check", "apply", "confirm", "rollback":
		return true
	}
	return false
}

type Access struct {
	At      int64  `json:"at"`
	Client  string `json:"client"`
	Service string `json:"service"`
	Status  int    `json:"status"`
	Bytes   int64  `json:"bytes"`
}
type Stats struct {
	Requests uint64   `json:"requests"`
	Bytes    uint64   `json:"bytes"`
	Failures uint64   `json:"failures"`
	Recent   []Access `json:"recent"`
}

type Health struct {
	Pool   string `json:"pool"`
	Server string `json:"server"`
	Status string `json:"status"`
	Active string `json:"active"`
	Total  string `json:"total"`
	Check  string `json:"check"`
}
