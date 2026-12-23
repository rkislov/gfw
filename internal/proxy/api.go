package proxy

type Request struct {
	Revision string `json:"revision"`
	Config   Config `json:"config"`
}
type State struct {
	Revision string `json:"revision"`
	Config   Config `json:"config"`
	Running  bool   `json:"running"`
	Deadline int64  `json:"deadline"`
	Message  string `json:"message"`
}

func ValidAction(s string) bool {
	switch s {
	case "state", "check", "apply", "confirm", "rollback":
		return true
	}
	return false
}
