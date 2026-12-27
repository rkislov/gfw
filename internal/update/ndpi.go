package update

import (
	"context"
	"errors"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/l7"
)

type ndpiUse struct {
	Enabled  bool       `json:"enabled"`
	Required *bool      `json:"l7_required"`
	Pending  *struct{}  `json:"pending"`
	Running  *l7.Status `json:"l7"`
}

func (s ndpiUse) check() error {
	if !s.Enabled || s.Required == nil {
		return errors.New("Не удалось проверить использование nDPI агентом")
	}
	if *s.Required || s.Pending != nil || s.Running != nil && s.Running.Running {
		return errors.New("Отключите L7 в правилах МСЭ и подтвердите политику до удаления nDPI")
	}
	return nil
}
func removeNDPI(pm packageManager) (string, error) {
	unlock, err := l7.LockPackage(true)
	if err != nil {
		return "", err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var s ndpiUse
	if err := agentclient.Call(ctx, "/run/gfw-agent/agent.sock", "GET", "/v1/firewall", nil, &s); err != nil {
		return "", err
	}
	if err := s.check(); err != nil {
		return "", err
	}
	return pm.remove("ndpi")
}
