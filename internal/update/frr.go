package update

import (
	"context"
	"errors"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
)

func removeFRR(pm packageManager) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var s struct {
		Enabled   bool
		Pending   *struct{}
		Confirmed *struct{ FRR *struct{ Enabled bool } }
	}
	if err := agentclient.Call(ctx, "/run/gfw-agent/agent.sock", "GET", "/v1/network", nil, &s); err != nil {
		return "", err
	}
	if !s.Enabled || s.Pending != nil || s.Confirmed == nil || s.Confirmed.FRR != nil && s.Confirmed.FRR.Enabled {
		return "", errors.New("отключите FRR и подтвердите сетевые изменения до удаления плагина")
	}
	return pm.remove("frr")
}
