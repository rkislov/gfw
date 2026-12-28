package update

import (
	"context"
	"errors"
	"time"

	"github.com/rkislov/gfw/internal/agentclient"
	"github.com/rkislov/gfw/internal/netconfig"
)

func removeSDWAN(pm packageManager) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var s sdwanUse
	if err := agentclient.Call(ctx, "/run/gfw-agent/agent.sock", "GET", "/v1/network", nil, &s); err != nil {
		return "", err
	}
	if err := s.check(); err != nil {
		return "", err
	}
	return pm.remove("sd-wan")
}

type sdwanUse struct {
	Enabled   bool
	Pending   *struct{}
	Confirmed *netconfig.Config
}

func (s sdwanUse) check() error {
	if !s.Enabled || s.Pending != nil || s.Confirmed == nil || s.Confirmed.MultiWAN.UsesSDWAN() {
		return errors.New("отключите SD-WAN в группах шлюзов и подтвердите изменения до удаления плагина")
	}
	return nil
}
