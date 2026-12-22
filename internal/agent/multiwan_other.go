//go:build !linux

package agent

import "github.com/rkislov/gfw/internal/netconfig"

type wanRuntime struct{}

func (*Manager) maintainMultiWAN() error { return nil }

func (*Manager) activateWAN(netconfig.Config, netconfig.Config) error { return nil }

func preflightWAN() error { return nil }
