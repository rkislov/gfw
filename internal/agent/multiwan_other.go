//go:build !linux

package agent

type wanRuntime struct{}

func (*Manager) maintainMultiWAN() error { return nil }
