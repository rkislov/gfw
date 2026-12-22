//go:build !linux

package agent

func driverXDP(string, uint64) *uint64 { return nil }
