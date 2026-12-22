//go:build !linux

package netconfig

func (Linux) prepareQoS(Config, Config) error       { return nil }
func (Linux) applyQoS(*QoSConfig, *QoSConfig) error { return nil }
func (Linux) verifyQoS(Config) error                { return nil }
