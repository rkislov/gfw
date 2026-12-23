//go:build !linux

package netconfig

import (
	"context"
	"errors"
)

func (Linux) prepareQoS(Config, Config) error       { return nil }
func (Linux) applyQoS(*QoSConfig, *QoSConfig) error { return nil }
func (Linux) verifyQoS(Config) error                { return nil }

func QueueStats(context.Context, *QoSConfig) ([]QueueSample, error) {
	return nil, errors.New("QoS требует Linux")
}
