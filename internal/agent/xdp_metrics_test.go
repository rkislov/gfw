package agent

import (
	"context"
	"testing"
	"time"
)

func TestXDPBriefContention(t *testing.T) {
	m := &Manager{xdp: &testSourceXDP{}}
	m.mu.Lock()
	go func() { time.Sleep(25 * time.Millisecond); m.mu.Unlock() }()
	sample := m.xdpMetrics(t.Context())
	if sample == nil || sample.Busy || sample.Error != "" {
		t.Fatal(sample)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if sample = m.xdpMetrics(ctx); sample == nil || !sample.Busy || sample.Error == "" || len(sample.Ports) > 0 {
		t.Fatal(sample)
	}
}
