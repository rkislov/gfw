//go:build linux

package xdpguard

import "testing"

func TestProgramDropTargets(t *testing.T) {
	for _, match := range []string{"source", "destination", "both"} {
		for _, cfg := range []struct{ manual, feed, except bool }{
			{true, false, false},
			{false, true, false},
			{false, true, true},
			{true, true, false},
			{true, true, true},
		} {
			ins := program(match, cfg.manual, cfg.feed, cfg.except, 1, 2, 3, 4)
			for label, enabled := range map[string]bool{"manual_drop": cfg.manual, "feed_drop": cfg.feed} {
				var defined, referenced bool
				for _, op := range ins {
					defined = defined || op.Symbol() == label
					referenced = referenced || op.Reference() == label
				}
				if defined != enabled || referenced != enabled {
					t.Errorf("%s %+v: %s defined=%t referenced=%t, want both %t", match, cfg, label, defined, referenced, enabled)
				}
			}
		}
	}
}
