//go:build !linux

package traffic

import "context"

func (c *Collector) startSources(_ context.Context) {}

type socketHandoff struct{}

func (*Collector) CanReload() bool { return false }

func (*Collector) restoreHandoff() {}
