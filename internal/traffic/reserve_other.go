//go:build !linux

package traffic

import "os"

func reserveSegment(f *os.File, size int64) error { return nil }
