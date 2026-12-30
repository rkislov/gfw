//go:build !linux

package traffic

import "os"

func diskAvailable(string) (uint64, error)        { return 0, os.ErrInvalid }
func reserveSegment(f *os.File, size int64) error { return nil }
