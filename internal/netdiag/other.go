//go:build !linux

package netdiag

import (
	"context"
	"errors"
	"net/netip"
)

func tables(*Result) error { return errors.New("Требуется Linux-агент") }
func probe(context.Context, *Result, netip.Addr) error {
	return errors.New("Требуется Linux-агент")
}
