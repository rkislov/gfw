//go:build !linux

package dataplane

import (
	"context"
	"errors"
)

func View() Inventory                               { return Inspect() }
func Control(context.Context, string, string) error { return errors.New("нужен Linux") }
