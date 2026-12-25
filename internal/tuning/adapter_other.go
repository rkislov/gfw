//go:build !linux

package tuning

import "errors"

var unsupported = errors.New("нужен Linux")

func inventory(Request, Guard) ([]Adapter, error) { return nil, unsupported }
func readKnob(string, string) (string, error)     { return "", unsupported }
func writeKnob(string, string, string) error      { return unsupported }
func sameLink(*Trial) bool                        { return false }
func bootID() string                              { return "" }
