//go:build !linux

package connections

import (
	"errors"
	"github.com/rkislov/gfw/internal/policy"
)

func List(Filter, policy.Safety) (Snapshot, error) {
	return Snapshot{}, errors.New("conntrack доступен на Linux")
}
func Delete(Selection, policy.Safety) (Result, error) {
	return Result{}, errors.New("conntrack доступен на Linux")
}

func DeleteLabel(uint64, policy.Safety) (Result, error) {
	return Result{}, errors.New("conntrack доступен на Linux")
}
