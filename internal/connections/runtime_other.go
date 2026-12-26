//go:build !linux

package connections

import (
	"errors"
	"net/netip"

	"github.com/rkislov/gfw/internal/inspection"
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

func HTTPSDestination(inspection.Tuple) (netip.Addr, uint64, error) {
	return netip.Addr{}, 0, errors.New("conntrack доступен на Linux")
}
