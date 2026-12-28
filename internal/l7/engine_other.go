//go:build !linux

package l7

import (
	"errors"

	"github.com/rkislov/gfw/internal/traffic"
)

type Engine struct{}

func Catalog() (CatalogData, error)            { return CatalogData{}, Probe() }
func Probe() error                             { return errors.New("nDPI требует Linux и NFQUEUE") }
func Open(*traffic.Collector) (*Engine, error) { return nil, Probe() }
func (*Engine) Close()                         {}
func (*Engine) Sync(map[uint64]Binding)        {}
func (*Engine) Status() *Status                { return nil }

const AuditQueue = 43150

func StartAudit(*traffic.Collector) (func(), error) {
	return nil, errors.New("аудит пакетов требует Linux")
}
