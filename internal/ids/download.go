package ids

import (
	"context"
	"net/netip"
)

const MaxDownload = 1 << 20

type Download struct {
	Client     netip.Addr `json:"client"`
	Server     netip.Addr `json:"server"`
	Host       string     `json:"host"`
	Data       []byte     `json:"data"`
	Signatures bool       `json:"signatures"`
	IOC        bool       `json:"ioc"`
}
type Verdict struct {
	Reused    bool    `json:"reused"`
	ScanMS    int64   `json:"scan_ms"`
	WaitMS    int64   `json:"wait_ms"`
	Signature bool    `json:"signature"`
	SIDs      []int64 `json:"sids"`
	IOC       bool    `json:"ioc"`
	Snapshot  string  `json:"snapshot,omitempty"`
}
type DownloadScanner interface {
	ScanDownload(context.Context, Config, Download) (Verdict, error)
}
