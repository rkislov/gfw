package ids

import (
	"encoding/json"
	"net/netip"
	"sync"
	"time"
)

type TLSEvent struct {
	At          string `json:"at"`
	Client      string `json:"client"`
	Server      string `json:"server"`
	SNI         string `json:"sni"`
	Version     string `json:"version"`
	JA3         string `json:"ja3"`
	JA4         string `json:"ja4"`
	Subject     string `json:"subject"`
	Issuer      string `json:"issuer"`
	Fingerprint string `json:"fingerprint"`
}
type tlsHistory struct {
	mu      sync.Mutex
	entries [512]TLSEvent
	total   uint64
}

func (h *tlsHistory) observe(raw []byte) bool {
	var e struct {
		At  string `json:"timestamp"`
		Src string `json:"src_ip"`
		Dst string `json:"dest_ip"`
		TLS struct {
			SNI, Version, Subject, Fingerprint, JA4 string
			Issuer                                  string `json:"issuerdn"`
			JA3                                     struct{ Hash string }
		}
	}
	if json.Unmarshal(raw, &e) != nil {
		return false
	}
	src, err := netip.ParseAddr(e.Src)
	if err != nil {
		return false
	}
	dst, err := netip.ParseAddr(e.Dst)
	if err != nil {
		return false
	}
	at, err := time.Parse("2006-01-02T15:04:05.999999999-0700", e.At)
	if err != nil {
		at, err = time.Parse(time.RFC3339Nano, e.At)
		if err != nil {
			return false
		}
	}
	t := e.TLS
	event := TLSEvent{at.UTC().Format(time.RFC3339Nano), src.String(), dst.String(), cleanText(t.SNI, 254), cleanText(t.Version, 32), cleanText(t.JA3.Hash, 64), cleanText(t.JA4, 96), cleanText(t.Subject, 256), cleanText(t.Issuer, 256), cleanText(t.Fingerprint, 128)}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.entries[h.total%512] = event
	h.total++
	return true
}
func (h *tlsHistory) list() []TLSEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]TLSEvent, min(h.total, 512))
	for i := range out {
		out[i] = h.entries[(h.total-1-uint64(i))%512]
	}
	return out
}
