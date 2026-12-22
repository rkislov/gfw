package connections

import (
	"errors"
	"github.com/rkislov/gfw/internal/traffic"
	"net/netip"
)

type Flow struct {
	ID        string        `json:"id"`
	Event     traffic.Event `json:"event"`
	State     string        `json:"state"`
	Timeout   uint32        `json:"timeout"`
	Protected bool          `json:"protected"`
}
type Filter struct {
	Address  string `json:"address"`
	Protocol uint8  `json:"protocol"`
	Port     uint16 `json:"port"`
}

func (f Filter) Validate() error {
	if f.Address != "" {
		a, err := netip.ParseAddr(f.Address)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return errors.New("некорректный IP")
		}
	}
	return nil
}
func (f Filter) Match(e traffic.Event) bool {
	if f.Address != "" {
		address, err := netip.ParseAddr(f.Address)
		if err != nil {
			return false
		}
		f.Address = address.String()
	}
	return (f.Address == "" || f.Address == e.Source || f.Address == e.Destination || f.Address == e.ReplySource || f.Address == e.ReplyDestination) &&
		(f.Protocol == 0 || f.Protocol == e.Protocol) &&
		(f.Port == 0 || f.Port == e.SourcePort || f.Port == e.DestinationPort || f.Port == e.ReplySourcePort || f.Port == e.ReplyDestinationPort)
}

type Selection struct {
	IDs []string `json:"ids"`
}
type Result struct {
	Deleted   int `json:"deleted"`
	Missing   int `json:"missing"`
	Protected int `json:"protected"`
	Failed    int `json:"failed"`
}
type Snapshot struct {
	Flows     []Flow `json:"flows"`
	Total     int    `json:"total"`
	Truncated bool   `json:"truncated"`
}
