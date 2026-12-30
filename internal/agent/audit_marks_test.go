package agent

import (
	"github.com/rkislov/gfw/internal/policy"
	"testing"
)

func TestTicketReservation(t *testing.T) {
	for input, conflict := range map[string]bool{
		`[{"fwmark":"0x47001234"},{}]`: false, `[{"fwmark":2684354560}]`: true,
		`[{"fwmark":"0xafffffff"}]`: true, `[{"fwmark":1,"fwmask":"0xff"}]`: true,
		`[{"fwmark":"0xb0000000","fwmask":"0xf0000000"}]`: false, `[{"fwmark":"bad"}]`: true,
	} {
		if (checkRouteMarks([]byte(input)) != nil) != conflict {
			t.Fatal(input)
		}
	}
	data := func(table, prio string) []byte {
		return []byte(`{"nftables":[{"table":{"name":"gfw","family":"inet","comment":"` + policy.Owner + `"}},{"chain":{"family":"inet","table":"` + table + `","prio":` + prio + `,"hook":"forward"}}]}`)
	}
	if checkTicketHooks(data("gfw", "0")) != nil || checkTicketHooks(data("ips", "10")) != nil || checkTicketHooks(data("third", "6")) == nil || checkTicketHooks(data("third", "-6")) == nil {
		t.Fatal("hook ownership or boundaries")
	}
}
