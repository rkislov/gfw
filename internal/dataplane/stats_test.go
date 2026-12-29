package dataplane

import "testing"

func TestCounters(t *testing.T) {
	raw := "Name Idx State\ngfw0 1 up 9000/0/0/0 rx packets 123\n tx packets 17\n rx-error 11\n tx-error 9\n drops 4\ngfw1 2 up 9000/0/0/0 rx bytes 917\nlocal0 0 down 0/0/0/0 rx packets 800"
	p, e := parsePorts(raw, [2]string{"gfw0", "gfw1"})
	if e != nil || p[0].RX != 123 || p[0].TX != 17 || p[0].RXErrors != 11 || p[0].TXErrors != 9 || p[0].Drops != 4 || p[1].RXBytes != 917 || p[1].RX != 0 {
		t.Fatal(p, e)
	}
	if _, e = parsePorts(raw, [2]string{"gfw0", "local0"}); e == nil {
		t.Fatal("must detect down port")
	}
}
