package netconfig

import "testing"

func TestNTPClients(t *testing.T) {
	raw := "192.0.2.1,17,2,6,127,7200,0,0,127,4294967295\n127.0.0.1,0,0,127,127,4294967295,80,0,0,1\n2001:db8::1,1,0,4,127,8,0,0,127,4294967295\n"
	r, err := parseNTPClients(raw, 10000)
	if err != nil || len(r.Clients) != 2 || r.Clients[0].Address != "2001:db8::1" || r.Clients[0].Last != 9992 || r.Clients[1].Requests != 17 || r.Clients[1].Dropped != 2 {
		t.Fatal(r, err)
	}
	if r, err = parseNTPClients("", 10000); err != nil || r.Clients == nil || len(r.Clients) != 0 {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"501 Not authorised", "192.0.2.1,-1,0,4,127,0", "bad,1,0,4,127,0", "192.0.2.1,4,0,1,127,NaN"} {
		if _, err := parseNTPClients(bad, 10000); err == nil {
			t.Error(bad)
		}
	}
}
