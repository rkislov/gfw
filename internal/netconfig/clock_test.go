package netconfig

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestClockProfiles(t *testing.T) {
	c := Empty()
	if err := json.Unmarshal([]byte(`{"ntp":{"servers":["ntp1.vniiftri.ru"],"allow":"10.2.0.0/24"}}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	old := c.daemons(true)[0]
	c.NTP.Allow = ""
	c.NTP.Subnets = []string{"10.2.0.0/24"}
	if !slices.Equal(c.daemons(true)[0].args, old.args) {
		t.Fatal("legacy NTP profile changed")
	}
	c.NTP.Servers = append(c.NTP.Servers, "time.example.org")
	c.NTP.Subnets = append(c.NTP.Subnets, "fd00:2::/64")
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	args := c.daemons(true)[0].args
	if !slices.Equal(args, []string{"-n", "cmdport 0", "server ntp1.vniiftri.ru iburst", "server time.example.org iburst", "allow 10.2.0.0/24", "allow fd00:2::/64"}) {
		t.Fatal(args)
	}
	for _, value := range []string{"10.2.0.0/24", "10.3.0.1/24", "0.0.0.0/0", "::/0", "192.168.0.0/16\nallow all"} {
		clone := Canonical(c)
		clone.NTP.Subnets[1] = value
		if Validate(clone) == nil || c.NTP.Subnets[1] != "fd00:2::/64" {
			t.Fatal(value)
		}
	}
	c.NTP.Allow = "10.1.0.0/24"
	if Validate(c) == nil {
		t.Fatal("ambiguous profile")
	}
	c.NTP.Allow = ""
	c.NTP.Subnets = nil
	if !slices.Contains(c.daemons(true)[0].args, "port 0") {
		t.Fatal("client-only mode")
	}
}

func TestClockTracking(t *testing.T) {
	const ok = "C2BEA801,194.190.168.1,2,1797977615.406094889,-0.000125,0.000167429,0.000077377,-1.076,0.008,0.024,0.003004026,0.000774517,1029.5,Normal\n"
	s := parseTracking(ok)
	if s.State != "synced" || s.Reference != 1797977615 || s.Source != "194.190.168.1" || s.Stratum != 2 || s.OffsetMS != -0.125 {
		t.Fatal(s)
	}
	for line, state := range map[string]string{
		"00000000,,0,0.0,0.0,0,0,0,0,0,0,0,0,Not synchronised": "unsynced",
		"7F7F0101,,10,1234,0,0,0,0,0,0,0,0,0,Normal":           "local",
		"bad data": "unavailable",
		"C2BEA801,194.190.168.1,2,1797977615,NaN,0,0,0,0,0,0,0,0,Normal": "unavailable",
	} {
		if got := parseTracking(line); got.State != state {
			t.Fatal(got)
		}
	}
}

func TestLiveClockReading(t *testing.T) {
	if os.Getenv("GFW_TEST_SYNCED_CLOCK") != "1" {
		t.Skip("requires a synchronised chronyd")
	}
	s := ReadClock(context.Background())
	if s.State != "synced" || s.Reference <= 0 || s.Source == "" {
		t.Fatal(s)
	}
	t.Log(s.State, s.Stratum, s.Managed)
}
