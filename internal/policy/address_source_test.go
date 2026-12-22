package policy

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
)

func TestAddressSourceRevision(t *testing.T) {
	c := advanced()
	g := &c.AddressGroups[0]
	g.Sources = []AddressSource{{Kind: "file", Name: "nets.txt", Count: 2, Data: []byte{32, 192, 0, 2, 9, 24, 198, 51, 100, 0}}}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	stable := Canonical(c)
	g.Sources[0].Data[0] = 0
	if Validate(c) == nil {
		t.Fatal("accepted invalid prefix")
	}
	body, err := json.Marshal(stable)
	if err != nil {
		t.Fatal(err)
	}
	var restored Config
	if err = json.Unmarshal(body, &restored); err != nil {
		t.Fatal(err)
	}
	if err = Validate(restored); err != nil {
		t.Fatal(err)
	}
	group := restored.AddressGroups[0]
	if !slices.Equal(prefixes(group), []string{"192.0.2.0/24", "198.51.100.0/24"}) || !group.hasAddress(netip.MustParseAddr("198.51.100.1")) || group.hasAddress(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("compiled group and diagnostic lookup must include the same snapshot")
	}
	restored.AddressGroups[0].Networks = nil
	if err := Validate(restored); err != nil {
		t.Fatal(err)
	}
	restored.AddressGroups[0].Sources[0].Count++
	if Validate(restored) == nil {
		t.Fatal("accepted invalid count")
	}
}
