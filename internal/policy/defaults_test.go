package policy

import "testing"

func TestLockedGroups(t *testing.T) {
	c := Default()
	c.ServiceGroups = append([]ServiceGroup(nil), SystemServices...)
	if len(c.ServiceGroups) != 26 || len(SystemLists) != 13 {
		t.Fatal("missing builtins")
	}
	for _, l := range SystemLists {
		for _, family := range []string{"ipv4", "ipv6"} {
			data := []byte{32, 192, 0, 2, 1}
			suffix := "IPv4"
			if family == "ipv6" {
				suffix = "IPv6"
				data = []byte{128, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
			}
			c.AddressGroups = append(c.AddressGroups, AddressGroup{ID: l.GroupID(family), Name: l.Name + " · " + suffix, Family: family, Sources: []AddressSource{{Kind: "https", Name: l.URL(), Count: 1, Data: data, IntervalMinutes: 360}}})
		}
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.ServiceGroups[0].Ports = []string{"8888"}
	if Validate(c) == nil {
		t.Fatal("modified system service")
	}
	c.ServiceGroups[0] = SystemServices[0]
	c.AddressGroups[0].Sources[0].Name = "https://example.org"
	if Validate(c) == nil {
		t.Fatal("changed URL")
	}
	c.AddressGroups[0].ID = "custom"
	if err := Validate(c); err != nil {
		t.Fatal("editable copy", err)
	}
}
