package server

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestAddressSourcePreview(t *testing.T) {
	input := []byte("\xef\xbb\xbf# branch\r\n192.0.2.1 ; client\r\n2001:db8::1\n192.0.2.1/32\n10.0.0.0/8 # local\n")
	v4, err := parseAddressSource(input, "file", "office.txt", "ipv4")
	if err != nil {
		t.Fatal(err)
	}
	if v4.Source.Count != 2 || v4.Other != 1 || v4.Duplicates != 1 || !bytes.Equal(v4.Source.Data, []byte{8, 10, 0, 0, 0, 32, 192, 0, 2, 1}) {
		t.Fatalf("unexpected preview %+v", v4)
	}
	v6, err := parseAddressSource(input, "file", "office.txt", "ipv6")
	if err != nil || v6.Source.Count != 1 || v6.Other != 3 || len(v6.Source.Data) != 17 || v6.Sample[0] != "2001:db8::1/128" {
		t.Fatalf("unexpected IPv6 preview %+v, %v", v6, err)
	}
	for _, invalid := range []string{"", "2001:db8::1", "192.0.2.1\nbad", "192.0.2.1/24", "0.0.0.0/0"} {
		if _, err := parseAddressSource([]byte(invalid), "file", "office.txt", "ipv4"); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
}

func TestAddressSourcePublicDestination(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "fc00::1", "fe80::1", "10.1.1.1", "::ffff:192.168.1.1", "169.254.169.254", "100.64.0.1", "64:ff9b::a00:1", "192.0.2.1"} {
		if publicFeedAddress(netip.MustParseAddr(raw)) {
			t.Errorf("accepted %v", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicFeedAddress(netip.MustParseAddr(raw)) {
			t.Errorf("rejected %v", raw)
		}
	}
}
