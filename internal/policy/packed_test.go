package policy

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestRegistrySize(t *testing.T) {
	v := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8")}
	for i := 1; i < 337359; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(i*12000))
		v = append(v, netip.PrefixFrom(netip.AddrFrom4(b), 32))
	}
	data, e := PackIPv4(v)
	if e != nil {
		t.Fatal(e)
	}
	src := AddressSource{Data: data, Count: len(v)}
	i := 0
	e = src.visit("ipv4", func(p netip.Prefix) bool {
		if p != v[i] {
			t.Fatal(i, p)
		}
		i++
		return true
	})
	if e != nil || i != len(v) {
		t.Fatal(e, i)
	}
	t.Log("encoded bytes", len(data))
	src.Data = data[:len(data)-1]
	if src.visit("ipv4", nil) == nil {
		t.Fatal("truncated")
	}
}

func TestPackedIPv6(t *testing.T) {
	var raw []byte
	prefixes := []netip.Prefix{netip.MustParsePrefix("2001:db8::/64"), netip.MustParsePrefix("2001:db8:0:1::1/128")}
	for _, p := range prefixes {
		raw = append(raw, byte(p.Bits()))
		raw = append(raw, p.Addr().AsSlice()...)
	}
	packed, err := PackIPv6(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{raw, packed} {
		i := 0
		src := AddressSource{Data: data, Count: 2}
		if e := src.visit("ipv6", func(p netip.Prefix) bool {
			if p != prefixes[i] {
				t.Fatal(p)
			}
			i++
			return true
		}); e != nil || i != 2 {
			t.Fatal(e, i)
		}
	}
	damaged := append([]byte(nil), packed...)
	damaged[len(damaged)-1] ^= 1
	raw[0] = 0
	bad, _ := PackIPv6(raw)
	for _, src := range []AddressSource{
		{Data: packed, Count: 1}, {Data: packed, Count: 3}, {Data: packed, Count: MaxPackedCount + 1},
		{Data: damaged, Count: 2}, {Data: packed[:len(packed)-1], Count: 2}, {Data: append(packed, 0), Count: 2}, {Data: bad, Count: 2},
	} {
		if src.visit("ipv6", nil) == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}
