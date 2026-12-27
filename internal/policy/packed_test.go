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
