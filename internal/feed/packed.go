package feed

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

// Small filters retain the original representation (including policy digests).
// For large IP lists encode a prefix length and the address in network order.
// Codes 1..32 denote IPv4, 33..160 denote IPv6 with the length offset by 32.
type plainFilter Filter
type packedFilter struct {
	SHA256     string   `json:"sha256"`
	Values     []string `json:"values,omitempty"`
	Exceptions []string `json:"exceptions,omitempty"`
	Packed     []byte   `json:"packed_ip,omitempty"`
	Count      int      `json:"count,omitempty"`
}

func (f Filter) UsesPackedIPs() bool {
	if len(f.Values) == 0 || !strings.Contains(f.Values[0], "/") {
		return false
	}
	n := 0
	for _, value := range f.Values {
		n += len(value) + 4
		if n > MaxFilterBytes {
			return true
		}
	}
	return false
}

func (f Filter) MarshalJSON() ([]byte, error) {
	if !f.UsesPackedIPs() {
		return json.Marshal(plainFilter(f))
	}
	wire := packedFilter{SHA256: f.SHA256, Exceptions: f.Exceptions, Count: len(f.Values)}
	wire.Packed = make([]byte, 0, min(len(f.Values)*5, MaxPackedIPs))
	for _, v := range f.Values {
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return nil, ErrInvalidData
		}
		code := byte(p.Bits())
		if p.Addr().Is6() {
			code += 32
		}
		wire.Packed = append(wire.Packed, code)
		wire.Packed = append(wire.Packed, p.Addr().AsSlice()...)
		if len(wire.Packed) > MaxPackedIPs {
			return nil, ErrInvalidData
		}
	}
	return json.Marshal(wire)
}

func (f *Filter) UnmarshalJSON(raw []byte) error {
	var wire packedFilter
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return err
	}
	if wire.Packed != nil || wire.Count != 0 {
		invalid := errors.New("Security Feed: повреждён упакованный список IP")
		if wire.Values != nil || wire.Count < 1 || len(wire.Packed) > MaxPackedIPs || wire.Count > len(wire.Packed)/5 {
			return invalid
		}
		wire.Values = make([]string, 0, wire.Count)
		for data := wire.Packed; len(data) > 0; {
			length, width := int(data[0]), 5
			if length > 32 {
				length -= 32
				width = 17
			}
			if length == 0 || len(data) < width || len(wire.Values) >= wire.Count {
				return invalid
			}
			addr, _ := netip.AddrFromSlice(data[1:width])
			p := netip.PrefixFrom(addr, length)
			if !p.IsValid() || p != p.Masked() || addr.Is4In6() {
				return invalid
			}
			wire.Values = append(wire.Values, p.String())
			data = data[width:]
		}
		if len(wire.Values) != wire.Count {
			return invalid
		}
	}
	*f = Filter{SHA256: wire.SHA256, Values: wire.Values, Exceptions: wire.Exceptions}
	return nil
}
