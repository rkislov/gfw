package ids

import "testing"

func TestTLSRing(t *testing.T) {
	h := &tlsHistory{}
	raw := []byte(`{"timestamp":"2026-12-24T11:25:14.001+0000","event_type":"tls","src_ip":"10.2.0.4","dest_ip":"203.0.113.1","tls":{"sni":"download.example.org","version":"TLS 1.3","ja3":{"hash":"abc"},"ja4":"def","issuerdn":"GFW"}}`)
	for range 515 {
		if a, ok := parseSensorEVE(raw, "", nil, h); !ok || a.SID != 0 {
			t.Fatal(a, ok)
		}
	}
	v := h.list()
	if len(v) != 512 || v[0].JA3 != "abc" || v[0].JA4 != "def" || v[0].Issuer != "GFW" {
		t.Fatal(v[0])
	}
}
