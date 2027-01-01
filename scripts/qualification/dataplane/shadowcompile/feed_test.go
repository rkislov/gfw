package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/ids"
	"github.com/rkislov/gfw/internal/shadowips"
)

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func projections(t *testing.T, policy []byte, home netip.Prefix) map[string][]byte {
	t.Helper()
	d, _, err := shadowips.DNSCandidates(bytes.NewReader(policy), home)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := shadowips.TLSCandidates(bytes.NewReader(policy), home)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := shadowips.HTTPCandidates(bytes.NewReader(policy), home, 8)
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := shadowips.URICandidates(bytes.NewReader(policy), home)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"dns.bin": d, "tls.bin": s, "host.bin": h, "uri.bin": u}
}

func verifyFeed(t *testing.T, policy, raw []byte) {
	t.Helper()
	for _, cidr := range []string{"192.0.2.0/24", "10.32.0.0/13"} {
		want := projections(t, policy, netip.MustParsePrefix(cidr))
		var b bytes.Buffer
		if err := run([]string{"--feed-shadow-8", cidr, sum(policy), sum(raw)}, bytes.NewReader(raw), &b); err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(&b)
		for {
			h, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Fatal(e)
			}
			key := strings.TrimPrefix(h.Name, "policy-") + ".bin"
			img, e := io.ReadAll(tr)
			if e != nil || len(img) == 0 || !bytes.Equal(img, want[key]) {
				t.Fatalf("%s %s differs from local compiler: %v", cidr, h.Name, e)
			}
			delete(want, key)
		}
		if len(want) != 0 {
			t.Fatal("missing indexes")
		}
	}
}

func TestFeedBind(t *testing.T) {
	policy := []byte(`alert dns $HOME_NET any -> any any (msg:"d"; dns.query; content:"one.example"; sid:1; rev:1;)
alert tls $HOME_NET any -> any any (msg:"t"; flow:established,to_server; tls.sni; content:"tls.example"; sid:2; rev:1;)
alert http $HOME_NET any -> any any (msg:"h"; flow:established,to_server; http.host; content:"host.example"; sid:3; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"u"; flow:established,to_server; http.uri; content:"/one"; sid:4; rev:1;)
alert ip any any -> any any (sid:5; rev:1;)
`)
	build := func(change string) []byte {
		entries := projections(t, policy, netip.MustParsePrefix("192.0.2.0/24"))
		files := map[string]any{}
		for k, v := range entries {
			if change != "bound" {
				clear(v[12:17])
			}
			n := 1
			if k == "uri.bin" {
				n++
			}
			files[k] = map[string]any{"size_bytes": len(v), "sha256": sum(v), "magic": string(v[:4]), "records": n, "rules": 1}
		}
		m := map[string]any{"format": "gfw-vpp-shadow-v1", "compiler": "gfw-dev219-et8-v1", "mode": "shadow", "home_net": "bind-ipv4-locally", "source": "et-open", "policy_sha256": sum(policy), "files": files, "source_rules": 5, "active": 5, "indexed": 4, "unsupported": 1, "excluded": 0}
		switch change {
		case "version":
			m["compiler"] = "unknown"
		case "coverage":
			m["unsupported"] = 0
		case "mode":
			m["mode"] = "block"
		case "missing":
			delete(entries, "host.bin")
		case "checksum":
			entries["uri.bin"][23] ^= 1
		case "path":
			entries["../extra"] = []byte("x")
		}
		meta, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		entries["manifest.json"] = meta
		entries["rules/LICENSE"] = []byte("test")
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for k, v := range entries {
			w, err := z.Create(k)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write(v); err != nil {
				t.Fatal(err)
			}
		}
		if change == "duplicate" {
			if _, err = z.Create("manifest.json"); err != nil {
				t.Fatal(err)
			}
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	verifyFeed(t, policy, build(""))
	for _, bad := range []string{"home", "ipv6", "policy", "zip", "version", "coverage", "mode", "missing", "checksum", "path", "duplicate", "bound"} {
		raw := build(bad)
		args := []string{"--feed-shadow-8", "192.0.2.0/24", sum(policy), sum(raw)}
		switch bad {
		case "home":
			args[1] = "0.0.0.0/0"
		case "ipv6":
			args[1] = "2001:db8::/32"
		case "policy":
			args[2] = sum([]byte("other"))
		case "zip":
			args[3] = sum(nil)
		}
		var dst bytes.Buffer
		if err := run(args, bytes.NewReader(raw), &dst); err == nil || dst.Len() != 0 {
			t.Fatal("invalid feed emitted output", bad)
		}
	}
}

// Optional interoperability check. The original source and the generated ZIP
// are independent inputs. Use GFW's production ET selection, not the Feed copy.
func TestFeedETOpen(t *testing.T) {
	path := os.Getenv("GFW_TEST_VPP_ZIP")
	if path == "" {
		t.Skip("set GFW_TEST_VPP_ZIP and GFW_TEST_ET_OPEN")
	}
	raw, e := os.ReadFile(os.Getenv("GFW_TEST_ET_OPEN"))
	if e != nil {
		t.Fatal(e)
	}
	cat, e := ids.ParseET("et-open", raw)
	if e != nil {
		t.Fatal(e)
	}
	a := map[string]string{}
	for k := range cat.Counts {
		a[k] = "alert"
	}
	sub, e := cat.Pin(a)
	if e != nil {
		t.Fatal(e)
	}
	r, e := gzip.NewReader(bytes.NewReader(sub.Packed))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	policy, e := io.ReadAll(r)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	verifyFeed(t, policy, data)
	t.Logf("%d categories, %d active, %d excluded, policy %s", len(a), sub.Count, cat.Skipped, sum(policy))
}
