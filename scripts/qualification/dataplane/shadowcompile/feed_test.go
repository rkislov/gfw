package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/rkislov/gfw/internal/feed"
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

func verifyOverlay(t *testing.T, policy, raw []byte) {
	t.Helper()
	var controls []byte
	for _, name := range []string{"name-controls.rules", "web-controls.rules"} {
		b, err := os.ReadFile("../ndpi/" + name)
		if err != nil {
			t.Fatal(err)
		}
		controls = append(controls, b...)
	}
	for _, cidr := range []string{"192.0.2.0/24", "10.50.0.0/24"} {
		home := netip.MustParsePrefix(cidr)
		got, inv, err := shadowips.MergeFeed(bytes.NewReader(raw), bytes.NewReader(policy), bytes.NewReader(controls), home, sum(raw))
		if err != nil {
			t.Fatal(err)
		}
		if inv.Local != 8 || inv.LocalSHA != sum(controls) || inv.BaseSHA != sum(policy) ||
			inv.Indexed != inv.DNS.Indexed+inv.TLS.Indexed+inv.Host.Indexed+inv.URI.URIs {
			t.Fatalf("bad inventory %+v", inv)
		}
		for name, want := range projections(t, bytes.Join([][]byte{controls, policy}, nil), home) {
			if !bytes.Equal(got[name], want) {
				t.Fatalf("merge differs from local %s %s", cidr, name)
			}
		}
	}
}

func checkFetchedBundle(t *testing.T, policy, raw []byte) {
	t.Helper()
	dir := t.TempDir()
	pin, local := dir+"/pin.gz", dir+"/local.rules"
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(policy); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pin, gz.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte("# empty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	home := "192.0.2.0/24"
	var want, got bytes.Buffer
	if err := run([]string{"--feed-shadow-8", home, sum(policy), sum(raw)}, bytes.NewReader(raw), &want); err != nil {
		t.Fatal(err)
	}
	fetch := func(_ context.Context, key, digest string) (feed.Entry, error) {
		if key != "fixture" || digest != sum([]byte("original")) {
			t.Fatal("wrong fetch arguments")
		}
		return feed.Entry{Raw: raw, SHA256: sum(raw)}, nil
	}
	args := []string{"--feed-fetch-8", home, pin, local, sum([]byte("original"))}
	if err := compileFeed(args, strings.NewReader("fixture\n"), &got, fetch); err != nil || !bytes.Equal(got.Bytes(), want.Bytes()) {
		t.Fatalf("downloaded overlay differs: %v", err)
	}
	got.Reset()
	if err := os.WriteFile(pin, gz.Bytes()[:gz.Len()-1], 0600); err != nil {
		t.Fatal(err)
	}
	if err := compileFeed(args, strings.NewReader("fixture\n"), &got, fetch); err == nil || got.Len() != 0 {
		t.Fatal("emitted partial policy from broken pin")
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
		if change == "new format" || change == "old compiler with GFU9" {
			entries["uri.bin"][3] = '9'
		}
		if change == "raw line" || change == "old compiler with GFUA" {
			entries["uri.bin"][3] = 'A'
		}
		if change == "compound" || change == "old compiler with GFUB" {
			entries["uri.bin"][3] = 'B'
		}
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
		case "compound":
			m["compiler"] = "gfw-dev236-et8-v1"
		case "raw line", "old compiler with GFUB":
			m["compiler"] = "gfw-dev232-et8-v1"
		case "new format", "new compiler", "old compiler with GFUA":
			m["compiler"] = "gfw-dev226-et8-v1"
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
	bundle := build("")
	verifyFeed(t, policy, bundle)
	verifyOverlay(t, policy, bundle)
	checkFetchedBundle(t, policy, bundle)
	home := netip.MustParsePrefix("192.0.2.0/24")
	for _, kind := range []string{"new compiler", "new format", "raw line", "compound"} {
		raw := build(kind)
		got, err := shadowips.BindFeed(bytes.NewReader(raw), home, sum(policy), sum(raw))
		if err != nil {
			t.Fatal(kind, err)
		}
		if string(got["uri.bin"][:4]) != (map[string]string{"new compiler": "GFU8", "new format": "GFU9", "raw line": "GFUA", "compound": "GFUB"})[kind] {
			t.Fatalf("unexpected URI format for %s", kind)
		}
	}
	local := []byte(`alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"suffix"; flow:established,to_server; http.uri; content:"/"; pcre:"/\/[a-z]{1,3}\.dat$/"; sid:44; rev:1;)
alert http $EXTERNAL_NET any -> any any (msg:"line"; flow:established,to_server; http.request_line; content:"test"; sid:42; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"method"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/"; sid:43; rev:1;)
`)
	merged, _, err := shadowips.MergeFeed(bytes.NewReader(bundle), bytes.NewReader(policy), bytes.NewReader(local), home, sum(bundle))
	if err != nil || string(merged["uri.bin"][:4]) != "GFUB" || !bytes.Equal(merged["uri.bin"], projections(t, append(local, policy...), home)["uri.bin"]) {
		t.Fatalf("extended URI merge differs: %v", err)
	}
	first := strings.Split(string(policy), "\n")[0] + "\n"
	valid := strings.Replace(first, "sid:1;", "sid:50;", 1)
	for name, local := range map[string]string{
		"base": first, "unsupported base SID": strings.Replace(first, "sid:1;", "sid:5;", 1),
		"duplicate": valid + valid, "unsupported after valid": valid + "alert ip any any -> any any (sid:6;)\n",
		"oversized": valid + strings.Repeat("#", 1<<20), "different base": valid,
	} {
		src := string(policy)
		if name == "different base" {
			src += "# changed\n"
		}
		img, inv, err := shadowips.MergeFeed(bytes.NewReader(bundle), strings.NewReader(src), strings.NewReader(local), home, sum(bundle))
		if err == nil || img != nil || inv != (shadowips.FeedCoverage{}) {
			t.Fatal("emitted partial overlay", name)
		}
	}
	for _, bad := range []string{"home", "ipv6", "policy", "zip", "version", "coverage", "mode", "missing", "checksum", "path", "duplicate", "bound", "old compiler with GFU9", "old compiler with GFUA", "old compiler with GFUB"} {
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
	verifyOverlay(t, policy, data)
	t.Logf("%d categories, %d active, %d excluded, policy %s", len(a), sub.Count, cat.Skipped, sum(policy))
}
