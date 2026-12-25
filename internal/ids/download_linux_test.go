package ids

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDownloadSensor(t *testing.T) {
	if os.Getenv("GFW_TEST_DOWNLOAD") == "" {
		t.Skip("requires isolated Linux Suricata")
	}
	dir, e := os.MkdirTemp("/dev/shm", "sensor-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	b, e := NewRuntime("/usr/bin/suricata", dir, t.TempDir(), 65534, 65534)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	d := Download{Client: netip.MustParseAddr("10.2.0.4"), Server: netip.MustParseAddr("203.0.113.1"), Host: "example.org", Data: []byte("GFW-check-sample"), IOC: true, Signatures: true}
	c := Config{Enabled: true, TLSLog: true, Mode: "ids", Interfaces: []string{"eth0"}, HomeNet: []string{"10.2.0.0/24"}, Rules: `alert http any any -> any any (msg:"GFW download test"; file.data; content:"GFW-check-sample"; sid:1000101; rev:1;)`, FileIOC: &FileIOC{Snapshot: strings.Repeat("b", 64), Lists: map[string]string{"sha256": fmt.Sprintf("%x\n", sha256.Sum256(d.Data))}}}
	if _, e = b.Prepare(c); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	v, e := b.ScanDownload(ctx, c, d)
	if e != nil || !v.IOC || len(v.SIDs) != 2 {
		t.Fatalf("%+v %v", v, e)
	}
	if dirs, err := filepath.Glob(filepath.Join(dir, "ids-*")); err != nil || len(dirs) != 0 {
		t.Fatalf("scan left runtime files: %v %v", dirs, err)
	}
	d.Data = make([]byte, MaxDownload)
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || v.IOC || len(v.SIDs) > 0 {
		t.Fatalf("%+v %v", v, e)
	}
}
