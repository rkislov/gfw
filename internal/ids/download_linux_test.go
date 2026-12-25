package ids

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	if e != nil || v.Reused || !v.IOC || !v.Signature || len(v.SIDs) != 2 {
		t.Fatalf("%+v %v", v, e)
	}
	worker := b.downloads.worker
	if dirs, err := filepath.Glob(filepath.Join(dir, "ids-*", "*.pcap")); err != nil || len(dirs) != 0 {
		t.Fatalf("scan left runtime files: %v %v", dirs, err)
	}
	d.Data = make([]byte, MaxDownload)
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || v.IOC || len(v.SIDs) > 0 || !v.Reused {
		t.Fatalf("%+v %v", v, e)
	}

	for i := range 64 {
		sample := i%2 == 0
		d.Data = []byte("GFW-check-sample")
		if !sample {
			d.Data = fmt.Appendf(nil, "clean-%d", i)
		}
		v, e = b.ScanDownload(ctx, c, d)
		if e != nil || v.IOC != sample || v.Signature != sample || !v.Reused || b.downloads.worker != worker {
			t.Fatalf("request %d: %+v %v", i, v, e)
		}
	}
	// Mutation in place must invalidate even an unchanged snapshot label.
	c.FileIOC.Lists["sha256"] = fmt.Sprintf("%x\n", sha256.Sum256(d.Data))
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || !v.IOC || v.Signature || v.Reused {
		t.Fatalf("changed IOC: %+v %v", v, e)
	}
	c.Rules = strings.Replace(c.Rules, "GFW-check-sample", "clean-63", 1)
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || !v.Signature || !v.IOC || v.Reused {
		t.Fatalf("changed rule: %+v %v", v, e)
	}
	worker = b.downloads.worker
	if err := worker.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-worker.done
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || v.Reused || !v.IOC || !v.Signature {
		t.Fatalf("restart: %+v %v", v, e)
	}
	worker = b.downloads.worker
	if err := worker.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	d.Data = make([]byte, MaxDownload)
	if _, err := b.ScanDownload(short, c, d); err == nil || b.downloads.worker != nil {
		t.Fatalf("stalled worker: %v", err)
	}
	v, e = b.ScanDownload(ctx, c, d)
	if e != nil || v.Reused || v.IOC || v.Signature {
		t.Fatalf("after timeout: %+v %v", v, e)
	}
	b.downloads.close()
	if dirs, err := filepath.Glob(filepath.Join(dir, "ids-*")); err != nil || len(dirs) != 0 {
		t.Fatalf("scan left runtime files: %v %v", dirs, err)
	}
}
