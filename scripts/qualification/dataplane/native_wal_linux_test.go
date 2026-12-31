package bench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

// This process never opens the VPP ring or the WAL. It initializes the
// private schema, samples CLI counters and independently checks the rows.
func TestNativeWAL(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_DIRECT_LAB") != "1" || os.Getenv("GFW_LAB_NATIVE") != "1" || os.Getenv("GFW_LAB_WAL") != "sendfile" {
		t.Skip("isolated VPP sendfile test only")
	}
	d := traffic.Destination{URL: "http://127.0.0.1:8123", Database: "default", User: "default"}
	db := traffic.Connect(d)
	defer db.Close()
	ctx := t.Context()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	st := traffic.Status{Run: hex.EncodeToString(nonce[:])}
	for _, path := range []string{"/run/gfw-fast/wal-run", "/tmp/direct-ready"} {
		f, err := os.OpenFile(path, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteString(st.Run); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for {
		_, err := os.Stat("/tmp/direct-stop")
		stop := err == nil
		if _, err = os.Stat("/tmp/wal-active"); err != nil {
			if time.Since(start) > time.Minute {
				t.Fatal("no VPP WAL")
			}
			time.Sleep(time.Second / 10)
			continue
		}
		op, cancel := context.WithTimeout(ctx, 6*time.Second)
		data, err := exec.CommandContext(op, "vppctl", "-s", "/run/gfw-fast/cli.sock", "show", "gfw", "wal", "direct").Output()
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		line := strings.TrimSpace(string(data))
		if !strings.HasPrefix(line, "GFW direct ") {
			t.Fatal(line)
		}
		a := map[string]uint64{}
		for _, kv := range strings.Fields(strings.TrimPrefix(line, "GFW direct ")) {
			k, v, _ := strings.Cut(kv, "=")
			x, err := strconv.ParseUint(v, 10, 64)
			if _, exists := a[k]; exists || err != nil {
				t.Fatal(line)
			}
			a[k] = x
		}
		n, lost, lan, denied, committed, acked := a["rows"], a["lost"], a["lan"], a["denied"], a["durable"], a["confirmed"]
		if len(a) != 15 || lost != 0 || committed > n || acked > committed || lan > n || denied > n {
			t.Fatal(line)
		}
		t.Logf("direct rows=%d egress=%d denied=%d ram=%d ram_bytes=%d wal=%d saved_vpp=%d lost=%d failures=0 vpp_errors=0 elapsed_ms=%d confirmed=%d flight=%d workers=VPP", n, n-denied, denied, n-committed, (n-committed)*256, committed-acked, committed, lost, time.Since(start).Milliseconds(), acked, a["flight"])
		if stop {
			t.Log(line)
			if n == 0 || n != acked || a["inserted"] != n || a["calls"] == 0 || a["send_bytes"] == 0 || a["retries"] != 0 || a["disk_errors"] != 0 || a["flight"] != 0 {
				t.Fatal("unconfirmed VPP WAL", line)
			}
			if files, err := os.ReadDir("/var/lib/gfw-vpp-wal"); err != nil || len(files) != 0 {
				t.Fatal("nonempty WAL", files, err)
			}
			st.Audit = traffic.AuditStats{RingRows: n, VPPEgress: n - denied, VPPDenied: denied, WorkerDetails: map[int]traffic.WorkerStats{2: {LAN: lan, WAN: n - lan, Denied: denied}}}
			t.Logf("direct drained elapsed_ms=%d confirmed=%d peak_ram_rows=%d", time.Since(start).Milliseconds(), acked, a["high_water"])
			verifyDirectRows(t, ctx, d, st)
			return
		}
		time.Sleep(time.Second)
	}
}
