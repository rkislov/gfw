package bench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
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
			if _, err := os.Stat("/lab/require-wal-stall"); err == nil {
				verifyStalledRows(t, ctx, d, st)
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
			verifyDirectRows(t, ctx, d, st)
			return
		}
		time.Sleep(time.Second)
	}
}

// Each ring position i becomes serial i+1. Read the interval that arrived
// while the private disk thread was asleep, without relying on WAL timestamps.
func verifyStalledRows(t *testing.T, ctx context.Context, d traffic.Destination, st traffic.Status) {
	line, err := os.ReadFile("/tmp/gfw-stall-stats")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`^GFW WAL test-stall tag=([a-f0-9]{8}) hold_us=([0-9]+) tail=([0-9]+) written=([0-9]+) head_before=([0-9]+) head_after=([0-9]+) ack_before=([0-9]+) ack_after=([0-9]+) wan=([0-9]+) lan=([0-9]+) bad=0 advanced=0 sync_error=0$`).FindStringSubmatch(strings.TrimSpace(string(line)))
	if m == nil {
		t.Fatalf("invalid WAL hold evidence %.512q", line)
	}
	n := func(i int) uint64 {
		v, err := strconv.ParseUint(m[i], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	before, after, wan, lan := n(5), n(6), n(9), n(10)
	if n(2) < 500000 || n(3) < 131072 || n(4) == 0 || n(7) > n(8) || n(8) > n(3) ||
		n(3) >= before || before >= after || after > st.Audit.RingRows || after-n(3) > 524288 ||
		wan == 0 || lan == 0 || wan > after-before || lan != after-before-wan {
		t.Fatalf("inconsistent WAL hold counters %.512q", line)
	}
	query := fmt.Sprintf(`WITH '%s-v-' AS prefix,
 toUInt64OrZero(substring(event_id, length(prefix)+1)) AS serial,
 splitByChar('|', flow_id)[13] AS identity_tag
 SELECT count(), groupBitmap(serial), countIf(direction='wan'), countIf(direction='lan'),
 countIf(action!='egress' OR length(identity_tag)!=16 OR NOT startsWith(identity_tag,'%s'))
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,prefix)
 AND serial BETWEEN %d AND %d FORMAT TabSeparated`, st.Run, m[1], before+1, after)
	body := directQuery(t, ctx, d, query)
	defer body.Close()
	got, err := io.ReadAll(io.LimitReader(body, 4096))
	want := fmt.Sprintf("%d\t%d\t%d\t%d\t0", after-before, after-before, wan, lan)
	if err != nil || strings.TrimSpace(string(got)) != want {
		t.Fatalf("WAL hold ClickHouse readback got %q want %q: %v", got, want, err)
	}
	t.Logf("direct hold tag=%s first=%d last=%d unique=%d wan=%d lan=%d mismatches=0", m[1], before+1, after, after-before, wan, lan)
}
