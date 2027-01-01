package bench

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rkislov/gfw/internal/traffic"
)

// Version, ACL, original L7 verdict, group ordinal, UDP IPS, final reason.
// These literals are independent of VPP and the WAL encoder. TLS, URI,
// HTTP and file controls do not have a bound DNS L7 policy.
func directStageProof(rule string, proto int, action, l7 string) string {
	if action == "drop" && l7 == "" {
		return "010200000002"
	}
	if proto == 6 {
		return "010100000000"
	}
	switch l7 {
	case "drop":
		return "010103010003"
	case "allow":
		return "010101010100"
	case "log":
		return "010102010100"
	}
	if rule == "ips-request" || rule == "ips-return" {
		return "010100000305"
	}
	return "010100000100"
}

// TestDirectAudit is a collector for a dedicated VPP -> memif -> IPS lab.
// VPP and Suricata are controlled externally. No Linux firewall or NFQUEUE
// rule is installed; the reference here is every received VPP observation.
func TestDirectAudit(t *testing.T) {
	if os.Getenv("GFW_AUDIT_LAB") != "isolated" || os.Getenv("GFW_DIRECT_LAB") != "1" || os.Getenv("GFW_PACKET_WAL") != "segments" {
		t.Skip("requires isolated direct VPP lab with segmented WALs")
	}
	t.Setenv("GFW_AUDIT_ASYNC", "1")
	const ready = "/tmp/direct-ready"
	const stop = "/tmp/direct-stop"
	if _, err := os.Lstat(stop); !os.IsNotExist(err) {
		t.Fatal("unexpected stop marker", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
	defer cancel()
	col, err := traffic.OpenService(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := col.Close(); err != nil {
			t.Error(err)
		}
	}()
	// Four inactive FORWARD lanes select the production pair of VPP WALs.
	// Mark them ready only for the lifetime of this isolated collector.
	lanes, err := col.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	if len(lanes.Writers()) != 6 {
		t.Fatal("missing second VPP WAL")
	}
	for _, q := range lanes.Queues {
		q.SetAuditReady(true)
		defer q.SetAuditReady(false)
	}
	st, err := col.Status(ctx)
	if err != nil || st.Async == nil || !st.Audit.Ready {
		t.Fatal("collector not ready", err)
	}
	if mode := os.Getenv("GFW_LAB_QUEUE_MODE"); mode != "" {
		if err := col.SetQueueConfig(ctx, traffic.QueueConfig{Limit: st.Capacity, Mode: mode}); err != nil {
			t.Fatal(err)
		}
	}
	d := traffic.Destination{NativePort: os.Getenv("GFW_TEST_NATIVE_PORT"), URL: "http://127.0.0.1:8123", Database: "default", User: "default"}
	db := traffic.Connect(d)
	defer db.Close()
	if err := db.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer serviceDelivery(t, ctx, col, d)()
	closeVPP, err := col.ServeVPP("/run/gfw-agent/vpp-audit")
	if err != nil {
		t.Fatal(err)
	}
	defer closeVPP()
	f, err := os.OpenFile(ready, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(ready)
	_, err = fmt.Fprintln(f, st.Run)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	t.Logf("direct ready run=%s async_limit=%d", st.Run, st.Async.Limit)
	var next time.Time
	start := time.Now()
	var stopping bool
	for {
		if !stopping {
			if _, err := os.Stat(stop); err == nil {
				closeVPP()
				stopping = true
				var end context.CancelFunc
				ctx, end = context.WithTimeout(ctx, 2*time.Minute)
				defer end()
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		st, err = col.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		a, q := st.Audit, st.Async
		if time.Now().After(next) {
			t.Logf("direct rows=%d egress=%d denied=%d ram=%d ram_bytes=%d wal=%d saved_vpp=%d lost=%d failures=%d vpp_errors=%d elapsed_ms=%d confirmed=%d flight=%d workers=%+v", a.RingRows, a.VPPEgress, a.VPPDenied, q.Queued, q.Bytes, st.Queued, q.VPPSaved, st.Lost, q.Failures, a.VPPErrors, time.Since(start).Milliseconds(), col.ConfirmedRows(), st.FlightRows, a.WorkerDetails)
			next = time.Now().Add(time.Second)
		}
		if stopping && st.Buffered == 0 && q.Queued == 0 && st.Queued == 0 && st.FlightRows == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("direct drain %v, queued=%d async=%+v", ctx.Err(), st.Queued, q)
		case <-time.After(100 * time.Millisecond):
		}
	}
	a, q := st.Audit, st.Async
	t.Logf("direct final run=%s audit=%+v async=%+v", st.Run, a, *q)
	if !a.Ready || a.VPPErrors+a.Errors+a.Rejected+a.KernelDrops+st.Lost+st.Evicted+st.BufferOverflow+st.NFLOGLoss+st.ConntrackLoss+st.NFLOGInvalid+q.Lost+q.Failures != 0 {
		t.Errorf("collector loss or write fault %+v", st)
	}
	if a.RingRows == 0 || a.RingFrames == 0 || a.RingRows != a.VPPEgress+a.VPPDenied || q.VPPSaved != a.RingRows || q.ForwardSaved != 0 || q.Bytes != 0 || q.Saved != q.Accepted || col.ConfirmedRows() != a.RingRows {
		t.Errorf("direct collector count mismatch")
	}
	t.Logf("direct drained elapsed_ms=%d confirmed=%d peak_ram_rows=%d", time.Since(start).Milliseconds(), col.ConfirmedRows(), q.Peak)
	// Keep the two-minute drain deadline strict. A large read-only
	// reconciliation may take longer than the drain itself.
	verifyCtx, end := context.WithTimeout(t.Context(), 25*time.Minute)
	defer end()
	verifyDirectRows(t, verifyCtx, d, st)
}

func verifyDirectRows(t *testing.T, ctx context.Context, d traffic.Destination, st traffic.Status) {
	t.Helper()
	var lan, wan, denied uint64
	for _, w := range st.Audit.WorkerDetails {
		lan += w.LAN
		wan += w.WAN
		denied += w.Denied
	}
	if lan == 0 || wan == 0 || lan+wan != st.Audit.RingRows || denied != st.Audit.VPPDenied {
		t.Errorf("incomplete VPP directions lan=%d wan=%d denied=%d", lan, wan, denied)
	}
	// Dense, canonical serials 1..n plus exact cardinality and row count prove
	// the full ID set without returning millions of strings to the test process.
	// Do not use FINAL: visible duplicate rows must fail reconciliation.
	invalidNAT := ""
	if os.Getenv("GFW_LAB_LCP") == "1" {
		invalidNAT = " OR nat OR reply_src!='' OR reply_dst!='' OR reply_sport!=0 OR reply_dport!=0"
	}
	query := fmt.Sprintf(`WITH '%s-v-' AS prefix,
 toUInt64OrZero(substring(event_id, length(prefix)+1)) AS serial
 SELECT count(), groupBitmap(serial), min(serial), max(serial),
 countIf(direction='lan'), countIf(direction='wan'),
 countIf(action='drop'), countIf(action='egress'),
 countIf(event_id!=concat(prefix,toString(serial)) OR ifNull(packets,0)!=1%s)
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%s')
 FORMAT TabSeparated`, st.Run, invalidNAT, st.Run)
	body := directQuery(t, ctx, d, query)
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		t.Fatal(err)
	}
	n := st.Audit.RingRows
	want := fmt.Sprintf("%d\t%d\t1\t%d\t%d\t%d\t%d\t%d\t0", n, n, n, lan, wan, denied, st.Audit.VPPEgress)
	if got := strings.TrimSpace(string(data)); got != want {
		t.Fatalf("direct ClickHouse mismatch got %q want %q", got, want)
	}
	t.Logf("direct committed VPP=%d ClickHouse=%d lan=%d wan=%d unique serials verified", n, n, lan, wan)
	verifyDirectDNS(t, ctx, d, st.Run)
	if os.Getenv("GFW_LAB_L7_COMPARE") == "1" {
		verifyDirectL7Receipts(t, ctx, d, st.Run)
	}
	verifyDirectRules(t, ctx, d, st)
	if t.Failed() {
		return
	}
	specials := 10
	if os.Getenv("GFW_LAB_L7_HOSTS") == "1" {
		specials++
	}
	if os.Getenv("GFW_LAB_TLS") == "1" {
		specials++
	}
	t.Logf("direct reconciled %d unique VPP IDs, lan=%d wan=%d egress=%d deny=%d, ACL=10000 specials=%d", n, lan, wan, st.Audit.VPPEgress, denied, specials)
}

// Compare the exact serials replayed by l7-replay.c. The IOC stage can replace
// the L7 reason on permitted packets. An L7 denial must keep its own reason.
func verifyDirectL7Receipts(t *testing.T, ctx context.Context, d traffic.Destination, run string) {
	t.Helper()
	query := fmt.Sprintf(`WITH splitByChar('|', flow_id) AS f, '%s-v-' AS prefix,
 toUInt64OrZero(substring(event_id, length(prefix)+1)) AS serial
 SELECT serial, rule, direction, src, dst, sport, dport, action, f[3], f[5], f[11], f[12]
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,prefix) AND serial BETWEEN 1 AND 5
 ORDER BY serial FORMAT TabSeparated`, run)
	body := directQuery(t, ctx, d, query)
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		t.Fatal(err)
	}
	lan, wan, denied := "192.0.2.2", "198.51.100.2", "198.51.100.3"
	if os.Getenv("GFW_LAB_LCP") == "1" {
		lan, wan, denied = "10.50.0.2", "10.2.0.15", "10.2.0.16"
	}
	want := fmt.Sprintf("1\tdns-wan\twan\t%s\t%s\t8044\t53\tegress\tGFW-IOC\tDNS audit.example\tlog\t1\n"+
		"2\tdns-lan\tlan\t%s\t%s\t53\t8044\tegress\tGFW-IOC\tIP 192.0.2.43/32\tlog\t1\n"+
		"3\tdns-deny-wan\twan\t%s\t%s\t8045\t53\tdrop\tDNS\tDNS wan\tdrop\t1\n"+
		"4\tdns-wan\twan\t%s\t%s\t8053\t53\tegress\tGFW-IOC\tDNS audit.example\tlog\t1\n"+
		"5\tdns-deny-lan\tlan\t%s\t%s\t53\t8053\tdrop\tDNS\tDNS lan\tdrop\t1\n",
		lan, wan, wan, lan, lan, denied, lan, wan, wan, lan)
	if string(data) != want {
		t.Fatalf("direct L7 receipt mismatch got %q want %q", data, want)
	}
	t.Log("direct L7 receipts serials=1..5 ioc=3 dns_deny=2")
	if os.Getenv("GFW_LAB_LCP") == "1" {
		return
	}
	// Each row from the independent replay carries a WAL serial, both ports,
	// the decision and the DNS trial tag and sequence from the packet bytes.
	replay, err := os.ReadFile("/run/gfw-fast/l7-rate.tsv")
	if err != nil || len(replay) > 32768 || bytes.Count(replay, []byte("\n")) != 128 {
		t.Fatalf("direct L7 rate evidence missing or incomplete: %v", err)
	}
	query = fmt.Sprintf(`WITH splitByChar('|', flow_id) AS f, '%s-v-' AS prefix,
 toUInt64OrZero(substring(event_id, length(prefix)+1)) AS serial
 SELECT serial, rule, direction, sport, dport, action, f[3], f[5], f[11], f[12], f[13]
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,prefix)
 AND length(f[13])=16 AND substring(f[13],9) BETWEEN '00000000' AND '0000003f'
 ORDER BY serial FORMAT TabSeparated`, run)
	rate := directQuery(t, ctx, d, query)
	defer rate.Close()
	got, err := io.ReadAll(io.LimitReader(rate, int64(len(replay)+1)))
	if err != nil || !bytes.Equal(got, replay) {
		t.Fatalf("direct L7 rate receipt mismatch got %.180q want %.180q: %v", got, replay, err)
	}
	t.Log("direct L7 rate flows=64 matched=128")
}

func directQuery(t *testing.T, ctx context.Context, d traffic.Destination, query string) io.ReadCloser {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, strings.NewReader(query))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.Fatalf("direct ClickHouse %s %s %v", resp.Status, data, err)
	}
	return resp.Body
}

func verifyDirectRules(t *testing.T, ctx context.Context, d traffic.Destination, st traffic.Status) {
	t.Helper()
	// Match direct.py independently of the compiler and of VPP's counters.
	// The audit hook observes both legs on the inside of NAT, before IPS.
	// The two IPS markers must reach the IPS engine with an ACL permit.
	const aclCount = 10000
	routed := os.Getenv("GFW_LAB_LCP") == "1"
	native := os.Getenv("GFW_LAB_NATIVE") == "1"
	index := native && os.Getenv("GFW_LAB_INDEX") == "1"
	stages := os.Getenv("GFW_LAB_L7_CACHE") == "1"
	var boundary uint64
	var stageSelect, stageGroup string
	if stages {
		raw, err := os.ReadFile("/run/gfw-fast/decision-switch")
		if err != nil {
			t.Fatal(err)
		}
		boundary, err = strconv.ParseUint(string(raw), 10, 64)
		if err != nil || boundary < 5 || boundary >= st.Audit.RingRows {
			t.Fatalf("invalid L7 switch boundary %q for %d rows", raw, st.Audit.RingRows)
		}
		// This is the serial at the VPP barrier, not a threshold inferred
		// from the rows in ClickHouse. Even one stale row invalidates its group.
		stageSelect = fmt.Sprintf(`, if(countIf(length(f)!=14 OR revision!=if(toUInt64OrZero(substring(event_id,36))<=%d,217,218))>0, 'bad revision or width', f[14])`, boundary)
		stageGroup = ", f[14]"
	}
	expected := make(map[string]bool, aclCount+11)
	add := func(rule, side string, proto, sport, dport int, action, l7 string, once bool) {
		// Derive expectations from the fixture before applying IOC/IPS overrides.
		proof := ""
		if stages {
			proof = "\t" + directStageProof(rule, proto, action, l7)
		}
		fields := "\t\t\t"
		if l7 != "" {
			fields = "DNS\tDNS " + side + "\t" + l7 + "\t1"
		}
		if index {
			switch {
			case rule == "dns-wan" && (sport == 8044 || sport == 8053):
				fields = "GFW-IOC\tDNS audit.example\tlog\t1"
				once = true
			case rule == "dns-lan" && dport == 8044:
				fields = "GFW-IOC\tIP 192.0.2.43/32\tlog\t1"
				once = true
			case rule == "profiles" && l7 == "sni":
				fields = "GFW-TLS\t" + profileTLSAlert(sport) + "\tlog\t1"
			case rule == "tls" && l7 == "sni":
				sids := "4000000111"
				if sport == 8070 {
					sids += ",4000000112"
				}
				fields = "GFW-TLS\tSID " + sids + "\tlog\t1"
			case rule == "web" && l7 == "uri":
				sids := "4000000131"
				if sport == 8060 {
					sids = "4000000131,4000000121,4000000132,4000000122"
				} else if sport == 8061 {
					sids += ",4000000132"
				}
				fields = "GFW-HTTP\tSID " + sids + "\tlog\t1"
			case rule == "web" && l7 == "host":
				sids := "4000000121"
				if sport == 8060 || sport == 8063 {
					sids += ",4000000122"
				}
				fields = "GFW-HTTP\tSID " + sids + "\tlog\t1"
			case rule == "web-reply" && l7 == "file":
				h := sha256.Sum256(bytes.Repeat([]byte("gfw-test"), 512))
				if dport != 8060 {
					h = sha256.Sum256(httpBody(dport))
				}
				fields = "GFW-IOC\tSHA256 " + base64.RawURLEncoding.EncodeToString(h[:]) + "\tlog\t1"
			}
		}
		if native && (rule == "ips-request" || rule == "ips-return") {
			action = "drop"
			sid := "1002001"
			if side == "lan" {
				sid = "1002002"
			}
			fields = "GFW-IPS\tSID " + sid + "\tdrop\t1"
		}
		src, dst, blocked := "192.0.2.2", "198.51.100.2", "198.51.100.3"
		if routed {
			src, dst, blocked = "10.50.0.2", "10.2.0.15", "10.2.0.16"
		}
		if side == "lan" {
			src, dst = dst, src
		} else if rule == "dns-deny-wan" {
			dst = blocked
		}
		key := fmt.Sprintf("%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s", rule, side, src, dst, proto, sport, dport, action, fields)
		expected[key+proof] = once
	}
	for i := 0; i < aclCount; i++ {
		action := "drop"
		if i%32 == 31 {
			action = "egress"
		}
		add(fmt.Sprintf("acl%05d", i), "wan", 17, 8077, 10000+i, action, "", true)
	}
	add("dns-deny-wan", "wan", 17, 8045, 53, "drop", "drop", true)
	add("dns-deny-lan", "lan", 17, 53, 8053, "drop", "drop", true)
	add("ips-request", "wan", 17, 8052, 9002, "egress", "", true)
	add("ips-response", "wan", 17, 8054, 9003, "egress", "", true)
	add("ips-return", "lan", 17, 9003, 8054, "egress", "", true)
	if os.Getenv("GFW_LAB_L7_HOSTS") == "1" {
		for port := 8100; port <= 8117; port++ {
			if port%10 > 7 {
				continue
			}
			add("profiles", "wan", 6, port, 8444, "egress", "", false)
			add("web-reply", "lan", 6, 8444, port, "egress", "", false)
		}
		if os.Getenv("GFW_LAB_L7_APPS") != "" {
			perProtocol := 12
			if os.Getenv("GFW_LAB_L7_DEFAULTS") == "1" {
				perProtocol = 16
			}
			for _, base := range []int{8120, 8140} {
				for port := base; port < base+perProtocol; port++ {
					add("profiles", "wan", 6, port, 8444, "egress", "", false)
					if profileTLSAlert(port) != "" {
						add("profiles", "wan", 6, port, 8444, "egress", "sni", true)
					}
					add("web-reply", "lan", 6, 8444, port, "egress", "", false)
				}
			}
		}
		verifyHostProfiles(t, ctx, d, st.Run)
	}
	add("@default", "wan", 17, 8055, 9004, "drop", "", true)
	if routed {
		add("@state", "lan", 17, 9003, 8057, "drop", "", true)
	}
	// verifyDirectDNS checks DNS controls and load separately, including
	// one-flow runs that reuse 8044. TCP segmentation can vary.
	add("dns-wan", "wan", 17, 8044, 53, "egress", "log", false)
	add("dns-wan", "wan", 17, 8053, 53, "egress", "log", true)
	add("dns-lan", "lan", 17, 53, 8044, "egress", "allow", false)
	if flows, _ := strconv.Atoi(os.Getenv("GFW_RATE_FLOWS")); flows > 1 && os.Getenv("RATES") != "" {
		if flows > 256 {
			t.Fatal("too many test flows")
		}
		for i := range flows {
			add("dns-wan", "wan", 17, 20000+i, 53, "egress", "log", false)
			add("dns-lan", "lan", 17, 53, 20000+i, "egress", "allow", false)
		}
	}
	if os.Getenv("GFW_LAB_TLS") == "1" {
		for port := 8070; port <= 8075; port++ {
			add("tls", "wan", 6, port, 443, "egress", "", false)
			add("web-reply", "lan", 6, 443, port, "egress", "", false)
			if port < 8072 {
				add("tls", "wan", 6, port, 443, "egress", "sni", true)
			}
		}
	}
	add("web", "wan", 6, 8060, 8080, "egress", "", false)
	add("web-reply", "lan", 6, 8080, 8060, "egress", "", false)
	if index {
		add("web-reply", "lan", 6, 8080, 8060, "egress", "file", true)
		if os.Getenv("GFW_LAB_HTTP_CAPTURE") == "1" {
			for port := 8061; port <= 8063; port++ {
				add("web", "wan", 6, port, 8080, "egress", "", false)
				add("web-reply", "lan", 6, 8080, port, "egress", "", false)
				if port != 8062 {
					add("web-reply", "lan", 6, 8080, port, "egress", "file", true)
				}
			}
			if host := os.Getenv("GFW_LAB_HOST"); host == "7" || host == "8" {
				if host == "8" {
					add("web", "wan", 6, 8063, 8080, "egress", "host", true)
				}
				for port := 8060; port <= 8061; port++ {
					if port == 8060 && os.Getenv("GFW_LAB_URI") == "1" {
						continue
					}
					add("web", "wan", 6, port, 8080, "egress", "host", true)
				}
				if os.Getenv("GFW_LAB_URI") == "1" {
					for port := 8060; port <= 8062; port++ {
						add("web", "wan", 6, port, 8080, "egress", "uri", true)
					}
				}
			}
			verifyTCP(t, ctx, d, st.Run, false)
			if os.Getenv("GFW_LAB_TLS") == "1" {
				verifyTCP(t, ctx, d, st.Run, true)
			}
		}
	}

	query := fmt.Sprintf(`WITH splitByChar('|', flow_id) AS f
 SELECT rule, direction, src, dst, proto, sport, dport, action, f[3], f[5], f[11], f[12]%s, count()
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%s-v-')
 GROUP BY rule, direction, src, dst, proto, sport, dport, action, f[3], f[5], f[11], f[12]%s
 FORMAT TabSeparated`, stageSelect, st.Run, stageGroup)
	body := directQuery(t, ctx, d, query)
	defer body.Close()
	rows := bufio.NewScanner(body)
	var total, unexpected, state, icmp uint64
	paired := os.Getenv("GFW_LAB_PAIR") == "1"
	var shards [2]inspectionShard
	var shadow [2][2]uint64 // WAN/LAN by UDP (checked) and TCP (skipped)
	var sample string
	for rows.Scan() {
		line := rows.Text()
		i := strings.LastIndexByte(line, '\t')
		if i < 0 {
			t.Fatalf("direct ClickHouse rule row: %.160q", line)
		}
		key := line[:i]
		once, ok := expected[key]
		n, err := strconv.ParseUint(line[i+1:], 10, 64)
		if err != nil || n == 0 {
			t.Fatalf("direct unexpected rule or count: %.160q", line)
		}
		if !ok || once && n != 1 {
			// Report state errors and ICMP together even if ClickHouse
			// returns unrelated failures first. None are permitted.
			if sample == "" {
				sample = line
			}
			unexpected += n
			if strings.HasPrefix(key, "@state\t") {
				state += n
			}
			if cols := strings.SplitN(key, "\t", 6); len(cols) >= 5 && cols[4] == "1" {
				icmp += n
			}
		}
		if (native || os.Getenv("GFW_LAB_SHADOW") == "1") && ok {
			cols := strings.Split(key, "\t")
			if paired {
				recordShard(t, &shards, cols, n)
			}
			if cols[7] == "egress" || (native && cols[8] == "GFW-IPS") {
				side, proto := 0, 0
				if cols[1] == "lan" {
					side = 1
				}
				if cols[4] == "6" {
					proto = 1
				}
				shadow[side][proto] += n
			}
		}
		delete(expected, key)
		total += n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if unexpected != 0 {
		t.Fatalf("direct unexpected rules or counts rows=%d @state=%d icmp=%d missing=%d sample=%.140q", unexpected, state, icmp, len(expected), sample)
	}
	for key := range expected {
		t.Fatalf("direct missing %d rule tuples, e.g. %q", len(expected), key)
	}
	if total != st.Audit.RingRows {
		t.Fatalf("direct grouped rows=%d want=%d", total, st.Audit.RingRows)
	}
	if stages {
		t.Logf("direct decisions v1 rows=%d rev217=%d rev218=%d mismatches=0", total, boundary, total-boundary)
	}
	if paired {
		verifyShards(t, shards)
	}
	if native || os.Getenv("GFW_LAB_SHADOW") == "1" {
		stats, err := os.ReadFile("/run/gfw-fast/shadow-stats")
		if err != nil {
			t.Fatal(err)
		}
		for i, side := range []string{"wan", "lan"} {
			if native {
				// TCP is filtered by the ACL. Only UDP enters the native
				// literal program, including both confirmed IPS drops.
				shadow[i][1] = 0
			}
			want := fmt.Sprintf("GFW shadow %s checked %d skipped %d would-drop 1", side, shadow[i][0], shadow[i][1])
			if !strings.Contains(string(stats), "\n"+want+"\n") {
				t.Fatalf("direct shadow mismatch against ClickHouse, want %s", want)
			}
			t.Log("direct shadow matched", want)
		}
	}
}

// A collector serial is assigned after the VPP ring. Check the independent
// UDP send ledger too, so missing observations before serialization cannot
// pass simply because the remaining WAL is contiguous.
type directDNSPlan struct {
	relayUnsent  uint64
	flows        int
	tx, received [2]uint64 // WAN queries and LAN replies, respectively
	sent         [2][]uint64
	// Indexed by DNS ID * flows + flow. rate.c stamps seq/flows into a
	// 16-bit field. Wraps and repeated runs increase multiplicity. The
	// opt-in identity ledger independently checks the full QNAME counters.
	ids      [2][]uint32
	partial  [2]bool
	identity *directIdentity
}

// rate.c appends one request and one reply bitmap per run. Count the bits
// independently of stdout, including sparse replies after a downstream loss.
func readDirectMap(maps io.Reader, attempts, planned, flows int, ids []uint32) ([]uint64, error) {
	var block [32 << 10]byte
	byFlow := make([]uint64, flows)
	for base := 0; base < planned; base += len(block) * 8 {
		b := block[:min(len(block), (planned-base+7)/8)]
		if _, err := io.ReadFull(maps, b); err != nil {
			return nil, err
		}
		for i, v := range b {
			for ; v != 0; v &= v - 1 {
				seq := base + i*8 + bits.TrailingZeros8(v)
				if seq >= attempts {
					return nil, fmt.Errorf("unsent sequence %d in send map", seq)
				}
				ids[seq%(flows<<16)]++
				byFlow[seq%flows]++
			}
		}
	}
	return byFlow, nil
}

func readDirectRates(log, maps io.Reader, rates []string, flows int) (*directDNSPlan, error) {
	return readDirectRatePlan(log, maps, rates, flows, false)
}

func readDirectRatePlan(log, maps io.Reader, rates []string, flows int, identity bool) (*directDNSPlan, error) {
	return readDirectLedger(log, maps, rates, flows, identity, false)
}

func readDirectLedger(log, maps io.Reader, rates []string, flows int, identity, remote bool) (*directDNSPlan, error) {
	if flows < 1 || flows > 256 {
		return nil, fmt.Errorf("invalid flow count %d", flows)
	}
	p := &directDNSPlan{flows: flows}
	if identity {
		if maps == nil || len(rates) == 0 {
			return nil, fmt.Errorf("direct identity requires rates and GFW_RATE_MAPS=1")
		}
		p.identity = new(directIdentity)
	}
	for side := range p.sent {
		p.sent[side] = make([]uint64, flows)
	}
	rows := bufio.NewScanner(log)
	for _, rate := range rates {
		if !rows.Scan() {
			return nil, fmt.Errorf("missing rate result for %q", rate)
		}
		fields := make(map[string]string)
		for _, field := range strings.Fields(rows.Text()) {
			k, v, ok := strings.Cut(field, "=")
			if !ok || v == "" || fields[k] != "" {
				return nil, fmt.Errorf("invalid rate field %q", field)
			}
			fields[k] = v
		}
		values := make(map[string]uint64)
		for _, k := range []string{"mbps", "seconds", "flows", "planned", "unsent", "q_tx", "r_tx", "q_unique", "r_unique", "q_txerr", "r_txerr"} {
			v, err := strconv.ParseUint(fields[k], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid rate %s: %w", k, err)
			}
			values[k] = v
		}
		mbps, seconds, planned := values["mbps"], values["seconds"], values["planned"]
		if fmt.Sprintf("%d:%d", mbps, seconds) != rate || values["flows"] != uint64(flows) ||
			mbps > 10000 || seconds > 3600 || planned != mbps*1000000*seconds/(1428*8) || planned < uint64(flows) ||
			values["q_tx"]+values["q_txerr"]+values["unsent"] != planned ||
			values["r_tx"]+values["r_txerr"] != values["q_unique"] {
			return nil, fmt.Errorf("inconsistent rate result for %q", rate)
		}
		limit := int(planned - values["unsent"])
		if remote && identity {
			// A relay forwards the original sequence. Ingress loss can
			// leave holes anywhere, including before a valid final ID.
			// Count every sent bit, then fail the incomplete trial even
			// if ClickHouse matches every packet that reached VPP.
			limit = int(planned)
			p.relayUnsent += planned - values["q_tx"]
		}
		var trial *directTrial
		if identity {
			var err error
			trial, err = p.identity.addTrial(fields["tag"], values)
			if err != nil {
				return nil, fmt.Errorf("identity for %q: %w", rate, err)
			}
		}
		for side, prefix := range []string{"q", "r"} {
			period := flows << 16
			if need := min(limit, period) - len(p.ids[side]); need > 0 {
				p.ids[side] = append(p.ids[side], make([]uint32, need)...)
			}
			var mapped []uint64
			if maps != nil {
				var err error
				source := maps
				if trial != nil {
					source, err = trial.readSent(maps, side, values[prefix+"_tx"])
					if err != nil {
						return nil, fmt.Errorf("%s identity map for %q: %w", prefix, rate, err)
					}
				}
				mapped, err = readDirectMap(source, limit, int(planned), flows, p.ids[side])
				if err != nil {
					return nil, fmt.Errorf("%s send map for %q: %w", prefix, rate, err)
				}
			}
			byFlow := strings.Split(fields[prefix+"_by_flow"], ",")
			if len(byFlow) != flows {
				return nil, fmt.Errorf("missing %s flow counts for %q", prefix, rate)
			}
			var tx uint64
			for i, field := range byFlow {
				n, err := strconv.ParseUint(field, 10, 32)
				if err != nil || n > uint64((limit+flows-1-i)/flows) || mapped != nil && mapped[i] != n {
					return nil, fmt.Errorf("invalid %s flow %d for %q", prefix, i, rate)
				}
				p.sent[side][i] += n
				tx += n
			}
			if values[prefix+"_tx"] != tx {
				return nil, fmt.Errorf("%s flow counts disagree with TX for %q", prefix, rate)
			}
			p.tx[side] += tx
			p.received[side] += values[prefix+"_unique"]
			if maps != nil {
				continue
			}
			// A lost query produces no response. Unless all sequences
			// were sent, only upper bounds per ID are known from stdout.
			p.partial[side] = p.partial[side] || tx != uint64(limit)
			for i := range min(limit, period) {
				p.ids[side][i] += uint32(1 + (limit-1-i)/period)
			}
		}
	}
	if rows.Scan() {
		return nil, fmt.Errorf("unexpected extra rate result")
	}
	if maps != nil {
		if _, err := io.ReadFull(maps, make([]byte, 1)); err != io.EOF {
			return nil, fmt.Errorf("extra data or read failure in send maps")
		}
	}
	return p, rows.Err()
}

// Both senders must use unconnected DF IPv4 UDP sockets. Older Linux
// kernels increment inet_id on connected sockets even when DF is set.
// Verify the five direct.py controls and all load traces independently.
func directDNSTrace(side, size, id int) string {
	var ip [40]byte
	ip[0], ip[6], ip[9] = 0x45, 0x40, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(size))
	binary.BigEndian.PutUint16(ip[22-2*side:], 53)
	binary.BigEndian.PutUint16(ip[28:], uint16(id))
	ip[30] = byte(side << 7)
	return traffic.HeaderTrace(ip[:])
}

func directDNSControls() map[string]uint16 {
	controls := map[string]uint16{}
	for side, ports := range [][]uint16{{8044, 8045, 8053}, {8044, 8053}} {
		for _, port := range ports {
			controls[directDNSTrace(side, 59+16*side, int(port))] = port
		}
	}
	return controls
}

func (p *directDNSPlan) checkDNS(data io.Reader) (string, error) {
	controls := directDNSControls()
	traceIDs := [2]map[string]int{}
	var got [2][]uint64
	for side := range p.ids {
		got[side] = make([]uint64, p.flows)
		n := (len(p.ids[side]) + p.flows - 1) / p.flows
		traceIDs[side] = make(map[string]int, n)
		for id := range n {
			traceIDs[side][directDNSTrace(side, 1428, id)] = id
		}
	}
	var observed, unknown, excess [2]uint64
	rows := bufio.NewScanner(data)
	rows.Buffer(nil, 16<<20)
	var ports []uint16
	for rows.Scan() {
		row := strings.SplitN(rows.Text(), "\t", 4)
		if len(row) != 4 || (row[0] != "lan" && row[0] != "wan") || json.Unmarshal([]byte(row[3]), &ports) != nil || len(ports) == 0 {
			return "", fmt.Errorf("invalid DNS result: %.120q", rows.Text())
		}
		side := 0
		if row[0] == "lan" {
			side = 1
		}
		trace := row[2]
		if row[1] != "1428" {
			if len(ports) != 1 || controls[trace] != ports[0] || row[1] != strconv.Itoa(59+16*side) || directDNSTrace(side, 59+16*side, int(ports[0])) != trace {
				return "", fmt.Errorf("invalid DNS control count or DF header: %.120q", rows.Text())
			}
			delete(controls, trace)
			continue
		}
		id, known := traceIDs[side][trace]
		for _, port := range ports {
			i := int(port) - 20000
			if p.flows == 1 && port == 8044 {
				i = 0
			} else if p.flows == 1 || i < 0 || i >= p.flows {
				return "", fmt.Errorf("unexpected DNS load port %d", port)
			}
			got[side][i]++
			observed[side]++
			index := id*p.flows + i
			if !known {
				unknown[side]++
			} else if index >= len(p.ids[side]) || p.ids[side][index] == 0 {
				excess[side]++
			} else {
				p.ids[side][index]--
			}
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return p.dnsReport(got, observed, unknown, excess, len(controls))
}

func (p *directDNSPlan) dnsReport(got [2][]uint64, observed, unknown, excess [2]uint64, missingControls int) (string, error) {
	badFlows := 0
	for side, counts := range got {
		for i, n := range counts {
			if n != p.sent[side][i] {
				badFlows++
			}
		}
	}
	unexpected := unknown[0] + unknown[1] + excess[0] + excess[1]
	detail := fmt.Sprintf("flows=%d wan_tx=%d wan_logged=%d wan_received=%d lan_tx=%d lan_logged=%d lan_received=%d wrong_flow_counts=%d missing_controls=%d unexpected_traces=%d partial_id_sets=%v",
		p.flows, p.tx[0], observed[0], p.received[0], p.tx[1], observed[1], p.received[1], badFlows, missingControls, unexpected, p.partial)
	if badFlows != 0 || missingControls != 0 || unexpected != 0 {
		detail += fmt.Sprintf("\ndirect DNS unknown_wan=%d unknown_lan=%d excess_wan=%d excess_lan=%d", unknown[0], unknown[1], excess[0], excess[1])
		return detail, fmt.Errorf("VPP observations disagree with UDP sends")
	}
	return detail, nil
}

func verifyDirectDNS(t *testing.T, ctx context.Context, d traffic.Destination, run string) {
	t.Helper()
	rates := strings.Fields(os.Getenv("RATES"))
	flows := 1
	var input io.Reader = strings.NewReader("")
	var maps io.Reader
	if len(rates) > 0 {
		if f := os.Getenv("GFW_RATE_FLOWS"); f != "" {
			flows, _ = strconv.Atoi(f)
		}
		log, err := os.Open("/tmp/rate.log")
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		input = log
		if os.Getenv("GFW_RATE_MAPS") == "1" {
			sent, err := os.Open("/tmp/rate.sent")
			if err != nil {
				t.Fatal(err)
			}
			defer sent.Close()
			maps = sent
		}
	}
	var p *directDNSPlan
	var err error
	if os.Getenv("GFW_LAB_LCP") == "1" {
		if len(rates) != 0 || os.Getenv("GFW_LAB_REMOTE") == "1" || os.Getenv("GFW_LAB_IDENTITY") != "1" {
			t.Fatal("routed lab expects only direct DNS controls")
		}
		// An empty set of rate trials still requires all five controls
		// exactly once. Any rate token or unrelated DNS record must fail.
		p = &directDNSPlan{flows: 1, identity: new(directIdentity)}
		p.sent = [2][]uint64{{0}, {0}}
	} else {
		p, err = readDirectLedger(input, maps, rates, flows, os.Getenv("GFW_LAB_IDENTITY") == "1", os.Getenv("GFW_LAB_REMOTE") == "1")
	}
	if err != nil {
		t.Fatalf("direct rate: %v", err)
	}
	if p.identity != nil {
		body := directQuery(t, ctx, d, directIdentityQuery(run, os.Getenv("GFW_LAB_L7_CACHE") == "1"))
		defer body.Close()
		detail, identity, err := p.checkIdentities(body)
		t.Logf("direct DNS %s", detail)
		t.Logf("direct identity %s", identity)
		if err != nil {
			t.Errorf("direct identity: %v", err)
		}
		return
	}
	// Preserve every occurrence while grouping repeated digests. The trace
	// never substitutes for the unique event ID checked by verifyDirectRows.
	query := fmt.Sprintf(`SELECT direction, ifNull(bytes,0), splitByChar('|', flow_id)[7] AS digest,
 groupArray(if(direction='wan', sport, dport))
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%s-v-')
 AND proto=17 AND (sport=53 OR dport=53)
 GROUP BY direction, bytes, digest FORMAT TabSeparated`, run)
	body := directQuery(t, ctx, d, query)
	defer body.Close()
	detail, err := p.checkDNS(body)
	t.Logf("direct DNS %s", detail)
	if err != nil {
		t.Errorf("direct DNS: %v", err)
	}
}

func TestDirectDNSReconciliation(t *testing.T) {
	// First rate at 1 Mbps: 87 requests, missing query #5 at the far
	// endpoint, 86 replies sent, one reply lost after VPP. The journal
	// can still account for every actual send in both directions.
	const flows = 64
	var controls, packets strings.Builder
	var log string
	var evidence []byte
	for side, dir := range []string{"wan", "lan"} {
		for _, port := range [][]int{{8044, 8045, 8053}, {8044, 8053}}[side] {
			fmt.Fprintf(&controls, "%s\t%d\t%s\t[%d]\n", dir, 59+16*side, directDNSTrace(side, 59+16*side, port), port)
		}
		var n [flows]int
		var m [11]byte
		for seq := range 87 {
			if side == 1 && seq == 5 {
				continue
			}
			m[seq>>3] |= 1 << (seq % 8)
			n[seq%flows]++
			fmt.Fprintf(&packets, "%s\t1428\t%s\t[%d]\n", dir, directDNSTrace(side, 1428, seq/flows), 20000+seq%flows)
		}
		evidence = append(evidence, m[:]...)
		log += fmt.Sprintf(" %s_by_flow=%s", []string{"q", "r"}[side], strings.ReplaceAll(strings.Trim(fmt.Sprint(n), "[]"), " ", ","))
	}
	log = "mbps=1 seconds=1 flows=64 planned=87 unsent=0 q_tx=87 r_tx=86 q_unique=86 r_unique=85 q_txerr=0 r_txerr=0" + log + "\n"
	ch := controls.String() + packets.String()
	ledger := string(evidence)
	var connected [40]byte
	connected[0], connected[5], connected[6], connected[9], connected[23] = 0x45, 1, 0x40, 17, 53
	binary.BigEndian.PutUint16(connected[2:], 1428)
	for name, tc := range map[string]struct {
		log, maps, rows string
		runs            int
		wantOK          bool
	}{
		"downstream-loss":             {log, ledger, ch, 1, true},
		"repeated-rates":              {log + log, ledger + ledger, ch + packets.String(), 2, true},
		"missing-run":                 {log, ledger, ch, 2, false},
		"short-map":                   {log, ledger[:21], ch, 1, false},
		"stale-map":                   {log, ledger + "x", ch, 1, false},
		"missing-control":             {log, ledger, packets.String(), 1, false},
		"ring-overflow":               {log, ledger, ch[:strings.LastIndexByte(strings.TrimSpace(ch), '\n')+1], 1, false},
		"wrong-flow":                  {log, ledger, strings.Replace(ch, "[20000]", "[20001]", 1), 1, false},
		"nonzero-ip-id":               {log, ledger, strings.Replace(ch, directDNSTrace(0, 1428, 0), traffic.HeaderTrace(connected[:]), 1), 1, false},
		"balanced-loss-and-duplicate": {log, ledger, strings.Replace(ch, directDNSTrace(0, 1428, 0), directDNSTrace(0, 1428, 1), 1), 1, false},
		"wrong-sparse-reply":          {log, ledger, strings.Replace(ch, directDNSTrace(1, 1428, 1)+"\t[20005]", directDNSTrace(1, 1428, 0)+"\t[20005]", 1), 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := readDirectRates(strings.NewReader(tc.log), strings.NewReader(tc.maps), []string{"1:1", "1:1"}[:tc.runs], flows)
			var detail string
			if err == nil {
				detail, err = p.checkDNS(strings.NewReader(tc.rows))
			}
			if (err == nil) != tc.wantOK {
				t.Fatalf("%v %s", err, detail)
			}
			if name == "nonzero-ip-id" && !strings.Contains(detail, "unknown_wan=1 unknown_lan=0 excess_wan=0 excess_lan=0") {
				t.Fatal(detail)
			}
		})
	}
}

func TestDirectMapWrap(t *testing.T) {
	// The same DNS ID on the same port may legitimately occur twice.
	const period = 64 << 16
	m := make([]byte, period/8+1)
	m[0], m[period/8] = 1, 1
	ids := make([]uint32, period)
	byFlow, err := readDirectMap(strings.NewReader(string(m)), period+1, period+1, 64, ids)
	if err != nil || byFlow[0] != 2 || ids[0] != 2 {
		t.Fatal(err, byFlow, ids[0])
	}
}

type inspectionShard struct {
	wan, lan, udp, tcp, deny uint64
}

// Rebuild the state-table key from independently read ClickHouse fields.
// Reverse packets must select the very same bucket after inverse NAT.
func recordShard(t *testing.T, shards *[2]inspectionShard, c []string, n uint64) {
	t.Helper()
	var key [38]byte
	key[0] = 4
	switch c[4] {
	case "6":
		key[1] = 6
	case "17":
		key[1] = 17
	default:
		t.Fatal("paired inspection unexpected protocol", c[4])
	}
	for i := 0; i < 2; i++ {
		j := i
		if c[1] == "lan" {
			j ^= 1
		}
		ip, err := netip.ParseAddr(c[2+j])
		port, pe := strconv.ParseUint(c[5+j], 10, 16)
		if err != nil || pe != nil || !ip.Is4() {
			t.Fatal("paired inspection invalid tuple")
		}
		copy(key[2+16*i:], ip.AsSlice())
		binary.BigEndian.PutUint16(key[34+2*i:], uint16(port))
	}
	h := uint32(2166136261)
	for _, b := range key {
		h = (h ^ uint32(b)) * 16777619
	}
	s := &shards[h%2]
	if c[1] == "wan" {
		s.wan += n
	} else {
		s.lan += n
	}
	if c[4] == "6" {
		s.tcp += n
	} else {
		s.udp += n
	}
	if c[7] == "drop" {
		s.deny += n
	}
}

func verifyShards(t *testing.T, shards [2]inspectionShard) {
	t.Helper()
	b, err := os.ReadFile("/run/gfw-fast/pair-stats")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err != nil || len(lines) != 3 {
		t.Fatalf("paired inspection stats: %s (%v)", b, err)
	}
	var calls, claimed, reclaimed, owner, helper, local, join uint64
	if n, err := fmt.Sscanf(lines[0], "GFW pair calls=%d claimed=%d reclaimed=%d owner=%d helper=%d local=%d join_ns=%d",
		&calls, &claimed, &reclaimed, &owner, &helper, &local, &join); err != nil || n != 7 ||
		calls != claimed+reclaimed || owner != shards[0].wan+shards[0].lan || local+helper != shards[1].wan+shards[1].lan ||
		(os.Getenv("GFW_LAB_LCP") != "1" && (claimed == 0 || helper == 0)) {
		t.Fatalf("paired inspection counters: %s", b)
	}
	for i, s := range shards {
		want := fmt.Sprintf("GFW shard id=%d wan=%d lan=%d udp=%d tcp=%d deny=%d", i, s.wan, s.lan, s.udp, s.tcp, s.deny)
		if s.wan == 0 || s.lan == 0 || s.udp == 0 || s.tcp == 0 || s.deny == 0 || lines[i+1] != want {
			t.Fatalf("paired inspection mismatch: %s want %s", lines[i+1], want)
		}
	}
	t.Logf("paired inspection verified helper=%d local=%d owner=%d", helper, local, owner)
}
