package bench

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// Each trial is keyed by its actual 8-byte wire tag. The pending bitmap
// starts as an exact copy of rate.c's successful send ledger, one bit per
// sequence and direction. Retain the original only for sparse trials to
// distinguish an unsent packet from a replay. At 1 Gbit/s for one hour the
// two dense maps together occupy about 75 MiB.
type directTrial struct {
	planned uint32
	pending [2][]byte
	sparse  [2][]byte
}

type directIdentity struct {
	trials map[[8]byte]*directTrial
	bytes  uint64
}

func directHex(s [8]byte) (uint32, bool) {
	var x uint32
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		default:
			return 0, false
		}
		x = x<<4 | uint32(c)
	}
	return x, true
}

func (d *directIdentity) addTrial(tag string, v map[string]uint64) (*directTrial, error) {
	if len(tag) != 8 {
		return nil, fmt.Errorf("missing or malformed tag %q", tag)
	}
	key := [8]byte([]byte(tag))
	if _, ok := directHex(key); !ok || d.trials[key] != nil {
		return nil, fmt.Errorf("noncanonical or repeated tag %q", tag)
	}
	if v["q_unique"] > v["q_tx"] || v["r_unique"] > v["r_tx"] {
		return nil, fmt.Errorf("more unique receives than sends for %s", tag)
	}
	if d.trials == nil {
		d.trials = make(map[[8]byte]*directTrial)
	}
	for _, field := range []string{"q_tx", "r_tx"} {
		n := (v["planned"] + 7) / 8
		d.bytes += n
		if v[field] != v["planned"] {
			d.bytes += n
		}
	}
	if d.bytes > 1<<30 {
		return nil, fmt.Errorf("identity ledger exceeds 1 GiB")
	}
	trial := &directTrial{planned: uint32(v["planned"])}
	d.trials[key] = trial
	return trial, nil
}

func (t *directTrial) readSent(src io.Reader, side int, sent uint64) (io.Reader, error) {
	b := make([]byte, (uint64(t.planned)+7)/8)
	if _, err := io.ReadFull(src, b); err != nil {
		return nil, err
	}
	if side == 1 {
		for i, value := range b {
			if value&^t.pending[0][i] != 0 {
				return nil, fmt.Errorf("reply to unsent sequence in byte %d", i)
			}
		}
	}
	t.pending[side] = b
	if sent != uint64(t.planned) {
		t.sparse[side] = bytes.Clone(b)
	}
	return bytes.NewReader(b), nil
}

// Stream a fixed-width projection without GROUP BY, FINAL or DISTINCT.
// 0/1 = WAN/LAN load, 2/3 = controls, 255 = invalid row. Keep even
// unrelated traffic carrying an identity so a misplaced tag cannot pass.
// The two lengths are checked before padding, and the original lower-case
// octets reach Go unparsed (unhex on invalid input would be ambiguous).
func directIdentityQuery(run string, stages bool) string {
	badWidth := "length(f)>13"
	if stages {
		badWidth = "length(f)!=14"
	}
	return fmt.Sprintf(`WITH splitByChar('|', flow_id) AS f,
 f[13] AS token, direction='lan' AS reply,
 proto=17 AND (sport=53 OR dport=53) AS dns,
 (direction='wan' AND dport=53) OR (reply AND sport=53) AS right_side
 SELECT toUInt8(multiIf(
    NOT dns OR NOT right_side OR %[2]s OR length(f[7])!=32, 255,
    ifNull(bytes,0)=1428 AND length(token)=16 AND action='egress'
      AND rule=if(reply,'dns-lan','dns-wan'), toUInt8(reply),
    ifNull(bytes,0)=if(reply,75,59) AND empty(token), 2+toUInt8(reply),
    255)),
  if(reply,dport,sport),
  toFixedString(substring(token,1,16),16),
  toFixedString(substring(f[7],1,32),32)
 FROM gfw_traffic_v1 WHERE kind='vpp' AND startsWith(event_id,'%[1]s-v-')
 AND (dns OR notEmpty(token) OR %[2]s)
 FORMAT RowBinary`, run, badWidth)
}

const directIdentityWidth = 1 + 2 + 16 + 32

// Keep the independent digest/port histogram and its original report.
// In identity mode compute it during the stream instead of materializing
// groupArray of hundreds of millions of ports in ClickHouse.
func (p *directDNSPlan) checkIdentities(src io.Reader) (string, string, error) {
	controls := directDNSControls()
	var got [2][]uint64
	var traces [2][]string
	for side := range got {
		got[side] = make([]uint64, p.flows)
		traces[side] = make([]string, (len(p.ids[side])+p.flows-1)/p.flows)
		for i := range traces[side] {
			traces[side][i] = directDNSTrace(side, 1428, i)
		}
	}
	var observed, unknown, excess, verified [2]uint64
	var duplicates, unexpected uint64
	var sample string
	buf := make([]byte, directIdentityWidth*8192)
	var carry int
	for {
		n, err := src.Read(buf[carry:])
		data := buf[:carry+n]
		for len(data) >= directIdentityWidth {
			row := data[:directIdentityWidth]
			data = data[directIdentityWidth:]
			side := int(row[0] & 1)
			port := binary.LittleEndian.Uint16(row[1:3])
			if row[0] >= 2 {
				digest := string(row[19:])
				if row[0] > 3 || [16]byte(row[3:19]) != [16]byte{} || !validDirectControl(controls, side, port, digest) {
					return "", "", fmt.Errorf("invalid identity metadata/control kind=%d port=%d token=%.16q", row[0], port, row[3:19])
				}
				delete(controls, digest)
				continue
			}
			observed[side]++
			trial := p.identity.trials[[8]byte(row[3:11])]
			seq, ok := directHex([8]byte(row[11:19]))
			if !ok || trial == nil || seq >= trial.planned {
				return "", "", fmt.Errorf("invalid DNS identity side=%d token=%.16q", side, row[3:19])
			}
			flow := int(seq % uint32(p.flows))
			want := 20000 + flow
			if p.flows == 1 {
				want = 8044
			}
			if int(port) != want {
				return "", "", fmt.Errorf("identity %.16q port=%d want=%d", row[3:19], port, want)
			}
			got[side][flow]++
			id := int(uint16(seq / uint32(p.flows)))
			idx := id*p.flows + flow
			if id >= len(traces[side]) || string(row[19:]) != traces[side][id] {
				unknown[side]++
			} else if idx >= len(p.ids[side]) || p.ids[side][idx] == 0 {
				excess[side]++
			} else {
				p.ids[side][idx]--
			}
			at, bit := seq>>3, byte(1<<(seq&7))
			if trial.pending[side][at]&bit != 0 {
				trial.pending[side][at] &^= bit
				verified[side]++
			} else {
				if old := trial.sparse[side]; old != nil && old[at]&bit == 0 {
					unexpected++
				} else {
					duplicates++
				}
				if sample == "" {
					sample = fmt.Sprintf(" side=%d token=%.16s", side, row[3:19])
				}
			}
		}
		carry = copy(buf, data)
		if err == io.EOF {
			if carry != 0 {
				return "", "", fmt.Errorf("truncated identity row (%d bytes)", carry)
			}
			break
		}
		if err != nil {
			return "", "", err
		}
		if n == 0 {
			return "", "", io.ErrNoProgress
		}
	}
	dns, err := p.dnsReport(got, observed, unknown, excess, len(controls))
	// readDirectMap has already counted every set bit per flow. Only
	// clearing a set bit contributes to verified, at most once.
	missing := p.tx[0] - verified[0] + p.tx[1] - verified[1]
	summary := fmt.Sprintf("tags=%d flows=%d wan_tx=%d wan_verified=%d lan_tx=%d lan_verified=%d duplicates=%d missing=%d unexpected=%d%s",
		len(p.identity.trials), p.flows, p.tx[0], verified[0], p.tx[1], verified[1], duplicates, missing, unexpected, sample)
	if duplicates != 0 || unexpected != 0 || missing != 0 {
		err = fmt.Errorf("full DNS identities disagree with send ledger")
	}
	if p.relayUnsent != 0 {
		summary += fmt.Sprintf(" relay_unsent=%d", p.relayUnsent)
		if err == nil {
			err = fmt.Errorf("external relay did not forward %d planned queries", p.relayUnsent)
		}
	}
	return dns, summary, err
}

func validDirectControl(controls map[string]uint16, side int, port uint16, trace string) bool {
	return port != 0 && controls[trace] == port && directDNSTrace(side, 59+16*side, int(port)) == trace
}

// Synthesize the exact RowBinary response and rate.c ledger without a
// ClickHouse dependency. A lost query after VPP produces no reply send.
func identityFixture(mbps, flows, lost int, tag string) (string, []byte, []byte, []byte) {
	return identityFixtureWithGap(mbps, flows, lost, -1, tag)
}

func identityFixtureWithGap(mbps, flows, lost, gap int, tag string) (string, []byte, []byte, []byte) {
	total := mbps * 1000000 / (1428 * 8)
	counts := fmt.Sprintf("mbps=%d seconds=1 flows=%d planned=%d unsent=0 q_txerr=0 r_txerr=0 tag=%s", mbps, flows, total, tag)
	if gap >= 0 {
		counts = strings.Replace(counts, "unsent=0", "unsent=1", 1)
	}
	var maps, records, controls []byte
	put := func(dst []byte, kind, port int, token, trace string) []byte {
		dst = binary.LittleEndian.AppendUint16(append(dst, byte(kind)), uint16(port))
		dst = append(dst, token...)
		return append(dst, trace...)
	}
	for side, ports := range [][]int{{8044, 8045, 8053}, {8044, 8053}} {
		for _, port := range ports {
			controls = put(controls, side+2, port, strings.Repeat("\x00", 16), directDNSTrace(side, 59+16*side, port))
		}
		m := make([]byte, (total+7)/8)
		byFlow := make([]int, flows)
		sent := 0
		for seq := range total {
			if seq == gap || side == 1 && seq == lost {
				continue
			}
			m[seq>>3] |= 1 << (seq & 7)
			byFlow[seq%flows]++
			sent++
			port := 20000 + seq%flows
			if flows == 1 {
				port = 8044
			}
			records = put(records, side, port, fmt.Sprintf("%s%08x", tag, seq), directDNSTrace(side, 1428, seq/flows))
		}
		maps = append(maps, m...)
		received := sent
		if side == 0 && lost >= 0 {
			received--
		}
		prefix := []string{"q", "r"}[side]
		counts += fmt.Sprintf(" %s_tx=%d %s_unique=%d %s_by_flow=%s", prefix, sent, prefix, received, prefix,
			strings.ReplaceAll(strings.Trim(fmt.Sprint(byFlow), "[]"), " ", ","))
	}
	return counts + "\n", maps, records, controls
}

func TestExternalRelayGap(t *testing.T) {
	log, maps, rows, controls := identityFixtureWithGap(1, 64, -1, 5, "abcd0123")
	parse := func(remote bool, bits []byte) (*directDNSPlan, error) {
		return readDirectLedger(strings.NewReader(log), bytes.NewReader(bits), []string{"1:1"}, 64, true, remote)
	}
	if _, err := parse(false, maps); err == nil {
		t.Fatal("local generator accepted an ID beyond the attempted prefix")
	}
	for _, invalid := range []int{5, 87} {
		bad := bytes.Clone(maps)
		bad[invalid/8] |= 1 << (invalid % 8)
		if _, err := parse(true, bad); err == nil {
			t.Fatal("inconsistent or out-of-range relay bit", invalid)
		}
	}
	for _, missing := range []int{0, 1} {
		p, err := parse(true, maps)
		if err != nil {
			t.Fatal(err)
		}
		data := append(bytes.Clone(controls), rows[missing*directIdentityWidth:]...)
		_, detail, err := p.checkIdentities(bytes.NewReader(data))
		if err == nil || !strings.Contains(detail, fmt.Sprintf("duplicates=0 missing=%d unexpected=0 relay_unsent=1", missing)) ||
			!strings.Contains(detail, "lan_verified=86") {
			t.Fatalf("wrong relay gap accounting %q %v", detail, err)
		}
	}
}

func TestDirectIdentity(t *testing.T) {
	log, maps, rows, controls := identityFixture(1, 64, 5, "abcd0123")
	log2, maps2, rows2, _ := identityFixture(1, 64, -1, "abcd0124")
	check := func(log string, maps, data []byte, runs int, want bool) {
		t.Helper()
		p, err := readDirectRatePlan(strings.NewReader(log), bytes.NewReader(maps), []string{"1:1", "1:1"}[:runs], 64, true)
		var dns, summary string
		if err == nil {
			dns, summary, err = p.checkIdentities(iotest.HalfReader(bytes.NewReader(data)))
		}
		if want != (err == nil) {
			t.Fatalf("want success=%t, err=%v %s %s", want, err, dns, summary)
		}
		if want && (!strings.Contains(dns, "partial_id_sets=[false false]") ||
			!strings.Contains(summary, "duplicates=0 missing=0 unexpected=0")) {
			t.Fatalf("missing success report: %s %s", dns, summary)
		}
	}
	complete := append(bytes.Clone(controls), rows...)
	check(log, maps, complete, 1, true)
	bothMaps := append(bytes.Clone(maps), maps2...)
	check(log+log2, bothMaps, append(bytes.Clone(rows2), complete...), 2, true)
	check(log+log, append(bytes.Clone(maps), maps...), append(bytes.Clone(rows), complete...), 2, false)
	check(log+log2, bothMaps, append(bytes.ReplaceAll(rows2, []byte("abcd0124"), []byte("abcd0123")), complete...), 2, false)
	check(log, maps, rows, 1, false)
	check(log, maps, complete[:len(complete)-1], 1, false)
	check(log, maps, complete[:len(complete)-directIdentityWidth], 1, false)
	check(log, nil, complete, 1, false)
	check(strings.Replace(log, "q_unique=86", "q_unique=88", 1), maps, complete, 1, false)
	for _, tag := range []string{"", "123", "ABCD0123", "abcd01234", "abcd012g"} {
		check(strings.Replace(log, "abcd0123", tag, 1), maps, complete, 1, false)
	}
	if _, err := readDirectRatePlan(strings.NewReader(log), nil, []string{"1:1"}, 64, true); err == nil {
		t.Fatal("missing send maps accepted")
	}
	for name, replace := range map[string]func([]byte){
		"invalid-selector": func(r []byte) { r[0] = 255 },
		"wrong-side":       func(r []byte) { r[0] = 1 },
		"uppercase-tag":    func(r []byte) { r[3] = 'A' },
		"unknown-tag":      func(r []byte) { r[3] = 'f' },
		"uppercase-seq":    func(r []byte) { r[18] = 'A' },
		"outside-plan":     func(r []byte) { copy(r[11:], "ffffffff") },
		"wrong-port":       func(r []byte) { r[1]++ },
		"wrong-trace":      func(r []byte) { r[19] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			corrupt := bytes.Clone(complete)
			replace(corrupt[len(controls):])
			check(log, maps, corrupt, 1, false)
		})
	}
	bad := bytes.Clone(complete)
	bad[3] = '0'
	check(log, maps, bad, 1, false)
}

func TestDirectIdentityWrap(t *testing.T) {
	// On a single port seq 0 and 65536 have exactly the same legacy
	// header digest. Replacing the latter with the former preserves every
	// previous counter, flow, digest, direction and byte length.
	log, maps, rows, controls := identityFixture(750, 1, -1, "ff000000")
	for _, replay := range []bool{false, true} {
		p, err := readDirectRatePlan(strings.NewReader(log), bytes.NewReader(maps), []string{"750:1"}, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		if replay {
			copy(rows[65536*directIdentityWidth:], rows[:directIdentityWidth])
		}
		dns, summary, err := p.checkIdentities(io.MultiReader(bytes.NewReader(rows), bytes.NewReader(controls)))
		if replay != (err != nil) || !strings.Contains(dns, "unexpected_traces=0") ||
			replay && !strings.Contains(summary, "duplicates=1 missing=1 unexpected=0") {
			t.Fatalf("replay=%t err=%v %s %s", replay, err, dns, summary)
		}
	}
	for _, n := range []uint32{0, 0x7fffffff, 0x80000000, 0xffffffff} {
		s := fmt.Sprintf("%08x", n)
		if value, ok := directHex([8]byte([]byte(s))); !ok || value != n {
			t.Fatal("failed to decode", strconv.Quote(s))
		}
	}
}
