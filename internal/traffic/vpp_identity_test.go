package traffic

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vppIdentityFixture(side byte) []byte {
	row := dpiFixture(7, 2-side)
	row[1] = side
	binary.BigEndian.PutUint16(row[4:], 1428)
	binary.BigEndian.PutUint16(row[114:], 1428)
	binary.BigEndian.PutUint16(row[40+2*side:], 20000)
	binary.BigEndian.PutUint16(row[42-2*side:], 53)
	binary.BigEndian.PutUint32(row[12:], 0xfedcba01)
	binary.BigEndian.PutUint32(row[16:], 0x80000000)
	copy(row[20:], "GID1")
	return row
}

func TestVPPIdentityFrame(t *testing.T) {
	row := vppIdentityFixture(0)
	if _, err := decodeVPP(row, 1); (err == nil) != vppIdentityEnabled {
		t.Fatal("version 7 build gate", err)
	}
	if !vppIdentityEnabled {
		if _, err := decodeVPP(dpiFixture(7, 0), 1); err == nil {
			t.Fatal("untagged version 7 accepted")
		}
		return
	}
	for _, mutate := range []func([]byte){
		func(r []byte) { clear(r[12:24]) },
		func(r []byte) { r[23] = '2' },
		func(r []byte) { r[5]-- },
		func(r []byte) { r[43] = 54 },
		func(r []byte) { r[3], r[113] = 6, 6 },
		func(r []byte) { r[0] = 5 },
	} {
		bad := bytes.Clone(row)
		mutate(bad)
		if _, err := decodeVPP(append(bytes.Clone(row), bad...), 1); err == nil {
			t.Fatal("invalid second record accepted")
		}
	}
	for _, variant := range []string{"zero", "ipv6", "other", "acl-denied"} {
		r := bytes.Clone(row)
		want := "fedcba0180000000"
		switch variant {
		case "zero":
			clear(r[12:20])
			want = "0000000000000000"
		case "ipv6":
			r[2], r[112] = 6, 6 // even a literal GID1 is part of the address
			want = ""
		case "other":
			r = dpiFixture(7, 2)
			want = ""
		case "acl-denied":
			r[6] = 2
			clear(r[112:])
		}
		events, err := decodeVPP(r, 1)
		if err != nil {
			t.Fatal(variant, err)
		}
		raw := appendRow(nil, &events[0])
		e, rest, err := readRow(raw)
		if err != nil || len(rest) != 0 {
			t.Fatal(variant, err)
		}
		parts := strings.Split(e.FlowID, "|")
		if want == "" && len(parts) != 12 || want != "" && (len(parts) != 13 || parts[12] != want) {
			t.Fatal(variant, parts)
		}
		e.unpackFlow()
		if e.identity.present() != (want != "") || !bytes.Equal(appendRow(nil, &e), raw) {
			t.Fatal(variant, "identity did not round-trip")
		}
	}
	for _, invalid := range []string{"", "abcdef", "fffffffffffffffff", "ABCDEF0123456789", "abcdef01g3456789", "abcdef0123456789|"} {
		e := Event{Kind: "vpp", FlowID: "||DNS||test|||0||||1|" + invalid}
		e.unpackFlow()
		if e.identity.present() {
			t.Fatal("invalid text identity", invalid)
		}
	}
}

func TestVPPIdentityWAL(t *testing.T) {
	t.Setenv("GFW_PACKET_WAL", "segments")
	dir := t.TempDir()
	lock, err := os.Create(filepath.Join(dir, "collector.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	c := &Collector{owner: lock, walDir: dir, run: strings.Repeat("c", 32)}
	lanes, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	for _, lane := range lanes.Queues {
		lane.SetAuditReady(true)
	}
	frame := append(vppIdentityFixture(0), vppIdentityFixture(1)...)
	if !vppIdentityEnabled {
		// The production build still accepts ordinary 12-field L7 records.
		for _, r := range [][]byte{frame[:256], frame[256:]} {
			r[0] = 5
			clear(r[12:24])
		}
	}
	events, err := decodeVPP(frame, 1000)
	if err != nil {
		t.Fatal(err)
	}
	clear(frame) // shared slots may be immediately reused
	if err := c.persistVPP(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	if err := lanes.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := c.OpenPacketLanes(4)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	b, err := reopened.alternate.ExportBulk(t.Context())
	if err != nil || !b.Protected || b.Count != 2 {
		t.Fatal("WAL replay", err, b.Count)
	}
	native, err := nativeInput(b)
	if err != nil {
		t.Fatal(err)
	}
	data := b.Body
	for i := range events {
		row, rest, err := readRow(data)
		if err != nil || row.FlowID != events[i].wireFlow() || row.FlowID != native[6].Data.(interface{ Row(int) string }).Row(i) {
			t.Fatal("replayed identity", i, err)
		}
		if strings.HasSuffix(row.FlowID, "|fedcba0180000000") != vppIdentityEnabled {
			t.Fatal("unexpected marker", row.FlowID)
		}
		row.unpackFlow()
		if row.L7Ordinal == nil || *row.L7Ordinal != 32 || row.L7Action != events[i].L7Action ||
			!bytes.Equal(appendRow(nil, &row), data[:len(data)-len(rest)]) {
			t.Fatal("L7 round-trip", row)
		}
		data = rest
	}
	if len(data) != 0 {
		t.Fatal("extra WAL rows")
	}
}
