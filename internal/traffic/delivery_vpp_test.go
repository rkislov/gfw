package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ClickHouse/ch-go/chpool"
	"github.com/ClickHouse/ch-go/proto"
)

func deliveryVPPBatch(rows int) Bulk {
	b := Bulk{Count: rows, Protected: true, Mode: Economy}
	packets, size := uint64(1), uint64(1480)
	e := Event{Kind: "vpp", At: 123000, Device: "firewall", Boot: strings.Repeat("a", 36), Namespace: "test",
		FlowID: "1234567890123456|0123456789abcdef|12345|DNS||test-service|egress|1",
		Source: "192.0.2.2", Destination: "198.51.100.2", Protocol: 17, DestinationPort: 53,
		Rule: "dns-out", Revision: 77, Bytes: &size, Packets: &packets, In: 8, Out: 10}
	for i := range rows {
		e.EventID = "abcde123abcde123abcde123abcde123-v-" + strconv.Itoa(2*i+1)
		e.SourcePort = uint16(12000 + i)
		e.At++
		e.Direction, e.Action = "wan", "egress"
		if i%2 == 1 {
			e.Direction, e.Action = "lan", "drop"
		}
		b.Body = appendRow(b.Body, &e)
	}
	return b
}

func BenchmarkDeliveryVPPNative(b *testing.B) {
	bulk := deliveryVPPBatch(8192)
	buf := &proto.Buffer{Buf: make([]byte, 0, len(bulk.Body)*2)}
	b.SetBytes(int64(len(bulk.Body)))
	b.ReportAllocs()
	for b.Loop() {
		input, err := nativeInput(bulk)
		if err != nil {
			b.Fatal(err)
		}
		buf.Reset()
		block := proto.Block{Columns: len(input), Rows: bulk.Count}
		if err := block.EncodeBlock(buf, proto.Version, input); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDeliveryVPPReceipt(t *testing.T) {
	b := deliveryVPPBatch(512)
	var d decisionSet
	if _, err := collectSpans(b, &d); err != nil {
		t.Fatal(err)
	}
	have := binary.LittleEndian.AppendUint64(nil, uint64(b.Count))
	have = binary.AppendUvarint(have, uint64(b.Count))
	prefix := len(have)
	var ids []byte
	for i := 0; i < b.Count; i++ {
		row := b.Body[d.offsets[i]:d.offsets[i+1]]
		n, k := binary.Uvarint(row)
		ids = append(ids, row[:k+int(n)]...)
		j := b.Count - i - 1
		have = append(have, b.Body[d.offsets[j]:d.offsets[j+1]]...)
	}
	if !matchVPPRows(have, &d) || !matchVPPRows(append(bytes.Clone(have[:prefix]), b.Body...), &d) {
		t.Fatal("reordered or sorted VPP rows did not match")
	}
	corrupt := bytes.Clone(have)
	corrupt[bytes.Index(corrupt, []byte("DNS"))] ^= 1
	duplicate := bytes.Clone(have)
	last := len(b.Body) - d.offsets[b.Count-1]
	copy(duplicate[prefix+last:], duplicate[prefix:prefix+last])
	wrongCount := bytes.Clone(have)
	wrongCount[0]++
	wrongLength := bytes.Clone(have)
	wrongLength[8]++
	badID := bytes.Clone(have)
	badID[prefix] = 0xff
	badID[prefix+1] = 0x7f
	for name, data := range map[string][]byte{
		"wrong count": wrongCount, "wrong array length": wrongLength,
		"truncated": have[:len(have)-1], "repeated row": duplicate, "changed L7": corrupt,
		"invalid ID": badID, "extra bytes": append(bytes.Clone(have), 1),
	} {
		if matchVPPRows(data, &d) {
			t.Fatal("accepted", name)
		}
	}
	for _, mismatch := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			sql := q.Get("query")
			if strings.Contains(sql, "uniqExact") && mismatch {
				// Full-width diagnostic must not allow release either.
				io.WriteString(w, `{"rows":512,"ids":512,"verified":511}`)
				return
			}
			if !strings.Contains(sql, "groupArray(32768)") || strings.Contains(sql, "FINAL") || !strings.Contains(sql, "IN (SELECT id FROM vpp_ids)") ||
				q.Get("vpp_ids_format") != "RowBinary" || q.Get("vpp_ids_structure") != "id String" || q.Get("max_threads") != "1" ||
				q.Get("param_start") != "123001" || q.Get("param_end") != "123512" {
				t.Errorf("unexpected SELECT %s", sql)
			}
			m, err := r.MultipartReader()
			if err != nil {
				t.Error(err)
				return
			}
			p, err := m.NextPart()
			if err != nil {
				t.Error(err)
				return
			}
			payload, err := io.ReadAll(p)
			if err != nil || p.FormName() != "vpp_ids" || !bytes.Equal(payload, ids) {
				t.Error("expected only RowBinary IDs", err)
			}
			if mismatch {
				w.Write(corrupt)
			} else {
				w.Write(have)
			}
		}))
		c := Connect(Destination{URL: server.URL, Database: "default"})
		// Simulate resuming immediately after a successful Native INSERT.
		c.native = &chpool.Pool{}
		key := sha256.Sum256(b.Body)
		c.parallel.pending = &key
		proof, err := c.InsertJournal(t.Context(), b)
		server.Close()
		if mismatch {
			if err == nil || proof != ([32]byte{}) || c.LastReceipt() != nil || c.parallel.pending == nil {
				t.Fatal("acknowledged or resubmitted altered VPP flight")
			}
		} else if err != nil || proof != key || c.LastReceipt() == nil || c.LastReceipt().VPP != b.Count || c.LastReceipt().Checks != 1 {
			t.Fatal("expected a single successful binary receipt", err, c.LastReceipt())
		}
	}
}

func TestVPPEconomySingleNativeBlock(t *testing.T) {
	b := deliveryVPPBatch(BulkSize)
	key := sha256.Sum256(b.Body)
	// Use a synchronous HTTP test sink to inspect exactly what would be
	// submitted to the Native encoder, with the same scheduling choice.
	inserts := 0
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if strings.HasPrefix(q.Get("query"), "INSERT") {
			inserts++
			got, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(got, b.Body) || q.Get("insert_deduplication_token") != fmt.Sprintf("%x", key) {
				t.Error("VPP flight was split or changed", err)
			}
			return
		}
		if q.Get("vpp_ids_format") != "RowBinary" {
			t.Error("missing exact receipt")
		}
		io.Copy(io.Discard, r.Body)
		header := binary.LittleEndian.AppendUint64(nil, uint64(b.Count))
		w.Write(binary.AppendUvarint(header, uint64(b.Count)))
		w.Write(b.Body)
	}))
	c := Connect(Destination{URL: sink.URL, Database: "default"})
	c.native = &chpool.Pool{}
	got, err := c.InsertJournal(t.Context(), b)
	sink.Close()
	if err != nil || inserts != 1 || got != key || c.LastReceipt() == nil || c.LastReceipt().Parts != 1 {
		t.Fatal(err, inserts, c.LastReceipt())
	}
}

func TestDeliveryJournalToken(t *testing.T) {
	b := deliveryVPPBatch(3)
	key := sha256.Sum256(b.Body)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT") {
			data, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(data, b.Body) || r.URL.Query().Get("insert_deduplication_token") != fmt.Sprintf("%x", key) {
				t.Error("changed INSERT or token", err)
			}
			return
		}
		io.WriteString(w, `{"rows":3,"ids":3,"verified":3}`)
	}))
	defer server.Close()
	c := Connect(Destination{URL: server.URL, Database: "default"})
	if digest, err := c.InsertJournal(t.Context(), b); err != nil || digest != key {
		t.Fatal(digest, err)
	}
	b.Protected = false
	if _, err := c.InsertJournal(t.Context(), b); err == nil {
		t.Fatal("unprotected journal")
	}
}

func BenchmarkDeliveryVPPReordered(b *testing.B) {
	bulk := deliveryVPPBatch(8192)
	var d decisionSet
	if _, err := collectSpans(bulk, &d); err != nil {
		b.Fatal(err)
	}
	raw := binary.LittleEndian.AppendUint64(nil, uint64(bulk.Count))
	raw = binary.AppendUvarint(raw, uint64(bulk.Count))
	for i := bulk.Count - 1; i >= 0; i-- {
		raw = append(raw, bulk.Body[d.offsets[i]:d.offsets[i+1]]...)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(bulk.Body)))
	for b.Loop() {
		if !matchVPPRows(raw, &d) {
			b.Fatal("did not match")
		}
	}
}
