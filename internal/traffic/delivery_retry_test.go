package traffic

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ClickHouse/ch-go/chpool"
)

// Lose the INSERT response and one recovery SELECT. A complete retry must
// send the very same blocks and tokens, even after a scheduling change.
// A partial one must send only missing rows, in the original WAL order.
func TestVPPRecoveryBlocks(t *testing.T) {
	bulk := deliveryVPPBatch(18000)
	// Make byte-balanced and equal-row splits observably different.
	first, tail, err := readRow(bulk.Body)
	if err != nil {
		t.Fatal(err)
	}
	first.FlowID = strings.Repeat("x", 16384)
	bulk.Body = append(appendRow(nil, &first), tail...)
	key := sha256.Sum256(bulk.Body)
	var d decisionSet
	if _, err := collectSpans(bulk, &d); err != nil {
		t.Fatal(err)
	}
	response := func(n int) []byte {
		return binary.AppendUvarint(binary.LittleEndian.AppendUint64(nil, uint64(n)), uint64(n))
	}
	for _, tc := range []struct {
		name, from, to   string
		parts            int
		partial, restart bool
	}{
		{"single", Economy, Balanced, 1, false, false},
		{"bytes", Balanced, Economy, 2, false, false},
		{"restart", Economy, Economy, 1, false, true},
		{"partial", Economy, Economy, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := bulk
			b.Mode = tc.from
			found := response(0)
			var missing []byte
			if tc.partial {
				found = response(b.Count - 2)
				for i := b.Count - 1; i >= 0; i-- {
					if i != 11 && i != b.Count-8 {
						found = append(found, b.Body[d.offsets[i]:d.offsets[i+1]]...)
					}
				}
				for _, i := range []int{11, b.Count - 8} {
					missing = append(missing, b.Body[d.offsets[i]:d.offsets[i+1]]...)
				}
			}
			var phase atomic.Int32
			var mu sync.Mutex
			var total [3]int
			blocks := [3]map[[32]byte]int{{}, {}, {}}
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				at := phase.Load()
				q := r.URL.Query()
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				switch {
				case strings.HasPrefix(q.Get("query"), "INSERT"):
					sum := sha256.Sum256(data)
					if q.Get("insert_deduplication_token") != fmt.Sprintf("%x", sum) {
						t.Error("INSERT body and token differ")
					}
					mu.Lock()
					blocks[at][sum]++
					total[at] += len(data)
					mu.Unlock()
					if at == 0 {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				case q.Get("wanted_format") == "RowBinary":
					if at == 1 {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Write(found)
				case q.Get("vpp_ids_format") == "RowBinary":
					w.Write(response(b.Count))
					w.Write(b.Body)
				default:
					t.Error("unexpected query", q.Get("query"))
					w.WriteHeader(400)
				}
			}))
			defer sink.Close()
			connect := func() *ClickHouse {
				// Exercise Native scheduling while inspecting the exact
				// uncompressed INSERT bytes with an HTTP test sink.
				c := Connect(Destination{URL: sink.URL, Database: "default"})
				c.native = &chpool.Pool{}
				return c
			}
			c := connect()
			if got, err := c.InsertJournal(t.Context(), b); err == nil || got != ([32]byte{}) {
				t.Fatal("ACK after failed insert")
			}
			if tc.restart {
				c = connect()
			}
			b.Replay = true
			b.Mode = tc.to
			phase.Store(1)
			if got, err := c.InsertJournal(t.Context(), b); err == nil || got != ([32]byte{}) {
				t.Fatal("ACK after lost recovery SELECT")
			}
			phase.Store(2)
			if got, err := c.InsertJournal(t.Context(), b); err != nil || got != key {
				t.Fatal("wrong full-flight proof", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(blocks[0]) != tc.parts || total[0] != len(b.Body) || total[1] != 0 {
				t.Fatal("wrong initial scheduling or premature retransmission", total)
			}
			r := c.LastReceipt()
			if r == nil || !r.Replay || r.Rows != b.Count {
				t.Fatal("missing replay receipt", r)
			}
			if tc.partial {
				if r.Resent != 2 || total[2] != len(missing) || len(blocks[2]) != 1 || blocks[2][sha256.Sum256(missing)] != 1 {
					t.Fatal("resent more than the missing rows", r, total)
				}
			} else if r.Resent != b.Count || !maps.Equal(blocks[0], blocks[2]) {
				t.Fatal("full retry changed block tokens", r, blocks)
			}
		})
	}
}
