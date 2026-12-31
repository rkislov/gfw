package traffic

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/ClickHouse/ch-go/proto"
)

// The optimized text and dictionary columns must be byte-identical to
// ch-go, including length varints and the UInt8 to UInt16 key boundary.
func TestNativeColumns(t *testing.T) {
	for _, unique := range []int{1, 2, 256, 257, 512} {
		t.Run(strconv.Itoa(unique), func(t *testing.T) {
			n := unique * 2
			var text nativeText
			dict := newNativeDict(n)
			var reference proto.ColStr
			index := new(proto.ColStr).LowCardinality()
			for i := range n {
				key := i % unique
				v := strconv.Itoa(key) + strings.Repeat("ж", key%128) + "\x00"
				if key == 0 {
					v = ""
				}
				raw := []byte(v)
				text.append(raw)
				dict.append(v)
				reference.Append(v)
				index.Append(v)
				clear(raw)
			}
			actual := proto.Input{{Name: "s", Data: &text}, {Name: "d", Data: &dict.col}}
			baseline := proto.Input{{Name: "s", Data: &reference}, {Name: "d", Data: index}}
			block := proto.Block{Columns: len(actual), Rows: n}
			var want, got proto.Buffer
			if err := block.EncodeBlock(&want, proto.Version, baseline); err != nil {
				t.Fatal(err)
			}
			if err := block.EncodeBlock(&got, proto.Version, actual); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(want.Buf, got.Buf) {
				t.Fatal("native encodings differ")
			}
			var vector bytes.Buffer
			w := proto.NewWriter(&vector, &proto.Buffer{})
			if err := block.WriteBlock(w, proto.Version, actual); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(want.Buf, vector.Bytes()) {
				t.Fatal("vector encodings differ")
			}
		})
	}
}
