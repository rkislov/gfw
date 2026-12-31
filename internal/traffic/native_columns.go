package traffic

import (
	"encoding/binary"

	"github.com/ClickHouse/ch-go/proto"
)

// Native String columns have the same length prefix as RowBinary. Store
// already-encoded strings instead of two machine-word offsets per cell
// followed by a second string-by-string pass over each whole column.
type nativeText struct {
	data []byte
	rows int
}

func (c *nativeText) append(v []byte) {
	c.data = binary.AppendUvarint(c.data, uint64(len(v)))
	c.data = append(c.data, v...)
	c.rows++
}

func (c *nativeText) Type() proto.ColumnType         { return proto.ColumnTypeString }
func (c *nativeText) Rows() int                      { return c.rows }
func (c *nativeText) EncodeColumn(buf *proto.Buffer) { buf.PutRaw(c.data) }
func (c *nativeText) WriteColumn(w *proto.Writer)    { w.ChainWrite(c.data) }

// Row is for inspecting a column outside the INSERT hot path.
func (c *nativeText) Row(i int) string {
	data := c.data
	for j := 0; j < c.rows; j++ {
		length, k := binary.Uvarint(data)
		if j == i {
			return string(data[k : k+int(length)])
		}
		data = data[k+int(length):]
	}
	panic("native text row out of range")
}

// All three LowCardinality columns are normally just a few distinct
// strings. Build keys as we go, avoiding []string and []int per column.
// The enforced BulkSize fits UInt16 even for all-distinct legacy data.
type nativeDict struct {
	col   proto.ColLowCardinalityRaw
	index proto.ColStr
	seen  map[string]uint16
}

func newNativeDict(n int) *nativeDict {
	c := &nativeDict{seen: make(map[string]uint16)}
	c.col = proto.ColLowCardinalityRaw{Index: &c.index, Key: proto.KeyUInt8, Keys8: make(proto.ColUInt8, 0, n)}
	return c
}

func (c *nativeDict) append(v string) {
	key, ok := c.seen[v]
	if !ok {
		key = uint16(c.index.Rows())
		c.index.Append(v)
		c.seen[v] = key
		if key == 256 {
			c.col.Key = proto.KeyUInt16
			c.col.Keys16 = make(proto.ColUInt16, len(c.col.Keys8), cap(c.col.Keys8))
			for i, k := range c.col.Keys8 {
				c.col.Keys16[i] = uint16(k)
			}
			c.col.Keys8 = nil
		}
	}
	if c.col.Key == proto.KeyUInt8 {
		c.col.Keys8 = append(c.col.Keys8, uint8(key))
	} else {
		c.col.Keys16 = append(c.col.Keys16, key)
	}
}
