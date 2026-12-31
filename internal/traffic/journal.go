package traffic

// JournalACK binds a cursor to a specific collector generation, FIFO and
// immutable RowBinary flight. The primary spool retains its original API.
type JournalACK struct {
	Run    string `json:"run"`
	Writer int    `json:"writer"`
	Cursor int64  `json:"cursor"`
	Digest []byte `json:"digest"`
}

// JournalWriter returns an independent retry/receipt state over the owner's
// bounded native pool and HTTP transport. Only the owner closes the pool.
func (c *ClickHouse) JournalWriter() *ClickHouse {
	return &ClickHouse{native: c.native, nativeErr: c.nativeErr, destination: c.destination, client: c.client}
}
