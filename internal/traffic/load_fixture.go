//go:build gfwload

package traffic

import "path/filepath"

// LoadFixture injects events after netlink parsing. It never opens a netlink
// socket or reads from the host network.
func LoadFixture(dir string) (*Collector, func(Event), error) {
	db, reader, err := openSpool(filepath.Join(dir, "spool.db"))
	if err != nil {
		return nil, nil, err
	}
	c := &Collector{db: db, reader: reader, run: "0123456789abcdef0123456789abcdef", device: "1234567890abcdef1234567890abcdef", boot: "aafdd84d-d3ed-4bd0-9248-c213c44fa51d", namespace: "net:[4026531840]", queue: make(chan *Event, burstCapacity), stop: func() {}}
	c.nflogConntrack.Store(true)
	if err = c.initFiles(dir); err != nil {
		reader.Close()
		db.Close()
		return nil, nil, err
	}
	c.startWriter()
	return c, c.enqueue, nil
}
