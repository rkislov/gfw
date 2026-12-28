package metrics

type TransitPort struct {
	Name                            string
	RX, TX, RXBytes, TXBytes, Drops uint64
}
type Transit struct {
	Engine    string
	At        int64
	Started   int64
	Confirmed bool
	HA        bool
	Mirror    bool
	Ports     [2]TransitPort
}
