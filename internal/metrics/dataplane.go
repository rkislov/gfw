package metrics

type TransitPort struct {
	RXErrors, TXErrors              uint64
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
