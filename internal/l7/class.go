// Package l7 classifies forwarded connections. Packet data is never logged.
package l7

type Class struct{ Master, App, Category string }

const Queue = 43200

type Status struct {
	Running    bool   `json:"running"`
	Workers    int    `json:"workers"`
	Packets    uint64 `json:"packets"`
	Hits       uint64 `json:"hits"`
	Denied     uint64 `json:"denied"`
	Limited    uint64 `json:"limited"`
	Errors     uint64 `json:"errors"`
	Unknown    uint64 `json:"unknown"`
	Classified uint64 `json:"classified"`
}
