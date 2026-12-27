// Package l7 classifies forwarded connections. Packet data is never logged.
package l7

type Class struct{ Master, App, Category string }

const Queue = 43200
