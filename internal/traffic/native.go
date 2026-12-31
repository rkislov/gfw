package traffic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"time"

	ch "github.com/ClickHouse/ch-go"
	"github.com/ClickHouse/ch-go/chpool"
	"github.com/ClickHouse/ch-go/proto"
)

// The opt-in Native writer and HTTP receipt queries always target the same
// configured host and database. Never downgrade a TLS connection on retry.
func (d Destination) nativeOptions() (ch.Options, error) {
	if err := d.Validate(); err != nil || d.URL == "" || d.NativePort == "" {
		return ch.Options{}, errors.New("неверный адрес ClickHouse Native")
	}
	u, _ := url.Parse(d.URL)
	o := ch.Options{
		Address: net.JoinHostPort(u.Hostname(), d.NativePort),
		User:    d.User, Password: d.Password, Database: d.Database,
		Compression:      ch.CompressionLZ4,
		ClientName:       "GFW",
		DialTimeout:      3 * time.Second,
		HandshakeTimeout: 5 * time.Second,
		ReadTimeout:      8 * time.Second,
	}
	if u.Scheme == "https" {
		o.TLS = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	}
	return o, nil
}

func (c *ClickHouse) Close() {
	if c != nil && c.native != nil {
		c.native.Close()
	}
}

func (r *nativeStrings) counter(i int) proto.Nullable[uint64] {
	if !r.present[i] {
		return proto.Null[uint64]()
	}
	return proto.NewNullable(r.counts[i])
}

func nativeInput(b Bulk) (proto.Input, error) {
	var event, device, boot, ns, flow, src, dst, rs, rd, rule nativeText
	var at, rev proto.ColInt64
	var zone, sp, dp, rsp, rdp proto.ColUInt16
	var protocol proto.ColUInt8
	var nat proto.ColBool
	bytes, packets := new(proto.ColUInt64).Nullable(), new(proto.ColUInt64).Nullable()
	rb, rp := new(proto.ColUInt64).Nullable(), new(proto.ColUInt64).Nullable()
	var in, out proto.ColUInt32
	if b.Count <= 0 || b.Count > BulkSize || len(b.Body) > BulkBytes {
		return nil, errRow
	}
	// Reserve bounded column storage once per part, without retaining
	// addresses or other customer data in a process-wide pool.
	n := b.Count
	kind, action, direction := newNativeDict(n), newNativeDict(n), newNativeDict(n)
	// Sizes are estimates only. Do not retain or trust wire lengths.
	for col, size := range map[*nativeText]int{
		&event: 48, &device: 32, &boot: 37, &ns: 16, &flow: 96, &src: 16, &dst: 16, &rs: 1, &rd: 1, &rule: 16,
	} {
		col.data = make([]byte, 0, n*size)
	}
	for _, col := range []*proto.ColUInt16{&zone, &sp, &dp, &rsp, &rdp} {
		*col = make(proto.ColUInt16, 0, n)
	}
	at, rev = make(proto.ColInt64, 0, n), make(proto.ColInt64, 0, n)
	in, out = make(proto.ColUInt32, 0, n), make(proto.ColUInt32, 0, n)
	protocol, nat = make(proto.ColUInt8, 0, n), make(proto.ColBool, 0, n)
	for _, col := range []*proto.ColNullable[uint64]{bytes, packets, rb, rp} {
		values := make(proto.ColUInt64, 0, n)
		col.Nulls = make(proto.ColUInt8, 0, n)
		col.Values = &values
	}
	for range b.Count {
		var raw nativeStrings
		e, next, err := decodeRow(b.Body, true, false, &raw)
		if err != nil {
			return nil, err
		}
		b.Body = next
		event.append(raw.id)
		device.append(raw.device)
		boot.append(raw.boot)
		ns.append(raw.ns)
		at.Append(e.At)
		kind.append(e.Kind)
		flow.append(raw.flow)
		zone.Append(e.Zone)
		src.append(raw.src)
		dst.append(raw.dst)
		sp.Append(e.SourcePort)
		dp.Append(e.DestinationPort)
		rs.append(raw.rs)
		rd.append(raw.rd)
		rsp.Append(e.ReplySourcePort)
		rdp.Append(e.ReplyDestinationPort)
		protocol.Append(e.Protocol)
		nat.Append(e.NAT)
		bytes.Append(raw.counter(0))
		packets.Append(raw.counter(1))
		rb.Append(raw.counter(2))
		rp.Append(raw.counter(3))
		rule.append(raw.rule)
		rev.Append(e.Revision)
		action.append(e.Action)
		direction.append(e.Direction)
		in.Append(e.In)
		out.Append(e.Out)
	}
	if len(b.Body) != 0 {
		return nil, errRow
	}
	return proto.Input{
		{Name: "event_id", Data: &event},
		{Name: "device", Data: &device},
		{Name: "boot", Data: &boot},
		{Name: "namespace", Data: &ns},
		{Name: "at_ms", Data: &at},
		{Name: "kind", Data: &kind.col},
		{Name: "flow_id", Data: &flow},
		{Name: "zone", Data: &zone},
		{Name: "src", Data: &src},
		{Name: "dst", Data: &dst},
		{Name: "sport", Data: &sp},
		{Name: "dport", Data: &dp},
		{Name: "reply_src", Data: &rs},
		{Name: "reply_dst", Data: &rd},
		{Name: "reply_sport", Data: &rsp},
		{Name: "reply_dport", Data: &rdp},
		{Name: "proto", Data: &protocol},
		{Name: "nat", Data: &nat},
		{Name: "bytes", Data: bytes},
		{Name: "packets", Data: packets},
		{Name: "reply_bytes", Data: rb},
		{Name: "reply_packets", Data: rp},
		{Name: "rule", Data: &rule},
		{Name: "revision", Data: &rev},
		{Name: "action", Data: &action.col},
		{Name: "direction", Data: &direction.col},
		{Name: "in_ifindex", Data: &in},
		{Name: "out_ifindex", Data: &out},
	}, nil
}

func (c *ClickHouse) initNative() {
	opts, err := c.destination.nativeOptions()
	if err == nil {
		c.native, err = chpool.New(context.Background(), chpool.Options{ClientOptions: opts, MaxConns: 4, MaxConnIdleTime: time.Minute})
	}
	c.nativeErr = err
}

func (c *ClickHouse) insertNative(ctx context.Context, b Bulk, token string) error {
	if c.nativeErr != nil {
		return c.nativeErr
	}
	cols, err := nativeInput(b)
	if err != nil {
		return err
	}
	if err = c.native.Do(ctx, ch.Query{Body: cols.Into(table), Input: cols, Settings: []ch.Setting{
		ch.SettingInt("async_insert", 0), {Key: "insert_deduplication_token", Value: token, Important: true},
	}}); err != nil {
		return errors.New("ClickHouse Native не подтвердил запись. Проверьте порт, TLS и права INSERT")
	}
	return nil
}
